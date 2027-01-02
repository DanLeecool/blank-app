"""Polite single-domain HTTP fetcher, URL canonicalizer, redirect guard, and feed discovery."""

from __future__ import annotations

import ssl
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, quote, unquote, urlencode, urljoin, urlsplit, urlunsplit

import httpx

_DROP_QUERY_KEYS = {"fbclid", "gclid", "mc_cid", "mc_eid"}
_MAX_REDIRECTS = 5
_FEED_PATHS = ("/sitemap.xml", "/rss.xml", "/feed")
_CHUNK_SIZE = 65_536
_USER_AGENT = "BMNN-Portal-Monitor/1.0 (+internal-compliance)"


@dataclass
class FetchResult:
    url: str
    final_url: str
    status_code: int
    content_type: str = ""
    content_disposition: str = ""
    etag: str = ""
    last_modified: str = ""
    body: bytes = b""
    not_modified: bool = False
    error_reason: str | None = None
    error_detail: str = ""
    redirect_location: str = ""


def canonicalize_url(
    raw_url: str,
    base_url: str | None = None,
    preserve_trailing_slash: bool = False,
) -> str | None:
    """Resolve, strip fragments/tracking query params, normalize host/port/slash/percent-encoding, and sort query."""
    cleaned = (raw_url or "").strip()
    if not cleaned:
        return None
    try:
        joined = urljoin(base_url, cleaned) if base_url else cleaned
        parts = urlsplit(joined)
        scheme = parts.scheme.lower()
        if scheme not in {"http", "https"}:
            return None
        host = (parts.hostname or "").lower()
        if not host:
            return None
        port = parts.port
    except ValueError:
        return None
    default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    netloc = host if (port is None or default_port) else f"{host}:{port}"

    path = parts.path or "/"
    path = "/".join(
        quote(unquote(seg), safe=":@!$&'()*+,;=-._~")
        for seg in path.split("/")
    )
    if path != "/" and not preserve_trailing_slash:
        path = path.rstrip("/") or "/"

    kept_params = [
        (k, v)
        for k, v in parse_qsl(parts.query, keep_blank_values=True)
        if not k.lower().startswith("utm_") and k.lower() not in _DROP_QUERY_KEYS
    ]
    kept_params.sort()
    query = urlencode(kept_params, doseq=True)
    return urlunsplit((scheme, netloc, path, query, ""))


def _host_of(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()


def is_same_host(url: str, base_url: str) -> bool:
    return _host_of(url) == _host_of(base_url) and bool(_host_of(url))


def is_allowed_asset(url: str, base_url: str, allowed_asset_domains: list[str]) -> bool:
    host = _host_of(url)
    if not host:
        return False
    if host == _host_of(base_url):
        return True
    allowed = {d.strip().lower() for d in allowed_asset_domains if d and d.strip()}
    return host in allowed


class PortalClient:
    """Single-portal sequential HTTP client enforcing politeness, TLS toggle, and size/redirect guards."""

    def __init__(
        self,
        portal: dict[str, Any],
        timeout_sec: int = 20,
        max_file_mb: int = 25,
        max_retries: int = 2,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.base_url = str(portal["base_url"])
        self.rate_limit_sec = max(0.0, float(portal.get("rate_limit_sec", 1.0)))
        self.allowed_asset_domains = list(portal.get("allowed_asset_domains") or [])
        self.max_bytes = max(1, int(max_file_mb)) * 1024 * 1024
        self.max_retries = max(0, int(max_retries))
        self._last_request_at = 0.0
        self._client = httpx.Client(
            follow_redirects=False,
            verify=bool(portal.get("verify_tls", True)),
            timeout=timeout_sec,
            headers={"User-Agent": _USER_AGENT},
            transport=transport,
        )

    def __enter__(self) -> PortalClient:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def close(self) -> None:
        self._client.close()

    def _sleep_if_needed(self) -> None:
        if self.rate_limit_sec <= 0:
            return
        now = time.monotonic()
        wait = self.rate_limit_sec - (now - self._last_request_at)
        if self._last_request_at > 0 and wait > 0:
            time.sleep(wait)
        self._last_request_at = time.monotonic()

    def _is_target_allowed(self, url: str, allow_asset_domains: bool) -> bool:
        if allow_asset_domains:
            return is_allowed_asset(url, self.base_url, self.allowed_asset_domains)
        return is_same_host(url, self.base_url)

    def fetch(
        self,
        url: str,
        etag: str = "",
        last_modified: str = "",
        allow_asset_domains: bool = False,
    ) -> FetchResult:
        canon = canonicalize_url(url, self.base_url)
        if not canon:
            return FetchResult(url=url, final_url=url, status_code=0, error_reason="http_error", error_detail="Invalid URL")
        if not self._is_target_allowed(canon, allow_asset_domains):
            return FetchResult(
                url=canon,
                final_url=canon,
                status_code=0,
                error_reason="http_error",
                error_detail=f"Blocked external host: {_host_of(canon)}",
            )

        current_url = canon
        for _hop in range(_MAX_REDIRECTS + 1):
            result = self._fetch_single_hop(current_url, etag=etag, last_modified=last_modified)
            if result.error_reason is not None or result.not_modified:
                result.url = canon
                return result
            if result.status_code in {301, 302, 303, 307, 308}:
                loc = result.redirect_location
                next_url = canonicalize_url(loc, current_url, preserve_trailing_slash=True) if loc else None
                if not next_url:
                    return FetchResult(
                        url=canon,
                        final_url=current_url,
                        status_code=result.status_code,
                        error_reason="http_error",
                        error_detail="Redirect missing valid Location header",
                    )
                if not self._is_target_allowed(next_url, allow_asset_domains):
                    return FetchResult(
                        url=canon,
                        final_url=next_url,
                        status_code=result.status_code,
                        error_reason="http_error",
                        error_detail=f"Blocked redirect to external host: {_host_of(next_url)}",
                    )
                current_url = next_url
                etag = ""
                last_modified = ""
                continue
            result.url = canon
            return result

        return FetchResult(
            url=canon,
            final_url=current_url,
            status_code=0,
            error_reason="http_error",
            error_detail="Too many redirects",
        )

    def _fetch_single_hop(self, url: str, etag: str, last_modified: str) -> FetchResult:
        headers: dict[str, str] = {}
        if etag:
            headers["If-None-Match"] = etag
        if last_modified:
            headers["If-Modified-Since"] = last_modified

        last_exc: Exception | None = None
        for attempt in range(self.max_retries + 1):
            self._sleep_if_needed()
            try:
                with self._client.stream("GET", url, headers=headers) as resp:
                    status = resp.status_code
                    if status in {301, 302, 303, 307, 308}:
                        return FetchResult(
                            url=url,
                            final_url=url,
                            status_code=status,
                            redirect_location=resp.headers.get("location", ""),
                        )
                    if status == 304:
                        return FetchResult(
                            url=url,
                            final_url=url,
                            status_code=304,
                            not_modified=True,
                            etag=resp.headers.get("etag", etag),
                            last_modified=resp.headers.get("last-modified", last_modified),
                        )
                    if status >= 500 and attempt < self.max_retries:
                        time.sleep(min(1.0, 0.1 * (2**attempt)))
                        continue

                    cl = resp.headers.get("content-length")
                    if cl and cl.isdigit() and int(cl) > self.max_bytes:
                        return FetchResult(
                            url=url,
                            final_url=url,
                            status_code=status,
                            content_type=resp.headers.get("content-type", ""),
                            error_reason="skipped_too_large",
                            error_detail=f"Content-Length {cl} exceeds limit",
                        )

                    chunks: list[bytes] = []
                    total = 0
                    for chunk in resp.iter_bytes(chunk_size=_CHUNK_SIZE):
                        total += len(chunk)
                        if total > self.max_bytes:
                            return FetchResult(
                                url=url,
                                final_url=url,
                                status_code=status,
                                content_type=resp.headers.get("content-type", ""),
                                error_reason="skipped_too_large",
                                error_detail=f"Streamed response exceeded {self.max_bytes} bytes",
                            )
                        chunks.append(chunk)

                    return FetchResult(
                        url=url,
                        final_url=url,
                        status_code=status,
                        content_type=resp.headers.get("content-type", ""),
                        content_disposition=resp.headers.get("content-disposition", ""),
                        etag=resp.headers.get("etag", ""),
                        last_modified=resp.headers.get("last-modified", ""),
                        body=b"".join(chunks),
                    )
            except (ssl.SSLError, httpx.ConnectError) as exc:
                msg = str(exc).lower()
                if isinstance(exc, ssl.SSLError) or "ssl" in msg or "certificate" in msg:
                    return FetchResult(
                        url=url,
                        final_url=url,
                        status_code=0,
                        error_reason="tls_error",
                        error_detail=str(exc),
                    )
                last_exc = exc
                if attempt < self.max_retries:
                    time.sleep(min(1.0, 0.1 * (2**attempt)))
                    continue
            except httpx.HTTPError as exc:
                last_exc = exc
                if attempt < self.max_retries:
                    time.sleep(min(1.0, 0.1 * (2**attempt)))
                    continue

        return FetchResult(
            url=url,
            final_url=url,
            status_code=0,
            error_reason="http_error",
            error_detail=str(last_exc) if last_exc else "Unknown HTTP error",
        )


def _strip_ns(tag: str) -> str:
    return tag.split("}", 1)[-1].lower() if "}" in tag else tag.lower()


def discover_feed_urls(client: PortalClient, base_url: str, seed_paths: list[str]) -> list[str]:
    """Return canonical same-host URLs from configured seed paths, sitemap.xml, and RSS feeds."""
    discovered: list[str] = []
    seen: set[str] = set()

    def _add(raw: str) -> None:
        canon = canonicalize_url(raw, base_url)
        if canon and is_same_host(canon, base_url) and canon not in seen:
            seen.add(canon)
            discovered.append(canon)

    for sp in seed_paths or []:
        _add(sp)

    for fp in _FEED_PATHS:
        feed_url = canonicalize_url(fp, base_url)
        if not feed_url:
            continue
        res = client.fetch(feed_url, allow_asset_domains=False)
        if res.error_reason is not None or res.status_code != 200 or not res.body:
            continue
        try:
            root = ET.fromstring(res.body)
        except ET.ParseError:
            continue
        for elem in root.iter():
            tag = _strip_ns(elem.tag)
            if tag in {"loc", "link"} and elem.text and elem.text.strip():
                _add(elem.text.strip())
            elif tag == "link" and elem.attrib.get("href"):
                _add(elem.attrib["href"])

    return discovered

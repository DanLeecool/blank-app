"""HTML text, link, attachment, and SPA-shell extractor."""

from __future__ import annotations

import re
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup

from bmnn_scanner.extractors.base import ExtractedDocument, HtmlParseResult

_ASSET_EXTENSIONS = {".pdf", ".docx", ".doc", ".xlsx", ".xls", ".zip", ".rar"}
_CHARSET_HEADER_RE = re.compile(r"charset=([^\s;\"']+)", re.IGNORECASE)
_META_CHARSET_RE = re.compile(rb"charset\s*=\s*['\"]?([a-zA-Z0-9._-]+)", re.IGNORECASE)
_SPA_MARKERS = ('id="root"', "id='root'", 'id="app"', "id='app'", "__NEXT_DATA__", "__NUXT__")


def _decode_html(content: bytes, content_type: str) -> str:
    candidates: list[str] = []
    deferred: list[str] = []
    hm = _CHARSET_HEADER_RE.search(content_type or "")
    if hm:
        h_enc = hm.group(1).strip()
        if h_enc.lower() in {"iso-8859-1", "latin-1", "latin1", "iso8859-1"}:
            deferred.append(h_enc)
        else:
            candidates.append(h_enc)
    mm = _META_CHARSET_RE.search(content[:4096])
    if mm:
        candidates.append(mm.group(1).decode("ascii", errors="ignore").strip())
    candidates.extend(["utf-8", "windows-1258", "cp1258"])
    candidates.extend(deferred)
    candidates.append("latin-1")

    seen: set[str] = set()
    for enc in candidates:
        key = enc.lower()
        if not key or key in seen:
            continue
        seen.add(key)
        try:
            return content.decode(enc)
        except (LookupError, UnicodeDecodeError):
            continue
    return content.decode("utf-8", errors="replace")


def _is_asset_url(url: str) -> bool:
    path = urlsplit(url).path.lower()
    return any(path.endswith(ext) for ext in _ASSET_EXTENSIONS)


def _normalize_discovered_link(raw_href: str, base_url: str) -> str | None:
    href = (raw_href or "").strip()
    if not href or href.startswith(("#", "javascript:", "mailto:", "tel:", "data:")):
        return None
    joined = urljoin(base_url, href)
    parts = urlsplit(joined)
    if parts.scheme.lower() not in {"http", "https"}:
        return None
    return joined


def _make_soup(html_text: str) -> BeautifulSoup:
    try:
        return BeautifulSoup(html_text, "lxml")
    except Exception:
        return BeautifulSoup(html_text, "html.parser")


def parse_html(content: bytes, base_url: str, content_type: str = "") -> HtmlParseResult:
    """Parse HTML bytes into cleaned text, page links, attachment links, and SPA warnings."""
    html_text = _decode_html(content, content_type)
    soup = _make_soup(html_text)

    title = soup.title.get_text(" ", strip=True) if soup.title else ""
    page_links: list[str] = []
    asset_links: list[str] = []
    seen_page: set[str] = set()
    seen_asset: set[str] = set()

    for tag in soup.find_all("a", href=True):
        link = _normalize_discovered_link(tag.get("href", ""), base_url)
        if not link:
            continue
        if _is_asset_url(link):
            if link not in seen_asset:
                seen_asset.add(link)
                asset_links.append(link)
        else:
            if link not in seen_page:
                seen_page.add(link)
                page_links.append(link)

    for tag_name, attr in (("iframe", "src"), ("embed", "src"), ("object", "data")):
        for tag in soup.find_all(tag_name):
            raw = tag.get(attr)
            if not raw:
                continue
            link = _normalize_discovered_link(str(raw), base_url)
            if not link:
                continue
            if link not in seen_asset:
                seen_asset.add(link)
                asset_links.append(link)

    for noise in soup(["script", "style", "noscript", "svg"]):
        noise.decompose()

    text = soup.get_text("\n", strip=True)
    # Collapse excessive blank lines while preserving line breaks for exact header matching.
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    cleaned = "\n".join(lines)

    warning = None
    detail = ""
    if len(cleaned) < 50 and not page_links and not asset_links:
        lower_raw = html_text.lower()
        if any(marker.lower() in lower_raw for marker in _SPA_MARKERS) or "<script" in lower_raw:
            warning = "js_warning"
            detail = f"HTML text very short ({len(cleaned)} chars) with SPA/script markers"

    doc = ExtractedDocument(
        text=cleaned,
        title=title,
        source_type="html",
        warning=warning,
        detail=detail,
    )
    return HtmlParseResult(doc=doc, page_links=page_links, asset_links=asset_links)

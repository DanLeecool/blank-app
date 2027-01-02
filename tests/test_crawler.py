import ssl
import time

import httpx

from bmnn_scanner.crawler import (
    PortalClient,
    canonicalize_url,
    discover_feed_urls,
    is_allowed_asset,
    is_same_host,
)


def test_canonicalize_url_and_host_checks():
    assert canonicalize_url("https://EXAMPLE.gov.vn/news/?b=2&utm_source=x&a=1&fbclid=9#top") == (
        "https://example.gov.vn/news?a=1&b=2"
    )
    assert canonicalize_url("/doc/1.pdf", "https://example.gov.vn/sub/index.html") == (
        "https://example.gov.vn/doc/1.pdf"
    )
    assert canonicalize_url("https://example.gov.vn:443/home/") == "https://example.gov.vn/home"
    assert canonicalize_url(
        "https://example.gov.vn/uploads/Công văn 12.pdf"
    ) == canonicalize_url(
        "https://example.gov.vn/uploads/C%C3%B4ng%20v%C4%83n%2012.pdf"
    )
    assert canonicalize_url("javascript:void(0)") is None
    assert canonicalize_url("mailto:a@b.vn") is None

    assert is_same_host("https://example.gov.vn/a", "https://example.gov.vn") is True
    assert is_same_host("https://other.gov.vn/a", "https://example.gov.vn") is False
    assert is_allowed_asset(
        "https://cdn.example.gov.vn/f.pdf",
        "https://example.gov.vn",
        ["cdn.example.gov.vn"],
    ) is True
    assert is_allowed_asset(
        "https://evil.com/f.pdf",
        "https://example.gov.vn",
        ["cdn.example.gov.vn"],
    ) is False


def test_redirect_guard_blocks_external_host():
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.host == "example.gov.vn":
            return httpx.Response(302, headers={"Location": "https://evil.example.com/steal"})
        return httpx.Response(200, text="should not be reached")

    portal = {"base_url": "https://example.gov.vn", "rate_limit_sec": 0.0, "verify_tls": True, "allowed_asset_domains": []}
    with PortalClient(portal, transport=httpx.MockTransport(handler)) as client:
        res = client.fetch("https://example.gov.vn/go")
    assert res.error_reason == "http_error"
    assert "redirect" in res.error_detail.lower()


def test_allowed_asset_domain_only_when_flagged():
    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"%PDF-1.4", headers={"Content-Type": "application/pdf"})

    portal = {
        "base_url": "https://example.gov.vn",
        "rate_limit_sec": 0.0,
        "verify_tls": True,
        "allowed_asset_domains": ["cdn.example.gov.vn"],
    }
    with PortalClient(portal, transport=httpx.MockTransport(handler)) as client:
        blocked = client.fetch("https://cdn.example.gov.vn/doc.pdf", allow_asset_domains=False)
        allowed = client.fetch("https://cdn.example.gov.vn/doc.pdf", allow_asset_domains=True)
    assert blocked.error_reason == "http_error"
    assert allowed.error_reason is None
    assert allowed.body == b"%PDF-1.4"


def test_streaming_size_limit_and_304_and_retry_and_tls():
    calls = {"retry": 0, "cond": {}}

    def handler(req: httpx.Request) -> httpx.Response:
        p = req.url.path
        if p == "/huge.pdf":
            return httpx.Response(200, content=b"X" * (2 * 1024 * 1024), headers={"Content-Type": "application/pdf"})
        if p == "/cached.pdf":
            calls["cond"] = dict(req.headers)
            return httpx.Response(304)
        if p == "/flaky":
            calls["retry"] += 1
            if calls["retry"] < 3:
                return httpx.Response(503, text="busy")
            return httpx.Response(200, text="recovered")
        if p == "/tls":
            raise ssl.SSLError("certificate verify failed")
        return httpx.Response(404)

    portal = {"base_url": "https://example.gov.vn", "rate_limit_sec": 0.0, "verify_tls": True, "allowed_asset_domains": []}
    with PortalClient(portal, max_file_mb=1, max_retries=2, transport=httpx.MockTransport(handler)) as client:
        huge = client.fetch("https://example.gov.vn/huge.pdf")
        assert huge.error_reason == "skipped_too_large"

        cached = client.fetch("https://example.gov.vn/cached.pdf", etag='"v1"', last_modified="Wed, 01 Jan 2025 00:00:00 GMT")
        assert cached.not_modified is True
        assert calls["cond"].get("if-none-match") == '"v1"'
        assert calls["cond"].get("if-modified-since") == "Wed, 01 Jan 2025 00:00:00 GMT"

        flaky = client.fetch("https://example.gov.vn/flaky")
        assert flaky.status_code == 200
        assert flaky.body == b"recovered"
        assert calls["retry"] == 3

        tls_res = client.fetch("https://example.gov.vn/tls")
        assert tls_res.error_reason == "tls_error"


def test_discover_feed_urls_and_rate_limit():
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/sitemap.xml":
            xml = """<?xml version="1.0"?>
            <urlset><url><loc>https://example.gov.vn/news/1</loc></url>
            <url><loc>https://other.gov.vn/skip</loc></url></urlset>"""
            return httpx.Response(200, text=xml, headers={"Content-Type": "application/xml"})
        if req.url.path == "/rss.xml":
            rss = """<?xml version="1.0"?>
            <rss><channel><item><link>https://example.gov.vn/news/2</link></item></channel></rss>"""
            return httpx.Response(200, text=rss, headers={"Content-Type": "application/rss+xml"})
        return httpx.Response(404)

    portal = {"base_url": "https://example.gov.vn", "rate_limit_sec": 0.05, "verify_tls": True, "allowed_asset_domains": []}
    with PortalClient(portal, transport=httpx.MockTransport(handler)) as client:
        t0 = time.monotonic()
        urls = discover_feed_urls(client, "https://example.gov.vn", ["/van-ban"])
        elapsed = time.monotonic() - t0
    assert "https://example.gov.vn/van-ban" in urls
    assert "https://example.gov.vn/news/1" in urls
    assert "https://example.gov.vn/news/2" in urls
    assert "https://other.gov.vn/skip" not in urls
    assert elapsed >= 0.08

"""Regression tests for BMNN rule precision, priority crawling, frameset parsing, dedup, and Chrome JS fallback."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from bmnn_scanner.db import Database
from bmnn_scanner.extractors import parse_html
from bmnn_scanner.extractors.chrome_render import render_dom_with_chrome
from bmnn_scanner.io_excel import import_keywords_excel, write_templates
from bmnn_scanner.matcher import KeywordRule, match_document
from bmnn_scanner.runner import ScanRunner, score_page_link


def test_bm10_and_bm11_reject_phong_thu_and_phong_thuong_tich_false_positives(tmp_path: Path):
    write_templates(tmp_path)
    db = Database(tmp_path / "scanner.db")
    db.init()
    import_keywords_excel(db, tmp_path / "keywords_example.xlsx")
    rules = [
        KeywordRule(
            id=int(k["id"]),
            rule_code=k["rule_code"],
            label=k["label"],
            pattern=k["pattern"],
            match_type=k["match_type"],
            severity=k["severity"],
            accent_sensitive=bool(k["accent_sensitive"]),
            case_sensitive=bool(k["case_sensitive"]),
            target_scope=k["target_scope"],
            enabled=bool(k["enabled"]),
        )
        for k in db.list_keywords(enabled_only=True)
    ]

    # False positives previously caught in live Hung Yen scans must NOT trigger
    fp_text = (
        "Múa hát chèo: PHONG THƯ QUÊ NHÀ | Đội Văn nghệ xã.\n"
        "Kế hoạch dự phòng thương tích tại cộng đồng trên địa bàn tỉnh năm 2027."
    )
    hits_fp = match_document(fp_text, "html", rules, [])
    assert [h.rule_code for h in hits_fp] == []

    # Real BMNN / key directive combinations MUST trigger
    tp_text = "Kế hoạch số 12/KH-UBND triển khai đợt cao điểm tấn công trấn áp tội phạm và diễn tập khu vực phòng thủ."
    hits_tp = {h.rule_code for h in match_document(tp_text, "html", rules, [])}
    assert {"BM-08", "BM-09", "BM-10", "BM-11"}.issubset(hits_tp)


def test_html_extractor_captures_anchor_texts_framesets_and_inline_assets():
    html = b"""
    <html><head><title>Portal</title></head>
    <frameset>
      <frame name="Content" src="/vbpq.nsf/Default?OpenForm">
    </frameset>
    <body>
      <a href="/so-do-trang.html">So do trang</a>
      <a href="/cong-van-123.html">Cong van trien khai cao diem</a>
      <button data-url="/files/ke-hoach.pdf" onclick="window.open('/files/phuong-an.docx')">Tai ve</button>
    </body></html>
    """
    parsed = parse_html(html, "https://example.gov.vn/")
    assert "https://example.gov.vn/vbpq.nsf/Default?OpenForm" in parsed.page_links
    assert parsed.page_link_texts["https://example.gov.vn/cong-van-123.html"] == "Cong van trien khai cao diem"
    assert "https://example.gov.vn/files/ke-hoach.pdf" in parsed.asset_links
    assert "https://example.gov.vn/files/phuong-an.docx" in parsed.asset_links
    assert parsed.doc.warning is None


def test_priority_link_scoring_ranks_documents_before_boilerplate():
    p_doc = score_page_link("https://a.hungyen.gov.vn/bai-c201.html", "Kế hoạch triển khai đợt cao điểm năm 2027")
    p_art = score_page_link("https://a.hungyen.gov.vn/tin-tuc-c202.html", "Hội nghị tổng kết công tác năm tại địa phương")
    p_boiler = score_page_link("https://a.hungyen.gov.vn/so-do-trang.html", "Sơ đồ trang")
    assert p_doc == 0
    assert p_art == 1
    assert p_boiler == 3
    assert p_doc < p_art < p_boiler


def test_open_finding_dedup_updates_in_place_and_preserves_history(tmp_path: Path):
    db = Database(tmp_path / "scanner.db")
    db.init()
    pid = db.upsert_portal({"name": "Cong A", "base_url": "https://a.gov.vn"})
    kid = db.upsert_keyword({"rule_code": "BM-08", "label": "CD", "pattern": "cao điểm", "match_type": "phrase", "severity": "medium"})
    r1 = db.create_scan_run("incremental", False, "cli", 1)
    r2 = db.create_scan_run("incremental", False, "cli", 1)

    base = {
        "scan_run_id": r1,
        "portal_id": pid,
        "url": "https://a.gov.vn/",
        "source_type": "html",
        "parent_page_url": "",
        "page_title": "Home v1",
        "keyword_id": kid,
        "rule_code": "BM-08",
        "severity": "medium",
        "match_count": 1,
        "snippet": "snippet v1",
        "content_hash": "hash-v1",
    }
    assert db.record_finding(base) is True
    # Dynamic homepage changes content_hash while finding is still open -> updates in place, no duplicate!
    assert db.record_finding({**base, "scan_run_id": r2, "content_hash": "hash-v2", "snippet": "snippet v2"}) is False
    rows = db.list_findings()
    assert len(rows) == 1
    assert rows[0]["scan_run_id"] == r1  # preserves first-detected run for historical matrix
    assert rows[0]["snippet"] == "snippet v2"
    assert rows[0]["content_hash"] == "hash-v2"

    # Once resolved, a NEW content_hash MUST re-alert
    db.update_finding_triage(int(rows[0]["id"]), "resolved", "Da go")
    assert db.record_finding({**base, "scan_run_id": r2, "content_hash": "hash-v3", "snippet": "snippet v3"}) is True
    assert len(db.list_findings()) == 2


def test_runner_priority_crawling_and_chrome_js_fallback(tmp_path: Path):
    routes = {
        "/": (
            200,
            "text/html; charset=utf-8",
            b"""<html><head><title>Home</title></head><body>
            <a href="/so-do-trang.html">So do trang</a>
            <a href="/gioi-thieu.html">Gioi thieu</a>
            <a href="/di-tich.html">Di tich lich su</a>
            <a href="/spa-van-ban">Van ban ke hoach cao diem</a>
            </body></html>""",
        ),
        "/so-do-trang.html": (200, "text/html; charset=utf-8", b"<html><body>So do trang tinh khong co gi</body></html>"),
        "/gioi-thieu.html": (200, "text/html; charset=utf-8", b"<html><body>Gioi thieu chung</body></html>"),
        "/di-tich.html": (200, "text/html; charset=utf-8", b"<html><body>Di tich lich su</body></html>"),
        "/spa-van-ban": (
            200,
            "text/html; charset=utf-8",
            b'<html><body><div id="root"></div><script>window.__APP=1;</script></body></html>',
        ),
    }

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            code, ctype, body = routes.get(self.path, (404, "text/plain", b"not found"))
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        db = Database(tmp_path / "scanner.db")
        db.init()
        db.update_settings({"enable_js_render_fallback": "true"})
        db.upsert_portal(
            {
                "name": "Portal Test",
                "base_url": f"http://127.0.0.1:{port}",
                "incremental_max_pages": 2,  # Homepage + ONLY 1 top-priority link!
                "rate_limit_sec": 0.0,
            }
        )
        db.upsert_keyword(
            {
                "rule_code": "BM-08",
                "label": "Cao diem",
                "pattern": "cao điểm",
                "match_type": "phrase",
                "severity": "medium",
            }
        )

        rendered_calls: list[str] = []

        def fake_chrome(url: str, timeout: int, verify_tls: bool) -> bytes | None:
            rendered_calls.append(url)
            return "<html><head><title>SPA Rendered</title></head><body>Kế hoạch triển khai đợt cao điểm an ninh trật tự năm 2027</body></html>".encode("utf-8")

        runner = ScanRunner(
            db,
            tmp_path / "reports",
            tmp_path / ".scan.lock",
            chrome_render_fn=fake_chrome,
        )
        runner.run_scan(mode="incremental", notify=False)

        # Priority queue MUST pick /spa-van-ban ahead of /so-do-trang.html, /gioi-thieu.html, /di-tich.html!
        assert rendered_calls == [f"http://127.0.0.1:{port}/spa-van-ban"]
        findings = db.list_findings()
        assert len(findings) == 1
        assert findings[0]["url"] == f"http://127.0.0.1:{port}/spa-van-ban"
        assert findings[0]["rule_code"] == "BM-08"
        # JS warning cleared because Chrome rendered real text
        assert db.list_unparsed_items() == []
    finally:
        server.shutdown()
        server.server_close()


def test_chrome_render_rejects_non_http_schemes():
    assert render_dom_with_chrome("file:///etc/passwd") is None
    assert render_dom_with_chrome("javascript:alert(1)") is None

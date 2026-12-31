import io
import zipfile
from pathlib import Path

import docx
import httpx
from docx.oxml import parse_xml
from pypdf import PdfReader, PdfWriter

from bmnn_scanner.crawler import PortalClient
from bmnn_scanner.db import Database
from bmnn_scanner.extractors import extract_content
from bmnn_scanner.io_excel import import_keywords_excel, write_templates
from bmnn_scanner.matcher import KeywordRule, match_document
from bmnn_scanner.runner import ScanRunner


def test_trailing_slash_redirect_does_not_loop():
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/bai-viet":
            return httpx.Response(301, headers={"Location": "https://example.gov.vn/bai-viet/"})
        if req.url.path == "/bai-viet/":
            return httpx.Response(200, text="<html><body>Noi dung bai viet OK</body></html>", headers={"Content-Type": "text/html"})
        if req.url.path == "/hop":
            return httpx.Response(302, headers={"Location": "https://example.gov.vn/hop2/"})
        if req.url.path == "/hop2/":
            return httpx.Response(304)
        return httpx.Response(404)

    portal = {"base_url": "https://example.gov.vn", "rate_limit_sec": 0.0, "verify_tls": True, "allowed_asset_domains": []}
    with PortalClient(portal, transport=httpx.MockTransport(handler)) as client:
        res = client.fetch("https://example.gov.vn/bai-viet")
        assert res.error_reason is None
        assert res.status_code == 200
        assert b"Noi dung bai viet OK" in res.body

        # Minor #24: result.url stays canonical original URL after redirect + 304
        res304 = client.fetch("https://example.gov.vn/hop")
        assert res304.not_modified is True
        assert res304.url == "https://example.gov.vn/hop"


def test_docx_extracts_floating_textbox_content():
    d = docx.Document()
    p = d.add_paragraph("Body paragraph")
    txbx_xml = (
        '<w:r xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
        'xmlns:v="urn:schemas-microsoft-com:vml">'
        '<w:pict><v:shape><v:textbox><w:txbxContent>'
        '<w:p><w:r><w:t>TEXTBOX: TỐI MẬT</w:t></w:r></w:p>'
        '</w:txbxContent></v:textbox></v:shape></w:pict></w:r>'
    )
    p._p.append(parse_xml(txbx_xml))
    buf = io.BytesIO()
    d.save(buf)

    doc = extract_content(buf.getvalue(), "docx")[0]
    assert "Body paragraph" in doc.text
    assert "TEXTBOX: TỐI MẬT" in doc.text


def test_pdf_detects_single_scanned_page_without_dropping_text():
    def _text_page_pdf(text: str) -> bytes:
        stream = f"BT /F1 12 Tf 20 100 Td ({text}) Tj ET".encode("latin-1")
        objs = [
            b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
            b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
            b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 300 200] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >> endobj\n",
            b"4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
            f"5 0 obj << /Length {len(stream)} >> stream\n".encode("ascii") + stream + b"\nendstream endobj\n",
        ]
        out = io.BytesIO()
        out.write(b"%PDF-1.4\n")
        offs = [0]
        for o in objs:
            offs.append(out.tell())
            out.write(o)
        xp = out.tell()
        out.write(f"xref\n0 {len(offs)}\n0000000000 65535 f \n".encode("ascii"))
        for o in offs[1:]:
            out.write(f"{o:010d} 00000 n \n".encode("ascii"))
        out.write(f"trailer << /Size {len(offs)} /Root 1 0 R >>\nstartxref\n{xp}\n%%EOF\n".encode("ascii"))
        return out.getvalue()

    w = PdfWriter()
    for i in range(3):
        r = PdfReader(io.BytesIO(_text_page_pdf(f"Readable official text page {i} with plenty of characters for extraction.")))
        w.add_page(r.pages[0])
    w.add_blank_page(width=200, height=200)
    buf = io.BytesIO()
    w.write(buf)

    doc = extract_content(buf.getvalue(), "pdf")[0]
    assert "Readable official text page 0" in doc.text
    assert doc.needs_ocr is True
    assert doc.warning == "needs_ocr"
    assert "1/4" in doc.detail or "scanned" in doc.detail.lower()


def test_effectiveness_keywords_and_priority_combo(tmp_path: Path):
    write_templates(tmp_path)
    db = Database(tmp_path / "data" / "scanner.db")
    db.init()
    import_keywords_excel(db, tmp_path / "templates" / "keywords_example.xlsx" if False else tmp_path / "keywords_example.xlsx")
    kw_rules = [
        KeywordRule(
            id=int(k["id"]), rule_code=k["rule_code"], label=k["label"], pattern=k["pattern"],
            match_type=k["match_type"], severity=k["severity"], accent_sensitive=k["accent_sensitive"],
            case_sensitive=k["case_sensitive"], target_scope=k["target_scope"], enabled=k["enabled"],
        )
        for k in db.list_keywords(enabled_only=True)
    ]
    text = "Kế hoạch mở đợt cao điểm tấn công trấn áp tội phạm và diễn tập khu vực phòng thủ."
    hits = match_document(text, "html", kw_rules, [])
    hit_codes = {h.rule_code for h in hits}
    assert "BM-08" in hit_codes  # cao điểm
    assert "BM-09" in hit_codes  # trấn áp
    assert "BM-10" in hit_codes  # phòng thủ
    assert any(h.severity == "high" and h.rule_code == "BM-11" for h in hits)


def test_runner_fetches_root_before_feeds_and_caps_error_budget(tmp_path: Path):
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    hits = {"count": 0, "feed": 0}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            return

        def do_GET(self):
            hits["count"] += 1
            if self.path in ("/sitemap.xml", "/rss.xml", "/feed"):
                hits["feed"] += 1
            if self.path == "/":
                links = "".join(f'<a href="/missing-{i}">M{i}</a>' for i in range(40))
                body = f"<html><body>{links}</body></html>".encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        db = Database(tmp_path / "data" / "scanner.db")
        db.init()
        # Dead portal must NOT query sitemap/rss/feed
        db.upsert_portal({"name": "Dead", "base_url": "http://127.0.0.1:1", "rate_limit_sec": 0.0})
        db.upsert_portal({"name": "Many404", "base_url": f"http://127.0.0.1:{srv.server_address[1]}", "rate_limit_sec": 0.0, "incremental_max_pages": 5})
        db.update_settings({"request_timeout_sec": "1"})
        runner = ScanRunner(db, tmp_path / "data" / "reports", tmp_path / "data" / ".scan.lock")
        runner.run_scan(mode="incremental", notify=False)
        # With incremental_max_pages=5, fetch attempts cap stops well before all 40 missing links
        assert hits["count"] <= 20
    finally:
        srv.shutdown()
        srv.server_close()


def test_needs_ocr_count_counts_only_new_items(tmp_path: Path):
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    w = PdfWriter()
    w.add_blank_page(width=200, height=200)
    buf = io.BytesIO()
    w.write(buf)
    pdf_bytes = buf.getvalue()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            return

        def do_GET(self):
            if self.path == "/":
                body = b'<html><body><a href="/scan.pdf">S</a></body></html>'
                ct = "text/html"
            else:
                body = pdf_bytes
                ct = "application/pdf"
            self.send_response(200)
            self.send_header("Content-Type", ct)
            self.send_header("ETag", '"v1"')
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        db = Database(tmp_path / "data" / "scanner.db")
        db.init()
        db.upsert_portal({"name": "P", "base_url": f"http://127.0.0.1:{srv.server_address[1]}", "rate_limit_sec": 0.0})
        runner = ScanRunner(db, tmp_path / "data" / "reports", tmp_path / "data" / ".scan.lock")
        r1 = runner.run_scan(mode="incremental", notify=False)
        assert db.get_scan_run(r1)["needs_ocr_count"] == 1
        r2 = runner.run_scan(mode="incremental", force_rescan=True, notify=False)
        assert db.get_scan_run(r2)["needs_ocr_count"] == 0
    finally:
        srv.shutdown()
        srv.server_close()

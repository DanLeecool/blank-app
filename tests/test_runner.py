import io
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import docx
import openpyxl
from pypdf import PdfWriter

from bmnn_scanner.db import Database
from bmnn_scanner.runner import ScanRunner


def _make_docx(header_text: str) -> bytes:
    d = docx.Document()
    d.sections[0].header.paragraphs[0].text = header_text
    d.add_paragraph("Noi dung cong van")
    buf = io.BytesIO()
    d.save(buf)
    return buf.getvalue()


def _make_xlsx(cell_text: str) -> bytes:
    wb = openpyxl.Workbook()
    ws = wb.active
    ws["A1"] = cell_text
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def _make_blank_pdf() -> bytes:
    w = PdfWriter()
    w.add_blank_page(width=200, height=200)
    buf = io.BytesIO()
    w.write(buf)
    return buf.getvalue()


def _make_zip_with_xlsx(cell_text: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("phuluc.xlsx", _make_xlsx(cell_text))
    return buf.getvalue()


def _start_server():
    docx_bytes = _make_docx("TỐI MẬT")
    pdf_bytes = _make_blank_pdf()
    zip_bytes = _make_zip_with_xlsx("TUYỆT MẬT")
    state = {"removable_gone": False, "docx_hits": 0, "no_etag_hits": 0}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def _send(self, code: int, body: bytes, ctype: str, extra: dict | None = None):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            if extra:
                for k, v in extra.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            p = self.path
            if p == "/":
                html = """
                <html><head><title>Portal</title></head><body>
                <a href="/news/article-1">A1</a>
                <a href="/news/article-2">A2</a>
                <a href="/news/article-3">A3</a>
                <a href="/news/spa">SPA</a>
                <a href="/news/err">ERR</a>
                <a href="/news/removable">REM</a>
                <a href="/files/bundle.zip">ZIP</a>
                <a href="/files/noetag.docx">NOETAG</a>
                </body></html>
                """.encode("utf-8")
                self._send(200, html, "text/html; charset=utf-8")
            elif p == "/news/article-1":
                html = (
                    "<html><head><title>A1</title></head><body>"
                    "<p>Giới thiệu Luật Bảo vệ bí mật nhà nước năm 2018 và từ khóa mới XYZ_SPECIAL.</p>"
                    "</body></html>"
                ).encode("utf-8")
                self._send(200, html, "text/html; charset=utf-8")
            elif p == "/news/article-2":
                html = (
                    "<html><head><title>A2</title></head><body>"
                    "<p>MẬT\nSố: 12/CV</p>"
                    '<a href="/files/congvan.docx">Docx</a>'
                    "</body></html>"
                ).encode("utf-8")
                self._send(200, html, "text/html; charset=utf-8")
            elif p == "/news/article-3":
                html = (
                    "<html><head><title>A3</title></head><body>"
                    '<p>Tài liệu kèm theo</p><a href="/files/scan.pdf">Scan</a>'
                    "</body></html>"
                ).encode("utf-8")
                self._send(200, html, "text/html; charset=utf-8")
            elif p == "/news/spa":
                self._send(200, b'<html><body><div id="root"></div><script src="/a.js"></script></body></html>', "text/html")
            elif p == "/news/err":
                self._send(500, b"boom", "text/plain")
            elif p == "/news/removable":
                if state["removable_gone"]:
                    self._send(404, b"gone", "text/plain")
                else:
                    html = "<html><head><title>Rem</title></head><body><p>TUYỆT MẬT</p></body></html>".encode("utf-8")
                    self._send(200, html, "text/html; charset=utf-8")
            elif p == "/files/congvan.docx":
                state["docx_hits"] += 1
                if self.headers.get("If-None-Match") == '"cv-v1"':
                    self.send_response(304)
                    self.end_headers()
                    return
                self._send(
                    200,
                    docx_bytes,
                    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                    {"ETag": '"cv-v1"'},
                )
            elif p == "/files/noetag.docx":
                state["no_etag_hits"] += 1
                self._send(
                    200,
                    _make_docx("Bình thường"),
                    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                )
            elif p == "/files/scan.pdf":
                self._send(200, pdf_bytes, "application/pdf")
            elif p == "/files/bundle.zip":
                self._send(200, zip_bytes, "application/zip")
            else:
                self._send(404, b"not found", "text/plain")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}", state


def _setup_db(tmp_path: Path, base_url: str) -> Database:
    db = Database(tmp_path / "data" / "scanner.db")
    db.init()
    db.upsert_portal(
        {
            "name": "Local Portal",
            "base_url": base_url,
            "rate_limit_sec": 0.0,
            "incremental_max_pages": 40,
            "max_pages": 50,
            "max_depth": 2,
        }
    )
    db.upsert_keyword(
        {"rule_code": "BM-01", "label": "Mat", "pattern": "MẬT", "match_type": "exact", "severity": "high"}
    )
    db.upsert_keyword(
        {"rule_code": "BM-02", "label": "Toi mat", "pattern": "TỐI MẬT", "match_type": "exact", "severity": "high"}
    )
    db.upsert_keyword(
        {"rule_code": "BM-03", "label": "Tuyet mat", "pattern": "TUYỆT MẬT", "match_type": "exact", "severity": "high"}
    )
    db.upsert_keyword(
        {"rule_code": "BM-04", "label": "Bi mat nha nuoc", "pattern": "bí mật nhà nước", "match_type": "phrase", "severity": "medium"}
    )
    db.upsert_exclusion({"phrase": "Luật Bảo vệ bí mật nhà nước", "is_regex": False})
    return db


def test_full_incremental_dedup_removal_and_force_rescan(tmp_path: Path):
    server, base_url, state = _start_server()
    try:
        db = _setup_db(tmp_path, base_url)
        runner = ScanRunner(
            db=db,
            reports_dir=tmp_path / "data" / "reports",
            lock_path=tmp_path / "data" / ".scan.lock",
        )

        # Run 1
        r1 = runner.run_scan(mode="incremental", notify=False)
        run1 = db.get_scan_run(r1)
        assert run1["status"] == "completed"
        findings = db.list_findings()
        sources = {(f["rule_code"], f["source_type"]) for f in findings}
        assert ("BM-01", "html") in sources
        assert ("BM-02", "docx") in sources
        assert ("BM-03", "zip:xlsx") in sources
        assert ("BM-03", "html") in sources
        assert not any(f["rule_code"] == "BM-04" for f in findings)

        unparsed = db.list_unparsed_items()
        reasons = {u["reason"] for u in unparsed}
        assert "needs_ocr" in reasons
        assert "js_warning" in reasons
        assert "http_error" in reasons
        unparsed_count_r1 = len(unparsed)
        no_etag_hits_r1 = state["no_etag_hits"]

        # Mark article-2 finding as false_positive, remove /news/removable
        a2_finding = next(f for f in findings if f["url"].endswith("/news/article-2"))
        db.update_finding_triage(a2_finding["id"], "false_positive", "False positive checked")
        state["removable_gone"] = True

        # Run 2: incremental dedup + open finding 404 detection + skip unchanged no-ETag file
        r2 = runner.run_scan(mode="incremental", notify=False)
        run2 = db.get_scan_run(r2)
        assert run2["findings_new"] == 0
        assert len(db.list_unparsed_items()) == unparsed_count_r1
        assert state["no_etag_hits"] == no_etag_hits_r1

        all_f2 = db.list_findings()
        a2_after = next(f for f in all_f2 if f["id"] == a2_finding["id"])
        assert a2_after["status"] == "false_positive"
        rem_after = next(f for f in all_f2 if f["url"].endswith("/news/removable"))
        assert rem_after["status"] == "new"
        assert rem_after["removed_detected_at"] is not None

        # Run 3 & 4: new keyword requires force_rescan for unchanged article-1
        db.upsert_keyword(
            {"rule_code": "BM-05", "label": "Special", "pattern": "XYZ_SPECIAL", "match_type": "phrase", "severity": "low"}
        )
        r3 = runner.run_scan(mode="incremental", force_rescan=False, notify=False)
        assert db.get_scan_run(r3)["findings_new"] == 0

        r4 = runner.run_scan(mode="incremental", force_rescan=True, notify=False)
        assert db.get_scan_run(r4)["findings_new"] >= 1
        assert any(f["rule_code"] == "BM-05" for f in db.list_findings())
    finally:
        server.shutdown()
        server.server_close()


def test_partial_status_when_one_portal_unreachable(tmp_path: Path):
    server, base_url, _ = _start_server()
    try:
        db = _setup_db(tmp_path, base_url)
        db.upsert_portal({"name": "Dead Portal", "base_url": "http://127.0.0.1:1", "rate_limit_sec": 0.0})
        db.update_settings({"request_timeout_sec": "2"})
        runner = ScanRunner(
            db=db,
            reports_dir=tmp_path / "data" / "reports",
            lock_path=tmp_path / "data" / ".scan.lock",
        )
        run_id = runner.run_scan(mode="incremental", notify=False)
        run = db.get_scan_run(run_id)
        assert run["status"] == "partial"
        assert run["findings_new"] >= 1
    finally:
        server.shutdown()
        server.server_close()

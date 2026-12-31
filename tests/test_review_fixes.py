import io
import sqlite3
import time
import zipfile
from pathlib import Path
from unittest.mock import patch

import docx
import httpx
from pypdf import PdfWriter
from streamlit.testing.v1 import AppTest

from bmnn_scanner.config import EnvSecrets
from bmnn_scanner.crawler import canonicalize_url
from bmnn_scanner.db import Database, ScanLock
from bmnn_scanner.extractors import detect_kind, extract_content, parse_html
from bmnn_scanner.io_excel import import_keywords_excel
from bmnn_scanner.matcher import ExclusionRule, KeywordRule, match_document
from bmnn_scanner.notifier import send_notifications, send_test_notification
from bmnn_scanner.reports import export_reports
from bmnn_scanner.runner import ScanRunner


def test_1_telegram_token_redacted_and_4096_truncated():
    secret_tok = "123456:ULTRA_SECRET_BOT_TOKEN"
    captured = {}

    def fake_post(url, json=None, timeout=None):
        captured["text"] = json["text"]
        req = httpx.Request("POST", url)
        resp = httpx.Response(400, request=req, text="Bad Request")
        raise httpx.HTTPStatusError(
            f"Client error '400 Bad Request' for url '{url}'",
            request=req,
            response=resp,
        )

    long_findings = [
        {
            "portal_name": "Cong " + ("X" * 180),
            "rule_code": f"BM-{i:02d}",
            "keyword_label": "L",
            "severity": "high",
            "match_count": 3,
            "url": f"https://example.gov.vn/{'a' * 220}/{i}",
            "snippet": "NO_SNIPPET",
        }
        for i in range(20)
    ]
    settings = {
        "notify_enabled": "true",
        "notify_min_severity": "high",
        "notify_redact_keyword": "true",
        "notify_include_url": "true",
        "telegram_chat_id": "999",
    }
    secrets = EnvSecrets(telegram_bot_token=secret_tok)
    with patch("httpx.post", side_effect=fake_post):
        errs = send_notifications({"id": 1, "mode": "incremental", "started_at": "2026-12-31"}, long_findings, settings, secrets)
    assert len(errs) == 1
    assert secret_tok not in errs[0]
    assert "400" in errs[0]
    assert len(captured["text"]) <= 4096


def test_2_inplace_200_removal_sets_removed_detected_at(tmp_path: Path):
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    state = {"has_secret": True}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            return

        def do_GET(self):
            if self.path == "/":
                body = b'<html><body><a href="/p1">P1</a></body></html>'
            elif self.path == "/p1":
                text = "TUYỆT MẬT" if state["has_secret"] else "clean content now"
                body = f"<html><body><p>{text}</p></body></html>".encode("utf-8")
            else:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        db = Database(tmp_path / "data" / "scanner.db")
        db.init()
        db.upsert_portal({"name": "P", "base_url": f"http://127.0.0.1:{srv.server_address[1]}", "rate_limit_sec": 0.0})
        db.upsert_keyword({"rule_code": "BM-01", "label": "TM", "pattern": "TUYỆT MẬT", "match_type": "exact", "severity": "high"})
        runner = ScanRunner(db, tmp_path / "data" / "reports", tmp_path / "data" / ".scan.lock")

        runner.run_scan(mode="incremental", notify=False)
        assert len(db.list_findings()) == 1
        assert db.list_findings()[0]["removed_detected_at"] is None

        state["has_secret"] = False
        runner.run_scan(mode="incremental", notify=False)
        f = db.list_findings()[0]
        assert f["status"] == "new"
        assert f["removed_detected_at"] is not None
    finally:
        srv.shutdown()
        srv.server_close()


def test_3_and_4_reports_include_open_findings_and_render_zero(tmp_path: Path):
    import openpyxl

    db = Database(tmp_path / "data" / "scanner.db")
    db.init()
    pid = db.upsert_portal({"name": "P", "base_url": "https://example.gov.vn"})
    kid = db.upsert_keyword({"rule_code": "BM-01", "label": "L", "pattern": "MẬT", "match_type": "exact", "severity": "high"})
    r1 = db.create_scan_run("incremental", False, "cli", 1)
    db.record_finding(
        {
            "scan_run_id": r1, "portal_id": pid, "url": "https://example.gov.vn/open",
            "source_type": "html", "parent_page_url": "", "page_title": "Open",
            "keyword_id": kid, "rule_code": "BM-01", "severity": "high",
            "match_count": 1, "snippet": "MẬT", "content_hash": "h1",
        }
    )
    db.finish_scan_run(r1, "completed", {"pages_scanned": 1, "findings_new": 1})

    r2 = db.create_scan_run("incremental", False, "cli", 1)
    db.finish_scan_run(r2, "completed", {"pages_scanned": 0, "files_scanned": 0, "findings_new": 0, "errors_count": 0})

    xlsx, html_p = export_reports(db, r2, tmp_path / "reports", store_snippets=True)
    wb = openpyxl.load_workbook(xlsx)
    assert wb["Canh_bao"].max_row == 2
    wb.close()

    html_txt = html_p.read_text(encoding="utf-8")
    assert "<strong>Trang HTML:</strong> 0" in html_txt
    assert "<strong>Cảnh báo mới:</strong> 0" in html_txt
    assert "https://example.gov.vn/open" in html_txt


def test_5_db_connection_closes_after_use(tmp_path: Path):
    db = Database(tmp_path / "data" / "scanner.db")
    db.init()
    with db._conn() as conn:
        conn.execute("SELECT 1")
    # Connection must be closed after exiting context manager
    try:
        conn.execute("SELECT 1")
        closed = False
    except sqlite3.ProgrammingError:
        closed = True
    assert closed is True


def test_6_delete_keyword_cascades_scoped_exclusions(tmp_path: Path):
    db = Database(tmp_path / "data" / "scanner.db")
    db.init()
    k1 = db.upsert_keyword({"rule_code": "BM-1", "label": "K1", "pattern": "A", "match_type": "exact", "severity": "low"})
    k2 = db.upsert_keyword({"rule_code": "BM-2", "label": "K2", "pattern": "B", "match_type": "exact", "severity": "low"})
    db.upsert_exclusion({"phrase": "mật độ", "applies_to_keyword_id": k1})
    db.upsert_exclusion({"phrase": "mật độ", "applies_to_keyword_id": k2})
    db.delete_keyword(k1)
    db.delete_keyword(k2)
    assert db.list_exclusions() == []


def test_7_excel_import_skips_unknown_keyword_rule_code(tmp_path: Path):
    import openpyxl

    db = Database(tmp_path / "data" / "scanner.db")
    db.init()
    p = tmp_path / "kw.xlsx"
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Tu_khoa"
    ws.append(["rule_code", "label", "pattern", "match_type", "severity", "accent_sensitive", "case_sensitive", "target_scope", "enabled", "note"])
    ws_e = wb.create_sheet("Ngoai_le")
    ws_e.append(["phrase", "keyword_rule_code", "is_regex", "enabled", "note"])
    ws_e.append(["cụm thử nghiệm", "BM-MISSING", 0, 1, ""])
    wb.save(p)
    wb.close()

    stats = import_keywords_excel(db, p)
    assert stats["skipped"] == 1
    assert db.list_exclusions() == []


def test_8_corrupt_zip_deflate_returns_parse_error():
    import zlib

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("bad.txt", b"hello world " * 100)
    raw = bytearray(buf.getvalue())
    hdr_end = 30 + len("bad.txt")
    raw[hdr_end + 1] ^= 0xFF
    raw[hdr_end + 2] ^= 0xAA
    docs = extract_content(bytes(raw), "zip")
    assert len(docs) == 1
    assert docs[0].warning == "parse_error"

    class _BadStream:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self, n=-1):
            raise zlib.error("Error -3 while decompressing data: invalid block type")

    with patch.object(zipfile.ZipFile, "open", return_value=_BadStream()):
        docs2 = extract_content(buf.getvalue(), "zip")
    assert len(docs2) == 1
    assert docs2[0].warning == "parse_error"
    assert "decompressing" in docs2[0].detail.lower()


def test_9_and_10_accent_exclusion_and_exact_delimiters():
    rule_p = KeywordRule(id=1, rule_code="BM-04", label="BMNN", pattern="bí mật nhà nước", match_type="phrase", accent_sensitive=False)
    excl = ExclusionRule(id=1, phrase="Luật Bảo vệ bí mật nhà nước", applies_to_keyword_id=None, is_regex=False)
    assert match_document("Theo Luat Bao ve bi mat nha nuoc nam 2018.", "html", [rule_p], [excl]) == []

    rule_e = KeywordRule(id=2, rule_code="BM-01", label="Mat", pattern="MẬT", match_type="exact", accent_sensitive=True)
    for sample in ("\ufeffMẬT\nSo 1", "Độ mật - MẬT", "Độ mật – MẬT", "Độ mật\xa0:\xa0MẬT", "\xa0MẬT\xa0"):
        assert len(match_document(sample, "html", [rule_e], [])) == 1, f"Failed on {sample!r}"
    assert match_document("Vui lòng đổi mật khẩu ngay.", "html", [rule_e], []) == []


def test_11_docx_first_page_header_nested_table_and_soffice_profile():
    d = docx.Document()
    sec = d.sections[0]
    sec.different_first_page_header_footer = True
    sec.first_page_header.paragraphs[0].text = "FIRST PAGE: TUYỆT MẬT"
    outer = d.add_table(rows=1, cols=1)
    inner = outer.cell(0, 0).add_table(rows=1, cols=1)
    inner.cell(0, 0).text = "NESTED: TỐI MẬT"
    buf = io.BytesIO()
    d.save(buf)

    doc = extract_content(buf.getvalue(), "docx")[0]
    assert "FIRST PAGE: TUYỆT MẬT" in doc.text
    assert "NESTED: TỐI MẬT" in doc.text

    seen_cmd = []

    def fake_run(cmd, **kwargs):
        seen_cmd.extend(cmd)
        out_dir = Path(cmd[cmd.index("--outdir") + 1])
        (out_dir / "input.docx").write_bytes(buf.getvalue())
        class R:
            returncode = 0
            stderr = ""
        return R()

    with patch("shutil.which", side_effect=lambda n: "/usr/bin/soffice" if n == "soffice" else None):
        with patch("subprocess.run", side_effect=fake_run):
            extract_content(b"\xd0\xcf\x11\xe0doc", "doc")
    assert any(arg.startswith("-env:UserInstallation=file://") for arg in seen_cmd)


def test_12_scan_lock_ownership_and_windows_pid_safety(tmp_path: Path):
    lock_path = tmp_path / "data" / ".scan.lock"
    l1 = ScanLock(lock_path, stale_seconds=1)
    l1.__enter__()
    # Simulate stale lock reclaimed by l2
    time.sleep(1.1)
    content = lock_path.read_text(encoding="utf-8").splitlines()
    # Make timestamp clearly stale
    lock_path.write_text(f"{content[0]}\n{int(time.time()) - 10}\n{content[2]}\n", encoding="utf-8")
    l2 = ScanLock(lock_path, stale_seconds=1)
    l2.__enter__()
    # Exiting l1 must NOT delete l2's lockfile!
    l1.__exit__(None, None, None)
    assert lock_path.exists()
    l2.__exit__(None, None, None)
    assert not lock_path.exists()


def test_13_missing_smtp_from_and_runner_surfaces_errors(tmp_path: Path):
    errs = send_test_notification(
        {"smtp_host": "smtp.example.com", "smtp_to": "a@example.com", "smtp_from": ""},
        EnvSecrets(),
    )
    assert len(errs) == 1
    assert "smtp_from" in errs[0].lower()

    db = Database(tmp_path / "data" / "scanner.db")
    db.init()
    messages = []
    runner = ScanRunner(
        db,
        tmp_path / "data" / "reports",
        tmp_path / "data" / ".scan.lock",
        notify_fn=lambda *a: ["Telegram error: HTTP 400"],
    )
    runner.run_scan(mode="incremental", notify=True, progress_cb=lambda ev: messages.append(ev.message))
    assert any("Telegram error: HTTP 400" in m for m in messages)


def test_14_runner_marks_failed_if_export_raises(tmp_path: Path):
    db = Database(tmp_path / "data" / "scanner.db")
    db.init()

    def boom(*args):
        raise OSError("disk full")

    runner = ScanRunner(db, tmp_path / "data" / "reports", tmp_path / "data" / ".scan.lock", report_fn=boom)
    try:
        runner.run_scan(mode="incremental", notify=False)
    except OSError:
        pass
    runs = db.list_scan_runs()
    assert len(runs) == 1
    assert runs[0]["status"] == "failed"


def test_15_16_17_18_crawler_and_extractors_edge_cases():
    # #15 malformed port
    assert canonicalize_url("http://example.gov.vn:abc/x") is None

    # #16 Content-Type HTML beats .pdf URL extension
    assert detect_kind(b"<html><body>Login</body></html>", "text/html; charset=utf-8", "https://example.gov.vn/files/report.pdf", "") == "html"

    # #17 ISO-8859-1 header deferred behind UTF-8 meta/bytes
    utf8_html = '<html><head><meta charset="utf-8"></head><body>Báo cáo Tiếng Việt rất rõ ràng</body></html>'.encode("utf-8")
    parsed = parse_html(utf8_html, "https://example.gov.vn/", "text/html; charset=iso-8859-1")
    assert "Báo cáo Tiếng Việt" in parsed.doc.text

    # #18 Encrypted PDF reports encrypted detail accurately
    w = PdfWriter()
    w.add_blank_page(width=100, height=100)
    w.encrypt("secretpw")
    buf = io.BytesIO()
    w.write(buf)
    pdf_doc = extract_content(buf.getvalue(), "pdf")[0]
    assert pdf_doc.warning == "parse_error"
    assert "encrypted" in pdf_doc.detail.lower()


def test_19_app_does_not_render_attacker_title_as_markdown_image(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("BMNN_BASE_DIR", str(tmp_path))
    db = Database(tmp_path / "data" / "scanner.db")
    db.init()
    pid = db.upsert_portal({"name": "P", "base_url": "https://example.gov.vn"})
    kid = db.upsert_keyword({"rule_code": "BM-01", "label": "L", "pattern": "MẬT", "match_type": "exact", "severity": "high"})
    rid = db.create_scan_run("incremental", False, "cli", 1)
    db.record_finding(
        {
            "scan_run_id": rid, "portal_id": pid, "url": "https://example.gov.vn/1",
            "source_type": "html", "parent_page_url": "",
            "page_title": "![tracker](https://attacker.example/pixel.png)",
            "keyword_id": kid, "rule_code": "BM-01", "severity": "high",
            "match_count": 1, "snippet": "MẬT", "content_hash": "h1",
        }
    )
    app_path = Path(__file__).resolve().parent.parent / "app.py"
    at = AppTest.from_file(str(app_path), default_timeout=15).run()
    assert not at.exception
    # The raw markdown image syntax must NOT be rendered inside st.markdown
    assert not any("![tracker](" in m.value for m in at.markdown)

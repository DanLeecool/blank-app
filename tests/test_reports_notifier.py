import os
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import openpyxl

from bmnn_scanner.config import EnvSecrets
from bmnn_scanner.db import Database
from bmnn_scanner.notifier import build_alert_message, send_notifications
from bmnn_scanner.reports import export_reports, purge_old_reports


def _seed_db(tmp_path: Path) -> tuple[Database, int]:
    db = Database(tmp_path / "data" / "scanner.db")
    db.init()
    pid = db.upsert_portal({"name": "Cong Thu Nghiem", "base_url": "https://example.gov.vn"})
    k1 = db.upsert_keyword(
        {"rule_code": "BM-01", "label": "Tu khoa nhay cam", "pattern": "MẬT", "match_type": "exact", "severity": "high"}
    )
    run_id = db.create_scan_run("incremental", False, "cli", 1)
    db.record_finding(
        {
            "scan_run_id": run_id,
            "portal_id": pid,
            "url": "https://example.gov.vn/doc/1",
            "source_type": "html",
            "parent_page_url": "",
            "page_title": '=HYPERLINK("http://evil") <script>alert(1)</script>',
            "keyword_id": k1,
            "rule_code": "BM-01",
            "severity": "high",
            "match_count": 2,
            "snippet": "+cmd|'/C calc'!A0 SUPER_SECRET_EXCERPT",
            "content_hash": "h1",
        }
    )
    db.record_unparsed_item(
        {
            "portal_id": pid,
            "url": "https://example.gov.vn/scan.pdf",
            "parent_page_url": "https://example.gov.vn/",
            "source_type": "pdf",
            "reason": "needs_ocr",
            "detail": "0 chars/page",
        }
    )
    db.finish_scan_run(
        run_id,
        "completed",
        {"pages_scanned": 3, "files_scanned": 1, "findings_new": 1, "needs_ocr_count": 1, "errors_count": 0},
    )
    return db, run_id


def test_excel_and_html_reports_are_safe_and_complete(tmp_path: Path):
    db, run_id = _seed_db(tmp_path)
    reports_dir = tmp_path / "data" / "reports"
    xlsx_path, html_path = export_reports(db, run_id, reports_dir, store_snippets=True)

    assert xlsx_path.is_file()
    assert html_path.is_file()

    wb = openpyxl.load_workbook(xlsx_path)
    assert wb.sheetnames == ["Tong_quan", "Canh_bao", "Can_kiem_tra_thu_cong", "Chi_tiet_cong"]
    ws = wb["Canh_bao"]
    row_vals = [cell.value for cell in ws[2]]
    assert any(isinstance(v, str) and v.startswith("'+cmd|") for v in row_vals)
    wb.close()

    html_content = html_path.read_text(encoding="utf-8")
    assert "<script src=" not in html_content.lower()
    assert "<link rel=" not in html_content.lower()
    assert "<script>alert(1)</script>" not in html_content
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_content
    assert "SUPER_SECRET_EXCERPT" in html_content

    # store_snippets=False omits snippet text from HTML & Excel
    xlsx2, html2 = export_reports(db, run_id, reports_dir, store_snippets=False)
    assert "SUPER_SECRET_EXCERPT" not in html2.read_text(encoding="utf-8")
    wb2 = openpyxl.load_workbook(xlsx2)
    flat = " ".join(str(c.value or "") for c in wb2["Canh_bao"][2])
    assert "SUPER_SECRET_EXCERPT" not in flat
    wb2.close()


def test_purge_old_reports(tmp_path: Path):
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir(parents=True)
    old_file = reports_dir / "scan_20250101_000000.xlsx"
    new_file = reports_dir / "scan_20261231_000000.html"
    old_file.write_text("old", encoding="utf-8")
    new_file.write_text("new", encoding="utf-8")
    old_ts = time.time() - (100 * 86400)
    os.utime(old_file, (old_ts, old_ts))

    assert purge_old_reports(reports_dir, retention_days=0) == 0
    assert old_file.exists()
    deleted = purge_old_reports(reports_dir, retention_days=90)
    assert deleted == 1
    assert not old_file.exists()
    assert new_file.exists()


def test_notifier_metadata_rules_cap_and_error_isolation():
    run = {"id": 1, "started_at": "2026-12-31T10:00:00+00:00", "mode": "incremental"}
    findings = [
        {
            "portal_name": f"Cong {i}",
            "rule_code": f"BM-{i:02d}",
            "keyword_label": f"SECRET_KW_{i}",
            "severity": "high" if i < 22 else "low",
            "match_count": 2,
            "url": f"https://example.gov.vn/doc/{i}",
            "snippet": "SUPER_SECRET_EXCERPT",
        }
        for i in range(25)
    ]

    # Default 4a: include URL, redact keyword label, NEVER snippet, cap at 20 lines
    settings = {
        "notify_enabled": "true",
        "notify_min_severity": "high",
        "notify_redact_keyword": "true",
        "notify_include_url": "true",
        "smtp_host": "smtp.example.com",
        "smtp_port": "587",
        "smtp_use_tls": "true",
        "smtp_from": "a@example.com",
        "smtp_to": "b@example.com",
        "telegram_chat_id": "12345",
    }
    msg = build_alert_message(run, findings, settings)
    assert "SUPER_SECRET_EXCERPT" not in msg
    assert "SECRET_KW_0" not in msg
    assert "BM-00" in msg
    assert "https://example.gov.vn/doc/0" in msg
    assert "https://example.gov.vn/doc/20" not in msg
    assert "https://example.gov.vn/doc/22" not in msg
    assert "+2" in msg or "còn 2" in msg

    # Toggle URL off, keyword label on
    msg_no_url = build_alert_message(
        run,
        findings[:1],
        {**settings, "notify_include_url": "false", "notify_redact_keyword": "false"},
    )
    assert "https://example.gov.vn/doc/0" not in msg_no_url
    assert "SECRET_KW_0" in msg_no_url
    assert "SUPER_SECRET_EXCERPT" not in msg_no_url

    # Disabled does nothing
    assert send_notifications(run, findings, {**settings, "notify_enabled": "false"}, EnvSecrets()) == []

    # Failing SMTP & Telegram return errors cleanly without raising
    secrets = EnvSecrets(smtp_password="pw", telegram_bot_token="tok")
    with patch("smtplib.SMTP", side_effect=OSError("smtp down")):
        with patch("httpx.post", side_effect=RuntimeError("tg down")):
            errs = send_notifications(run, findings[:1], settings, secrets)
    assert len(errs) == 2

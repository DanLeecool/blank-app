import sqlite3
from pathlib import Path

import openpyxl
from streamlit.testing.v1 import AppTest

from bmnn_scanner.db import Database
from bmnn_scanner.reports import export_matrix_excel
from bmnn_scanner.runner import ScanRunner


def test_db_migration_adds_note_and_scan_run_portals(tmp_path: Path):
    db_path = tmp_path / "data" / "scanner.db"
    db_path.parent.mkdir(parents=True)
    # Simulate legacy schema without portals.note and without scan_run_portals
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE portals (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                base_url TEXT NOT NULL UNIQUE,
                enabled INTEGER NOT NULL DEFAULT 1,
                scan_mode_default TEXT NOT NULL DEFAULT 'incremental',
                incremental_max_pages INTEGER NOT NULL DEFAULT 40,
                max_depth INTEGER NOT NULL DEFAULT 2,
                max_pages INTEGER NOT NULL DEFAULT 100,
                rate_limit_sec REAL NOT NULL DEFAULT 1.0,
                verify_tls INTEGER NOT NULL DEFAULT 1,
                allowed_asset_domains TEXT NOT NULL DEFAULT '[]',
                seed_paths TEXT NOT NULL DEFAULT '[]',
                last_scanned_at TEXT,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            "INSERT INTO portals (name, base_url, created_at) VALUES ('Old', 'https://old.gov.vn', '2026-01-01')"
        )
    db = Database(db_path)
    db.init()
    db.update_portal_note(1, "Cần kiểm tra lại")
    assert db.get_portal(1)["note"] == "Cần kiểm tra lại"

    rid = db.create_scan_run("incremental", False, "cli", 1)
    db.record_scan_run_portal(
        rid,
        1,
        {"status": "alert", "pages_scanned": 5, "files_scanned": 1, "findings_new": 2, "errors_count": 0, "needs_ocr_count": 1},
    )
    rows = db.list_scan_run_portals(rid)
    assert len(rows) == 1
    assert rows[0]["status"] == "alert"
    assert rows[0]["needs_ocr_count"] == 1


def test_build_portal_run_matrix_historical_and_tracked(tmp_path: Path):
    db = Database(tmp_path / "data" / "scanner.db")
    db.init()
    p1 = db.upsert_portal({"name": "Xã A", "base_url": "https://a.hungyen.gov.vn", "note": "Cấp xã"})
    assert db.get_portal(p1)["note"] == "Cấp xã"
    p2 = db.upsert_portal({"name": "Xã B", "base_url": "https://b.hungyen.gov.vn"})
    k_high = db.upsert_keyword({"rule_code": "BM-11", "label": "Combo", "pattern": "x", "match_type": "phrase", "severity": "high"})
    k_med = db.upsert_keyword({"rule_code": "BM-08", "label": "CD", "pattern": "y", "match_type": "phrase", "severity": "medium"})

    # Historical full run (#1) without scan_run_portals
    r1 = db.create_scan_run("incremental", False, "cli", 2)
    db.record_finding(
        {
            "scan_run_id": r1, "portal_id": p1, "url": "https://a.hungyen.gov.vn/1",
            "source_type": "html", "parent_page_url": "", "page_title": "T",
            "keyword_id": k_high, "rule_code": "BM-11", "severity": "high",
            "match_count": 1, "snippet": "s", "content_hash": "h1",
        }
    )
    db.finish_scan_run(r1, "completed", {"pages_scanned": 10, "findings_new": 1})

    # Historical subset run (#2) touching only p2 -> p1 should show "—"
    r2 = db.create_scan_run("incremental", False, "cli", 1)
    db.record_finding(
        {
            "scan_run_id": r2, "portal_id": p2, "url": "https://b.hungyen.gov.vn/1",
            "source_type": "html", "parent_page_url": "", "page_title": "T2",
            "keyword_id": k_med, "rule_code": "BM-08", "severity": "medium",
            "match_count": 1, "snippet": "s2", "content_hash": "h2",
        }
    )
    db.finish_scan_run(r2, "completed", {"pages_scanned": 5, "findings_new": 1})

    # Tracked run (#3) with scan_run_portals
    r3 = db.create_scan_run("incremental", False, "cli", 2)
    db.record_scan_run_portal(r3, p1, {"status": "ok", "pages_scanned": 5, "files_scanned": 0, "findings_new": 0, "errors_count": 0, "needs_ocr_count": 0})
    db.record_scan_run_portal(r3, p2, {"status": "error", "pages_scanned": 4, "files_scanned": 0, "findings_new": 0, "errors_count": 3, "needs_ocr_count": 0})
    db.finish_scan_run(r3, "completed", {"pages_scanned": 9, "errors_count": 3})

    runs, rows = db.build_portal_run_matrix(max_runs=10)
    assert [r["id"] for r in runs] == [r3, r2, r1]
    row_a = next(r for r in rows if r["portal_id"] == p1)
    row_b = next(r for r in rows if r["portal_id"] == p2)
    assert row_a["open_high"] == 1
    assert "Cao" in row_a["runs"][r1]
    assert row_a["runs"][r2] == "—"
    assert "Sạch" in row_a["runs"][r3]
    assert "TB" in row_b["runs"][r2]
    assert "3 lỗi" in row_b["runs"][r3]


def test_export_matrix_excel_format_and_formula_safety(tmp_path: Path):
    db = Database(tmp_path / "data" / "scanner.db")
    db.init()
    pid = db.upsert_portal({"name": "=HYPERLINK(\"http://evil\")", "base_url": "https://a.hungyen.gov.vn"})
    db.update_portal_note(pid, "+note_formula")
    r1 = db.create_scan_run("incremental", False, "cli", 1)
    db.record_scan_run_portal(r1, pid, {"status": "ok", "pages_scanned": 2, "files_scanned": 0, "findings_new": 0, "errors_count": 0, "needs_ocr_count": 0})
    db.finish_scan_run(r1, "completed", {"pages_scanned": 2})

    out = export_matrix_excel(db, tmp_path / "matrix.xlsx")
    assert out.is_file()
    wb = openpyxl.load_workbook(out)
    assert "Ma_tran_ra_soat" in wb.sheetnames
    ws = wb["Ma_tran_ra_soat"]
    assert ws.freeze_panes == "D2"
    assert ws.auto_filter.ref is not None
    # Formula cells neutralized
    row2 = [c.value for c in ws[2]]
    assert any(isinstance(v, str) and v.startswith("'=HYPERLINK") for v in row2)
    assert any(isinstance(v, str) and v.startswith("'+note_formula") for v in row2)
    wb.close()


def test_runner_records_scan_run_portals(tmp_path: Path):
    db = Database(tmp_path / "data" / "scanner.db")
    db.init()
    pid = db.upsert_portal({"name": "Dead", "base_url": "http://127.0.0.1:1", "rate_limit_sec": 0.0})
    db.update_settings({"request_timeout_sec": "1"})
    runner = ScanRunner(db, tmp_path / "data" / "reports", tmp_path / "data" / ".scan.lock")
    rid = runner.run_scan(mode="incremental", notify=False)
    tracked = db.list_scan_run_portals(rid)
    assert len(tracked) == 1
    assert tracked[0]["portal_id"] == pid
    assert tracked[0]["status"] == "failed"


def test_app_google_sheets_tabs_render(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("BMNN_BASE_DIR", str(tmp_path))
    app_path = Path(__file__).resolve().parent.parent / "app.py"
    at = AppTest.from_file(str(app_path), default_timeout=15).run()
    assert not at.exception
    labels = [t.label for t in at.tabs]
    assert any("Ma trận" in lbl for lbl in labels)
    assert any("Cảnh báo" in lbl for lbl in labels)

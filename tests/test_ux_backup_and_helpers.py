"""Tests for backup/restore, bulk DB helpers, filtered Excel export, Windows detection, new exclusions, and upgraded UI."""

from __future__ import annotations

import io
import os
import sqlite3
import zipfile
from pathlib import Path
from unittest.mock import patch

import openpyxl
import pytest
from streamlit.testing.v1 import AppTest

from bmnn_scanner.backup import create_backup_zip_bytes, restore_database_from_bytes
from bmnn_scanner.db import Database
from bmnn_scanner.extractors.ocr import find_ocr_binaries
from bmnn_scanner.extractors.office import find_doc_converter
from bmnn_scanner.matcher import ExclusionRule, KeywordRule, match_document
from bmnn_scanner.reports import export_findings_excel
from bmnn_scanner.rule_pack import seed_bmnn_rule_pack


def _seed_sample_db(db_path: Path) -> tuple[Database, int, int]:
    db = Database(db_path)
    db.init()
    seed_bmnn_rule_pack(db)
    pid = db.upsert_portal(
        {
            "name": "Cổng UBND xã Mẫu",
            "base_url": "https://example.gov.vn",
            "enabled": True,
            "note": "Xã / Phường",
        }
    )
    rid = db.create_scan_run("incremental", False, "ui", 1)
    kw = db.get_keyword_by_code("BM-01")
    assert kw is not None
    db.record_finding(
        {
            "scan_run_id": rid,
            "portal_id": pid,
            "url": "https://example.gov.vn/van-ban/1.pdf",
            "source_type": "pdf",
            "parent_page_url": "https://example.gov.vn/van-ban",
            "page_title": "Văn bản mẫu",
            "keyword_id": int(kw["id"]),
            "rule_code": "BM-01",
            "severity": "high",
            "match_count": 2,
            "snippet": "=SUM(1,2) TUYỆT MẬT",
            "content_hash": "hash-1",
        }
    )
    db.record_finding(
        {
            "scan_run_id": rid,
            "portal_id": pid,
            "url": "https://example.gov.vn/tin-tuc/2.html",
            "source_type": "html",
            "parent_page_url": "https://example.gov.vn",
            "page_title": "Tin mẫu",
            "keyword_id": int(kw["id"]),
            "rule_code": "BM-08",
            "severity": "medium",
            "match_count": 1,
            "snippet": "cao điểm mẫu",
            "content_hash": "hash-2",
        }
    )
    db.record_unparsed_item(
        {
            "portal_id": pid,
            "url": "https://example.gov.vn/files/scan.pdf",
            "parent_page_url": "https://example.gov.vn/van-ban",
            "source_type": "pdf",
            "reason": "needs_ocr",
            "detail": "PDF scan chưa OCR",
        }
    )
    db.upsert_seen_url(
        {
            "portal_id": pid,
            "url": "https://example.gov.vn/tin-tuc/2.html",
            "url_type": "html",
            "content_hash": "abc",
            "last_status": 200,
        }
    )
    db.finish_scan_run(rid, "completed", {"pages_scanned": 5, "files_scanned": 2, "findings_new": 2})
    return db, pid, rid


def test_backup_zip_and_restore_roundtrip_and_safety_bak(tmp_path: Path):
    src_db, _, _ = _seed_sample_db(tmp_path / "src" / "scanner.db")
    zip_bytes = create_backup_zip_bytes(src_db)
    assert zip_bytes[:4] == b"PK\x03\x04"

    # Prepare destination with an existing DB and stale WAL/SHM sidecars
    dst_path = tmp_path / "dst" / "scanner.db"
    dst_db = Database(dst_path)
    dst_db.init()
    dst_db.upsert_portal({"name": "Old Portal", "base_url": "https://old.example.gov.vn"})
    wal = dst_path.with_name("scanner.db-wal")
    shm = dst_path.with_name("scanner.db-shm")
    wal.write_bytes(b"stale-wal")
    shm.write_bytes(b"stale-shm")

    counts = restore_database_from_bytes(
        dst_path, zip_bytes, "bmnn_backup.zip", tmp_path / "dst" / ".scan.lock"
    )
    assert counts["portals"] == 1
    assert counts["findings"] == 2
    assert counts["seen_urls"] == 1
    assert counts["unparsed_items"] == 1
    assert not wal.exists()
    assert not shm.exists()
    assert list((tmp_path / "dst").glob("scanner.db.bak_*"))

    restored_portals = Database(dst_path).list_portals()
    assert restored_portals[0]["name"] == "Cổng UBND xã Mẫu"


def test_restore_accepts_raw_db_and_migrates_legacy_schema(tmp_path: Path):
    legacy = tmp_path / "legacy.db"
    conn = sqlite3.connect(str(legacy))
    conn.executescript(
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
            note TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        );
        CREATE TABLE keywords (id INTEGER PRIMARY KEY, rule_code TEXT UNIQUE, label TEXT, pattern TEXT);
        CREATE TABLE findings (id INTEGER PRIMARY KEY, portal_id INTEGER, url TEXT);
        CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT);
        INSERT INTO portals (name, base_url, created_at) VALUES ('Legacy', 'https://legacy.example.gov.vn', '2026-01-01T00:00:00Z');
        """
    )
    conn.commit()
    conn.close()

    dst_path = tmp_path / "target" / "scanner.db"
    counts = restore_database_from_bytes(
        dst_path, legacy.read_bytes(), "legacy.db", tmp_path / "target" / ".scan.lock"
    )
    assert counts["portals"] == 1
    assert counts["seen_urls"] == 0
    assert Database(dst_path).get_db_info()["integrity"] == "ok"


def test_restore_rejects_invalid_and_zip_slip_payloads(tmp_path: Path):
    dst = tmp_path / "scanner.db"
    lock = tmp_path / ".scan.lock"

    with pytest.raises(ValueError):
        restore_database_from_bytes(dst, b"", "empty.zip", lock)

    with pytest.raises(ValueError):
        restore_database_from_bytes(dst, b"not a sqlite database at all" * 10, "bad.db", lock)

    # Zip Slip entry
    slip_buf = io.BytesIO()
    with zipfile.ZipFile(slip_buf, "w") as zf:
        zf.writestr("../evil.db", b"SQLite format 3\x00" + b"\x00" * 120)
    with pytest.raises(ValueError):
        restore_database_from_bytes(dst, slip_buf.getvalue(), "slip.zip", lock)

    # Valid SQLite missing required tables
    incomplete = tmp_path / "incomplete.db"
    conn = sqlite3.connect(str(incomplete))
    conn.execute("CREATE TABLE other_table (id INTEGER PRIMARY KEY)")
    conn.commit()
    conn.close()
    with pytest.raises(ValueError, match="thiếu bảng bắt buộc"):
        restore_database_from_bytes(dst, incomplete.read_bytes(), "incomplete.db", lock)


def test_db_bulk_toggles_info_and_vacuum(tmp_path: Path):
    db, _, _ = _seed_sample_db(tmp_path / "scanner.db")
    findings = db.list_findings()
    fids = [int(f["id"]) for f in findings]
    assert len(fids) == 2

    # Bulk update with note
    assert db.update_findings_triage_bulk(fids, "investigating", "Đang kiểm tra chung") == 2
    assert all(f["status"] == "investigating" and f["reviewer_note"] == "Đang kiểm tra chung" for f in db.list_findings())

    # Bulk update preserving existing note when reviewer_note is None
    assert db.update_findings_triage_bulk(fids, "false_positive", None) == 2
    assert all(f["status"] == "false_positive" and f["reviewer_note"] == "Đang kiểm tra chung" for f in db.list_findings())
    assert db.update_findings_triage_bulk([], "new") == 0
    with pytest.raises(ValueError):
        db.update_findings_triage_bulk(fids, "invalid_status")

    # Bulk unparsed update
    unparsed = db.list_unparsed_items()
    uids = [int(u["id"]) for u in unparsed]
    assert db.update_unparsed_status_bulk(uids, "checked", "Đã xem") == 1
    assert db.list_unparsed_items()[0]["status"] == "checked"
    assert db.list_unparsed_items()[0]["reviewer_note"] == "Đã xem"
    assert db.update_unparsed_status_bulk(uids, "ignored", None) == 1
    assert db.list_unparsed_items()[0]["reviewer_note"] == "Đã xem"
    with pytest.raises(ValueError):
        db.update_unparsed_status_bulk(uids, "bad")

    # Enable/disable keyword & exclusion helpers
    kw = db.list_keywords()[0]
    db.set_keyword_enabled(int(kw["id"]), False)
    assert not db.get_keyword_by_code(kw["rule_code"])["enabled"]
    db.set_keyword_enabled(int(kw["id"]), True)
    assert db.get_keyword_by_code(kw["rule_code"])["enabled"]

    ex = db.list_exclusions()[0]
    db.set_exclusion_enabled(int(ex["id"]), False)
    assert not next(x for x in db.list_exclusions() if x["id"] == ex["id"])["enabled"]

    info = db.get_db_info()
    assert info["integrity"] == "ok"
    assert info["size_bytes"] > 0
    assert info["counts"]["portals"] == 1
    assert info["counts"]["findings"] == 2
    assert info["counts"]["seen_urls"] == 1
    assert db.vacuum_db() > 0
    assert db.get_db_info()["integrity"] == "ok"


def test_export_findings_excel_formula_safe_and_hyperlinks(tmp_path: Path):
    db, _, _ = _seed_sample_db(tmp_path / "scanner.db")
    findings = db.list_findings()
    out = tmp_path / "filtered.xlsx"
    export_findings_excel(findings, out, store_snippets=True)

    wb = openpyxl.load_workbook(out)
    ws = wb["Canh_bao_loc"]
    assert ws.max_row == 3
    high_row = next(r for r in range(2, 4) if ws.cell(row=r, column=2).value == "Cao")
    assert ws.cell(row=high_row, column=10).hyperlink.target == "https://example.gov.vn/van-ban/1.pdf"
    assert ws.cell(row=high_row, column=13).value.startswith("'=SUM(1,2)")
    wb.close()

    out_nosnip = tmp_path / "filtered_nosnip.xlsx"
    export_findings_excel(findings, out_nosnip, store_snippets=False)
    wb2 = openpyxl.load_workbook(out_nosnip)
    ws2 = wb2["Canh_bao_loc"]
    assert ws2.cell(row=2, column=13).value in ("", None)
    wb2.close()


def test_new_civilian_campaign_exclusions_keep_real_signals(tmp_path: Path):
    db = Database(tmp_path / "scanner.db")
    db.init()
    seed_bmnn_rule_pack(db)
    kw_rules = [
        KeywordRule(
            id=int(k["id"]), rule_code=k["rule_code"], label=k["label"], pattern=k["pattern"],
            match_type=k["match_type"], severity=k["severity"], accent_sensitive=k["accent_sensitive"],
            case_sensitive=k["case_sensitive"], target_scope=k["target_scope"], enabled=k["enabled"],
        )
        for k in db.list_keywords(enabled_only=True)
    ]
    ex_rules = [
        ExclusionRule(
            id=int(e["id"]), phrase=e["phrase"], applies_to_keyword_id=e["applies_to_keyword_id"],
            is_regex=e["is_regex"], enabled=e["enabled"],
        )
        for e in db.list_exclusions(enabled_only=True)
    ]

    benign_samples = [
        "Hưởng ứng tháng cao điểm vì người nghèo năm 2026 trên địa bàn xã.",
        "Kế hoạch cao điểm tổng vệ sinh môi trường đón Xuân mới.",
        "Kế hoạch cao điểm khám sức khỏe định kỳ cho người cao tuổi.",
        "Kế hoạch cao điểm tuyên truyền, hướng dẫn người dân cài đặt ứng dụng dịch vụ công.",
        "Mở đợt cao điểm thu nhận, kích hoạt tài khoản định danh điện tử mức 2.",
        "Kế hoạch cao điểm 100 ngày xử lý các điểm nghẽn về chuyển đổi số.",
    ]
    for txt in benign_samples:
        hits = match_document(txt, "html", kw_rules, ex_rules)
        codes = {h.rule_code for h in hits}
        assert "BM-08" not in codes, f"False positive BM-08 on: {txt}"
        assert "BM-11" not in codes, f"False positive BM-11 on: {txt}"

    real_samples = [
        ("Kế hoạch cao điểm tấn công trấn áp tội phạm bảo đảm ANTT.", {"BM-08", "BM-09", "BM-11"}),
        ("Triển khai kế hoạch tác chiến phòng thủ khu vực năm 2026.", {"BM-10"}),
    ]
    for txt, expected_any in real_samples:
        hits = match_document(txt, "html", kw_rules, ex_rules)
        codes = {h.rule_code for h in hits}
        assert codes & expected_any, f"Missed expected rule {expected_any} on: {txt}"


def test_windows_binary_detection_fallbacks_and_empty_localappdata(monkeypatch):
    monkeypatch.setattr(os, "name", "nt")
    monkeypatch.setenv("LOCALAPPDATA", "")

    checked_paths: list[str] = []

    def fake_is_file(self: Path) -> bool:
        s = str(self)
        checked_paths.append(s)
        return s in {
            r"C:\Program Files\Tesseract-OCR\tesseract.exe",
            r"C:\Program Files\LibreOffice\program\soffice.exe",
        }

    with (
        patch("bmnn_scanner.extractors.ocr._vendor_roots", return_value=[]),
        patch("bmnn_scanner.extractors.ocr.shutil.which", return_value=None),
        patch("bmnn_scanner.extractors.office.shutil.which", return_value=None),
        patch.object(Path, "is_file", fake_is_file),
        patch.object(Path, "is_dir", return_value=False),
    ):
        tess, pdftoppm = find_ocr_binaries()
        soffice, antiword = find_doc_converter()

    assert tess == r"C:\Program Files\Tesseract-OCR\tesseract.exe"
    assert pdftoppm is None
    assert soffice == r"C:\Program Files\LibreOffice\program\soffice.exe"
    assert antiword is None
    # Empty LOCALAPPDATA must never probe CWD "."
    assert not any(p.startswith("Programs") for p in checked_paths)


def test_app_onboarding_and_populated_workflows(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("BMNN_BASE_DIR", str(tmp_path))
    app_path = Path(__file__).resolve().parent.parent / "app.py"

    # Empty DB shows onboarding cleanly with 0 exceptions
    at = AppTest.from_file(str(app_path), default_timeout=20)
    at.run()
    assert not at.exception
    assert any(b.key == "ob_seed_btn" for b in at.button)

    # Populate DB and verify presets, backup button, and Tầng 4 quick tester
    _seed_sample_db(tmp_path / "data" / "scanner.db")
    at2 = AppTest.from_file(str(app_path), default_timeout=20)
    at2.run()
    assert not at2.exception

    # Click preset chip "Chỉ tệp PDF/DOCX"
    preset_files = next(b for b in at2.button if b.key == "fs_preset_files")
    preset_files.click().run()
    assert not at2.exception

    # Click create backup ZIP button
    bak_btn = next(b for b in at2.button if b.key == "bak_create_btn")
    bak_btn.click().run()
    assert not at2.exception
    assert at2.session_state["backup_zip_bytes"][:4] == b"PK\x03\x04"

    # Quick tester with Tầng 4 public-context text
    ta = next(t for t in at2.text_area if t.key == "quick_test_text")
    ta.set_value("Kế hoạch tuyên truyền phổ biến Luật Bảo vệ bí mật nhà nước\nTUYỆT MẬT")
    next(b for b in at2.button if b.key == "quick_test_btn").click().run()
    assert not at2.exception
    assert any("Tầng 4" in info.value for info in at2.info)

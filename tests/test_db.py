import os
import sqlite3
import time
from pathlib import Path

import pytest

from bmnn_scanner.db import (
    DEFAULT_SETTINGS,
    Database,
    ScanAlreadyRunningError,
    ScanLock,
)


def _make_db(tmp_path: Path) -> Database:
    db = Database(tmp_path / "data" / "scanner.db")
    db.init()
    return db


def test_init_creates_all_tables_and_default_settings(tmp_path: Path):
    db = _make_db(tmp_path)
    with sqlite3.connect(db.db_path) as conn:
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
    expected = {
        "portals",
        "keywords",
        "exclusions",
        "scan_runs",
        "seen_urls",
        "findings",
        "unparsed_items",
        "settings",
    }
    assert expected.issubset(tables)

    settings = db.get_settings()
    assert settings["max_concurrent_portals"] == "4"
    assert settings["request_timeout_sec"] == "20"
    assert settings["max_file_mb"] == "25"
    assert settings["max_zip_uncompressed_mb"] == "50"
    assert settings["max_zip_files"] == "30"
    assert settings["store_snippets"] == "true"
    assert settings["report_retention_days"] == "90"
    assert settings["notify_enabled"] == "false"
    assert settings["notify_min_severity"] == "high"
    assert settings["notify_redact_keyword"] == "true"
    assert settings["notify_include_url"] == "true"
    assert settings == DEFAULT_SETTINGS


def test_update_settings_rejects_secret_keys(tmp_path: Path):
    db = _make_db(tmp_path)
    for key in ("SMTP_PASSWORD", "TELEGRAM_BOT_TOKEN", "smtp_password", "telegram_bot_token"):
        with pytest.raises(ValueError):
            db.update_settings({key: "super-secret"})


def test_upsert_preserves_ids_and_finding_triage(tmp_path: Path):
    db = _make_db(tmp_path)
    p1 = db.upsert_portal({"name": "Cong A", "base_url": "https://Example.GOV.VN/"})
    p2 = db.upsert_portal({"name": "Cong A Updated", "base_url": "https://example.gov.vn"})
    assert p1 == p2
    portal = db.get_portal(p1)
    assert portal is not None
    assert portal["name"] == "Cong A Updated"
    assert portal["base_url"] == "https://example.gov.vn"
    assert portal["incremental_max_pages"] == 40
    assert portal["rate_limit_sec"] == 1.0

    p3 = db.upsert_portal({"name": "Cong HTTPS", "base_url": "https://sub.example.gov.vn"})
    p4 = db.upsert_portal({"name": "Cong HTTPS 2", "base_url": "https://SUB.example.gov.vn/"})
    assert p3 == p4

    k1 = db.upsert_keyword(
        {
            "rule_code": "BM-01",
            "label": "Mat",
            "pattern": "MẬT",
            "match_type": "exact",
            "severity": "high",
        }
    )
    run_id = db.create_scan_run("incremental", False, "cli", 1)
    inserted = db.record_finding(
        {
            "scan_run_id": run_id,
            "portal_id": p3,
            "url": "https://example.gov.vn/doc1",
            "source_type": "html",
            "parent_page_url": "",
            "page_title": "Test",
            "keyword_id": k1,
            "rule_code": "BM-01",
            "severity": "high",
            "match_count": 1,
            "snippet": "MẬT",
            "content_hash": "hash-v1",
        }
    )
    assert inserted is True
    fid = db.list_findings()[0]["id"]
    db.update_finding_triage(fid, "false_positive", "Da kiem tra")

    k2 = db.upsert_keyword(
        {
            "rule_code": "BM-01",
            "label": "Mat Updated",
            "pattern": "MẬT",
            "match_type": "exact",
            "severity": "high",
        }
    )
    assert k2 == k1
    findings = db.list_findings()
    assert findings[0]["status"] == "false_positive"
    assert findings[0]["reviewer_note"] == "Da kiem tra"


def test_finding_dedup_and_content_hash_change(tmp_path: Path):
    db = _make_db(tmp_path)
    pid = db.upsert_portal({"name": "P", "base_url": "https://example.gov.vn"})
    kid = db.upsert_keyword(
        {"rule_code": "BM-01", "label": "L", "pattern": "MẬT", "match_type": "exact", "severity": "high"}
    )
    run_id = db.create_scan_run("incremental", False, "cli", 1)
    base = {
        "scan_run_id": run_id,
        "portal_id": pid,
        "url": "https://example.gov.vn/a",
        "source_type": "html",
        "parent_page_url": "",
        "page_title": "A",
        "keyword_id": kid,
        "rule_code": "BM-01",
        "severity": "high",
        "match_count": 1,
        "snippet": "ctx",
        "content_hash": "h1",
    }
    assert db.record_finding(base) is True
    fid = db.list_findings()[0]["id"]
    db.update_finding_triage(fid, "resolved", "Da go")
    assert db.record_finding(base) is False
    changed = {**base, "content_hash": "h2"}
    assert db.record_finding(changed) is True
    assert len(db.list_findings()) == 2


def test_unparsed_items_dedup_preserves_checked_status(tmp_path: Path):
    db = _make_db(tmp_path)
    pid = db.upsert_portal({"name": "P", "base_url": "https://example.gov.vn"})
    item = {
        "portal_id": pid,
        "url": "https://example.gov.vn/scan.pdf",
        "parent_page_url": "https://example.gov.vn/",
        "source_type": "pdf",
        "reason": "needs_ocr",
        "detail": "0 chars/page",
    }
    assert db.record_unparsed_item(item) is True
    iid = db.list_unparsed_items()[0]["id"]
    db.update_unparsed_status(iid, "checked", "Da ra soat tay")
    assert db.record_unparsed_item({**item, "detail": "still 0 chars"}) is False
    rows = db.list_unparsed_items()
    assert len(rows) == 1
    assert rows[0]["status"] == "checked"
    assert rows[0]["reviewer_note"] == "Da ra soat tay"
    assert rows[0]["detail"] == "still 0 chars"


def test_scan_lock_blocks_live_pid_and_recovers_dead_and_stale(tmp_path: Path):
    lock_path = tmp_path / "data" / ".scan.lock"
    with ScanLock(lock_path):
        with pytest.raises(ScanAlreadyRunningError):
            with ScanLock(lock_path):
                pass

    # Dead PID recovery
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    lock_path.write_text(f"999999\n{int(time.time())}\n", encoding="utf-8")
    with ScanLock(lock_path):
        assert lock_path.exists()
        assert lock_path.read_text(encoding="utf-8").splitlines()[0] == str(os.getpid())

    # Stale timestamp recovery even if PID matches current live process
    lock_path.write_text(f"{os.getpid()}\n{int(time.time()) - 10000}\n", encoding="utf-8")
    with ScanLock(lock_path, stale_seconds=60):
        assert lock_path.exists()
    assert not lock_path.exists()

"""SQLite persistence layer, natural-key upserts, settings store, and scan lock."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import sqlite3
import tempfile
import threading
import time
import unicodedata
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

DEFAULT_SETTINGS: dict[str, str] = {
    "request_timeout_sec": "20",
    "max_file_mb": "25",
    "max_concurrent_portals": "4",
    "max_zip_uncompressed_mb": "50",
    "max_zip_files": "30",
    "store_snippets": "true",
    "report_retention_days": "90",
    "notify_enabled": "false",
    "notify_min_severity": "high",
    "notify_redact_keyword": "true",
    "notify_include_url": "true",
    "smtp_host": "",
    "smtp_port": "587",
    "smtp_use_tls": "true",
    "smtp_from": "",
    "smtp_to": "",
    "telegram_chat_id": "",
    "enable_js_render_fallback": "false",
    "enable_ocr_fallback": "false",
    "ocr_lang": "vie",
    "ocr_max_pages": "6",
    "downgrade_public_context": "true",
    "skip_scanned_mode": "strict",
    "enable_cross_portal_blob_cache": "true",
}

_FORBIDDEN_SETTING_KEYS = {
    "smtp_password",
    "telegram_bot_token",
    "password",
    "bot_token",
}

VALID_FINDING_STATUSES = {"new", "investigating", "false_positive", "resolved"}
VALID_UNPARSED_STATUSES = {"new", "checked", "ignored"}
VALID_SKIP_SCANNED_MODES = {"strict", "etag_check", "off"}
_MAX_BLOB_TEXT_CHARS = 500_000


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def normalize_base_url(raw_url: str) -> str:
    """Normalize portal base URL preserving scheme, lowercasing host, trimming trailing slash."""
    cleaned = raw_url.strip()
    if not cleaned:
        raise ValueError("base_url must not be empty")
    if "://" not in cleaned:
        cleaned = f"https://{cleaned}"
    parts = urlsplit(cleaned)
    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ValueError(f"Unsupported URL scheme: {scheme}")
    host = (parts.hostname or "").lower()
    if not host:
        raise ValueError(f"Invalid base_url: {raw_url}")
    port = parts.port
    default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    netloc = host if (port is None or default_port) else f"{host}:{port}"
    path = parts.path.rstrip("/")
    return urlunsplit((scheme, netloc, path, "", ""))


def _normalize_phrase(phrase: str) -> str:
    return " ".join(unicodedata.normalize("NFC", phrase).strip().lower().split())


def _is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        import ctypes

        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        ERROR_ACCESS_DENIED = 5
        STILL_ACTIVE = 259
        handle = ctypes.windll.kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return ctypes.GetLastError() == ERROR_ACCESS_DENIED
        try:
            exit_code = ctypes.c_ulong(0)
            if not ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return True
            return exit_code.value == STILL_ACTIVE
        finally:
            ctypes.windll.kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


class ScanAlreadyRunningError(RuntimeError):
    """Raised when another active process holds the scan lockfile."""


class ScanLock:
    """Cross-platform atomic advisory lockfile with nonce ownership and stale/dead-PID recovery."""

    def __init__(self, lock_path: Path, stale_seconds: int = 14400) -> None:
        self.lock_path = Path(lock_path)
        self.stale_seconds = stale_seconds
        self._nonce = uuid.uuid4().hex
        self._acquired = False

    def __enter__(self) -> ScanLock:
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        payload = f"{os.getpid()}\n{int(time.time())}\n{self._nonce}\n"
        for _ in range(3):
            tmp_path: Path | None = None
            try:
                fd, tmp_name = tempfile.mkstemp(dir=str(self.lock_path.parent), prefix=".locktmp_")
                tmp_path = Path(tmp_name)
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    handle.write(payload)
                    handle.flush()
                    os.fsync(handle.fileno())
                try:
                    os.link(tmp_path, self.lock_path)
                    self._acquired = True
                    return self
                except FileExistsError:
                    if self._try_reclaim_stale():
                        continue
                    raise ScanAlreadyRunningError(f"Scan lock already held: {self.lock_path}")
            finally:
                if tmp_path is not None:
                    tmp_path.unlink(missing_ok=True)
        raise ScanAlreadyRunningError(f"Could not acquire scan lock: {self.lock_path}")

    def _try_reclaim_stale(self) -> bool:
        try:
            content = self.lock_path.read_text(encoding="utf-8").splitlines()
            pid = int(content[0].strip()) if len(content) >= 1 else -1
            started = int(content[1].strip()) if len(content) >= 2 else 0
        except (OSError, ValueError):
            return False

        now = int(time.time())
        is_stale = (now - started) > self.stale_seconds
        if is_stale or not _is_pid_alive(pid):
            try:
                self.lock_path.unlink(missing_ok=True)
                return True
            except OSError:
                return False
        return False

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._acquired:
            try:
                content = self.lock_path.read_text(encoding="utf-8").splitlines()
                owner_nonce = content[2].strip() if len(content) >= 3 else ""
                if owner_nonce == self._nonce:
                    self.lock_path.unlink(missing_ok=True)
            except OSError:
                pass
            self._acquired = False


class Database:
    """Thread-safe SQLite store for scanner configuration, crawl state, and triage."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self._lock = threading.RLock()

    @contextlib.contextmanager
    def _conn(self):
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=30.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init(self) -> None:
        with self._lock, self._conn() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS portals (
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

                CREATE TABLE IF NOT EXISTS keywords (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    rule_code TEXT NOT NULL UNIQUE,
                    label TEXT NOT NULL,
                    pattern TEXT NOT NULL,
                    match_type TEXT NOT NULL DEFAULT 'phrase',
                    severity TEXT NOT NULL DEFAULT 'medium',
                    accent_sensitive INTEGER NOT NULL DEFAULT 1,
                    case_sensitive INTEGER NOT NULL DEFAULT 0,
                    target_scope TEXT NOT NULL DEFAULT 'all',
                    enabled INTEGER NOT NULL DEFAULT 1,
                    note TEXT NOT NULL DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS exclusions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    phrase TEXT NOT NULL,
                    normalized_phrase TEXT NOT NULL,
                    applies_to_keyword_id INTEGER REFERENCES keywords(id) ON DELETE CASCADE,
                    is_regex INTEGER NOT NULL DEFAULT 0,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    note TEXT NOT NULL DEFAULT ''
                );
                CREATE UNIQUE INDEX IF NOT EXISTS idx_exclusions_natural
                    ON exclusions(normalized_phrase, COALESCE(applies_to_keyword_id, -1));

                CREATE TABLE IF NOT EXISTS scan_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    started_at TEXT NOT NULL,
                    finished_at TEXT,
                    mode TEXT NOT NULL,
                    force_rescan INTEGER NOT NULL DEFAULT 0,
                    triggered_by TEXT NOT NULL,
                    status TEXT NOT NULL,
                    portals_total INTEGER NOT NULL DEFAULT 0,
                    pages_scanned INTEGER NOT NULL DEFAULT 0,
                    files_scanned INTEGER NOT NULL DEFAULT 0,
                    pages_skipped INTEGER NOT NULL DEFAULT 0,
                    files_skipped INTEGER NOT NULL DEFAULT 0,
                    findings_new INTEGER NOT NULL DEFAULT 0,
                    findings_removed_suspected INTEGER NOT NULL DEFAULT 0,
                    needs_ocr_count INTEGER NOT NULL DEFAULT 0,
                    errors_count INTEGER NOT NULL DEFAULT 0,
                    report_xlsx_path TEXT,
                    report_html_path TEXT
                );

                CREATE TABLE IF NOT EXISTS seen_urls (
                    portal_id INTEGER NOT NULL REFERENCES portals(id) ON DELETE CASCADE,
                    url TEXT NOT NULL,
                    url_type TEXT NOT NULL,
                    etag TEXT NOT NULL DEFAULT '',
                    last_modified TEXT NOT NULL DEFAULT '',
                    content_hash TEXT NOT NULL DEFAULT '',
                    raw_sha256 TEXT NOT NULL DEFAULT '',
                    ocr_applied INTEGER NOT NULL DEFAULT 0,
                    is_hub INTEGER NOT NULL DEFAULT 0,
                    rules_fingerprint TEXT NOT NULL DEFAULT '',
                    first_seen_at TEXT NOT NULL,
                    last_checked_at TEXT NOT NULL,
                    last_status INTEGER NOT NULL DEFAULT 0,
                    error_message TEXT NOT NULL DEFAULT '',
                    PRIMARY KEY (portal_id, url)
                );

                CREATE TABLE IF NOT EXISTS scanned_blobs (
                    raw_sha256 TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    ocr_applied INTEGER NOT NULL DEFAULT 0,
                    extracted_text TEXT NOT NULL DEFAULT '',
                    warning TEXT NOT NULL DEFAULT '',
                    detail TEXT NOT NULL DEFAULT '',
                    first_seen_at TEXT NOT NULL,
                    last_used_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_run_id INTEGER REFERENCES scan_runs(id) ON DELETE SET NULL,
                    portal_id INTEGER NOT NULL REFERENCES portals(id) ON DELETE CASCADE,
                    url TEXT NOT NULL,
                    source_type TEXT NOT NULL,
                    parent_page_url TEXT NOT NULL DEFAULT '',
                    page_title TEXT NOT NULL DEFAULT '',
                    keyword_id INTEGER NOT NULL REFERENCES keywords(id) ON DELETE CASCADE,
                    rule_code TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    match_count INTEGER NOT NULL DEFAULT 1,
                    snippet TEXT NOT NULL DEFAULT '',
                    content_hash TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'new',
                    removed_detected_at TEXT,
                    reviewer_note TEXT NOT NULL DEFAULT '',
                    detected_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE (portal_id, url, keyword_id, content_hash)
                );

                CREATE TABLE IF NOT EXISTS unparsed_items (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    portal_id INTEGER NOT NULL REFERENCES portals(id) ON DELETE CASCADE,
                    url TEXT NOT NULL,
                    parent_page_url TEXT NOT NULL DEFAULT '',
                    source_type TEXT NOT NULL DEFAULT 'unknown',
                    reason TEXT NOT NULL,
                    detail TEXT NOT NULL DEFAULT '',
                    first_seen_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'new',
                    reviewer_note TEXT NOT NULL DEFAULT '',
                    UNIQUE (portal_id, url, reason)
                );

                CREATE TABLE IF NOT EXISTS scan_run_portals (
                    scan_run_id INTEGER NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
                    portal_id INTEGER NOT NULL REFERENCES portals(id) ON DELETE CASCADE,
                    status TEXT NOT NULL DEFAULT 'ok',
                    pages_scanned INTEGER NOT NULL DEFAULT 0,
                    files_scanned INTEGER NOT NULL DEFAULT 0,
                    pages_skipped INTEGER NOT NULL DEFAULT 0,
                    files_skipped INTEGER NOT NULL DEFAULT 0,
                    findings_new INTEGER NOT NULL DEFAULT 0,
                    errors_count INTEGER NOT NULL DEFAULT 0,
                    needs_ocr_count INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (scan_run_id, portal_id)
                );

                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                """
            )

            def _ensure_col(table: str, col: str, ddl: str) -> None:
                cols = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}
                if col not in cols:
                    conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")

            _ensure_col("portals", "note", "TEXT NOT NULL DEFAULT ''")
            _ensure_col("seen_urls", "raw_sha256", "TEXT NOT NULL DEFAULT ''")
            _ensure_col("seen_urls", "ocr_applied", "INTEGER NOT NULL DEFAULT 0")
            _ensure_col("seen_urls", "is_hub", "INTEGER NOT NULL DEFAULT 0")
            _ensure_col("seen_urls", "rules_fingerprint", "TEXT NOT NULL DEFAULT ''")
            _ensure_col("scan_runs", "pages_skipped", "INTEGER NOT NULL DEFAULT 0")
            _ensure_col("scan_runs", "files_skipped", "INTEGER NOT NULL DEFAULT 0")
            _ensure_col("scan_run_portals", "pages_skipped", "INTEGER NOT NULL DEFAULT 0")
            _ensure_col("scan_run_portals", "files_skipped", "INTEGER NOT NULL DEFAULT 0")

            for key, value in DEFAULT_SETTINGS.items():
                conn.execute(
                    "INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)",
                    (key, value),
                )

    def get_settings(self) -> dict[str, str]:
        with self._lock, self._conn() as conn:
            rows = conn.execute("SELECT key, value FROM settings").fetchall()
            merged = dict(DEFAULT_SETTINGS)
            for row in rows:
                merged[row["key"]] = row["value"]
            return merged

    def update_settings(self, updates: dict[str, Any]) -> None:
        for key in updates:
            if key.lower() in _FORBIDDEN_SETTING_KEYS or "password" in key.lower() or "token" in key.lower():
                raise ValueError(f"Secret setting '{key}' must be stored in .env/environment, not SQLite")
        with self._lock, self._conn() as conn:
            for key, value in updates.items():
                conn.execute(
                    """
                    INSERT INTO settings (key, value) VALUES (?, ?)
                    ON CONFLICT(key) DO UPDATE SET value = excluded.value
                    """,
                    (key, str(value)),
                )

    @staticmethod
    def _json_list(val: Any) -> str:
        if isinstance(val, str):
            try:
                parsed = json.loads(val)
                if isinstance(parsed, list):
                    return json.dumps([str(x).strip() for x in parsed if str(x).strip()], ensure_ascii=False)
            except json.JSONDecodeError:
                items = [x.strip() for x in val.replace("\n", ",").split(",") if x.strip()]
                return json.dumps(items, ensure_ascii=False)
        if isinstance(val, (list, tuple)):
            return json.dumps([str(x).strip() for x in val if str(x).strip()], ensure_ascii=False)
        return "[]"

    @staticmethod
    def _decode_portal(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["enabled"] = bool(d["enabled"])
        d["verify_tls"] = bool(d["verify_tls"])
        d["allowed_asset_domains"] = json.loads(d["allowed_asset_domains"] or "[]")
        d["seed_paths"] = json.loads(d["seed_paths"] or "[]")
        d["note"] = d.get("note") or ""
        return d

    def upsert_portal(self, data: dict[str, Any]) -> int:
        base_url = normalize_base_url(str(data["base_url"]))
        now = utc_now_iso()
        with self._lock, self._conn() as conn:
            existing = conn.execute("SELECT * FROM portals WHERE base_url = ?", (base_url,)).fetchone()
            if existing:
                conn.execute(
                    """
                    UPDATE portals SET
                        name = ?,
                        enabled = ?,
                        scan_mode_default = ?,
                        incremental_max_pages = ?,
                        max_depth = ?,
                        max_pages = ?,
                        rate_limit_sec = ?,
                        verify_tls = ?,
                        allowed_asset_domains = ?,
                        seed_paths = ?,
                        note = ?
                    WHERE id = ?
                    """,
                    (
                        str(data.get("name", existing["name"])).strip(),
                        int(bool(data.get("enabled", existing["enabled"]))),
                        str(data.get("scan_mode_default", existing["scan_mode_default"])),
                        int(data.get("incremental_max_pages", existing["incremental_max_pages"])),
                        int(data.get("max_depth", existing["max_depth"])),
                        int(data.get("max_pages", existing["max_pages"])),
                        float(data.get("rate_limit_sec", existing["rate_limit_sec"])),
                        int(bool(data.get("verify_tls", existing["verify_tls"]))),
                        self._json_list(data.get("allowed_asset_domains", existing["allowed_asset_domains"])),
                        self._json_list(data.get("seed_paths", existing["seed_paths"])),
                        str(data.get("note", existing["note"] if "note" in existing.keys() else "")),
                        existing["id"],
                    ),
                )
                return int(existing["id"])
            cur = conn.execute(
                """
                INSERT INTO portals (
                    name, base_url, enabled, scan_mode_default,
                    incremental_max_pages, max_depth, max_pages, rate_limit_sec,
                    verify_tls, allowed_asset_domains, seed_paths, note, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(data.get("name") or base_url).strip(),
                    base_url,
                    int(bool(data.get("enabled", True))),
                    str(data.get("scan_mode_default", "incremental")),
                    int(data.get("incremental_max_pages", 40)),
                    int(data.get("max_depth", 2)),
                    int(data.get("max_pages", 100)),
                    float(data.get("rate_limit_sec", 1.0)),
                    int(bool(data.get("verify_tls", True))),
                    self._json_list(data.get("allowed_asset_domains", [])),
                    self._json_list(data.get("seed_paths", [])),
                    str(data.get("note", "")),
                    now,
                ),
            )
            return int(cur.lastrowid)

    def list_portals(self, enabled_only: bool = False) -> list[dict[str, Any]]:
        query = "SELECT * FROM portals"
        if enabled_only:
            query += " WHERE enabled = 1"
        query += " ORDER BY id ASC"
        with self._lock, self._conn() as conn:
            return [self._decode_portal(r) for r in conn.execute(query).fetchall()]

    def get_portal(self, portal_id: int) -> dict[str, Any] | None:
        with self._lock, self._conn() as conn:
            row = conn.execute("SELECT * FROM portals WHERE id = ?", (portal_id,)).fetchone()
            return self._decode_portal(row) if row else None

    def delete_portal(self, portal_id: int) -> None:
        with self._lock, self._conn() as conn:
            conn.execute("DELETE FROM portals WHERE id = ?", (portal_id,))

    def mark_portal_scanned(self, portal_id: int, ts: str) -> None:
        with self._lock, self._conn() as conn:
            conn.execute("UPDATE portals SET last_scanned_at = ? WHERE id = ?", (ts, portal_id))

    @staticmethod
    def _decode_keyword(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["accent_sensitive"] = bool(d["accent_sensitive"])
        d["case_sensitive"] = bool(d["case_sensitive"])
        d["enabled"] = bool(d["enabled"])
        return d

    def upsert_keyword(self, data: dict[str, Any]) -> int:
        rule_code = str(data["rule_code"]).strip()
        if not rule_code:
            raise ValueError("rule_code must not be empty")
        match_type = str(data.get("match_type", "phrase")).strip().lower()
        if match_type not in {"exact", "phrase", "regex"}:
            raise ValueError(f"Invalid match_type: {match_type}")
        severity = str(data.get("severity", "medium")).strip().lower()
        if severity not in {"high", "medium", "low"}:
            raise ValueError(f"Invalid severity: {severity}")
        target_scope = str(data.get("target_scope", "all")).strip().lower()
        if target_scope not in {"all", "html", "attachment"}:
            raise ValueError(f"Invalid target_scope: {target_scope}")

        with self._lock, self._conn() as conn:
            existing = conn.execute("SELECT * FROM keywords WHERE rule_code = ?", (rule_code,)).fetchone()
            if existing:
                conn.execute(
                    """
                    UPDATE keywords SET
                        label = ?, pattern = ?, match_type = ?, severity = ?,
                        accent_sensitive = ?, case_sensitive = ?, target_scope = ?,
                        enabled = ?, note = ?
                    WHERE id = ?
                    """,
                    (
                        str(data.get("label", existing["label"])).strip(),
                        str(data.get("pattern", existing["pattern"])),
                        match_type,
                        severity,
                        int(bool(data.get("accent_sensitive", existing["accent_sensitive"]))),
                        int(bool(data.get("case_sensitive", existing["case_sensitive"]))),
                        target_scope,
                        int(bool(data.get("enabled", existing["enabled"]))),
                        str(data.get("note", existing["note"])),
                        existing["id"],
                    ),
                )
                return int(existing["id"])
            cur = conn.execute(
                """
                INSERT INTO keywords (
                    rule_code, label, pattern, match_type, severity,
                    accent_sensitive, case_sensitive, target_scope, enabled, note
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rule_code,
                    str(data.get("label") or rule_code).strip(),
                    str(data["pattern"]),
                    match_type,
                    severity,
                    int(bool(data.get("accent_sensitive", True))),
                    int(bool(data.get("case_sensitive", False))),
                    target_scope,
                    int(bool(data.get("enabled", True))),
                    str(data.get("note", "")),
                ),
            )
            return int(cur.lastrowid)

    def list_keywords(self, enabled_only: bool = False) -> list[dict[str, Any]]:
        query = "SELECT * FROM keywords"
        if enabled_only:
            query += " WHERE enabled = 1"
        query += " ORDER BY id ASC"
        with self._lock, self._conn() as conn:
            return [self._decode_keyword(r) for r in conn.execute(query).fetchall()]

    def get_keyword_by_code(self, rule_code: str) -> dict[str, Any] | None:
        with self._lock, self._conn() as conn:
            row = conn.execute("SELECT * FROM keywords WHERE rule_code = ?", (rule_code.strip(),)).fetchone()
            return self._decode_keyword(row) if row else None

    def delete_keyword(self, keyword_id: int) -> None:
        with self._lock, self._conn() as conn:
            conn.execute("DELETE FROM keywords WHERE id = ?", (keyword_id,))

    def set_keyword_enabled(self, keyword_id: int, enabled: bool) -> None:
        with self._lock, self._conn() as conn:
            conn.execute(
                "UPDATE keywords SET enabled = ? WHERE id = ?",
                (int(bool(enabled)), int(keyword_id)),
            )

    @staticmethod
    def _decode_exclusion(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["is_regex"] = bool(d["is_regex"])
        d["enabled"] = bool(d["enabled"])
        return d

    def upsert_exclusion(self, data: dict[str, Any]) -> int:
        phrase = str(data["phrase"]).strip()
        if not phrase:
            raise ValueError("exclusion phrase must not be empty")
        norm = _normalize_phrase(phrase)
        keyword_id = data.get("applies_to_keyword_id")
        if keyword_id in ("", None):
            keyword_id = None
        else:
            keyword_id = int(keyword_id)

        with self._lock, self._conn() as conn:
            existing = conn.execute(
                """
                SELECT * FROM exclusions
                WHERE normalized_phrase = ? AND COALESCE(applies_to_keyword_id, -1) = ?
                """,
                (norm, keyword_id if keyword_id is not None else -1),
            ).fetchone()
            if existing:
                conn.execute(
                    """
                    UPDATE exclusions SET phrase = ?, is_regex = ?, enabled = ?, note = ?
                    WHERE id = ?
                    """,
                    (
                        phrase,
                        int(bool(data.get("is_regex", existing["is_regex"]))),
                        int(bool(data.get("enabled", existing["enabled"]))),
                        str(data.get("note", existing["note"])),
                        existing["id"],
                    ),
                )
                return int(existing["id"])
            cur = conn.execute(
                """
                INSERT INTO exclusions (
                    phrase, normalized_phrase, applies_to_keyword_id, is_regex, enabled, note
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    phrase,
                    norm,
                    keyword_id,
                    int(bool(data.get("is_regex", False))),
                    int(bool(data.get("enabled", True))),
                    str(data.get("note", "")),
                ),
            )
            return int(cur.lastrowid)

    def list_exclusions(self, enabled_only: bool = False) -> list[dict[str, Any]]:
        query = (
            "SELECT e.*, k.rule_code AS keyword_rule_code "
            "FROM exclusions e LEFT JOIN keywords k ON e.applies_to_keyword_id = k.id"
        )
        if enabled_only:
            query += " WHERE e.enabled = 1"
        query += " ORDER BY e.id ASC"
        with self._lock, self._conn() as conn:
            return [self._decode_exclusion(r) for r in conn.execute(query).fetchall()]

    def delete_exclusion(self, exclusion_id: int) -> None:
        with self._lock, self._conn() as conn:
            conn.execute("DELETE FROM exclusions WHERE id = ?", (exclusion_id,))

    def set_exclusion_enabled(self, exclusion_id: int, enabled: bool) -> None:
        with self._lock, self._conn() as conn:
            conn.execute(
                "UPDATE exclusions SET enabled = ? WHERE id = ?",
                (int(bool(enabled)), int(exclusion_id)),
            )

    def create_scan_run(self, mode: str, force_rescan: bool, triggered_by: str, portals_total: int) -> int:
        with self._lock, self._conn() as conn:
            cur = conn.execute(
                """
                INSERT INTO scan_runs (started_at, mode, force_rescan, triggered_by, status, portals_total)
                VALUES (?, ?, ?, ?, 'running', ?)
                """,
                (utc_now_iso(), mode, int(bool(force_rescan)), triggered_by, portals_total),
            )
            return int(cur.lastrowid)

    def finish_scan_run(self, run_id: int, status: str, stats: dict[str, Any]) -> None:
        with self._lock, self._conn() as conn:
            conn.execute(
                """
                UPDATE scan_runs SET
                    finished_at = ?,
                    status = ?,
                    pages_scanned = ?,
                    files_scanned = ?,
                    pages_skipped = ?,
                    files_skipped = ?,
                    findings_new = ?,
                    findings_removed_suspected = ?,
                    needs_ocr_count = ?,
                    errors_count = ?,
                    report_xlsx_path = ?,
                    report_html_path = ?
                WHERE id = ?
                """,
                (
                    utc_now_iso(),
                    status,
                    int(stats.get("pages_scanned", 0)),
                    int(stats.get("files_scanned", 0)),
                    int(stats.get("pages_skipped", 0)),
                    int(stats.get("files_skipped", 0)),
                    int(stats.get("findings_new", 0)),
                    int(stats.get("findings_removed_suspected", 0)),
                    int(stats.get("needs_ocr_count", 0)),
                    int(stats.get("errors_count", 0)),
                    stats.get("report_xlsx_path"),
                    stats.get("report_html_path"),
                    run_id,
                ),
            )

    def update_scan_run_reports(self, run_id: int, xlsx_path: str | None, html_path: str | None) -> None:
        with self._lock, self._conn() as conn:
            conn.execute(
                "UPDATE scan_runs SET report_xlsx_path = ?, report_html_path = ? WHERE id = ?",
                (xlsx_path, html_path, run_id),
            )

    def list_scan_runs(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock, self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM scan_runs ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    def get_scan_run(self, run_id: int) -> dict[str, Any] | None:
        with self._lock, self._conn() as conn:
            row = conn.execute("SELECT * FROM scan_runs WHERE id = ?", (run_id,)).fetchone()
            return dict(row) if row else None

    def get_seen_url(self, portal_id: int, url: str) -> dict[str, Any] | None:
        with self._lock, self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM seen_urls WHERE portal_id = ? AND url = ?",
                (portal_id, url),
            ).fetchone()
            return dict(row) if row else None

    def upsert_seen_url(self, data: dict[str, Any]) -> None:
        now = utc_now_iso()
        with self._lock, self._conn() as conn:
            conn.execute(
                """
                INSERT INTO seen_urls (
                    portal_id, url, url_type, etag, last_modified, content_hash,
                    raw_sha256, ocr_applied, is_hub, rules_fingerprint,
                    first_seen_at, last_checked_at, last_status, error_message
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(portal_id, url) DO UPDATE SET
                    url_type = excluded.url_type,
                    etag = excluded.etag,
                    last_modified = excluded.last_modified,
                    content_hash = excluded.content_hash,
                    raw_sha256 = excluded.raw_sha256,
                    ocr_applied = excluded.ocr_applied,
                    is_hub = excluded.is_hub,
                    rules_fingerprint = excluded.rules_fingerprint,
                    last_checked_at = excluded.last_checked_at,
                    last_status = excluded.last_status,
                    error_message = excluded.error_message
                """,
                (
                    int(data["portal_id"]),
                    str(data["url"]),
                    str(data.get("url_type", "html")),
                    str(data.get("etag", "")),
                    str(data.get("last_modified", "")),
                    str(data.get("content_hash", "")),
                    str(data.get("raw_sha256", "")),
                    int(bool(data.get("ocr_applied", False))),
                    int(bool(data.get("is_hub", False))),
                    str(data.get("rules_fingerprint", "")),
                    now,
                    now,
                    int(data.get("last_status", 0)),
                    str(data.get("error_message", "")),
                ),
            )

    def touch_seen_url(
        self,
        portal_id: int,
        url: str,
        etag: str = "",
        last_modified: str = "",
    ) -> None:
        """Update last_checked_at (and optional non-empty validators) without overwriting hashes."""
        now = utc_now_iso()
        with self._lock, self._conn() as conn:
            conn.execute(
                """
                UPDATE seen_urls
                SET last_checked_at = ?,
                    etag = CASE WHEN ? != '' THEN ? ELSE etag END,
                    last_modified = CASE WHEN ? != '' THEN ? ELSE last_modified END
                WHERE portal_id = ? AND url = ?
                """,
                (now, etag, etag, last_modified, last_modified, int(portal_id), str(url)),
            )

    def compute_rules_fingerprint(self) -> str:
        """Return a deterministic 16-hex-char fingerprint of all enabled keywords and exclusions."""
        with self._lock, self._conn() as conn:
            kws = conn.execute(
                """
                SELECT id, rule_code, pattern, match_type, severity,
                       accent_sensitive, case_sensitive, target_scope
                FROM keywords
                WHERE enabled = 1
                ORDER BY rule_code ASC, id ASC
                """
            ).fetchall()
            exs = conn.execute(
                """
                SELECT normalized_phrase, applies_to_keyword_id, is_regex
                FROM exclusions
                WHERE enabled = 1
                ORDER BY normalized_phrase ASC, COALESCE(applies_to_keyword_id, -1) ASC
                """
            ).fetchall()
        payload = json.dumps(
            {
                "k": [tuple(r) for r in kws],
                "e": [tuple(r) for r in exs],
            },
            ensure_ascii=False,
            separators=(",", ":"),
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]

    def get_latest_seen_rules_fingerprint(self) -> str:
        with self._lock, self._conn() as conn:
            row = conn.execute(
                """
                SELECT rules_fingerprint FROM seen_urls
                WHERE rules_fingerprint != ''
                ORDER BY last_checked_at DESC
                LIMIT 1
                """
            ).fetchone()
            return str(row["rules_fingerprint"]) if row else ""

    def get_scanned_blob(self, raw_sha256: str) -> dict[str, Any] | None:
        if not raw_sha256:
            return None
        with self._lock, self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM scanned_blobs WHERE raw_sha256 = ?",
                (str(raw_sha256),),
            ).fetchone()
            if row is None:
                return None
            conn.execute(
                "UPDATE scanned_blobs SET last_used_at = ? WHERE raw_sha256 = ?",
                (utc_now_iso(), str(raw_sha256)),
            )
            return dict(row)

    def upsert_scanned_blob(self, data: dict[str, Any]) -> None:
        raw_sha256 = str(data.get("raw_sha256") or "").strip()
        if not raw_sha256:
            return
        text = str(data.get("extracted_text") or "")
        if len(text) > _MAX_BLOB_TEXT_CHARS:
            text = text[:_MAX_BLOB_TEXT_CHARS]
        now = utc_now_iso()
        with self._lock, self._conn() as conn:
            conn.execute(
                """
                INSERT INTO scanned_blobs (
                    raw_sha256, kind, ocr_applied, extracted_text, warning, detail,
                    first_seen_at, last_used_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(raw_sha256) DO UPDATE SET
                    kind = excluded.kind,
                    ocr_applied = MAX(scanned_blobs.ocr_applied, excluded.ocr_applied),
                    extracted_text = CASE
                        WHEN excluded.extracted_text != '' THEN excluded.extracted_text
                        ELSE scanned_blobs.extracted_text
                    END,
                    warning = excluded.warning,
                    detail = excluded.detail,
                    last_used_at = excluded.last_used_at
                """,
                (
                    raw_sha256,
                    str(data.get("kind", "unknown")),
                    int(bool(data.get("ocr_applied", False))),
                    text,
                    str(data.get("warning", "")),
                    str(data.get("detail", "")),
                    now,
                    now,
                ),
            )

    def get_seen_url_stats(self, portal_id: int | None = None) -> dict[str, int]:
        with self._lock, self._conn() as conn:
            if portal_id is not None:
                rows = conn.execute(
                    """
                    SELECT url_type, is_hub, COUNT(*) AS cnt
                    FROM seen_urls
                    WHERE portal_id = ?
                    GROUP BY url_type, is_hub
                    """,
                    (int(portal_id),),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT url_type, is_hub, COUNT(*) AS cnt
                    FROM seen_urls
                    GROUP BY url_type, is_hub
                    """
                ).fetchall()
            blobs_cnt = int(conn.execute("SELECT COUNT(*) AS cnt FROM scanned_blobs").fetchone()["cnt"])

        html_leaf = 0
        html_hub = 0
        files = 0
        total = 0
        for r in rows:
            cnt = int(r["cnt"])
            total += cnt
            if r["url_type"] == "file":
                files += cnt
            elif int(r["is_hub"] or 0):
                html_hub += cnt
            else:
                html_leaf += cnt
        return {
            "total": total,
            "html_leaf": html_leaf,
            "html_hub": html_hub,
            "files": files,
            "blobs": blobs_cnt,
        }

    def clear_seen_history(self, portal_id: int | None = None, files_only: bool = False) -> int:
        """Clear seen_urls (and scanned_blobs on global clear) without deleting portals, rules, or findings."""
        clauses: list[str] = []
        params: list[Any] = []
        if portal_id is not None:
            clauses.append("portal_id = ?")
            params.append(int(portal_id))
        if files_only:
            clauses.append("url_type = 'file'")
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock, self._conn() as conn:
            cur = conn.execute(f"DELETE FROM seen_urls {where}", params)
            deleted = int(cur.rowcount)
            if portal_id is None:
                conn.execute("DELETE FROM scanned_blobs")
            return deleted

    def record_finding(self, data: dict[str, Any]) -> bool:
        now = utc_now_iso()
        portal_id = int(data["portal_id"])
        url = str(data["url"])
        keyword_id = int(data["keyword_id"])
        content_hash = str(data["content_hash"])
        with self._lock, self._conn() as conn:
            open_row = conn.execute(
                """
                SELECT id, content_hash FROM findings
                WHERE portal_id = ? AND url = ? AND keyword_id = ?
                  AND status IN ('new', 'investigating')
                ORDER BY id DESC LIMIT 1
                """,
                (portal_id, url, keyword_id),
            ).fetchone()
            if open_row is not None:
                open_id = int(open_row["id"])
                clash = conn.execute(
                    """
                    SELECT id FROM findings
                    WHERE portal_id = ? AND url = ? AND keyword_id = ? AND content_hash = ? AND id != ?
                    LIMIT 1
                    """,
                    (portal_id, url, keyword_id, content_hash, open_id),
                ).fetchone()
                new_hash = str(open_row["content_hash"]) if clash is not None else content_hash
                conn.execute(
                    """
                    UPDATE findings SET
                        source_type = ?,
                        parent_page_url = ?,
                        page_title = ?,
                        rule_code = ?,
                        severity = ?,
                        match_count = ?,
                        snippet = ?,
                        content_hash = ?,
                        removed_detected_at = NULL,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        str(data["source_type"]),
                        str(data.get("parent_page_url", "")),
                        str(data.get("page_title", "")),
                        str(data["rule_code"]),
                        str(data["severity"]),
                        int(data.get("match_count", 1)),
                        str(data.get("snippet", "")),
                        new_hash,
                        now,
                        open_id,
                    ),
                )
                return False

            cur = conn.execute(
                """
                INSERT OR IGNORE INTO findings (
                    scan_run_id, portal_id, url, source_type, parent_page_url,
                    page_title, keyword_id, rule_code, severity, match_count,
                    snippet, content_hash, status, detected_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'new', ?, ?)
                """,
                (
                    data.get("scan_run_id"),
                    portal_id,
                    url,
                    str(data["source_type"]),
                    str(data.get("parent_page_url", "")),
                    str(data.get("page_title", "")),
                    keyword_id,
                    str(data["rule_code"]),
                    str(data["severity"]),
                    int(data.get("match_count", 1)),
                    str(data.get("snippet", "")),
                    content_hash,
                    now,
                    now,
                ),
            )
            return cur.rowcount == 1

    def deduplicate_open_findings(self) -> int:
        """Merge duplicate open findings sharing (portal_id, url, keyword_id), preserving notes/triage."""
        removed = 0
        with self._lock, self._conn() as conn:
            groups = conn.execute(
                """
                SELECT portal_id, url, keyword_id
                FROM findings
                WHERE status IN ('new', 'investigating')
                GROUP BY portal_id, url, keyword_id
                HAVING COUNT(*) > 1
                """
            ).fetchall()
            for g in groups:
                rows = conn.execute(
                    """
                    SELECT * FROM findings
                    WHERE portal_id = ? AND url = ? AND keyword_id = ?
                      AND status IN ('new', 'investigating')
                    ORDER BY id DESC
                    """,
                    (g["portal_id"], g["url"], g["keyword_id"]),
                ).fetchall()
                keep = dict(rows[0])
                extras = [dict(r) for r in rows[1:]]
                best_status = (
                    "investigating"
                    if any(r["status"] == "investigating" for r in [keep, *extras])
                    else keep["status"]
                )
                merged_notes = " | ".join(
                    dict.fromkeys(
                        str(r.get("reviewer_note") or "").strip()
                        for r in [keep, *extras]
                        if str(r.get("reviewer_note") or "").strip()
                    )
                )
                conn.execute(
                    "UPDATE findings SET status = ?, reviewer_note = ?, updated_at = ? WHERE id = ?",
                    (best_status, merged_notes, utc_now_iso(), keep["id"]),
                )
                for ex in extras:
                    conn.execute("DELETE FROM findings WHERE id = ?", (ex["id"],))
                    removed += 1
        return removed

    def list_findings(self, filters: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        filters = filters or {}
        clauses: list[str] = []
        params: list[Any] = []
        if filters.get("status"):
            clauses.append("f.status = ?")
            params.append(filters["status"])
        if filters.get("severity"):
            clauses.append("f.severity = ?")
            params.append(filters["severity"])
        if filters.get("portal_id"):
            clauses.append("f.portal_id = ?")
            params.append(int(filters["portal_id"]))
        if filters.get("scan_run_id"):
            clauses.append("f.scan_run_id = ?")
            params.append(int(filters["scan_run_id"]))
        if filters.get("removed_only"):
            clauses.append("f.removed_detected_at IS NOT NULL")

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT f.*, p.name AS portal_name, k.label AS keyword_label
            FROM findings f
            JOIN portals p ON f.portal_id = p.id
            LEFT JOIN keywords k ON f.keyword_id = k.id
            {where}
            ORDER BY
                CASE f.severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END,
                f.id DESC
        """
        with self._lock, self._conn() as conn:
            return [dict(r) for r in conn.execute(sql, params).fetchall()]

    def list_open_findings_for_portal(self, portal_id: int) -> list[dict[str, Any]]:
        with self._lock, self._conn() as conn:
            rows = conn.execute(
                """
                SELECT * FROM findings
                WHERE portal_id = ? AND status IN ('new', 'investigating')
                ORDER BY id ASC
                """,
                (portal_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def list_open_finding_urls(self, portal_id: int) -> set[str]:
        """Return URLs with open findings not yet marked removed for fast skip checks."""
        with self._lock, self._conn() as conn:
            rows = conn.execute(
                """
                SELECT DISTINCT url FROM findings
                WHERE portal_id = ?
                  AND status IN ('new', 'investigating')
                  AND removed_detected_at IS NULL
                """,
                (int(portal_id),),
            ).fetchall()
            return {str(r["url"]) for r in rows}

    def update_finding_triage(self, finding_id: int, status: str, reviewer_note: str) -> None:
        if status not in VALID_FINDING_STATUSES:
            raise ValueError(f"Invalid finding status: {status}")
        with self._lock, self._conn() as conn:
            conn.execute(
                "UPDATE findings SET status = ?, reviewer_note = ?, updated_at = ? WHERE id = ?",
                (status, reviewer_note, utc_now_iso(), finding_id),
            )

    def update_findings_triage_bulk(
        self,
        finding_ids: list[int],
        status: str,
        reviewer_note: str | None = None,
    ) -> int:
        """Bulk-update status (and optional note) for a list of finding IDs in one transaction."""
        if status not in VALID_FINDING_STATUSES:
            raise ValueError(f"Invalid finding status: {status}")
        ids = [int(i) for i in finding_ids]
        if not ids:
            return 0
        now = utc_now_iso()
        ph = ",".join("?" for _ in ids)
        with self._lock, self._conn() as conn:
            if reviewer_note is not None and reviewer_note.strip():
                cur = conn.execute(
                    f"UPDATE findings SET status = ?, reviewer_note = ?, updated_at = ? WHERE id IN ({ph})",
                    [status, reviewer_note.strip(), now, *ids],
                )
            else:
                cur = conn.execute(
                    f"UPDATE findings SET status = ?, updated_at = ? WHERE id IN ({ph})",
                    [status, now, *ids],
                )
            return int(cur.rowcount)

    def mark_finding_removed_suspected(self, finding_id: int, ts: str | None) -> None:
        with self._lock, self._conn() as conn:
            conn.execute(
                "UPDATE findings SET removed_detected_at = ?, updated_at = ? WHERE id = ?",
                (ts, utc_now_iso(), finding_id),
            )

    def record_unparsed_item(self, data: dict[str, Any]) -> bool:
        now = utc_now_iso()
        portal_id = int(data["portal_id"])
        url = str(data["url"])
        reason = str(data["reason"])
        with self._lock, self._conn() as conn:
            existing = conn.execute(
                "SELECT id FROM unparsed_items WHERE portal_id = ? AND url = ? AND reason = ?",
                (portal_id, url, reason),
            ).fetchone()
            if existing:
                conn.execute(
                    """
                    UPDATE unparsed_items SET
                        parent_page_url = ?,
                        source_type = ?,
                        detail = ?,
                        last_seen_at = ?
                    WHERE id = ?
                    """,
                    (
                        str(data.get("parent_page_url", "")),
                        str(data.get("source_type", "unknown")),
                        str(data.get("detail", "")),
                        now,
                        existing["id"],
                    ),
                )
                return False
            conn.execute(
                """
                INSERT INTO unparsed_items (
                    portal_id, url, parent_page_url, source_type, reason, detail,
                    first_seen_at, last_seen_at, status, reviewer_note
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'new', '')
                """,
                (
                    portal_id,
                    url,
                    str(data.get("parent_page_url", "")),
                    str(data.get("source_type", "unknown")),
                    reason,
                    str(data.get("detail", "")),
                    now,
                    now,
                ),
            )
            return True

    def list_unparsed_items(
        self,
        status: str | None = None,
        portal_id: int | None = None,
        reason: str | None = None,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if status:
            clauses.append("u.status = ?")
            params.append(status)
        if portal_id:
            clauses.append("u.portal_id = ?")
            params.append(int(portal_id))
        if reason:
            clauses.append("u.reason = ?")
            params.append(reason)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT u.*, p.name AS portal_name
            FROM unparsed_items u
            JOIN portals p ON u.portal_id = p.id
            {where}
            ORDER BY u.id DESC
        """
        with self._lock, self._conn() as conn:
            return [dict(r) for r in conn.execute(sql, params).fetchall()]

    def update_unparsed_status(self, item_id: int, status: str, reviewer_note: str) -> None:
        if status not in VALID_UNPARSED_STATUSES:
            raise ValueError(f"Invalid unparsed status: {status}")
        with self._lock, self._conn() as conn:
            conn.execute(
                "UPDATE unparsed_items SET status = ?, reviewer_note = ? WHERE id = ?",
                (status, reviewer_note, item_id),
            )

    def update_unparsed_status_bulk(
        self,
        item_ids: list[int],
        status: str,
        reviewer_note: str | None = None,
    ) -> int:
        """Bulk-update status (and optional note) for manual-review items in one transaction."""
        if status not in VALID_UNPARSED_STATUSES:
            raise ValueError(f"Invalid unparsed status: {status}")
        ids = [int(i) for i in item_ids]
        if not ids:
            return 0
        ph = ",".join("?" for _ in ids)
        with self._lock, self._conn() as conn:
            if reviewer_note is not None and reviewer_note.strip():
                cur = conn.execute(
                    f"UPDATE unparsed_items SET status = ?, reviewer_note = ? WHERE id IN ({ph})",
                    [status, reviewer_note.strip(), *ids],
                )
            else:
                cur = conn.execute(
                    f"UPDATE unparsed_items SET status = ? WHERE id IN ({ph})",
                    [status, *ids],
                )
            return int(cur.rowcount)

    def has_open_unparsed(self, portal_id: int, url: str, reason: str) -> bool:
        with self._lock, self._conn() as conn:
            row = conn.execute(
                """
                SELECT 1 FROM unparsed_items
                WHERE portal_id = ? AND (url = ? OR url LIKE ?) AND reason = ? AND status = 'new'
                LIMIT 1
                """,
                (int(portal_id), str(url), f"{url}#%", str(reason)),
            ).fetchone()
            return row is not None

    def list_open_unparsed_urls(self, portal_id: int, reason: str) -> set[str]:
        """Return base URLs (stripping #sub_path) of open unparsed items for a portal & reason."""
        with self._lock, self._conn() as conn:
            rows = conn.execute(
                """
                SELECT DISTINCT url FROM unparsed_items
                WHERE portal_id = ? AND reason = ? AND status = 'new'
                """,
                (int(portal_id), str(reason)),
            ).fetchall()
            return {str(r["url"]).split("#", 1)[0] for r in rows}

    def resolve_unparsed_item(
        self,
        portal_id: int,
        url: str,
        reason: str,
        reviewer_note: str = "",
    ) -> bool:
        with self._lock, self._conn() as conn:
            cur = conn.execute(
                """
                UPDATE unparsed_items
                SET status = 'checked', reviewer_note = ?, last_seen_at = ?
                WHERE portal_id = ? AND url = ? AND reason = ? AND status = 'new'
                """,
                (str(reviewer_note), utc_now_iso(), int(portal_id), str(url), str(reason)),
            )
            return cur.rowcount > 0

    def update_portal_note(self, portal_id: int, note: str) -> None:
        with self._lock, self._conn() as conn:
            conn.execute("UPDATE portals SET note = ? WHERE id = ?", (str(note), int(portal_id)))

    def record_scan_run_portal(self, run_id: int, portal_id: int, data: dict[str, Any]) -> None:
        with self._lock, self._conn() as conn:
            conn.execute(
                """
                INSERT INTO scan_run_portals (
                    scan_run_id, portal_id, status, pages_scanned, files_scanned,
                    pages_skipped, files_skipped, findings_new, errors_count, needs_ocr_count
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(scan_run_id, portal_id) DO UPDATE SET
                    status = excluded.status,
                    pages_scanned = excluded.pages_scanned,
                    files_scanned = excluded.files_scanned,
                    pages_skipped = excluded.pages_skipped,
                    files_skipped = excluded.files_skipped,
                    findings_new = excluded.findings_new,
                    errors_count = excluded.errors_count,
                    needs_ocr_count = excluded.needs_ocr_count
                """,
                (
                    int(run_id),
                    int(portal_id),
                    str(data.get("status", "ok")),
                    int(data.get("pages_scanned", 0)),
                    int(data.get("files_scanned", 0)),
                    int(data.get("pages_skipped", 0)),
                    int(data.get("files_skipped", 0)),
                    int(data.get("findings_new", 0)),
                    int(data.get("errors_count", 0)),
                    int(data.get("needs_ocr_count", 0)),
                ),
            )

    def list_scan_run_portals(self, run_id: int | None = None) -> list[dict[str, Any]]:
        with self._lock, self._conn() as conn:
            if run_id is not None:
                rows = conn.execute(
                    "SELECT * FROM scan_run_portals WHERE scan_run_id = ? ORDER BY portal_id ASC",
                    (int(run_id),),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM scan_run_portals ORDER BY scan_run_id DESC, portal_id ASC"
                ).fetchall()
            return [dict(r) for r in rows]

    @staticmethod
    def _format_run_cell(
        counts: dict[str, int] | None,
        tracked: dict[str, Any] | None,
        run_is_full: bool,
    ) -> str:
        parts: list[str] = []
        if counts:
            if counts.get("high", 0):
                parts.append(f"🔴 {counts['high']} Cao")
            if counts.get("medium", 0):
                parts.append(f"🟡 {counts['medium']} TB")
            if counts.get("low", 0):
                parts.append(f"🔵 {counts['low']} Thấp")
        if tracked is not None:
            if tracked.get("status") == "failed":
                return "❌ Lỗi kết nối"
            errs = int(tracked.get("errors_count", 0))
            ocr = int(tracked.get("needs_ocr_count", 0))
            if parts:
                if errs > 0:
                    parts.append(f"⚠ {errs} lỗi")
                if ocr > 0:
                    parts.append(f"📷 {ocr} scan")
                return " · ".join(parts)
            if errs > 0:
                return f"⚠️ {errs} lỗi"
            if ocr > 0:
                return f"📷 {ocr} scan"
            return "✅ Sạch"
        if parts:
            return " · ".join(parts)
        return "✅ Sạch" if run_is_full else "—"

    def build_portal_run_matrix(
        self,
        max_runs: int = 12,
        newest_first: bool = True,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """Build Google Sheets-style matrix: 104 portal rows x per-run status columns."""
        portals = self.list_portals(enabled_only=False)
        enabled_total = sum(1 for p in portals if p["enabled"])
        runs = self.list_scan_runs(limit=max(1, int(max_runs)))
        if not newest_first:
            runs = list(reversed(runs))
        run_ids = [int(r["id"]) for r in runs]

        with self._lock, self._conn() as conn:
            open_stats: dict[int, dict[str, int]] = {}
            for r in conn.execute(
                """
                SELECT portal_id, severity, COUNT(*) AS cnt,
                       SUM(CASE WHEN removed_detected_at IS NOT NULL THEN 1 ELSE 0 END) AS rem_cnt
                FROM findings
                WHERE status IN ('new', 'investigating')
                GROUP BY portal_id, severity
                """
            ).fetchall():
                pid = int(r["portal_id"])
                slot = open_stats.setdefault(pid, {"high": 0, "medium": 0, "low": 0, "rem": 0})
                slot[str(r["severity"])] = int(r["cnt"])
                slot["rem"] += int(r["rem_cnt"] or 0)

            unparsed_counts: dict[int, int] = {
                int(r["portal_id"]): int(r["cnt"])
                for r in conn.execute(
                    "SELECT portal_id, COUNT(*) AS cnt FROM unparsed_items WHERE status = 'new' GROUP BY portal_id"
                ).fetchall()
            }

            run_finding_counts: dict[tuple[int, int], dict[str, int]] = {}
            if run_ids:
                ph = ",".join("?" for _ in run_ids)
                for r in conn.execute(
                    f"SELECT scan_run_id, portal_id, severity, COUNT(*) AS cnt FROM findings WHERE scan_run_id IN ({ph}) GROUP BY scan_run_id, portal_id, severity",
                    run_ids,
                ).fetchall():
                    key = (int(r["scan_run_id"]), int(r["portal_id"]))
                    slot = run_finding_counts.setdefault(key, {"high": 0, "medium": 0, "low": 0})
                    slot[str(r["severity"])] = int(r["cnt"])

                tracked_map: dict[tuple[int, int], dict[str, Any]] = {
                    (int(r["scan_run_id"]), int(r["portal_id"])): dict(r)
                    for r in conn.execute(
                        f"SELECT * FROM scan_run_portals WHERE scan_run_id IN ({ph})",
                        run_ids,
                    ).fetchall()
                }
            else:
                tracked_map = {}

        rows: list[dict[str, Any]] = []
        for idx, p in enumerate(portals, start=1):
            pid = int(p["id"])
            oslot = open_stats.get(pid, {"high": 0, "medium": 0, "low": 0, "rem": 0})
            oh, om, ol, orem = oslot["high"], oslot["medium"], oslot["low"], oslot["rem"]
            otot = oh + om + ol
            up_n = unparsed_counts.get(pid, 0)

            if not p["enabled"]:
                status_summary = "⏸ Tắt"
            elif oh > 0:
                status_summary = "🔴 Cần xử lý"
            elif om > 0:
                status_summary = "🟡 Theo dõi"
            elif ol > 0:
                status_summary = "🔵 Mức thấp"
            elif up_n > 0:
                status_summary = "⚠️ Chờ kiểm tra"
            elif p.get("last_scanned_at"):
                status_summary = "✅ Sạch"
            else:
                status_summary = "⏳ Chưa quét"

            run_cells: dict[int, str] = {}
            for r in runs:
                rid = int(r["id"])
                is_full = enabled_total > 0 and int(r.get("portals_total", 0)) >= enabled_total
                run_cells[rid] = self._format_run_cell(
                    run_finding_counts.get((rid, pid)),
                    tracked_map.get((rid, pid)),
                    run_is_full=is_full,
                )

            rows.append(
                {
                    "stt": idx,
                    "portal_id": pid,
                    "name": p["name"],
                    "base_url": p["base_url"],
                    "enabled": bool(p["enabled"]),
                    "verify_tls": bool(p["verify_tls"]),
                    "incremental_max_pages": int(p["incremental_max_pages"]),
                    "rate_limit_sec": float(p["rate_limit_sec"]),
                    "status_summary": status_summary,
                    "open_total": otot,
                    "open_high": oh,
                    "open_medium": om,
                    "open_low": ol,
                    "removed_suspected": orem,
                    "unparsed_new": up_n,
                    "last_scanned_at": p.get("last_scanned_at") or "",
                    "note": p.get("note") or "",
                    "runs": run_cells,
                }
            )

        return runs, rows

    def get_db_info(self) -> dict[str, Any]:
        """Return database file size, WAL size, integrity status, and per-table row counts."""
        table_names = (
            "portals",
            "keywords",
            "exclusions",
            "scan_runs",
            "findings",
            "seen_urls",
            "scanned_blobs",
            "unparsed_items",
        )
        size_bytes = self.db_path.stat().st_size if self.db_path.is_file() else 0
        wal_path = self.db_path.with_name(f"{self.db_path.name}-wal")
        wal_bytes = wal_path.stat().st_size if wal_path.is_file() else 0
        counts: dict[str, int] = {}
        with self._lock, self._conn() as conn:
            chk_row = conn.execute("PRAGMA integrity_check").fetchone()
            integrity = str(chk_row[0]) if chk_row else "unknown"
            for tbl in table_names:
                try:
                    counts[tbl] = int(conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0])
                except sqlite3.OperationalError:
                    counts[tbl] = 0
        return {
            "path": str(self.db_path),
            "size_bytes": int(size_bytes),
            "wal_bytes": int(wal_bytes),
            "integrity": integrity,
            "counts": counts,
        }

    def vacuum_db(self) -> int:
        """Checkpoint WAL and compact the SQLite database file, returning the new size in bytes."""
        with self._lock:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(str(self.db_path), timeout=30.0, isolation_level=None)
            try:
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                conn.execute("VACUUM")
            finally:
                conn.close()
        return int(self.db_path.stat().st_size) if self.db_path.is_file() else 0

# BMNN Portal Keyword Scanner Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a single-user local Python + Streamlit + SQLite tool that politely scans ~20–100 electronic portals weekly (HTML + PDF/DOCX/DOC/XLSX/XLS/safe-ZIP) for BMNN keywords, manages remediation workflows, writes offline Excel/HTML reports, and optionally sends metadata+URL alerts without document snippets.

**Architecture:** Core package `bmnn_scanner/` owns config, SQLite persistence + natural-key Excel upsert + lockfile, Vietnamese matcher, pluggable document/archive extractors (with `OcrProvider` stub hook), polite `httpx` crawler, concurrent-per-portal scan runner, Excel/HTML exporters, and optional SMTP/Telegram notifier. Two thin entrypoints (`bmnn_scanner/__main__.py` CLI and `app.py` Streamlit UI on `127.0.0.1`) share the exact same core and single-source-of-truth SQLite database (`data/scanner.db`).

**Tech Stack:** Python 3.12 (compatible 3.10+ on Windows & Linux), `httpx`, `beautifulsoup4`, `lxml`, `pypdf`, `python-docx`, `openpyxl`, `xlrd`, `python-dotenv`, `streamlit`, `pytest`.

**Spec:** [2026-12-31-bmnn-portal-scanner-design.md](../specs/2026-12-31-bmnn-portal-scanner-design.md)

---

## Global Constraints

- Repository `DanLeecool/blank-app` is `PUBLIC`: `.gitignore` must block `data/`, `config/`, `reports/`, `*.db`, `*.sqlite*`, `.env`, `*.xlsx` (allowing only `templates/*.xlsx`); `templates/` may contain only benign illustrative legal terms (`TUYỆT MẬT`, `TỐI MẬT`, `MẬT`, `"Luật Bảo vệ bí mật nhà nước"`, `"mật khẩu"`).
- Cross-platform Windows & Linux, single-user UI bound to `127.0.0.1` (no multi-user auth).
- Weekly cadence defaults: `incremental_max_pages = 40`, `max_depth = 2`, `max_pages = 100`, `rate_limit_sec = 1.0`, `max_concurrent_portals = 4`, `request_timeout_sec = 20`, `max_file_mb = 25`, `max_zip_uncompressed_mb = 50`, `max_zip_files = 30`, `store_snippets = true`, `report_retention_days = 90`, `notify_enabled = false`, `notify_min_severity = "high"`, `notify_redact_keyword = true`, `notify_include_url = true`.
- Secrets (`SMTP_PASSWORD`, `TELEGRAM_BOT_TOKEN`) are read exclusively from environment variables / `.env`, never stored in SQLite.
- Email/Telegram alerts must **never** contain `snippet` or attached report files; capped at 20 summary lines; failed notifications must never fail the scan run.
- Downloaded files are processed in `io.BytesIO` (temporary directory used only for `.doc` conversion and always deleted in `finally`).
- One thread/request at a time per portal domain; `verify_tls` defaults to `True` with per-portal override.
- Open findings (`new` / `investigating`) returning `404`/`410` or no longer matching set `removed_detected_at` (`"Nghi đã gỡ — chờ xác nhận"`), never auto-closing `status` to `resolved`.
- Excel imports always `upsert` by natural keys (`base_url`, `rule_code`, `(normalized_phrase, keyword_id_or_global)`) without deleting missing rows or changing DB `id`s.
- Deduplication keys: `findings` unique on `(portal_id, url, keyword_id, content_hash)`; `unparsed_items` unique on `(portal_id, url, reason)`.
- All tests run locally without external network access (`pytest`).

## Review Focus

1. **Report injection (Excel formula / HTML XSS):** Untrusted portal titles, URLs, or snippets starting with `=`, `+`, `-`, `@` in `.xlsx` cells or containing `<script>` / quotes in offline HTML must be neutralized/escaped so opening a report never executes formulas or scripts (covered in Task 7).
2. **Stale `ScanLock` blocking weekly runs:** If a prior run crashed (dead PID or expired age), the next scan must reclaim `data/.scan.lock` instead of hanging or failing forever (covered in Task 2).
3. **Malformed inputs & zip bombs lying about header size:** Broken PDFs, wrong HTML charset (`windows-1258`/latin1), and ZIP entries whose actual decompressed byte count exceeds `max_zip_uncompressed_mb` even when `ZipInfo.file_size` lies must stream-count bytes, abort safely, and log into `unparsed_items` without crashing the run (covered in Task 4).
4. **Redirect escapes & URL canonicalization duplicates:** Portals redirecting to unrelated third-party hosts must be rejected, `allowed_asset_domains` must allow attachment downloads only (not HTML crawling), and duplicate URLs differing only in `#fragment`, `utm_*`, `fbclid`, or trailing slash must resolve to one canonical URL (covered in Task 5).
5. **Offset drift under Vietnamese accent folding:** Stripping combining diacritics (e.g., NFC vs NFD) can change character counts; `snippet` slicing and ±80-char exclusion checks must index safely against the normalized original text so offsets never drift or truncate wrong regions (covered in Task 3).

---

## File Structure

- `.gitignore`, `requirements.txt`, `.env.example`, `README.md` — repo hygiene, dependencies, configuration template, operator docs.
- `bmnn_scanner/__init__.py` — package version/metadata.
- `bmnn_scanner/config.py` — paths, `EnvSecrets`, `.env` loader.
- `bmnn_scanner/db.py` — SQLite schema, connection factory, CRUD, natural-key upserts, settings store, `ScanLock`.
- `bmnn_scanner/matcher.py` — Vietnamese NFC/accent/case matcher (`exact`/`phrase`/`regex`), ±80-char exclusion filter, snippet builder.
- `bmnn_scanner/extractors/` — `base.py` (`ExtractedDocument`, `OcrProvider`), `ocr.py` (`NullOcrProvider`), `html.py`, `pdf.py`, `office.py` (`docx`/`doc`/`xlsx`/`xls`), `archive.py` (`zip` safe / `rar` flag), `__init__.py` (router by magic bytes, headers, extension).
- `bmnn_scanner/crawler.py` — canonical URLs, domain checks, sitemap/RSS discovery, polite `httpx` fetcher with rate limit, retry, TLS toggle, `304`, and size cap.
- `bmnn_scanner/runner.py` — `ScanRunner` orchestrating concurrency per portal, `incremental`/`deep`/`force_rescan`, open-finding re-verification, dedup, retention, report & alert hooks.
- `bmnn_scanner/reports.py` — Excel (4 sheets, formula-safe) and self-contained offline HTML (XSS-safe, inline JS filter) exporters + retention cleanup.
- `bmnn_scanner/notifier.py` — SMTP email & Telegram Bot metadata+URL sender (strictly no snippets/attachments).
- `bmnn_scanner/io_excel.py` — natural-key upsert import/export for portals, keywords, exclusions + example template generator.
- `bmnn_scanner/__main__.py` — CLI (`init`, `scan`, `import-portals`, `import-keywords`, `export`, `test-notify`).
- `scripts/run_scan.sh`, `scripts/run_scan.bat` — Cron and Windows Task Scheduler launchers.
- `templates/portals_example.xlsx`, `templates/keywords_example.xlsx` — benign illustrative Excel templates.
- `app.py` — local Streamlit UI (`127.0.0.1`) with 6 tabs.
- `tests/` — focused unit + local HTTP integration + Streamlit `AppTest` smoke tests.

---

### Task 1: Project Scaffolding, `.gitignore` Hardening & Config (`config.py`)

**Files:**
- Modify: `.gitignore`
- Create: `requirements.txt`, `.env.example`, `bmnn_scanner/__init__.py`, `bmnn_scanner/config.py`
- Test: `tests/test_config.py`

**Interfaces:**
- Produces:
  - `AppPaths(base_dir: Path, data_dir: Path, db_path: Path, reports_dir: Path, lock_path: Path, templates_dir: Path)` dataclass
  - `EnvSecrets(smtp_password: str, telegram_bot_token: str)` dataclass
  - `get_paths(base_dir: Path | None = None) -> AppPaths`
  - `load_secrets(env_file: Path | None = None) -> EnvSecrets`

- [ ] **Step 1: Write failing test in `tests/test_config.py`**

```python
from pathlib import Path
from bmnn_scanner.config import get_paths, load_secrets

def test_get_paths_layout(tmp_path: Path):
    paths = get_paths(tmp_path)
    assert paths.db_path == tmp_path / "data" / "scanner.db"
    assert paths.reports_dir == tmp_path / "data" / "reports"
    assert paths.lock_path == tmp_path / "data" / ".scan.lock"
    assert paths.templates_dir == tmp_path / "templates"

def test_load_secrets_from_env_file_and_override(tmp_path: Path, monkeypatch):
    env_file = tmp_path / ".env"
    env_file.write_text("SMTP_PASSWORD=file-pass\nTELEGRAM_BOT_TOKEN=file-tok\n", encoding="utf-8")
    monkeypatch.delenv("SMTP_PASSWORD", raising=False)
    monkeypatch.delenv("TELEGRAM_BOT_TOKEN", raising=False)
    s1 = load_secrets(env_file)
    assert s1.smtp_password == "file-pass"
    assert s1.telegram_bot_token == "file-tok"
    monkeypatch.setenv("SMTP_PASSWORD", "env-pass")
    s2 = load_secrets(env_file)
    assert s2.smtp_password == "env-pass"
```

- [ ] **Step 2: Run pytest to confirm failure**

Run: `pytest tests/test_config.py -v`
Expected: FAIL (`ModuleNotFoundError: No module named 'bmnn_scanner'`).

- [ ] **Step 3: Implement `.gitignore`, `requirements.txt`, `.env.example`, `bmnn_scanner/__init__.py`, `bmnn_scanner/config.py`**

Update `.gitignore` to append rules blocking `data/`, `config/`, `reports/`, `*.db`, `*.sqlite*`, `.env`, `*.xlsx`, and allowlisting `!templates/*.xlsx`. Put pinned-minimum dependencies in `requirements.txt` (`httpx>=0.27`, `beautifulsoup4>=4.12`, `lxml>=5.2`, `pypdf>=4.2`, `python-docx>=1.1`, `openpyxl>=3.1`, `xlrd>=2.0`, `python-dotenv>=1.0`, `streamlit>=1.36`, `pytest>=8.0`). Implement `load_secrets()` reading `.env` with `dotenv_values` (without mutating global env silently, letting real `os.environ` win).

- [ ] **Step 4: Run pytest to verify pass**

Run: `pytest tests/test_config.py -v`
Expected: PASS (2 passed).

- [ ] **Step 5: Install dependencies if missing in VM**

Run: `python3 -m pip install -r requirements.txt` (check if already installed; record any errors clearly).

- [ ] **Step 6: Commit**

```bash
git add .gitignore requirements.txt .env.example bmnn_scanner/__init__.py bmnn_scanner/config.py tests/test_config.py
git commit -m "chore: scaffold project config and harden gitignore"
```

---

### Task 2: SQLite Store, Natural-Key Upserts & `ScanLock` (`db.py`)

**Files:**
- Create: `bmnn_scanner/db.py`
- Test: `tests/test_db.py`

**Interfaces:**
- Produces:
  - `DEFAULT_SETTINGS: dict[str, str]` matching spec v1.2 values verbatim (`request_timeout_sec="20"`, `max_file_mb="25"`, `max_concurrent_portals="4"`, `max_zip_uncompressed_mb="50"`, `max_zip_files="30"`, `store_snippets="true"`, `report_retention_days="90"`, `notify_enabled="false"`, `notify_min_severity="high"`, `notify_redact_keyword="true"`, `notify_include_url="true"`, empty SMTP/Telegram fields).
  - `Database(db_path: Path)` with methods:
    - `init() -> None` (creates all 8 tables from spec §6.1: `portals`, `keywords`, `exclusions`, `scan_runs`, `seen_urls`, `findings`, `unparsed_items`, `settings`; WAL mode + foreign keys; seeds `DEFAULT_SETTINGS` without overwriting existing keys).
    - `get_settings() -> dict[str, str]`, `update_settings(updates: dict[str, str]) -> None` (rejects keys `SMTP_PASSWORD` / `TELEGRAM_BOT_TOKEN` / secret keys!).
    - `upsert_portal(data: dict) -> int`, `list_portals(enabled_only: bool = False) -> list[dict]`, `get_portal(portal_id: int) -> dict | None`, `delete_portal(portal_id: int) -> None`, `mark_portal_scanned(portal_id: int, ts: str) -> None`.
    - `upsert_keyword(data: dict) -> int`, `list_keywords(enabled_only: bool = False) -> list[dict]`, `delete_keyword(keyword_id: int) -> None`.
    - `upsert_exclusion(data: dict) -> int`, `list_exclusions(enabled_only: bool = False) -> list[dict]`, `delete_exclusion(exclusion_id: int) -> None`.
    - `create_scan_run(mode: str, force_rescan: bool, triggered_by: str, portals_total: int) -> int`, `finish_scan_run(run_id: int, status: str, stats: dict) -> None`, `list_scan_runs(limit: int = 50) -> list[dict]`, `get_scan_run(run_id: int) -> dict | None`.
    - `get_seen_url(portal_id: int, url: str) -> dict | None`, `upsert_seen_url(data: dict) -> None`.
    - `record_finding(data: dict) -> bool` (returns `True` iff newly inserted under unique `(portal_id, url, keyword_id, content_hash)`), `list_findings(filters: dict | None = None) -> list[dict]`, `list_open_findings_for_portal(portal_id: int) -> list[dict]`, `update_finding_triage(finding_id: int, status: str, reviewer_note: str) -> None`, `mark_finding_removed_suspected(finding_id: int, ts: str | None) -> None`.
    - `record_unparsed_item(data: dict) -> bool` (unique `(portal_id, url, reason)`, updates `last_seen_at`/`detail` without resetting `checked`/`ignored`), `list_unparsed_items(status: str | None = None, portal_id: int | None = None) -> list[dict]`, `update_unparsed_status(item_id: int, status: str, reviewer_note: str) -> None`.
  - `ScanLock(lock_path: Path, stale_seconds: int = 7200)` context manager raising `ScanAlreadyRunningError` when held by a live PID, automatically recovering stale/dead-PID locks.

- [ ] **Step 1: Write failing tests in `tests/test_db.py`**

Tests must assert:
- All 8 tables exist and `DEFAULT_SETTINGS` match spec (`max_concurrent_portals == "4"`, `notify_include_url == "true"`, `notify_redact_keyword == "true"`, `report_retention_days == "90"`).
- `update_settings({"SMTP_PASSWORD": "x"})` raises `ValueError`.
- `upsert_portal` normalizes `base_url` (e.g. `https://Example.GOV.VN/` → `https://example.gov.vn`) and preserves `id` on re-upsert; `upsert_keyword` preserves `id` by `rule_code` so linked `findings` keep their `false_positive`/`resolved` status.
- `record_finding` deduplicates exact `(portal_id, url, keyword_id, content_hash)` (even when status is `resolved`) and inserts a new row when `content_hash` changes.
- `record_unparsed_item` deduplicates `(portal_id, url, reason)` and keeps `status="checked"` on subsequent runs.
- `ScanLock` blocks concurrent acquire with same live PID, and recovers automatically when lockfile holds a dead PID (`999999`) or expired timestamp (Review Focus #2).

- [ ] **Step 2: Run pytest to confirm failure**

Run: `pytest tests/test_db.py -v`
Expected: FAIL (`ModuleNotFoundError`).

- [ ] **Step 3: Implement `bmnn_scanner/db.py`**

Use thread-safe per-call or locked `sqlite3.Connection` (`check_same_thread=False`, `timeout=30`, `PRAGMA journal_mode=WAL`, `row_factory=sqlite3.Row`). Normalize URLs using `urllib.parse` consistently with Task 5's canonicalizer helper (define minimal `normalize_base_url` inside `db.py` or share later). Check PID liveness portably (POSIX `os.kill(pid, 0)`; Windows `ctypes` `OpenProcess` or fallback to `stale_seconds`).

- [ ] **Step 4: Run pytest to verify pass**

Run: `pytest tests/test_db.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add bmnn_scanner/db.py tests/test_db.py
git commit -m "feat: add sqlite schema, natural-key upserts, and scan lock"
```

---

### Task 3: Vietnamese Keyword & Exclusion Matcher (`matcher.py`)

**Files:**
- Create: `bmnn_scanner/matcher.py`
- Test: `tests/test_matcher.py`

**Interfaces:**
- Produces:
  - `KeywordRule` dataclass (`id: int`, `rule_code: str`, `label: str`, `pattern: str`, `match_type: str`, `severity: str`, `accent_sensitive: bool`, `case_sensitive: bool`, `target_scope: str`, `enabled: bool = True`)
  - `ExclusionRule` dataclass (`id: int`, `phrase: str`, `applies_to_keyword_id: int | None`, `is_regex: bool`, `enabled: bool = True`)
  - `MatchResult` dataclass (`keyword_id: int`, `rule_code: str`, `label: str`, `severity: str`, `match_count: int`, `snippet: str`)
  - `fold_vietnamese(text: str) -> tuple[str, list[int]]` (returns accent-folded string + index map back to NFC original string indices — prevents offset drift!)
  - `validate_regex(pattern: str) -> tuple[bool, str]`
  - `match_document(text: str, source_type: str, keywords: list[KeywordRule], exclusions: list[ExclusionRule], store_snippets: bool = True) -> list[MatchResult]`

- [ ] **Step 1: Write failing tests in `tests/test_matcher.py`**

Tests must assert:
- NFC vs NFD equivalence: NFD `"BA\u0301O CA\u0301O MÂ\u0323T"` matches NFC rule `"MẬT"`.
- Accent folding with `đ/Đ -> d/D`: `accent_sensitive=False` rule `"tối mật"` matches `"toi mat"` and `"đặc biệt"` matches `"dac biet"`.
- `exact` vs `phrase`:
  - `exact` rule `"MẬT"` matches standalone header `"MẬT\nSố: 12/CV"`, table/cell `"| MẬT |"`, and delimited `"[MẬT]"`, does **not** match `"Đây là mật độ dân số cao"` or `"Vui lòng đổi mật khẩu"`.
  - `phrase` rule `"báo cáo tài chính nội bộ"` matches inside a sentence, respects Unicode alnum boundaries (does not match `"abc"` inside `"xabcy"`).
- Local ±80-char exclusions: text containing `"Theo Luật Bảo vệ bí mật nhà nước..."` is excluded for that occurrence, **while** a second occurrence of `"bí mật nhà nước"` 200 chars later without the exclusion phrase still triggers `match_count == 1`.
- Exclusion scoping: `applies_to_keyword_id` only suppresses that keyword, not others.
- Target scope: `target_scope="attachment"` skips `source_type="html"`, matches `"pdf"` and `"zip:pdf"`.
- `store_snippets=False` returns `snippet == ""` while keeping `match_count`.
- Offset alignment under NFD/accent folding (Review Focus #5): snippet extracted around a match after multiple NFD combining marks centers accurately on the actual original Vietnamese word without cutting inside characters or drifting past ±60 chars.
- Invalid regex in `KeywordRule` is rejected cleanly by `validate_regex` and safely skipped in `match_document` (doesn't crash scan).

- [ ] **Step 2: Run pytest to confirm failure**

Run: `pytest tests/test_matcher.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement `bmnn_scanner/matcher.py`**

Normalize input text to `NFC` first. Build `fold_vietnamese` preserving an exact `folded_idx -> nfc_idx` index map so both exclusion checks (±80 chars mapped back to original NFC window) and ~120-char snippet extraction slice cleanly from original NFC text. Define `exact` matching as bounded on both sides by start/end-of-text, newline, whitespace runs separating headers/labels (`^`, `\n`, `|`, `\t`, `:`, `[`, `(`, `]`, `)`, `;`), or non-letter punctuation — specifically rejecting matches directly preceded/followed on the same line by another Vietnamese word separated only by a single space unless framed as a standalone line/cell/bracketed label.

- [ ] **Step 4: Run pytest to verify pass**

Run: `pytest tests/test_matcher.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add bmnn_scanner/matcher.py tests/test_matcher.py
git commit -m "feat: add Vietnamese keyword matcher with exclusions and offset map"
```

---

### Task 4: Document & Archive Extractors + OCR Hook (`extractors/`)

**Files:**
- Create: `bmnn_scanner/extractors/base.py`
- Create: `bmnn_scanner/extractors/ocr.py`
- Create: `bmnn_scanner/extractors/html.py`
- Create: `bmnn_scanner/extractors/pdf.py`
- Create: `bmnn_scanner/extractors/office.py`
- Create: `bmnn_scanner/extractors/archive.py`
- Create: `bmnn_scanner/extractors/__init__.py`
- Test: `tests/test_extractors.py`

**Interfaces:**
- Produces:
  - `ExtractedDocument(text: str, title: str, source_type: str, sub_path: str = "", needs_ocr: bool = False, warning: str | None = None, detail: str = "")`
  - `HtmlParseResult(doc: ExtractedDocument, page_links: list[str], asset_links: list[str])`
  - `OcrProvider` protocol with `extract(data: bytes, mime_type: str = "application/pdf") -> str`
  - `NullOcrProvider`
  - `parse_html(content: bytes, base_url: str, content_type: str = "") -> HtmlParseResult`
  - `detect_kind(content: bytes, content_type: str = "", url: str = "", content_disposition: str = "") -> str` (`html` | `pdf` | `docx` | `doc` | `xlsx` | `xls` | `zip` | `rar` | `txt` | `unknown`)
  - `extract_content(content: bytes, kind: str, max_zip_uncompressed_mb: int = 50, max_zip_files: int = 30, ocr_provider: OcrProvider | None = None, _in_zip: bool = False) -> list[ExtractedDocument]`

- [ ] **Step 1: Write failing tests in `tests/test_extractors.py`**

Build minimal real binary fixtures in-memory (no external files committed):
- HTML UTF-8 + `windows-1258` meta charset (Review Focus #3): strips `<script>`/`<style>`, extracts `<title>`, body text, `<a href>`, `<iframe src>`, `<embed src>`, `<object data>`.
- JS/SPA HTML (`<div id="root"></div>` with `<script>` and < 50 chars text and no links) returns `warning="js_warning"`.
- PDF text via `pypdf` writer or minimal valid PDF bytes with text vs blank page PDF → blank PDF sets `needs_ocr=True`, `warning="needs_ocr"`.
- DOCX via `python-docx` putting `"MẬT"` in **header**, **footer**, **paragraph**, and **table** — all 4 appear in extracted text.
- XLSX via `openpyxl` putting keyword in sheet name and cell value; XLS graceful handling (mocked or minimal valid fixture, plus corrupt bytes test returning `warning="parse_error"`).
- DOC when neither `soffice` nor `antiword` is found (`shutil.which` mocked to `None`) → returns `warning="unsupported_no_converter"`; when `soffice` is mocked, verifies temp directory is deleted after call.
- ZIP tests:
  - valid ZIP containing DOCX → `source_type="zip:docx"`, text extracted.
  - encrypted ZIP → `warning="archive_encrypted"`.
  - Zip Slip entry `../../evil.docx` or `/etc/passwd` → skipped safely with warning or ignored without touching filesystem.
  - Zip Bomb exceeding `max_zip_uncompressed_mb` (actual streamed bytes exceed limit even when declared `file_size` is falsified/small!) → `warning="archive_limit_exceeded"` (Review Focus #3).
  - Nested ZIP inside ZIP → skipped (max depth 1).
  - ZIP exceeding `max_zip_files` → `warning="archive_limit_exceeded"`.
- RAR magic bytes / extension → `warning="unsupported_archive"`.
- Corrupted PDF bytes → returns `warning="parse_error"` without raising (Review Focus #3).
- `detect_kind` recognizes magic bytes `%PDF-`, `PK\x03\x04` (distinguishing docx/xlsx vs generic zip), OLE2 `\xd0\xcf\x11\xe0`, `Rar!`, and `Content-Disposition: attachment; filename="congvan.pdf"`.

- [ ] **Step 2: Run pytest to confirm failure**

Run: `pytest tests/test_extractors.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement `bmnn_scanner/extractors/*.py`**

Follow spec §6.3 verbatim: `pypdf` threshold `< 40` trimmed chars/page → `needs_ocr=True`; `openpyxl` `read_only=True, data_only=True` capped at `50_000` rows / `200` cols per sheet; `zipfile` stream-reading in `64 KiB` chunks tracking cumulative decompressed bytes; HTML decoding checks HTTP charset header → `<meta charset>` → `utf-8` → `windows-1258` → `latin-1` fallback.

- [ ] **Step 4: Run pytest to verify pass**

Run: `pytest tests/test_extractors.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add bmnn_scanner/extractors/ tests/test_extractors.py
git commit -m "feat: add HTML, PDF, Office, safe ZIP extractors and OCR hook"
```

---

### Task 5: Polite Crawler & URL Canonicalizer (`crawler.py`)

**Files:**
- Create: `bmnn_scanner/crawler.py`
- Test: `tests/test_crawler.py`

**Interfaces:**
- Produces:
  - `FetchResult` dataclass (`url: str`, `final_url: str`, `status_code: int`, `content_type: str`, `content_disposition: str`, `etag: str`, `last_modified: str`, `body: bytes`, `not_modified: bool = False`, `error_reason: str | None = None`, `error_detail: str = ""`)
  - `canonicalize_url(raw_url: str, base_url: str | None = None) -> str | None` (strips `#fragment`, drops `utm_*`/`fbclid`/`gclid`, lowercases scheme/host, removes default ports `:80`/`:443`, sorts remaining query params, rejects non-`http(s)` schemes).
  - `is_same_host(url: str, base_url: str) -> bool`
  - `is_allowed_asset(url: str, base_url: str, allowed_asset_domains: list[str]) -> bool`
  - `discover_feed_urls(client: PortalClient, base_url: str, seed_paths: list[str]) -> list[str]` (checks `seed_paths`, `/sitemap.xml`, `/rss.xml`, `/feed` cleanly ignoring 404s; extracts `<loc>`/`<link>` same-host URLs).
  - `PortalClient(portal: dict, timeout_sec: int = 20, max_file_mb: int = 25, max_retries: int = 2, transport: httpx.BaseTransport | None = None)`: context manager with `fetch(url: str, etag: str = "", last_modified: str = "", allow_asset_domains: bool = False) -> FetchResult`, enforcing `rate_limit_sec`, `verify_tls`, redirect-host guard (Review Focus #4), streaming size cap (`error_reason="skipped_too_large"`), `304`, and TLS error classification (`error_reason="tls_error"`).

- [ ] **Step 1: Write failing tests in `tests/test_crawler.py`**

Using `httpx.MockTransport` (zero external network):
- `canonicalize_url` strips `#section`, `utm_source`, `fbclid`, normalizes uppercase host & trailing slash, sorts query parameters, rejects `javascript:` / `mailto:`.
- Redirect to unrelated domain `https://evil.example.com/x` is blocked with `error_reason="http_error"` (Review Focus #4).
- `allowed_asset_domains=["cdn.example.gov.vn"]` allows downloading attachments from CDN when `allow_asset_domains=True`, rejects when `False`.
- Streaming body exceeding `max_file_mb` returns `error_reason="skipped_too_large"` without buffering unbounded data.
- `ETag`/`Last-Modified` sent via `If-None-Match`/`If-Modified-Since`; `304` sets `not_modified=True`.
- Temporary `503` retries up to `max_retries=2` and succeeds; `ssl.SSLError` maps to `error_reason="tls_error"`.
- `discover_feed_urls` parses sitemap XML and RSS XML returning only same-host URLs.
- Rate limiter enforces minimum gap between consecutive requests to the same portal.

- [ ] **Step 2: Run pytest to confirm failure**

Run: `pytest tests/test_crawler.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement `bmnn_scanner/crawler.py`**

Use `httpx.Client(follow_redirects=False, verify=bool(portal["verify_tls"]), timeout=timeout_sec, headers={"User-Agent": "BMNN-Portal-Monitor/1.0 (+internal-compliance)"})` and manually follow up to 5 redirects verifying target host at each hop!

- [ ] **Step 4: Run pytest to verify pass**

Run: `pytest tests/test_crawler.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add bmnn_scanner/crawler.py tests/test_crawler.py
git commit -m "feat: add polite portal crawler with URL canonicalization and redirect guard"
```

---

### Task 6: Scan Orchestrator (`runner.py`) + Local HTTP Integration Test

**Files:**
- Create: `bmnn_scanner/runner.py`
- Test: `tests/test_runner.py`

**Interfaces:**
- Produces:
  - `ProgressEvent(portal_name: str, done_portals: int, total_portals: int, pages_scanned: int, files_scanned: int, findings_new: int, message: str)`
  - `ScanRunner(db: Database, reports_dir: Path, lock_path: Path, secrets: EnvSecrets | None = None, ocr_provider: OcrProvider | None = None)`
  - `run_scan(mode: str = "incremental", portal_ids: list[int] | None = None, force_rescan: bool = False, triggered_by: str = "cli", notify: bool = True, progress_cb: Callable[[ProgressEvent], None] | None = None) -> int` (returns `scan_run_id`)

- [ ] **Step 1: Write failing integration tests in `tests/test_runner.py`**

Spin up a local Python `http.server.ThreadingHTTPServer` on an ephemeral port (`127.0.0.1:0`) serving:
- `/` linking to `/news/article-1` (clean + mentions `"Luật Bảo vệ bí mật nhà nước"`), `/news/article-2` (contains standalone `"MẬT"` header + link to `/files/congvan.docx` containing `"TỐI MẬT"` in header), `/news/article-3` (links to blank scanned PDF `/files/scan.pdf`), `/news/spa` (empty SPA `#root`), `/news/err` (HTTP 500), and `/files/bundle.zip` (contains a `.xlsx` with keyword).
- Mutable route `/news/removable` initially returning `"TUYỆT MẬT"` (finding recorded), then toggled to HTTP `404` on second run!
- `ETag` support on `/files/congvan.docx` returning `304` on repeat run.

Assert:
1. Run 1 (`incremental`): creates findings for HTML `"MẬT"`, DOCX header `"TỐI MẬT"`, ZIP XLSX keyword, removable `"TUYỆT MẬT"`; excludes `"Luật Bảo vệ bí mật nhà nước"`; logs `scan.pdf` as `needs_ocr`, `/news/spa` as `js_warning`, `/news/err` as `http_error` in `unparsed_items`; sets run status `"completed"` (or `"partial"` if a portal fails totally); writes both `.xlsx` and `.html` reports.
2. Mark finding from `article-2` as `false_positive`, toggle `/news/removable` to `404`, Run 2 (`incremental`):
   - `findings_new == 0` (no duplicates, `false_positive` preserved!).
   - `unparsed_items` count unchanged (no duplicate `scan.pdf` row!).
   - Removable finding keeps `status == "new"` and now has `removed_detected_at is not None`!
3. Add a new keyword matching `/news/article-1`:
   - Run 3 (`incremental`, `force_rescan=False`): unchanged article skipped.
   - Run 4 (`incremental`, `force_rescan=True`): re-evaluates and detects new finding!
4. Run with dead/unreachable second portal + healthy first portal → `status == "partial"`, healthy portal still scanned.
5. `seen_urls` skips unchanged attachment URLs lacking `ETag`/`Last-Modified` in `incremental` unless `force_rescan=True`.

- [ ] **Step 2: Run pytest to confirm failure**

Run: `pytest tests/test_runner.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement `bmnn_scanner/runner.py`**

Wire `ScanLock`, `ThreadPoolExecutor(max_workers=max_concurrent_portals)` (each portal processed entirely on one worker), `PortalClient`, `extract_content`, `match_document`, `db`, retention cleanup & report export (stub call cleanly if Task 7 not yet imported — or import `reports` and `notifier` once Task 7 lands; to keep commits clean and green, inject optional `report_fn` / `notify_fn` defaults wired to `reports.py` and `notifier.py` in Task 7, or do Task 7 right before Step 4? Actually wiring `report_fn` and `notify_fn` hooks with clean fallback keeps Task 6 independently green AND cleanly decoupled for testing!).

- [ ] **Step 4: Run pytest to verify pass**

Run: `pytest tests/test_runner.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add bmnn_scanner/runner.py tests/test_runner.py
git commit -m "feat: add scan runner with incremental re-checks and dedup"
```

---

### Task 7: Excel & Offline HTML Reports (`reports.py`) and Notifier (`notifier.py`)

**Files:**
- Create: `bmnn_scanner/reports.py`
- Create: `bmnn_scanner/notifier.py`
- Modify: `bmnn_scanner/runner.py` (default `report_fn` and `notify_fn` wired to `reports` and `notifier`)
- Test: `tests/test_reports_notifier.py`

**Interfaces:**
- Produces:
  - `export_reports(db: Database, run_id: int, reports_dir: Path, store_snippets: bool = True) -> tuple[Path, Path]` (returns `(xlsx_path, html_path)`)
  - `purge_old_reports(reports_dir: Path, retention_days: int, now: datetime | None = None) -> int`
  - `build_alert_message(run: dict, findings: list[dict], settings: dict[str, str]) -> str`
  - `send_notifications(run: dict, findings: list[dict], settings: dict[str, str], secrets: EnvSecrets) -> list[str]` (returns list of error strings; empty list on success; never raises)
  - `send_test_notification(settings: dict[str, str], secrets: EnvSecrets) -> list[str]`

- [ ] **Step 1: Write failing tests in `tests/test_reports_notifier.py`**

Tests must assert:
- Excel workbook has exact 4 sheets: `Tong_quan`, `Canh_bao`, `Can_kiem_tra_thu_cong`, `Chi_tiet_cong`.
- Excel formula injection neutralization (Review Focus #1): title `"=HYPERLINK(\"http://evil\")"` and snippet `"+cmd|'/C calc'!A0"` are prefixed safely with `'` (written as literal text cell, not formula!).
- HTML report is self-contained (zero `http://` / `https://` `<script src>` / `<link href>` external assets), escapes `<script>alert(1)</script>` properly (`&lt;script&gt;`), contains inline JS filter controls for severity/portal/status, and omits snippet text when `store_snippets=False`.
- `purge_old_reports` deletes `scan_*.xlsx` and `scan_*.html` older than `retention_days`, keeps recent files, deletes nothing when `retention_days == 0`.
- Notifier tests:
  - Disabled when `notify_enabled="false"`.
  - Filters findings by `notify_min_severity` (`high` excludes `medium`/`low`).
  - Caps list at 20 lines and appends overflow count.
  - **NEVER** contains `snippet` text in either Email or Telegram message (even if `snippet="SUPER_SECRET_EXCERPT"`!).
  - Default (`notify_include_url="true"`, `notify_redact_keyword="true"`): includes `url` and `rule_code`, omits `label`/`pattern`.
  - With `notify_include_url="false"`: omits `url`.
  - With `notify_redact_keyword="false"`: includes `label`.
  - Mocked SMTP / Telegram failure returns error message string without raising.

- [ ] **Step 2: Run pytest to confirm failure**

Run: `pytest tests/test_reports_notifier.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement `bmnn_scanner/reports.py`, `bmnn_scanner/notifier.py`, and wire defaults in `bmnn_scanner/runner.py`**

Use `html.escape(..., quote=True)` for every interpolated string in offline HTML, and neutralize Excel cells starting with `=`, `+`, `-`, `@`, `\t`, `\r` (except explicit `cell.hyperlink` only on validated `http://`/`https://` URLs). Use `smtplib.SMTP` (STARTTLS when `smtp_use_tls="true"`, `SMTP_SSL` for port 465) and `httpx.post` to Telegram `sendMessage` API (only when `TELEGRAM_BOT_TOKEN` & `telegram_chat_id` present).

- [ ] **Step 4: Run pytest to verify pass**

Run: `pytest tests/test_reports_notifier.py tests/test_runner.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add bmnn_scanner/reports.py bmnn_scanner/notifier.py bmnn_scanner/runner.py tests/test_reports_notifier.py
git commit -m "feat: add formula-safe Excel/HTML reports, retention, and metadata+URL notifier"
```

---

### Task 8: Excel Import/Export, Example Templates, CLI & Scheduler Scripts

**Files:**
- Create: `bmnn_scanner/io_excel.py`
- Create: `bmnn_scanner/__main__.py`
- Create: `scripts/run_scan.sh`, `scripts/run_scan.bat`
- Create: `templates/portals_example.xlsx`, `templates/keywords_example.xlsx` (generated via `io_excel.write_templates`)
- Create: `README.md`
- Test: `tests/test_io_and_cli.py`

**Interfaces:**
- Produces:
  - `export_portals_excel(db: Database, path: Path) -> Path`
  - `import_portals_excel(db: Database, path: Path) -> dict[str, int]` (`{"inserted": ..., "updated": ..., "skipped": ...}`)
  - `export_keywords_excel(db: Database, path: Path) -> Path` (2 sheets: `Tu_khoa`, `Ngoai_le`)
  - `import_keywords_excel(db: Database, path: Path) -> dict[str, int]`
  - `write_templates(templates_dir: Path) -> None`
  - CLI subcommands (`python -m bmnn_scanner`):
    - `init`
    - `scan --mode incremental|deep [--portal-id N] [--force-rescan] [--no-notify]`
    - `import-portals <path.xlsx>`
    - `import-keywords <path.xlsx>`
    - `export [--run-id N]`
    - `test-notify`

- [ ] **Step 1: Write failing tests in `tests/test_io_and_cli.py`**

Tests must assert:
- `write_templates` creates both `.xlsx` files containing ONLY benign placeholder data (`example.gov.vn`, `TUYỆT MẬT`, `TỐI MẬT`, `MẬT`, `"Luật Bảo vệ bí mật nhà nước"`, `"mật khẩu"`, `"bảo mật"`, `"mật độ"`, `"mật thiết"`, `"mật ong"`).
- Export → edit row → re-import portals & keywords performs upsert without deleting omitted rows and **preserves DB `id`** so existing findings remain linked and keep `status="false_positive"`.
- Invalid regex row in imported keywords is rejected/reported cleanly without corrupting valid rows.
- CLI `init` initializes DB and templates in a temp workspace; `import-portals`, `import-keywords`, `scan --help`, `export` work cleanly via `main(argv)`.

- [ ] **Step 2: Run pytest to confirm failure**

Run: `pytest tests/test_io_and_cli.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement `io_excel.py`, `__main__.py`, generate templates, write `scripts/run_scan.sh`, `scripts/run_scan.bat`, and `README.md`**

Make `scripts/run_scan.sh` executable (`chmod +x`). In `README.md` (Vietnamese), document: setup (`venv`, `pip install -r requirements.txt`), public-repo security warning, `.env` secrets, optional LibreOffice install for `.doc`, launching Streamlit on `127.0.0.1`, weekly Cron (Linux) and Task Scheduler (Windows), and future `OcrProvider` hook.

- [ ] **Step 4: Run pytest to verify pass**

Run: `pytest tests/test_io_and_cli.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add bmnn_scanner/io_excel.py bmnn_scanner/__main__.py scripts/ templates/ README.md tests/test_io_and_cli.py
git commit -m "feat: add excel upsert IO, CLI entrypoint, templates, scheduler scripts, and docs"
```

---

### Task 9: Streamlit Local Dashboard (`app.py`)

**Files:**
- Create: `app.py`
- Test: `tests/test_app_smoke.py`

**Interfaces:**
- Consumes: `config.get_paths`, `config.load_secrets`, `db.Database`, `matcher.match_document`, `matcher.validate_regex`, `runner.ScanRunner`, `reports.export_reports`, `io_excel.*`, `notifier.send_test_notification`.
- Runs via: `streamlit run app.py --server.address 127.0.0.1`
- Supports env override `BMNN_BASE_DIR` (used by smoke tests & custom data dirs).

- [ ] **Step 1: Write failing smoke test in `tests/test_app_smoke.py`**

Using `streamlit.testing.v1.AppTest.from_file("app.py")` with `monkeypatch.setenv("BMNN_BASE_DIR", str(tmp_path))`:
- Assert app runs without exceptions (`not at.exception`).
- Assert all 6 Vietnamese navigation sections/tabs exist (`Tổng quan`, `Cảnh báo & Xử lý`, `Cần kiểm tra thủ công`, `Danh sách cổng`, `Bộ từ khóa & Ngoại lệ`, `Chạy rà soát & Cài đặt`).
- Assert adding a keyword or pasting text in the quick tester works without exceptions.

- [ ] **Step 2: Run pytest to confirm failure**

Run: `pytest tests/test_app_smoke.py -v`
Expected: FAIL (`app.py` does not exist).

- [ ] **Step 3: Implement `app.py`**

Clean Vietnamese UI bound locally with `st.set_page_config(page_title="Rà soát từ khóa BMNN", layout="wide")`:
1. **Tổng quan:** KPI metrics (enabled portals, `Mới` findings, `Cao` severity, suspected removed, `unparsed_items` pending, latest run) + scan history table.
2. **Cảnh báo & Xử lý:** filter by status/severity/portal/suspected-removed/run, edit status (`Mới` / `Đang xác minh` / `Báo nhầm` / `Đã gỡ`) + reviewer note, download latest Excel/HTML report.
3. **Cần kiểm tra thủ công:** filter `unparsed_items` by reason/status/portal, update status (`new` / `checked` / `ignored`) + note.
4. **Danh sách cổng:** add/edit/toggle/delete portal (shows warning badge when `verify_tls` is disabled!), Import/Export Excel (upsert).
5. **Bộ từ khóa & Ngoại lệ:** CRUD keywords & exclusions with regex validation + live paste-text tester, Import/Export Excel (upsert).
6. **Chạy rà soát & Cài đặt:** mode (`incremental` / `deep`), `force_rescan` toggle, portal selector, Run button with `st.progress` & lock conflict warning; non-secret settings form (incl. `store_snippets`, `report_retention_days`, `notify_include_url`, `notify_redact_keyword`, `notify_min_severity`, SMTP/Telegram non-secret fields; shows only boolean status whether `SMTP_PASSWORD` / `TELEGRAM_BOT_TOKEN` are loaded from `.env`, never echoing secret values!) + Test Notify button.

- [ ] **Step 4: Run full test suite**

Run: `pytest -v`
Expected: ALL tests across `tests/` pass.

- [ ] **Step 5: Verify `git status` contains zero sensitive files and commit**

Run: `git status`
Verify no `data/`, `.env`, `*.db`, or non-template `*.xlsx` files are staged.
```bash
git add app.py tests/test_app_smoke.py
git commit -m "feat: add local Streamlit dashboard for BMNN portal scanner"
```

---

## Self-Review Check

- **Spec coverage:** Every section of spec v1.2 maps to a task: §1–§3 security/`.gitignore`/single-user/weekly defaults (Tasks 1–2, 5, 8); §6.1 schema + upserts + `unparsed_items` + `removed_detected_at` (Task 2); §6.2 crawler/rate/TLS/304/sitemap (Task 5); §6.3 HTML/PDF/DOCX/DOC/XLSX/XLS/ZIP/RAR/OCR hook (Task 4); §6.4 Vietnamese NFC/accent/exact-vs-phrase/exclusions ±80 chars (Task 3); §6.5 Excel/HTML/retention/Email/Telegram 4a defaults (Task 7); §6.6 CLI/scripts/Streamlit UI (Tasks 8–9); §8 unit + local HTTP integration tests (Tasks 1–9).
- **Review Focus coverage:** #1 (Task 7), #2 (Task 2), #3 (Task 4), #4 (Task 5), #5 (Task 3).
- **Type/name consistency:** `AppPaths`, `EnvSecrets`, `Database`, `ScanLock`, `KeywordRule`, `ExclusionRule`, `MatchResult`, `ExtractedDocument`, `OcrProvider`, `NullOcrProvider`, `FetchResult`, `PortalClient`, `ScanRunner`, `ProgressEvent`, `export_reports`, `purge_old_reports`, `send_notifications`, `import_portals_excel`, `import_keywords_excel` match verbatim across every task.
- **No `git push`:** Public repo `DanLeecool/blank-app` — leave commits local until the user explicitly asks to push.

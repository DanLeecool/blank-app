"""Scan orchestrator: concurrent-per-portal execution, dedup, open-finding re-check, and hooks."""

from __future__ import annotations

import hashlib
import heapq
import re
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

from bmnn_scanner.config import EnvSecrets
from bmnn_scanner.crawler import (
    PortalClient,
    canonicalize_url,
    discover_feed_urls,
    is_allowed_asset,
    is_same_host,
)
from bmnn_scanner.db import Database, ScanLock, utc_now_iso
from bmnn_scanner.extractors import (
    ExtractedDocument,
    OcrProvider,
    TesseractOcrProvider,
    detect_kind,
    extract_content,
    is_ocr_available,
    parse_html,
    render_dom_with_chrome,
)
from bmnn_scanner.matcher import ExclusionRule, KeywordRule, fold_vietnamese, match_document
from bmnn_scanner.notifier import send_notifications
from bmnn_scanner.reports import export_reports, purge_old_reports

_MAX_ASSETS_PER_PORTAL = 40
_MAX_DISCOVERED_ASSETS_PER_PORTAL = 400

_HUB_PATH_RE = re.compile(
    r"(?:^/$|^/(?:home|index|default)\.(?:html?|php|aspx?)$"
    r"|/chuyen-muc-|/cate-vb-|/category/|/danh-muc/|/danh-sach"
    r"|/(?:van-ban|tin-tuc|thong-bao|cong-bao|chi-dao-dieu-hanh|hoat-dong)/?(?:$|\?)"
    r"|/so-do-trang\.html$|[?&](?:page|p|paged)=|openview|openform)",
    re.IGNORECASE,
)

_HIGH_PRIORITY_TERMS = (
    "tuyet mat",
    "toi mat",
    "bi mat",
    "noi bo",
    "khong pho bien",
    "khong dang tai",
    "luu hanh",
    "thu hoi",
    "cao diem",
    "tran ap",
    "phong thu",
    "ke hoach",
    "ke-hoach",
    "phuong an",
    "phuong-an",
    "cong van",
    "cong-van",
    "chi thi",
    "chi-thi",
    "quyet dinh",
    "quyet-dinh",
    "van ban",
    "van-ban",
    "thong bao",
    "thong-bao",
    "du thao",
    "du-thao",
    "tai lieu",
    "tai-lieu",
    "dinh kem",
    "an ninh",
    "an-ninh",
    "quoc phong",
    "quoc-phong",
    "cong bao",
    "cong-bao",
    "vbpq",
    "download",
    "filevanban",
    "dien mat",
    "to cao",
    "to-cao",
    "thanh tra",
    "thanh-tra",
    "kiem tra",
    "kiem-tra",
    "ky luat",
    "ky-luat",
    "nhan su",
    "nhan-su",
    "ban chi dao 35",
    "de thi",
    "de-thi",
    "tuyen dung",
    "tuyen-dung",
    "ban ve",
    "hoan cong",
    "du tru",
    "ton giao",
    "dan toc",
)

_BOILERPLATE_TERMS = (
    "so-do-trang",
    "so do trang",
    "sitemap",
    "gioi-thieu",
    "gioi thieu",
    "lich-su",
    "lich su",
    "di-tich",
    "di tich",
    "lien-he",
    "lien he",
    "hoi-dap",
    "hoi dap",
    "thu-vien-anh",
    "hinh-anh",
    "video",
    "dang-nhap",
    "login",
    "register",
    "tim-kiem",
    "ban-do",
    "so-do-to-chuc",
    "chuc-nang-nhiem-vu",
    "rss",
)

_ARTICLE_PATH_RE = re.compile(
    r"(-c2\d+\.html|/bai-viet/|/article/|/chi-tiet|/tin-tuc|/chi-dao|/dieu-hanh|/hoat-dong|/phap-luat|openform|openview|detail)",
    re.IGNORECASE,
)


def is_hub_page_url(url: str, base_url: str, configured_seeds: set[str] | None = None) -> bool:
    """Return True for portal homepages, configured seed paths, and category/listing hub pages."""
    if url == base_url or url.rstrip("/") == base_url.rstrip("/"):
        return True
    if configured_seeds and url in configured_seeds:
        return True
    parts = urlsplit(url)
    path_q = f"{parts.path or '/'}" + (f"?{parts.query}" if parts.query else "")
    return bool(_HUB_PATH_RE.search(path_q))


def score_page_link(url: str, anchor_text: str = "") -> int:
    """Return crawl priority tier (0=BMNN/doc signal, 1=article/news, 2=normal, 3=boilerplate)."""
    parts = urlsplit(url)
    path_q = fold_vietnamese(f"{parts.path} {parts.query}")[0].lower()
    label = fold_vietnamese(anchor_text or "")[0].lower()
    combined = f"{label} {path_q}"

    if any(term in combined for term in _HIGH_PRIORITY_TERMS):
        return 0
    if any(term in combined for term in _BOILERPLATE_TERMS):
        return 3
    if _ARTICLE_PATH_RE.search(path_q) or len(label.strip()) >= 28:
        return 1
    return 2


@dataclass
class ProgressEvent:
    portal_name: str
    done_portals: int
    total_portals: int
    pages_scanned: int
    files_scanned: int
    findings_new: int
    message: str
    pages_skipped: int = 0
    files_skipped: int = 0


@dataclass
class _PortalStats:
    pages_scanned: int = 0
    files_scanned: int = 0
    pages_skipped: int = 0
    files_skipped: int = 0
    findings_new: int = 0
    findings_removed_suspected: int = 0
    needs_ocr_count: int = 0
    errors_count: int = 0
    root_failed: bool = False


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def _sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _load_rules(db: Database) -> tuple[list[KeywordRule], list[ExclusionRule]]:
    keywords = [
        KeywordRule(
            id=int(k["id"]),
            rule_code=str(k["rule_code"]),
            label=str(k["label"]),
            pattern=str(k["pattern"]),
            match_type=str(k["match_type"]),
            severity=str(k["severity"]),
            accent_sensitive=bool(k["accent_sensitive"]),
            case_sensitive=bool(k["case_sensitive"]),
            target_scope=str(k["target_scope"]),
            enabled=bool(k["enabled"]),
        )
        for k in db.list_keywords(enabled_only=True)
    ]
    exclusions = [
        ExclusionRule(
            id=int(e["id"]),
            phrase=str(e["phrase"]),
            applies_to_keyword_id=int(e["applies_to_keyword_id"]) if e["applies_to_keyword_id"] is not None else None,
            is_regex=bool(e["is_regex"]),
            enabled=bool(e["enabled"]),
        )
        for e in db.list_exclusions(enabled_only=True)
    ]
    return keywords, exclusions


def _looks_like_asset_url(url: str) -> bool:
    lower = url.split("?", 1)[0].lower()
    return any(lower.endswith(ext) for ext in (".pdf", ".doc", ".docx", ".xls", ".xlsx", ".zip", ".rar"))


class ScanRunner:
    """Runs incremental or deep scans across enabled portals using a shared ScanLock."""

    def __init__(
        self,
        db: Database,
        reports_dir: Path,
        lock_path: Path,
        secrets: EnvSecrets | None = None,
        ocr_provider: OcrProvider | None = None,
        report_fn: Callable[[Database, int, Path, bool], tuple[Path, Path]] | None = None,
        retention_fn: Callable[[Path, int], int] | None = None,
        notify_fn: Callable[[dict[str, Any], list[dict[str, Any]], dict[str, str], EnvSecrets], list[str]] | None = None,
        chrome_render_fn: Callable[[str, int, bool], bytes | None] | None = None,
    ) -> None:
        self.db = db
        self.reports_dir = Path(reports_dir)
        self.lock_path = Path(lock_path)
        self.secrets = secrets or EnvSecrets()
        self.ocr_provider = ocr_provider
        self._report_fn = report_fn if report_fn is not None else export_reports
        self._retention_fn = retention_fn if retention_fn is not None else purge_old_reports
        self._notify_fn = notify_fn if notify_fn is not None else send_notifications
        self._chrome_render_fn = chrome_render_fn if chrome_render_fn is not None else render_dom_with_chrome

    def _resolve_ocr_provider(self, settings: dict[str, str]) -> OcrProvider | None:
        if self.ocr_provider is not None:
            return self.ocr_provider
        if settings.get("enable_ocr_fallback", "false").lower() == "true" and is_ocr_available():
            return TesseractOcrProvider(
                lang=settings.get("ocr_lang", "vie"),
                max_pages=int(settings.get("ocr_max_pages", "5") or 5),
            )
        return None

    def ocr_pending_pdfs(
        self,
        portal_ids: list[int] | None = None,
        triggered_by: str = "cli",
        progress_cb: Callable[[ProgressEvent], None] | None = None,
    ) -> dict[str, int]:
        """Fetch and OCR all open ``needs_ocr`` PDFs in ``unparsed_items`` and record newly uncovered findings."""
        with ScanLock(self.lock_path):
            settings = self.db.get_settings()
            active_ocr = self.ocr_provider
            if active_ocr is None and is_ocr_available():
                active_ocr = TesseractOcrProvider(
                    lang=settings.get("ocr_lang", "vie"),
                    max_pages=int(settings.get("ocr_max_pages", "5") or 5),
                )
            if active_ocr is None:
                return {"processed": 0, "ocr_succeeded": 0, "ocr_failed": 0, "findings_new": 0, "run_id": 0}

            items = self.db.list_unparsed_items(status="new", reason="needs_ocr")
            if portal_ids is not None:
                wanted = {int(pid) for pid in portal_ids}
                items = [u for u in items if int(u["portal_id"]) in wanted]
            if not items:
                return {"processed": 0, "ocr_succeeded": 0, "ocr_failed": 0, "findings_new": 0, "run_id": 0}

            by_portal: dict[int, list[dict[str, Any]]] = {}
            for u in items:
                by_portal.setdefault(int(u["portal_id"]), []).append(u)

            keywords, exclusions = _load_rules(self.db)
            rules_fp = self.db.compute_rules_fingerprint()
            store_snippets = settings.get("store_snippets", "true").lower() == "true"
            use_blob_cache = settings.get("enable_cross_portal_blob_cache", "true").lower() == "true"
            downgrade_ctx = settings.get("downgrade_public_context", "true").lower() == "true"
            timeout_sec = int(settings.get("request_timeout_sec", "20"))
            max_file_mb = int(settings.get("max_file_mb", "25"))
            max_zip_mb = int(settings.get("max_zip_uncompressed_mb", "50"))
            max_zip_files = int(settings.get("max_zip_files", "30"))
            max_workers = max(1, min(int(settings.get("max_concurrent_portals", "4")), len(by_portal)))

            run_id = self.db.create_scan_run(
                mode="ocr",
                force_rescan=True,
                triggered_by=triggered_by,
                portals_total=len(by_portal),
            )

            totals = {"processed": 0, "ocr_succeeded": 0, "ocr_failed": 0, "findings_new": 0, "errors": 0}

            def _process_portal_backlog(pid: int, p_items: list[dict[str, Any]]) -> tuple[str, dict[str, int]]:
                portal = self.db.get_portal(pid)
                if not portal:
                    return f"Portal #{pid}", {"processed": 0, "ocr_succeeded": 0, "ocr_failed": 0, "findings_new": 0, "errors": 0}
                local = {"processed": 0, "ocr_succeeded": 0, "ocr_failed": 0, "findings_new": 0, "errors": 0}
                p_stats = _PortalStats()
                with PortalClient(portal, timeout_sec=timeout_sec, max_file_mb=max_file_mb) as client:
                    for item in p_items:
                        raw_url = str(item["url"])
                        base_asset_url = raw_url.split("#", 1)[0]
                        parent_url = str(item.get("parent_page_url") or "")
                        local["processed"] += 1
                        res = client.fetch(base_asset_url, allow_asset_domains=True)
                        if res.error_reason is not None or res.status_code >= 400:
                            local["ocr_failed"] += 1
                            local["errors"] += 1
                            continue
                        raw_sha256 = _sha256_bytes(res.body)
                        kind = detect_kind(res.body, res.content_type, res.final_url, res.content_disposition)
                        docs: list[ExtractedDocument] | None = None
                        if use_blob_cache and store_snippets and kind != "zip":
                            blob = self.db.get_scanned_blob(raw_sha256)
                            if blob and int(blob.get("ocr_applied", 0)) == 1 and not blob.get("warning") and blob.get("extracted_text"):
                                docs = [
                                    ExtractedDocument(
                                        source_type=str(blob["kind"]),
                                        text=str(blob["extracted_text"]),
                                        title="",
                                        sub_path="",
                                        warning="",
                                        detail=str(blob.get("detail") or ""),
                                    )
                                ]
                        if docs is None:
                            docs = extract_content(
                                res.body,
                                kind,
                                max_zip_uncompressed_mb=max_zip_mb,
                                max_zip_files=max_zip_files,
                                ocr_provider=active_ocr,
                            )
                        combined = "\n".join(d.text for d in docs if d.text)
                        still_needs_ocr = any(d.warning == "needs_ocr" for d in docs)
                        if combined and not still_needs_ocr:
                            local["ocr_succeeded"] += 1
                            if use_blob_cache and store_snippets and kind != "zip" and len(docs) == 1 and not docs[0].warning:
                                self.db.upsert_scanned_blob(
                                    {
                                        "raw_sha256": raw_sha256,
                                        "kind": docs[0].source_type,
                                        "ocr_applied": 1,
                                        "extracted_text": docs[0].text,
                                        "warning": "",
                                        "detail": docs[0].detail,
                                    }
                                )
                            self.db.resolve_unparsed_item(
                                pid,
                                raw_url,
                                "needs_ocr",
                                f"Đã OCR tiếng Việt ({len(combined)} ký tự)",
                            )
                            self.db.upsert_seen_url(
                                {
                                    "portal_id": pid,
                                    "url": base_asset_url,
                                    "url_type": "file",
                                    "etag": res.etag,
                                    "last_modified": res.last_modified,
                                    "content_hash": _sha256_text(combined),
                                    "raw_sha256": raw_sha256,
                                    "ocr_applied": 1,
                                    "is_hub": 0,
                                    "rules_fingerprint": rules_fp,
                                    "last_status": res.status_code,
                                    "error_message": "",
                                }
                            )
                            before = p_stats.findings_new
                            for doc in docs:
                                if doc.text:
                                    self._match_and_record(
                                        run_id,
                                        pid,
                                        base_asset_url,
                                        parent_url,
                                        doc,
                                        _sha256_text(doc.text),
                                        keywords,
                                        exclusions,
                                        store_snippets,
                                        p_stats,
                                        downgrade_public_context=downgrade_ctx,
                                    )
                            local["findings_new"] += p_stats.findings_new - before
                        else:
                            local["ocr_failed"] += 1
                p_status = "alert" if local["findings_new"] > 0 else ("error" if local["errors"] > 0 else "ok")
                self.db.record_scan_run_portal(
                    run_id,
                    pid,
                    {
                        "status": p_status,
                        "pages_scanned": 0,
                        "files_scanned": local["processed"],
                        "findings_new": local["findings_new"],
                        "errors_count": local["errors"],
                        "needs_ocr_count": local["ocr_failed"],
                    },
                )
                return str(portal["name"]), local

            done = 0
            try:
                with ThreadPoolExecutor(max_workers=max_workers) as pool:
                    futs = {
                        pool.submit(_process_portal_backlog, pid, p_items): pid
                        for pid, p_items in by_portal.items()
                    }
                    for fut in as_completed(futs):
                        done += 1
                        pname, loc = fut.result()
                        for k in totals:
                            totals[k] += loc[k]
                        if progress_cb:
                            progress_cb(
                                ProgressEvent(
                                    portal_name=pname,
                                    done_portals=done,
                                    total_portals=len(by_portal),
                                    pages_scanned=0,
                                    files_scanned=totals["processed"],
                                    findings_new=totals["findings_new"],
                                    message=(
                                        f"OCR {pname}: {loc['ocr_succeeded']}/{loc['processed']} PDF đọc được, "
                                        f"+{loc['findings_new']} cảnh báo mới"
                                    ),
                                )
                            )

                self.db.finish_scan_run(
                    run_id,
                    "completed",
                    {
                        "pages_scanned": 0,
                        "files_scanned": totals["processed"],
                        "findings_new": totals["findings_new"],
                        "findings_removed_suspected": 0,
                        "needs_ocr_count": totals["ocr_failed"],
                        "errors_count": totals["errors"],
                        "report_xlsx_path": None,
                        "report_html_path": None,
                    },
                )
                if self._report_fn is not None:
                    xlsx_path, html_path = self._report_fn(self.db, run_id, self.reports_dir, store_snippets)
                    self.db.update_scan_run_reports(run_id, str(xlsx_path), str(html_path))
            except Exception:
                self.db.finish_scan_run(
                    run_id,
                    "failed",
                    {
                        "pages_scanned": 0,
                        "files_scanned": totals["processed"],
                        "findings_new": totals["findings_new"],
                        "findings_removed_suspected": 0,
                        "needs_ocr_count": totals["ocr_failed"],
                        "errors_count": totals["errors"] + 1,
                        "report_xlsx_path": None,
                        "report_html_path": None,
                    },
                )
                raise

            return {
                "processed": totals["processed"],
                "ocr_succeeded": totals["ocr_succeeded"],
                "ocr_failed": totals["ocr_failed"],
                "findings_new": totals["findings_new"],
                "run_id": run_id,
            }

    def run_scan(
        self,
        mode: str = "incremental",
        portal_ids: list[int] | None = None,
        force_rescan: bool = False,
        triggered_by: str = "cli",
        notify: bool = True,
        progress_cb: Callable[[ProgressEvent], None] | None = None,
    ) -> int:
        if mode not in {"incremental", "deep"}:
            raise ValueError(f"Invalid mode: {mode}")

        with ScanLock(self.lock_path):
            settings = self.db.get_settings()
            active_ocr = self._resolve_ocr_provider(settings)
            portals = self.db.list_portals(enabled_only=True)
            if portal_ids is not None:
                wanted = {int(pid) for pid in portal_ids}
                portals = [p for p in self.db.list_portals(enabled_only=False) if int(p["id"]) in wanted]

            keywords, exclusions = _load_rules(self.db)
            rules_fp = self.db.compute_rules_fingerprint()
            run_id = self.db.create_scan_run(
                mode=mode,
                force_rescan=force_rescan,
                triggered_by=triggered_by,
                portals_total=len(portals),
            )

            max_workers = max(1, int(settings.get("max_concurrent_portals", "4")))
            total_stats = _PortalStats()
            portal_failures = 0
            done = 0

            try:
                if portals:
                    with ThreadPoolExecutor(max_workers=min(max_workers, len(portals))) as pool:
                        futures = {
                            pool.submit(
                                self._scan_portal,
                                run_id,
                                portal,
                                mode,
                                force_rescan,
                                keywords,
                                exclusions,
                                settings,
                                active_ocr,
                                rules_fp,
                            ): portal
                            for portal in portals
                        }
                        for fut in as_completed(futures):
                            portal = futures[fut]
                            done += 1
                            try:
                                st = fut.result()
                                total_stats.pages_scanned += st.pages_scanned
                                total_stats.files_scanned += st.files_scanned
                                total_stats.pages_skipped += st.pages_skipped
                                total_stats.files_skipped += st.files_skipped
                                total_stats.findings_new += st.findings_new
                                total_stats.findings_removed_suspected += st.findings_removed_suspected
                                total_stats.needs_ocr_count += st.needs_ocr_count
                                total_stats.errors_count += st.errors_count
                                if st.root_failed:
                                    portal_failures += 1
                                p_status = (
                                    "failed"
                                    if st.root_failed
                                    else ("alert" if st.findings_new > 0 else ("error" if st.errors_count > 0 else "ok"))
                                )
                                self.db.record_scan_run_portal(
                                    run_id,
                                    int(portal["id"]),
                                    {
                                        "status": p_status,
                                        "pages_scanned": st.pages_scanned,
                                        "files_scanned": st.files_scanned,
                                        "pages_skipped": st.pages_skipped,
                                        "files_skipped": st.files_skipped,
                                        "findings_new": st.findings_new,
                                        "errors_count": st.errors_count,
                                        "needs_ocr_count": st.needs_ocr_count,
                                    },
                                )
                                skip_note = (
                                    f" (bỏ qua {st.pages_skipped} trang/{st.files_skipped} file cũ)"
                                    if (st.pages_skipped or st.files_skipped)
                                    else ""
                                )
                                msg = f"Xong {portal['name']}: +{st.findings_new} cảnh báo mới{skip_note}"
                            except Exception as exc:
                                portal_failures += 1
                                total_stats.errors_count += 1
                                self.db.record_scan_run_portal(
                                    run_id,
                                    int(portal["id"]),
                                    {"status": "failed", "errors_count": 1},
                                )
                                msg = f"Lỗi {portal['name']}: {exc}"

                            if progress_cb:
                                progress_cb(
                                    ProgressEvent(
                                        portal_name=str(portal["name"]),
                                        done_portals=done,
                                        total_portals=len(portals),
                                        pages_scanned=total_stats.pages_scanned,
                                        files_scanned=total_stats.files_scanned,
                                        findings_new=total_stats.findings_new,
                                        message=msg,
                                        pages_skipped=total_stats.pages_skipped,
                                        files_skipped=total_stats.files_skipped,
                                    )
                                )

                if not portals:
                    status = "completed"
                elif portal_failures == len(portals):
                    status = "failed"
                elif portal_failures > 0:
                    status = "partial"
                else:
                    status = "completed"

                final_stats: dict[str, Any] = {
                    "pages_scanned": total_stats.pages_scanned,
                    "files_scanned": total_stats.files_scanned,
                    "pages_skipped": total_stats.pages_skipped,
                    "files_skipped": total_stats.files_skipped,
                    "findings_new": total_stats.findings_new,
                    "findings_removed_suspected": total_stats.findings_removed_suspected,
                    "needs_ocr_count": total_stats.needs_ocr_count,
                    "errors_count": total_stats.errors_count,
                    "report_xlsx_path": None,
                    "report_html_path": None,
                }
                self.db.finish_scan_run(run_id, status, final_stats)

                store_snippets = settings.get("store_snippets", "true").lower() == "true"
                report_fn = self._report_fn
                if report_fn is not None:
                    xlsx_path, html_path = report_fn(self.db, run_id, self.reports_dir, store_snippets)
                    self.db.update_scan_run_reports(run_id, str(xlsx_path), str(html_path))

                retention_days = int(settings.get("report_retention_days", "90") or 0)
                if self._retention_fn is not None and retention_days > 0:
                    self._retention_fn(self.reports_dir, retention_days)

                if notify and self._notify_fn is not None:
                    run_row = self.db.get_scan_run(run_id) or {}
                    new_findings = self.db.list_findings({"scan_run_id": run_id})
                    try:
                        notify_errors = self._notify_fn(run_row, new_findings, settings, self.secrets) or []
                    except Exception as exc:
                        notify_errors = [f"Notify error: {exc}"]
                    for nerr in notify_errors:
                        print(f"[notify] {nerr}", file=sys.stderr)
                        if progress_cb:
                            progress_cb(
                                ProgressEvent(
                                    portal_name="Thông báo",
                                    done_portals=len(portals),
                                    total_portals=len(portals),
                                    pages_scanned=total_stats.pages_scanned,
                                    files_scanned=total_stats.files_scanned,
                                    findings_new=total_stats.findings_new,
                                    message=f"Cảnh báo thông báo: {nerr}",
                                    pages_skipped=total_stats.pages_skipped,
                                    files_skipped=total_stats.files_skipped,
                                )
                            )
            except Exception:
                self.db.finish_scan_run(
                    run_id,
                    "failed",
                    {
                        "pages_scanned": total_stats.pages_scanned,
                        "files_scanned": total_stats.files_scanned,
                        "pages_skipped": total_stats.pages_skipped,
                        "files_skipped": total_stats.files_skipped,
                        "findings_new": total_stats.findings_new,
                        "findings_removed_suspected": total_stats.findings_removed_suspected,
                        "needs_ocr_count": total_stats.needs_ocr_count,
                        "errors_count": total_stats.errors_count + 1,
                        "report_xlsx_path": None,
                        "report_html_path": None,
                    },
                )
                raise

            return run_id

    def _scan_portal(
        self,
        run_id: int,
        portal: dict[str, Any],
        mode: str,
        force_rescan: bool,
        keywords: list[KeywordRule],
        exclusions: list[ExclusionRule],
        settings: dict[str, str],
        active_ocr: OcrProvider | None = None,
        rules_fingerprint: str = "",
    ) -> _PortalStats:
        stats = _PortalStats()
        portal_id = int(portal["id"])
        base_url = canonicalize_url(str(portal["base_url"])) or str(portal["base_url"])
        timeout_sec = int(settings.get("request_timeout_sec", "20"))
        max_file_mb = int(settings.get("max_file_mb", "25"))
        max_zip_mb = int(settings.get("max_zip_uncompressed_mb", "50"))
        max_zip_files = int(settings.get("max_zip_files", "30"))
        store_snippets = settings.get("store_snippets", "true").lower() == "true"
        downgrade_ctx = settings.get("downgrade_public_context", "true").lower() == "true"
        enable_js_fallback = settings.get("enable_js_render_fallback", "false").lower() == "true"
        raw_skip_mode = str(settings.get("skip_scanned_mode", "strict")).strip().lower()
        skip_mode = raw_skip_mode if raw_skip_mode in {"strict", "etag_check", "off"} else "strict"
        use_blob_cache = settings.get("enable_cross_portal_blob_cache", "true").lower() == "true"
        verify_tls = bool(portal.get("verify_tls", True))
        allowed_assets = list(portal.get("allowed_asset_domains") or [])
        configured_seeds = {
            c
            for sp in (portal.get("seed_paths") or [])
            if (c := canonicalize_url(str(sp), base_url))
        }
        rules_fp = rules_fingerprint or self.db.compute_rules_fingerprint()
        open_finding_urls = self.db.list_open_finding_urls(portal_id)
        open_needs_ocr_urls = self.db.list_open_unparsed_urls(portal_id, "needs_ocr")
        open_js_warning_urls = self.db.list_open_unparsed_urls(portal_id, "js_warning")

        max_pages = (
            int(portal.get("incremental_max_pages", 40))
            if mode == "incremental"
            else int(portal.get("max_pages", 100))
        )
        max_depth = 1 if mode == "incremental" else int(portal.get("max_depth", 2))

        with PortalClient(portal, timeout_sec=timeout_sec, max_file_mb=max_file_mb) as client:
            queue: list[tuple[int, int, int, str]] = []
            seq = 0
            queued_pages: set[str] = set()
            queued_assets: list[tuple[str, str]] = []
            seen_asset_set: set[str] = set()

            def _enqueue_page(
                raw_url: str,
                depth: int,
                anchor_text: str = "",
                priority_override: int | None = None,
            ) -> None:
                nonlocal seq
                canon = canonicalize_url(raw_url, base_url)
                if not canon or not is_same_host(canon, base_url):
                    return
                if canon in queued_pages:
                    return
                if _looks_like_asset_url(canon):
                    _enqueue_asset(canon, base_url)
                    return
                queued_pages.add(canon)
                prio = priority_override if priority_override is not None else score_page_link(canon, anchor_text)
                seq += 1
                heapq.heappush(queue, (prio, depth, seq, canon))

            def _enqueue_asset(raw_url: str, parent: str) -> None:
                canon = canonicalize_url(raw_url, parent)
                if not canon or not is_allowed_asset(canon, base_url, allowed_assets):
                    return
                if canon not in seen_asset_set and len(queued_assets) < _MAX_DISCOVERED_ASSETS_PER_PORTAL:
                    seen_asset_set.add(canon)
                    queued_assets.append((canon, parent))

            _enqueue_page(base_url, 0, priority_override=-1)
            feeds_loaded = False
            root_checked = False
            checked_urls: set[str] = set()
            fetch_attempts = 0
            max_fetch_attempts = max(max_pages * 3, max_pages + 5)

            while queue and stats.pages_scanned < max_pages and fetch_attempts < max_fetch_attempts:
                _prio, depth, _seq, page_url = heapq.heappop(queue)
                seen = self.db.get_seen_url(portal_id, page_url)
                is_hub = is_hub_page_url(page_url, base_url, configured_seeds)
                js_retry = enable_js_fallback and (page_url in open_js_warning_urls)
                needs_ocr_retry = active_ocr is not None and (page_url in open_needs_ocr_urls)
                has_open_finding = page_url in open_finding_urls
                already_scanned_ok = (
                    seen is not None
                    and int(seen.get("last_status", 0)) == 200
                    and bool(seen.get("content_hash"))
                    and not seen.get("error_message")
                )
                if (
                    not force_rescan
                    and skip_mode == "strict"
                    and not is_hub
                    and already_scanned_ok
                    and not has_open_finding
                    and not js_retry
                    and not needs_ocr_retry
                ):
                    if seen and seen.get("url_type") == "file":
                        stats.files_skipped += 1
                    else:
                        stats.pages_skipped += 1
                    checked_urls.add(page_url)
                    continue

                fetch_attempts += 1
                eff_force_page = force_rescan or js_retry or needs_ocr_retry or skip_mode == "off"
                etag = "" if eff_force_page else (seen["etag"] if seen else "")
                last_mod = "" if eff_force_page else (seen["last_modified"] if seen else "")

                res = client.fetch(page_url, etag=etag, last_modified=last_mod, allow_asset_domains=False)
                if not root_checked and page_url == base_url:
                    root_checked = True
                    if res.error_reason is not None or res.status_code >= 400:
                        stats.root_failed = True

                if res.error_reason is not None:
                    stats.errors_count += 1
                    self.db.record_unparsed_item(
                        {
                            "portal_id": portal_id,
                            "url": page_url,
                            "parent_page_url": "",
                            "source_type": "html",
                            "reason": res.error_reason,
                            "detail": res.error_detail,
                        }
                    )
                    continue

                if res.not_modified:
                    stats.pages_skipped += 1
                    self.db.touch_seen_url(portal_id, page_url, etag=res.etag, last_modified=res.last_modified)
                    checked_urls.add(page_url)
                    continue

                if res.status_code >= 400:
                    if res.status_code in {404, 410}:
                        open_rows = [
                            f for f in self.db.list_open_findings_for_portal(portal_id)
                            if f["url"] == page_url and not f["removed_detected_at"]
                        ]
                        if open_rows:
                            ts = utc_now_iso()
                            for row in open_rows:
                                self.db.mark_finding_removed_suspected(int(row["id"]), ts)
                                stats.findings_removed_suspected += 1
                            checked_urls.add(page_url)
                            continue
                    stats.errors_count += 1
                    self.db.record_unparsed_item(
                        {
                            "portal_id": portal_id,
                            "url": page_url,
                            "parent_page_url": "",
                            "source_type": "html",
                            "reason": "http_error",
                            "detail": f"HTTP {res.status_code}",
                        }
                    )
                    continue

                checked_urls.add(page_url)
                kind = detect_kind(res.body, res.content_type, res.final_url, res.content_disposition)
                if kind != "html":
                    needs_ocr_retry = active_ocr is not None and (page_url in open_needs_ocr_urls)
                    eff_force_bin = force_rescan or needs_ocr_retry or skip_mode == "off"
                    processed = self._process_binary_payload(
                        run_id, portal_id, page_url, "", res, kind, seen, eff_force_bin,
                        keywords, exclusions, store_snippets, max_zip_mb, max_zip_files, stats,
                        active_ocr=active_ocr, downgrade_public_context=downgrade_ctx,
                        use_blob_cache=use_blob_cache, rules_fingerprint=rules_fp,
                    )
                    if processed:
                        stats.files_scanned += 1
                    continue

                stats.pages_scanned += 1
                parsed = parse_html(res.body, res.final_url, res.content_type)
                if parsed.doc.warning == "js_warning" and enable_js_fallback and self._chrome_render_fn is not None:
                    rendered = self._chrome_render_fn(res.final_url, min(timeout_sec, 12), verify_tls)
                    if rendered:
                        reparsed = parse_html(rendered, res.final_url, "text/html; charset=utf-8")
                        if len(reparsed.doc.text) >= 50 or reparsed.page_links or reparsed.asset_links:
                            parsed = reparsed

                if parsed.doc.warning:
                    self.db.record_unparsed_item(
                        {
                            "portal_id": portal_id,
                            "url": page_url,
                            "parent_page_url": "",
                            "source_type": "html",
                            "reason": parsed.doc.warning,
                            "detail": parsed.doc.detail,
                        }
                    )
                elif js_retry:
                    self.db.resolve_unparsed_item(
                        portal_id,
                        page_url,
                        "js_warning",
                        "Đã đọc được nội dung bằng Chrome headless",
                    )

                raw_sha256 = _sha256_bytes(res.body)
                content_hash = _sha256_text(parsed.doc.text)
                unchanged = (
                    not eff_force_page
                    and seen is not None
                    and seen["content_hash"] == content_hash
                )
                self.db.upsert_seen_url(
                    {
                        "portal_id": portal_id,
                        "url": page_url,
                        "url_type": "html",
                        "etag": res.etag,
                        "last_modified": res.last_modified,
                        "content_hash": content_hash,
                        "raw_sha256": raw_sha256,
                        "ocr_applied": 0,
                        "is_hub": is_hub,
                        "rules_fingerprint": rules_fp,
                        "last_status": res.status_code,
                        "error_message": "",
                    }
                )
                if not unchanged:
                    self._match_and_record(
                        run_id, portal_id, page_url, "", parsed.doc, content_hash,
                        keywords, exclusions, store_snippets, stats,
                        downgrade_public_context=downgrade_ctx,
                    )
                self._verify_open_findings_for_docs(
                    portal_id, page_url, [parsed.doc], keywords, exclusions, stats,
                    downgrade_public_context=downgrade_ctx,
                )

                if mode == "incremental" and not feeds_loaded and page_url == base_url:
                    feeds_loaded = True
                    for u in discover_feed_urls(client, base_url, list(portal.get("seed_paths") or [])):
                        _enqueue_page(u, 1, priority_override=0 if u in configured_seeds else None)
                if depth < max_depth:
                    for link in parsed.page_links:
                        _enqueue_page(link, depth + 1, anchor_text=parsed.page_link_texts.get(link, ""))
                for asset in parsed.asset_links:
                    _enqueue_asset(asset, page_url)

            # Ensure pending needs_ocr assets are retried automatically when OCR is enabled,
            # even if their parent leaf HTML page was skipped in strict mode.
            if active_ocr is not None and open_needs_ocr_urls:
                for u in self.db.list_unparsed_items(status="new", portal_id=portal_id, reason="needs_ocr"):
                    base_u = str(u["url"]).split("#", 1)[0]
                    if base_u in checked_urls:
                        continue
                    parent_u = str(u.get("parent_page_url") or base_url)
                    _enqueue_asset(base_u, parent_u)

            # Prioritize unseen / errored / needs_ocr assets so old scanned files never crowd out new ones.
            asset_seen_map: dict[str, dict[str, Any] | None] = {
                a_url: self.db.get_seen_url(portal_id, a_url)
                for a_url, _ in queued_assets
            }

            def _asset_priority(item: tuple[str, str]) -> int:
                a_url = item[0]
                if active_ocr is not None and a_url in open_needs_ocr_urls:
                    return 0
                s_row = asset_seen_map.get(a_url)
                if (
                    s_row is None
                    or int(s_row.get("last_status", 0)) != 200
                    or not s_row.get("content_hash")
                    or s_row.get("error_message")
                ):
                    return 0
                if a_url in open_finding_urls:
                    return 1
                return 2

            queued_assets.sort(key=_asset_priority)

            # Process discovered attachments
            assets_fetched = 0
            for asset_url, parent_url in queued_assets:
                seen = asset_seen_map.get(asset_url)
                needs_ocr_retry = active_ocr is not None and (asset_url in open_needs_ocr_urls)
                has_open_finding = asset_url in open_finding_urls
                eff_force = force_rescan or needs_ocr_retry or skip_mode == "off"
                already_scanned_ok = (
                    seen is not None
                    and int(seen.get("last_status", 0)) == 200
                    and bool(seen.get("content_hash"))
                    and not seen.get("error_message")
                )
                if not eff_force and already_scanned_ok and not has_open_finding:
                    if skip_mode == "strict":
                        stats.files_skipped += 1
                        checked_urls.add(asset_url)
                        continue
                    if skip_mode == "etag_check" and not seen["etag"] and not seen["last_modified"]:
                        stats.files_skipped += 1
                        checked_urls.add(asset_url)
                        continue

                if assets_fetched >= _MAX_ASSETS_PER_PORTAL:
                    continue
                assets_fetched += 1

                etag = "" if eff_force else (seen["etag"] if seen else "")
                last_mod = "" if eff_force else (seen["last_modified"] if seen else "")
                res = client.fetch(asset_url, etag=etag, last_modified=last_mod, allow_asset_domains=True)
                if res.error_reason is not None:
                    stats.errors_count += 1
                    self.db.record_unparsed_item(
                        {
                            "portal_id": portal_id,
                            "url": asset_url,
                            "parent_page_url": parent_url,
                            "source_type": "file",
                            "reason": res.error_reason,
                            "detail": res.error_detail,
                        }
                    )
                    continue
                if res.not_modified:
                    stats.files_skipped += 1
                    self.db.touch_seen_url(portal_id, asset_url, etag=res.etag, last_modified=res.last_modified)
                    checked_urls.add(asset_url)
                    continue
                if res.status_code >= 400:
                    if res.status_code in {404, 410}:
                        open_rows = [
                            f for f in self.db.list_open_findings_for_portal(portal_id)
                            if f["url"] == asset_url and not f["removed_detected_at"]
                        ]
                        if open_rows:
                            ts = utc_now_iso()
                            for row in open_rows:
                                self.db.mark_finding_removed_suspected(int(row["id"]), ts)
                                stats.findings_removed_suspected += 1
                            checked_urls.add(asset_url)
                            continue
                    stats.errors_count += 1
                    self.db.record_unparsed_item(
                        {
                            "portal_id": portal_id,
                            "url": asset_url,
                            "parent_page_url": parent_url,
                            "source_type": "file",
                            "reason": "http_error",
                            "detail": f"HTTP {res.status_code}",
                        }
                    )
                    continue

                checked_urls.add(asset_url)
                kind = detect_kind(res.body, res.content_type, res.final_url, res.content_disposition)
                processed = self._process_binary_payload(
                    run_id, portal_id, asset_url, parent_url, res, kind, seen, eff_force,
                    keywords, exclusions, store_snippets, max_zip_mb, max_zip_files, stats,
                    active_ocr=active_ocr, downgrade_public_context=downgrade_ctx,
                    use_blob_cache=use_blob_cache, rules_fingerprint=rules_fp,
                )
                if processed:
                    stats.files_scanned += 1

            # Re-verify open findings (even if they rotated off the homepage)
            if mode == "incremental":
                self._recheck_open_findings(
                    client, portal_id, allowed_assets, keywords, exclusions,
                    max_zip_mb, max_zip_files, checked_urls, stats,
                    active_ocr=active_ocr, downgrade_public_context=downgrade_ctx,
                )

        self.db.mark_portal_scanned(portal_id, utc_now_iso())
        return stats

    def _process_binary_payload(
        self,
        run_id: int,
        portal_id: int,
        url: str,
        parent_url: str,
        res: Any,
        kind: str,
        seen: dict[str, Any] | None,
        force_rescan: bool,
        keywords: list[KeywordRule],
        exclusions: list[ExclusionRule],
        store_snippets: bool,
        max_zip_mb: int,
        max_zip_files: int,
        stats: _PortalStats,
        active_ocr: OcrProvider | None = None,
        downgrade_public_context: bool = True,
        use_blob_cache: bool = True,
        rules_fingerprint: str = "",
    ) -> bool:
        ocr_to_use = active_ocr if active_ocr is not None else self.ocr_provider
        raw_sha256 = _sha256_bytes(res.body)

        # Layer 2: Same-portal raw bytes short-circuit BEFORE extraction/OCR.
        if (
            not force_rescan
            and seen is not None
            and bool(seen.get("raw_sha256"))
            and seen.get("raw_sha256") == raw_sha256
            and bool(seen.get("content_hash"))
            and (ocr_to_use is None or int(seen.get("ocr_applied", 0)) == 1)
        ):
            stats.files_skipped += 1
            self.db.touch_seen_url(portal_id, url, etag=res.etag, last_modified=res.last_modified)
            return False

        # Layer 3: Cross-portal extracted/OCR text cache by raw_sha256 (only when store_snippets=true).
        docs: list[ExtractedDocument] | None = None
        if use_blob_cache and store_snippets and kind != "zip":
            blob = self.db.get_scanned_blob(raw_sha256)
            if (
                blob is not None
                and not blob.get("warning")
                and bool(blob.get("extracted_text"))
                and (int(blob.get("ocr_applied", 0)) == 1 or ocr_to_use is None)
            ):
                docs = [
                    ExtractedDocument(
                        source_type=str(blob["kind"]),
                        text=str(blob["extracted_text"]),
                        title="",
                        sub_path="",
                        warning="",
                        detail=str(blob.get("detail") or ""),
                    )
                ]

        if docs is None:
            docs = extract_content(
                res.body,
                kind,
                max_zip_uncompressed_mb=max_zip_mb,
                max_zip_files=max_zip_files,
                ocr_provider=ocr_to_use,
            )

        still_needs_ocr = any(d.warning == "needs_ocr" for d in docs)
        ocr_applied = 0 if still_needs_ocr else 1
        if (
            use_blob_cache
            and store_snippets
            and kind != "zip"
            and len(docs) == 1
            and not docs[0].warning
            and docs[0].text
        ):
            self.db.upsert_scanned_blob(
                {
                    "raw_sha256": raw_sha256,
                    "kind": docs[0].source_type,
                    "ocr_applied": ocr_applied,
                    "extracted_text": docs[0].text,
                    "warning": "",
                    "detail": docs[0].detail,
                }
            )

        combined_text = "\n".join(d.text for d in docs if d.text)
        content_hash = _sha256_text(combined_text) if combined_text else _sha256_text(f"empty:{kind}:{len(res.body)}")
        unchanged = (
            not force_rescan
            and seen is not None
            and seen["content_hash"] == content_hash
        )
        self.db.upsert_seen_url(
            {
                "portal_id": portal_id,
                "url": url,
                "url_type": "file",
                "etag": res.etag,
                "last_modified": res.last_modified,
                "content_hash": content_hash,
                "raw_sha256": raw_sha256,
                "ocr_applied": ocr_applied,
                "is_hub": 0,
                "rules_fingerprint": rules_fingerprint,
                "last_status": res.status_code,
                "error_message": "",
            }
        )
        for doc in docs:
            item_url = f"{url}#{doc.sub_path}" if doc.sub_path else url
            if doc.warning:
                inserted = self.db.record_unparsed_item(
                    {
                        "portal_id": portal_id,
                        "url": item_url,
                        "parent_page_url": parent_url,
                        "source_type": doc.source_type,
                        "reason": doc.warning,
                        "detail": doc.detail,
                    }
                )
                if inserted and doc.warning == "needs_ocr":
                    stats.needs_ocr_count += 1
            elif doc.source_type.endswith("pdf") and doc.text and ocr_to_use is not None:
                self.db.resolve_unparsed_item(
                    portal_id,
                    item_url,
                    "needs_ocr",
                    f"Đã tự động OCR ({len(doc.text)} ký tự)",
                )
            if not unchanged and doc.text:
                doc_hash = _sha256_text(doc.text)
                self._match_and_record(
                    run_id, portal_id, url, parent_url, doc, doc_hash,
                    keywords, exclusions, store_snippets, stats,
                    downgrade_public_context=downgrade_public_context,
                )
        if not any(d.warning in {"parse_error", "unsupported_no_converter", "unsupported_archive", "archive_encrypted", "archive_limit_exceeded", "needs_ocr"} for d in docs):
            self._verify_open_findings_for_docs(
                portal_id, url, docs, keywords, exclusions, stats,
                downgrade_public_context=downgrade_public_context,
            )
        return True

    def _verify_open_findings_for_docs(
        self,
        portal_id: int,
        url: str,
        docs: list[ExtractedDocument],
        keywords: list[KeywordRule],
        exclusions: list[ExclusionRule],
        stats: _PortalStats,
        downgrade_public_context: bool = True,
    ) -> None:
        open_rows = [
            f for f in self.db.list_open_findings_for_portal(portal_id)
            if f["url"] == url and not f["removed_detected_at"]
        ]
        if not open_rows:
            return
        matched_ids: set[int] = set()
        for d in docs:
            if d.text:
                for m in match_document(
                    d.text,
                    d.source_type,
                    keywords,
                    exclusions,
                    store_snippets=False,
                    downgrade_public_context=downgrade_public_context,
                ):
                    matched_ids.add(m.keyword_id)
        ts = utc_now_iso()
        for row in open_rows:
            if int(row["keyword_id"]) not in matched_ids:
                self.db.mark_finding_removed_suspected(int(row["id"]), ts)
                stats.findings_removed_suspected += 1

    def _match_and_record(
        self,
        run_id: int,
        portal_id: int,
        url: str,
        parent_url: str,
        doc: ExtractedDocument,
        content_hash: str,
        keywords: list[KeywordRule],
        exclusions: list[ExclusionRule],
        store_snippets: bool,
        stats: _PortalStats,
        downgrade_public_context: bool = True,
    ) -> None:
        matches = match_document(
            doc.text,
            doc.source_type,
            keywords,
            exclusions,
            store_snippets=store_snippets,
            downgrade_public_context=downgrade_public_context,
        )
        for m in matches:
            inserted = self.db.record_finding(
                {
                    "scan_run_id": run_id,
                    "portal_id": portal_id,
                    "url": url,
                    "source_type": doc.source_type,
                    "parent_page_url": parent_url,
                    "page_title": doc.title or doc.sub_path,
                    "keyword_id": m.keyword_id,
                    "rule_code": m.rule_code,
                    "severity": m.severity,
                    "match_count": m.match_count,
                    "snippet": m.snippet,
                    "content_hash": content_hash,
                }
            )
            if inserted:
                stats.findings_new += 1

    def _recheck_open_findings(
        self,
        client: PortalClient,
        portal_id: int,
        allowed_assets: list[str],
        keywords: list[KeywordRule],
        exclusions: list[ExclusionRule],
        max_zip_mb: int,
        max_zip_files: int,
        checked_urls: set[str],
        stats: _PortalStats,
        active_ocr: OcrProvider | None = None,
        downgrade_public_context: bool = True,
    ) -> None:
        open_findings = self.db.list_open_findings_for_portal(portal_id)
        by_url: dict[str, list[dict[str, Any]]] = {}
        for f in open_findings:
            if f["removed_detected_at"]:
                continue
            by_url.setdefault(str(f["url"]), []).append(f)

        ocr_to_use = active_ocr if active_ocr is not None else self.ocr_provider
        for url, rows in by_url.items():
            if url in checked_urls:
                continue
            seen = self.db.get_seen_url(portal_id, url)
            etag = seen["etag"] if seen else ""
            last_mod = seen["last_modified"] if seen else ""
            res = client.fetch(url, etag=etag, last_modified=last_mod, allow_asset_domains=True)
            if res.error_reason is not None:
                continue
            if res.not_modified:
                self.db.touch_seen_url(portal_id, url, etag=res.etag, last_modified=res.last_modified)
                continue
            if res.status_code in {404, 410}:
                ts = utc_now_iso()
                for row in rows:
                    self.db.mark_finding_removed_suspected(int(row["id"]), ts)
                    stats.findings_removed_suspected += 1
                continue
            if res.status_code == 200:
                raw_sha256 = _sha256_bytes(res.body)
                if seen is not None and bool(seen.get("raw_sha256")) and seen.get("raw_sha256") == raw_sha256:
                    self.db.touch_seen_url(portal_id, url, etag=res.etag, last_modified=res.last_modified)
                    continue
                kind = detect_kind(res.body, res.content_type, res.final_url, res.content_disposition)
                if kind == "html":
                    docs = [parse_html(res.body, res.final_url, res.content_type).doc]
                else:
                    docs = extract_content(
                        res.body,
                        kind,
                        max_zip_uncompressed_mb=max_zip_mb,
                        max_zip_files=max_zip_files,
                        ocr_provider=ocr_to_use,
                    )
                matched_ids: set[int] = set()
                for d in docs:
                    if d.text:
                        for m in match_document(
                            d.text,
                            d.source_type,
                            keywords,
                            exclusions,
                            store_snippets=False,
                            downgrade_public_context=downgrade_public_context,
                        ):
                            matched_ids.add(m.keyword_id)
                ts = utc_now_iso()
                for row in rows:
                    if int(row["keyword_id"]) not in matched_ids:
                        self.db.mark_finding_removed_suspected(int(row["id"]), ts)
                        stats.findings_removed_suspected += 1

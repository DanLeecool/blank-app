"""Comprehensive tests for 3-layer skip-already-scanned, cross-portal blob cache, and history management."""

from __future__ import annotations

import io
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import docx
from pypdf import PdfWriter
from streamlit.testing.v1 import AppTest

from bmnn_scanner.__main__ import main as cli_main
from bmnn_scanner.db import Database
from bmnn_scanner.extractors import OcrProvider
from bmnn_scanner.runner import ScanRunner, is_hub_page_url


def _make_docx(text: str) -> bytes:
    d = docx.Document()
    d.add_paragraph(text)
    buf = io.BytesIO()
    d.save(buf)
    return buf.getvalue()


def _make_blank_pdf(width: int = 200) -> bytes:
    w = PdfWriter()
    w.add_blank_page(width=width, height=200)
    buf = io.BytesIO()
    w.write(buf)
    return buf.getvalue()


class _CountingOcrProvider(OcrProvider):
    def __init__(self, text_by_bytes: dict[bytes, str] | None = None, default_text: str = "TỐI MẬT\nNội dung") -> None:
        self.calls: int = 0
        self.text_by_bytes = text_by_bytes or {}
        self.default_text = default_text

    def is_available(self) -> bool:
        return True

    def extract(self, data: bytes, mime_type: str = "application/pdf") -> str:
        self.calls += 1
        return self.text_by_bytes.get(data, self.default_text)


def _start_dynamic_server(routes: dict[str, tuple[int, bytes, str, dict[str, str]]], hit_counter: dict[str, int]):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_GET(self):
            path = self.path
            hit_counter[path] = hit_counter.get(path, 0) + 1
            entry = routes.get(path)
            if entry is None:
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            status, body, ctype, headers = entry
            inm = self.headers.get("If-None-Match")
            ims = self.headers.get("If-Modified-Since")
            if status == 200 and headers.get("ETag") and inm == headers["ETag"] and not headers.get("_ignore_conditional"):
                self.send_response(304)
                self.send_header("ETag", headers["ETag"])
                self.end_headers()
                return
            if status == 200 and headers.get("Last-Modified") and ims == headers["Last-Modified"] and not headers.get("_ignore_conditional"):
                self.send_response(304)
                self.send_header("Last-Modified", headers["Last-Modified"])
                self.end_headers()
                return
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            for k, v in headers.items():
                if not k.startswith("_"):
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def _init_db(tmp_path: Path) -> Database:
    db = Database(tmp_path / "data" / "scanner.db")
    db.init()
    db.upsert_keyword(
        {"rule_code": "BM-01", "label": "Toi mat", "pattern": "TỐI MẬT", "match_type": "exact", "severity": "high"}
    )
    db.upsert_keyword(
        {"rule_code": "BM-02", "label": "Tuyet mat", "pattern": "TUYỆT MẬT", "match_type": "exact", "severity": "high"}
    )
    return db


def test_is_hub_page_url_distinguishes_hubs_from_leaf_articles():
    base = "https://example.gov.vn"
    seeds = {"https://example.gov.vn/custom-docs"}
    # Hubs
    assert is_hub_page_url("https://example.gov.vn", base, seeds) is True
    assert is_hub_page_url("https://example.gov.vn/", base, seeds) is True
    assert is_hub_page_url("https://example.gov.vn/home.html", base, seeds) is True
    assert is_hub_page_url("https://example.gov.vn/custom-docs", base, seeds) is True
    assert is_hub_page_url("https://example.gov.vn/chuyen-muc-van-ban-c27-1.html", base, seeds) is True
    assert is_hub_page_url("https://example.gov.vn/cate-vb-15.html", base, seeds) is True
    assert is_hub_page_url("https://example.gov.vn/van-ban", base, seeds) is True
    assert is_hub_page_url("https://example.gov.vn/van-ban/", base, seeds) is True
    assert is_hub_page_url("https://example.gov.vn/tin-tuc?page=2", base, seeds) is True
    assert is_hub_page_url("https://example.gov.vn/vb.nsf/All?OpenView", base, seeds) is True
    # Leaf articles
    assert is_hub_page_url("https://example.gov.vn/ke-hoach-cong-tac-c21340.html", base, seeds) is False
    assert is_hub_page_url("https://example.gov.vn/van-ban/ke-hoach-so-12-2026.html", base, seeds) is False
    assert is_hub_page_url("https://example.gov.vn/tin-tuc/bai-viet-chi-tiet-123", base, seeds) is False
    assert is_hub_page_url("https://example.gov.vn/news/article-1", base, seeds) is False


def test_strict_mode_skips_scanned_files_even_with_etag_and_counts_skipped(tmp_path: Path):
    clean_docx = _make_docx("Văn bản công khai bình thường")
    routes = {
        "/": (200, b'<html><body><a href="/files/doc1.docx">Doc1</a></body></html>', "text/html; charset=utf-8", {}),
        "/files/doc1.docx": (
            200,
            clean_docx,
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            {"ETag": '"v1"', "Last-Modified": "Wed, 01 Jan 2026 00:00:00 GMT"},
        ),
    }
    hits: dict[str, int] = {}
    srv, base_url = _start_dynamic_server(routes, hits)
    try:
        db = _init_db(tmp_path)
        db.upsert_portal({"name": "P1", "base_url": base_url, "rate_limit_sec": 0.0})
        runner = ScanRunner(db, tmp_path / "data" / "reports", tmp_path / "data" / ".scan.lock")

        r1 = runner.run_scan(mode="incremental", notify=False)
        run1 = db.get_scan_run(r1)
        assert run1["files_scanned"] == 1
        assert run1["files_skipped"] == 0
        assert hits["/files/doc1.docx"] == 1

        # Run 2 in default strict mode: 0 HTTP hits to doc1.docx even though ETag & Last-Modified exist
        r2 = runner.run_scan(mode="incremental", notify=False)
        run2 = db.get_scan_run(r2)
        assert hits["/files/doc1.docx"] == 1
        assert run2["files_scanned"] == 0
        assert run2["files_skipped"] == 1
        tracked = db.list_scan_run_portals(r2)
        assert tracked[0]["files_skipped"] == 1
        assert tracked[0]["status"] == "ok"
    finally:
        srv.shutdown()
        srv.server_close()


def test_strict_mode_skips_scanned_leaf_html_but_still_crawls_hub_for_new_posts(tmp_path: Path):
    new_docx = _make_docx("TỐI MẬT\nSố: 99/CV-M")
    routes = {
        "/": (
            200,
            b'<html><body><a href="/chuyen-muc-van-ban-c27-1.html">Van ban</a></body></html>',
            "text/html; charset=utf-8",
            {},
        ),
        "/chuyen-muc-van-ban-c27-1.html": (
            200,
            b'<html><body><a href="/bai-cu-1-c21001.html">Old1</a><a href="/bai-cu-2-c21002.html">Old2</a></body></html>',
            "text/html; charset=utf-8",
            {},
        ),
        "/bai-cu-1-c21001.html": (200, b"<html><body><p>Noi dung cu 1</p></body></html>", "text/html; charset=utf-8", {}),
        "/bai-cu-2-c21002.html": (200, b"<html><body><p>Noi dung cu 2</p></body></html>", "text/html; charset=utf-8", {}),
    }
    hits: dict[str, int] = {}
    srv, base_url = _start_dynamic_server(routes, hits)
    try:
        db = _init_db(tmp_path)
        # Tight page budget (4 pages): Run 1 consumes /, hub, bai-cu-1, bai-cu-2.
        db.upsert_portal({"name": "P1", "base_url": base_url, "rate_limit_sec": 0.0, "incremental_max_pages": 4, "max_depth": 2})
        runner = ScanRunner(db, tmp_path / "data" / "reports", tmp_path / "data" / ".scan.lock")

        r1 = runner.run_scan(mode="deep", notify=False)
        assert hits["/bai-cu-1-c21001.html"] == 1
        assert hits["/bai-cu-2-c21002.html"] == 1
        assert db.get_scan_run(r1)["pages_skipped"] == 0

        # Publish a new article & new attachment on the hub before Run 2
        routes["/chuyen-muc-van-ban-c27-1.html"] = (
            200,
            (
                b'<html><body>'
                b'<a href="/bai-cu-1-c21001.html">Old1</a>'
                b'<a href="/bai-cu-2-c21002.html">Old2</a>'
                b'<a href="/bai-moi-c21003.html">NewPost</a>'
                b'<a href="/files/moi.docx">NewFile</a>'
                b'</body></html>'
            ),
            "text/html; charset=utf-8",
            {},
        )
        routes["/bai-moi-c21003.html"] = (
            200,
            "<html><body><p>TUYỆT MẬT</p><p>Nội dung bài viết mới</p></body></html>".encode("utf-8"),
            "text/html; charset=utf-8",
            {},
        )
        routes["/files/moi.docx"] = (
            200,
            new_docx,
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            {},
        )

        # Run 2: hubs crawled, old leaf articles get 0 HTTP hits and do NOT burn max_pages, new post & file found!
        r2 = runner.run_scan(mode="deep", notify=False)
        run2 = db.get_scan_run(r2)
        assert hits["/bai-cu-1-c21001.html"] == 1
        assert hits["/bai-cu-2-c21002.html"] == 1
        assert hits["/bai-moi-c21003.html"] == 1
        assert hits["/files/moi.docx"] == 1
        assert run2["pages_skipped"] == 2
        assert run2["findings_new"] == 2
    finally:
        srv.shutdown()
        srv.server_close()


def test_open_finding_still_rechecked_and_resolved_or_fp_is_skipped(tmp_path: Path):
    routes = {
        "/": (
            200,
            b'<html><body><a href="/post-open">Open</a><a href="/post-fp">FP</a><a href="/post-res">Res</a></body></html>',
            "text/html; charset=utf-8",
            {},
        ),
        "/post-open": (200, "<html><body><p>TUYỆT MẬT</p></body></html>".encode("utf-8"), "text/html; charset=utf-8", {}),
        "/post-fp": (200, "<html><body><p>TỐI MẬT</p></body></html>".encode("utf-8"), "text/html; charset=utf-8", {}),
        "/post-res": (200, "<html><body><p>TỐI MẬT</p></body></html>".encode("utf-8"), "text/html; charset=utf-8", {}),
    }
    hits: dict[str, int] = {}
    srv, base_url = _start_dynamic_server(routes, hits)
    try:
        db = _init_db(tmp_path)
        db.upsert_portal({"name": "P1", "base_url": base_url, "rate_limit_sec": 0.0})
        runner = ScanRunner(db, tmp_path / "data" / "reports", tmp_path / "data" / ".scan.lock")

        runner.run_scan(mode="incremental", notify=False)
        findings = db.list_findings()
        assert len(findings) == 3

        f_fp = next(f for f in findings if f["url"].endswith("/post-fp"))
        f_res = next(f for f in findings if f["url"].endswith("/post-res"))
        db.update_finding_triage(f_fp["id"], "false_positive", "Checked")
        db.update_finding_triage(f_res["id"], "resolved", "Removed")

        # Edit /post-open in-place to clean content
        routes["/post-open"] = (200, b"<html><body><p>Da chinh sua sach se</p></body></html>", "text/html; charset=utf-8", {})

        r2 = runner.run_scan(mode="incremental", notify=False)
        assert hits["/post-open"] == 2  # Open finding WAS rechecked
        assert hits["/post-fp"] == 1    # false_positive was SKIPPED (0 HTTP)
        assert hits["/post-res"] == 1   # resolved was SKIPPED (0 HTTP)
        assert db.get_scan_run(r2)["pages_skipped"] == 2

        f_open_after = next(f for f in db.list_findings() if f["url"].endswith("/post-open"))
        assert f_open_after["removed_detected_at"] is not None
    finally:
        srv.shutdown()
        srv.server_close()


def test_needs_ocr_and_http_error_are_never_permanently_skipped(tmp_path: Path):
    scan_pdf = _make_blank_pdf(width=210)
    routes = {
        "/": (
            200,
            b'<html><body><a href="/article-pdf">Art</a><a href="/broken-doc.docx">ErrFile</a></body></html>',
            "text/html; charset=utf-8",
            {},
        ),
        "/article-pdf": (
            200,
            b'<html><body><p>Bai viet chua PDF scan</p><a href="/files/scan.pdf">Scan</a></body></html>',
            "text/html; charset=utf-8",
            {},
        ),
        "/files/scan.pdf": (200, scan_pdf, "application/pdf", {"ETag": '"pdf-1"'}),
        "/broken-doc.docx": (500, b"server error", "text/plain", {}),
    }
    hits: dict[str, int] = {}
    srv, base_url = _start_dynamic_server(routes, hits)
    try:
        db = _init_db(tmp_path)
        db.upsert_portal({"name": "P1", "base_url": base_url, "rate_limit_sec": 0.0, "max_depth": 2})

        # Run 1 WITHOUT OCR: scan.pdf marked needs_ocr, broken-doc.docx returns 500
        runner_no_ocr = ScanRunner(db, tmp_path / "data" / "reports", tmp_path / "data" / ".scan.lock")
        runner_no_ocr.run_scan(mode="incremental", notify=False)
        assert hits["/files/scan.pdf"] == 1
        broken_hits_r1 = hits["/broken-doc.docx"]
        assert broken_hits_r1 >= 1
        assert db.has_open_unparsed(1, f"{base_url}/files/scan.pdf", "needs_ocr")

        # Server fixes broken-doc.docx before Run 2
        routes["/broken-doc.docx"] = (
            200,
            _make_docx("TUYỆT MẬT\nNội dung phục hồi"),
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            {},
        )

        # Run 2 WITH OCR (and NO force_rescan!):
        # - /article-pdf leaf HTML is skipped in strict mode (hits stays 1),
        # - /files/scan.pdf is STILL automatically retried with OCR and uncovers TỐI MẬT,
        # - /broken-doc.docx is retried and uncovers TUYỆT MẬT.
        ocr = _CountingOcrProvider(default_text="TỐI MẬT\nSố: 12/CV-M")
        runner_ocr = ScanRunner(db, tmp_path / "data" / "reports", tmp_path / "data" / ".scan.lock", ocr_provider=ocr)
        r2 = runner_ocr.run_scan(mode="incremental", force_rescan=False, notify=False)

        assert hits["/article-pdf"] == 1
        assert hits["/files/scan.pdf"] == 2
        assert hits["/broken-doc.docx"] == broken_hits_r1 + 1
        assert ocr.calls == 1
        assert not db.has_open_unparsed(1, f"{base_url}/files/scan.pdf", "needs_ocr")
        assert db.get_scan_run(r2)["findings_new"] == 2

        # Run 3 WITH OCR: mark both findings resolved, then confirm neither file is hit again!
        for f in db.list_findings():
            db.update_finding_triage(f["id"], "resolved", "Done")
        runner_ocr.run_scan(mode="incremental", force_rescan=False, notify=False)
        assert hits["/files/scan.pdf"] == 2
        assert hits["/broken-doc.docx"] == broken_hits_r1 + 1
        assert ocr.calls == 1
    finally:
        srv.shutdown()
        srv.server_close()


def test_raw_sha256_cross_portal_blob_cache_avoids_duplicate_ocr_and_respects_store_snippets(tmp_path: Path):
    shared_pdf = _make_blank_pdf(width=222)
    routes_a = {
        "/": (200, b'<html><body><a href="/shared.pdf">Shared</a></body></html>', "text/html; charset=utf-8", {}),
        "/shared.pdf": (200, shared_pdf, "application/pdf", {}),
    }
    routes_b = {
        "/": (200, b'<html><body><a href="/copy-of-shared.pdf">SharedCopy</a></body></html>', "text/html; charset=utf-8", {}),
        "/copy-of-shared.pdf": (200, shared_pdf, "application/pdf", {}),
    }
    hits_a: dict[str, int] = {}
    hits_b: dict[str, int] = {}
    srv_a, url_a = _start_dynamic_server(routes_a, hits_a)
    srv_b, url_b = _start_dynamic_server(routes_b, hits_b)
    try:
        db = _init_db(tmp_path)
        # Sequential portals (max_concurrent_portals=1) to guarantee deterministic blob cache hit order
        db.update_settings({"max_concurrent_portals": "1"})
        pa = db.upsert_portal({"name": "Portal A", "base_url": url_a, "rate_limit_sec": 0.0})
        pb = db.upsert_portal({"name": "Portal B", "base_url": url_b, "rate_limit_sec": 0.0})

        ocr = _CountingOcrProvider(default_text="TỐI MẬT\nCông văn nội bộ")
        runner = ScanRunner(db, tmp_path / "data" / "reports", tmp_path / "data" / ".scan.lock", ocr_provider=ocr)
        runner.run_scan(mode="incremental", notify=False)

        # OCR ran ONLY ONCE across both portals, yet BOTH portals recorded their own finding!
        assert ocr.calls == 1
        findings = db.list_findings()
        assert {f["portal_id"] for f in findings} == {pa, pb}
        assert db.get_seen_url_stats()["blobs"] == 1

        # Privacy check: when store_snippets="false", scanned_blobs must NOT store text
        db2 = _init_db(tmp_path / "privacy")
        db2.update_settings({"store_snippets": "false", "max_concurrent_portals": "1"})
        db2.upsert_portal({"name": "Portal A", "base_url": url_a, "rate_limit_sec": 0.0})
        ocr2 = _CountingOcrProvider(default_text="TỐI MẬT\nCông văn nội bộ")
        runner2 = ScanRunner(db2, tmp_path / "privacy" / "reports", tmp_path / "privacy" / ".scan.lock", ocr_provider=ocr2)
        runner2.run_scan(mode="incremental", notify=False)
        assert db2.get_seen_url_stats()["blobs"] == 0
    finally:
        srv_a.shutdown()
        srv_a.server_close()
        srv_b.shutdown()
        srv_b.server_close()


def test_etag_check_mode_detects_overwritten_file_at_same_url_and_raw_sha256_short_circuit(tmp_path: Path):
    pdf_v1 = _make_blank_pdf(width=230)
    pdf_v2 = _make_blank_pdf(width=260)
    routes = {
        "/": (200, b'<html><body><a href="/doc.pdf">Doc</a></body></html>', "text/html; charset=utf-8", {}),
        "/doc.pdf": (200, pdf_v1, "application/pdf", {"ETag": '"e1"'}),
    }
    hits: dict[str, int] = {}
    srv, base_url = _start_dynamic_server(routes, hits)
    try:
        db = _init_db(tmp_path)
        db.update_settings({"skip_scanned_mode": "etag_check"})
        db.upsert_portal({"name": "P1", "base_url": base_url, "rate_limit_sec": 0.0})
        ocr = _CountingOcrProvider(
            text_by_bytes={pdf_v1: "Tài liệu công khai bình thường", pdf_v2: "TUYỆT MẬT\nNội dung mới bị ghi đè"}
        )
        runner = ScanRunner(db, tmp_path / "data" / "reports", tmp_path / "data" / ".scan.lock", ocr_provider=ocr)

        # Run 1: fetches v1 and runs OCR once
        runner.run_scan(mode="incremental", notify=False)
        assert hits["/doc.pdf"] == 1
        assert ocr.calls == 1

        # Run 2: server honors ETag -> 304 Not Modified -> skipped, 0 extra OCR
        r2 = runner.run_scan(mode="incremental", notify=False)
        assert hits["/doc.pdf"] == 2
        assert ocr.calls == 1
        assert db.get_scan_run(r2)["files_skipped"] == 1

        # Run 3: server ignores conditional headers and returns 200 OK with IDENTICAL bytes -> raw_sha256 short-circuits!
        routes["/doc.pdf"] = (200, pdf_v1, "application/pdf", {"ETag": '"e1"', "_ignore_conditional": "1"})
        r3 = runner.run_scan(mode="incremental", notify=False)
        assert hits["/doc.pdf"] == 3
        assert ocr.calls == 1
        assert db.get_scan_run(r3)["files_skipped"] == 1

        # Run 4: file overwritten at same URL with new ETag and secret content -> detected!
        routes["/doc.pdf"] = (200, pdf_v2, "application/pdf", {"ETag": '"e2"'})
        r4 = runner.run_scan(mode="incremental", notify=False)
        assert hits["/doc.pdf"] == 4
        assert ocr.calls == 2
        assert db.get_scan_run(r4)["findings_new"] == 1
    finally:
        srv.shutdown()
        srv.server_close()


def test_force_rescan_and_clear_history_cli_and_db_preserve_findings(tmp_path: Path, monkeypatch):
    routes = {
        "/": (200, b'<html><body><a href="/leaf-1">L1</a><a href="/doc.docx">D1</a></body></html>', "text/html; charset=utf-8", {}),
        "/leaf-1": (200, "<html><body><p>TỐI MẬT</p><p>Trang 1</p></body></html>".encode("utf-8"), "text/html; charset=utf-8", {}),
        "/doc.docx": (200, _make_docx("Bình thường"), "application/vnd.openxmlformats-officedocument.wordprocessingml.document", {}),
    }
    hits: dict[str, int] = {}
    srv, base_url = _start_dynamic_server(routes, hits)
    try:
        monkeypatch.setenv("BMNN_BASE_DIR", str(tmp_path))
        db = _init_db(tmp_path)
        p1 = db.upsert_portal({"name": "P1", "base_url": base_url, "rate_limit_sec": 0.0})
        runner = ScanRunner(db, tmp_path / "data" / "reports", tmp_path / "data" / ".scan.lock")

        runner.run_scan(mode="incremental", notify=False)
        # Mark finding resolved so /leaf-1 is eligible for skip
        fid = db.list_findings()[0]["id"]
        db.update_finding_triage(fid, "resolved", "Done")
        assert db.get_seen_url_stats(p1)["files"] == 1
        assert db.get_seen_url_stats(p1)["html_leaf"] == 1

        # CLI clear-history --files-only clears only files, keeps HTML & findings
        rc = cli_main(["clear-history", "--portal-id", str(p1), "--files-only"])
        assert rc == 0
        assert db.get_seen_url_stats(p1)["files"] == 0
        assert db.get_seen_url_stats(p1)["html_leaf"] == 1
        assert len(db.list_findings()) == 1

        # Next run re-fetches /doc.docx, still skips /leaf-1
        runner.run_scan(mode="incremental", notify=False)
        assert hits["/doc.docx"] == 2
        assert hits["/leaf-1"] == 1

        # CLI global clear-history clears everything in seen_urls and scanned_blobs, preserving findings
        rc2 = cli_main(["clear-history"])
        assert rc2 == 0
        assert db.get_seen_url_stats()["total"] == 0
        assert db.get_seen_url_stats()["blobs"] == 0
        assert len(db.list_findings()) == 1

        # Next run re-fetches both /leaf-1 and /doc.docx
        runner.run_scan(mode="incremental", notify=False)
        assert hits["/leaf-1"] == 2
        assert hits["/doc.docx"] == 3
    finally:
        srv.shutdown()
        srv.server_close()


def test_legacy_db_migration_and_old_assets_do_not_starve_new_assets(tmp_path: Path):
    # Create legacy seen_urls / scan_runs without the new columns
    db_path = tmp_path / "data" / "scanner.db"
    db_path.parent.mkdir(parents=True)
    with sqlite3.connect(db_path) as conn:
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
                created_at TEXT NOT NULL
            );
            CREATE TABLE scan_runs (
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
                findings_new INTEGER NOT NULL DEFAULT 0,
                findings_removed_suspected INTEGER NOT NULL DEFAULT 0,
                needs_ocr_count INTEGER NOT NULL DEFAULT 0,
                errors_count INTEGER NOT NULL DEFAULT 0,
                report_xlsx_path TEXT,
                report_html_path TEXT
            );
            CREATE TABLE seen_urls (
                portal_id INTEGER NOT NULL,
                url TEXT NOT NULL,
                url_type TEXT NOT NULL,
                etag TEXT NOT NULL DEFAULT '',
                last_modified TEXT NOT NULL DEFAULT '',
                content_hash TEXT NOT NULL DEFAULT '',
                first_seen_at TEXT NOT NULL,
                last_checked_at TEXT NOT NULL,
                last_status INTEGER NOT NULL DEFAULT 0,
                error_message TEXT NOT NULL DEFAULT '',
                PRIMARY KEY (portal_id, url)
            );
            """
        )

    # 45 old scanned files + 1 new secret file at position #46 (beyond _MAX_ASSETS_PER_PORTAL=40)
    links = [f'<a href="/files/old_{i}.docx">Old {i}</a>' for i in range(45)]
    links.append('<a href="/files/new_46.docx">New 46</a>')
    routes: dict[str, tuple[int, bytes, str, dict[str, str]]] = {
        "/": (200, f"<html><body>{''.join(links)}</body></html>".encode("utf-8"), "text/html; charset=utf-8", {}),
        "/files/new_46.docx": (
            200,
            _make_docx("TỐI MẬT\nTài liệu mới ở vị trí 46"),
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            {},
        ),
    }
    hits: dict[str, int] = {}
    srv, base_url = _start_dynamic_server(routes, hits)
    try:
        db = Database(db_path)
        db.init()
        pid = db.upsert_portal({"name": "Large Hub", "base_url": base_url, "rate_limit_sec": 0.0})
        db.upsert_keyword({"rule_code": "BM-01", "label": "TM", "pattern": "TỐI MẬT", "match_type": "exact", "severity": "high"})

        # Pre-seed 45 old files as already scanned in migrated seen_urls
        for i in range(45):
            db.upsert_seen_url(
                {
                    "portal_id": pid,
                    "url": f"{base_url}/files/old_{i}.docx",
                    "url_type": "file",
                    "etag": f'"old-{i}"',
                    "content_hash": f"hash-{i}",
                    "last_status": 200,
                }
            )

        runner = ScanRunner(db, tmp_path / "data" / "reports", tmp_path / "data" / ".scan.lock")
        r1 = runner.run_scan(mode="incremental", notify=False)
        run1 = db.get_scan_run(r1)
        assert run1["files_skipped"] == 45
        assert run1["files_scanned"] == 1
        assert run1["findings_new"] == 1
        assert hits.get("/files/new_46.docx") == 1
        assert all(hits.get(f"/files/old_{i}.docx", 0) == 0 for i in range(45))
    finally:
        srv.shutdown()
        srv.server_close()


def test_streamlit_ui_renders_skip_controls_and_stale_rules_notice(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("BMNN_BASE_DIR", str(tmp_path))
    db = _init_db(tmp_path)
    pid = db.upsert_portal({"name": "Demo", "base_url": "https://example.gov.vn"})
    db.upsert_seen_url(
        {
            "portal_id": pid,
            "url": "https://example.gov.vn/bai-cu.html",
            "url_type": "html",
            "content_hash": "abc",
            "rules_fingerprint": "oldfingerprint00",
            "last_status": 200,
        }
    )
    app_path = Path(__file__).resolve().parent.parent / "app.py"
    at = AppTest.from_file(str(app_path), default_timeout=20).run()
    assert not at.exception
    assert any("Bộ từ khóa/ngoại lệ vừa thay đổi" in info.value for info in at.info)

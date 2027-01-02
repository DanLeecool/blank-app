"""Google Sheets-style local Streamlit dashboard (bind to 127.0.0.1) for BMNN portal scanner."""

from __future__ import annotations

import html
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pandas as pd
import streamlit as st

from bmnn_scanner.backup import create_backup_zip_bytes, restore_database_from_bytes
from bmnn_scanner.config import get_paths, load_secrets
from bmnn_scanner.db import Database, ScanAlreadyRunningError
from bmnn_scanner.extractors import (
    TesseractOcrProvider,
    find_chrome_binary,
    find_doc_converter,
    find_ocr_binaries,
    is_ocr_available,
    list_tesseract_langs,
)
from bmnn_scanner.io_excel import (
    export_keywords_excel,
    export_portals_excel,
    import_keywords_excel,
    import_portals_excel,
    write_templates,
)
from bmnn_scanner.matcher import (
    ExclusionRule,
    KeywordRule,
    detect_public_context,
    match_document,
    validate_regex,
)
from bmnn_scanner.notifier import send_test_notification
from bmnn_scanner.reports import export_findings_excel, export_matrix_excel, export_reports
from bmnn_scanner.rule_pack import seed_bmnn_rule_pack
from bmnn_scanner.runner import ProgressEvent, ScanRunner

_VN_TZ = timezone(timedelta(hours=7))

_SEVERITY_LABELS = {"high": "Cao", "medium": "Trung bình", "low": "Thấp"}
_SEVERITY_FROM_LABEL = {v: k for k, v in _SEVERITY_LABELS.items()}

_STATUS_LABELS = {
    "new": "Mới",
    "investigating": "Đang xác minh",
    "false_positive": "Báo nhầm",
    "resolved": "Đã gỡ",
}
_STATUS_FROM_LABEL = {v: k for k, v in _STATUS_LABELS.items()}

_FINDING_FILTER_STATUS_LABELS = {
    "open": "Đang mở (Mới + XM)",
    "Tất cả": "Tất cả",
    **_STATUS_LABELS,
}
_FINDING_SCOPE_LABELS = {
    "all": "Tất cả loại",
    "stamps": "Dấu mật & Cấm phổ biến",
    "files": "Chỉ tệp (PDF/DOCX/XLS)",
    "html": "Chỉ trang HTML",
}
_STAMP_RULE_CODES = {
    "BM-01", "BM-02", "BM-03", "BM-04", "BM-05", "BM-06", "BM-07",
    "BM-12", "BM-13", "BM-14",
}

_UNPARSED_STATUS_LABELS = {"new": "Mới", "checked": "Đã kiểm tra tay", "ignored": "Bỏ qua"}
_UNPARSED_FROM_LABEL = {v: k for k, v in _UNPARSED_STATUS_LABELS.items()}

_REASON_LABELS = {
    "needs_ocr": "PDF scan (chưa OCR)",
    "unsupported_no_converter": ".doc thiếu LibreOffice",
    "unsupported_archive": ".rar chưa hỗ trợ",
    "archive_encrypted": ".zip có mật khẩu",
    "archive_limit_exceeded": ".zip vượt giới hạn",
    "skipped_too_large": "Vượt dung lượng",
    "js_warning": "Nghi render JS/SPA",
    "http_error": "Lỗi HTTP/mạng",
    "tls_error": "Lỗi SSL/TLS",
    "parse_error": "Lỗi đọc file",
}

_RUN_STATUS_LABELS = {
    "completed": "✅ Hoàn tất",
    "partial": "⚠️ Một phần",
    "failed": "❌ Lỗi",
    "running": "🔄 Đang chạy",
}
_MODE_LABELS = {
    "incremental": "Định kỳ",
    "deep": "Quét sâu",
    "ocr": "OCR tồn đọng",
    "ocr_backlog": "OCR tồn đọng",
}
_TRIGGER_LABELS = {
    "ui": "Giao diện",
    "cli": "Dòng lệnh",
    "cron": "Tự động",
    "scheduler": "Tự động",
}
_PUBLIC_CTX_LABELS = {
    "bmnn_training": "Tuyên truyền / tập huấn Luật Bảo vệ BMNN (Tầng 4)",
    "public_consultation": "Lấy ý kiến góp ý dự thảo VBQPPL (Tầng 4)",
}
_SKIP_MODE_OPTIONS = ["strict", "etag_check", "off"]
_SKIP_MODE_LABELS = {
    "strict": "Bỏ qua hoàn toàn tài liệu & bài viết cũ đã quét (khuyên dùng — nhanh nhất)",
    "etag_check": "Kiểm tra thay đổi qua ETag/Last-Modified trước khi bỏ qua",
    "off": "Tắt (quét lại toàn bộ mỗi đợt)",
}

_GROUP_OPTIONS = [
    "Tất cả nhóm",
    "Sở, Ban, ngành",
    "Xã / Phường",
    "Đảng / MTTQ / Đoàn thể",
    "Cổng chuyên đề",
    "Ngành dọc / Tư pháp",
]


def _classify_portal_group(note: str) -> str:
    low = (note or "").lower()
    if "sở" in low or "ban, ngành" in low:
        return "Sở, Ban, ngành"
    if "đảng" in low or "mttq" in low or "đoàn thể" in low:
        return "Đảng / MTTQ / Đoàn thể"
    if "chuyên đề" in low:
        return "Cổng chuyên đề"
    if "ngành dọc" in low or "tư pháp" in low:
        return "Ngành dọc / Tư pháp"
    return "Xã / Phường"


def _parse_iso_dt(iso_str: str | None) -> datetime | None:
    if not iso_str:
        return None
    s = str(iso_str).strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _fmt_vn_dt(iso_str: str | None, short: bool = False) -> str:
    """Format an ISO-8601 UTC timestamp in Vietnam local time (UTC+7)."""
    dt = _parse_iso_dt(iso_str)
    if dt is None:
        return ""
    vn = dt.astimezone(_VN_TZ)
    return vn.strftime("%d/%m") if short else vn.strftime("%d/%m/%Y %H:%M")


def _fmt_duration(start_iso: str | None, end_iso: str | None) -> str:
    dt0 = _parse_iso_dt(start_iso)
    dt1 = _parse_iso_dt(end_iso)
    if dt0 is None or dt1 is None:
        return "—"
    sec = max(0, int((dt1 - dt0).total_seconds()))
    if sec < 60:
        return f"{sec}s"
    mins, rem = divmod(sec, 60)
    if mins < 60:
        return f"{mins}p {rem:02d}s"
    hrs, mins = divmod(mins, 60)
    return f"{hrs}g {mins:02d}p"


def _fmt_bytes(num_bytes: int) -> str:
    val = float(max(0, int(num_bytes)))
    if val >= 1024 * 1024:
        return f"{val / (1024 * 1024):.1f} MB"
    if val >= 1024:
        return f"{val / 1024:.0f} KB"
    return f"{int(val)} B"


def _build_template_bytes(filename: str) -> bytes:
    with tempfile.TemporaryDirectory(prefix="bmnn_tpl_") as td:
        out_dir = Path(td)
        write_templates(out_dir)
        return (out_dir / filename).read_bytes()


_SHEETS_CSS = """
<style>
  header[data-testid="stHeader"] {
    background: rgba(255, 255, 255, 0.94) !important;
    border-bottom: 1px solid #e8eaed;
  }
  .block-container {
    padding-top: 3.35rem !important;
    padding-bottom: 2rem !important;
    padding-left: 1.5rem !important;
    padding-right: 1.5rem !important;
    max-width: 100% !important;
  }
  .gs-topbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 14px;
    flex-wrap: wrap;
    padding: 10px 16px;
    background: #ffffff;
    border: 1px solid #dadce0;
    border-top: 4px solid #188038;
    border-radius: 10px;
    margin-bottom: 10px;
    box-shadow: 0 1px 2px rgba(60, 64, 67, 0.08);
  }
  .gs-brand {
    display: flex;
    align-items: center;
    gap: 12px;
    min-width: 240px;
  }
  .gs-logo {
    width: 38px;
    height: 38px;
    border-radius: 8px;
    background: linear-gradient(135deg, #188038 0%, #137333 100%);
    color: #ffffff;
    font-weight: 800;
    font-size: 18px;
    display: flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }
  .gs-title {
    font-size: 18px;
    font-weight: 700;
    color: #202124;
    line-height: 1.25;
  }
  .gs-sub {
    font-size: 12px;
    color: #5f6368;
    margin-top: 2px;
  }
  .gs-badges {
    display: flex;
    gap: 6px;
    flex-wrap: wrap;
    align-items: center;
  }
  .gs-badge {
    font-size: 11.5px;
    font-weight: 600;
    padding: 4px 10px;
    border-radius: 999px;
    border: 1px solid #dadce0;
    background: #f8f9fa;
    color: #3c4043;
    white-space: nowrap;
  }
  .gs-badge.ok { background: #e6f4ea; border-color: #a8dab5; color: #137333; }
  .gs-badge.warn { background: #fef7e0; border-color: #fde293; color: #9a5700; }
  .gs-badge.info { background: #e8f0fe; border-color: #aecbfa; color: #1967d2; }
  .gs-kpi-strip {
    display: flex;
    gap: 8px;
    flex-wrap: wrap;
    margin-bottom: 10px;
  }
  .gs-pill {
    background: #f8f9fa;
    border: 1px solid #dadce0;
    border-radius: 8px;
    padding: 6px 12px;
    font-size: 13px;
    color: #202124;
  }
  .gs-pill b { font-size: 14px; }
  .gs-pill.high { background: #fce8e6; border-color: #f6aea9; color: #a50e0e; }
  .gs-pill.med  { background: #fef7e0; border-color: #fde293; color: #9a5700; }
  .gs-pill.low  { background: #e8f0fe; border-color: #aecbfa; color: #1967d2; }
  .gs-pill.ok   { background: #e6f4ea; border-color: #a8dab5; color: #137333; }
  [role="tablist"],
  div[data-baseweb="tab-list"] {
    gap: 4px !important;
    background: #f1f3f4 !important;
    padding: 5px 8px 0 8px !important;
    border-radius: 8px 8px 0 0 !important;
    border: 1px solid #dadce0 !important;
    border-bottom: 1px solid #dadce0 !important;
    overflow-x: auto !important;
  }
  div[data-baseweb="tab-highlight"] {
    background-color: #188038 !important;
  }
  [role="tab"][data-testid="stTab"],
  button[data-baseweb="tab"] {
    background: transparent !important;
    border-radius: 6px 6px 0 0 !important;
    padding: 7px 14px !important;
    font-size: 13px !important;
    font-weight: 600 !important;
    color: #3c4043 !important;
    border-bottom: 3px solid transparent !important;
    white-space: nowrap !important;
  }
  [role="tab"][data-testid="stTab"] p,
  button[data-baseweb="tab"] p {
    font-size: 13px !important;
    font-weight: 600 !important;
    color: inherit !important;
  }
  [role="tab"][data-testid="stTab"][aria-selected="true"],
  button[data-baseweb="tab"][aria-selected="true"] {
    background: #ffffff !important;
    color: #188038 !important;
    border: 1px solid #dadce0 !important;
    border-bottom: 3px solid #188038 !important;
  }
  [role="tab"][data-testid="stTab"][aria-selected="true"] p,
  button[data-baseweb="tab"][aria-selected="true"] p {
    color: #188038 !important;
  }
  .gs-fx-bar {
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 13px;
    font-weight: 700;
    color: #188038;
    background: #e6f4ea;
    border: 1px solid #a8dab5;
    border-radius: 6px;
    padding: 7px 10px;
    text-align: center;
    margin-top: 2px;
  }
  .gs-legend {
    font-size: 12px;
    color: #5f6368;
    margin: 4px 0 8px 0;
  }
  .gs-section-title {
    font-size: 15px;
    font-weight: 700;
    color: #202124;
    border-left: 4px solid #188038;
    padding: 2px 0 2px 10px;
    margin: 14px 0 8px 0;
  }
  .gs-health-grid {
    display: flex;
    gap: 8px;
    flex-wrap: wrap;
    margin: 6px 0 10px 0;
  }
  .gs-health {
    border: 1px solid #dadce0;
    border-radius: 8px;
    padding: 7px 12px;
    font-size: 12.5px;
    background: #f8f9fa;
    color: #202124;
    line-height: 1.35;
  }
  .gs-health.ok { background: #e6f4ea; border-color: #a8dab5; color: #137333; }
  .gs-health.warn { background: #fef7e0; border-color: #fde293; color: #9a5700; }
  .gs-health.off { background: #f1f3f4; border-color: #dadce0; color: #5f6368; }
  .gs-onboard {
    background: #f8fbf9;
    border: 1px solid #a8dab5;
    border-radius: 10px;
    padding: 16px 18px;
    margin: 8px 0 12px 0;
  }
  .gs-onboard h3 {
    margin: 0 0 6px 0;
    font-size: 17px;
    color: #137333;
  }
  .gs-onboard-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 10px;
    margin-top: 12px;
  }
  .gs-step {
    background: #ffffff;
    border: 1px solid #dadce0;
    border-radius: 8px;
    padding: 12px 14px;
    font-size: 13px;
    color: #3c4043;
  }
  .gs-step b {
    color: #202124;
    display: block;
    margin-bottom: 4px;
  }
  .gs-step.done {
    border-color: #81c995;
    background: #e6f4ea;
  }
</style>
"""


def _init_runtime():
    paths = get_paths()
    db = Database(paths.db_path)
    db.init()
    paths.reports_dir.mkdir(parents=True, exist_ok=True)
    secrets = load_secrets(paths.base_dir / ".env")
    return paths, db, secrets


def _style_status_cell(val: Any) -> str:
    s = "" if val is None else str(val)
    if not s or s == "—":
        return "color: #9aa0a6; background-color: #fafafa;"
    if "Cao" in s or "Cần xử lý" in s or "Lỗi kết nối" in s:
        return "background-color: #fce8e6; color: #a50e0e; font-weight: 600;"
    if "TB" in s or "Theo dõi" in s or "lỗi" in s or "Chờ kiểm tra" in s or "scan" in s:
        return "background-color: #fef7e0; color: #9a5700; font-weight: 500;"
    if "Thấp" in s or "Mức thấp" in s:
        return "background-color: #e8f0fe; color: #1967d2; font-weight: 500;"
    if "Sạch" in s:
        return "background-color: #e6f4ea; color: #137333;"
    if "Tắt" in s:
        return "background-color: #f1f3f4; color: #5f6368;"
    return ""


def _style_num_cell(val: Any, kind: str) -> str:
    try:
        n = int(val)
    except (TypeError, ValueError):
        return ""
    if n <= 0:
        return "color: #9aa0a6;"
    if kind == "high":
        return "background-color: #fce8e6; color: #a50e0e; font-weight: 700;"
    if kind == "medium":
        return "background-color: #fef7e0; color: #9a5700; font-weight: 600;"
    if kind == "low":
        return "background-color: #e8f0fe; color: #1967d2; font-weight: 600;"
    return "background-color: #fef7e0; color: #9a5700; font-weight: 600;"


def _render_header(db: Database) -> None:
    portals = db.list_portals(enabled_only=False)
    enabled_n = sum(1 for p in portals if p["enabled"])
    findings = db.list_findings()
    open_f = [f for f in findings if f["status"] in {"new", "investigating"}]
    open_high = sum(1 for f in open_f if f["severity"] == "high")
    open_med = sum(1 for f in open_f if f["severity"] == "medium")
    open_low = sum(1 for f in open_f if f["severity"] == "low")
    unparsed_n = len(db.list_unparsed_items(status="new"))
    runs = db.list_scan_runs(limit=50)
    settings = db.get_settings()

    if runs:
        latest = runs[0]
        st_lbl = html.escape(str(_RUN_STATUS_LABELS.get(latest["status"], latest["status"])))
        latest_txt = f"Đợt gần nhất: #{latest['id']} ({st_lbl}) · {_fmt_vn_dt(latest['started_at'])}"
    else:
        latest_txt = "Chưa có đợt quét nào"

    ocr_ready = is_ocr_available(require_vie=True)
    ocr_badge = (
        '<span class="gs-badge ok">OCR tiếng Việt: Sẵn sàng</span>'
        if ocr_ready
        else '<span class="gs-badge warn">OCR tiếng Việt: Chưa sẵn sàng</span>'
    )
    skip_mode = html.escape(str(settings.get("skip_scanned_mode", "strict")))
    skip_badge = f'<span class="gs-badge info">Bỏ qua cũ: {skip_mode}</span>'

    title_txt = (
        f"Bảng theo dõi rà soát BMNN — {len(portals)} Cổng thông tin điện tử"
        if portals
        else "Bảng theo dõi rà soát BMNN — Cổng thông tin điện tử"
    )
    st.markdown(
        f"""
        <div class="gs-topbar">
          <div class="gs-brand">
            <div class="gs-logo">▦</div>
            <div>
              <div class="gs-title">{title_txt}</div>
              <div class="gs-sub">Giao diện bảng tính Google Sheets · Chạy cục bộ 127.0.0.1 · Giờ Việt Nam (UTC+7) · {latest_txt}</div>
            </div>
          </div>
          <div class="gs-badges">
            {ocr_badge}
            {skip_badge}
          </div>
        </div>
        <div class="gs-kpi-strip">
          <div class="gs-pill ok">Cổng đang bật: <b>{enabled_n}/{len(portals)}</b></div>
          <div class="gs-pill">Tổng đợt quét: <b>{len(runs)}</b></div>
          <div class="gs-pill high">Cao đang mở: <b>{open_high}</b></div>
          <div class="gs-pill med">TB đang mở: <b>{open_med}</b></div>
          <div class="gs-pill low">Thấp đang mở: <b>{open_low}</b></div>
          <div class="gs-pill">Chờ kiểm tra tay: <b>{unparsed_n}</b></div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def _render_onboarding(db: Database, paths) -> None:
    kw_count = len(db.list_keywords(enabled_only=False))
    step1_cls = "gs-step done" if kw_count > 0 else "gs-step"
    step1_txt = (
        f"Đã có sẵn <b>{kw_count}</b> quy tắc từ khóa."
        if kw_count > 0
        else "Nhấn nút bên dưới để nạp ngay bộ 24 quy tắc 33 danh mục BMNN."
    )
    st.markdown(
        f"""
        <div class="gs-onboard">
          <h3>Chào mừng! Bắt đầu nhanh trong 3 bước đơn giản</h3>
          <div style="font-size:13px;color:#3c4043;">
            Cơ sở dữ liệu hiện chưa có cổng thông tin nào. Bạn có thể thiết lập mới hoặc khôi phục ngay bản sao lưu <b>.zip / .db</b> đã có từ máy khác.
          </div>
          <div class="gs-onboard-grid">
            <div class="{step1_cls}">
              <b>Bước 1 · Bộ quy tắc BMNN</b>
              {step1_txt}
            </div>
            <div class="gs-step">
              <b>Bước 2 · Nhập danh sách cổng</b>
              Tải file Excel mẫu, nhập danh sách ở tab <i>Danh sách cổng</i>, hoặc khôi phục trực tiếp bản sao lưu <code>scanner.db</code> / <code>.zip</code> bên dưới.
            </div>
            <div class="gs-step">
              <b>Bước 3 · Chạy rà soát</b>
              Sang tab <i>Chạy quét &amp; Cài đặt</i> và bấm <b>Bắt đầu rà soát</b> để nhận kết quả &amp; xuất Excel.
            </div>
          </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    c1, c2, c3 = st.columns([1.2, 1.2, 1.8])
    if kw_count == 0:
        if c1.button("📚 Nạp bộ 24 quy tắc BMNN", type="primary", key="ob_seed_btn", width="stretch"):
            res = seed_bmnn_rule_pack(db)
            st.success(f"Đã nạp +{res['keywords_inserted']} quy tắc và {res['exclusions_upserted']} ngoại lệ.")
            st.rerun()
    else:
        c1.success(f"✅ Bước 1 xong ({kw_count} quy tắc)")

    c2.download_button(
        "⬇ Tải file mẫu cổng (.xlsx)",
        data=_build_template_bytes("portals_example.xlsx"),
        file_name="portals_example.xlsx",
        mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        width="stretch",
        key="ob_dl_tpl",
    )

    with c3.expander("♻️ Khôi phục nhanh từ bản sao lưu (.zip / .db)", expanded=False):
        ob_up = st.file_uploader(
            "Chọn file scanner_db_*.zip hoặc scanner.db",
            type=["zip", "db", "sqlite", "sqlite3"],
            key="ob_restore_file",
        )
        if ob_up is not None and st.button("Khôi phục dữ liệu ngay", type="primary", key="ob_restore_btn"):
            try:
                counts = restore_database_from_bytes(
                    paths.db_path, ob_up.getvalue(), ob_up.name, paths.lock_path
                )
                st.success(
                    f"Khôi phục thành công! Có {counts['portals']} cổng, "
                    f"{counts['findings']} cảnh báo, {counts['seen_urls']} URL đã nhớ."
                )
                st.rerun()
            except (ValueError, ScanAlreadyRunningError, OSError) as exc:
                st.error(f"Không thể khôi phục: {exc}")


def _render_matrix_sheet(db: Database, paths, secrets) -> None:
    all_portals = db.list_portals(enabled_only=False)
    if not all_portals:
        _render_onboarding(db, paths)
        return

    tb1, tb2, tb_grp, tb3, tb4, tb5, tb6 = st.columns([0.42, 2.25, 1.45, 1.25, 0.9, 0.95, 1.65])
    tb1.markdown('<div class="gs-fx-bar">fx</div>', unsafe_allow_html=True)
    search_q = tb2.text_input(
        "Tìm kiếm",
        placeholder="Tìm tên cơ quan/đơn vị, URL, ghi chú...",
        label_visibility="collapsed",
        key="mx_search",
    )
    group_filter = tb_grp.selectbox(
        "Nhóm đơn vị",
        _GROUP_OPTIONS,
        label_visibility="collapsed",
        key="mx_group",
        help="Lọc nhanh theo nhóm cơ quan dựa vào cột Ghi chú của cổng.",
    )
    status_filter = tb3.selectbox(
        "Lọc trạng thái",
        ["Tất cả", "Có cảnh báo", "Mức Cao", "Chờ kiểm tra tay", "Sạch"],
        label_visibility="collapsed",
        key="mx_filter",
        help="Thu gọn bảng theo mức độ ưu tiên xử lý.",
    )
    max_runs = tb4.selectbox(
        "Số đợt",
        [6, 12, 24, 50],
        index=1,
        format_func=lambda n: f"{n} đợt",
        label_visibility="collapsed",
        key="mx_max_runs",
    )
    newest_first = tb5.selectbox(
        "Thứ tự",
        [True, False],
        format_func=lambda b: "Mới → Cũ" if b else "Cũ → Mới",
        label_visibility="collapsed",
        key="mx_order",
    )

    with tempfile.NamedTemporaryFile(suffix=".xlsx", delete=False) as tf:
        mx_xlsx = Path(tf.name)
    try:
        export_matrix_excel(db, mx_xlsx, max_runs=max_runs, newest_first=newest_first)
        tb6.download_button(
            "⬇ Xuất Google Sheet (.xlsx)",
            data=mx_xlsx.read_bytes(),
            file_name="ma_tran_ra_soat_bmnn.xlsx",
            mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            width="stretch",
            key="mx_dl_xlsx",
            help="Xuất toàn bộ ma trận cổng × đợt quét để mở bằng Excel hoặc Google Sheets.",
        )
    finally:
        mx_xlsx.unlink(missing_ok=True)

    runs, rows = db.build_portal_run_matrix(max_runs=max_runs, newest_first=newest_first)

    q = search_q.strip().lower()
    filtered: list[dict[str, Any]] = []
    for r in rows:
        grp = _classify_portal_group(r.get("note", ""))
        if group_filter != "Tất cả nhóm" and grp != group_filter:
            continue
        if q and q not in f"{r['name']} {r['base_url']} {r['note']} {grp}".lower():
            continue
        if status_filter == "Có cảnh báo" and r["open_total"] == 0:
            continue
        if status_filter == "Mức Cao" and r["open_high"] == 0:
            continue
        if status_filter == "Chờ kiểm tra tay" and r["unparsed_new"] == 0:
            continue
        if status_filter == "Sạch" and (r["open_total"] > 0 or r["unparsed_new"] > 0 or not r["last_scanned_at"]):
            continue
        filtered.append(r)

    st.markdown(
        f'<div class="gs-legend">Hiển thị <b>{len(filtered)}/{len(rows)}</b> dòng cổng × <b>{len(runs)}</b> cột đợt rà soát · '
        'Chú thích: 🔴 Cao · 🟡 Trung bình · 🔵 Thấp · ⚠️ Lỗi/Chờ tay · 📷 PDF scan · ✅ Sạch · — Không nằm trong đợt quét đó</div>',
        unsafe_allow_html=True,
    )

    run_col_map: dict[int, str] = {}
    for run in runs:
        date_lbl = _fmt_vn_dt(run.get("started_at"), short=True)
        run_col_map[int(run["id"])] = f"Đợt #{run['id']} ({date_lbl})"

    if not filtered:
        st.info("Không có cổng nào khớp bộ lọc hiện tại. Thử xóa từ khóa tìm kiếm hoặc chọn 'Tất cả'.")
        return

    records: list[dict[str, Any]] = []
    for r in filtered:
        rec: dict[str, Any] = {
            "STT": r["stt"],
            "Cổng thông tin": r["name"],
            "Nhóm": _classify_portal_group(r.get("note", "")),
            "URL": r["base_url"],
            "Trạng thái": r["status_summary"],
            "Cao": r["open_high"],
            "TB": r["open_medium"],
            "Thấp": r["open_low"],
            "Chờ tay": r["unparsed_new"],
        }
        for run in runs:
            rid = int(run["id"])
            rec[run_col_map[rid]] = r["runs"].get(rid, "—")
        rec["Quét gần nhất"] = _fmt_vn_dt(r.get("last_scanned_at"))
        rec["Ghi chú"] = r.get("note", "")
        records.append(rec)

    df = pd.DataFrame(records)
    run_col_names = list(run_col_map.values())
    styler = (
        df.style
        .map(_style_status_cell, subset=["Trạng thái", *run_col_names])
        .map(lambda v: _style_num_cell(v, "high"), subset=["Cao"])
        .map(lambda v: _style_num_cell(v, "medium"), subset=["TB"])
        .map(lambda v: _style_num_cell(v, "low"), subset=["Thấp"])
        .map(lambda v: _style_num_cell(v, "warn"), subset=["Chờ tay"])
    )

    col_config: dict[str, Any] = {
        "STT": st.column_config.NumberColumn("STT", width=52, pinned=True),
        "Cổng thông tin": st.column_config.TextColumn("Cổng thông tin", width=185, pinned=True),
        "Nhóm": st.column_config.TextColumn("Nhóm", width=135),
        "URL": st.column_config.LinkColumn("Link cổng", width=215),
        "Trạng thái": st.column_config.TextColumn("Trạng thái", width=130),
        "Cao": st.column_config.NumberColumn("Cao", width=56),
        "TB": st.column_config.NumberColumn("TB", width=54),
        "Thấp": st.column_config.NumberColumn("Thấp", width=60),
        "Chờ tay": st.column_config.NumberColumn("Chờ tay", width=74),
        "Quét gần nhất": st.column_config.TextColumn("Quét gần nhất", width=135),
        "Ghi chú": st.column_config.TextColumn("Ghi chú", width=180),
    }
    for cname in run_col_names:
        col_config[cname] = st.column_config.TextColumn(cname, width=155)

    st.dataframe(
        styler,
        column_config=col_config,
        hide_index=True,
        width="stretch",
        height=520,
    )

    with st.expander("🔍 Xem chi tiết kèm Link trực tiếp / sửa ghi chú / quét riêng 1 cổng", expanded=False):
        options = {f"#{r['stt']} — {r['name']} ({r['base_url']})": r for r in filtered}
        picked_lbl = st.selectbox("Chọn cổng cần xem chi tiết", list(options.keys()), key="mx_pick_portal")
        picked = options[picked_lbl]
        pid = int(picked["portal_id"])

        ic1, ic2 = st.columns([3, 1])
        new_note = ic1.text_input("Ghi chú theo dõi cổng", value=picked.get("note", ""), key=f"mx_note_{pid}")
        if ic2.button("💾 Lưu ghi chú cổng", key=f"mx_save_note_{pid}", width="stretch"):
            db.update_portal_note(pid, new_note)
            st.success(f"Đã lưu ghi chú cho {picked['name']}.")
            st.rerun()

        if st.button(f"▶ Quét nhanh riêng {picked['name']}", key=f"mx_scan_one_{pid}"):
            runner = ScanRunner(db=db, reports_dir=paths.reports_dir, lock_path=paths.lock_path, secrets=secrets)
            try:
                rid = runner.run_scan(mode="incremental", portal_ids=[pid], triggered_by="ui", notify=False)
                st.success(f"Hoàn tất đợt quét #{rid} cho {picked['name']}.")
                st.rerun()
            except ScanAlreadyRunningError as exc:
                st.warning(f"Đang có phiên quét khác chạy: {exc}")

        p_findings = db.list_findings({"portal_id": pid})
        if p_findings:
            st.caption(f"Tìm thấy {len(p_findings)} cảnh báo cho {picked['name']} (hiển thị tối đa 50 dòng gần nhất):")
            pf_df = pd.DataFrame(
                [
                    {
                        "ID": int(pf["id"]),
                        "Mức độ": _SEVERITY_LABELS.get(pf["severity"], pf["severity"]),
                        "Trạng thái": _STATUS_LABELS.get(pf["status"], pf["status"]),
                        "Mã": pf["rule_code"],
                        "Nguồn": pf["source_type"],
                        "Link trực tiếp": pf["url"],
                        "Tiêu đề": pf.get("page_title", ""),
                        "Trích đoạn": pf.get("snippet", ""),
                        "Phát hiện": _fmt_vn_dt(pf.get("detected_at")),
                    }
                    for pf in p_findings[:50]
                ]
            )
            st.dataframe(
                pf_df,
                hide_index=True,
                width="stretch",
                column_config={
                    "ID": st.column_config.NumberColumn("ID", width=55),
                    "Mức độ": st.column_config.TextColumn("Mức độ", width=85),
                    "Trạng thái": st.column_config.TextColumn("Trạng thái", width=110),
                    "Mã": st.column_config.TextColumn("Mã", width=70),
                    "Nguồn": st.column_config.TextColumn("Nguồn", width=65),
                    "Link trực tiếp": st.column_config.LinkColumn("Link bài / tệp", width=250),
                    "Tiêu đề": st.column_config.TextColumn("Tiêu đề", width=210),
                    "Trích đoạn": st.column_config.TextColumn("Trích đoạn", width=300),
                    "Phát hiện": st.column_config.TextColumn("Phát hiện", width=130),
                },
            )
        else:
            st.caption("Không có cảnh báo nào cho cổng này.")

    with st.expander("✏️ Chỉnh sửa hàng loạt dạng bảng tính (Bật/Tắt, Trang/đợt, Delay, Ghi chú)", expanded=False):
        edit_df = pd.DataFrame(
            [
                {
                    "ID": r["portal_id"],
                    "Cổng thông tin": r["name"],
                    "Bật": bool(r["enabled"]),
                    "Trang/đợt": int(r["incremental_max_pages"]),
                    "Delay (s)": float(r["rate_limit_sec"]),
                    "Ghi chú": str(r["note"]),
                }
                for r in filtered
            ]
        )
        edited = st.data_editor(
            edit_df,
            disabled=["ID", "Cổng thông tin"],
            hide_index=True,
            width="stretch",
            height=360,
            key="mx_bulk_editor",
            column_config={
                "ID": st.column_config.NumberColumn("ID", width="small"),
                "Bật": st.column_config.CheckboxColumn("Bật", width="small"),
                "Trang/đợt": st.column_config.NumberColumn("Trang/đợt", min_value=1, max_value=500, step=1, width="small"),
                "Delay (s)": st.column_config.NumberColumn("Delay (s)", min_value=0.0, max_value=30.0, step=0.5, width="small"),
                "Ghi chú": st.column_config.TextColumn("Ghi chú", width="large"),
            },
        )
        if st.button("💾 Lưu thay đổi hàng loạt", type="primary", key="mx_bulk_save"):
            changed = 0
            orig_by_id = {int(r["portal_id"]): r for r in filtered}
            for row in edited.to_dict("records"):
                pid = int(row["ID"])
                orig = orig_by_id[pid]
                if (
                    bool(row["Bật"]) != bool(orig["enabled"])
                    or int(row["Trang/đợt"]) != int(orig["incremental_max_pages"])
                    or float(row["Delay (s)"]) != float(orig["rate_limit_sec"])
                    or str(row["Ghi chú"] or "") != str(orig["note"])
                ):
                    portal_full = db.get_portal(pid)
                    if portal_full:
                        db.upsert_portal(
                            {
                                **portal_full,
                                "enabled": bool(row["Bật"]),
                                "incremental_max_pages": int(row["Trang/đợt"]),
                                "rate_limit_sec": float(row["Delay (s)"]),
                                "note": str(row["Ghi chú"] or ""),
                            }
                        )
                        changed += 1
            st.success(f"Đã cập nhật {changed} cổng thông tin.")
            st.rerun()


def _apply_finding_preset(status: str, sev: str, scope: str, removed_only: bool) -> None:
    st.session_state["fs_st"] = status
    st.session_state["fs_sev"] = sev
    st.session_state["fs_scope"] = scope
    st.session_state["fs_rem"] = removed_only


def _render_findings_sheet(db: Database, paths) -> None:
    # Ensure preset keys exist before buttons/selectboxes render
    st.session_state.setdefault("fs_st", "open")
    st.session_state.setdefault("fs_sev", "Tất cả")
    st.session_state.setdefault("fs_scope", "all")
    st.session_state.setdefault("fs_rem", False)

    # Quick preset filter chips
    st.caption("Bộ lọc nhanh 1 chạm:")
    p1, p2, p3, p4, p5, p6 = st.columns(6)
    p1.button(
        "📌 Tất cả đang mở",
        key="fs_preset_open",
        width="stretch",
        on_click=_apply_finding_preset,
        args=("open", "Tất cả", "all", False),
    )
    p2.button(
        "🛡️ Dấu mật & Cấm PB",
        key="fs_preset_stamps",
        width="stretch",
        on_click=_apply_finding_preset,
        args=("open", "Tất cả", "stamps", False),
    )
    p3.button(
        "📄 Chỉ tệp PDF/DOCX",
        key="fs_preset_files",
        width="stretch",
        on_click=_apply_finding_preset,
        args=("open", "Tất cả", "files", False),
    )
    p4.button(
        "🔴 Mức Cao",
        key="fs_preset_high",
        width="stretch",
        on_click=_apply_finding_preset,
        args=("open", "high", "all", False),
    )
    p5.button(
        "⏳ Nghi đã gỡ",
        key="fs_preset_rem",
        width="stretch",
        on_click=_apply_finding_preset,
        args=("Tất cả", "Tất cả", "all", True),
    )
    p6.button(
        "📋 Tất cả",
        key="fs_preset_all",
        width="stretch",
        on_click=_apply_finding_preset,
        args=("Tất cả", "Tất cả", "all", False),
    )

    portals = db.list_portals(enabled_only=False)
    portal_opts = {"Tất cả cổng": None} | {f"{p['name']} (#{p['id']})": p["id"] for p in portals}
    runs = db.list_scan_runs(limit=30)
    run_opts = {"Tất cả đợt": None} | {
        f"#{r['id']} ({_fmt_vn_dt(r['started_at'], short=True)})": r["id"] for r in runs
    }

    f1, f2, f3, f4, f5, f6 = st.columns([1.25, 0.9, 1.25, 1.35, 1.0, 0.9])
    status_sel = f1.selectbox(
        "Trạng thái",
        ["open", "Tất cả", "new", "investigating", "false_positive", "resolved"],
        format_func=lambda x: _FINDING_FILTER_STATUS_LABELS.get(x, x),
        key="fs_st",
    )
    sev_sel = f2.selectbox(
        "Mức độ",
        ["Tất cả", "high", "medium", "low"],
        format_func=lambda x: _SEVERITY_LABELS.get(x, x),
        key="fs_sev",
    )
    scope_sel = f3.selectbox(
        "Nhóm cảnh báo",
        ["all", "stamps", "files", "html"],
        format_func=lambda x: _FINDING_SCOPE_LABELS.get(x, x),
        key="fs_scope",
    )
    portal_label = f4.selectbox("Cổng", list(portal_opts.keys()), key="fs_pt")
    run_label = f5.selectbox("Đợt quét", list(run_opts.keys()), key="fs_run")
    removed_only = f6.checkbox("Nghi gỡ", key="fs_rem")

    fs_query = st.text_input(
        "Lọc nhanh cảnh báo",
        placeholder="Tìm theo cổng, URL, mã quy tắc (BM-14...), tiêu đề, trích đoạn hoặc ghi chú...",
        label_visibility="collapsed",
        key="fs_search",
    ).strip().lower()

    db_status_filter = None if status_sel in ("Tất cả", "open") else status_sel
    rows = db.list_findings(
        {
            "status": db_status_filter,
            "severity": None if sev_sel == "Tất cả" else sev_sel,
            "portal_id": portal_opts[portal_label],
            "scan_run_id": run_opts[run_label],
            "removed_only": removed_only,
        }
    )
    if status_sel == "open":
        rows = [f for f in rows if f["status"] in ("new", "investigating")]
    if scope_sel == "stamps":
        rows = [f for f in rows if str(f.get("rule_code", "")) in _STAMP_RULE_CODES]
    elif scope_sel == "files":
        rows = [f for f in rows if str(f.get("source_type", "")).lower() != "html"]
    elif scope_sel == "html":
        rows = [f for f in rows if str(f.get("source_type", "")).lower() == "html"]
    if fs_query:
        rows = [
            f for f in rows
            if fs_query in f"{f.get('portal_name','')} {f.get('url','')} {f.get('rule_code','')} {f.get('page_title','')} {f.get('snippet','')} {f.get('reviewer_note','')}".lower()
        ]

    # Compact filtered summary strip + Excel export of filtered view
    s_high = sum(1 for f in rows if f["severity"] == "high")
    s_med = sum(1 for f in rows if f["severity"] == "medium")
    s_low = sum(1 for f in rows if f["severity"] == "low")
    s_files = sum(1 for f in rows if str(f.get("source_type", "")).lower() != "html")
    s_rem = sum(1 for f in rows if f.get("removed_detected_at"))

    sum_col, dl_col = st.columns([3.6, 1.4])
    sum_col.markdown(
        f"""
        <div class="gs-kpi-strip" style="margin-top:2px;">
          <div class="gs-pill">Đang lọc: <b>{len(rows)}</b></div>
          <div class="gs-pill high">Cao: <b>{s_high}</b></div>
          <div class="gs-pill med">TB: <b>{s_med}</b></div>
          <div class="gs-pill low">Thấp: <b>{s_low}</b></div>
          <div class="gs-pill">Tệp đính kèm: <b>{s_files}</b></div>
          <div class="gs-pill">Nghi đã gỡ: <b>{s_rem}</b></div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    if rows:
        store_snips = db.get_settings().get("store_snippets", "true").lower() == "true"
        with tempfile.NamedTemporaryFile(suffix=".xlsx", delete=False) as tf:
            fx_path = Path(tf.name)
        try:
            export_findings_excel(rows, fx_path, store_snippets=store_snips)
            dl_col.download_button(
                f"⬇ Xuất Excel đang lọc ({len(rows)})",
                data=fx_path.read_bytes(),
                file_name="canh_bao_dang_loc.xlsx",
                mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                width="stretch",
                key="fs_dl_filtered",
            )
        finally:
            fx_path.unlink(missing_ok=True)

    if not rows:
        st.info("Không có cảnh báo nào khớp bộ lọc hiện tại.")
        return

    st.caption(
        "Nhấp trực tiếp cột **Link bài / tệp** để mở kiểm tra · Sửa **Trạng thái** & **Ghi chú xử lý** trực tiếp trên bảng rồi bấm Lưu."
    )
    df = pd.DataFrame(
        [
            {
                "ID": int(f["id"]),
                "Mức độ": _SEVERITY_LABELS.get(f["severity"], f["severity"]),
                "Trạng thái": _STATUS_LABELS.get(f["status"], f["status"]),
                "Cổng": f["portal_name"],
                "Mã": f["rule_code"],
                "Nguồn": f["source_type"],
                "Link bài / tệp": f["url"],
                "Tiêu đề": f.get("page_title", ""),
                "Trích đoạn": f.get("snippet", ""),
                "Trang chứa": f.get("parent_page_url", ""),
                "Lần": int(f["match_count"]),
                "Nghi gỡ": "⏳ Chờ XN" if f.get("removed_detected_at") else "",
                "Ghi chú xử lý": f.get("reviewer_note", ""),
                "Phát hiện": _fmt_vn_dt(f.get("detected_at")),
                "Đợt": f.get("scan_run_id") or "",
            }
            for f in rows
        ]
    )
    edited = st.data_editor(
        df,
        disabled=["ID", "Mức độ", "Cổng", "Mã", "Nguồn", "Link bài / tệp", "Tiêu đề", "Trích đoạn", "Trang chứa", "Lần", "Nghi gỡ", "Phát hiện", "Đợt"],
        hide_index=True,
        width="stretch",
        height=470,
        key="fs_editor",
        column_config={
            "ID": st.column_config.NumberColumn("ID", width=55, pinned=True),
            "Mức độ": st.column_config.TextColumn("Mức độ", width=90, pinned=True),
            "Trạng thái": st.column_config.SelectboxColumn(
                "Trạng thái",
                options=list(_STATUS_LABELS.values()),
                required=True,
                width=120,
            ),
            "Cổng": st.column_config.TextColumn("Cổng", width=175),
            "Mã": st.column_config.TextColumn("Mã", width=68),
            "Nguồn": st.column_config.TextColumn("Nguồn", width=62),
            "Link bài / tệp": st.column_config.LinkColumn("Link bài / tệp", width=265),
            "Tiêu đề": st.column_config.TextColumn("Tiêu đề", width=210),
            "Trích đoạn": st.column_config.TextColumn("Trích đoạn ngắn", width=300),
            "Trang chứa": st.column_config.LinkColumn("Trang chứa file", width=180),
            "Lần": st.column_config.NumberColumn("Lần", width=50),
            "Ghi chú xử lý": st.column_config.TextColumn("Ghi chú xử lý", width=185),
            "Phát hiện": st.column_config.TextColumn("Phát hiện", width=130),
        },
    )

    c_save, c_xlsx, c_html, c_regen = st.columns([1.4, 1.15, 1.2, 1.25])
    if c_save.button("💾 Lưu thay đổi trên bảng", type="primary", width="stretch", key="fs_save_btn"):
        orig_map = {int(r["id"]): r for r in rows}
        updated = 0
        for rec in edited.to_dict("records"):
            fid = int(rec["ID"])
            new_st = _STATUS_FROM_LABEL.get(rec["Trạng thái"], "new")
            new_note = str(rec["Ghi chú xử lý"] or "")
            orig = orig_map[fid]
            if new_st != orig["status"] or new_note != str(orig.get("reviewer_note", "")):
                db.update_finding_triage(fid, new_st, new_note)
                updated += 1
        st.success(f"Đã lưu cập nhật cho {updated} cảnh báo.")
        st.rerun()

    if runs:
        latest = runs[0]
        xp = Path(latest["report_xlsx_path"]) if latest.get("report_xlsx_path") else None
        if xp and xp.is_file():
            c_xlsx.download_button(
                "⬇ Báo cáo Excel đợt mới",
                data=xp.read_bytes(),
                file_name=xp.name,
                mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                width="stretch",
                key="fs_dl_run_xlsx",
            )
        hp = Path(latest["report_html_path"]) if latest.get("report_html_path") else None
        if hp and hp.is_file():
            c_html.download_button(
                "⬇ Báo cáo HTML offline",
                data=hp.read_bytes(),
                file_name=hp.name,
                mime="text/html",
                width="stretch",
                key="fs_dl_run_html",
            )
        if c_regen.button("🔄 Xuất lại báo cáo đợt mới", width="stretch", key="fs_regen_btn"):
            store_snips = db.get_settings().get("store_snippets", "true").lower() == "true"
            xp_new, hp_new = export_reports(db, int(latest["id"]), paths.reports_dir, store_snippets=store_snips)
            db.update_scan_run_reports(int(latest["id"]), str(xp_new), str(hp_new))
            st.success(f"Đã xuất lại: {xp_new.name}")
            st.rerun()

    # Bulk triage bar for all currently filtered findings
    with st.expander(f"⚡ Xử lý hàng loạt cho {len(rows)} cảnh báo đang lọc", expanded=False):
        st.caption("Áp dụng cùng 1 trạng thái (và ghi chú tùy chọn) cho toàn bộ danh sách đang hiển thị ở bộ lọc phía trên.")
        b1, b2, b3 = st.columns([1.2, 2.0, 1.3])
        bulk_status = b1.selectbox(
            "Chuyển sang trạng thái",
            ["false_positive", "investigating", "resolved", "new"],
            format_func=lambda x: _STATUS_LABELS.get(x, x),
            key="fs_bulk_status",
        )
        bulk_note = b2.text_input(
            "Ghi chú xử lý chung (để trống nếu muốn giữ ghi chú cũ)",
            placeholder="Ví dụ: Chiến dịch tuyên truyền dân sự công khai",
            key="fs_bulk_note",
        )
        confirm_bulk = b3.checkbox(
            f"Xác nhận áp dụng ({len(rows)} dòng)",
            value=False,
            key="fs_bulk_confirm",
        )
        if st.button(
            f"⚡ Cập nhật hàng loạt ({len(rows)} cảnh báo)",
            key="fs_bulk_apply",
            disabled=not confirm_bulk,
        ):
            ids = [int(f["id"]) for f in rows]
            cnt = db.update_findings_triage_bulk(ids, bulk_status, reviewer_note=bulk_note or None)
            st.success(f"Đã cập nhật {cnt} cảnh báo sang trạng thái '{_STATUS_LABELS[bulk_status]}'.")
            st.rerun()


def _render_unparsed_sheet(db: Database) -> None:
    open_all = db.list_unparsed_items(status="new")
    if open_all:
        counts_by_reason: dict[str, int] = {}
        for item in open_all:
            rs = str(item.get("reason", ""))
            counts_by_reason[rs] = counts_by_reason.get(rs, 0) + 1
        pills_html = "".join(
            f'<div class="gs-pill med">{html.escape(str(_REASON_LABELS.get(rs, rs)))}: <b>{cnt}</b></div>'
            for rs, cnt in sorted(counts_by_reason.items(), key=lambda kv: -kv[1])
        )
        st.markdown(f'<div class="gs-kpi-strip">{pills_html}</div>', unsafe_allow_html=True)

    portals = db.list_portals(enabled_only=False)
    portal_opts = {"Tất cả cổng": None} | {f"{p['name']} (#{p['id']})": p["id"] for p in portals}

    u1, u2, u3, u4 = st.columns([1.0, 1.35, 1.35, 1.6])
    st_filter = u1.selectbox(
        "Trạng thái mục",
        ["new", "checked", "ignored", "Tất cả"],
        format_func=lambda x: _UNPARSED_STATUS_LABELS.get(x, x),
        key="u_filter_status",
    )
    reason_filter = u2.selectbox(
        "Lý do",
        ["Tất cả"] + list(_REASON_LABELS.keys()),
        format_func=lambda x: _REASON_LABELS.get(x, x),
        key="u_filter_reason",
    )
    u_portal_lbl = u3.selectbox("Cổng", list(portal_opts.keys()), key="u_filter_portal")
    u_query = u4.text_input(
        "Tìm nhanh",
        placeholder="Tìm theo URL, cổng hoặc chi tiết lỗi...",
        key="u_filter_query",
    ).strip().lower()

    items = db.list_unparsed_items(
        status=None if st_filter == "Tất cả" else st_filter,
        portal_id=portal_opts[u_portal_lbl],
        reason=None if reason_filter == "Tất cả" else reason_filter,
    )
    if u_query:
        items = [
            u for u in items
            if u_query in f"{u.get('portal_name','')} {u.get('url','')} {u.get('detail','')} {u.get('parent_page_url','')}".lower()
        ]
    if not items:
        st.info("Không có mục nào cần kiểm tra thủ công khớp bộ lọc.")
        return

    st.caption(f"Tìm thấy **{len(items)}** mục — nhấp cột **URL** hoặc **Trang chứa file** để mở kiểm tra.")
    df = pd.DataFrame(
        [
            {
                "ID": int(u["id"]),
                "Cổng": u["portal_name"],
                "Lý do": _REASON_LABELS.get(u["reason"], u["reason"]),
                "Loại": u["source_type"],
                "URL": u["url"],
                "Trang chứa": u.get("parent_page_url", ""),
                "Chi tiết": u["detail"],
                "Trạng thái": _UNPARSED_STATUS_LABELS.get(u["status"], u["status"]),
                "Ghi chú": u.get("reviewer_note", ""),
                "Lần cuối": _fmt_vn_dt(u.get("last_seen_at")),
            }
            for u in items
        ]
    )
    edited = st.data_editor(
        df,
        disabled=["ID", "Cổng", "Lý do", "Loại", "URL", "Trang chứa", "Chi tiết", "Lần cuối"],
        hide_index=True,
        width="stretch",
        height=450,
        key="up_editor",
        column_config={
            "ID": st.column_config.NumberColumn("ID", width=55, pinned=True),
            "URL": st.column_config.LinkColumn("URL tệp / trang", width=250),
            "Trang chứa": st.column_config.LinkColumn("Trang chứa file", width=180),
            "Trạng thái": st.column_config.SelectboxColumn(
                "Trạng thái",
                options=list(_UNPARSED_STATUS_LABELS.values()),
                required=True,
                width=130,
            ),
            "Ghi chú": st.column_config.TextColumn("Ghi chú", width=180),
            "Lần cuối": st.column_config.TextColumn("Lần cuối", width=130),
        },
    )
    if st.button("💾 Lưu thay đổi mục kiểm tra thủ công", type="primary", key="up_save_btn"):
        orig_map = {int(u["id"]): u for u in items}
        updated = 0
        for rec in edited.to_dict("records"):
            iid = int(rec["ID"])
            nst = _UNPARSED_FROM_LABEL.get(rec["Trạng thái"], "new")
            nnote = str(rec["Ghi chú"] or "")
            orig = orig_map[iid]
            if nst != orig["status"] or nnote != str(orig.get("reviewer_note", "")):
                db.update_unparsed_status(iid, nst, nnote)
                updated += 1
        st.success(f"Đã lưu cập nhật cho {updated} mục.")
        st.rerun()

    with st.expander(f"⚡ Cập nhật hàng loạt cho {len(items)} mục đang lọc", expanded=False):
        ub1, ub2, ub3 = st.columns([1.2, 2.0, 1.3])
        u_bulk_st = ub1.selectbox(
            "Chuyển sang trạng thái",
            ["checked", "ignored", "new"],
            format_func=lambda x: _UNPARSED_STATUS_LABELS.get(x, x),
            key="up_bulk_status",
        )
        u_bulk_note = ub2.text_input(
            "Ghi chú chung (tùy chọn)",
            placeholder="Ví dụ: Đã kiểm tra tay bản scan công khai",
            key="up_bulk_note",
        )
        u_bulk_ok = ub3.checkbox(f"Xác nhận ({len(items)} mục)", value=False, key="up_bulk_confirm")
        if st.button(
            f"⚡ Cập nhật hàng loạt ({len(items)} mục)",
            key="up_bulk_apply",
            disabled=not u_bulk_ok,
        ):
            cnt = db.update_unparsed_status_bulk(
                [int(u["id"]) for u in items], u_bulk_st, reviewer_note=u_bulk_note or None
            )
            st.success(f"Đã cập nhật {cnt} mục sang '{_UNPARSED_STATUS_LABELS[u_bulk_st]}'.")
            st.rerun()


def _render_portals_sheet(db: Database) -> None:
    imp_col, exp_col, tpl_col = st.columns([2.2, 1.3, 1.3])
    uploaded = imp_col.file_uploader(
        "Import Excel danh sách cổng (cập nhật theo base_url)",
        type=["xlsx"],
        key="imp_portals",
    )
    if uploaded is not None and imp_col.button("📥 Thực hiện Import cổng", key="imp_portals_btn"):
        with tempfile.NamedTemporaryFile(suffix=".xlsx", delete=False) as tf:
            tf.write(uploaded.getvalue())
            tmp_path = Path(tf.name)
        try:
            stats = import_portals_excel(db, tmp_path)
            st.success(f"Import hoàn tất: +{stats.get('inserted', 0)} mới, {stats.get('updated', 0)} cập nhật.")
            st.rerun()
        except Exception as exc:
            st.error(f"Lỗi đọc file Excel: {exc}")
        finally:
            tmp_path.unlink(missing_ok=True)

    with tempfile.NamedTemporaryFile(suffix=".xlsx", delete=False) as tf:
        exp_path = Path(tf.name)
    try:
        export_portals_excel(db, exp_path)
        exp_col.download_button(
            "⬇ Export danh sách (.xlsx)",
            data=exp_path.read_bytes(),
            file_name="portals_export.xlsx",
            mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            width="stretch",
            key="pt_dl_export",
        )
    finally:
        exp_path.unlink(missing_ok=True)

    tpl_col.download_button(
        "📄 Tải file mẫu (.xlsx)",
        data=_build_template_bytes("portals_example.xlsx"),
        file_name="portals_example.xlsx",
        mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        width="stretch",
        key="pt_dl_tpl",
    )

    portals = db.list_portals(enabled_only=False)
    if portals:
        pt_search = st.text_input(
            "Tìm cổng thông tin",
            placeholder="Lọc theo tên cơ quan, URL hoặc ghi chú...",
            label_visibility="collapsed",
            key="pt_search",
        ).strip().lower()
        shown_portals = [
            p for p in portals
            if not pt_search or pt_search in f"{p['name']} {p['base_url']} {p.get('note','')}".lower()
        ]
        st.caption(f"Hiển thị **{len(shown_portals)}/{len(portals)}** cổng.")
        if shown_portals:
            df = pd.DataFrame(
                [
                    {
                        "ID": int(p["id"]),
                        "Tên cổng": p["name"],
                        "URL gốc": p["base_url"],
                        "Bật": bool(p["enabled"]),
                        "TLS": bool(p["verify_tls"]),
                        "Trang/đợt": int(p["incremental_max_pages"]),
                        "Độ sâu": int(p["max_depth"]),
                        "Max sâu": int(p["max_pages"]),
                        "Delay (s)": float(p["rate_limit_sec"]),
                        "Ghi chú": p.get("note", ""),
                    }
                    for p in shown_portals
                ]
            )
            edited = st.data_editor(
                df,
                disabled=["ID", "URL gốc"],
                hide_index=True,
                width="stretch",
                height=390,
                key="pt_editor",
                column_config={
                    "ID": st.column_config.NumberColumn("ID", width=55, pinned=True),
                    "URL gốc": st.column_config.LinkColumn("URL gốc", width=230),
                    "Bật": st.column_config.CheckboxColumn("Bật", width=55, help="Tắt để bỏ qua cổng khi chạy quét."),
                    "TLS": st.column_config.CheckboxColumn("TLS", width=55, help="Kiểm tra chứng chỉ SSL/HTTPS."),
                    "Trang/đợt": st.column_config.NumberColumn("Trang/đợt", min_value=1, max_value=500, step=1, width=85),
                    "Độ sâu": st.column_config.NumberColumn("Độ sâu", min_value=0, max_value=5, step=1, width=70),
                    "Max sâu": st.column_config.NumberColumn("Max sâu", min_value=1, max_value=2000, step=10, width=80),
                    "Delay (s)": st.column_config.NumberColumn("Delay (s)", min_value=0.0, max_value=30.0, step=0.5, width=80),
                },
            )
            if st.button("💾 Lưu bảng cổng thông tin", type="primary", key="pt_save_tbl"):
                changed = 0
                orig_map = {int(p["id"]): p for p in shown_portals}
                for rec in edited.to_dict("records"):
                    pid = int(rec["ID"])
                    orig = orig_map[pid]
                    if (
                        str(rec["Tên cổng"]) != str(orig["name"])
                        or bool(rec["Bật"]) != bool(orig["enabled"])
                        or bool(rec["TLS"]) != bool(orig["verify_tls"])
                        or int(rec["Trang/đợt"]) != int(orig["incremental_max_pages"])
                        or int(rec["Độ sâu"]) != int(orig["max_depth"])
                        or int(rec["Max sâu"]) != int(orig["max_pages"])
                        or float(rec["Delay (s)"]) != float(orig["rate_limit_sec"])
                        or str(rec["Ghi chú"] or "") != str(orig.get("note", ""))
                    ):
                        db.upsert_portal(
                            {
                                **orig,
                                "name": str(rec["Tên cổng"]),
                                "enabled": bool(rec["Bật"]),
                                "verify_tls": bool(rec["TLS"]),
                                "incremental_max_pages": int(rec["Trang/đợt"]),
                                "max_depth": int(rec["Độ sâu"]),
                                "max_pages": int(rec["Max sâu"]),
                                "rate_limit_sec": float(rec["Delay (s)"]),
                                "note": str(rec["Ghi chú"] or ""),
                            }
                        )
                        changed += 1
                st.success(f"Đã lưu thay đổi cho {changed} cổng thông tin.")
                st.rerun()

    with st.expander("➕ Thêm / Cập nhật 1 cổng hoặc Xóa cổng"):
        with st.form("add_portal_form"):
            p_name = st.text_input("Tên cổng", placeholder="Ví dụ: UBND xã ABC")
            p_url = st.text_input("URL gốc", placeholder="https://example.gov.vn")
            c1, c2, c3, c4 = st.columns(4)
            inc_pages = c1.number_input("Trang tối đa (định kỳ)", min_value=1, max_value=500, value=40, help="Số trang tối đa mỗi đợt quét định kỳ hàng tuần.")
            deep_depth = c2.number_input("Độ sâu (quét sâu)", min_value=0, max_value=5, value=2, help="Số tầng liên kết đi sâu từ trang chủ.")
            deep_pages = c3.number_input("Trang tối đa (quét sâu)", min_value=1, max_value=2000, value=100)
            rate = c4.number_input("Độ trễ giữa request (giây)", min_value=0.0, max_value=30.0, value=1.0, step=0.5, help="Giúp tránh gây tải hoặc bị cổng chặn IP.")
            c5, c6, c7 = st.columns(3)
            enabled = c5.checkbox("Bật quét", value=True)
            verify_tls = c6.checkbox("Xác minh SSL/TLS", value=True, help="Chỉ tắt nếu cổng .gov.vn dùng chứng chỉ tự ký/lỗi chuỗi CA.")
            seed_paths = c7.text_input("Đường dẫn ưu tiên", value="/van-ban, /tin-tuc")
            allowed_assets = st.text_input("Domain phụ tải file đính kèm (tùy chọn)", placeholder="cdn.example.gov.vn")
            p_note = st.text_input("Ghi chú / Nhóm đơn vị", placeholder="Ví dụ: Xã / Phường hoặc Sở, Ban, ngành")
            if st.form_submit_button("Lưu cổng thông tin", type="primary"):
                if not p_url.strip():
                    st.error("URL gốc không được để trống.")
                else:
                    db.upsert_portal(
                        {
                            "name": p_name.strip() or p_url.strip(),
                            "base_url": p_url.strip(),
                            "enabled": enabled,
                            "incremental_max_pages": int(inc_pages),
                            "max_depth": int(deep_depth),
                            "max_pages": int(deep_pages),
                            "rate_limit_sec": float(rate),
                            "verify_tls": verify_tls,
                            "seed_paths": seed_paths,
                            "allowed_asset_domains": allowed_assets,
                            "note": p_note.strip(),
                        }
                    )
                    st.success("Đã lưu cổng thông tin.")
                    st.rerun()
        if portals:
            st.divider()
            del_map = {f"#{p['id']} {p['name']} ({p['base_url']})": int(p["id"]) for p in portals}
            d1, d2, d3 = st.columns([2.2, 1.3, 1.0])
            del_lbl = d1.selectbox("Chọn cổng cần xóa", list(del_map.keys()), key="pt_del_pick")
            del_ok = d2.checkbox("Xác nhận xóa cổng & dữ liệu liên quan", value=False, key="pt_del_confirm")
            if d3.button("🗑 Xóa cổng", key="pt_del_btn", disabled=not del_ok, width="stretch"):
                db.delete_portal(del_map[del_lbl])
                st.success("Đã xóa cổng đã chọn.")
                st.rerun()


def _render_keywords_sheet(db: Database) -> None:
    imp_col, exp_col, tpl_col, seed_col = st.columns([1.8, 1.15, 1.15, 1.6])
    uploaded = imp_col.file_uploader("Import Excel từ khóa & ngoại lệ (theo rule_code)", type=["xlsx"], key="imp_kw")
    if uploaded is not None and imp_col.button("📥 Thực hiện Import từ khóa", key="imp_kw_btn"):
        with tempfile.NamedTemporaryFile(suffix=".xlsx", delete=False) as tf:
            tf.write(uploaded.getvalue())
            tmp_path = Path(tf.name)
        try:
            stats = import_keywords_excel(db, tmp_path)
            st.success(f"Import hoàn tất: {stats}")
            st.rerun()
        except Exception as exc:
            st.error(f"Lỗi đọc file Excel: {exc}")
        finally:
            tmp_path.unlink(missing_ok=True)

    with tempfile.NamedTemporaryFile(suffix=".xlsx", delete=False) as tf:
        exp_path = Path(tf.name)
    try:
        export_keywords_excel(db, exp_path)
        exp_col.download_button(
            "⬇ Export (.xlsx)",
            data=exp_path.read_bytes(),
            file_name="keywords_export.xlsx",
            mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            width="stretch",
            key="kw_dl_export",
        )
    finally:
        exp_path.unlink(missing_ok=True)

    tpl_col.download_button(
        "📄 Tải mẫu (.xlsx)",
        data=_build_template_bytes("keywords_example.xlsx"),
        file_name="keywords_example.xlsx",
        mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        width="stretch",
        key="kw_dl_tpl",
    )

    if seed_col.button(
        "📚 Nạp 24 quy tắc BMNN",
        key="seed_bmnn_pack_btn",
        width="stretch",
        help="Thêm/cập nhật bộ 24 quy tắc từ 33 danh mục BMNN (2026–2027) và ngoại lệ giảm báo nhầm. Không xóa quy tắc tự thêm.",
    ):
        res = seed_bmnn_rule_pack(db)
        st.success(
            f"Đã nạp bộ quy tắc chuẩn 33 danh mục BMNN: "
            f"+{res['keywords_inserted']} mới, {res['keywords_updated']} cập nhật, {res['exclusions_upserted']} ngoại lệ."
        )
        st.rerun()

    # Quick live tester (preserves stable keys quick_test_text and quick_test_btn for smoke test)
    st.markdown('<div class="gs-section-title">Thử nghiệm nhanh trên văn bản dán tay</div>', unsafe_allow_html=True)
    sample_text = st.text_area(
        "Dán đoạn văn bản để thử bộ từ khóa và ngoại lệ hiện tại",
        placeholder="Ví dụ: TUYỆT MẬT / Số: 12/CV-M hoặc một đoạn thông báo cần kiểm tra...",
        key="quick_test_text",
        height=100,
    )
    qt1, qt2 = st.columns([1.2, 2.5])
    src_type = qt1.selectbox("Loại nguồn giả lập", ["html", "pdf", "docx", "xlsx"], key="quick_test_src")
    if qt2.button("▶ Chạy thử so khớp", key="quick_test_btn", type="primary"):
        downgrade_ctx = db.get_settings().get("downgrade_public_context", "true").lower() == "true"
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
        pub_ctx = detect_public_context(sample_text, src_type) if downgrade_ctx else None
        if pub_ctx:
            st.info(f"ℹ️ Phát hiện ngữ cảnh công khai: **{_PUBLIC_CTX_LABELS.get(pub_ctx, pub_ctx)}** (tự động hạ mức với quy tắc không thuộc nhóm đặc biệt).")
        hits = match_document(
            sample_text, src_type, kw_rules, ex_rules, store_snippets=True, downgrade_public_context=downgrade_ctx
        )
        if not hits:
            st.success("✅ Không có quy tắc nào khớp (an toàn hoặc đã được loại bởi ngoại lệ).")
        else:
            st.dataframe(
                pd.DataFrame(
                    [
                        {
                            "Mã": h.rule_code,
                            "Nhãn": h.label,
                            "Mức độ": _SEVERITY_LABELS.get(h.severity, h.severity),
                            "Số lần": h.match_count,
                            "Trích đoạn": h.snippet,
                        }
                        for h in hits
                    ]
                ),
                width="stretch",
                hide_index=True,
            )

    keywords = db.list_keywords(enabled_only=False)
    exclusions = db.list_exclusions(enabled_only=False)

    kw_search = st.text_input(
        "Lọc nhanh quy tắc & ngoại lệ",
        placeholder="Tìm theo mã (BM-08), tên, pattern hoặc cụm ngoại lệ...",
        key="kw_search",
    ).strip().lower()

    if keywords:
        shown_kw = [
            k for k in keywords
            if not kw_search or kw_search in f"{k['rule_code']} {k['label']} {k['pattern']} {k['note']}".lower()
        ]
        st.markdown(f'<div class="gs-section-title">Bảng từ khóa hiện có ({len(shown_kw)}/{len(keywords)})</div>', unsafe_allow_html=True)
        if shown_kw:
            kw_df = pd.DataFrame(
                [
                    {
                        "ID": int(k["id"]),
                        "Mã": k["rule_code"],
                        "Tên hiển thị": k["label"],
                        "Pattern": k["pattern"],
                        "Kiểu": k["match_type"],
                        "Mức độ": _SEVERITY_LABELS.get(k["severity"], k["severity"]),
                        "Phạm vi": k["target_scope"],
                        "Bật": bool(k["enabled"]),
                        "Ghi chú": k["note"],
                    }
                    for k in shown_kw
                ]
            )
            edited_kw = st.data_editor(
                kw_df,
                disabled=["ID", "Mã", "Tên hiển thị", "Pattern", "Kiểu", "Phạm vi"],
                hide_index=True,
                width="stretch",
                height=340,
                key="kw_editor",
                column_config={
                    "ID": st.column_config.NumberColumn("ID", width=50, pinned=True),
                    "Mã": st.column_config.TextColumn("Mã", width=72, pinned=True),
                    "Mức độ": st.column_config.SelectboxColumn(
                        "Mức độ",
                        options=list(_SEVERITY_LABELS.values()),
                        required=True,
                        width=105,
                    ),
                    "Bật": st.column_config.CheckboxColumn("Bật", width=55),
                    "Ghi chú": st.column_config.TextColumn("Ghi chú", width=260),
                },
            )
            if st.button("💾 Lưu bật/tắt & mức độ từ khóa", key="kw_save_tbl"):
                orig_kw = {int(k["id"]): k for k in shown_kw}
                changed = 0
                for rec in edited_kw.to_dict("records"):
                    kid = int(rec["ID"])
                    orig = orig_kw[kid]
                    new_en = bool(rec["Bật"])
                    new_sev = _SEVERITY_FROM_LABEL.get(rec["Mức độ"], orig["severity"])
                    new_note = str(rec["Ghi chú"] or "")
                    if new_en != bool(orig["enabled"]) or new_sev != orig["severity"] or new_note != str(orig["note"]):
                        db.upsert_keyword({**orig, "enabled": new_en, "severity": new_sev, "note": new_note})
                        changed += 1
                st.success(f"Đã cập nhật {changed} quy tắc từ khóa.")
                st.rerun()

    if exclusions:
        shown_ex = [
            e for e in exclusions
            if not kw_search or kw_search in f"{e['phrase']} {e.get('keyword_rule_code') or ''} {e['note']}".lower()
        ]
        st.markdown(f'<div class="gs-section-title">Bảng ngoại lệ giảm báo nhầm ({len(shown_ex)}/{len(exclusions)})</div>', unsafe_allow_html=True)
        if shown_ex:
            ex_df = pd.DataFrame(
                [
                    {
                        "ID": int(e["id"]),
                        "Cụm ngoại lệ": e["phrase"],
                        "Áp dụng cho": e.get("keyword_rule_code") or "Toàn cục",
                        "Regex": bool(e["is_regex"]),
                        "Bật": bool(e["enabled"]),
                        "Ghi chú": e["note"],
                    }
                    for e in shown_ex
                ]
            )
            edited_ex = st.data_editor(
                ex_df,
                disabled=["ID", "Cụm ngoại lệ", "Áp dụng cho", "Regex"],
                hide_index=True,
                width="stretch",
                height=300,
                key="ex_editor",
                column_config={
                    "ID": st.column_config.NumberColumn("ID", width=50, pinned=True),
                    "Bật": st.column_config.CheckboxColumn("Bật", width=55),
                    "Ghi chú": st.column_config.TextColumn("Ghi chú", width=260),
                },
            )
            if st.button("💾 Lưu bật/tắt ngoại lệ", key="ex_save_tbl"):
                orig_ex = {int(e["id"]): e for e in shown_ex}
                changed = 0
                for rec in edited_ex.to_dict("records"):
                    eid = int(rec["ID"])
                    orig = orig_ex[eid]
                    new_en = bool(rec["Bật"])
                    new_note = str(rec["Ghi chú"] or "")
                    if new_en != bool(orig["enabled"]) or new_note != str(orig["note"]):
                        db.upsert_exclusion({**orig, "enabled": new_en, "note": new_note})
                        changed += 1
                st.success(f"Đã cập nhật {changed} ngoại lệ.")
                st.rerun()

    with st.expander("➕ Thêm / Sửa / Xóa từ khóa và ngoại lệ"):
        with st.form("add_kw_form"):
            k1, k2, k3 = st.columns(3)
            rule_code = k1.text_input("Mã quy tắc (ví dụ BM-25)")
            label = k2.text_input("Tên hiển thị")
            pattern = k3.text_input("Từ khóa / Pattern")
            k4, k5, k6, k7 = st.columns(4)
            match_type = k4.selectbox("Kiểu khớp", ["exact", "phrase", "regex"], help="exact: đứng độc lập; phrase: cụm từ; regex: biểu thức chính quy.")
            severity = k5.selectbox("Mức độ", ["high", "medium", "low"], format_func=lambda x: _SEVERITY_LABELS.get(x, x))
            scope = k6.selectbox("Phạm vi", ["all", "html", "attachment"])
            accent_sens = k7.checkbox("Phân biệt dấu", value=True)
            k8, k9 = st.columns(2)
            case_sens = k8.checkbox("Phân biệt HOA/thường", value=False)
            kw_note = k9.text_input("Ghi chú quy tắc")
            if st.form_submit_button("Lưu từ khóa", type="primary"):
                if not rule_code.strip() or not pattern.strip():
                    st.error("Cần nhập mã quy tắc và pattern.")
                elif match_type == "regex" and not validate_regex(pattern)[0]:
                    st.error(f"Regex không hợp lệ: {validate_regex(pattern)[1]}")
                else:
                    db.upsert_keyword(
                        {
                            "rule_code": rule_code.strip(),
                            "label": label.strip() or rule_code.strip(),
                            "pattern": pattern,
                            "match_type": match_type,
                            "severity": severity,
                            "target_scope": scope,
                            "accent_sensitive": accent_sens,
                            "case_sensitive": case_sens,
                            "enabled": True,
                            "note": kw_note,
                        }
                    )
                    st.success("Đã lưu từ khóa.")
                    st.rerun()

        with st.form("add_ex_form"):
            applies_opts = {"Toàn cục (mọi quy tắc)": None} | {
                f"{k['rule_code']} — {k['label']}": int(k["id"]) for k in keywords
            }
            ex1, ex2 = st.columns([2, 1.5])
            ex_phrase = ex1.text_input("Cụm từ ngoại lệ")
            ex_target_lbl = ex2.selectbox("Áp dụng cho quy tắc", list(applies_opts.keys()))
            ex3, ex4 = st.columns([2.5, 1.0])
            ex_note = ex3.text_input("Ghi chú ngoại lệ")
            ex_regex = ex4.checkbox("Là Regex", value=False)
            if st.form_submit_button("Lưu ngoại lệ", type="primary"):
                if not ex_phrase.strip():
                    st.error("Cụm ngoại lệ không được để trống.")
                elif ex_regex and not validate_regex(ex_phrase)[0]:
                    st.error(f"Regex không hợp lệ: {validate_regex(ex_phrase)[1]}")
                else:
                    db.upsert_exclusion(
                        {
                            "phrase": ex_phrase.strip(),
                            "applies_to_keyword_id": applies_opts[ex_target_lbl],
                            "is_regex": ex_regex,
                            "enabled": True,
                            "note": ex_note,
                        }
                    )
                    st.success("Đã lưu ngoại lệ.")
                    st.rerun()

        if keywords or exclusions:
            st.divider()
            if keywords:
                del_kw_map = {f"{k['rule_code']} — {k['label']}": int(k["id"]) for k in keywords}
                dk1, dk2, dk3 = st.columns([2.2, 1.2, 1.0])
                dk_pick = dk1.selectbox("Xóa từ khóa", list(del_kw_map.keys()), key="kw_del_pick")
                dk_ok = dk2.checkbox("Xác nhận xóa từ khóa", value=False, key="kw_del_confirm")
                if dk3.button("🗑 Xóa", key="kw_del_btn", disabled=not dk_ok, width="stretch"):
                    db.delete_keyword(del_kw_map[dk_pick])
                    st.success("Đã xóa từ khóa.")
                    st.rerun()
            if exclusions:
                del_ex_map = {
                    f"#{e['id']} {e['phrase']} ({e.get('keyword_rule_code') or 'Toàn cục'})": int(e["id"])
                    for e in exclusions
                }
                de1, de2, de3 = st.columns([2.2, 1.2, 1.0])
                de_pick = de1.selectbox("Xóa ngoại lệ", list(del_ex_map.keys()), key="ex_del_pick")
                de_ok = de2.checkbox("Xác nhận xóa ngoại lệ", value=False, key="ex_del_confirm")
                if de3.button("🗑 Xóa", key="ex_del_btn", disabled=not de_ok, width="stretch"):
                    db.delete_exclusion(del_ex_map[de_pick])
                    st.success("Đã xóa ngoại lệ.")
                    st.rerun()


def _render_system_health(db: Database, secrets) -> None:
    st.markdown('<div class="gs-section-title">B. Sức khỏe hệ thống</div>', unsafe_allow_html=True)
    db_info = db.get_db_info()
    tess, pdftoppm = find_ocr_binaries()
    langs = sorted(list_tesseract_langs(tess)) if tess else []
    has_vie = "vie" in langs
    soffice, antiword = find_doc_converter()
    chrome_bin = find_chrome_binary()

    db_ok = db_info["integrity"] == "ok"
    db_cls = "ok" if db_ok else "warn"
    db_txt = (
        f"<b>{'✅' if db_ok else '⚠️'} CSDL SQLite</b><br>"
        f"{_fmt_bytes(db_info['size_bytes'])} (WAL {_fmt_bytes(db_info['wal_bytes'])}) · "
        f"{html.escape(str(db_info['integrity']))}"
    )
    tess_cls = "ok" if (tess and has_vie) else ("warn" if tess else "off")
    langs_safe = html.escape(", ".join(langs[:4]))
    tess_txt = (
        f"<b>{'✅' if (tess and has_vie) else ('⚠️' if tess else '⚪')} Tesseract OCR</b><br>"
        + (f"Sẵn sàng ({langs_safe})" if has_vie else ("Thiếu gói 'vie'" if tess else "Chưa cài đặt"))
    )
    ppm_cls = "ok" if pdftoppm else "off"
    ppm_txt = f"<b>{'✅' if pdftoppm else '⚪'} Poppler (PDF→ảnh)</b><br>{'Sẵn sàng' if pdftoppm else 'Chưa cài đặt'}"
    doc_bin = soffice or antiword
    doc_cls = "ok" if doc_bin else "off"
    doc_txt = f"<b>{'✅' if doc_bin else '⚪'} Đọc file .doc cũ</b><br>{'LibreOffice/antiword sẵn sàng' if doc_bin else 'Chưa cài (sẽ báo kiểm tra tay)'}"
    chr_cls = "ok" if chrome_bin else "off"
    chr_txt = f"<b>{'✅' if chrome_bin else '⚪'} Chrome headless</b><br>{'Sẵn sàng cho trang JS/SPA' if chrome_bin else 'Chưa cài (tùy chọn)'}"
    sec_ok = bool(secrets.smtp_password or secrets.telegram_bot_token)
    sec_cls = "ok" if sec_ok else "off"
    sec_txt = (
        f"<b>{'✅' if sec_ok else '⚪'} Bí mật .env</b><br>"
        f"SMTP: {'Có' if secrets.smtp_password else 'Không'} · "
        f"TG: {'Có' if secrets.telegram_bot_token else 'Không'}"
    )

    st.markdown(
        f"""
        <div class="gs-health-grid">
          <div class="gs-health {db_cls}">{db_txt}</div>
          <div class="gs-health {tess_cls}">{tess_txt}</div>
          <div class="gs-health {ppm_cls}">{ppm_txt}</div>
          <div class="gs-health {doc_cls}">{doc_txt}</div>
          <div class="gs-health {chr_cls}">{chr_txt}</div>
          <div class="gs-health {sec_cls}">{sec_txt}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if not (tess and has_vie and pdftoppm and doc_bin):
        with st.expander("💡 Lệnh cài nhanh công cụ bổ trợ trên Windows (PowerShell)", expanded=False):
            cmds = []
            if not (tess and has_vie):
                cmds.append("winget install --id UB-Mannheim.TesseractOCR -e   # Nho tick goi Vietnamese (vie)")
            if not pdftoppm:
                cmds.append("winget install --id oschwartz10612.Poppler -e")
            if not doc_bin:
                cmds.append("winget install --id TheDocumentFoundation.LibreOffice -e")
            st.code("\n".join(cmds), language="powershell")
            st.caption("Sau khi cài xong, khởi động lại phần mềm — ứng dụng tự dò cả đường dẫn WinGet và Program Files.")


def _render_run_and_settings(db: Database, paths, secrets) -> None:
    portals = db.list_portals(enabled_only=False)
    portal_map = {f"#{p['id']} {p['name']}": int(p["id"]) for p in portals}
    runs = db.list_scan_runs(limit=30)
    seen_stats = db.get_seen_url_stats()
    s = db.get_settings()

    # Section A: Run Scan Now
    st.markdown('<div class="gs-section-title">A. Chạy rà soát ngay</div>', unsafe_allow_html=True)
    st.markdown(
        f"""
        <div class="gs-kpi-strip">
          <div class="gs-pill ok">Bộ nhớ URL đã quét: <b>{seen_stats['total']}</b></div>
          <div class="gs-pill">Bài viết chi tiết: <b>{seen_stats['html_leaf']}</b></div>
          <div class="gs-pill">Trang chuyên mục: <b>{seen_stats['html_hub']}</b></div>
          <div class="gs-pill">Tệp đính kèm: <b>{seen_stats['files']}</b></div>
          <div class="gs-pill low">Đệm OCR dùng chung: <b>{seen_stats['blobs']}</b></div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    cur_fp = db.compute_rules_fingerprint()
    last_fp = db.get_latest_seen_rules_fingerprint()
    if last_fp and cur_fp and last_fp != cur_fp:
        st.info(
            "ℹ️ Bộ từ khóa/ngoại lệ vừa thay đổi so với lần quét gần nhất — "
            "tick **Quét lại cưỡng bức (--force-rescan)** bên dưới nếu muốn rà lại cả tài liệu cũ."
        )

    mode = st.radio(
        "Chế độ quét",
        ["incremental", "deep"],
        format_func=lambda x: "Định kỳ (nhanh, tự bỏ qua tài liệu cũ)" if x == "incremental" else "Quét sâu (đi sâu nhiều tầng liên kết)",
        horizontal=True,
    )
    selected_labels = st.multiselect(
        "Chọn cổng cụ thể (để trống = tất cả cổng đang bật)",
        list(portal_map.keys()),
    )
    rc1, rc2 = st.columns(2)
    force_rescan = rc1.checkbox(
        "Quét lại cưỡng bức (--force-rescan, dùng sau khi đổi bộ từ khóa)",
        value=False,
    )
    do_notify = rc2.checkbox("Gửi thông báo sau khi quét (nếu đã bật trong Cài đặt)", value=True)

    btn_col, ocr_col = st.columns([1.4, 1.6])
    if btn_col.button("▶ Bắt đầu rà soát", type="primary", width="stretch", key="run_scan_btn"):
        progress_bar = st.progress(0.0, text="Đang khởi tạo...")
        log_box = st.empty()
        lines: list[str] = []

        def _on_progress(ev: ProgressEvent) -> None:
            ratio = ev.done_portals / max(1, ev.total_portals)
            progress_bar.progress(min(1.0, ratio), text=f"{ev.done_portals}/{ev.total_portals} cổng — {ev.message}")
            lines.append(ev.message)
            log_box.text("\n".join(lines[-10:]))

        runner = ScanRunner(db=db, reports_dir=paths.reports_dir, lock_path=paths.lock_path, secrets=secrets)
        chosen_ids = [portal_map[lbl] for lbl in selected_labels] if selected_labels else None
        try:
            run_id = runner.run_scan(
                mode=mode,
                portal_ids=chosen_ids,
                force_rescan=force_rescan,
                triggered_by="ui",
                notify=do_notify,
                progress_cb=_on_progress,
            )
            st.success(f"Hoàn tất đợt quét #{run_id}!")
            st.rerun()
        except ScanAlreadyRunningError as exc:
            st.warning(f"Đang có phiên quét khác chạy: {exc}")

    ocr_ok = is_ocr_available()
    pending_ocr_cnt = len(db.list_unparsed_items(status="new", reason="needs_ocr"))
    if pending_ocr_cnt > 0 and ocr_ok:
        if ocr_col.button(
            f"📷 Chạy OCR tiếng Việt cho {pending_ocr_cnt} PDF scan đang chờ",
            key="run_ocr_backlog_btn",
            width="stretch",
        ):
            pbar = st.progress(0.0, text="Đang chạy OCR cho PDF scan...")
            runner = ScanRunner(
                db=db,
                reports_dir=paths.reports_dir,
                lock_path=paths.lock_path,
                secrets=secrets,
                ocr_provider=TesseractOcrProvider(
                    lang=s.get("ocr_lang", "vie"),
                    max_pages=int(s.get("ocr_max_pages", "5") or 5),
                ),
            )

            def _on_ocr_ev(ev: ProgressEvent) -> None:
                pbar.progress(min(1.0, ev.done_portals / max(1, ev.total_portals)), text=ev.message)

            try:
                res = runner.ocr_pending_pdfs(triggered_by="ui", progress_cb=_on_ocr_ev)
                st.success(
                    f"OCR xong (đợt #{res['run_id']}): đọc được {res['ocr_succeeded']}/{res['processed']} PDF, "
                    f"+{res['findings_new']} cảnh báo mới."
                )
                st.rerun()
            except ScanAlreadyRunningError as exc:
                st.warning(f"Đang có phiên quét khác chạy: {exc}")

    # Section B: System Health
    _render_system_health(db, secrets)

    # Section C: Backup, Restore & Maintenance
    st.markdown('<div class="gs-section-title">C. Sao lưu, Khôi phục & Bảo trì CSDL</div>', unsafe_allow_html=True)
    bk1, bk2 = st.columns(2)
    with bk1:
        st.caption("Tạo bản sao lưu `.zip` gọn nhẹ (tự nén & kiểm tra toàn vẹn) để chép sang máy khác hoặc cất dự phòng.")
        if st.button("📦 Tạo gói sao lưu (.zip)", key="bak_create_btn", width="stretch"):
            try:
                zip_bytes = create_backup_zip_bytes(db)
                stamp = datetime.now(_VN_TZ).strftime("%Y%m%d_%H%M")
                st.session_state["backup_zip_bytes"] = zip_bytes
                st.session_state["backup_zip_name"] = f"bmnn_backup_{stamp}.zip"
                st.success(f"Đã tạo gói sao lưu ({_fmt_bytes(len(zip_bytes))}). Bấm nút tải về bên dưới.")
            except Exception as exc:
                st.error(f"Lỗi tạo sao lưu: {exc}")
        if st.session_state.get("backup_zip_bytes"):
            st.download_button(
                f"⬇ Tải {st.session_state['backup_zip_name']}",
                data=st.session_state["backup_zip_bytes"],
                file_name=st.session_state["backup_zip_name"],
                mime="application/zip",
                width="stretch",
                key="bak_dl_btn",
            )

    with bk2:
        st.caption("Tải lên file `.zip` hoặc `.db` (ví dụ `scanner.db` ở mục Downloads). Hệ thống tự giữ 1 bản `.bak` an toàn trước khi thay thế.")
        up_bak = st.file_uploader(
            "Chọn file sao lưu (.zip / .db)",
            type=["zip", "db", "sqlite", "sqlite3"],
            key="bak_restore_file",
            label_visibility="collapsed",
        )
        confirm_restore = st.checkbox(
            "Xác nhận khôi phục & thay thế CSDL hiện tại",
            value=False,
            key="bak_restore_confirm",
        )
        if st.button(
            "♻️ Khôi phục CSDL ngay",
            key="bak_restore_btn",
            disabled=(up_bak is None or not confirm_restore),
            width="stretch",
        ):
            try:
                counts = restore_database_from_bytes(
                    paths.db_path, up_bak.getvalue(), up_bak.name, paths.lock_path
                )
                st.success(
                    f"Khôi phục thành công! {counts['portals']} cổng · "
                    f"{counts['findings']} cảnh báo · {counts['seen_urls']} URL đã nhớ."
                )
                st.rerun()
            except (ValueError, ScanAlreadyRunningError, OSError) as exc:
                st.error(f"Không thể khôi phục: {exc}")

    mc1, mc2 = st.columns(2)
    if mc1.button("🧹 Gộp cảnh báo mở trùng lặp", width="stretch", key="dedup_btn"):
        removed = db.deduplicate_open_findings()
        st.success(f"Đã gộp {removed} bản ghi cảnh báo mở trùng lặp.")
        if removed:
            st.rerun()
    if mc2.button("🗜 Nén & tối ưu CSDL (VACUUM)", width="stretch", key="vacuum_btn"):
        before_sz = paths.db_path.stat().st_size if paths.db_path.is_file() else 0
        after_sz = db.vacuum_db()
        st.success(f"Đã tối ưu CSDL: {_fmt_bytes(before_sz)} → {_fmt_bytes(after_sz)}.")

    with st.expander("🧹 Quản lý lịch sử tài liệu đã quét"):
        st.caption(
            "Xóa lịch sử `seen_urls` giúp buộc phần mềm quét lại từ đầu ở đợt tiếp theo. "
            "Thao tác này **không xóa** danh sách cổng, bộ từ khóa hay các cảnh báo đã ghi nhận."
        )
        scope_options = ["Tất cả các cổng"] + list(portal_map.keys())
        chosen_scope = st.selectbox("Phạm vi xóa lịch sử", scope_options, key="clear_hist_scope")
        files_only_chk = st.checkbox("Chỉ xóa lịch sử tệp đính kèm (giữ lịch sử trang HTML)", value=False, key="clear_hist_files_only")
        confirm_clear = st.checkbox("Tôi xác nhận muốn xóa lịch sử tài liệu đã quét theo phạm vi trên", value=False, key="clear_hist_confirm")
        if st.button("🧹 Xóa lịch sử đã quét", key="clear_hist_btn", disabled=not confirm_clear):
            target_pid = None if chosen_scope == "Tất cả các cổng" else portal_map[chosen_scope]
            deleted = db.clear_seen_history(portal_id=target_pid, files_only=files_only_chk)
            st.success(f"Đã xóa {deleted} bản ghi lịch sử đã quét ({chosen_scope}).")
            st.rerun()

    # Section D: Settings Form
    st.markdown('<div class="gs-section-title">D. Cài đặt vận hành</div>', unsafe_allow_html=True)
    cur_skip_mode = s.get("skip_scanned_mode", "strict")
    if cur_skip_mode not in _SKIP_MODE_OPTIONS:
        cur_skip_mode = "strict"

    with st.form("settings_form"):
        c1, c2, c3 = st.columns(3)
        timeout = c1.number_input("Timeout (giây)", min_value=5, max_value=120, value=int(s["request_timeout_sec"]), help="Thời gian chờ tối đa cho 1 kết nối HTTP.")
        max_file = c2.number_input("File tối đa (MB)", min_value=1, max_value=200, value=int(s["max_file_mb"]), help="Bỏ qua file vượt dung lượng này và ghi vào Kiểm tra thủ công.")
        conc = c3.number_input("Cổng song song", min_value=1, max_value=16, value=int(s["max_concurrent_portals"]), help="Số cổng quét cùng lúc (khuyên dùng 3–6 trên máy cá nhân).")
        c4, c5, c6 = st.columns(3)
        zip_mb = c4.number_input("ZIP giải nén tối đa (MB)", min_value=1, max_value=500, value=int(s["max_zip_uncompressed_mb"]))
        zip_files = c5.number_input("Số file tối đa trong ZIP", min_value=1, max_value=500, value=int(s["max_zip_files"]))
        retention = c6.number_input("Tự xóa báo cáo sau (ngày, 0=tắt)", min_value=0, max_value=3650, value=int(s["report_retention_days"]))

        sk1, sk2 = st.columns([2, 1.5])
        skip_mode_val = sk1.selectbox(
            "Chế độ bỏ qua tài liệu đã quét",
            _SKIP_MODE_OPTIONS,
            index=_SKIP_MODE_OPTIONS.index(cur_skip_mode),
            format_func=lambda x: _SKIP_MODE_LABELS.get(x, x),
        )
        blob_cache_val = sk2.checkbox(
            "Dùng chung bộ đệm OCR giữa các cổng (raw_sha256)",
            value=s.get("enable_cross_portal_blob_cache", "true").lower() == "true",
            help="Khi nhiều cổng đăng cùng 1 file PDF scan, chỉ chạy OCR 1 lần duy nhất.",
        )

        o1, o2, o3 = st.columns([2, 1.5, 1])
        ocr_fallback = o1.checkbox(
            "Bật OCR tiếng Việt (Tesseract) đọc PDF scan & dấu đỏ",
            value=s.get("enable_ocr_fallback", "false").lower() == "true",
        )
        downgrade_ctx = o2.checkbox(
            "Tầng 4: Hạ mức bài tuyên truyền BMNN / góp ý dự thảo",
            value=s.get("downgrade_public_context", "true").lower() == "true",
        )
        ocr_max_pages = o3.number_input(
            "Số trang OCR/PDF",
            min_value=1,
            max_value=50,
            value=int(s.get("ocr_max_pages", "5") or 5),
        )

        opt1, opt2 = st.columns(2)
        store_snippets = opt1.checkbox(
            "Lưu trích đoạn ngắn (~120 ký tự) trong báo cáo cục bộ",
            value=s["store_snippets"].lower() == "true",
        )
        js_fallback = opt2.checkbox(
            "Bật Chrome headless đọc trang JS/SPA (tùy chọn)",
            value=s.get("enable_js_render_fallback", "false").lower() == "true",
        )

        with st.expander("📧 Cảnh báo Email SMTP & Telegram (tùy chọn — mật khẩu chỉ đọc từ .env)", expanded=False):
            notify_enabled = st.checkbox("Bật gửi cảnh báo Email / Telegram", value=s["notify_enabled"].lower() == "true")
            n1, n2, n3 = st.columns(3)
            min_sev = n1.selectbox(
                "Ngưỡng mức độ cảnh báo",
                ["high", "medium", "low"],
                index=["high", "medium", "low"].index(s["notify_min_severity"]),
                format_func=lambda x: _SEVERITY_LABELS.get(x, x),
            )
            notify_url = n2.checkbox("Kèm URL gốc trong thông báo", value=s["notify_include_url"].lower() == "true")
            redact_kw = n3.checkbox("Ẩn tên từ khóa gốc (chỉ gửi mã quy tắc)", value=s["notify_redact_keyword"].lower() == "true")
            e1, e2, e3 = st.columns(3)
            smtp_host = e1.text_input("SMTP host", value=s["smtp_host"])
            smtp_port = e2.text_input("SMTP port", value=s["smtp_port"])
            smtp_tls = e3.checkbox("SMTP STARTTLS", value=s["smtp_use_tls"].lower() == "true")
            e4, e5 = st.columns(2)
            smtp_from = e4.text_input("Email gửi", value=s["smtp_from"])
            smtp_to = e5.text_input("Email nhận (ngăn cách dấu phẩy)", value=s["smtp_to"])
            tg_chat = st.text_input("Telegram chat_id", value=s["telegram_chat_id"])

        if st.form_submit_button("💾 Lưu cài đặt", type="primary"):
            db.update_settings(
                {
                    "request_timeout_sec": str(int(timeout)),
                    "max_file_mb": str(int(max_file)),
                    "max_concurrent_portals": str(int(conc)),
                    "max_zip_uncompressed_mb": str(int(zip_mb)),
                    "max_zip_files": str(int(zip_files)),
                    "report_retention_days": str(int(retention)),
                    "skip_scanned_mode": skip_mode_val,
                    "enable_cross_portal_blob_cache": "true" if blob_cache_val else "false",
                    "enable_ocr_fallback": "true" if ocr_fallback else "false",
                    "ocr_max_pages": str(int(ocr_max_pages)),
                    "downgrade_public_context": "true" if downgrade_ctx else "false",
                    "store_snippets": "true" if store_snippets else "false",
                    "enable_js_render_fallback": "true" if js_fallback else "false",
                    "notify_enabled": "true" if notify_enabled else "false",
                    "notify_min_severity": min_sev,
                    "notify_include_url": "true" if notify_url else "false",
                    "notify_redact_keyword": "true" if redact_kw else "false",
                    "smtp_host": smtp_host.strip(),
                    "smtp_port": smtp_port.strip() or "587",
                    "smtp_use_tls": "true" if smtp_tls else "false",
                    "smtp_from": smtp_from.strip(),
                    "smtp_to": smtp_to.strip(),
                    "telegram_chat_id": tg_chat.strip(),
                }
            )
            st.success("Đã lưu cài đặt.")
            st.rerun()

    if st.button("📨 Gửi thử thông báo (Test Alert)", key="test_notify_btn"):
        errs = send_test_notification(db.get_settings(), secrets)
        if errs:
            for e in errs:
                st.error(e)
        else:
            st.success("Đã gửi thử thành công (hoặc chưa điền kênh gửi).")

    # Section E: Scan Run History
    if runs:
        st.markdown('<div class="gs-section-title">E. Lịch sử các đợt quét</div>', unsafe_allow_html=True)
        st.dataframe(
            pd.DataFrame(
                [
                    {
                        "Đợt": r["id"],
                        "Bắt đầu (VN)": _fmt_vn_dt(r["started_at"]),
                        "Thời lượng": _fmt_duration(r.get("started_at"), r.get("finished_at")),
                        "Chế độ": _MODE_LABELS.get(r["mode"], r["mode"]),
                        "Nguồn": _TRIGGER_LABELS.get(r["triggered_by"], r["triggered_by"]),
                        "Trạng thái": _RUN_STATUS_LABELS.get(r["status"], r["status"]),
                        "Tổng cổng": r["portals_total"],
                        "Trang HTML": r["pages_scanned"],
                        "File": r["files_scanned"],
                        "Bỏ qua (cũ)": f"{r.get('pages_skipped', 0)} trang / {r.get('files_skipped', 0)} file",
                        "Cảnh báo mới": r["findings_new"],
                        "Nghi đã gỡ": r["findings_removed_suspected"],
                        "PDF scan": r["needs_ocr_count"],
                        "Lỗi": r["errors_count"],
                    }
                    for r in runs
                ]
            ),
            width="stretch",
            hide_index=True,
        )


def main() -> None:
    st.set_page_config(page_title="Bảng rà soát BMNN — Cổng TTĐT", page_icon="▦", layout="wide")
    st.markdown(_SHEETS_CSS, unsafe_allow_html=True)

    paths, db, secrets = _init_runtime()
    _render_header(db)

    tabs = st.tabs(
        [
            "Ma trận Cổng thông tin",
            "Cảnh báo & Xử lý",
            "Kiểm tra thủ công",
            "Danh sách cổng",
            "Từ khóa & Ngoại lệ",
            "Chạy quét & Cài đặt",
        ]
    )
    with tabs[0]:
        _render_matrix_sheet(db, paths, secrets)
    with tabs[1]:
        _render_findings_sheet(db, paths)
    with tabs[2]:
        _render_unparsed_sheet(db)
    with tabs[3]:
        _render_portals_sheet(db)
    with tabs[4]:
        _render_keywords_sheet(db)
    with tabs[5]:
        _render_run_and_settings(db, paths, secrets)


if __name__ == "__main__":
    main()

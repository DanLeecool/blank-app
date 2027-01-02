"""Google Sheets-style local Streamlit dashboard (bind to 127.0.0.1) for BMNN portal scanner."""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Any

import pandas as pd
import streamlit as st

from bmnn_scanner.config import get_paths, load_secrets
from bmnn_scanner.db import Database, ScanAlreadyRunningError
from bmnn_scanner.extractors import (
    TesseractOcrProvider,
    find_chrome_binary,
    is_ocr_available,
    list_tesseract_langs,
)
from bmnn_scanner.io_excel import (
    export_keywords_excel,
    export_portals_excel,
    import_keywords_excel,
    import_portals_excel,
)
from bmnn_scanner.matcher import ExclusionRule, KeywordRule, match_document, validate_regex
from bmnn_scanner.notifier import send_test_notification
from bmnn_scanner.reports import export_matrix_excel, export_reports
from bmnn_scanner.rule_pack import seed_bmnn_rule_pack
from bmnn_scanner.runner import ProgressEvent, ScanRunner

_SEVERITY_LABELS = {"high": "Cao", "medium": "Trung bình", "low": "Thấp"}
_STATUS_LABELS = {
    "new": "Mới",
    "investigating": "Đang xác minh",
    "false_positive": "Báo nhầm",
    "resolved": "Đã gỡ",
}
_STATUS_FROM_LABEL = {v: k for k, v in _STATUS_LABELS.items()}
_UNPARSED_STATUS_LABELS = {"new": "Mới", "checked": "Đã kiểm tra tay", "ignored": "Bỏ qua"}
_UNPARSED_FROM_LABEL = {v: k for k, v in _UNPARSED_STATUS_LABELS.items()}
_REASON_LABELS = {
    "needs_ocr": "PDF scan (chưa OCR)",
    "unsupported_no_converter": ".doc thiếu converter",
    "unsupported_archive": ".rar chưa hỗ trợ",
    "archive_encrypted": ".zip có mật khẩu",
    "archive_limit_exceeded": ".zip vượt giới hạn",
    "skipped_too_large": "Vượt dung lượng",
    "js_warning": "Nghi render JS/SPA",
    "http_error": "Lỗi HTTP/mạng",
    "tls_error": "Lỗi SSL/TLS",
    "parse_error": "Lỗi đọc file",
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


_SHEETS_CSS = """
<style>
  header[data-testid="stHeader"] {
    background: rgba(255, 255, 255, 0.92) !important;
    border-bottom: 1px solid #e8eaed;
  }
  .block-container {
    padding-top: 3.5rem !important;
    padding-bottom: 1.5rem !important;
    padding-left: 1.5rem !important;
    padding-right: 1.5rem !important;
    max-width: 100% !important;
  }
  .gs-topbar {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 9px 14px;
    background: #ffffff;
    border: 1px solid #dadce0;
    border-top: 4px solid #188038;
    border-radius: 8px;
    margin-bottom: 10px;
  }
  .gs-logo {
    width: 34px;
    height: 34px;
    border-radius: 6px;
    background: #188038;
    color: #ffffff;
    font-weight: 800;
    font-size: 16px;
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
  }
  .gs-kpi-strip {
    display: flex;
    gap: 8px;
    flex-wrap: wrap;
    margin-bottom: 10px;
  }
  .gs-pill {
    background: #f8f9fa;
    border: 1px solid #dadce0;
    border-radius: 6px;
    padding: 5px 12px;
    font-size: 13px;
    color: #202124;
  }
  .gs-pill b { font-size: 14px; }
  .gs-pill.high { background: #fce8e6; border-color: #f6aea9; color: #a50e0e; }
  .gs-pill.med  { background: #fef7e0; border-color: #fde293; color: #b06000; }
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
    latest_txt = (
        f"Đợt gần nhất: #{runs[0]['id']} ({runs[0]['status']}) · {str(runs[0]['started_at'])[:16].replace('T', ' ')}"
        if runs
        else "Chưa có đợt quét"
    )

    st.markdown(
        f"""
        <div class="gs-topbar">
          <div class="gs-logo">▦</div>
          <div>
            <div class="gs-title">Bảng theo dõi rà soát BMNN — {len(portals)} Cổng thông tin điện tử</div>
            <div class="gs-sub">Giao diện bảng tính kiểu Google Sheets · Vận hành cục bộ (127.0.0.1) · {latest_txt}</div>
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


def _render_matrix_sheet(db: Database, paths, secrets) -> None:
    # Formula-bar style toolbar with group + status filters
    tb1, tb2, tb_grp, tb3, tb4, tb5, tb6 = st.columns([0.42, 2.3, 1.45, 1.25, 0.9, 0.95, 1.6])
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
    )
    status_filter = tb3.selectbox(
        "Lọc trạng thái",
        ["Tất cả", "Có cảnh báo", "Mức Cao", "Chờ kiểm tra tay", "Sạch"],
        label_visibility="collapsed",
        key="mx_filter",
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
        )
    finally:
        mx_xlsx.unlink(missing_ok=True)

    runs, rows = db.build_portal_run_matrix(max_runs=max_runs, newest_first=newest_first)

    # Apply filters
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
        date_short = str(run.get("started_at", ""))[5:10]
        if len(date_short) == 5:
            mm, dd = date_short.split("-")
            date_lbl = f"{dd}/{mm}"
        else:
            date_lbl = ""
        run_col_map[int(run["id"])] = f"Đợt #{run['id']} ({date_lbl})"

    if not filtered:
        st.info("Không có dòng nào khớp bộ lọc hiện tại (hoặc chưa nhập cổng thông tin).")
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
        rec["Quét gần nhất"] = str(r.get("last_scanned_at", ""))[:16].replace("T", " ")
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

    # Compact inline inspector & quick-note editor below the sheet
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
            st.caption(f"Tìm thấy {len(p_findings)} cảnh báo cho {picked['name']} — nhấp trực tiếp vào cột Link để kiểm tra:")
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
                    }
                    for pf in p_findings[:30]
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
                    "Link trực tiếp": st.column_config.LinkColumn("Link bài / tệp", width=260),
                    "Tiêu đề": st.column_config.TextColumn("Tiêu đề", width=220),
                    "Trích đoạn": st.column_config.TextColumn("Trích đoạn", width=320),
                },
            )
        else:
            st.caption("Không có cảnh báo nào cho cổng này.")

    # Bulk Google Sheets-style inline editor for portal configs & notes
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


def _render_findings_sheet(db: Database, paths) -> None:
    portals = db.list_portals(enabled_only=False)
    portal_opts = {"Tất cả cổng": None} | {f"{p['name']} (#{p['id']})": p["id"] for p in portals}
    runs = db.list_scan_runs(limit=30)
    run_opts = {"Tất cả đợt": None} | {f"#{r['id']} ({r['started_at'][:10]})": r["id"] for r in runs}

    f1, f2, f3, f4, f5, f6 = st.columns([1.15, 0.95, 1.45, 1.15, 1.0, 1.3])
    status_sel = f1.selectbox(
        "Trạng thái",
        ["Tất cả", "new", "investigating", "false_positive", "resolved"],
        format_func=lambda x: _STATUS_LABELS.get(x, x),
        key="fs_st",
    )
    sev_sel = f2.selectbox(
        "Mức độ",
        ["Tất cả", "high", "medium", "low"],
        format_func=lambda x: _SEVERITY_LABELS.get(x, x),
        key="fs_sev",
    )
    portal_label = f3.selectbox("Cổng", list(portal_opts.keys()), key="fs_pt")
    run_label = f4.selectbox("Đợt quét", list(run_opts.keys()), key="fs_run")
    removed_only = f5.checkbox("Nghi đã gỡ", value=False, key="fs_rem")
    if runs:
        latest = runs[0]
        xp = Path(latest["report_xlsx_path"]) if latest.get("report_xlsx_path") else None
        if xp and xp.is_file():
            f6.download_button(
                "⬇ Báo cáo Excel",
                data=xp.read_bytes(),
                file_name=xp.name,
                mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                width="stretch",
            )

    fs_query = st.text_input(
        "Lọc nhanh cảnh báo",
        placeholder="Tìm theo cổng, URL, mã quy tắc (BM-11...), tiêu đề hoặc trích đoạn...",
        label_visibility="collapsed",
        key="fs_search",
    ).strip().lower()

    rows = db.list_findings(
        {
            "status": None if status_sel == "Tất cả" else status_sel,
            "severity": None if sev_sel == "Tất cả" else sev_sel,
            "portal_id": portal_opts[portal_label],
            "scan_run_id": run_opts[run_label],
            "removed_only": removed_only,
        }
    )
    if fs_query:
        rows = [
            f for f in rows
            if fs_query in f"{f.get('portal_name','')} {f.get('url','')} {f.get('rule_code','')} {f.get('page_title','')} {f.get('snippet','')}".lower()
        ]

    if not rows:
        st.info("Chưa có cảnh báo nào khớp bộ lọc.")
        return

    st.caption(f"Tìm thấy **{len(rows)}** cảnh báo — nhấp trực tiếp cột **Link bài / tệp** để kiểm tra, sửa **Trạng thái** & **Ghi chú xử lý** rồi nhấn Lưu.")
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
                "Đợt": f.get("scan_run_id") or "",
            }
            for f in rows
        ]
    )
    edited = st.data_editor(
        df,
        disabled=["ID", "Mức độ", "Cổng", "Mã", "Nguồn", "Link bài / tệp", "Tiêu đề", "Trích đoạn", "Trang chứa", "Lần", "Nghi gỡ", "Đợt"],
        hide_index=True,
        width="stretch",
        height=490,
        key="fs_editor",
        column_config={
            "ID": st.column_config.NumberColumn("ID", width=55, pinned=True),
            "Mức độ": st.column_config.TextColumn("Mức độ", width=95, pinned=True),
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
            "Tiêu đề": st.column_config.TextColumn("Tiêu đề", width=220),
            "Trích đoạn": st.column_config.TextColumn("Trích đoạn ngắn", width=310),
            "Trang chứa": st.column_config.LinkColumn("Trang chứa file", width=180),
            "Lần": st.column_config.NumberColumn("Lần", width=50),
            "Ghi chú xử lý": st.column_config.TextColumn("Ghi chú xử lý", width=180),
        },
    )

    c_save, c_html, c_regen = st.columns([1.4, 1.2, 1.4])
    if c_save.button("💾 Lưu thay đổi trạng thái cảnh báo", type="primary", width="stretch"):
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
        hp = Path(runs[0]["report_html_path"]) if runs[0].get("report_html_path") else None
        if hp and hp.is_file():
            c_html.download_button(
                "⬇ Báo cáo HTML offline",
                data=hp.read_bytes(),
                file_name=hp.name,
                mime="text/html",
                width="stretch",
            )
        if c_regen.button("🔄 Xuất lại báo cáo đợt mới nhất", width="stretch"):
            store_snips = db.get_settings().get("store_snippets", "true").lower() == "true"
            xp, hp_new = export_reports(db, int(runs[0]["id"]), paths.reports_dir, store_snippets=store_snips)
            db.update_scan_run_reports(int(runs[0]["id"]), str(xp), str(hp_new))
            st.success(f"Đã xuất lại: {xp.name}")


def _render_unparsed_sheet(db: Database) -> None:
    u1, u2 = st.columns(2)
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
    items = db.list_unparsed_items(
        status=None if st_filter == "Tất cả" else st_filter,
        reason=None if reason_filter == "Tất cả" else reason_filter,
    )
    if not items:
        st.info("Không có mục nào cần kiểm tra thủ công.")
        return

    df = pd.DataFrame(
        [
            {
                "ID": int(u["id"]),
                "Cổng": u["portal_name"],
                "Lý do": _REASON_LABELS.get(u["reason"], u["reason"]),
                "Loại": u["source_type"],
                "URL": u["url"],
                "Chi tiết": u["detail"],
                "Trạng thái": _UNPARSED_STATUS_LABELS.get(u["status"], u["status"]),
                "Ghi chú": u.get("reviewer_note", ""),
                "Lần cuối": str(u["last_seen_at"])[:16].replace("T", " "),
            }
            for u in items
        ]
    )
    edited = st.data_editor(
        df,
        disabled=["ID", "Cổng", "Lý do", "Loại", "URL", "Chi tiết", "Lần cuối"],
        hide_index=True,
        width="stretch",
        height=460,
        key="up_editor",
        column_config={
            "ID": st.column_config.NumberColumn("ID", width="small", pinned=True),
            "URL": st.column_config.LinkColumn("URL", width="medium"),
            "Trạng thái": st.column_config.SelectboxColumn(
                "Trạng thái",
                options=list(_UNPARSED_STATUS_LABELS.values()),
                required=True,
                width="small",
            ),
            "Ghi chú": st.column_config.TextColumn("Ghi chú", width="medium"),
        },
    )
    if st.button("💾 Lưu thay đổi mục kiểm tra thủ công", type="primary"):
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


def _render_portals_sheet(db: Database) -> None:
    imp_col, exp_col = st.columns(2)
    uploaded = imp_col.file_uploader("Import Excel danh sách cổng (upsert theo base_url)", type=["xlsx"], key="imp_portals")
    if uploaded is not None and imp_col.button("Thực hiện Import cổng"):
        with tempfile.NamedTemporaryFile(suffix=".xlsx", delete=False) as tf:
            tf.write(uploaded.getvalue())
            tmp_path = Path(tf.name)
        try:
            stats = import_portals_excel(db, tmp_path)
            st.success(f"Import hoàn tất: {stats}")
            st.rerun()
        finally:
            tmp_path.unlink(missing_ok=True)

    with tempfile.NamedTemporaryFile(suffix=".xlsx", delete=False) as tf:
        exp_path = Path(tf.name)
    try:
        export_portals_excel(db, exp_path)
        exp_col.download_button(
            "⬇ Export danh sách cổng (.xlsx)",
            data=exp_path.read_bytes(),
            file_name="portals_export.xlsx",
            mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )
    finally:
        exp_path.unlink(missing_ok=True)

    portals = db.list_portals(enabled_only=False)
    if portals:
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
                for p in portals
            ]
        )
        edited = st.data_editor(
            df,
            disabled=["ID", "URL gốc"],
            hide_index=True,
            width="stretch",
            height=380,
            key="pt_editor",
            column_config={"URL gốc": st.column_config.LinkColumn("URL gốc", width="medium")},
        )
        if st.button("💾 Lưu bảng cổng thông tin", type="primary", key="pt_save_tbl"):
            for rec in edited.to_dict("records"):
                full = db.get_portal(int(rec["ID"]))
                if full:
                    db.upsert_portal(
                        {
                            **full,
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
            st.success("Đã lưu thay đổi danh sách cổng.")
            st.rerun()

    with st.expander("➕ Thêm / Cập nhật 1 cổng hoặc Xóa cổng"):
        with st.form("add_portal_form"):
            p_name = st.text_input("Tên cổng")
            p_url = st.text_input("URL gốc (ví dụ https://example.gov.vn)")
            c1, c2, c3, c4 = st.columns(4)
            inc_pages = c1.number_input("Trang tối đa (định kỳ)", min_value=1, max_value=500, value=40)
            deep_depth = c2.number_input("Độ sâu (quét sâu)", min_value=0, max_value=5, value=2)
            deep_pages = c3.number_input("Trang tối đa (quét sâu)", min_value=1, max_value=2000, value=100)
            rate = c4.number_input("Độ trễ giữa request (giây)", min_value=0.0, max_value=30.0, value=1.0, step=0.5)
            c5, c6, c7 = st.columns(3)
            enabled = c5.checkbox("Bật quét", value=True)
            verify_tls = c6.checkbox("Xác minh SSL/TLS", value=True)
            seed_paths = c7.text_input("Đường dẫn ưu tiên", value="/van-ban, /tin-tuc")
            allowed_assets = st.text_input("Domain phụ tải file đính kèm (tùy chọn)")
            if st.form_submit_button("Lưu cổng thông tin"):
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
                        }
                    )
                    st.success("Đã lưu cổng thông tin.")
                    st.rerun()
        if portals:
            del_map = {f"#{p['id']} {p['name']}": int(p["id"]) for p in portals}
            del_lbl = st.selectbox("Chọn cổng cần xóa", list(del_map.keys()), key="pt_del_pick")
            if st.button("🗑 Xóa cổng đã chọn", key="pt_del_btn"):
                db.delete_portal(del_map[del_lbl])
                st.rerun()


def _render_keywords_sheet(db: Database) -> None:
    imp_col, exp_col, seed_col = st.columns([2, 1.4, 1.8])
    uploaded = imp_col.file_uploader("Import Excel từ khóa & ngoại lệ (upsert theo rule_code)", type=["xlsx"], key="imp_kw")
    if uploaded is not None and imp_col.button("Thực hiện Import từ khóa"):
        with tempfile.NamedTemporaryFile(suffix=".xlsx", delete=False) as tf:
            tf.write(uploaded.getvalue())
            tmp_path = Path(tf.name)
        try:
            stats = import_keywords_excel(db, tmp_path)
            st.success(f"Import hoàn tất: {stats}")
            st.rerun()
        finally:
            tmp_path.unlink(missing_ok=True)

    with tempfile.NamedTemporaryFile(suffix=".xlsx", delete=False) as tf:
        exp_path = Path(tf.name)
    try:
        export_keywords_excel(db, exp_path)
        exp_col.download_button(
            "⬇ Export từ khóa & ngoại lệ (.xlsx)",
            data=exp_path.read_bytes(),
            file_name="keywords_export.xlsx",
            mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )
    finally:
        exp_path.unlink(missing_ok=True)

    if seed_col.button("📚 Nạp bộ 24 quy tắc 33 danh mục BMNN", key="seed_bmnn_pack_btn"):
        res = seed_bmnn_rule_pack(db)
        st.success(
            f"Đã nạp bộ quy tắc chuẩn 33 danh mục BMNN (2026–2027): "
            f"+{res['keywords_inserted']} mới, {res['keywords_updated']} cập nhật, {res['exclusions_upserted']} ngoại lệ."
        )
        st.rerun()

    # Quick live tester (keeps stable keys for smoke test)
    st.markdown("##### Thử nghiệm nhanh trên văn bản dán tay")
    sample_text = st.text_area("Dán đoạn văn bản để thử bộ từ khóa và ngoại lệ hiện tại", key="quick_test_text")
    src_type = st.selectbox("Loại nguồn giả lập", ["html", "pdf", "docx", "xlsx"], key="quick_test_src")
    if st.button("Chạy thử so khớp", key="quick_test_btn"):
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
        hits = match_document(sample_text, src_type, kw_rules, ex_rules, store_snippets=True)
        if not hits:
            st.info("Không có quy tắc nào khớp.")
        else:
            st.dataframe(
                pd.DataFrame(
                    [{"Mã": h.rule_code, "Nhãn": h.label, "Mức độ": h.severity, "Số lần": h.match_count, "Trích đoạn": h.snippet} for h in hits]
                ),
                width="stretch",
                hide_index=True,
            )

    keywords = db.list_keywords(enabled_only=False)
    if keywords:
        st.markdown("##### Bảng từ khóa hiện có")
        st.dataframe(
            pd.DataFrame(
                [
                    {
                        "Mã": k["rule_code"],
                        "Tên hiển thị": k["label"],
                        "Pattern": k["pattern"],
                        "Kiểu": k["match_type"],
                        "Mức độ": _SEVERITY_LABELS.get(k["severity"], k["severity"]),
                        "Phạm vi": k["target_scope"],
                        "Bật": bool(k["enabled"]),
                        "Ghi chú": k["note"],
                    }
                    for k in keywords
                ]
            ),
            width="stretch",
            hide_index=True,
        )

    exclusions = db.list_exclusions(enabled_only=False)
    if exclusions:
        st.markdown("##### Bảng ngoại lệ (giảm báo nhầm)")
        st.dataframe(
            pd.DataFrame(
                [
                    {"Cụm ngoại lệ": e["phrase"], "Áp dụng cho": e.get("keyword_rule_code") or "Toàn cục", "Regex": bool(e["is_regex"]), "Bật": bool(e["enabled"]), "Ghi chú": e["note"]}
                    for e in exclusions
                ]
            ),
            width="stretch",
            hide_index=True,
        )

    with st.expander("➕ Thêm / Sửa / Xóa từ khóa và ngoại lệ"):
        with st.form("add_kw_form"):
            k1, k2, k3 = st.columns(3)
            rule_code = k1.text_input("Mã quy tắc (ví dụ BM-01)")
            label = k2.text_input("Tên hiển thị")
            pattern = k3.text_input("Từ khóa / Pattern")
            k4, k5, k6, k7 = st.columns(4)
            match_type = k4.selectbox("Kiểu khớp", ["exact", "phrase", "regex"])
            severity = k5.selectbox("Mức độ", ["high", "medium", "low"])
            scope = k6.selectbox("Phạm vi", ["all", "html", "attachment"])
            accent_sens = k7.checkbox("Phân biệt dấu", value=True)
            k8, k9 = st.columns(2)
            case_sens = k8.checkbox("Phân biệt HOA/thường", value=False)
            kw_note = k9.text_input("Ghi chú quy tắc")
            if st.form_submit_button("Lưu từ khóa"):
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
            ex_phrase = st.text_input("Cụm từ ngoại lệ")
            ex_note = st.text_input("Ghi chú ngoại lệ")
            ex_regex = st.checkbox("Là Regex", value=False)
            if st.form_submit_button("Lưu ngoại lệ"):
                if not ex_phrase.strip():
                    st.error("Cụm ngoại lệ không được để trống.")
                elif ex_regex and not validate_regex(ex_phrase)[0]:
                    st.error(f"Regex không hợp lệ: {validate_regex(ex_phrase)[1]}")
                else:
                    db.upsert_exclusion({"phrase": ex_phrase.strip(), "is_regex": ex_regex, "enabled": True, "note": ex_note})
                    st.success("Đã lưu ngoại lệ.")
                    st.rerun()


def _render_run_and_settings(db: Database, paths, secrets) -> None:
    portals = db.list_portals(enabled_only=False)
    portal_map = {f"#{p['id']} {p['name']}": int(p["id"]) for p in portals}
    runs = db.list_scan_runs(limit=30)
    seen_stats = db.get_seen_url_stats()

    st.caption(
        f"🧠 Bộ nhớ tài liệu đã quét: **{seen_stats['total']}** URL "
        f"(**{seen_stats['html_leaf']}** bài viết chi tiết, **{seen_stats['html_hub']}** trang chuyên mục, "
        f"**{seen_stats['files']}** tệp đính kèm) · **{seen_stats['blobs']}** bộ đệm OCR dùng chung"
    )
    cur_fp = db.compute_rules_fingerprint()
    last_fp = db.get_latest_seen_rules_fingerprint()
    if last_fp and cur_fp and last_fp != cur_fp:
        st.info(
            "ℹ️ Bộ từ khóa/ngoại lệ vừa thay đổi so với lần quét gần nhất — "
            "tick **Quét lại cưỡng bức (--force-rescan)** hoặc xóa lịch sử đã quét bên dưới nếu muốn rà lại cả tài liệu cũ."
        )

    mode = st.radio(
        "Chế độ quét",
        ["incremental", "deep"],
        format_func=lambda x: "Định kỳ (nhanh, lưu vết)" if x == "incremental" else "Quét sâu",
        horizontal=True,
    )
    selected_labels = st.multiselect("Chọn cổng cụ thể (để trống = tất cả cổng đang bật)", list(portal_map.keys()))
    force_rescan = st.checkbox("Quét lại cưỡng bức (--force-rescan, dùng sau khi đổi bộ từ khóa)", value=False)
    do_notify = st.checkbox("Gửi thông báo sau khi quét (nếu đã bật trong Cài đặt)", value=True)

    if st.button("▶ Bắt đầu rà soát", type="primary"):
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
        except ScanAlreadyRunningError as exc:
            st.warning(f"Đang có phiên quét khác chạy: {exc}")

    if runs:
        st.markdown("##### Lịch sử các đợt quét")
        st.dataframe(
            pd.DataFrame(
                [
                    {
                        "Đợt": r["id"],
                        "Bắt đầu": str(r["started_at"])[:19].replace("T", " "),
                        "Chế độ": r["mode"],
                        "Nguồn": r["triggered_by"],
                        "Trạng thái": r["status"],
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

    st.divider()
    st.markdown("##### Cài đặt vận hành & Cảnh báo (không lưu mật khẩu/token trong SQLite)")
    s = db.get_settings()
    chrome_bin = find_chrome_binary()
    ocr_ok = is_ocr_available()
    ocr_langs = sorted(list_tesseract_langs()) if ocr_ok else []
    pending_ocr_cnt = len(db.list_unparsed_items(status="new", reason="needs_ocr"))
    st.caption(
        f"Trạng thái hệ thống: "
        f"SMTP_PASSWORD={'Đã nạp' if secrets.smtp_password else 'Chưa nạp'} | "
        f"TELEGRAM_BOT_TOKEN={'Đã nạp' if secrets.telegram_bot_token else 'Chưa nạp'} | "
        f"Chrome headless={'Sẵn sàng' if chrome_bin else 'Chưa cài đặt'} | "
        f"OCR Tiếng Việt={'Sẵn sàng (' + ','.join(ocr_langs) + ')' if ocr_ok else 'Chưa cài đặt'}"
    )
    if pending_ocr_cnt > 0 and ocr_ok:
        if st.button(
            f"📷 Chạy OCR tiếng Việt cho {pending_ocr_cnt} PDF scan đang chờ",
            key="run_ocr_backlog_btn",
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

    _skip_mode_options = ["strict", "etag_check", "off"]
    _skip_mode_labels = {
        "strict": "Bỏ qua hoàn toàn tài liệu & bài viết cũ đã quét (khuyến nghị — nhanh nhất)",
        "etag_check": "Kiểm tra thay đổi qua ETag/Last-Modified trước khi bỏ qua",
        "off": "Tắt (quét lại toàn bộ mỗi đợt)",
    }
    cur_skip_mode = s.get("skip_scanned_mode", "strict")
    if cur_skip_mode not in _skip_mode_options:
        cur_skip_mode = "strict"

    with st.form("settings_form"):
        c1, c2, c3 = st.columns(3)
        timeout = c1.number_input("Timeout (giây)", min_value=5, max_value=120, value=int(s["request_timeout_sec"]))
        max_file = c2.number_input("File tối đa (MB)", min_value=1, max_value=200, value=int(s["max_file_mb"]))
        conc = c3.number_input("Cổng song song", min_value=1, max_value=16, value=int(s["max_concurrent_portals"]))
        c4, c5, c6 = st.columns(3)
        zip_mb = c4.number_input("ZIP giải nén tối đa (MB)", min_value=1, max_value=500, value=int(s["max_zip_uncompressed_mb"]))
        zip_files = c5.number_input("Số file tối đa trong ZIP", min_value=1, max_value=500, value=int(s["max_zip_files"]))
        retention = c6.number_input("Tự xóa báo cáo sau (ngày, 0=tắt)", min_value=0, max_value=3650, value=int(s["report_retention_days"]))

        sk1, sk2 = st.columns([2, 1.5])
        skip_mode_val = sk1.selectbox(
            "Chế độ bỏ qua tài liệu đã quét",
            _skip_mode_options,
            index=_skip_mode_options.index(cur_skip_mode),
            format_func=lambda x: _skip_mode_labels.get(x, x),
        )
        blob_cache_val = sk2.checkbox(
            "Dùng chung bộ đệm OCR giữa các cổng khi gặp tệp trùng nội dung (raw_sha256)",
            value=s.get("enable_cross_portal_blob_cache", "true").lower() == "true",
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
            "Số trang OCR tối đa/PDF",
            min_value=1,
            max_value=50,
            value=int(s.get("ocr_max_pages", "5") or 5),
        )

        store_snippets = st.checkbox("Lưu trích đoạn ngắn (~120 ký tự) trong báo cáo cục bộ", value=s["store_snippets"].lower() == "true")
        js_fallback = st.checkbox(
            "Bật Chrome headless đọc trang JS/SPA khi HTML tĩnh trống (tùy chọn)",
            value=s.get("enable_js_render_fallback", "false").lower() == "true",
        )
        notify_enabled = st.checkbox("Bật gửi cảnh báo Email / Telegram", value=s["notify_enabled"].lower() == "true")
        n1, n2, n3 = st.columns(3)
        min_sev = n1.selectbox("Ngưỡng mức độ cảnh báo", ["high", "medium", "low"], index=["high", "medium", "low"].index(s["notify_min_severity"]))
        notify_url = n2.checkbox("Kèm URL gốc trong thông báo (4a)", value=s["notify_include_url"].lower() == "true")
        redact_kw = n3.checkbox("Ẩn tên từ khóa gốc (chỉ gửi mã quy tắc)", value=s["notify_redact_keyword"].lower() == "true")

        e1, e2, e3 = st.columns(3)
        smtp_host = e1.text_input("SMTP host", value=s["smtp_host"])
        smtp_port = e2.text_input("SMTP port", value=s["smtp_port"])
        smtp_tls = e3.checkbox("SMTP STARTTLS", value=s["smtp_use_tls"].lower() == "true")
        e4, e5 = st.columns(2)
        smtp_from = e4.text_input("Email gửi", value=s["smtp_from"])
        smtp_to = e5.text_input("Email nhận (ngăn cách dấu phẩy)", value=s["smtp_to"])
        tg_chat = st.text_input("Telegram chat_id", value=s["telegram_chat_id"])

        if st.form_submit_button("Lưu cài đặt"):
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

    mc1, mc2 = st.columns(2)
    if mc1.button("Gửi thử thông báo (Test Alert)", width="stretch"):
        errs = send_test_notification(db.get_settings(), secrets)
        if errs:
            for e in errs:
                st.error(e)
        else:
            st.success("Đã gửi thử thành công (hoặc chưa điền kênh gửi).")
    if mc2.button("🧹 Gộp cảnh báo mở trùng lặp", width="stretch"):
        removed = db.deduplicate_open_findings()
        st.success(f"Đã gộp {removed} bản ghi cảnh báo mở trùng lặp.")
        if removed:
            st.rerun()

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


def main() -> None:
    st.set_page_config(page_title="Bảng rà soát BMNN — Cổng TTĐT", layout="wide")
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

"""Local single-user Streamlit dashboard (bind to 127.0.0.1) for BMNN portal keyword scanner."""

from __future__ import annotations

import tempfile
from pathlib import Path

import streamlit as st

from bmnn_scanner.config import get_paths, load_secrets
from bmnn_scanner.db import Database, ScanAlreadyRunningError
from bmnn_scanner.io_excel import (
    export_keywords_excel,
    export_portals_excel,
    import_keywords_excel,
    import_portals_excel,
)
from bmnn_scanner.matcher import ExclusionRule, KeywordRule, match_document, validate_regex
from bmnn_scanner.notifier import send_test_notification
from bmnn_scanner.reports import export_reports
from bmnn_scanner.runner import ProgressEvent, ScanRunner

_SEVERITY_LABELS = {"high": "Cao", "medium": "Trung bình", "low": "Thấp"}
_STATUS_LABELS = {
    "new": "Mới",
    "investigating": "Đang xác minh",
    "false_positive": "Báo nhầm",
    "resolved": "Đã gỡ",
}
_UNPARSED_STATUS_LABELS = {"new": "Mới", "checked": "Đã kiểm tra tay", "ignored": "Bỏ qua"}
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


def _init_runtime():
    paths = get_paths()
    db = Database(paths.db_path)
    db.init()
    paths.reports_dir.mkdir(parents=True, exist_ok=True)
    secrets = load_secrets(paths.base_dir / ".env")
    return paths, db, secrets


def _render_overview(db: Database) -> None:
    st.subheader("Tổng quan hệ thống")
    portals = db.list_portals(enabled_only=True)
    findings = db.list_findings()
    new_findings = [f for f in findings if f["status"] == "new"]
    high_open = [f for f in findings if f["severity"] == "high" and f["status"] in {"new", "investigating"}]
    removed_suspected = [f for f in findings if f.get("removed_detected_at") and f["status"] in {"new", "investigating"}]
    unparsed_new = db.list_unparsed_items(status="new")
    runs = db.list_scan_runs(limit=20)

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Cổng đang bật", len(portals))
    c2.metric("Cảnh báo Mới", len(new_findings))
    c3.metric("Mức Cao đang mở", len(high_open))
    c4.metric("Nghi đã gỡ", len(removed_suspected))
    c5.metric("Cần kiểm tra tay", len(unparsed_new))

    if runs:
        latest = runs[0]
        st.caption(
            f"Đợt quét gần nhất: #{latest['id']} ({latest['mode']}) — {latest['started_at']} — "
            f"trạng thái: **{latest['status']}** | phát hiện mới: **{latest['findings_new']}**"
        )
        st.markdown("#### Lịch sử các đợt quét")
        st.dataframe(
            [
                {
                    "Đợt": r["id"],
                    "Bắt đầu": r["started_at"],
                    "Chế độ": r["mode"],
                    "Nguồn": r["triggered_by"],
                    "Trạng thái": r["status"],
                    "Trang HTML": r["pages_scanned"],
                    "File": r["files_scanned"],
                    "Cảnh báo mới": r["findings_new"],
                    "Nghi đã gỡ": r["findings_removed_suspected"],
                    "PDF scan": r["needs_ocr_count"],
                    "Lỗi": r["errors_count"],
                }
                for r in runs
            ],
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info("Chưa có đợt quét nào. Hãy thêm cổng thông tin và từ khóa rồi chạy rà soát.")


def _render_findings(db: Database, paths) -> None:
    st.subheader("Cảnh báo & Xử lý khắc phục")
    portals = db.list_portals(enabled_only=False)
    portal_opts = {"Tất cả": None} | {f"{p['name']} (#{p['id']})": p["id"] for p in portals}
    runs = db.list_scan_runs(limit=30)
    run_opts = {"Tất cả đợt": None} | {f"#{r['id']} ({r['started_at'][:10]})": r["id"] for r in runs}

    f1, f2, f3, f4, f5 = st.columns(5)
    status_sel = f1.selectbox("Trạng thái", ["Tất cả", "new", "investigating", "false_positive", "resolved"], format_func=lambda x: _STATUS_LABELS.get(x, x))
    sev_sel = f2.selectbox("Mức độ", ["Tất cả", "high", "medium", "low"], format_func=lambda x: _SEVERITY_LABELS.get(x, x))
    portal_label = f3.selectbox("Cổng thông tin", list(portal_opts.keys()))
    run_label = f4.selectbox("Đợt quét", list(run_opts.keys()))
    removed_only = f5.checkbox("Chỉ mục nghi đã gỡ", value=False)

    filters = {
        "status": None if status_sel == "Tất cả" else status_sel,
        "severity": None if sev_sel == "Tất cả" else sev_sel,
        "portal_id": portal_opts[portal_label],
        "scan_run_id": run_opts[run_label],
        "removed_only": removed_only,
    }
    rows = db.list_findings(filters)
    st.write(f"Tìm thấy **{len(rows)}** cảnh báo.")

    if runs:
        latest_run = runs[0]
        dl_col1, dl_col2, dl_col3 = st.columns([1, 1, 2])
        xlsx_path = Path(latest_run["report_xlsx_path"]) if latest_run.get("report_xlsx_path") else None
        html_path = Path(latest_run["report_html_path"]) if latest_run.get("report_html_path") else None
        if xlsx_path and xlsx_path.is_file():
            dl_col1.download_button(
                "Tải Excel mới nhất",
                data=xlsx_path.read_bytes(),
                file_name=xlsx_path.name,
                mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            )
        if html_path and html_path.is_file():
            dl_col2.download_button(
                "Tải HTML offline",
                data=html_path.read_bytes(),
                file_name=html_path.name,
                mime="text/html",
            )
        if dl_col3.button("Xuất lại báo cáo đợt mới nhất"):
            store_snips = db.get_settings().get("store_snippets", "true").lower() == "true"
            xp, hp = export_reports(db, int(latest_run["id"]), paths.reports_dir, store_snippets=store_snips)
            db.update_scan_run_reports(int(latest_run["id"]), str(xp), str(hp))
            st.success(f"Đã xuất báo cáo: {xp.name}")

    for item in rows[:100]:
        rem_tag = " — [Nghi đã gỡ — chờ xác nhận]" if item.get("removed_detected_at") else ""
        header = (
            f"#{item['id']} | [{_SEVERITY_LABELS.get(item['severity'], item['severity'])}] "
            f"[{_STATUS_LABELS.get(item['status'], item['status'])}] "
            f"{item['portal_name']} — {item['rule_code']} ({item['source_type']}, {item['match_count']} lần){rem_tag}"
        )
        with st.expander(header):
            st.markdown(f"**URL:** {item['url']}")
            if item.get("parent_page_url"):
                st.markdown(f"**Trang chứa file:** {item['parent_page_url']}")
            if item.get("page_title"):
                st.markdown(f"**Tiêu đề:** {item['page_title']}")
            if item.get("snippet"):
                st.code(item["snippet"], language=None)
            c_st, c_note = st.columns([1, 2])
            statuses = ["new", "investigating", "false_positive", "resolved"]
            new_st = c_st.selectbox(
                "Cập nhật trạng thái",
                statuses,
                index=statuses.index(item["status"]) if item["status"] in statuses else 0,
                format_func=lambda x: _STATUS_LABELS.get(x, x),
                key=f"f_st_{item['id']}",
            )
            new_note = c_note.text_input("Ghi chú xử lý", value=item.get("reviewer_note", ""), key=f"f_note_{item['id']}")
            if st.button("Lưu xử lý", key=f"f_save_{item['id']}"):
                db.update_finding_triage(int(item["id"]), new_st, new_note)
                st.success(f"Đã cập nhật cảnh báo #{item['id']}")
                st.rerun()


def _render_unparsed(db: Database) -> None:
    st.subheader("Cần kiểm tra thủ công (PDF scan, file lỗi, JS/SPA)")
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
    st.write(f"Hiển thị **{len(items)}** mục (đã khử trùng theo cổng/URL/lý do).")
    for u in items[:100]:
        label = f"#{u['id']} | [{_REASON_LABELS.get(u['reason'], u['reason'])}] {u['portal_name']} — {u['url']}"
        with st.expander(label):
            st.write(f"**Loại:** `{u['source_type']}` | **Chi tiết:** {u['detail']} | **Lần cuối:** {u['last_seen_at']}")
            if u.get("parent_page_url"):
                st.write(f"**Trang chứa file:** {u['parent_page_url']}")
            c_st, c_note = st.columns([1, 2])
            opts = ["new", "checked", "ignored"]
            nst = c_st.selectbox(
                "Trạng thái",
                opts,
                index=opts.index(u["status"]) if u["status"] in opts else 0,
                format_func=lambda x: _UNPARSED_STATUS_LABELS.get(x, x),
                key=f"u_st_{u['id']}",
            )
            nnote = c_note.text_input("Ghi chú", value=u.get("reviewer_note", ""), key=f"u_note_{u['id']}")
            if st.button("Lưu mục", key=f"u_save_{u['id']}"):
                db.update_unparsed_status(int(u["id"]), nst, nnote)
                st.success(f"Đã cập nhật mục #{u['id']}")
                st.rerun()


def _render_portals(db: Database) -> None:
    st.subheader("Danh sách Cổng thông tin điện tử")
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
            "Export danh sách cổng (.xlsx)",
            data=exp_path.read_bytes(),
            file_name="portals_export.xlsx",
            mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )
    finally:
        exp_path.unlink(missing_ok=True)

    with st.form("add_portal_form"):
        st.markdown("##### Thêm / Cập nhật cổng (khớp theo URL gốc)")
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
        seed_paths = c7.text_input("Đường dẫn ưu tiên (ngăn cách dấu phẩy)", value="/van-ban, /tin-tuc")
        allowed_assets = st.text_input("Domain phụ cho tải file đính kèm (tùy chọn, ngăn cách dấu phẩy)")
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

    portals = db.list_portals(enabled_only=False)
    for p in portals:
        tls_warn = " [CẢNH BÁO: TẮT TLS]" if not p["verify_tls"] else ""
        state_icon = "Bật" if p["enabled"] else "Tắt"
        with st.expander(f"#{p['id']} | [{state_icon}] {p['name']} — {p['base_url']}{tls_warn}"):
            st.write(
                f"Định kỳ: {p['incremental_max_pages']} trang | Sâu: depth {p['max_depth']}, {p['max_pages']} trang | "
                f"Delay: {p['rate_limit_sec']}s | Quét gần nhất: {p['last_scanned_at'] or 'Chưa quét'}"
            )
            b1, b2 = st.columns(2)
            if b1.button("Đổi trạng thái Bật/Tắt", key=f"pt_tog_{p['id']}"):
                db.upsert_portal({**p, "enabled": not p["enabled"]})
                st.rerun()
            if b2.button("Xóa cổng", key=f"pt_del_{p['id']}"):
                db.delete_portal(int(p["id"]))
                st.rerun()


def _render_keywords(db: Database) -> None:
    st.subheader("Bộ từ khóa & Ngoại lệ")
    imp_col, exp_col = st.columns(2)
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
            "Export từ khóa & ngoại lệ (.xlsx)",
            data=exp_path.read_bytes(),
            file_name="keywords_export.xlsx",
            mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )
    finally:
        exp_path.unlink(missing_ok=True)

    # Quick live tester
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
                [{"Mã": h.rule_code, "Nhãn": h.label, "Mức độ": h.severity, "Số lần": h.match_count, "Trích đoạn": h.snippet} for h in hits],
                use_container_width=True,
                hide_index=True,
            )

    with st.form("add_kw_form"):
        st.markdown("##### Thêm / Cập nhật từ khóa (upsert theo mã quy tắc)")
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

    st.markdown("##### Từ khóa hiện có")
    for k in db.list_keywords(enabled_only=False):
        c1, c2 = st.columns([5, 1])
        c1.write(
            f"**{k['rule_code']}** ({k['severity']}, `{k['match_type']}`, scope=`{k['target_scope']}`): "
            f"{k['label']} — `{k['pattern']}`"
        )
        if c2.button("Xóa", key=f"kw_del_{k['id']}"):
            db.delete_keyword(int(k["id"]))
            st.rerun()

    with st.form("add_ex_form"):
        st.markdown("##### Thêm cụm ngoại lệ (giảm báo nhầm trong cửa sổ ±80 ký tự)")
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

    for e in db.list_exclusions(enabled_only=False):
        ec1, ec2 = st.columns([5, 1])
        ec1.write(f"`{e['phrase']}` — {e['note']}")
        if ec2.button("Xóa", key=f"ex_del_{e['id']}"):
            db.delete_exclusion(int(e["id"]))
            st.rerun()


def _render_run_and_settings(db: Database, paths, secrets) -> None:
    st.subheader("Chạy rà soát ngay & Cài đặt hệ thống")
    portals = db.list_portals(enabled_only=False)
    portal_map = {f"#{p['id']} {p['name']}": int(p["id"]) for p in portals}

    mode = st.radio("Chế độ quét", ["incremental", "deep"], format_func=lambda x: "Định kỳ (nhanh, lưu vết)" if x == "incremental" else "Quét sâu", horizontal=True)
    selected_labels = st.multiselect("Chọn cổng cụ thể (để trống = tất cả cổng đang bật)", list(portal_map.keys()))
    force_rescan = st.checkbox("Quét lại cưỡng bức (--force-rescan, dùng sau khi đổi bộ từ khóa)", value=False)
    do_notify = st.checkbox("Gửi thông báo sau khi quét (nếu đã bật trong Cài đặt)", value=True)

    if st.button("Bắt đầu rà soát", type="primary"):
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

    st.divider()
    st.markdown("##### Cài đặt vận hành & Cảnh báo (không lưu mật khẩu/token trong SQLite)")
    s = db.get_settings()
    st.caption(
        f"Trạng thái bí mật từ `.env`: "
        f"SMTP_PASSWORD={'Đã nạp' if secrets.smtp_password else 'Chưa nạp'} | "
        f"TELEGRAM_BOT_TOKEN={'Đã nạp' if secrets.telegram_bot_token else 'Chưa nạp'}"
    )
    with st.form("settings_form"):
        c1, c2, c3 = st.columns(3)
        timeout = c1.number_input("Timeout (giây)", min_value=5, max_value=120, value=int(s["request_timeout_sec"]))
        max_file = c2.number_input("File tối đa (MB)", min_value=1, max_value=200, value=int(s["max_file_mb"]))
        conc = c3.number_input("Cổng song song", min_value=1, max_value=16, value=int(s["max_concurrent_portals"]))
        c4, c5, c6 = st.columns(3)
        zip_mb = c4.number_input("ZIP giải nén tối đa (MB)", min_value=1, max_value=500, value=int(s["max_zip_uncompressed_mb"]))
        zip_files = c5.number_input("Số file tối đa trong ZIP", min_value=1, max_value=500, value=int(s["max_zip_files"]))
        retention = c6.number_input("Tự xóa báo cáo sau (ngày, 0=tắt)", min_value=0, max_value=3650, value=int(s["report_retention_days"]))

        store_snippets = st.checkbox("Lưu trích đoạn ngắn (~120 ký tự) trong báo cáo cục bộ", value=s["store_snippets"].lower() == "true")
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
                    "store_snippets": "true" if store_snippets else "false",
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

    if st.button("Gửi thử thông báo (Test Alert)"):
        errs = send_test_notification(db.get_settings(), secrets)
        if errs:
            for e in errs:
                st.error(e)
        else:
            st.success("Đã gửi thử thành công (hoặc chưa điền kênh gửi).")


def main() -> None:
    st.set_page_config(page_title="Rà soát từ khóa BMNN", layout="wide")
    st.title("Hệ thống rà soát từ khóa BMNN trên Cổng thông tin điện tử")
    st.caption("Vận hành cục bộ (127.0.0.1) — Không đẩy dữ liệu, từ khóa hay báo cáo lên repo Git công khai.")

    paths, db, secrets = _init_runtime()
    tabs = st.tabs(
        [
            "Tổng quan",
            "Cảnh báo & Xử lý",
            "Cần kiểm tra thủ công",
            "Danh sách cổng",
            "Bộ từ khóa & Ngoại lệ",
            "Chạy rà soát & Cài đặt",
        ]
    )
    with tabs[0]:
        _render_overview(db)
    with tabs[1]:
        _render_findings(db, paths)
    with tabs[2]:
        _render_unparsed(db)
    with tabs[3]:
        _render_portals(db)
    with tabs[4]:
        _render_keywords(db)
    with tabs[5]:
        _render_run_and_settings(db, paths, secrets)


if __name__ == "__main__":
    main()

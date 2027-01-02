"""Formula-safe Excel (.xlsx) and XSS-safe offline HTML report exporters + retention purge."""

from __future__ import annotations

import html
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import openpyxl
from openpyxl.styles import Font, PatternFill

from bmnn_scanner.db import Database

_SEVERITY_LABELS = {"high": "Cao", "medium": "Trung bình", "low": "Thấp"}
_STATUS_LABELS = {
    "new": "Mới",
    "investigating": "Đang xác minh",
    "false_positive": "Báo nhầm",
    "resolved": "Đã gỡ",
}
_REASON_LABELS = {
    "needs_ocr": "PDF scan (chưa OCR)",
    "unsupported_no_converter": "File .doc thiếu LibreOffice/antiword",
    "unsupported_archive": "File nén chưa hỗ trợ (.rar)",
    "archive_encrypted": "File nén có mật khẩu",
    "archive_limit_exceeded": "File nén vượt giới hạn an toàn",
    "skipped_too_large": "Vượt dung lượng cho phép",
    "js_warning": "Trang nghi render bằng JS/SPA",
    "http_error": "Lỗi HTTP/mạng/chuyển hướng",
    "tls_error": "Lỗi chứng chỉ SSL/TLS",
    "parse_error": "Lỗi đọc nội dung file",
}
_SEVERITY_FILLS = {
    "high": PatternFill(start_color="FDE8E8", end_color="FDE8E8", fill_type="solid"),
    "medium": PatternFill(start_color="FEF3C7", end_color="FEF3C7", fill_type="solid"),
    "low": PatternFill(start_color="E0F2FE", end_color="E0F2FE", fill_type="solid"),
}
_HEADER_FILL = PatternFill(start_color="1E293B", end_color="1E293B", fill_type="solid")
_HEADER_FONT = Font(color="FFFFFF", bold=True)


def _safe_excel_value(val: Any) -> Any:
    """Neutralize spreadsheet formula injection characters in untrusted text cells."""
    if isinstance(val, str) and val and val[0] in ("=", "+", "-", "@", "\t", "\r"):
        return f"'{val}"
    return val


def _is_http_url(url: str) -> bool:
    try:
        scheme = urlsplit(url).scheme.lower()
        return scheme in {"http", "https"}
    except Exception:
        return False


def _is_safe_hyperlink(url: str) -> bool:
    if not url or not _is_http_url(url):
        return False
    if url[0] in ("=", "+", "-", "@", "\t", "\r", "\n"):
        return False
    return not any(ch in url for ch in ("\t", "\r", "\n"))


def _style_header(ws, headers: list[str]) -> None:
    ws.append(headers)
    for col_idx in range(1, len(headers) + 1):
        cell = ws.cell(row=1, column=col_idx)
        cell.fill = _HEADER_FILL
        cell.font = _HEADER_FONT


def _write_excel(
    path: Path,
    run: dict[str, Any],
    findings: list[dict[str, Any]],
    unparsed: list[dict[str, Any]],
    portals: list[dict[str, Any]],
    store_snippets: bool,
) -> None:
    wb = openpyxl.Workbook()

    # Sheet 1: Tong_quan
    ws_sum = wb.active
    ws_sum.title = "Tong_quan"
    _style_header(ws_sum, ["Chỉ số", "Giá trị"])
    sev_counts = {"high": 0, "medium": 0, "low": 0}
    for f in findings:
        if f["severity"] in sev_counts:
            sev_counts[f["severity"]] += 1
    summary_rows = [
        ("Mã đợt quét", run.get("id", "")),
        ("Bắt đầu", run.get("started_at", "")),
        ("Kết thúc", run.get("finished_at", "")),
        ("Chế độ", run.get("mode", "")),
        ("Quét lại cưỡng bức", "Có" if run.get("force_rescan") else "Không"),
        ("Trạng thái", run.get("status", "")),
        ("Tổng số cổng", run.get("portals_total", 0)),
        ("Trang HTML đã quét", run.get("pages_scanned", 0)),
        ("File đính kèm đã quét", run.get("files_scanned", 0)),
        ("Trang HTML bỏ qua (đã quét)", run.get("pages_skipped", 0)),
        ("File đính kèm bỏ qua (đã quét)", run.get("files_skipped", 0)),
        ("Cảnh báo mới", run.get("findings_new", 0)),
        ("Tổng cảnh báo trong đợt/mở", len(findings)),
        ("  - Mức Cao", sev_counts["high"]),
        ("  - Mức Trung bình", sev_counts["medium"]),
        ("  - Mức Thấp", sev_counts["low"]),
        ("Nghi đã gỡ (chờ xác nhận)", run.get("findings_removed_suspected", 0)),
        ("PDF scan chưa OCR (mới trong đợt)", run.get("needs_ocr_count", 0)),
        ("Mục cần kiểm tra thủ công (đang mở)", len(unparsed)),
        ("Số lỗi truy cập/đọc", run.get("errors_count", 0)),
    ]
    for label, val in summary_rows:
        ws_sum.append([_safe_excel_value(label), _safe_excel_value(val)])
    ws_sum.column_dimensions["A"].width = 36
    ws_sum.column_dimensions["B"].width = 28

    # Sheet 2: Canh_bao
    ws_f = wb.create_sheet("Canh_bao")
    f_headers = [
        "ID", "Mức độ", "Trạng thái", "Nghi đã gỡ", "Tên cổng", "Loại nguồn",
        "Mã quy tắc", "Từ khóa", "Số lần khớp", "URL", "Trang chứa file",
        "Tiêu đề trang", "Ngữ cảnh ngắn", "Ghi chú xử lý", "Thời điểm phát hiện",
    ]
    _style_header(ws_f, f_headers)
    for row_idx, f in enumerate(findings, start=2):
        snippet = f.get("snippet", "") if store_snippets else ""
        url = str(f.get("url", ""))
        parent = str(f.get("parent_page_url", ""))
        vals = [
            f.get("id", ""),
            _SEVERITY_LABELS.get(f.get("severity", ""), f.get("severity", "")),
            _STATUS_LABELS.get(f.get("status", ""), f.get("status", "")),
            "Chờ xác nhận" if f.get("removed_detected_at") else "",
            _safe_excel_value(f.get("portal_name", "")),
            _safe_excel_value(f.get("source_type", "")),
            _safe_excel_value(f.get("rule_code", "")),
            _safe_excel_value(f.get("keyword_label", "")),
            f.get("match_count", 0),
            _safe_excel_value(url),
            _safe_excel_value(parent),
            _safe_excel_value(f.get("page_title", "")),
            _safe_excel_value(snippet),
            _safe_excel_value(f.get("reviewer_note", "")),
            _safe_excel_value(f.get("detected_at", "")),
        ]
        ws_f.append(vals)
        if _is_safe_hyperlink(url):
            ws_f.cell(row=row_idx, column=10).hyperlink = url
        if _is_safe_hyperlink(parent):
            ws_f.cell(row=row_idx, column=11).hyperlink = parent
        fill = _SEVERITY_FILLS.get(f.get("severity", ""))
        if fill:
            ws_f.cell(row=row_idx, column=2).fill = fill

    # Sheet 3: Can_kiem_tra_thu_cong
    ws_u = wb.create_sheet("Can_kiem_tra_thu_cong")
    _style_header(
        ws_u,
        ["ID", "Tên cổng", "Lý do", "Loại nguồn", "URL", "Trang chứa file", "Chi tiết", "Lần cuối thấy", "Trạng thái", "Ghi chú"],
    )
    for row_idx, u in enumerate(unparsed, start=2):
        url = str(u.get("url", ""))
        ws_u.append(
            [
                u.get("id", ""),
                _safe_excel_value(u.get("portal_name", "")),
                _safe_excel_value(_REASON_LABELS.get(u.get("reason", ""), u.get("reason", ""))),
                _safe_excel_value(u.get("source_type", "")),
                _safe_excel_value(url),
                _safe_excel_value(u.get("parent_page_url", "")),
                _safe_excel_value(u.get("detail", "")),
                _safe_excel_value(u.get("last_seen_at", "")),
                _safe_excel_value(u.get("status", "")),
                _safe_excel_value(u.get("reviewer_note", "")),
            ]
        )
        if _is_safe_hyperlink(url):
            ws_u.cell(row=row_idx, column=5).hyperlink = url

    # Sheet 4: Chi_tiet_cong
    ws_p = wb.create_sheet("Chi_tiet_cong")
    _style_header(ws_p, ["ID", "Tên cổng", "URL gốc", "Đang bật", "Xác minh TLS", "Số cảnh báo", "Mục chưa đọc", "Quét gần nhất"])
    f_by_portal: dict[int, int] = {}
    for f in findings:
        f_by_portal[int(f["portal_id"])] = f_by_portal.get(int(f["portal_id"]), 0) + 1
    u_by_portal: dict[int, int] = {}
    for u in unparsed:
        u_by_portal[int(u["portal_id"])] = u_by_portal.get(int(u["portal_id"]), 0) + 1
    for p in portals:
        pid = int(p["id"])
        ws_p.append(
            [
                pid,
                _safe_excel_value(p.get("name", "")),
                _safe_excel_value(p.get("base_url", "")),
                "Có" if p.get("enabled") else "Không",
                "Có" if p.get("verify_tls") else "TẮT (cảnh báo)",
                f_by_portal.get(pid, 0),
                u_by_portal.get(pid, 0),
                _safe_excel_value(p.get("last_scanned_at") or ""),
            ]
        )

    wb.save(path)
    wb.close()


def _write_html(
    path: Path,
    run: dict[str, Any],
    findings: list[dict[str, Any]],
    unparsed: list[dict[str, Any]],
    store_snippets: bool,
) -> None:
    esc = lambda x: html.escape("" if x is None else str(x), quote=True)
    portals_list = sorted({str(f.get("portal_name", "")) for f in findings if f.get("portal_name")})

    finding_rows_html: list[str] = []
    for f in findings:
        sev = str(f.get("severity", "low"))
        st = str(f.get("status", "new"))
        pname = str(f.get("portal_name", ""))
        url = str(f.get("url", ""))
        url_cell = f'<a href="{esc(url)}" target="_blank" rel="noopener noreferrer">{esc(url)}</a>' if _is_http_url(url) else esc(url)
        snippet_html = esc(f.get("snippet", "")) if store_snippets else "<em>(Đã ẩn trích đoạn)</em>"
        removed_badge = '<span class="badge rem">Nghi đã gỡ</span>' if f.get("removed_detected_at") else ""
        finding_rows_html.append(
            f'<tr data-sev="{esc(sev)}" data-status="{esc(st)}" data-portal="{esc(pname)}">'
            f'<td><span class="badge {esc(sev)}">{esc(_SEVERITY_LABELS.get(sev, sev))}</span></td>'
            f'<td>{esc(_STATUS_LABELS.get(st, st))} {removed_badge}</td>'
            f'<td>{esc(pname)}</td>'
            f'<td>{esc(f.get("source_type", ""))}</td>'
            f'<td>{esc(f.get("rule_code", ""))} — {esc(f.get("keyword_label", ""))}</td>'
            f'<td>{esc(f.get("match_count", 0))}</td>'
            f'<td>{esc(f.get("page_title", ""))}<br>{url_cell}</td>'
            f'<td>{snippet_html}</td>'
            f'<td>{esc(f.get("reviewer_note", ""))}</td>'
            f'</tr>'
        )

    unparsed_rows_html: list[str] = []
    for u in unparsed:
        url = str(u.get("url", ""))
        url_cell = f'<a href="{esc(url)}" target="_blank" rel="noopener noreferrer">{esc(url)}</a>' if _is_http_url(url) else esc(url)
        reason_label = _REASON_LABELS.get(u.get("reason", ""), u.get("reason", ""))
        unparsed_rows_html.append(
            f'<tr>'
            f'<td>{esc(u.get("portal_name", ""))}</td>'
            f'<td>{esc(reason_label)}</td>'
            f'<td>{esc(u.get("source_type", ""))}</td>'
            f'<td>{url_cell}</td>'
            f'<td>{esc(u.get("detail", ""))}</td>'
            f'<td>{esc(u.get("last_seen_at", ""))}</td>'
            f'</tr>'
        )

    portal_options = "".join(f'<option value="{esc(p)}">{esc(p)}</option>' for p in portals_list)
    doc = f"""<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="utf-8">
<title>Báo cáo rà soát BMNN — Đợt #{esc(run.get("id", ""))}</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; margin: 20px; background: #f8fafc; color: #0f172a; }}
  h1, h2 {{ margin: 0 0 12px 0; }}
  .meta {{ background: #fff; padding: 12px 16px; border-radius: 8px; border: 1px solid #e2e8f0; margin-bottom: 16px; display: flex; gap: 20px; flex-wrap: wrap; }}
  .controls {{ display: flex; gap: 10px; margin-bottom: 12px; flex-wrap: wrap; }}
  select, input {{ padding: 6px 10px; border: 1px solid #cbd5e1; border-radius: 6px; }}
  table {{ width: 100%; border-collapse: collapse; background: #fff; font-size: 13px; margin-bottom: 24px; }}
  th, td {{ border: 1px solid #e2e8f0; padding: 8px; text-align: left; vertical-align: top; word-break: break-word; }}
  th {{ background: #1e293b; color: #fff; position: sticky; top: 0; }}
  .badge {{ padding: 2px 8px; border-radius: 999px; font-weight: 600; font-size: 12px; display: inline-block; }}
  .badge.high {{ background: #fee2e2; color: #991b1b; }}
  .badge.medium {{ background: #fef3c7; color: #92400e; }}
  .badge.low {{ background: #e0f2fe; color: #075985; }}
  .badge.rem {{ background: #ede9fe; color: #5b21b6; margin-left: 4px; }}
  a {{ color: #0369a1; }}
</style>
</head>
<body>
<h1>Báo cáo rà soát từ khóa BMNN (Offline)</h1>
<div class="meta">
  <div><strong>Đợt quét:</strong> #{esc(run.get("id", ""))}</div>
  <div><strong>Chế độ:</strong> {esc(run.get("mode", ""))}</div>
  <div><strong>Bắt đầu:</strong> {esc(run.get("started_at", ""))}</div>
  <div><strong>Trạng thái:</strong> {esc(run.get("status", ""))}</div>
  <div><strong>Trang HTML:</strong> {esc(run.get("pages_scanned", 0))}</div>
  <div><strong>File đính kèm:</strong> {esc(run.get("files_scanned", 0))}</div>
  <div><strong>Bỏ qua (cũ):</strong> {esc(run.get("pages_skipped", 0))} trang / {esc(run.get("files_skipped", 0))} file</div>
  <div><strong>Cảnh báo mới:</strong> {esc(run.get("findings_new", 0))}</div>
  <div><strong>Mục cần kiểm tra tay:</strong> {esc(len(unparsed))}</div>
</div>
<h2>Danh sách cảnh báo ({esc(len(findings))})</h2>
<div class="controls">
  <select id="fSev"><option value="">Tất cả mức độ</option><option value="high">Cao</option><option value="medium">Trung bình</option><option value="low">Thấp</option></select>
  <select id="fStatus"><option value="">Tất cả trạng thái</option><option value="new">Mới</option><option value="investigating">Đang xác minh</option><option value="false_positive">Báo nhầm</option><option value="resolved">Đã gỡ</option></select>
  <select id="fPortal"><option value="">Tất cả cổng</option>{portal_options}</select>
  <input id="fSearch" type="text" placeholder="Tìm nhanh URL, từ khóa, trích đoạn...">
</div>
<table id="tblFindings">
  <thead><tr><th>Mức độ</th><th>Trạng thái</th><th>Cổng</th><th>Nguồn</th><th>Quy tắc</th><th>Số lần</th><th>Tiêu đề / URL</th><th>Ngữ cảnh ngắn</th><th>Ghi chú</th></tr></thead>
  <tbody>{"".join(finding_rows_html) if finding_rows_html else '<tr><td colspan="9">Không có cảnh báo.</td></tr>'}</tbody>
</table>
<h2>Cần kiểm tra thủ công ({esc(len(unparsed))})</h2>
<table>
  <thead><tr><th>Cổng</th><th>Lý do</th><th>Loại</th><th>URL</th><th>Chi tiết</th><th>Lần cuối thấy</th></tr></thead>
  <tbody>{"".join(unparsed_rows_html) if unparsed_rows_html else '<tr><td colspan="6">Không có mục cần kiểm tra thủ công.</td></tr>'}</tbody>
</table>
<script>
(function() {{
  var sev = document.getElementById('fSev');
  var st = document.getElementById('fStatus');
  var pt = document.getElementById('fPortal');
  var q = document.getElementById('fSearch');
  function apply() {{
    var sv = sev.value, stv = st.value, pv = pt.value, qv = q.value.toLowerCase();
    var rows = document.querySelectorAll('#tblFindings tbody tr[data-sev]');
    for (var i = 0; i < rows.length; i++) {{
      var r = rows[i];
      var ok = (!sv || r.getAttribute('data-sev') === sv)
            && (!stv || r.getAttribute('data-status') === stv)
            && (!pv || r.getAttribute('data-portal') === pv)
            && (!qv || r.textContent.toLowerCase().indexOf(qv) !== -1);
      r.style.display = ok ? '' : 'none';
    }}
  }}
  [sev, st, pt].forEach(function(el) {{ el.addEventListener('change', apply); }});
  q.addEventListener('input', apply);
}})();
</script>
</body>
</html>
"""
    path.write_text(doc, encoding="utf-8")


def export_reports(
    db: Database,
    run_id: int,
    reports_dir: Path,
    store_snippets: bool = True,
) -> tuple[Path, Path]:
    """Generate timestamped Excel and self-contained offline HTML reports for a scan run."""
    reports_dir = Path(reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    run = db.get_scan_run(run_id) or {"id": run_id}
    run_findings = db.list_findings({"scan_run_id": run_id})
    seen_ids = {int(f["id"]) for f in run_findings}
    findings = list(run_findings)
    for st_name in ("new", "investigating"):
        for f in db.list_findings({"status": st_name}):
            if int(f["id"]) not in seen_ids:
                seen_ids.add(int(f["id"]))
                findings.append(f)
    sev_order = {"high": 0, "medium": 1, "low": 2}
    findings.sort(key=lambda x: (sev_order.get(str(x.get("severity", "")), 9), -int(x.get("id", 0))))
    unparsed = db.list_unparsed_items(status="new")
    portals = db.list_portals(enabled_only=False)

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    xlsx_path = reports_dir / f"scan_{stamp}_r{run_id}.xlsx"
    html_path = reports_dir / f"scan_{stamp}_r{run_id}.html"
    _write_excel(xlsx_path, run, findings, unparsed, portals, store_snippets=store_snippets)
    _write_html(html_path, run, findings, unparsed, store_snippets=store_snippets)
    return xlsx_path, html_path


def purge_old_reports(
    reports_dir: Path,
    retention_days: int,
    now: datetime | None = None,
) -> int:
    """Delete scan_*.xlsx and scan_*.html files older than retention_days (0 disables purge)."""
    if retention_days <= 0:
        return 0
    rdir = Path(reports_dir)
    if not rdir.is_dir():
        return 0
    cutoff = (now.timestamp() if now else time.time()) - (retention_days * 86400)
    deleted = 0
    for pattern in ("scan_*.xlsx", "scan_*.html"):
        for f in rdir.glob(pattern):
            try:
                if f.is_file() and f.stat().st_mtime < cutoff:
                    f.unlink()
                    deleted += 1
            except OSError:
                continue
    return deleted


def _matrix_cell_fill(val: str) -> PatternFill | None:
    if not val:
        return None
    if "Cao" in val or "Cần xử lý" in val or "Lỗi kết nối" in val:
        return PatternFill(start_color="FCE8E6", end_color="FCE8E6", fill_type="solid")
    if "TB" in val or "Theo dõi" in val or "lỗi" in val or "Chờ kiểm tra" in val or "scan" in val:
        return PatternFill(start_color="FEF7E0", end_color="FEF7E0", fill_type="solid")
    if "Thấp" in val or "Mức thấp" in val:
        return PatternFill(start_color="E8F0FE", end_color="E8F0FE", fill_type="solid")
    if "Sạch" in val:
        return PatternFill(start_color="E6F4EA", end_color="E6F4EA", fill_type="solid")
    if "Tắt" in val:
        return PatternFill(start_color="F1F3F4", end_color="F1F3F4", fill_type="solid")
    return None


def export_matrix_excel(
    db: Database,
    path: Path,
    max_runs: int = 24,
    newest_first: bool = True,
) -> Path:
    """Export the 104-portal x per-run matrix formatted for direct upload to Google Sheets / Excel."""
    from openpyxl.styles import Alignment, Border, Side
    from openpyxl.utils import get_column_letter

    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    runs, rows = db.build_portal_run_matrix(max_runs=max_runs, newest_first=newest_first)

    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Ma_tran_ra_soat"

    gs_header_fill = PatternFill(start_color="188038", end_color="188038", fill_type="solid")
    gs_header_font = Font(color="FFFFFF", bold=True, size=10)
    thin = Side(border_style="thin", color="DADCE0")
    border = Border(left=thin, right=thin, top=thin, bottom=thin)

    run_headers = [
        f"Đợt #{r['id']} ({str(r.get('started_at', ''))[:10]})"
        for r in runs
    ]
    headers = [
        "STT",
        "Cổng thông tin",
        "URL gốc",
        "Trạng thái hiện tại",
        "Cao",
        "TB",
        "Thấp",
        "Lỗi/Scan chờ",
        *run_headers,
        "Quét gần nhất",
        "Ghi chú",
    ]
    ws.append(headers)
    for col_idx in range(1, len(headers) + 1):
        cell = ws.cell(row=1, column=col_idx)
        cell.fill = gs_header_fill
        cell.font = gs_header_font
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        cell.border = border
    ws.row_dimensions[1].height = 28

    for row_idx, r in enumerate(rows, start=2):
        url = str(r["base_url"])
        run_vals = [_safe_excel_value(r["runs"].get(int(run["id"]), "—")) for run in runs]
        vals = [
            r["stt"],
            _safe_excel_value(r["name"]),
            _safe_excel_value(url),
            _safe_excel_value(r["status_summary"]),
            r["open_high"],
            r["open_medium"],
            r["open_low"],
            r["unparsed_new"],
            *run_vals,
            _safe_excel_value(str(r.get("last_scanned_at", ""))[:19]),
            _safe_excel_value(r.get("note", "")),
        ]
        ws.append(vals)
        for col_idx in range(1, len(vals) + 1):
            cell = ws.cell(row=row_idx, column=col_idx)
            cell.border = border
            cell.alignment = Alignment(vertical="center", wrap_text=(col_idx == len(vals)))
            if col_idx == 4 or (9 <= col_idx < 9 + len(runs)):
                fill = _matrix_cell_fill(str(vals[col_idx - 1]))
                if fill:
                    cell.fill = fill
            if col_idx in (1, 5, 6, 7, 8):
                cell.alignment = Alignment(horizontal="center", vertical="center")
        if _is_safe_hyperlink(url):
            ws.cell(row=row_idx, column=3).hyperlink = url

    # Freeze STT, Portal Name, URL, and Header row (Google Sheets style)
    ws.freeze_panes = "D2"
    ws.auto_filter.ref = f"A1:{get_column_letter(len(headers))}{max(1, len(rows) + 1)}"

    ws.column_dimensions["A"].width = 6
    ws.column_dimensions["B"].width = 24
    ws.column_dimensions["C"].width = 34
    ws.column_dimensions["D"].width = 18
    for col in ("E", "F", "G", "H"):
        ws.column_dimensions[col].width = 8
    for idx in range(len(runs)):
        ws.column_dimensions[get_column_letter(9 + idx)].width = 19
    ws.column_dimensions[get_column_letter(9 + len(runs))].width = 20
    ws.column_dimensions[get_column_letter(10 + len(runs))].width = 28

    # Sheet 2: Canh_bao_mo
    ws_open = wb.create_sheet("Canh_bao_mo")
    _style_header(ws_open, ["ID", "Mức độ", "Trạng thái", "Cổng", "Nguồn", "Mã", "Số lần", "URL", "Ngữ cảnh ngắn", "Ghi chú"])
    open_findings = []
    seen_ids: set[int] = set()
    for st_name in ("new", "investigating"):
        for f in db.list_findings({"status": st_name}):
            if int(f["id"]) not in seen_ids:
                seen_ids.add(int(f["id"]))
                open_findings.append(f)
    for row_idx, f in enumerate(open_findings, start=2):
        url = str(f.get("url", ""))
        ws_open.append(
            [
                f["id"],
                _SEVERITY_LABELS.get(f["severity"], f["severity"]),
                _STATUS_LABELS.get(f["status"], f["status"]),
                _safe_excel_value(f.get("portal_name", "")),
                _safe_excel_value(f.get("source_type", "")),
                _safe_excel_value(f.get("rule_code", "")),
                f.get("match_count", 0),
                _safe_excel_value(url),
                _safe_excel_value(f.get("snippet", "")),
                _safe_excel_value(f.get("reviewer_note", "")),
            ]
        )
        if _is_safe_hyperlink(url):
            ws_open.cell(row=row_idx, column=8).hyperlink = url

    # Sheet 3: Lich_su_dot_quet
    ws_runs = wb.create_sheet("Lich_su_dot_quet")
    _style_header(ws_runs, ["Đợt", "Bắt đầu", "Chế độ", "Trạng thái", "Tổng cổng", "Trang HTML", "File", "Bỏ qua (cũ)", "Cảnh báo mới", "PDF scan", "Lỗi"])
    for r in db.list_scan_runs(limit=100):
        ws_runs.append(
            [
                r["id"], r["started_at"], r["mode"], r["status"], r["portals_total"],
                r["pages_scanned"], r["files_scanned"],
                f"{r.get('pages_skipped', 0)} trang / {r.get('files_skipped', 0)} file",
                r["findings_new"], r["needs_ocr_count"], r["errors_count"],
            ]
        )

    wb.save(path)
    wb.close()
    return path


def export_findings_excel(
    findings: list[dict[str, Any]],
    path: Path,
    store_snippets: bool = True,
) -> Path:
    """Export an arbitrary filtered list of findings to a formula-safe Excel file with hyperlinks."""
    from openpyxl.styles import Alignment
    from openpyxl.utils import get_column_letter

    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Canh_bao_loc"
    headers = [
        "ID", "Mức độ", "Trạng thái", "Nghi đã gỡ", "Tên cổng", "Loại nguồn",
        "Mã quy tắc", "Từ khóa", "Số lần khớp", "Link bài / tệp", "Trang chứa file",
        "Tiêu đề", "Ngữ cảnh ngắn", "Ghi chú xử lý", "Đợt quét", "Thời điểm phát hiện",
    ]
    _style_header(ws, headers)
    for row_idx, f in enumerate(findings, start=2):
        url = str(f.get("url", ""))
        parent = str(f.get("parent_page_url", ""))
        snippet = f.get("snippet", "") if store_snippets else ""
        ws.append(
            [
                f.get("id", ""),
                _SEVERITY_LABELS.get(f.get("severity", ""), f.get("severity", "")),
                _STATUS_LABELS.get(f.get("status", ""), f.get("status", "")),
                "Chờ xác nhận" if f.get("removed_detected_at") else "",
                _safe_excel_value(f.get("portal_name", "")),
                _safe_excel_value(f.get("source_type", "")),
                _safe_excel_value(f.get("rule_code", "")),
                _safe_excel_value(f.get("keyword_label", "")),
                f.get("match_count", 0),
                _safe_excel_value(url),
                _safe_excel_value(parent),
                _safe_excel_value(f.get("page_title", "")),
                _safe_excel_value(snippet),
                _safe_excel_value(f.get("reviewer_note", "")),
                f.get("scan_run_id") or "",
                _safe_excel_value(f.get("detected_at", "")),
            ]
        )
        if _is_safe_hyperlink(url):
            ws.cell(row=row_idx, column=10).hyperlink = url
        if _is_safe_hyperlink(parent):
            ws.cell(row=row_idx, column=11).hyperlink = parent
        fill = _SEVERITY_FILLS.get(f.get("severity", ""))
        if fill:
            ws.cell(row=row_idx, column=2).fill = fill

    ws.freeze_panes = "C2"
    ws.auto_filter.ref = f"A1:{get_column_letter(len(headers))}{max(1, len(findings) + 1)}"
    widths = [7, 12, 15, 13, 24, 10, 10, 26, 10, 42, 32, 28, 44, 24, 10, 20]
    for idx, w in enumerate(widths, start=1):
        ws.column_dimensions[get_column_letter(idx)].width = w
    for c_idx in range(1, len(headers) + 1):
        ws.cell(row=1, column=c_idx).alignment = Alignment(horizontal="center", vertical="center")
    wb.save(path)
    wb.close()
    return path



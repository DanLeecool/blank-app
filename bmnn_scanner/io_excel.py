"""Natural-key upsert Excel import/export for portals, keywords, exclusions, and benign templates."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import openpyxl

from bmnn_scanner.db import Database, normalize_base_url
from bmnn_scanner.matcher import validate_regex

_PORTAL_HEADERS = [
    "name",
    "base_url",
    "enabled",
    "scan_mode_default",
    "incremental_max_pages",
    "max_depth",
    "max_pages",
    "rate_limit_sec",
    "verify_tls",
    "allowed_asset_domains",
    "seed_paths",
]

_KEYWORD_HEADERS = [
    "rule_code",
    "label",
    "pattern",
    "match_type",
    "severity",
    "accent_sensitive",
    "case_sensitive",
    "target_scope",
    "enabled",
    "note",
]

_EXCLUSION_HEADERS = [
    "phrase",
    "keyword_rule_code",
    "is_regex",
    "enabled",
    "note",
]


def _to_bool(val: Any, default: bool = True) -> bool:
    if val is None or str(val).strip() == "":
        return default
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return bool(int(val))
    return str(val).strip().lower() in {"1", "true", "yes", "co", "có", "bat", "bật"}


def _to_int(val: Any, default: int) -> int:
    try:
        return int(float(val))
    except (TypeError, ValueError):
        return default


def _to_float(val: Any, default: float) -> float:
    try:
        return float(val)
    except (TypeError, ValueError):
        return default


def _list_from_cell(val: Any) -> list[str]:
    if not val:
        return []
    return [x.strip() for x in str(val).replace("\n", ",").split(",") if x.strip()]


def export_portals_excel(db: Database, path: Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Cong_thong_tin"
    ws.append(_PORTAL_HEADERS)
    for p in db.list_portals(enabled_only=False):
        ws.append(
            [
                p["name"],
                p["base_url"],
                int(bool(p["enabled"])),
                p["scan_mode_default"],
                p["incremental_max_pages"],
                p["max_depth"],
                p["max_pages"],
                p["rate_limit_sec"],
                int(bool(p["verify_tls"])),
                ", ".join(p["allowed_asset_domains"]),
                ", ".join(p["seed_paths"]),
            ]
        )
    wb.save(path)
    wb.close()
    return path


def import_portals_excel(db: Database, path: Path) -> dict[str, int]:
    """Upsert portals by normalized base_url without deleting omitted rows or altering IDs."""
    wb = openpyxl.load_workbook(Path(path), read_only=True, data_only=True)
    stats = {"inserted": 0, "updated": 0, "skipped": 0}
    try:
        ws = wb.active
        existing_urls = {p["base_url"] for p in db.list_portals(enabled_only=False)}
        rows = list(ws.iter_rows(values_only=True))
        if not rows:
            return stats
        headers = [str(h or "").strip().lower() for h in rows[0]]
        idx = {h: i for i, h in enumerate(headers)}

        def _val(row: tuple, key: str, default: Any = "") -> Any:
            pos = idx.get(key)
            if pos is None or pos >= len(row):
                return default
            return row[pos] if row[pos] is not None else default

        for row in rows[1:]:
            raw_url = str(_val(row, "base_url", "")).strip()
            if not raw_url:
                continue
            try:
                norm_url = normalize_base_url(raw_url)
            except ValueError:
                stats["skipped"] += 1
                continue
            is_update = norm_url in existing_urls
            db.upsert_portal(
                {
                    "name": str(_val(row, "name", norm_url)).strip() or norm_url,
                    "base_url": norm_url,
                    "enabled": _to_bool(_val(row, "enabled", 1), True),
                    "scan_mode_default": str(_val(row, "scan_mode_default", "incremental")).strip() or "incremental",
                    "incremental_max_pages": _to_int(_val(row, "incremental_max_pages", 40), 40),
                    "max_depth": _to_int(_val(row, "max_depth", 2), 2),
                    "max_pages": _to_int(_val(row, "max_pages", 100), 100),
                    "rate_limit_sec": _to_float(_val(row, "rate_limit_sec", 1.0), 1.0),
                    "verify_tls": _to_bool(_val(row, "verify_tls", 1), True),
                    "allowed_asset_domains": _list_from_cell(_val(row, "allowed_asset_domains", "")),
                    "seed_paths": _list_from_cell(_val(row, "seed_paths", "")),
                }
            )
            existing_urls.add(norm_url)
            stats["updated" if is_update else "inserted"] += 1
    finally:
        wb.close()
    return stats


def export_keywords_excel(db: Database, path: Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    wb = openpyxl.Workbook()

    ws_kw = wb.active
    ws_kw.title = "Tu_khoa"
    ws_kw.append(_KEYWORD_HEADERS)
    for k in db.list_keywords(enabled_only=False):
        ws_kw.append(
            [
                k["rule_code"],
                k["label"],
                k["pattern"],
                k["match_type"],
                k["severity"],
                int(bool(k["accent_sensitive"])),
                int(bool(k["case_sensitive"])),
                k["target_scope"],
                int(bool(k["enabled"])),
                k["note"],
            ]
        )

    ws_ex = wb.create_sheet("Ngoai_le")
    ws_ex.append(_EXCLUSION_HEADERS)
    for e in db.list_exclusions(enabled_only=False):
        ws_ex.append(
            [
                e["phrase"],
                e.get("keyword_rule_code") or "",
                int(bool(e["is_regex"])),
                int(bool(e["enabled"])),
                e["note"],
            ]
        )

    wb.save(path)
    wb.close()
    return path


def import_keywords_excel(db: Database, path: Path) -> dict[str, int]:
    """Upsert keywords by rule_code and exclusions by (normalized_phrase, keyword scope)."""
    wb = openpyxl.load_workbook(Path(path), read_only=True, data_only=True)
    stats = {"inserted": 0, "updated": 0, "skipped": 0, "exclusions_upserted": 0}
    try:
        if "Tu_khoa" in wb.sheetnames:
            ws_kw = wb["Tu_khoa"]
        else:
            ws_kw = wb.active
        existing_codes = {k["rule_code"] for k in db.list_keywords(enabled_only=False)}
        rows = list(ws_kw.iter_rows(values_only=True))
        if rows:
            headers = [str(h or "").strip().lower() for h in rows[0]]
            idx = {h: i for i, h in enumerate(headers)}

            def _val(row: tuple, key: str, default: Any = "") -> Any:
                pos = idx.get(key)
                if pos is None or pos >= len(row):
                    return default
                return row[pos] if row[pos] is not None else default

            for row in rows[1:]:
                code = str(_val(row, "rule_code", "")).strip()
                pattern = str(_val(row, "pattern", "")).strip()
                if not code or not pattern:
                    continue
                match_type = str(_val(row, "match_type", "phrase")).strip().lower() or "phrase"
                if match_type == "regex":
                    ok, _ = validate_regex(pattern)
                    if not ok:
                        stats["skipped"] += 1
                        continue
                is_update = code in existing_codes
                try:
                    db.upsert_keyword(
                        {
                            "rule_code": code,
                            "label": str(_val(row, "label", code)).strip() or code,
                            "pattern": pattern,
                            "match_type": match_type,
                            "severity": str(_val(row, "severity", "medium")).strip().lower() or "medium",
                            "accent_sensitive": _to_bool(_val(row, "accent_sensitive", 1), True),
                            "case_sensitive": _to_bool(_val(row, "case_sensitive", 0), False),
                            "target_scope": str(_val(row, "target_scope", "all")).strip().lower() or "all",
                            "enabled": _to_bool(_val(row, "enabled", 1), True),
                            "note": str(_val(row, "note", "")),
                        }
                    )
                    existing_codes.add(code)
                    stats["updated" if is_update else "inserted"] += 1
                except ValueError:
                    stats["skipped"] += 1

        if "Ngoai_le" in wb.sheetnames:
            ws_ex = wb["Ngoai_le"]
            ex_rows = list(ws_ex.iter_rows(values_only=True))
            if ex_rows:
                headers = [str(h or "").strip().lower() for h in ex_rows[0]]
                idx = {h: i for i, h in enumerate(headers)}

                def _eval(row: tuple, key: str, default: Any = "") -> Any:
                    pos = idx.get(key)
                    if pos is None or pos >= len(row):
                        return default
                    return row[pos] if row[pos] is not None else default

                for row in ex_rows[1:]:
                    phrase = str(_eval(row, "phrase", "")).strip()
                    if not phrase:
                        continue
                    is_regex = _to_bool(_eval(row, "is_regex", 0), False)
                    if is_regex:
                        ok, _ = validate_regex(phrase)
                        if not ok:
                            stats["skipped"] += 1
                            continue
                    rule_code = str(_eval(row, "keyword_rule_code", "")).strip()
                    kw_id = None
                    if rule_code:
                        kw = db.get_keyword_by_code(rule_code)
                        if not kw:
                            stats["skipped"] += 1
                            continue
                        kw_id = kw["id"]
                    db.upsert_exclusion(
                        {
                            "phrase": phrase,
                            "applies_to_keyword_id": kw_id,
                            "is_regex": is_regex,
                            "enabled": _to_bool(_eval(row, "enabled", 1), True),
                            "note": str(_eval(row, "note", "")),
                        }
                    )
                    stats["exclusions_upserted"] += 1
    finally:
        wb.close()
    return stats


def write_templates(templates_dir: Path) -> None:
    """Create benign illustrative Excel templates safe for committing to a public repository."""
    tdir = Path(templates_dir)
    tdir.mkdir(parents=True, exist_ok=True)

    wb_p = openpyxl.Workbook()
    ws_p = wb_p.active
    ws_p.title = "Cong_thong_tin"
    ws_p.append(_PORTAL_HEADERS)
    ws_p.append(
        [
            "Cổng thông tin mẫu (thay bằng URL thật trong file cục bộ)",
            "https://example.gov.vn",
            0,
            "incremental",
            40,
            2,
            100,
            1.0,
            1,
            "",
            "/van-ban, /tin-tuc",
        ]
    )
    wb_p.save(tdir / "portals_example.xlsx")
    wb_p.close()

    wb_k = openpyxl.Workbook()
    ws_k = wb_k.active
    ws_k.title = "Tu_khoa"
    ws_k.append(_KEYWORD_HEADERS)
    example_keywords = [
        ["BM-01", "Nhãn Tuyệt mật (minh họa)", "TUYỆT MẬT", "exact", "high", 1, 0, "all", 1, "Ví dụ theo Luật Bảo vệ BMNN"],
        ["BM-02", "Nhãn Tối mật (minh họa)", "TỐI MẬT", "exact", "high", 1, 0, "all", 1, "Ví dụ theo Luật Bảo vệ BMNN"],
        ["BM-03", "Nhãn Mật (minh họa)", "MẬT", "exact", "medium", 1, 0, "all", 1, "Dùng chế độ exact để giảm báo nhầm"],
        ["BM-04", "Cụm từ bí mật nhà nước (minh họa)", "bí mật nhà nước", "phrase", "low", 0, 0, "all", 1, "Kết hợp ngoại lệ bên sheet Ngoai_le"],
        ["BM-05", "Lưu hành nội bộ", "lưu hành nội bộ", "phrase", "high", 0, 0, "all", 1, "Dấu hiệu văn bản hạn chế phổ biến"],
        ["BM-06", "Không phổ biến", "không phổ biến", "phrase", "medium", 0, 0, "all", 1, "Dấu hiệu văn bản hạn chế công khai"],
        ["BM-07", "Tài liệu nội bộ", "tài liệu nội bộ", "phrase", "medium", 0, 0, "all", 1, "Cần kiểm tra quyền đăng tải"],
        ["BM-08", "Từ khóa cao điểm", "cao điểm", "phrase", "medium", 0, 0, "all", 1, "Theo dõi đợt cao điểm/kế hoạch"],
        ["BM-09", "Từ khóa trấn áp", "trấn áp", "phrase", "medium", 0, 0, "all", 1, "Theo dõi kế hoạch/đợt trấn áp"],
        ["BM-10", "Từ khóa phòng thủ", "phòng thủ", "phrase", "medium", 1, 0, "all", 1, "Theo dõi phương án/diễn tập phòng thủ (có dấu để tránh báo nhầm 'phong thư')"],
        [
            "BM-11",
            "Tổ hợp văn bản/kế hoạch + từ khóa trọng tâm",
            r"(?<!\w)(?:kế hoạch|phương án|công văn|chỉ thị|điện mật)(?!\w).{0,60}(?<!\w)(?:cao điểm|trấn áp|phòng thủ|lưu hành nội bộ|không phổ biến|tài liệu nội bộ|mật|tối mật|tuyệt mật)(?!\w)",
            "regex",
            "high",
            1,
            0,
            "all",
            1,
            "Ưu tiên cao khi xuất hiện chung trong câu/tiêu đề (có ranh giới từ và dấu tiếng Việt)",
        ],
    ]
    for row in example_keywords:
        ws_k.append(row)

    ws_e = wb_k.create_sheet("Ngoai_le")
    ws_e.append(_EXCLUSION_HEADERS)
    example_exclusions = [
        ["Luật Bảo vệ bí mật nhà nước", "", 0, 1, "Bỏ qua khi bài viết chỉ nhắc tên Luật"],
        ["Nghị định quy định chi tiết Luật Bảo vệ bí mật nhà nước", "", 0, 1, "Bỏ qua văn bản tuyên truyền pháp luật"],
        ["mật khẩu", "", 0, 1, "Tránh báo nhầm từ phổ thông"],
        ["bảo mật", "", 0, 1, "Tránh báo nhầm từ phổ thông"],
        ["chính sách bảo mật", "", 0, 1, "Tránh báo nhầm chân trang"],
        ["mật độ", "", 0, 1, "Tránh báo nhầm từ ghép"],
        ["mật thiết", "", 0, 1, "Tránh báo nhầm từ ghép"],
        ["mật ong", "", 0, 1, "Tránh báo nhầm từ ghép"],
    ]
    for row in example_exclusions:
        ws_e.append(row)

    wb_k.save(tdir / "keywords_example.xlsx")
    wb_k.close()

from pathlib import Path

import openpyxl

from bmnn_scanner.__main__ import main
from bmnn_scanner.db import Database
from bmnn_scanner.io_excel import (
    export_keywords_excel,
    export_portals_excel,
    import_keywords_excel,
    import_portals_excel,
    write_templates,
)


def test_write_templates_contains_only_benign_examples(tmp_path: Path):
    write_templates(tmp_path)
    portals_file = tmp_path / "portals_example.xlsx"
    keywords_file = tmp_path / "keywords_example.xlsx"
    assert portals_file.is_file()
    assert keywords_file.is_file()

    wb_p = openpyxl.load_workbook(portals_file)
    p_text = " ".join(str(c) for row in wb_p.active.iter_rows(values_only=True) for c in row if c)
    assert "example.gov.vn" in p_text
    wb_p.close()

    wb_k = openpyxl.load_workbook(keywords_file)
    assert wb_k.sheetnames == ["Tu_khoa", "Ngoai_le"]
    kw_text = " ".join(str(c) for row in wb_k["Tu_khoa"].iter_rows(values_only=True) for c in row if c)
    ex_text = " ".join(str(c) for row in wb_k["Ngoai_le"].iter_rows(values_only=True) for c in row if c)
    assert "TUYỆT MẬT" in kw_text and "TỐI MẬT" in kw_text and "MẬT" in kw_text
    assert "Luật Bảo vệ bí mật nhà nước" in ex_text and "mật khẩu" in ex_text
    wb_k.close()


def test_excel_upsert_preserves_ids_and_finding_triage(tmp_path: Path):
    db = Database(tmp_path / "data" / "scanner.db")
    db.init()
    pid = db.upsert_portal({"name": "Cong 1", "base_url": "https://one.example.gov.vn"})
    pid2 = db.upsert_portal({"name": "Cong 2", "base_url": "https://two.example.gov.vn"})
    kid = db.upsert_keyword(
        {"rule_code": "BM-01", "label": "Mat", "pattern": "MẬT", "match_type": "exact", "severity": "high"}
    )
    run_id = db.create_scan_run("incremental", False, "cli", 2)
    db.record_finding(
        {
            "scan_run_id": run_id,
            "portal_id": pid,
            "url": "https://one.example.gov.vn/a",
            "source_type": "html",
            "parent_page_url": "",
            "page_title": "T",
            "keyword_id": kid,
            "rule_code": "BM-01",
            "severity": "high",
            "match_count": 1,
            "snippet": "MẬT",
            "content_hash": "h1",
        }
    )
    fid = db.list_findings()[0]["id"]
    db.update_finding_triage(fid, "false_positive", "Keep me")

    p_xlsx = tmp_path / "portals.xlsx"
    export_portals_excel(db, p_xlsx)
    # Remove row for Cong 2 and rename Cong 1 to prove upsert never deletes omitted rows
    wb = openpyxl.load_workbook(p_xlsx)
    ws = wb.active
    ws.cell(row=2, column=1, value="Cong 1 Renamed")
    ws.delete_rows(3, 1)
    wb.save(p_xlsx)
    wb.close()

    res_p = import_portals_excel(db, p_xlsx)
    assert res_p["updated"] == 1
    assert db.get_portal(pid)["name"] == "Cong 1 Renamed"
    assert db.get_portal(pid2) is not None

    k_xlsx = tmp_path / "keywords.xlsx"
    export_keywords_excel(db, k_xlsx)
    wbk = openpyxl.load_workbook(k_xlsx)
    wsk = wbk["Tu_khoa"]
    wsk.cell(row=2, column=2, value="Mat Renamed")
    # Append an invalid regex row and verify it is skipped without breaking valid rows
    wsk.append(["BAD-RX", "Broken", "(unclosed", "regex", "low", 1, 0, "all", 1, ""])
    wbk.save(k_xlsx)
    wbk.close()

    res_k = import_keywords_excel(db, k_xlsx)
    assert res_k["updated"] == 1
    assert res_k["skipped"] == 1
    assert db.get_keyword_by_code("BM-01")["id"] == kid
    assert db.get_keyword_by_code("BM-01")["label"] == "Mat Renamed"
    assert db.list_findings()[0]["status"] == "false_positive"


def test_cli_init_import_and_export(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("BMNN_BASE_DIR", str(tmp_path))
    assert main(["init"]) == 0
    assert (tmp_path / "data" / "scanner.db").is_file()
    assert (tmp_path / "templates" / "portals_example.xlsx").is_file()
    assert main(["import-portals", str(tmp_path / "templates" / "portals_example.xlsx")]) == 0
    assert main(["import-keywords", str(tmp_path / "templates" / "keywords_example.xlsx")]) == 0
    assert main(["export"]) == 0

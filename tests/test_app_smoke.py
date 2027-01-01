from pathlib import Path

from streamlit.testing.v1 import AppTest

from bmnn_scanner.db import Database


def test_app_renders_all_six_sections_and_quick_tester(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("BMNN_BASE_DIR", str(tmp_path))
    app_path = Path(__file__).resolve().parent.parent / "app.py"
    at = AppTest.from_file(str(app_path), default_timeout=15)
    at.run()
    assert not at.exception

    labels = [t.label for t in at.tabs]
    expected = [
        "Ma trận Cổng thông tin",
        "Cảnh báo & Xử lý",
        "Kiểm tra thủ công",
        "Danh sách cổng",
        "Từ khóa & Ngoại lệ",
        "Chạy quét & Cài đặt",
    ]
    assert labels == expected

    # Seed a keyword and verify quick matcher tester runs without exception
    db = Database(tmp_path / "data" / "scanner.db")
    db.init()
    db.upsert_keyword(
        {"rule_code": "BM-01", "label": "Mat", "pattern": "MẬT", "match_type": "exact", "severity": "high"}
    )
    at = AppTest.from_file(str(app_path), default_timeout=15)
    at.run()
    assert not at.exception
    tester_areas = [ta for ta in at.text_area if ta.key == "quick_test_text"]
    assert tester_areas
    tester_areas[0].set_value("MẬT\nSố: 12/CV")
    btns = [b for b in at.button if b.key == "quick_test_btn"]
    assert btns
    btns[0].click().run()
    assert not at.exception

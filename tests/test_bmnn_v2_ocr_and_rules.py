"""Tests for 33-list BMNN rule pack (BM-01..BM-24), Tier 4 public-context filtering, and Vietnamese Tesseract OCR."""

from __future__ import annotations

import io
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from PIL import Image, ImageDraw, ImageFont
from pypdf import PdfReader, PdfWriter

from bmnn_scanner.__main__ import main
from bmnn_scanner.db import Database
from bmnn_scanner.extractors import (
    TesseractOcrProvider,
    extract_content,
    is_ocr_available,
)
from bmnn_scanner.matcher import (
    ExclusionRule,
    KeywordRule,
    detect_public_context,
    match_document,
    validate_regex,
)
from bmnn_scanner.rule_pack import DEFAULT_BMNN_RULES, seed_bmnn_rule_pack
from bmnn_scanner.runner import ScanRunner


def _load_seeded_rules(tmp_path: Path) -> tuple[list[KeywordRule], list[ExclusionRule]]:
    db = Database(tmp_path / "rules.db")
    db.init()
    seed_bmnn_rule_pack(db)
    kw = [
        KeywordRule(
            id=int(k["id"]),
            rule_code=k["rule_code"],
            label=k["label"],
            pattern=k["pattern"],
            match_type=k["match_type"],
            severity=k["severity"],
            accent_sensitive=bool(k["accent_sensitive"]),
            case_sensitive=bool(k["case_sensitive"]),
            target_scope=k["target_scope"],
            enabled=bool(k["enabled"]),
        )
        for k in db.list_keywords(enabled_only=True)
    ]
    ex = [
        ExclusionRule(
            id=int(e["id"]),
            phrase=e["phrase"],
            applies_to_keyword_id=e["applies_to_keyword_id"],
            is_regex=bool(e["is_regex"]),
            enabled=bool(e["enabled"]),
        )
        for e in db.list_exclusions(enabled_only=True)
    ]
    return kw, ex


def _make_scanned_pdf(lines: list[tuple[str, tuple[int, int, int]]], box_first: bool = False) -> bytes:
    img = Image.new("RGB", (1600, 680), (255, 255, 255))
    draw = ImageDraw.Draw(img)
    font_path = "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"
    font = ImageFont.truetype(font_path, 34)
    y = 50
    for idx, (txt, color) in enumerate(lines):
        if idx == 0 and box_first:
            draw.rectangle([40, y - 10, 420, y + 55], outline=color, width=5)
            draw.text((65, y), txt, fill=color, font=font)
            y += 95
        else:
            draw.text((50, y), txt, fill=color, font=font)
            y += 65
    buf = io.BytesIO()
    img.save(buf, format="PDF", resolution=200.0)
    return buf.getvalue()


def test_all_24_bmnn_rules_valid_and_seed_idempotent(tmp_path: Path):
    assert len(DEFAULT_BMNN_RULES) == 24
    for r in DEFAULT_BMNN_RULES:
        if r["match_type"] == "regex":
            ok, err = validate_regex(r["pattern"])
            assert ok, f"Invalid regex in {r['rule_code']}: {err}"

    db = Database(tmp_path / "scanner.db")
    db.init()
    s1 = seed_bmnn_rule_pack(db)
    assert s1["keywords_inserted"] == 24
    assert s1["keywords_updated"] == 0
    ids_before = {k["rule_code"]: k["id"] for k in db.list_keywords()}

    s2 = seed_bmnn_rule_pack(db)
    assert s2["keywords_inserted"] == 0
    assert s2["keywords_updated"] == 24
    ids_after = {k["rule_code"]: k["id"] for k in db.list_keywords()}
    assert ids_before == ids_after


@pytest.mark.parametrize(
    ("expected_code", "sample"),
    [
        ("BM-12", "BẢN IN VĂN BẢN ĐIỆN TỬ BÍ MẬT NHÀ NƯỚC — Thời hạn bảo vệ bí mật nhà nước: 10 năm"),
        ("BM-12", "BẢN SAO BÍ MẬT NHÀ NƯỚC | Bản số: 03 | TÀI LIỆU THU HỒI"),
        ("BM-13", "(KHÔNG PHỔ BIẾN TRÊN CÁC PHƯƠNG TIỆN THÔNG TIN ĐẠI CHÚNG)"),
        ("BM-13", "Công văn này không đăng tải trên mạng Internet và cổng thông tin điện tử."),
        ("BM-14", "Số: 45/CV-M ngày 12/04/2026 về việc triển khai nhiệm vụ"),
        ("BM-14", "Điện mật số 09/ĐM gửi Ban Thường vụ"),
        ("BM-15", "Báo cáo đánh giá dư luận xã hội chưa công khai về vụ án nhạy cảm"),
        ("BM-15", "Công văn xin ý kiến xử lý thông tin xuyên tạc lãnh đạo Đảng và Nhà nước"),
        ("BM-16", "Kết luận thẩm tra xác minh vấn đề chính trị hiện nay và bảo vệ chính trị nội bộ"),
        ("BM-17", "Thông báo giải quyết đơn tố cáo của ông Nguyễn Văn A, người tố cáo họ và tên Nguyễn Văn A, địa chỉ số 12 đường Lê Lợi"),
        ("BM-18", "Kế hoạch kiểm tra khi có dấu hiệu vi phạm chưa công khai của Tổ kiểm tra"),
        ("BM-18", "Hồ sơ áp dụng biện pháp điều tra tố tụng đặc biệt và chi mua tin của Ban chuyên án"),
        ("BM-19", "Phương án tác chiến khu vực phòng thủ và xử lý điểm nóng an ninh trên địa bàn"),
        ("BM-20", "Hồ sơ bản vẽ hoàn công sơ đồ hệ thống giám sát an ninh trụ sở Tỉnh ủy và kho bạc nhà nước"),
        ("BM-21", "Báo cáo dự toán ngân sách quốc phòng và số liệu hàng dự trữ quốc gia năm 2027"),
        ("BM-21", "Chiến lược giải quyết vụ việc tranh chấp đầu tư quốc tế theo Nghị quyết Quốc hội"),
        ("BM-22", "Bản đồ tọa độ địa hình nguyên thủy vị trí đất quốc phòng và trữ lượng khoáng sản đất hiếm"),
        ("BM-23", "Kế hoạch vận chuyển đề thi chính thức và đề thi dự bị kỳ thi tốt nghiệp THPT chưa công khai"),
        ("BM-24", "Báo cáo xây dựng lực lượng cốt cán và tranh thủ người có uy tín trong tôn giáo, dân tộc thiểu số"),
        ("BM-24", "Báo cáo số ca mắc dịch bệnh nguy hiểm mới chưa công bố tại địa phương"),
    ],
)
def test_33_list_rule_pack_positive_detections(tmp_path: Path, expected_code: str, sample: str):
    kw, ex = _load_seeded_rules(tmp_path)
    hits = match_document(sample, "pdf", kw, ex)
    hit_codes = {h.rule_code for h in hits}
    assert expected_code in hit_codes, f"Expected {expected_code} in {hit_codes} for: {sample}"


def test_33_list_rule_pack_rejects_civilian_false_positives(tmp_path: Path):
    kw, ex = _load_seeded_rules(tmp_path)
    benign_samples = [
        "Văn bản số 125/CV-UBND thông báo cắt điện giờ cao điểm nắng nóng mùa hè.",
        "Huyện tổ chức hội nghị tuyên truyền công tác bảo vệ bí mật nhà nước và phổ biến danh mục bí mật nhà nước.",
        "Đội bóng đá xã áp dụng lối chơi phòng thủ phản công đẹp mắt trong giải mùa cao điểm du lịch.",
        "Cuộc thi viết chính luận bảo vệ nền tảng tư tưởng của Đảng do Ban Chỉ đạo 35 phát động rộng rãi.",
        "Chương trình văn nghệ: PHONG THƯ QUÊ NHÀ và kế hoạch dự phòng thương tích cộng đồng.",
        "Kỳ họp HĐND công bố kết luận giải quyết thủ tục hành chính công khai minh bạch.",
        "VĂN BẢN SỐ: 1158/UBND-VHXH và Giấy phép xuất bản số: 28/GP-TTĐT của Sở VH-TT&DL.",
        "Thủ tục giải quyết tố cáo: xác minh thông tin về người tố cáo và điều kiện thụ lý tố cáo theo địa chỉ nơi cư trú.",
    ]
    for sample in benign_samples:
        hits = match_document(sample, "html", kw, ex)
        assert hits == [], f"Unexpected false positive {[(h.rule_code, h.snippet) for h in hits]} for: {sample}"


def test_tier4_public_context_downgrade_preserves_critical_leaks(tmp_path: Path):
    kw, ex = _load_seeded_rules(tmp_path)

    # 1. BMNN legal training page quoting stamp names -> downgraded from high to medium (NOT silently dropped)
    training_page = (
        "Sở Tư pháp tổ chức Hội nghị tập huấn Luật Bảo vệ bí mật nhà nước năm 2025. "
        "Cán bộ cần nhận biết các mẫu dấu: [TỐI MẬT], BẢN SAO BÍ MẬT NHÀ NƯỚC, TÀI LIỆU THU HỒI."
    )
    assert detect_public_context(training_page, "html") == "bmnn_training"
    hits = {h.rule_code: h for h in match_document(training_page, "html", kw, ex)}
    assert hits["BM-02"].severity == "medium"
    assert hits["BM-12"].severity == "medium"
    assert "[Tuyên truyền/Tập huấn BMNN]" in hits["BM-12"].snippet

    # 2. Public draft consultation page -> contextual combo downgraded, BUT explicit stamp/dispatch code stays HIGH
    consult_page = (
        "Chuyên mục lấy ý kiến góp ý dự thảo văn bản quy phạm pháp luật. "
        "Dự thảo kế hoạch diễn tập phòng thủ dân sự toàn dân. Số: 08/CV-M."
    )
    assert detect_public_context(consult_page, "html") == "public_consultation"
    c_hits = {h.rule_code: h for h in match_document(consult_page, "html", kw, ex)}
    assert c_hits["BM-11"].severity == "medium"  # downgraded on consultation page
    assert c_hits["BM-14"].severity == "high"  # real secret dispatch number stays HIGH!

    # 3. Public regulation explaining cryptographic handling of Mật/Tối mật/Tuyệt mật -> downgraded to medium
    reg_doc = 'Quy định gửi, nhận văn bản điện tử: văn bản có độ "Tối mật" và "Tuyệt mật" phải do cơ yếu thực hiện.'
    assert detect_public_context(reg_doc, "pdf") == "bmnn_training"
    r_hits = {h.rule_code: h for h in match_document(reg_doc, "pdf", kw, ex)}
    assert r_hits["BM-01"].severity == "medium"
    assert r_hits["BM-02"].severity == "medium"

    # 4. Routine Party closing line 'phổ biến đến chi bộ' does NOT fire BM-13 high
    party_doc = "Chỉ thị số 10-CT/TW của Ban Bí thư. Chỉ thị này phổ biến đến chi bộ."
    assert "BM-13" not in {h.rule_code for h in match_document(party_doc, "pdf", kw, ex)}


@pytest.mark.skipif(not is_ocr_available(require_vie=True), reason="Tesseract vie + pdftoppm not installed")
def test_tesseract_ocr_reads_red_stamp_and_mixed_pdf(tmp_path: Path):
    kw, ex = _load_seeded_rules(tmp_path)
    scanned = _make_scanned_pdf(
        [
            ("TỐI MẬT", (220, 20, 20)),
            ("Số: 18/CV-M", (0, 0, 0)),
            ("BẢN IN VĂN BẢN ĐIỆN TỬ BÍ MẬT NHÀ NƯỚC", (210, 25, 25)),
            ("KHÔNG PHỔ BIẾN TRÊN CÁC PHƯƠNG TIỆN THÔNG TIN ĐẠI CHÚNG", (0, 0, 0)),
        ],
        box_first=True,
    )
    provider = TesseractOcrProvider(lang="vie", dpi=200, max_pages=3)
    doc = extract_content(scanned, "pdf", ocr_provider=provider)[0]
    assert doc.needs_ocr is False
    assert doc.warning is None
    hits = {h.rule_code for h in match_document(doc.text, "pdf", kw, ex)}
    assert {"BM-02", "BM-12", "BM-13", "BM-14"}.issubset(hits), f"OCR text was:\n{doc.text}\nHits: {hits}"

    # Mixed PDF: Page 1 is scanned red-stamp cover, Page 2 is native readable PDF text
    native_stream = b"BT /F1 12 Tf 20 100 Td (Readable native page 2 with sufficient length for pypdf extraction.) Tj ET"
    native_objs = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 400 200] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >> endobj\n",
        b"4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
        f"5 0 obj << /Length {len(native_stream)} >> stream\n".encode("ascii") + native_stream + b"\nendstream endobj\n",
    ]
    nbuf = io.BytesIO()
    nbuf.write(b"%PDF-1.4\n")
    offs = [0]
    for o in native_objs:
        offs.append(nbuf.tell())
        nbuf.write(o)
    xp = nbuf.tell()
    nbuf.write(f"xref\n0 {len(offs)}\n0000000000 65535 f \n".encode("ascii"))
    for o in offs[1:]:
        nbuf.write(f"{o:010d} 00000 n \n".encode("ascii"))
    nbuf.write(f"trailer << /Size {len(offs)} /Root 1 0 R >>\nstartxref\n{xp}\n%%EOF\n".encode("ascii"))

    writer = PdfWriter()
    writer.add_page(PdfReader(io.BytesIO(scanned)).pages[0])
    writer.add_page(PdfReader(io.BytesIO(nbuf.getvalue())).pages[0])
    mixed_buf = io.BytesIO()
    writer.write(mixed_buf)

    mixed_doc = extract_content(mixed_buf.getvalue(), "pdf", ocr_provider=provider)[0]
    assert mixed_doc.needs_ocr is False
    assert "Readable native page 2" in mixed_doc.text
    mixed_hits = {h.rule_code for h in match_document(mixed_doc.text, "pdf", kw, ex)}
    assert "BM-02" in mixed_hits and "BM-14" in mixed_hits


@pytest.mark.skipif(not is_ocr_available(require_vie=True), reason="Tesseract vie + pdftoppm not installed")
def test_runner_ocr_backlog_clears_needs_ocr_and_records_findings(tmp_path: Path):
    scanned_pdf = _make_scanned_pdf(
        [
            ("TỐI MẬT", (220, 20, 20)),
            ("Số: 22/KH-M", (0, 0, 0)),
            ("Lưu hành nội bộ — Kế hoạch tác chiến phòng thủ", (0, 0, 0)),
        ],
        box_first=True,
    )

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/":
                body = b'<html><body><a href="/van-ban-scan.pdf">Tai lieu scan</a></body></html>'
                ct = "text/html; charset=utf-8"
            elif self.path == "/van-ban-scan.pdf":
                body = scanned_pdf
                ct = "application/pdf"
            else:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", ct)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            return

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        db = Database(tmp_path / "scanner.db")
        db.init()
        seed_bmnn_rule_pack(db)
        db.upsert_portal({"name": "Cong Scan", "base_url": f"http://127.0.0.1:{port}", "rate_limit_sec": 0.0})

        # Pass 1: OCR disabled -> flagged as needs_ocr, 0 findings
        runner = ScanRunner(db, tmp_path / "reports", tmp_path / ".scan.lock")
        r1 = runner.run_scan(mode="incremental", notify=False)
        assert db.get_scan_run(r1)["needs_ocr_count"] == 1
        assert len(db.list_unparsed_items(status="new", reason="needs_ocr")) == 1
        assert db.list_findings() == []

        # Pass 2: Run ocr_pending_pdfs -> OCR extracts red stamp + content, clears needs_ocr, records findings!
        res = runner.ocr_pending_pdfs(triggered_by="test")
        assert res["processed"] == 1
        assert res["ocr_succeeded"] == 1
        assert res["findings_new"] >= 2
        assert db.list_unparsed_items(status="new", reason="needs_ocr") == []
        checked = db.list_unparsed_items(status="checked", reason="needs_ocr")
        assert len(checked) == 1
        found_codes = {f["rule_code"] for f in db.list_findings()}
        assert {"BM-02", "BM-05", "BM-14"}.issubset(found_codes)
    finally:
        srv.shutdown()
        srv.server_close()


def test_cli_seed_bmnn_rules_command(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("BMNN_BASE_DIR", str(tmp_path))
    assert main(["seed-bmnn-rules"]) == 0
    db = Database(tmp_path / "data" / "scanner.db")
    assert len(db.list_keywords()) == 24
    assert (tmp_path / "templates" / "keywords_example.xlsx").is_file()


@pytest.mark.skipif(not is_ocr_available(require_vie=True), reason="Tesseract vie + pdftoppm not installed")
def test_multipage_ocr_captures_first_and_last_page(tmp_path: Path):
    kw, ex = _load_seeded_rules(tmp_path)
    p1 = _make_scanned_pdf([("BÁO CÁO TỔNG HỢP TÌNH HÌNH ĐỊA PHƯƠNG", (0, 0, 0))])
    p2 = _make_scanned_pdf([("Nội dung trang hai hoàn toàn bình thường.", (0, 0, 0))])
    p3 = _make_scanned_pdf([("Nội dung trang ba hoàn toàn bình thường.", (0, 0, 0))])
    p4 = _make_scanned_pdf([("(Lưu hành nội bộ, không phổ biến trên các phương tiện thông tin đại chúng)", (0, 0, 0))])
    w = PdfWriter()
    for pbytes in (p1, p2, p3, p4):
        w.add_page(PdfReader(io.BytesIO(pbytes)).pages[0])
    buf = io.BytesIO()
    w.write(buf)

    # Even with max_pages=3 on a 4-page PDF, provider must read pages [1, 2, 4] and catch page 4!
    prov = TesseractOcrProvider(lang="vie", dpi=200, max_pages=3)
    doc = extract_content(buf.getvalue(), "pdf", ocr_provider=prov)[0]
    assert doc.needs_ocr is False
    hits = {h.rule_code for h in match_document(doc.text, "pdf", kw, ex)}
    assert {"BM-05", "BM-13"}.issubset(hits), f"Expected page-4 catch in OCR text:\n{doc.text}"

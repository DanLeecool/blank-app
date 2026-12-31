import io
import zipfile
from unittest.mock import patch

import docx
import openpyxl
from pypdf import PdfWriter

from bmnn_scanner.extractors import detect_kind, extract_content, parse_html
from bmnn_scanner.extractors.base import OcrProvider


def _make_blank_pdf() -> bytes:
    writer = PdfWriter()
    writer.add_blank_page(width=200, height=200)
    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue()


def _make_text_pdf(text: str) -> bytes:
    # Minimal valid single-page PDF with Helvetica text stream
    safe = text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    stream = f"BT /F1 12 Tf 20 100 Td ({safe}) Tj ET".encode("latin-1")
    objects = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 300 200] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >> endobj\n",
        b"4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
        f"5 0 obj << /Length {len(stream)} >> stream\n".encode("ascii") + stream + b"\nendstream endobj\n",
    ]
    out = io.BytesIO()
    out.write(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(out.tell())
        out.write(obj)
    xref_pos = out.tell()
    out.write(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    out.write(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        out.write(f"{off:010d} 00000 n \n".encode("ascii"))
    out.write(
        f"trailer << /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return out.getvalue()


def _make_docx() -> bytes:
    d = docx.Document()
    d.sections[0].header.paragraphs[0].text = "HEADER: MẬT"
    d.sections[0].footer.paragraphs[0].text = "FOOTER: NOI BO"
    d.add_paragraph("BODY: Noi dung van ban")
    tbl = d.add_table(rows=1, cols=1)
    tbl.cell(0, 0).text = "TABLE: TOI MAT"
    buf = io.BytesIO()
    d.save(buf)
    return buf.getvalue()


def _make_xlsx() -> bytes:
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "MAT_SHEET"
    ws["A1"] = "Du lieu cong van"
    ws["B2"] = "TUYET MAT"
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def test_parse_html_utf8_and_links_and_spa():
    html = """
    <html><head><title>Trang chủ</title><script>var secret='ignore';</script></head>
    <body>
      <h1>Thông báo mới</h1>
      <p>Nội dung văn bản công khai.</p>
      <a href="/news/bai-1">Bai 1</a>
      <a href="/files/cv.pdf">Tai ve</a>
      <iframe src="/viewer/embed.docx"></iframe>
      <embed src="/assets/doc.xls">
      <object data="/assets/pack.zip"></object>
    </body></html>
    """.encode("utf-8")
    parsed = parse_html(html, "https://example.gov.vn/", "text/html; charset=utf-8")
    assert parsed.doc.title == "Trang chủ"
    assert "Thông báo mới" in parsed.doc.text
    assert "ignore" not in parsed.doc.text
    assert "https://example.gov.vn/news/bai-1" in parsed.page_links
    assert "https://example.gov.vn/files/cv.pdf" in parsed.asset_links
    assert "https://example.gov.vn/viewer/embed.docx" in parsed.asset_links
    assert "https://example.gov.vn/assets/doc.xls" in parsed.asset_links
    assert "https://example.gov.vn/assets/pack.zip" in parsed.asset_links
    assert parsed.doc.warning is None

    # windows-1258 decoding fallback
    raw_1258 = '<html><head><meta charset="windows-1258"><title>Thong bao</title></head><body>'.encode("ascii")
    raw_1258 += "B\u00e1o c\u00e1o m\u00f3i".encode("cp1258") + b"</body></html>"
    parsed_1258 = parse_html(raw_1258, "https://example.gov.vn/", "text/html")
    assert "B" in parsed_1258.doc.text and parsed_1258.doc.warning is None

    # SPA warning
    spa = b'<html><body><div id="root"></div><script src="/bundle.js"></script></body></html>'
    spa_parsed = parse_html(spa, "https://example.gov.vn/spa", "text/html")
    assert spa_parsed.doc.warning == "js_warning"


def test_pdf_text_blank_and_corrupt():
    text_pdf = _make_text_pdf("Official public document with enough readable words for the PDF parser threshold check.")
    docs = extract_content(text_pdf, "pdf")
    assert len(docs) == 1
    assert docs[0].needs_ocr is False
    assert "Official public document" in docs[0].text

    class FakeOcr(OcrProvider):
        def extract(self, data: bytes, mime_type: str = "application/pdf") -> str:
            return "OCR TEXT"

    blank = _make_blank_pdf()
    docs_blank = extract_content(blank, "pdf")
    assert docs_blank[0].needs_ocr is True
    assert docs_blank[0].warning == "needs_ocr"

    docs_ocr = extract_content(blank, "pdf", ocr_provider=FakeOcr())
    assert docs_ocr[0].text == "OCR TEXT"
    assert docs_ocr[0].needs_ocr is False

    corrupt = extract_content(b"%PDF-1.4 broken binary garbage", "pdf")
    assert corrupt[0].warning == "parse_error"


def test_docx_and_xlsx_and_corrupt_xls():
    docs = extract_content(_make_docx(), "docx")
    assert len(docs) == 1
    text = docs[0].text
    assert "HEADER: MẬT" in text
    assert "FOOTER: NOI BO" in text
    assert "BODY: Noi dung van ban" in text
    assert "TABLE: TOI MAT" in text

    xdocs = extract_content(_make_xlsx(), "xlsx")
    assert len(xdocs) == 1
    assert "MAT_SHEET" in xdocs[0].text
    assert "TUYET MAT" in xdocs[0].text

    bad_xls = extract_content(b"\xd0\xcf\x11\xe0bad", "xls")
    assert bad_xls[0].warning == "parse_error"


def test_doc_missing_converter_and_temp_cleanup():
    with patch("shutil.which", return_value=None):
        docs = extract_content(b"\xd0\xcf\x11\xe0docbytes", "doc")
    assert docs[0].warning == "unsupported_no_converter"

    created_dirs = []

    def fake_run(cmd, **kwargs):
        from pathlib import Path

        out_dir = Path(cmd[cmd.index("--outdir") + 1])
        created_dirs.append(out_dir)
        (out_dir / "input.docx").write_bytes(_make_docx())

        class R:
            returncode = 0
            stderr = ""

        return R()

    with patch("shutil.which", side_effect=lambda name: "/usr/bin/soffice" if name == "soffice" else None):
        with patch("subprocess.run", side_effect=fake_run):
            docs_ok = extract_content(b"\xd0\xcf\x11\xe0docbytes", "doc")
    assert docs_ok[0].source_type == "doc"
    assert "HEADER: MẬT" in docs_ok[0].text
    assert created_dirs and not created_dirs[0].exists()


def test_zip_safe_extraction_and_attacks():
    # Valid ZIP with DOCX + Zip Slip + nested ZIP
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("sub/congvan.docx", _make_docx())
        zf.writestr("../../evil.docx", _make_docx())
        zf.writestr("/etc/passwd.txt", b"root")
        zf.writestr("nested.zip", b"PK\x03\x04dummy")
    docs = extract_content(buf.getvalue(), "zip")
    valid = [d for d in docs if d.source_type == "zip:docx"]
    assert len(valid) == 1
    assert "HEADER: MẬT" in valid[0].text
    assert not any("evil" in d.sub_path or "passwd" in d.sub_path for d in docs)

    # Zip bomb where declared file_size is small / spoofed or actual bytes exceed cap
    bomb_buf = io.BytesIO()
    with zipfile.ZipFile(bomb_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("huge.txt", b"A" * (2 * 1024 * 1024))
    bomb_docs = extract_content(bomb_buf.getvalue(), "zip", max_zip_uncompressed_mb=1)
    assert any(d.warning == "archive_limit_exceeded" for d in bomb_docs)

    # Too many files
    many_buf = io.BytesIO()
    with zipfile.ZipFile(many_buf, "w") as zf:
        for i in range(5):
            zf.writestr(f"f{i}.txt", b"hi")
    many_docs = extract_content(many_buf.getvalue(), "zip", max_zip_files=3)
    assert any(d.warning == "archive_limit_exceeded" for d in many_docs)

    # Encrypted flag simulation
    enc_buf = io.BytesIO()
    with zipfile.ZipFile(enc_buf, "w") as zf:
        zf.writestr("secret.txt", b"hello")
    raw = bytearray(enc_buf.getvalue())
    # Set general purpose bit 0 (encrypted) in local header (offset 6) and central dir
    raw[6] |= 1
    cd_idx = raw.find(b"PK\x01\x02")
    raw[cd_idx + 8] |= 1
    enc_docs = extract_content(bytes(raw), "zip")
    assert any(d.warning == "archive_encrypted" for d in enc_docs)

    # RAR unsupported
    rar_docs = extract_content(b"Rar!\x1a\x07\x00", "rar")
    assert rar_docs[0].warning == "unsupported_archive"


def test_detect_kind_magic_and_headers():
    assert detect_kind(b"%PDF-1.4...", "", "https://x.gov.vn/download?id=1", "") == "pdf"
    assert detect_kind(_make_docx(), "", "https://x.gov.vn/download?id=2", "") == "docx"
    assert detect_kind(_make_xlsx(), "", "https://x.gov.vn/download?id=3", "") == "xlsx"
    assert detect_kind(b"Rar!\x1a\x07\x00", "", "https://x.gov.vn/download?id=4", "") == "rar"
    assert (
        detect_kind(
            b"unknown",
            "application/octet-stream",
            "https://x.gov.vn/dl",
            'attachment; filename="congvan.pdf"',
        )
        == "pdf"
    )
    assert detect_kind(b"<html></html>", "text/html", "https://x.gov.vn/", "") == "html"

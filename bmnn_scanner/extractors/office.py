"""Office document extractors: DOCX (with headers/footers/tables), DOC adapter, XLSX, XLS."""

from __future__ import annotations

import io
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import docx
import openpyxl
import xlrd

from bmnn_scanner.extractors.base import ExtractedDocument

_MAX_SHEET_ROWS = 50_000
_MAX_SHEET_COLS = 200


def _collect_table_lines(table) -> list[str]:
    out: list[str] = []
    for row in table.rows:
        cells: list[str] = []
        nested_lines: list[str] = []
        for cell in row.cells:
            txt = cell.text.strip()
            if txt:
                cells.append(txt)
            for nested in cell.tables:
                nested_lines.extend(_collect_table_lines(nested))
        if cells:
            out.append(" | ".join(cells))
        out.extend(nested_lines)
    return out


def extract_docx(content: bytes, source_type: str = "docx", sub_path: str = "") -> ExtractedDocument:
    """Extract all section headers/footers (incl. first/even pages), paragraphs, and nested tables."""
    try:
        document = docx.Document(io.BytesIO(content))
        parts: list[str] = []
        props = document.core_properties
        for val in (props.title, props.subject, props.keywords, props.comments):
            if val and str(val).strip():
                parts.append(str(val).strip())
        seen_hf_ids: set[int] = set()
        for section in document.sections:
            hf_candidates = [
                section.header,
                section.footer,
                section.first_page_header,
                section.first_page_footer,
                section.even_page_header,
                section.even_page_footer,
            ]
            for hf in hf_candidates:
                if hf is None or hf.is_linked_to_previous:
                    continue
                hf_key = id(hf._element)
                if hf_key in seen_hf_ids:
                    continue
                seen_hf_ids.add(hf_key)
                for p in hf.paragraphs:
                    if p.text.strip():
                        parts.append(p.text.strip())
                for tbl in hf.tables:
                    parts.extend(_collect_table_lines(tbl))
                for tb_el in hf._element.findall(".//{http://schemas.openxmlformats.org/wordprocessingml/2006/main}txbxContent"):
                    for txt_node in tb_el.findall(".//{http://schemas.openxmlformats.org/wordprocessingml/2006/main}t"):
                        if txt_node.text and txt_node.text.strip():
                            parts.append(txt_node.text.strip())
        for p in document.paragraphs:
            if p.text.strip():
                parts.append(p.text.strip())
        for tbl in document.tables:
            parts.extend(_collect_table_lines(tbl))
        # Floating Word text boxes / drawing shapes often hold "MẬT"/"TỐI MẬT" stamps.
        w_ns = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
        for tb_el in document.element.body.findall(f".//{w_ns}txbxContent"):
            for p_el in tb_el.findall(f".//{w_ns}p"):
                line = "".join(t.text or "" for t in p_el.findall(f".//{w_ns}t")).strip()
                if line:
                    parts.append(line)
        return ExtractedDocument(
            text="\n".join(parts),
            title="",
            source_type=source_type,
            sub_path=sub_path,
        )
    except Exception as exc:
        return ExtractedDocument(
            text="",
            title="",
            source_type=source_type,
            sub_path=sub_path,
            warning="parse_error",
            detail=f"DOCX read error: {exc}",
        )


def find_doc_converter() -> tuple[str | None, str | None]:
    """Locate LibreOffice (soffice) or antiword binaries across Linux/macOS/Windows."""
    soffice = shutil.which("soffice") or shutil.which("libreoffice")
    if not soffice and os.name == "nt":
        for cand in (
            r"C:\Program Files\LibreOffice\program\soffice.exe",
            r"C:\Program Files (x86)\LibreOffice\program\soffice.exe",
        ):
            if Path(cand).is_file():
                soffice = cand
                break
    antiword = shutil.which("antiword") if os.name != "nt" else None
    return soffice, antiword


def extract_doc(content: bytes, source_type: str = "doc", sub_path: str = "") -> ExtractedDocument:
    """Convert legacy .doc via LibreOffice headless or antiword inside a self-cleaning temp dir."""
    soffice, antiword = find_doc_converter()
    if not soffice and not antiword:
        return ExtractedDocument(
            text="",
            title="",
            source_type=source_type,
            sub_path=sub_path,
            warning="unsupported_no_converter",
            detail="Install LibreOffice (soffice) or antiword to parse legacy .doc files",
        )

    tmpdir = tempfile.TemporaryDirectory(prefix="bmnn_doc_")
    try:
        tmp_path = Path(tmpdir.name)
        in_file = tmp_path / "input.doc"
        in_file.write_bytes(content)

        if soffice:
            lo_profile = tmp_path / "lo_profile"
            lo_profile.mkdir(exist_ok=True)
            proc = subprocess.run(
                [
                    soffice,
                    "--headless",
                    f"-env:UserInstallation={lo_profile.as_uri()}",
                    "--convert-to",
                    "docx",
                    "--outdir",
                    str(tmp_path),
                    str(in_file),
                ],
                capture_output=True,
                text=True,
                timeout=60,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0,
            )
            out_file = tmp_path / "input.docx"
            if proc.returncode == 0 and out_file.is_file():
                doc = extract_docx(out_file.read_bytes(), source_type=source_type, sub_path=sub_path)
                return doc
            if not antiword:
                return ExtractedDocument(
                    text="",
                    title="",
                    source_type=source_type,
                    sub_path=sub_path,
                    warning="parse_error",
                    detail=f"soffice conversion failed: {proc.stderr.strip() or proc.returncode}",
                )

        if antiword:
            proc = subprocess.run(
                [antiword, str(in_file)],
                capture_output=True,
                timeout=60,
            )
            if proc.returncode == 0:
                return ExtractedDocument(
                    text=proc.stdout.decode("utf-8", errors="replace"),
                    title="",
                    source_type=source_type,
                    sub_path=sub_path,
                )
            return ExtractedDocument(
                text="",
                title="",
                source_type=source_type,
                sub_path=sub_path,
                warning="parse_error",
                detail=f"antiword failed: {proc.returncode}",
            )
    except Exception as exc:
        return ExtractedDocument(
            text="",
            title="",
            source_type=source_type,
            sub_path=sub_path,
            warning="parse_error",
            detail=f"DOC conversion error: {exc}",
        )
    finally:
        tmpdir.cleanup()

    return ExtractedDocument(text="", title="", source_type=source_type, sub_path=sub_path)


def extract_xlsx(content: bytes, source_type: str = "xlsx", sub_path: str = "") -> ExtractedDocument:
    """Extract sheet names and cell values from XLSX using streaming read_only mode."""
    wb = None
    try:
        wb = openpyxl.load_workbook(io.BytesIO(content), read_only=True, data_only=True)
        lines: list[str] = []
        for sheet_name in wb.sheetnames:
            lines.append(sheet_name)
            ws = wb[sheet_name]
            for r_idx, row in enumerate(ws.iter_rows(values_only=True)):
                if r_idx >= _MAX_SHEET_ROWS:
                    break
                cells = [str(c).strip() for c in row[:_MAX_SHEET_COLS] if c is not None and str(c).strip()]
                if cells:
                    lines.append(" | ".join(cells))
        return ExtractedDocument(
            text="\n".join(lines),
            title="",
            source_type=source_type,
            sub_path=sub_path,
        )
    except Exception as exc:
        return ExtractedDocument(
            text="",
            title="",
            source_type=source_type,
            sub_path=sub_path,
            warning="parse_error",
            detail=f"XLSX read error: {exc}",
        )
    finally:
        if wb is not None:
            wb.close()


def extract_xls(content: bytes, source_type: str = "xls", sub_path: str = "") -> ExtractedDocument:
    """Extract sheet names and cell values from legacy XLS bytes."""
    try:
        book = xlrd.open_workbook(file_contents=content)
        lines: list[str] = []
        for sheet in book.sheets():
            lines.append(sheet.name)
            max_r = min(sheet.nrows, _MAX_SHEET_ROWS)
            max_c = min(sheet.ncols, _MAX_SHEET_COLS)
            for r in range(max_r):
                cells = []
                for c in range(max_c):
                    val = sheet.cell_value(r, c)
                    s = str(val).strip()
                    if s:
                        cells.append(s)
                if cells:
                    lines.append(" | ".join(cells))
        return ExtractedDocument(
            text="\n".join(lines),
            title="",
            source_type=source_type,
            sub_path=sub_path,
        )
    except Exception as exc:
        return ExtractedDocument(
            text="",
            title="",
            source_type=source_type,
            sub_path=sub_path,
            warning="parse_error",
            detail=f"XLS read error: {exc}",
        )

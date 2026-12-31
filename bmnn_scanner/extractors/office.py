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
        cells = [cell.text.strip() for cell in row.cells if cell.text.strip()]
        if cells:
            out.append(" | ".join(cells))
    return out


def extract_docx(content: bytes, source_type: str = "docx", sub_path: str = "") -> ExtractedDocument:
    """Extract headers, footers, body paragraphs, and tables from DOCX bytes."""
    try:
        document = docx.Document(io.BytesIO(content))
        parts: list[str] = []
        for section in document.sections:
            for hf in (section.header, section.footer):
                for p in hf.paragraphs:
                    if p.text.strip():
                        parts.append(p.text.strip())
                for tbl in hf.tables:
                    parts.extend(_collect_table_lines(tbl))
        for p in document.paragraphs:
            if p.text.strip():
                parts.append(p.text.strip())
        for tbl in document.tables:
            parts.extend(_collect_table_lines(tbl))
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


def extract_doc(content: bytes, source_type: str = "doc", sub_path: str = "") -> ExtractedDocument:
    """Convert legacy .doc via LibreOffice headless or antiword inside a self-cleaning temp dir."""
    soffice = shutil.which("soffice") or shutil.which("libreoffice")
    antiword = shutil.which("antiword") if os.name != "nt" else None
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
            proc = subprocess.run(
                [soffice, "--headless", "--convert-to", "docx", "--outdir", str(tmp_path), str(in_file)],
                capture_output=True,
                text=True,
                timeout=60,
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

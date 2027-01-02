"""Content type router and extraction entrypoints."""

from __future__ import annotations

import io
import re
import zipfile
from urllib.parse import urlsplit

from bmnn_scanner.extractors.archive import extract_zip
from bmnn_scanner.extractors.base import ExtractedDocument, HtmlParseResult, OcrProvider
from bmnn_scanner.extractors.html import parse_html
from bmnn_scanner.extractors.ocr import NullOcrProvider
from bmnn_scanner.extractors.office import extract_doc, extract_docx, extract_xls, extract_xlsx
from bmnn_scanner.extractors.pdf import extract_pdf

_CD_FILENAME_RE = re.compile(r"filename\*?=(?:UTF-8'')?\"?([^\";]+)\"?", re.IGNORECASE)
_EXT_TO_KIND = {
    ".html": "html",
    ".htm": "html",
    ".pdf": "pdf",
    ".docx": "docx",
    ".doc": "doc",
    ".xlsx": "xlsx",
    ".xls": "xls",
    ".zip": "zip",
    ".rar": "rar",
    ".txt": "txt",
}


def _classify_ooxml(content: bytes) -> str:
    try:
        with zipfile.ZipFile(io.BytesIO(content)) as zf:
            names = set(zf.namelist())
            if any(n.startswith("word/") for n in names):
                return "docx"
            if any(n.startswith("xl/") for n in names):
                return "xlsx"
    except zipfile.BadZipFile:
        pass
    return "zip"


def _ext_from_name(name: str) -> str:
    lower = name.lower().strip()
    for ext, kind in _EXT_TO_KIND.items():
        if lower.endswith(ext):
            return kind
    return ""


def detect_kind(
    content: bytes,
    content_type: str = "",
    url: str = "",
    content_disposition: str = "",
) -> str:
    """Identify payload type using magic bytes first, then headers and URL extension."""
    head = content[:16]
    if head.startswith(b"%PDF-"):
        return "pdf"
    if head.startswith(b"Rar!"):
        return "rar"
    if head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06"):
        return _classify_ooxml(content)
    if head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        cd_kind = _ext_from_disposition(content_disposition)
        url_kind = _ext_from_name(urlsplit(url).path)
        if cd_kind in {"doc", "xls"}:
            return cd_kind
        if url_kind in {"doc", "xls"}:
            return url_kind
        if "excel" in (content_type or "").lower():
            return "xls"
        return "doc"

    ct = (content_type or "").lower()
    if "html" in ct:
        return "html"
    lead = content[:256].lstrip().lower()
    if lead.startswith((b"<!doctype html", b"<html")):
        return "html"

    cd_kind = _ext_from_disposition(content_disposition)
    if cd_kind:
        return cd_kind

    url_kind = _ext_from_name(urlsplit(url).path)
    if url_kind:
        return url_kind

    if "pdf" in ct:
        return "pdf"
    if "wordprocessingml" in ct:
        return "docx"
    if "spreadsheetml" in ct:
        return "xlsx"
    if "msword" in ct:
        return "doc"
    if "ms-excel" in ct:
        return "xls"
    if "zip" in ct:
        return "zip"
    if "rar" in ct:
        return "rar"
    if "text/plain" in ct:
        return "txt"
    return "unknown"


def _ext_from_disposition(cd: str) -> str:
    if not cd:
        return ""
    m = _CD_FILENAME_RE.search(cd)
    if not m:
        return ""
    return _ext_from_name(m.group(1))


def extract_content(
    content: bytes,
    kind: str,
    max_zip_uncompressed_mb: int = 50,
    max_zip_files: int = 30,
    ocr_provider: OcrProvider | None = None,
    _in_zip: bool = False,
) -> list[ExtractedDocument]:
    """Dispatch bytes to the matching extractor returning one or more ExtractedDocument objects."""
    k = (kind or "").lower()
    if k == "html":
        return [parse_html(content, "http://localhost/").doc]
    if k == "pdf":
        return [extract_pdf(content, ocr_provider=ocr_provider)]
    if k == "docx":
        return [extract_docx(content)]
    if k == "doc":
        return [extract_doc(content)]
    if k == "xlsx":
        return [extract_xlsx(content)]
    if k == "xls":
        return [extract_xls(content)]
    if k == "txt":
        return [ExtractedDocument(text=content.decode("utf-8", errors="replace"), title="", source_type="txt")]
    if k == "rar":
        return [
            ExtractedDocument(
                text="",
                title="",
                source_type="rar",
                warning="unsupported_archive",
                detail="RAR archives are not extracted in v1; review manually",
            )
        ]
    if k == "zip":
        if _in_zip:
            return []
        return extract_zip(
            content,
            dispatch_fn=extract_content,
            max_zip_uncompressed_mb=max_zip_uncompressed_mb,
            max_zip_files=max_zip_files,
            ocr_provider=ocr_provider,
        )
    return []


from bmnn_scanner.extractors.chrome_render import find_chrome_binary, render_dom_with_chrome
from bmnn_scanner.extractors.ocr import (
    TesseractOcrProvider,
    find_ocr_binaries,
    is_ocr_available,
    list_tesseract_langs,
)
from bmnn_scanner.extractors.office import find_doc_converter

__all__ = [
    "ExtractedDocument",
    "HtmlParseResult",
    "NullOcrProvider",
    "OcrProvider",
    "TesseractOcrProvider",
    "detect_kind",
    "extract_content",
    "find_chrome_binary",
    "find_doc_converter",
    "find_ocr_binaries",
    "is_ocr_available",
    "list_tesseract_langs",
    "parse_html",
    "render_dom_with_chrome",
]

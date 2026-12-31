"""PDF text extractor with scanned-PDF detection and OCR provider hook."""

from __future__ import annotations

import io

from pypdf import PdfReader

from bmnn_scanner.extractors.base import ExtractedDocument, OcrProvider
from bmnn_scanner.extractors.ocr import NullOcrProvider

_MIN_CHARS_PER_PAGE = 40


def extract_pdf(
    content: bytes,
    ocr_provider: OcrProvider | None = None,
    source_type: str = "pdf",
    sub_path: str = "",
) -> ExtractedDocument:
    """Extract text from PDF bytes; flag low-text PDFs as needs_ocr and invoke OCR hook."""
    provider = ocr_provider if ocr_provider is not None else NullOcrProvider()
    try:
        reader = PdfReader(io.BytesIO(content))
        if reader.is_encrypted:
            try:
                res = reader.decrypt("")
            except Exception:
                res = 0
            if res == 0:
                return ExtractedDocument(
                    text="",
                    title="",
                    source_type=source_type,
                    sub_path=sub_path,
                    warning="parse_error",
                    detail="PDF is encrypted",
                )
        page_count = len(reader.pages)
        chunks: list[str] = []
        for page in reader.pages:
            chunks.append(page.extract_text() or "")
        text = "\n".join(c.strip() for c in chunks if c.strip())
    except Exception as exc:
        return ExtractedDocument(
            text="",
            title="",
            source_type=source_type,
            sub_path=sub_path,
            warning="parse_error",
            detail=f"PDF read error: {exc}",
        )

    if page_count > 0 and (len(text.strip()) / page_count) < _MIN_CHARS_PER_PAGE:
        ocr_text = (provider.extract(content, "application/pdf") or "").strip()
        if ocr_text:
            return ExtractedDocument(
                text=ocr_text,
                title="",
                source_type=source_type,
                sub_path=sub_path,
                needs_ocr=False,
            )
        return ExtractedDocument(
            text=text,
            title="",
            source_type=source_type,
            sub_path=sub_path,
            needs_ocr=True,
            warning="needs_ocr",
            detail=f"{len(text.strip())} chars across {page_count} page(s)",
        )

    return ExtractedDocument(
        text=text,
        title="",
        source_type=source_type,
        sub_path=sub_path,
    )

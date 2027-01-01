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
        meta_parts: list[str] = []
        meta = reader.metadata
        if meta:
            for key in ("/Title", "/Subject", "/Keywords"):
                val = meta.get(key)
                if val and str(val).strip():
                    meta_parts.append(str(val).strip())
        scanned_page_nums: list[int] = []
        for idx, page in enumerate(reader.pages, start=1):
            page_txt = (page.extract_text() or "").strip()
            if len(page_txt) < 10:
                scanned_page_nums.append(idx)
            if page_txt:
                chunks.append(page_txt)
        text = "\n".join(meta_parts + chunks)
    except Exception as exc:
        return ExtractedDocument(
            text="",
            title="",
            source_type=source_type,
            sub_path=sub_path,
            warning="parse_error",
            detail=f"PDF read error: {exc}",
        )

    body_len = sum(len(c) for c in chunks)
    if page_count > 0 and (body_len / page_count) < _MIN_CHARS_PER_PAGE:
        ocr_text = (provider.extract(content, "application/pdf") or "").strip()
        if ocr_text:
            parts = list(meta_parts)
            if body_len > 0:
                parts.extend(chunks)
            parts.append(ocr_text)
            return ExtractedDocument(
                text="\n".join(parts),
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
            detail=f"{body_len} chars across {page_count} page(s)",
        )

    scanned_pages = len(scanned_page_nums)
    if page_count > 0 and scanned_pages > 0:
        if hasattr(provider, "extract_pages"):
            ocr_text = (provider.extract_pages(content, scanned_page_nums) or "").strip()  # type: ignore[attr-defined]
        else:
            ocr_text = (provider.extract(content, "application/pdf") or "").strip()
        if ocr_text:
            merged = "\n".join(p for p in [text, ocr_text] if p)
            return ExtractedDocument(
                text=merged,
                title="",
                source_type=source_type,
                sub_path=sub_path,
                needs_ocr=False,
            )
        if getattr(provider, "available", False) and body_len >= _MIN_CHARS_PER_PAGE:
            return ExtractedDocument(
                text=text,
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
            detail=f"{scanned_pages}/{page_count} scanned page(s) with <10 chars",
        )

    return ExtractedDocument(
        text=text,
        title="",
        source_type=source_type,
        sub_path=sub_path,
    )

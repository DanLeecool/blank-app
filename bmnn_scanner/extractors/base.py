"""Shared extractor dataclasses and OCR provider hook protocol."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable


@dataclass
class ExtractedDocument:
    text: str
    title: str
    source_type: str
    sub_path: str = ""
    needs_ocr: bool = False
    warning: str | None = None
    detail: str = ""


@dataclass
class HtmlParseResult:
    doc: ExtractedDocument
    page_links: list[str] = field(default_factory=list)
    asset_links: list[str] = field(default_factory=list)
    page_link_texts: dict[str, str] = field(default_factory=dict)


@runtime_checkable
class OcrProvider(Protocol):
    """Extension hook for plugging in Vietnamese OCR (e.g. Tesseract/PaddleOCR) in v2."""

    def extract(self, data: bytes, mime_type: str = "application/pdf") -> str:
        ...

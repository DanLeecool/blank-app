"""Default no-op OCR provider used in v1."""

from __future__ import annotations


class NullOcrProvider:
    """Stub OCR provider that returns empty text so scanned PDFs are flagged for manual review."""

    def extract(self, data: bytes, mime_type: str = "application/pdf") -> str:
        return ""

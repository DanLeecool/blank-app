"""Safe ZIP archive extraction (Zip Slip & streaming Zip Bomb guards) and RAR detection."""

from __future__ import annotations

import io
import posixpath
import zipfile
import zlib
from typing import Callable

from bmnn_scanner.extractors.base import ExtractedDocument, OcrProvider

_CHUNK_SIZE = 65_536
_SUPPORTED_INNER_EXTS = {".pdf", ".docx", ".doc", ".xlsx", ".xls", ".html", ".htm", ".txt"}


def _is_safe_member_name(name: str) -> bool:
    if not name or "\x00" in name:
        return False
    normalized = name.replace("\\", "/")
    if normalized.startswith("/") or (len(normalized) >= 2 and normalized[1] == ":"):
        return False
    parts = posixpath.normpath(normalized).split("/")
    if any(p in ("..", "") for p in parts):
        return False
    return True


def extract_zip(
    content: bytes,
    dispatch_fn: Callable[..., list[ExtractedDocument]],
    max_zip_uncompressed_mb: int = 50,
    max_zip_files: int = 30,
    ocr_provider: OcrProvider | None = None,
) -> list[ExtractedDocument]:
    """Extract supported files inside a ZIP archive safely in memory (max depth 1)."""
    max_bytes = int(max_zip_uncompressed_mb) * 1024 * 1024
    docs: list[ExtractedDocument] = []
    try:
        with zipfile.ZipFile(io.BytesIO(content)) as zf:
            infos = [i for i in zf.infolist() if not i.is_dir()]
            if len(infos) > max_zip_files:
                return [
                    ExtractedDocument(
                        text="",
                        title="",
                        source_type="zip",
                        warning="archive_limit_exceeded",
                        detail=f"ZIP has {len(infos)} files (limit {max_zip_files})",
                    )
                ]

            total_bytes = 0
            for info in infos:
                if info.flag_bits & 0x1:
                    docs.append(
                        ExtractedDocument(
                            text="",
                            title="",
                            source_type="zip",
                            sub_path=info.filename,
                            warning="archive_encrypted",
                            detail=f"Encrypted entry skipped: {info.filename}",
                        )
                    )
                    continue

                if not _is_safe_member_name(info.filename):
                    continue

                lower_name = info.filename.lower()
                if lower_name.endswith(".zip"):
                    continue
                if lower_name.endswith(".rar"):
                    docs.append(
                        ExtractedDocument(
                            text="",
                            title="",
                            source_type="zip:rar",
                            sub_path=info.filename,
                            warning="unsupported_archive",
                            detail=f"Nested RAR not supported: {info.filename}",
                        )
                    )
                    continue

                ext = posixpath.splitext(lower_name)[1]
                if ext not in _SUPPORTED_INNER_EXTS:
                    continue

                chunks: list[bytes] = []
                try:
                    with zf.open(info, "r") as stream:
                        while True:
                            chunk = stream.read(_CHUNK_SIZE)
                            if not chunk:
                                break
                            total_bytes += len(chunk)
                            if total_bytes > max_bytes:
                                docs.append(
                                    ExtractedDocument(
                                        text="",
                                        title="",
                                        source_type="zip",
                                        sub_path=info.filename,
                                        warning="archive_limit_exceeded",
                                        detail=f"Uncompressed size exceeded {max_zip_uncompressed_mb} MB",
                                    )
                                )
                                return docs
                            chunks.append(chunk)
                except (RuntimeError, zipfile.BadZipFile, zlib.error, EOFError, NotImplementedError, OSError) as exc:
                    if isinstance(exc, RuntimeError) and ("password" in str(exc).lower() or "encrypted" in str(exc).lower()):
                        docs.append(
                            ExtractedDocument(
                                text="",
                                title="",
                                source_type="zip",
                                sub_path=info.filename,
                                warning="archive_encrypted",
                                detail=f"Encrypted entry: {info.filename}",
                            )
                        )
                        continue
                    docs.append(
                        ExtractedDocument(
                            text="",
                            title="",
                            source_type="zip",
                            sub_path=info.filename,
                            warning="parse_error",
                            detail=f"ZIP member error ({info.filename}): {exc}",
                        )
                    )
                    continue

                inner_bytes = b"".join(chunks)
                inner_kind = ext.lstrip(".")
                if inner_kind == "htm":
                    inner_kind = "html"
                for inner_doc in dispatch_fn(
                    inner_bytes,
                    inner_kind,
                    max_zip_uncompressed_mb=max_zip_uncompressed_mb,
                    max_zip_files=max_zip_files,
                    ocr_provider=ocr_provider,
                    _in_zip=True,
                ):
                    inner_doc.source_type = f"zip:{inner_doc.source_type}"
                    inner_doc.sub_path = info.filename
                    docs.append(inner_doc)
    except (zipfile.BadZipFile, zlib.error, EOFError, NotImplementedError, OSError, Exception) as exc:
        return [
            ExtractedDocument(
                text="",
                title="",
                source_type="zip",
                warning="parse_error",
                detail=f"Invalid ZIP file: {exc}",
            )
        ]
    return docs

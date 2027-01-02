"""Safe SQLite backup (ZIP) and validated restore (.db / .zip) for easy cross-PC migration."""

from __future__ import annotations

import io
import os
import shutil
import sqlite3
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from bmnn_scanner.db import Database, ScanLock

_SQLITE_MAGIC = b"SQLite format 3\x00"
_REQUIRED_TABLES = {"portals", "keywords", "findings", "settings"}
_MAX_RESTORE_UNCOMPRESSED_BYTES = 150 * 1024 * 1024  # 150 MB safety cap


def create_backup_zip_bytes(db: Database) -> bytes:
    """Create a portable, integrity-checked ZIP archive containing a consistent ``scanner.db`` snapshot."""
    if not db.db_path.is_file():
        db.init()
    with tempfile.TemporaryDirectory(prefix="bmnn_bak_") as td:
        snap_path = Path(td) / "scanner.db"
        src = sqlite3.connect(str(db.db_path), timeout=30.0)
        dst = sqlite3.connect(str(snap_path))
        try:
            src.backup(dst)
            dst.execute("PRAGMA journal_mode=DELETE")
            dst.commit()
            chk = dst.execute("PRAGMA integrity_check").fetchone()[0]
            if chk != "ok":
                raise RuntimeError(f"Kiểm tra toàn vẹn CSDL thất bại: {chk}")
        finally:
            dst.close()
            src.close()

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
            zf.write(snap_path, arcname="scanner.db")
        return buf.getvalue()


def _extract_db_bytes_from_upload(raw_bytes: bytes, filename: str) -> bytes:
    if not raw_bytes:
        raise ValueError("File tải lên đang rỗng.")
    lower = (filename or "").lower().strip()
    if lower.endswith(".zip") or raw_bytes[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
        try:
            with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
                candidates = [
                    info
                    for info in zf.infolist()
                    if not info.is_dir()
                    and info.filename.lower().endswith((".db", ".sqlite", ".sqlite3"))
                    and ".." not in Path(info.filename).parts
                    and not Path(info.filename).is_absolute()
                ]
                if not candidates:
                    raise ValueError("Trong file .zip không tìm thấy tệp CSDL (.db / .sqlite).")
                # Prefer scanner.db if multiple candidates exist
                chosen = next(
                    (c for c in candidates if Path(c.filename).name.lower() == "scanner.db"),
                    candidates[0],
                )
                if chosen.file_size > _MAX_RESTORE_UNCOMPRESSED_BYTES:
                    raise ValueError("Tệp CSDL giải nén vượt giới hạn an toàn (150 MB).")
                out = bytearray()
                with zf.open(chosen, "r") as stream:
                    while True:
                        chunk = stream.read(1024 * 1024)
                        if not chunk:
                            break
                        out.extend(chunk)
                        if len(out) > _MAX_RESTORE_UNCOMPRESSED_BYTES:
                            raise ValueError("Tệp CSDL giải nén vượt giới hạn an toàn (150 MB).")
                return bytes(out)
        except zipfile.BadZipFile as exc:
            raise ValueError(f"File .zip không hợp lệ hoặc bị hỏng: {exc}") from exc
    return raw_bytes


def restore_database_from_bytes(
    db_path: Path,
    raw_bytes: bytes,
    filename: str,
    lock_path: Path,
) -> dict[str, int]:
    """Validate and atomically restore a SQLite DB from an uploaded ``.db`` or ``.zip`` archive.

    Acquires ``ScanLock``, verifies SQLite magic header, ``PRAGMA integrity_check``,
    and required tables, keeps a timestamped ``.bak`` safety copy of the current DB,
    clears stale ``-wal``/``-shm`` sidecars, and runs schema migrations via ``Database.init()``.
    """
    db_path = Path(db_path)
    db_bytes = _extract_db_bytes_from_upload(raw_bytes, filename)
    if len(db_bytes) < 100 or not db_bytes.startswith(_SQLITE_MAGIC):
        raise ValueError("Tệp tải lên không phải là cơ sở dữ liệu SQLite hợp lệ.")

    with ScanLock(Path(lock_path)):
        db_path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="bmnn_restore_") as td:
            staged = Path(td) / "staged.db"
            staged.write_bytes(db_bytes)

            conn = sqlite3.connect(str(staged))
            try:
                chk = conn.execute("PRAGMA integrity_check").fetchone()[0]
                if chk != "ok":
                    raise ValueError(f"CSDL bị lỗi cấu trúc (integrity_check={chk}).")
                tables = {
                    row[0]
                    for row in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    ).fetchall()
                }
                missing = _REQUIRED_TABLES - tables
                if missing:
                    raise ValueError(
                        f"CSDL thiếu bảng bắt buộc của phần mềm: {', '.join(sorted(missing))}."
                    )
            finally:
                conn.close()

            # Keep a safety backup of the current DB before replacing
            if db_path.is_file():
                stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
                bak_path = db_path.with_name(f"{db_path.name}.bak_{stamp}")
                try:
                    shutil.copy2(db_path, bak_path)
                except OSError:
                    pass

            # Remove stale WAL/SHM sidecars so SQLite never replays old WAL frames over the restored DB
            for suffix in ("-wal", "-shm"):
                sidecar = db_path.with_name(f"{db_path.name}{suffix}")
                sidecar.unlink(missing_ok=True)

            target_tmp = db_path.with_name(f".restore_tmp_{os.getpid()}.db")
            shutil.copy2(staged, target_tmp)
            os.replace(target_tmp, db_path)

        migrated = Database(db_path)
        migrated.init()
        info = migrated.get_db_info()
        return info["counts"]

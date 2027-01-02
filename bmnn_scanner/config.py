"""Paths and environment-only secrets configuration for BMNN portal scanner."""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from pathlib import Path

from dotenv import dotenv_values


@dataclass(frozen=True)
class AppPaths:
    """Filesystem layout relative to a project/runtime base directory."""

    base_dir: Path
    data_dir: Path
    db_path: Path
    reports_dir: Path
    lock_path: Path
    templates_dir: Path


@dataclass(frozen=True)
class EnvSecrets:
    """Notification credentials read exclusively from environment or .env."""

    smtp_password: str = ""
    telegram_bot_token: str = ""


def is_frozen() -> bool:
    """Return True when running inside a PyInstaller-frozen executable."""
    return bool(getattr(sys, "frozen", False))


def get_bundle_dir() -> Path:
    """Return read-only application asset directory (``sys._MEIPASS`` when frozen, repo root otherwise)."""
    if is_frozen():
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            return Path(meipass).resolve()
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def get_executable_dir() -> Path:
    """Return the folder containing the frozen executable (or repo root in source mode)."""
    if is_frozen():
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def _resolve_frozen_base_dir() -> Path:
    exe_dir = get_executable_dir()
    # Portable mode: portable.flag or an existing data/scanner.db right beside the .exe
    if (exe_dir / "portable.flag").is_file() or (exe_dir / "data" / "scanner.db").is_file():
        return exe_dir
    if os.name == "nt":
        local_app = os.environ.get("LOCALAPPDATA", "").strip()
        if local_app:
            return Path(local_app).resolve() / "BMNN-Scanner"
    return Path.home() / "BMNN-Scanner"


def get_paths(base_dir: Path | None = None) -> AppPaths:
    """Return canonical runtime paths without creating files implicitly."""
    if base_dir is None:
        env_base = os.environ.get("BMNN_BASE_DIR", "").strip()
        if env_base:
            root = Path(env_base).expanduser().resolve()
        elif is_frozen():
            root = _resolve_frozen_base_dir()
        else:
            root = Path(__file__).resolve().parent.parent
    else:
        root = Path(base_dir).expanduser().resolve()

    data_dir = root / "data"
    templates_dir = root / "templates"
    if base_dir is None and is_frozen() and not templates_dir.is_dir():
        bundled_templates = get_bundle_dir() / "templates"
        if bundled_templates.is_dir():
            templates_dir = bundled_templates

    return AppPaths(
        base_dir=root,
        data_dir=data_dir,
        db_path=data_dir / "scanner.db",
        reports_dir=data_dir / "reports",
        lock_path=data_dir / ".scan.lock",
        templates_dir=templates_dir,
    )


def load_secrets(env_file: Path | None = None) -> EnvSecrets:
    """Read secrets from .env file with real process environment taking precedence."""
    file_values: dict[str, str | None] = {}
    if env_file is None:
        candidate = get_paths().base_dir / ".env"
    else:
        candidate = Path(env_file)

    if candidate.is_file():
        file_values = dotenv_values(candidate)

    def _get(key: str) -> str:
        if key in os.environ:
            return os.environ[key]
        raw = file_values.get(key)
        return raw if raw is not None else ""

    return EnvSecrets(
        smtp_password=_get("SMTP_PASSWORD"),
        telegram_bot_token=_get("TELEGRAM_BOT_TOKEN"),
    )

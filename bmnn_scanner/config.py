"""Paths and environment-only secrets configuration for BMNN portal scanner."""

from __future__ import annotations

import os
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


def get_paths(base_dir: Path | None = None) -> AppPaths:
    """Return canonical runtime paths without creating files implicitly."""
    if base_dir is None:
        env_base = os.environ.get("BMNN_BASE_DIR", "").strip()
        root = Path(env_base).expanduser().resolve() if env_base else Path(__file__).resolve().parent.parent
    else:
        root = Path(base_dir).expanduser().resolve()

    data_dir = root / "data"
    return AppPaths(
        base_dir=root,
        data_dir=data_dir,
        db_path=data_dir / "scanner.db",
        reports_dir=data_dir / "reports",
        lock_path=data_dir / ".scan.lock",
        templates_dir=root / "templates",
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

from pathlib import Path
from bmnn_scanner.config import get_paths, load_secrets


def test_get_paths_layout(tmp_path: Path):
    paths = get_paths(tmp_path)
    assert paths.db_path == tmp_path / "data" / "scanner.db"
    assert paths.reports_dir == tmp_path / "data" / "reports"
    assert paths.lock_path == tmp_path / "data" / ".scan.lock"
    assert paths.templates_dir == tmp_path / "templates"


def test_load_secrets_from_env_file_and_override(tmp_path: Path, monkeypatch):
    env_file = tmp_path / ".env"
    env_file.write_text(
        "SMTP_PASSWORD=file-pass\nTELEGRAM_BOT_TOKEN=file-tok\n",
        encoding="utf-8",
    )
    monkeypatch.delenv("SMTP_PASSWORD", raising=False)
    monkeypatch.delenv("TELEGRAM_BOT_TOKEN", raising=False)
    s1 = load_secrets(env_file)
    assert s1.smtp_password == "file-pass"
    assert s1.telegram_bot_token == "file-tok"
    monkeypatch.setenv("SMTP_PASSWORD", "env-pass")
    s2 = load_secrets(env_file)
    assert s2.smtp_password == "env-pass"

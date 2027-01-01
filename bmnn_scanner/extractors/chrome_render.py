"""Optional headless Chrome DOM renderer fallback for JS-rendered SPA portals."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from urllib.parse import urlsplit

_CHROME_CANDIDATES = (
    "google-chrome",
    "google-chrome-stable",
    "chromium",
    "chromium-browser",
    "chrome",
)


def find_chrome_binary(explicit_path: str | None = None) -> str | None:
    """Return path to a local Chrome/Chromium executable, or None if unavailable."""
    if explicit_path:
        found = shutil.which(explicit_path)
        return found or explicit_path
    for name in _CHROME_CANDIDATES:
        found = shutil.which(name)
        if found:
            return found
    return None


def render_dom_with_chrome(
    url: str,
    timeout_sec: int = 12,
    verify_tls: bool = True,
    chrome_bin: str | None = None,
) -> bytes | None:
    """Render a JS-heavy HTTP(S) URL with local headless Chrome and return UTF-8 HTML bytes."""
    parts = urlsplit((url or "").strip())
    if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
        return None
    binary = find_chrome_binary(chrome_bin)
    if not binary:
        return None

    with tempfile.TemporaryDirectory(prefix="bmnn_chrome_") as profile_dir:
        cmd = [
            binary,
            "--headless=new",
            "--no-sandbox",
            "--disable-gpu",
            "--disable-dev-shm-usage",
            "--disable-extensions",
            "--disable-background-networking",
            f"--user-data-dir={profile_dir}",
            "--dump-dom",
        ]
        if not verify_tls:
            cmd.append("--ignore-certificate-errors")
        cmd.append(url)

        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                timeout=max(3, int(timeout_sec)),
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return None

    if proc.returncode != 0 or not proc.stdout or not proc.stdout.strip():
        return None
    return proc.stdout

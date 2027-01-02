"""Tests for frozen executable path resolution, bundled OCR/TESSDATA_PREFIX lookup, and desktop launcher helpers."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from unittest.mock import patch

import desktop_launcher
from bmnn_scanner import config
from bmnn_scanner.extractors import ocr


def test_frozen_paths_default_and_portable_modes(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("BMNN_BASE_DIR", raising=False)
    exe_dir = tmp_path / "install"
    meipass_dir = exe_dir / "_internal"
    bundled_tpl = meipass_dir / "templates"
    bundled_tpl.mkdir(parents=True)
    exe_path = exe_dir / ("BMNN-Scanner.exe" if os.name == "nt" else "BMNN-Scanner")
    exe_path.write_bytes(b"exe")
    fake_home = tmp_path / "home"
    fake_local_app = tmp_path / "localappdata"

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(meipass_dir), raising=False)
    monkeypatch.setattr(sys, "executable", str(exe_path))
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))
    monkeypatch.setenv("LOCALAPPDATA", str(fake_local_app))

    p = config.get_paths()
    expected_base = (fake_local_app if os.name == "nt" else fake_home).resolve() / "BMNN-Scanner"
    assert p.base_dir == expected_base
    assert p.db_path == expected_base / "data" / "scanner.db"
    assert p.templates_dir == bundled_tpl.resolve()

    # Portable flag beside executable switches data storage next to executable
    (exe_dir / "portable.flag").write_text("", encoding="utf-8")
    p_port = config.get_paths()
    assert p_port.base_dir == exe_dir.resolve()
    assert p_port.db_path == exe_dir.resolve() / "data" / "scanner.db"

    # Explicit BMNN_BASE_DIR always wins even in frozen mode
    override = tmp_path / "override"
    monkeypatch.setenv("BMNN_BASE_DIR", str(override))
    assert config.get_paths().base_dir == override.resolve()


def test_find_ocr_binaries_prefers_bundled_vendor_and_sets_tessdata_prefix(tmp_path: Path, monkeypatch):
    exe_dir = tmp_path / "app"
    tess_name = "tesseract.exe" if os.name == "nt" else "tesseract"
    ppm_name = "pdftoppm.exe" if os.name == "nt" else "pdftoppm"
    tess = exe_dir / "vendor" / "tesseract" / tess_name
    tessdata = exe_dir / "vendor" / "tesseract" / "tessdata"
    ppm = exe_dir / "vendor" / "poppler" / ppm_name
    tessdata.mkdir(parents=True)
    ppm.parent.mkdir(parents=True)
    tess.write_bytes(b"tess")
    ppm.write_bytes(b"ppm")

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(exe_dir / "_internal"), raising=False)
    monkeypatch.setattr(sys, "executable", str(exe_dir / "BMNN-Scanner"))

    with patch("bmnn_scanner.extractors.ocr.shutil.which", return_value="/usr/bin/tesseract"):
        found_tess, found_ppm = ocr.find_ocr_binaries()

    assert found_tess == str(tess)
    assert found_ppm == str(ppm)

    env = ocr._build_tess_env(found_tess)
    assert env["TESSDATA_PREFIX"] == str(tessdata.resolve())
    assert env["OMP_THREAD_LIMIT"] == "1"


def test_launcher_stdio_redirect_and_port_fallback(tmp_path: Path, monkeypatch):
    log_file = tmp_path / "logs" / "app.log"
    orig_out, orig_err = sys.stdout, sys.stderr
    try:
        sys.stdout = None
        sys.stderr = None
        desktop_launcher._ensure_safe_stdio(log_file)
        assert sys.stdout is not None
        assert sys.stderr is not None
        assert log_file.parent.is_dir()
    finally:
        if sys.stdout not in (orig_out, None):
            sys.stdout.close()
        sys.stdout = orig_out
        sys.stderr = orig_err

    # Occupied port running non-Streamlit service falls back to next free port
    monkeypatch.setattr(desktop_launcher, "_is_port_open", lambda port, *a, **kw: port == 8501)
    monkeypatch.setattr(desktop_launcher, "_check_streamlit_health", lambda port, *a, **kw: False)
    chosen, already = desktop_launcher.choose_port(preferred=8501, end=8505)
    assert chosen == 8502
    assert already is False

    # Occupied port with healthy Streamlit signals already running
    monkeypatch.setattr(desktop_launcher, "_check_streamlit_health", lambda port, *a, **kw: port == 8501)
    chosen2, already2 = desktop_launcher.choose_port(preferred=8501, end=8505)
    assert chosen2 == 8501
    assert already2 is True


def test_open_app_window_prefers_standalone_mode_then_falls_back(monkeypatch):
    launched: list[list[str]] = []

    with (
        patch("desktop_launcher.find_app_browser", return_value="/usr/bin/msedge"),
        patch("desktop_launcher.subprocess.Popen", side_effect=lambda cmd, **kw: launched.append(cmd)),
    ):
        mode = desktop_launcher.open_app_window("http://127.0.0.1:8501")
    assert mode == "app_window"
    assert launched[0][0] == "/usr/bin/msedge"
    assert "--app=http://127.0.0.1:8501" in launched[0]

    opened_urls: list[str] = []
    with (
        patch("desktop_launcher.find_app_browser", return_value=None),
        patch("desktop_launcher.webbrowser.open", side_effect=opened_urls.append),
    ):
        mode2 = desktop_launcher.open_app_window("http://127.0.0.1:8501")
    assert mode2 == "default_browser"
    assert opened_urls == ["http://127.0.0.1:8501"]

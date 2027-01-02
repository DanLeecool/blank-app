"""Windows Desktop Launcher for BMNN Portal Scanner (standalone app window + system tray + bundled OCR smoke test)."""

from __future__ import annotations

import argparse
import io
import json
import multiprocessing
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import webbrowser
from pathlib import Path
from typing import Any

from bmnn_scanner.config import get_bundle_dir, get_executable_dir, get_paths, is_frozen
from bmnn_scanner.extractors import TesseractOcrProvider, find_ocr_binaries, is_ocr_available, list_tesseract_langs
from bmnn_scanner.matcher import fold_vietnamese

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
_MAX_LOG_BYTES = 2 * 1024 * 1024
_DEFAULT_PORT = 8501
_PORT_RANGE_END = 8515


def _ensure_safe_stdio(log_path: Path) -> None:
    """Redirect None stdout/stderr (PyInstaller console=False) to a size-capped UTF-8 log file."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    if log_path.is_file() and log_path.stat().st_size > _MAX_LOG_BYTES:
        try:
            tail = log_path.read_bytes()[-512 * 1024 :]
            log_path.write_bytes(tail)
        except OSError:
            pass
    if sys.stdout is None or sys.stderr is None:
        fh = open(log_path, "a", encoding="utf-8", buffering=1)  # noqa: SIM115
        if sys.stdout is None:
            sys.stdout = fh
        if sys.stderr is None:
            sys.stderr = fh


def _log(log_path: Path, message: str) -> None:
    stamp = time.strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{stamp}] {message}\n"
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with open(log_path, "a", encoding="utf-8") as fh:
            fh.write(line)
    except OSError:
        pass


def _is_port_open(port: int, host: str = "127.0.0.1", timeout: float = 0.4) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        return sock.connect_ex((host, port)) == 0


def _check_streamlit_health(port: int, timeout: float = 1.5) -> bool:
    url = f"http://127.0.0.1:{port}/_stcore/health"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace").strip().lower()
            return resp.status == 200 and body in ("ok", "true", "")
    except (urllib.error.URLError, TimeoutError, OSError):
        return False


def choose_port(preferred: int = _DEFAULT_PORT, end: int = _PORT_RANGE_END) -> tuple[int, bool]:
    """Return ``(port, already_running_bmnn)`` choosing a free localhost port when preferred is taken by another app."""
    if _is_port_open(preferred):
        if _check_streamlit_health(preferred):
            return preferred, True
        for cand in range(preferred + 1, end + 1):
            if not _is_port_open(cand):
                return cand, False
        # Fallback to OS-assigned ephemeral port
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            return int(sock.getsockname()[1]), False
    return preferred, False


def find_app_browser() -> str | None:
    """Locate Microsoft Edge or Google Chrome for standalone ``--app=`` window mode."""
    candidates: list[Path | str] = []
    if os.name == "nt":
        local_app = os.environ.get("LOCALAPPDATA", "").strip()
        prog_x86 = os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)")
        prog = os.environ.get("PROGRAMFILES", r"C:\Program Files")
        candidates.extend(
            [
                Path(prog_x86) / "Microsoft" / "Edge" / "Application" / "msedge.exe",
                Path(prog) / "Microsoft" / "Edge" / "Application" / "msedge.exe",
                Path(prog) / "Google" / "Chrome" / "Application" / "chrome.exe",
                Path(prog_x86) / "Google" / "Chrome" / "Application" / "chrome.exe",
            ]
        )
        if local_app:
            candidates.append(Path(local_app) / "Google" / "Chrome" / "Application" / "chrome.exe")
            candidates.append(Path(local_app) / "Microsoft" / "Edge" / "Application" / "msedge.exe")
    for name in ("msedge", "microsoft-edge", "google-chrome", "google-chrome-stable", "chromium", "chromium-browser"):
        found = shutil.which(name)
        if found:
            candidates.append(found)

    for cand in candidates:
        p = Path(cand)
        if p.is_file():
            return str(p)
    return None


def open_app_window(url: str, log_path: Path | None = None) -> str:
    """Open URL in a dedicated chromeless Edge/Chrome app window, falling back to default browser."""
    browser = find_app_browser()
    if browser:
        try:
            subprocess.Popen(
                [browser, f"--app={url}", "--window-size=1440,900"],
                creationflags=_NO_WINDOW,
                close_fds=True,
            )
            if log_path:
                _log(log_path, f"Opened standalone app window via {browser}: {url}")
            return "app_window"
        except OSError as exc:
            if log_path:
                _log(log_path, f"App window launch failed ({exc}); falling back to default browser.")
    webbrowser.open(url)
    if log_path:
        _log(log_path, f"Opened default browser: {url}")
    return "default_browser"


def _serve_cmd(port: int) -> list[str]:
    if is_frozen():
        return [sys.executable, "--serve", "--port", str(port)]
    return [sys.executable, str(Path(__file__).resolve()), "--serve", "--port", str(port)]


def _wait_for_health(port: int, timeout_sec: float = 35.0, proc: subprocess.Popen | None = None) -> bool:
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            return False
        if _check_streamlit_health(port, timeout=1.0):
            return True
        time.sleep(0.35)
    return False


def _run_streamlit_server(port: int) -> int:
    """Run Streamlit directly in the MAIN thread of the child ``--serve`` process."""
    paths = get_paths()
    paths.data_dir.mkdir(parents=True, exist_ok=True)
    log_path = paths.data_dir / "app.log"
    _ensure_safe_stdio(log_path)
    _log(log_path, f"Starting Streamlit server on 127.0.0.1:{port} (base_dir={paths.base_dir})")

    app_script = get_bundle_dir() / "app.py"
    if not app_script.is_file():
        app_script = get_executable_dir() / "app.py"
    if not app_script.is_file():
        _log(log_path, f"ERROR: app.py not found at {app_script}")
        return 2

    from streamlit.web import cli as stcli

    sys.argv = [
        "streamlit",
        "run",
        str(app_script),
        "--global.developmentMode=false",
        "--server.address=127.0.0.1",
        f"--server.port={port}",
        "--server.headless=true",
        "--browser.gatherUsageStats=false",
        "--client.toolbarMode=minimal",
        "--theme.primaryColor=#188038",
        "--theme.backgroundColor=#ffffff",
        "--theme.secondaryBackgroundColor=#f8f9fa",
        "--theme.textColor=#202124",
    ]
    try:
        stcli.main(standalone_mode=False)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 0
    return 0


def _open_path_in_shell(path: Path) -> None:
    try:
        if os.name == "nt":
            os.startfile(str(path))  # type: ignore[attr-defined]
        elif sys.platform == "darwin":
            subprocess.Popen(["open", str(path)])
        else:
            subprocess.Popen(["xdg-open", str(path)])
    except OSError:
        pass


def _load_tray_image():
    from PIL import Image, ImageDraw

    for root in (get_bundle_dir(), get_executable_dir()):
        cand = root / "assets" / "bmnn_icon.png"
        if cand.is_file():
            return Image.open(cand).convert("RGBA")
    img = Image.new("RGBA", (64, 64), (24, 128, 56, 255))
    d = ImageDraw.Draw(img)
    d.rectangle([12, 12, 52, 52], outline=(255, 255, 255, 255), width=4)
    return img


def _terminate_child(proc: subprocess.Popen | None, log_path: Path) -> None:
    if proc is None or proc.poll() is not None:
        return
    try:
        _log(log_path, f"Stopping server process PID={proc.pid}")
        proc.terminate()
        proc.wait(timeout=5.0)
    except (subprocess.TimeoutExpired, OSError):
        try:
            proc.kill()
        except OSError:
            pass


def _generate_red_stamp_png() -> bytes:
    from PIL import Image, ImageDraw, ImageFont

    img = Image.new("RGB", (900, 260), (255, 255, 255))
    draw = ImageDraw.Draw(img)
    font = None
    for cand in (
        r"C:\Windows\Fonts\arialbd.ttf",
        r"C:\Windows\Fonts\arial.ttf",
        r"C:\Windows\Fonts\segoeuib.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
    ):
        if Path(cand).is_file():
            try:
                font = ImageFont.truetype(cand, 78)
                break
            except OSError:
                continue
    if font is None:
        font = ImageFont.load_default()
    draw.rectangle([28, 30, 872, 230], outline=(205, 32, 32), width=10)
    draw.text((135, 84), "TUYỆT MẬT", fill=(205, 32, 32), font=font)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _run_smoke_test(out_path: Path | None = None) -> int:
    """Verify frozen server startup + health check + bundled Vietnamese OCR end-to-end."""
    paths = get_paths()
    paths.data_dir.mkdir(parents=True, exist_ok=True)
    log_path = paths.data_dir / "app.log"
    _ensure_safe_stdio(log_path)

    result: dict[str, Any] = {
        "frozen": is_frozen(),
        "base_dir": str(paths.base_dir),
        "bundle_dir": str(get_bundle_dir()),
        "exe_dir": str(get_executable_dir()),
        "ok": False,
    }
    proc: subprocess.Popen | None = None
    try:
        # 1. Verify every app.py / bmnn_scanner module can be imported in the frozen runtime
        import importlib

        required_modules = [
            "pandas",
            "openpyxl",
            "xlrd",
            "pypdf",
            "docx",
            "lxml.etree",
            "bs4",
            "httpx",
            "dotenv",
            "bmnn_scanner.backup",
            "bmnn_scanner.config",
            "bmnn_scanner.crawler",
            "bmnn_scanner.db",
            "bmnn_scanner.extractors",
            "bmnn_scanner.io_excel",
            "bmnn_scanner.matcher",
            "bmnn_scanner.notifier",
            "bmnn_scanner.reports",
            "bmnn_scanner.rule_pack",
            "bmnn_scanner.runner",
        ]
        missing_modules: list[str] = []
        for mod_name in required_modules:
            try:
                importlib.import_module(mod_name)
            except Exception as exc:
                missing_modules.append(f"{mod_name}: {type(exc).__name__}: {exc}")

        # 2. Verify app.py actually renders inside Streamlit ScriptRunner without exceptions
        app_script = get_bundle_dir() / "app.py"
        if not app_script.is_file():
            app_script = get_executable_dir() / "app.py"
        app_render_ok = False
        app_render_errors: list[str] = []
        if app_script.is_file() and not missing_modules:
            try:
                from streamlit.testing.v1 import AppTest

                at = AppTest.from_file(str(app_script), default_timeout=25)
                at.run()
                if at.exception:
                    app_render_errors = [str(e.value) for e in at.exception]
                else:
                    app_render_ok = len(at.tabs) == 6
                    if not app_render_ok:
                        app_render_errors = [f"Expected 6 tabs, got {len(at.tabs)}"]
            except Exception as exc:
                app_render_errors = [f"{type(exc).__name__}: {exc}"]
        elif not app_script.is_file():
            app_render_errors = [f"app.py not found at {app_script}"]

        # 3. Verify bundled Vietnamese OCR reads red-stamp image accurately
        tess, pdftoppm = find_ocr_binaries()
        langs = sorted(list_tesseract_langs(tess)) if tess else []
        ocr_vie_ok = is_ocr_available(require_vie=True)
        ocr_text = ""
        if ocr_vie_ok:
            provider = TesseractOcrProvider(lang="vie", max_pages=1, enhance_red_stamps=True)
            ocr_text = provider.extract(_generate_red_stamp_png(), mime_type="image/png")
        folded = fold_vietnamese(ocr_text)[0].upper()

        # 4. Verify live HTTP server boots and answers /_stcore/health = 200
        port, _ = choose_port(preferred=8599, end=8620)
        proc = subprocess.Popen(
            _serve_cmd(port),
            creationflags=_NO_WINDOW,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        health_ok = _wait_for_health(port, timeout_sec=35.0, proc=proc)

        result.update(
            {
                "missing_modules": missing_modules,
                "app_render_ok": app_render_ok,
                "app_render_errors": app_render_errors,
                "tesseract_bin": tess,
                "pdftoppm_bin": pdftoppm,
                "tesseract_langs": langs,
                "ocr_vie_ready": ocr_vie_ok,
                "ocr_sample_text": ocr_text,
                "ocr_matched_mat": ("MAT" in folded and "TUYET" in folded) or ("MAT" in folded),
                "server_port": port,
                "server_health_ok": health_ok,
            }
        )
        result["ok"] = bool(
            not missing_modules
            and app_render_ok
            and health_ok
            and ocr_vie_ok
            and result["ocr_matched_mat"]
        )
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        _terminate_child(proc, log_path)

    target = out_path or (paths.data_dir / "smoke_test.json")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    _log(log_path, f"Smoke test finished: ok={result['ok']}")
    try:
        print(json.dumps(result, ensure_ascii=False))
    except Exception:
        pass
    return 0 if result["ok"] else 1


def _run_desktop_app(preferred_port: int = _DEFAULT_PORT) -> int:
    paths = get_paths()
    paths.data_dir.mkdir(parents=True, exist_ok=True)
    log_path = paths.data_dir / "app.log"
    _ensure_safe_stdio(log_path)

    port, already_running = choose_port(preferred=preferred_port)
    url = f"http://127.0.0.1:{port}"
    if already_running:
        _log(log_path, f"Instance already running at {url}; re-opening window.")
        open_app_window(url, log_path=log_path)
        return 0

    proc = subprocess.Popen(
        _serve_cmd(port),
        creationflags=_NO_WINDOW,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    _log(log_path, f"Spawned server PID={proc.pid} on {url}")

    if not _wait_for_health(port, timeout_sec=35.0, proc=proc):
        _terminate_child(proc, log_path)
        _log(log_path, "ERROR: Server did not become healthy within 35s.")
        if os.name == "nt":
            try:
                import ctypes

                ctypes.windll.user32.MessageBoxW(
                    0,
                    f"Không khởi động được máy chủ nội bộ.\nXem chi tiết tại:\n{log_path}",
                    "Rà soát BMNN",
                    0x10,
                )
            except Exception:
                pass
        return 1

    open_app_window(url, log_path=log_path)

    try:
        import pystray
    except ImportError:
        _log(log_path, "pystray not installed; waiting for server process until exit.")
        try:
            return proc.wait()
        except KeyboardInterrupt:
            _terminate_child(proc, log_path)
            return 0

    def _on_open(_icon: Any, _item: Any) -> None:
        open_app_window(url, log_path=log_path)

    def _on_data(_icon: Any, _item: Any) -> None:
        _open_path_in_shell(paths.data_dir)

    def _on_log(_icon: Any, _item: Any) -> None:
        _open_path_in_shell(log_path)

    def _on_quit(icon: Any, _item: Any) -> None:
        _terminate_child(proc, log_path)
        icon.stop()

    menu = pystray.Menu(
        pystray.MenuItem("Mở giao diện rà soát", _on_open, default=True),
        pystray.MenuItem("Mở thư mục dữ liệu (data)", _on_data),
        pystray.MenuItem("Xem nhật ký (app.log)", _on_log),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("Thoát phần mềm", _on_quit),
    )
    icon = pystray.Icon("BMNN-Scanner", _load_tray_image(), "Rà soát BMNN", menu)
    try:
        icon.run()
    finally:
        _terminate_child(proc, log_path)
    return 0


def main(argv: list[str] | None = None) -> int:
    multiprocessing.freeze_support()
    parser = argparse.ArgumentParser(description="BMNN Scanner Desktop Launcher")
    parser.add_argument("--serve", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--port", type=int, default=_DEFAULT_PORT, help=argparse.SUPPRESS)
    parser.add_argument("--smoke-test", action="store_true", help="Verify server + bundled Vietnamese OCR")
    parser.add_argument("--smoke-test-out", type=str, default=None, help="Output JSON path for smoke test")
    args = parser.parse_args(argv)

    if args.serve:
        return _run_streamlit_server(args.port)
    if args.smoke_test:
        out_p = Path(args.smoke_test_out) if args.smoke_test_out else None
        return _run_smoke_test(out_p)
    return _run_desktop_app(preferred_port=args.port)


if __name__ == "__main__":
    raise SystemExit(main())

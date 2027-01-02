# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller 6 --onedir spec for BMNN Portal Scanner (Windows Desktop EXE)."""

import sys
from pathlib import Path
from PyInstaller.utils.hooks import collect_all, collect_data_files, collect_submodules, copy_metadata

ROOT = Path(SPECPATH).resolve().parent
# Ensure repository root is on sys.path BEFORE calling collect_submodules("bmnn_scanner")
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

datas = [
    (str(ROOT / "app.py"), "."),
    (str(ROOT / ".streamlit" / "config.toml"), ".streamlit"),
    (str(ROOT / "templates"), "templates"),
    (str(ROOT / "assets" / "bmnn_icon.ico"), "assets"),
    (str(ROOT / "assets" / "bmnn_icon.png"), "assets"),
]
binaries = []

bmnn_modules = sorted(set(collect_submodules("bmnn_scanner")))
for required_mod in (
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
):
    assert required_mod in bmnn_modules, f"Missing required module in collect_submodules: {required_mod}"

hiddenimports = bmnn_modules + [
    "pandas",
    "openpyxl",
    "xlrd",
    "pypdf",
    "docx",
    "lxml",
    "lxml.etree",
    "lxml._elementpath",
    "bs4",
    "httpx",
    "dotenv",
    "streamlit.web.cli",
    "streamlit.web.bootstrap",
    "streamlit.runtime.scriptrunner.magic_funcs",
    "streamlit.testing.v1",
    "pystray._win32",
    "PIL._tkinter_finder",
]

for pkg in ("streamlit", "altair", "uvicorn", "starlette", "pandas", "openpyxl", "docx", "bs4", "httpx", "lxml"):
    try:
        pkg_datas, pkg_bins, pkg_hidden = collect_all(pkg)
        datas.extend(pkg_datas)
        binaries.extend(pkg_bins)
        hiddenimports.extend(pkg_hidden)
    except Exception:
        pass

for pkg in ("streamlit", "pandas", "pypdf", "python-docx", "openpyxl", "xlrd", "httpx", "pillow", "beautifulsoup4", "lxml"):
    try:
        datas.extend(copy_metadata(pkg))
    except Exception:
        pass

try:
    datas.extend(collect_data_files("lxml"))
except Exception:
    pass

excludes = [
    "pytest",
    "_pytest",
    "tkinter",
    "matplotlib",
    "scipy",
    "IPython",
    "jupyter",
]

a = Analysis(
    [str(ROOT / "desktop_launcher.py")],
    pathex=[str(ROOT)],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=excludes,
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="BMNN-Scanner",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    icon=str(ROOT / "assets" / "bmnn_icon.ico"),
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="BMNN-Scanner",
)

# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller 6 --onedir spec for BMNN Portal Scanner (Windows Desktop EXE)."""

from pathlib import Path
from PyInstaller.utils.hooks import collect_all, collect_data_files, collect_submodules, copy_metadata

ROOT = Path(SPECPATH).resolve().parent

datas = [
    (str(ROOT / "app.py"), "."),
    (str(ROOT / ".streamlit" / "config.toml"), ".streamlit"),
    (str(ROOT / "templates"), "templates"),
    (str(ROOT / "assets" / "bmnn_icon.ico"), "assets"),
    (str(ROOT / "assets" / "bmnn_icon.png"), "assets"),
]
binaries = []
hiddenimports = collect_submodules("bmnn_scanner") + [
    "streamlit.web.cli",
    "streamlit.web.bootstrap",
    "streamlit.runtime.scriptrunner.magic_funcs",
    "pystray._win32",
    "PIL._tkinter_finder",
]

for pkg in ("streamlit", "altair", "uvicorn", "starlette"):
    try:
        pkg_datas, pkg_bins, pkg_hidden = collect_all(pkg)
        datas.extend(pkg_datas)
        binaries.extend(pkg_bins)
        hiddenimports.extend(pkg_hidden)
    except Exception:
        pass

for pkg in ("streamlit", "pandas", "pypdf", "python-docx", "openpyxl", "xlrd", "httpx", "pillow"):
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

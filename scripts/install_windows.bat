@echo off
chcp 65001 >nul
setlocal
set "REPO_DIR=%~dp0.."
cd /d "%REPO_DIR%"
set "NO_PAUSE=0"
if /i "%~1"=="--no-pause" set "NO_PAUSE=1"

echo ============================================================
echo   CAI DAT / CAP NHAT PHAN MEM RA SOAT BMNN (WINDOWS)
echo ============================================================
echo.

set "PY_CMD="
where py >nul 2>&1
if %errorlevel%==0 (
    py -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
    if %errorlevel%==0 set "PY_CMD=py -3"
)
if "%PY_CMD%"=="" (
    where python >nul 2>&1
    if %errorlevel%==0 (
        python -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
        if %errorlevel%==0 set "PY_CMD=python"
    )
)

if "%PY_CMD%"=="" (
    echo [LOI] May tinh chua cai Python 3.10 tro len ^(hoac chua tick Add to PATH^).
    echo Vui long tai Python tai: https://www.python.org/downloads/
    echo Luu y: Tick chon "Add python.exe to PATH" khi cai dat, sau do chay lai file nay.
    echo.
    pause
    exit /b 1
)

echo [1/4] Kiem tra phien ban Python...
%PY_CMD% --version

set "NEED_VENV=0"
if not exist "%REPO_DIR%\.venv\Scripts\python.exe" (
    set "NEED_VENV=1"
) else (
    "%REPO_DIR%\.venv\Scripts\python.exe" -c "import os, sys; raise SystemExit(0 if os.path.normcase(os.path.realpath(sys.prefix)) == os.path.normcase(os.path.realpath('.venv')) else 1)" >nul 2>&1
    if errorlevel 1 (
        echo [THONG BAO] Phat hien .venv bi loi hoac vua doi thu muc. Dang tao lai .venv ^(giu nguyen thu muc data\^)...
        rmdir /s /q "%REPO_DIR%\.venv"
        set "NEED_VENV=1"
    )
)

if "%NEED_VENV%"=="1" (
    echo [2/4] Dang tao moi truong ao .venv...
    %PY_CMD% -m venv "%REPO_DIR%\.venv"
    if errorlevel 1 (
        echo [LOI] Khong tao duoc moi truong ao .venv.
        pause
        exit /b 1
    )
) else (
    echo [2/4] Da co san moi truong ao .venv hop le.
)

echo [3/4] Dang cai dat / cap nhat thu vien Python ^(mat khoang 1-2 phut^)...
"%REPO_DIR%\.venv\Scripts\python.exe" -m pip install --upgrade pip
"%REPO_DIR%\.venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 (
    echo [LOI] Cai dat thu vien that bai. Kiem tra lai ket noi Internet.
    pause
    exit /b 1
)

echo [4/4] Dang khoi tao CSDL SQLite va nap bo 24 quy tac 33 danh muc BMNN...
"%REPO_DIR%\.venv\Scripts\python.exe" -m bmnn_scanner init
"%REPO_DIR%\.venv\Scripts\python.exe" -m bmnn_scanner seed-bmnn-rules
if errorlevel 1 (
    echo [LOI] Khoi tao CSDL that bai.
    pause
    exit /b 1
)

echo.
echo ------------------------------------------------------------
echo   KIEM TRA CONG CU BO TRO ^(OCR TIENG VIET ^& FILE .DOC^)
echo ------------------------------------------------------------
"%REPO_DIR%\.venv\Scripts\python.exe" -c "from bmnn_scanner.extractors import find_ocr_binaries, list_tesseract_langs, find_doc_converter; tess, ppm = find_ocr_binaries(); langs = sorted(list_tesseract_langs(tess)) if tess else []; soffice, antiword = find_doc_converter(); print('[OK] Tesseract OCR:', tess) if tess else print('[TUY CHON] Chua cai Tesseract OCR -> winget install --id UB-Mannheim.TesseractOCR -e'); print('     Goi ngon ngu vie:', 'San sang' if 'vie' in langs else 'THIEU (hay tick Vietnamese khi cai)') if tess else None; print('[OK] Poppler (pdftoppm):', ppm) if ppm else print('[TUY CHON] Chua cai Poppler -> winget install --id oschwartz10612.Poppler -e'); print('[OK] LibreOffice (.doc):', soffice or antiword) if (soffice or antiword) else print('[TUY CHON] Chua cai LibreOffice (doc file .doc cu) -> winget install --id TheDocumentFoundation.LibreOffice -e')"

echo.
echo ============================================================
echo   CAI DAT HOAN TAT! ^(Du lieu trong data\ luon duoc giu an toan^)
echo   Lan sau chi can nhap dup file: scripts\start_windows.bat
echo ============================================================
echo.
if "%NO_PAUSE%"=="0" pause

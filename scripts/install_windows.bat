@echo off
chcp 65001 >nul
setlocal
set "REPO_DIR=%~dp0.."
cd /d "%REPO_DIR%"

echo ============================================================
echo   CAI DAT PHAN MEM RA SOAT BMNN CONG THONG TIN DIEN TU
echo ============================================================
echo.

set "PY_CMD="
where py >nul 2>&1
if %errorlevel%==0 (
    py -3 --version >nul 2>&1
    if %errorlevel%==0 set "PY_CMD=py -3"
)
if "%PY_CMD%"=="" (
    where python >nul 2>&1
    if %errorlevel%==0 set "PY_CMD=python"
)

if "%PY_CMD%"=="" (
    echo [LOI] May tinh chua cai Python 3.10+.
    echo Vui long tai Python tai: https://www.python.org/downloads/
    echo Luu y: Tick chon "Add python.exe to PATH" khi cai dat, sau do chay lai file nay.
    echo.
    pause
    exit /b 1
)

echo [1/4] Kiem tra phien ban Python...
%PY_CMD% --version

if not exist "%REPO_DIR%\.venv\Scripts\python.exe" (
    echo [2/4] Dang tao moi truong ao .venv...
    %PY_CMD% -m venv "%REPO_DIR%\.venv"
    if errorlevel 1 (
        echo [LOI] Khong tao duoc moi truong ao .venv.
        pause
        exit /b 1
    )
) else (
    echo [2/4] Da co san moi truong ao .venv.
)

echo [3/4] Dang cai dat cac thu vien Python (mat khoang 1-2 phut)...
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
echo   KIEM TRA CONG CU OCR TIENG VIET (PDF SCAN)
echo ------------------------------------------------------------
where tesseract >nul 2>&1
if errorlevel 1 (
    if exist "C:\Program Files\Tesseract-OCR\tesseract.exe" (
        echo [OK] Tim thay Tesseract tai C:\Program Files\Tesseract-OCR\tesseract.exe
    ) else (
        echo [TUY CHON] Chua cai Tesseract OCR de doc PDF scan anh.
        echo   De cai nhanh tren Windows 10/11, mo PowerShell va chay:
        echo     winget install --id UB-Mannheim.TesseractOCR -e
        echo   (Trong trinh cai dat nho tick them goi ngon ngu Vietnamese / vie)
    )
) else (
    echo [OK] Da cai Tesseract OCR.
)

where pdftoppm >nul 2>&1
if errorlevel 1 (
    echo [TUY CHON] Chua cai Poppler (pdftoppm) de chuyen PDF scan sang anh.
    echo   De cai nhanh tren Windows 10/11, mo PowerShell va chay:
    echo     winget install --id oschwartz10612.Poppler -e
) else (
    echo [OK] Da cai Poppler (pdftoppm).
)

echo.
echo ============================================================
echo   CAI DAT HOAN TAT!
echo   Lan sau chi can nhap dup file: scripts\start_windows.bat
echo ============================================================
echo.
pause

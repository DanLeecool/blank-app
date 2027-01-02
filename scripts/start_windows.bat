@echo off
chcp 65001 >nul
setlocal
set "REPO_DIR=%~dp0.."
cd /d "%REPO_DIR%"

set "NEED_INSTALL=0"
if not exist "%REPO_DIR%\.venv\Scripts\python.exe" (
    set "NEED_INSTALL=1"
) else (
    "%REPO_DIR%\.venv\Scripts\python.exe" -c "import os, sys, streamlit; raise SystemExit(0 if os.path.normcase(os.path.realpath(sys.prefix)) == os.path.normcase(os.path.realpath('.venv')) else 1)" >nul 2>&1
    if errorlevel 1 set "NEED_INSTALL=1"
)

if "%NEED_INSTALL%"=="1" (
    echo [THONG BAO] Chua co moi truong .venv hoac thu muc vua duoc di chuyen.
    echo He thong se tu dong sua lai .venv ^(giu nguyen du lieu trong data\^)...
    echo.
    call "%REPO_DIR%\scripts\install_windows.bat" --no-pause
    if errorlevel 1 exit /b 1
)

powershell -NoProfile -Command "$c = New-Object Net.Sockets.TcpClient; try { $c.Connect('127.0.0.1', 8501); $c.Close(); exit 0 } catch { exit 1 }" >nul 2>&1
if %errorlevel%==0 (
    echo [THONG BAO] Phan mem dang chay san tai http://127.0.0.1:8501
    echo Dang mo trinh duyet...
    start "" "http://127.0.0.1:8501"
    timeout /t 3 >nul
    exit /b 0
)

echo ============================================================
echo   DANG KHOI DONG PHAN MEM RA SOAT BMNN...
echo   Dia chi: http://127.0.0.1:8501
echo   Trinh duyet se tu dong mo trong giay lat.
echo   ^(De tat phan mem, dong cua so nay hoac bam Ctrl+C^)
echo ============================================================
echo.
"%REPO_DIR%\.venv\Scripts\python.exe" -m streamlit run app.py --server.address 127.0.0.1 --server.port 8501 --server.headless false
pause

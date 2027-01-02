@echo off
chcp 65001 >nul
setlocal
set "REPO_DIR=%~dp0.."
cd /d "%REPO_DIR%"

if not exist "%REPO_DIR%\.venv\Scripts\python.exe" (
    echo [THONG BAO] Chua cai dat moi truong .venv.
    echo Vui long chay file scripts\install_windows.bat truoc!
    pause
    exit /b 1
)

echo Dang khoi dong phan mem tai http://127.0.0.1:8501 ...
echo (De tat phan mem, dong cua so nay hoac bam Ctrl+C)
echo.
"%REPO_DIR%\.venv\Scripts\python.exe" -m streamlit run app.py --server.address 127.0.0.1 --server.port 8501
pause

@echo off
REM Đặt lịch Windows Task Scheduler hàng tuần (chọn action: Start a program -> đường dẫn file này)
setlocal
set "REPO_DIR=%~dp0.."
cd /d "%REPO_DIR%"

if exist "%REPO_DIR%\.venv\Scripts\python.exe" (
    "%REPO_DIR%\.venv\Scripts\python.exe" -m bmnn_scanner scan --mode incremental
) else (
    python -m bmnn_scanner scan --mode incremental
)

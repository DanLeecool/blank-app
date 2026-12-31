#!/usr/bin/env bash
set -euo pipefail

# Đặt lịch Cron hàng tuần (ví dụ 06:00 sáng Thứ Hai):
# 0 6 * * 1 /path/to/repo/scripts/run_scan.sh >> /path/to/repo/data/cron.log 2>&1

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_DIR"

if [ -x "$REPO_DIR/.venv/bin/python" ]; then
  PY="$REPO_DIR/.venv/bin/python"
else
  PY="python3"
fi

"$PY" -m bmnn_scanner scan --mode incremental

#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_DIR"

if [ ! -x "$REPO_DIR/.venv/bin/python" ]; then
  echo "[THÔNG BÁO] Chưa có môi trường .venv. Hãy chạy ./scripts/install_macos_linux.sh trước." >&2
  exit 1
fi

echo "Đang khởi động phần mềm tại http://127.0.0.1:8501 ..."
exec "$REPO_DIR/.venv/bin/python" -m streamlit run app.py --server.address 127.0.0.1 --server.port 8501

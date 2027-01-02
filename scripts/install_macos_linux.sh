#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_DIR"

echo "============================================================"
echo "  CÀI ĐẶT PHẦN MỀM RÀ SOÁT BMNN CỔNG THÔNG TIN ĐIỆN TỬ"
echo "============================================================"

if ! command -v python3 >/dev/null 2>&1; then
  echo "[LỖI] Máy chưa cài python3 (cần Python 3.10+)." >&2
  exit 1
fi

echo "[1/4] Phiên bản Python: $(python3 --version)"

if [ ! -x "$REPO_DIR/.venv/bin/python" ]; then
  echo "[2/4] Đang tạo môi trường ảo .venv..."
  python3 -m venv "$REPO_DIR/.venv"
else
  echo "[2/4] Đã có sẵn môi trường ảo .venv."
fi

echo "[3/4] Đang cài đặt thư viện Python..."
"$REPO_DIR/.venv/bin/python" -m pip install --upgrade pip
"$REPO_DIR/.venv/bin/python" -m pip install -r requirements.txt

echo "[4/4] Khởi tạo CSDL SQLite và nạp bộ 24 quy tắc 33 danh mục BMNN..."
"$REPO_DIR/.venv/bin/python" -m bmnn_scanner init
"$REPO_DIR/.venv/bin/python" -m bmnn_scanner seed-bmnn-rules

echo ""
echo "--- Kiểm tra công cụ OCR tiếng Việt (tùy chọn cho PDF scan) ---"
if command -v tesseract >/dev/null 2>&1 && command -v pdftoppm >/dev/null 2>&1; then
  echo "[OK] Đã sẵn sàng Tesseract OCR và Poppler (pdftoppm)."
else
  echo "[TÙY CHỌN] Để bật OCR tiếng Việt cho PDF scan, cài thêm:"
  echo "  - Ubuntu/Debian: sudo apt-get install -y tesseract-ocr tesseract-ocr-vie poppler-utils"
  echo "  - macOS (Homebrew): brew install tesseract tesseract-lang poppler"
fi

echo ""
echo "============================================================"
echo "  CÀI ĐẶT HOÀN TẤT!"
echo "  Chạy phần mềm bằng lệnh: ./scripts/start_macos_linux.sh"
echo "============================================================"

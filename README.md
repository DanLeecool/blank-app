# Hệ thống rà soát từ khóa BMNN trên Cổng thông tin điện tử

Công cụ chạy **nội bộ trên máy tính cá nhân** (Windows / Linux, 1 người dùng trên `127.0.0.1`) giúp định kỳ hàng tuần rà soát ~20–100 Cổng thông tin điện tử nhằm phát hiện sớm nội dung/tài liệu có dấu hiệu Bí mật nhà nước (BMNN) để kịp thời xác minh và khắc phục.

> **Cảnh báo bảo mật quan trọng:** Repository GitHub này ở chế độ **PUBLIC**. Tuyệt đối **KHÔNG** commit/push dữ liệu thật: danh sách cổng nhạy cảm, bộ từ khóa nghiệp vụ, file `.env`, `data/scanner.db`, hay các báo cáo trong `data/reports/`. File [.gitignore](.gitignore) đã được cấu hình chặn sẵn `data/`, `config/`, `reports/`, `*.db`, `*.sqlite*`, `.env`, và `*.xlsx` (trừ file mẫu minh họa trong `templates/`).

## Tính năng chính

- Quét **HTML** và **file đính kèm có sẵn chữ**: `.pdf` (đọc cả metadata và phát hiện trang scan lẻ trong PDF nhiều trang), `.docx` (gồm header/footer trang đầu & chẵn, bảng lồng, **text box trôi `w:txbxContent`** và metadata), `.doc` (qua LibreOffice headless profile cô lập hoặc `antiword` nếu có), `.xlsx`, `.xls`, và giải nén an toàn `.zip` (chống Zip Slip / Zip Bomb, tối đa 50 MB / 30 file, bỏ qua `.zip` có mật khẩu).
- Phát hiện và khử trùng các mục **cần kiểm tra thủ công** (`unparsed_items`): PDF scan ít chữ (`needs_ocr`), `.rar`, `.doc` thiếu converter, file vượt dung lượng, trang SPA render JS, lỗi HTTP/TLS.
- Thiết kế mở sẵn giao diện `OcrProvider` trong `bmnn_scanner/extractors/base.py` để gắn OCR tiếng Việt (Tesseract/PaddleOCR) ở phiên bản sau.
- So khớp tiếng Việt chuẩn `NFC`, tách rõ `exact` (đứng độc lập — giảm báo nhầm nhãn `"MẬT"`), `phrase`, và `regex`; hỗ trợ không phân biệt dấu (`đ`/`d`) và **ngoại lệ cục bộ ±80 ký tự**. Bộ mẫu [keywords_example.xlsx](templates/keywords_example.xlsx) đi kèm các quy tắc ưu tiên cao (`TUYỆT MẬT`, `TỐI MẬT`, `MẬT`, `lưu hành nội bộ`, `cao điểm`, `trấn áp`, `phòng thủ`, và tổ hợp regex `BM-11`).
- Hai chế độ quét: **định kỳ (`incremental`)** kiểm tra `base_url` trước rồi mới đọc `seed_paths`/sitemap/RSS, giữ dấu `/` khi server redirect (tránh vòng lặp `Too many redirects`), giới hạn tổng số request mỗi cổng, kiểm tra lại cảnh báo đang mở (gắn cờ *"Nghi đã gỡ — chờ xác nhận"* khi trả `404`/`410` hoặc sửa nội dung tại chỗ `200 OK`), và **quét sâu (`deep`)**, kèm cờ `--force-rescan`.
- Xuất báo cáo cục bộ **Excel (`.xlsx`, 4 sheet, chống formula injection)** và **HTML offline tự chứa (chống XSS)**; tự dọn báo cáo cũ theo `report_retention_days` (mặc định `90` ngày, `0` = không xóa).
- Tùy chọn gửi cảnh báo nhanh qua **Email SMTP / Telegram Bot** (mặc định tắt): **kèm URL gốc** (`notify_include_url = true`), **ẩn từ khóa gốc** (`notify_redact_keyword = true`), **không bao giờ** gửi trích đoạn (`snippet`) hay file báo cáo đính kèm.
- Giao diện web cục bộ **Streamlit** (`127.0.0.1`) + **CLI** dùng chung khóa `data/.scan.lock` (tự thu hồi lock cũ/PID chết).

## 1. Cài đặt

```bash
python3 -m venv .venv
# Linux/macOS:
source .venv/bin/activate
# Windows (PowerShell):
# .venv\Scripts\Activate.ps1

pip install -r requirements.txt
python -m bmnn_scanner init
```

- **Hỗ trợ đọc file `.doc` cũ (tùy chọn):** Cài **LibreOffice** (`soffice`) trên Windows hoặc Linux (trên Linux có thể dùng `sudo apt-get install libreoffice` hoặc `antiword`). Nếu chưa cài, file `.doc` vẫn được ghi vào tab *Cần kiểm tra thủ công* để rà soát tay.
- **Vị trí mạng:** Nên chạy trên máy/VPS tại Việt Nam để tránh các cổng `.gov.vn` chặn hoặc bóp băng thông IP nước ngoài.

## 2. Cấu hình bí mật thông báo (tùy chọn)

Sao chép [.env.example](.env.example) thành `.env` tại thư mục gốc và điền khi bạn muốn bật Email hoặc Telegram:

```env
SMTP_PASSWORD=mat-khau-ung-dung-email
TELEGRAM_BOT_TOKEN=token-bot-telegram
```

Mật khẩu/token **chỉ đọc từ `.env` hoặc biến môi trường**, không bao giờ lưu vào SQLite.

## 3. Khởi chạy giao diện Streamlit (127.0.0.1)

```bash
streamlit run app.py --server.address 127.0.0.1
```

Trên giao diện có 6 mục:
1. **Tổng quan:** KPI và lịch sử các đợt quét.
2. **Cảnh báo & Xử lý:** Lọc, cập nhật trạng thái (`Mới` → `Đang xác minh` → `Báo nhầm` / `Đã gỡ`), ghi chú, tải báo cáo Excel/HTML.
3. **Cần kiểm tra thủ công:** Duyệt PDF scan và file lỗi đã khử trùng.
4. **Danh sách cổng:** Thêm/sửa/bật/tắt, cấu hình `verify_tls`/`seed_paths`/`allowed_asset_domains`, Import/Export Excel (`upsert` theo `base_url`).
5. **Bộ từ khóa & Ngoại lệ:** Quản lý quy tắc, **dán văn bản để thử nghiệm nhanh**, Import/Export Excel (`upsert` theo `rule_code`).
6. **Chạy rà soát & Cài đặt:** Chạy quét trực tiếp, bật/tắt thông báo và các cờ bảo mật (`store_snippets`, `notify_include_url`, `notify_redact_keyword`, `report_retention_days`), nút gửi thử thông báo.

## 4. Đặt lịch tự động 1 lần/tuần

### Linux (Cron)
```bash
chmod +x scripts/run_scan.sh
crontab -e
# Ví dụ 06:00 sáng Thứ Hai hàng tuần:
0 6 * * 1 /duong-dan/toi/repo/scripts/run_scan.sh >> /duong-dan/toi/repo/data/cron.log 2>&1
```

### Windows (Task Scheduler)
1. Mở **Task Scheduler** → **Create Basic Task...**
2. Đặt lịch **Weekly** (ví dụ sáng Thứ Hai 08:00).
3. Action: **Start a program** → trỏ tới `scripts\run_scan.bat`.

## 5. Các lệnh CLI thường dùng

```bash
python -m bmnn_scanner init
python -m bmnn_scanner import-portals templates/portals_example.xlsx
python -m bmnn_scanner import-keywords templates/keywords_example.xlsx
python -m bmnn_scanner scan --mode incremental
python -m bmnn_scanner scan --mode deep --force-rescan
python -m bmnn_scanner export
python -m bmnn_scanner test-notify
```

## 6. Kiểm thử

```bash
python3 -m pytest -v
```

# Hệ thống rà soát từ khóa BMNN trên Cổng thông tin điện tử

Công cụ chạy **nội bộ trên máy tính cá nhân** (Windows / Linux, 1 người dùng trên `127.0.0.1`) giúp định kỳ hàng tuần rà soát ~20–100 Cổng thông tin điện tử nhằm phát hiện sớm nội dung/tài liệu có dấu hiệu Bí mật nhà nước (BMNN) để kịp thời xác minh và khắc phục.

> **Cảnh báo bảo mật quan trọng:** Repository GitHub này ở chế độ **PUBLIC**. Tuyệt đối **KHÔNG** commit/push dữ liệu thật: danh sách cổng nhạy cảm, bộ từ khóa nghiệp vụ, file `.env`, `data/scanner.db`, hay các báo cáo trong `data/reports/`. File [.gitignore](.gitignore) đã được cấu hình chặn sẵn `data/`, `config/`, `reports/`, `*.db`, `*.sqlite*`, `.env`, và `*.xlsx` (trừ file mẫu minh họa trong `templates/`).

## Tính năng chính

- Quét **HTML** và **file đính kèm có sẵn chữ**: `.pdf` (đọc cả metadata và phát hiện trang scan lẻ trong PDF nhiều trang), `.docx` (gồm header/footer trang đầu & chẵn, bảng lồng, **text box trôi `w:txbxContent`** và metadata), `.doc` (qua LibreOffice headless profile cô lập hoặc `antiword` nếu có), `.xlsx`, `.xls`, và giải nén an toàn `.zip` (chống Zip Slip / Zip Bomb, tối đa 50 MB / 30 file, bỏ qua `.zip` có mật khẩu).
- Phát hiện và khử trùng các mục **cần kiểm tra thủ công** (`unparsed_items`): PDF scan ít chữ (`needs_ocr`), `.rar`, `.doc` thiếu converter, file vượt dung lượng, trang SPA render JS, lỗi HTTP/TLS.
- **OCR tiếng Việt tích hợp sẵn (`TesseractOcrProvider`)** cho PDF scan ảnh và PDF hỗn hợp: tăng cường tương phản kênh màu `min(R,G,B)` để giữ sắc nét **dấu đỏ chỉ độ mật** (`TUYỆT MẬT`, `TỐI MẬT`, `MẬT`, `BẢN IN VĂN BẢN ĐIỆN TỬ BMNN`) trên nền giấy trắng, đồng thời đọc cả **trang đầu và 2 trang cuối** của PDF nhiều trang để không bỏ sót dòng *"Lưu hành nội bộ / Không phổ biến trên các phương tiện thông tin đại chúng"* ở khu vực ký tên và phụ lục.
- **Bộ 24 quy tắc chuẩn từ 33 danh mục BMNN công khai (cập nhật 2026–2027 theo Luật Bảo vệ BMNN số `117/2025/QH15` và `QĐ 54/2026/QĐ-TTg`):**
  - *Tầng 1 (`BM-01`..`BM-14`):* Mẫu dấu cũ & mới 2026 (`BẢN SAO BMNN`, `BẢN IN VĂN BẢN ĐIỆN TỬ BMNN`, `THỜI HẠN BẢO VỆ BMNN`, `TÀI LIỆU THU HỒI`), khuyến cáo cấm phổ biến báo chí/Internet, số ký hiệu văn bản đuôi mật (`.../CV-M`, `.../KH-M`, `.../ĐM`).
  - *Tầng 2 (`BM-15`..`BM-24`):* Luật tổ hợp ngữ cảnh 2 vế theo **8 trục nội dung cốt lõi** (Đảng/BCĐ 35, Tổ chức cán bộ & BVCTNB, lộ danh tính người tố cáo, thanh tra/kiểm toán/tố tụng đặc biệt, tác chiến phòng thủ/điểm nóng ANTT, bản vẽ kỹ thuật trụ sở/kho trọng yếu, tài chính QP-AN/dự trữ/tranh chấp quốc tế, bản đồ nguyên thủy/KH&CN chiến lược, đề thi chưa công khai, y tế/cốt cán tôn giáo–dân tộc).
  - *Tầng 4 (Lọc ngữ cảnh công khai):* Tự động hạ mức ưu tiên (không bỏ qua) đối với trang tuyên truyền/tập huấn Luật Bảo vệ BMNN, quy chế quản lý văn bản mật công khai hoặc chuyên mục lấy ý kiến góp ý dự thảo VBQPPL, trong khi giữ nguyên mức **Cao** cho số ký hiệu mật (`BM-14`) và thông tin người tố cáo (`BM-17`).
- So khớp tiếng Việt chuẩn `NFC`, tách rõ `exact` (đứng độc lập — giảm báo nhầm nhãn `"MẬT"`), `phrase`, và `regex`; hỗ trợ không phân biệt dấu (`đ`/`d`) và **ngoại lệ cục bộ ±80 ký tự**. Bộ mẫu [keywords_example.xlsx](templates/keywords_example.xlsx) và lệnh `seed-bmnn-rules` luôn đồng bộ với `bmnn_scanner/rule_pack.py`.
- **Cơ chế bỏ qua tài liệu đã quét 3 lớp (`skip_scanned_mode`):** Mặc định ở chế độ `strict`, các đợt rà soát sau bỏ qua hoàn toàn (0 HTTP, 0 OCR) bài viết chi tiết HTML và tệp đính kèm đã quét thành công trước đó (trong khi vẫn quét trang chủ/chuyên mục để phát hiện tài liệu mới và vẫn kiểm tra nhẹ các cảnh báo đang mở); bổ sung mã băm nhị phân `raw_sha256` + bộ đệm OCR dùng chung giữa các cổng (`scanned_blobs`) và tùy chọn `etag_check` / `off` cùng nút/lệnh xóa lịch sử `clear-history`.
- Hai chế độ quét: **định kỳ (`incremental`)** ưu tiên link văn bản/tệp đính kèm theo hàng đợi ưu tiên, kiểm tra `base_url` trước rồi mới đọc `seed_paths`/sitemap/RSS, hỗ trợ fallback Chrome headless cho trang SPA (`enable_js_render_fallback`), kiểm tra lại cảnh báo đang mở (gắn cờ *"Nghi đã gỡ — chờ xác nhận"* khi trả `404`/`410` hoặc sửa nội dung tại chỗ `200 OK`), và **quét sâu (`deep`)**, kèm cờ `--force-rescan` và `--ocr`.
- Xuất báo cáo cục bộ **Excel (`.xlsx`, chống formula injection)** và **HTML offline tự chứa (chống XSS)**; tự dọn báo cáo cũ theo `report_retention_days` (mặc định `90` ngày, `0` = không xóa).
- Tùy chọn gửi cảnh báo nhanh qua **Email SMTP / Telegram Bot** (mặc định tắt): **kèm URL gốc** (`notify_include_url = true`), **ẩn từ khóa gốc** (`notify_redact_keyword = true`), **không bao giờ** gửi trích đoạn (`snippet`) hay file báo cáo đính kèm.
- Giao diện web cục bộ **Streamlit dạng bảng tính Google Sheets** (`127.0.0.1`) + **CLI** dùng chung khóa `data/.scan.lock` (tự thu hồi lock cũ/PID chết).

## 1. Cài đặt

### Cách dễ nhất trên Windows (Bộ cài `.exe` — không cần Python, có icon Desktop)
1. Mở mục **Releases** trên GitHub của kho này và tải:
   - **`Setup-BMNN-Scanner.exe`** *(khuyên dùng)* — cài đặt chuẩn (`Next → Finish`), tự tạo biểu tượng **Rà soát BMNN** ngoài màn hình Desktop và Start Menu, **tích hợp sẵn OCR tiếng Việt (Tesseract `vie` + Poppler)**, mở trong **cửa sổ ứng dụng riêng biệt** không hiện cửa sổ CMD đen, có icon ở khay hệ thống cạnh đồng hồ.
   - Hoặc **`BMNN-Scanner-Portable-Windows.zip`** — giải nén ra bất kỳ thư mục/USB nào rồi nháy đúp `BMNN-Scanner.exe` (lưu `data\` ngay cạnh file `.exe`).
2. Nếu Windows SmartScreen hiện cảnh báo *"Windows protected your PC"* ở lần chạy đầu (do chưa có chứng chỉ ký số thương mại), bấm **More info → Run anyway**.
3. Dữ liệu mặc định lưu riêng tại `%LOCALAPPDATA%\BMNN-Scanner\data\` nên cập nhật/gỡ cài đặt không làm mất dữ liệu.

### Cách chạy từ mã nguồn (1 chạm)
- **Windows:** Tải mã nguồn về máy (nhấn **Code → Download ZIP** trên GitHub rồi giải nén, hoặc `git clone`), sau đó:
  1. Nhấp đúp **`scripts\install_windows.bat`** (tự tạo `.venv`, cài thư viện, khởi tạo DB và nạp sẵn bộ 24 quy tắc 33 danh mục BMNN, kiểm tra Tesseract OCR / Poppler / LibreOffice).
  2. Mỗi lần sử dụng, nhấp đúp **`scripts\start_windows.bat`** — phần mềm tự kiểm tra/sửa `.venv` nếu bạn vừa chuyển thư mục (luôn giữ nguyên dữ liệu trong `data\`), phát hiện cổng `8501` đã mở và **tự động mở trình duyệt** tại `http://127.0.0.1:8501`.
- **macOS / Linux:**
  ```bash
  chmod +x scripts/install_macos_linux.sh scripts/start_macos_linux.sh
  ./scripts/install_macos_linux.sh
  ./scripts/start_macos_linux.sh
  ```

### Cách thủ công (CLI)
```bash
python3 -m venv .venv
# Linux/macOS:
source .venv/bin/activate
# Windows (PowerShell):
# .venv\Scripts\Activate.ps1

pip install -r requirements.txt
python -m bmnn_scanner init
python -m bmnn_scanner seed-bmnn-rules
```

- **Hỗ trợ OCR tiếng Việt cho PDF scan (khuyến nghị):**
  - Linux (Ubuntu/Debian): `sudo apt-get install -y tesseract-ocr tesseract-ocr-vie poppler-utils`
  - macOS (Homebrew): `brew install tesseract tesseract-lang poppler`
  - Windows: cài **Tesseract OCR** (`winget install --id UB-Mannheim.TesseractOCR -e`, chọn gói ngôn ngữ `Vietnamese / vie`) và **Poppler** (`winget install --id oschwartz10612.Poppler -e`). Ứng dụng tự dò cả đường dẫn cài đặt của WinGet / Program Files / Chocolatey. Sau đó bật *"Bật OCR tiếng Việt (Tesseract)"* trong tab Cài đặt hoặc truyền cờ `--ocr`.
- **Hỗ trợ đọc file `.doc` cũ (tùy chọn):** Cài **LibreOffice** (`soffice`) trên Windows (`winget install --id TheDocumentFoundation.LibreOffice -e`) hoặc Linux (có thể dùng `sudo apt-get install libreoffice` hoặc `antiword`). Nếu chưa cài, file `.doc` vẫn được ghi vào tab *Kiểm tra thủ công* để rà soát tay.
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

Trên giao diện dạng bảng tính có các sheet chính (hiển thị giờ Việt Nam `UTC+7` và hướng dẫn từng bước khi DB trống):
1. **Ma trận Cổng thông tin:** Tổng quan trạng thái từng cổng qua từng đợt rà soát, lọc theo nhóm cổng (Sở/Ban/ngành, Xã/Phường, Đảng/MTTQ/Đoàn thể...), kiểm tra link chi tiết, xuất Excel ma trận.
2. **Cảnh báo & Xử lý:** Bộ lọc nhanh 1 chạm (*Tất cả đang mở*, *Dấu mật & Cấm phổ biến*, *Chỉ tệp PDF/DOCX*, *Mức Cao*, *Nghi đã gỡ*), **xử lý hàng loạt** (*Báo nhầm / Đang xác minh / Đã gỡ*), xuất **Excel danh sách đã lọc**, báo cáo HTML/Excel đầy đủ.
3. **Kiểm tra thủ công:** Thẻ KPI theo lý do, tìm kiếm & lọc theo cổng, **cập nhật hàng loạt** PDF scan chưa OCR và file lỗi đã khử trùng.
4. **Danh sách cổng:** Tải file mẫu Excel ngay trong giao diện, tìm kiếm, thêm/sửa/bật/tắt, cấu hình `verify_tls`/`seed_paths`/`allowed_asset_domains`, Import/Export Excel (`upsert` theo `base_url`), xóa có bước xác nhận an toàn.
5. **Từ khóa & Ngoại lệ:** Nút 1-chạm nạp bộ **24 quy tắc 33 danh mục BMNN**, bật/tắt & chỉnh sửa mức độ/ghi chú trực tiếp trong bảng, xóa an toàn, dán văn bản thử nghiệm nhanh (hiển thị cả ngữ cảnh Tầng 4), Import/Export Excel (`upsert` theo `rule_code`).
6. **Chạy quét & Cài đặt:** Chạy quét trực tiếp, nút **OCR PDF scan tồn đọng**, thẻ **Sức khỏe hệ thống** (DB, OCR `vie`, Poppler, LibreOffice, Chrome), **Sao lưu `.zip` & Khôi phục `.zip`/`.db` ngay trong giao diện** (tự kiểm tra toàn vẹn & lưu `.bak`), nén dọn DB (`VACUUM`), chế độ bỏ qua tài liệu đã quét (`strict`/`etag_check`/`off`), cài đặt SMTP/Telegram gọn gàng.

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
python -m bmnn_scanner seed-bmnn-rules
python -m bmnn_scanner import-portals templates/portals_example.xlsx
python -m bmnn_scanner import-keywords templates/keywords_example.xlsx
python -m bmnn_scanner scan --mode incremental --ocr
python -m bmnn_scanner ocr-backlog
python -m bmnn_scanner scan --mode deep --force-rescan --ocr
python -m bmnn_scanner clear-history [--portal-id ID] [--files-only]
python -m bmnn_scanner export
python -m bmnn_scanner test-notify
```

## 6. Kiểm thử

```bash
python3 -m pytest -v
```

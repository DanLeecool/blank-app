# Thiết kế: Hệ thống rà soát từ khóa BMNN trên Cổng thông tin điện tử

**Ngày:** 2026-12-31  
**Trạng thái:** Bản v1.2 (đã cập nhật đầy đủ lựa chọn 1, 2, 3, 4a) — chờ duyệt triển khai  
**Repository hiện tại:** `DanLeecool/blank-app` (lưu ý: đang ở chế độ **PUBLIC** — đã dọn file template cũ, chỉ lưu mã nguồn khung, tuyệt đối không lưu dữ liệu thật)

---

## 1. Mục tiêu và lý do thực hiện (Intent & Why)

Xây dựng công cụ nội bộ chạy định kỳ để tự động rà soát khoảng **20–100 Cổng thông tin điện tử** theo bộ từ khóa nghiệp vụ nhằm phát hiện sớm các trường hợp vô tình đăng tải nội dung hoặc tài liệu có dấu hiệu **Bí mật nhà nước (BMNN)**, giúp đơn vị chủ động xác minh và có biện pháp khắc phục kịp thời.

Công cụ ưu tiên:
- Giảm bỏ sót ở các **tài liệu văn bản đính kèm** (PDF có lớp chữ, Word `.doc`/`.docx`, Excel `.xlsx`/`.xls`, và tùy chọn nén `.zip` không mật khẩu) — nơi công văn, phụ lục thường bị đăng nhầm.
- Giảm **cảnh báo nhầm (false positive)** do các cụm từ phổ biến (ví dụ: `"mật khẩu"`, `"bảo mật thông tin"`, `"Luật Bảo vệ bí mật nhà nước"`).
- Đảm bảo **an toàn thông tin** ngay từ kiến trúc: không đẩy danh sách cổng nhạy cảm, bộ từ khóa nghiệp vụ, tài liệu tải về hay trích đoạn nội dung nhạy cảm ra repo công khai hoặc dịch vụ thông báo bên ngoài.

---

## 2. Phạm vi: Goals / Non-goals / Anti-goals

### Goals (Trong phạm vi v1)
- Quét nội dung HTML và file đính kèm có lớp chữ (`.pdf`, `.docx`, `.doc`, `.xlsx`, `.xls`) từ 20–100 cổng thông tin; giải nén an toàn `.zip` (giới hạn dung lượng và số file, chống Zip Slip / Zip Bomb) để đọc các định dạng trên bên trong *(mặc định của builder)*.
- Thiết kế module trích xuất có giao diện mở (`OcrProvider`) để dễ gắn OCR tiếng Việt cho PDF/ảnh scan ở giai đoạn sau; trong v1 phải **phát hiện, lưu vết không trùng lặp và liệt kê riêng** các PDF scan/ít chữ, `.rar` hoặc file lỗi để người dùng biết còn mục cần rà soát thủ công.
- Hỗ trợ 2 chế độ quét:
  - **Định kỳ (`incremental`):** ưu tiên trang chủ, `seed_paths`, RSS/sitemap (nếu có), bài viết mới ở độ sâu 1 và file đính kèm trên các bài đó; bỏ qua URL đã quét mà nội dung không đổi (`ETag`/`Last-Modified`/`content_hash`); đồng thời luôn **kiểm tra lại các URL đang có cảnh báo mở (`new`/`investigating`)**.
  - **Quét sâu (`deep`):** duyệt liên kết nội bộ cùng domain theo `max_depth` và `max_pages` cấu hình riêng cho từng cổng.
  - Hỗ trợ cờ **`--force-rescan`** (CLI và giao diện) để đánh giá lại các URL đã quét sau khi chỉnh sửa bộ từ khóa hoặc ngoại lệ.
- Lưu vết và quản lý quy trình khắc phục bằng SQLite: `Mới` → `Đang xác minh` → `Báo nhầm` | `Đã gỡ`, kèm ghi chú người xử lý. Khi phát hiện URL cảnh báo trả `404`/`410` hoặc không còn khớp từ khóa, hệ thống **chỉ gắn cờ `"Nghi đã gỡ — chờ xác nhận"`**, không tự ý đóng thành `Đã gỡ`.
- Luôn xuất báo cáo đầy đủ cục bộ sau mỗi đợt quét: **Excel (`.xlsx`)** và **HTML tự chứa** (mở offline bằng trình duyệt, không phụ thuộc CDN), kèm tùy chọn tự xóa báo cáo cũ sau N ngày (`report_retention_days`).
- Tùy chọn gửi cảnh báo nhanh qua **Email (SMTP)** hoặc **Telegram Bot**, **mặc định tắt**. Theo lựa chọn **4a** của người dùng: cảnh báo **kèm URL gốc** để mở kiểm tra nhanh (`notify_include_url = true`), vẫn **ẩn từ khóa gốc** (`notify_redact_keyword = true`) và tuyệt đối không gửi trích đoạn/file đính kèm.
- Giao diện quản trị nội bộ **Streamlit** (`127.0.0.1`) + điểm chạy **CLI** phục vụ đặt lịch tự động trên Windows (Task Scheduler) hoặc Linux (Cron).

### Non-goals (Ngoài phạm vi v1)
- Chưa thực hiện OCR tiếng Việt cho file PDF scan và ảnh (`.jpg`, `.png`).
- Chưa giải nén `.rar` (phụ thuộc binary bên ngoài bản quyền riêng); các file `.rar` được đưa vào bảng `unparsed_items` để kiểm tra thủ công.
- Chưa chạy trình duyệt headless (Playwright/Selenium) cho cổng SPA phụ thuộc hoàn toàn vào JavaScript hoặc link `__doPostBack`; gắn cảnh báo `js_warning` khi phát hiện trang HTML rỗng có dấu hiệu SPA.
- Chưa hỗ trợ đăng nhập/xác thực vào cổng nội bộ cần tài khoản.
- Chưa có hệ thống phân quyền nhiều người dùng (multi-user auth) trực tiếp trong Streamlit; nếu mở cho nhóm trên VPS cần đặt sau SSH tunnel / VPN / reverse proxy có auth.
- Không quét xuyên ra domain bên ngoài cổng được cấu hình (trừ domain phụ/CDN khai báo tường minh trong `allowed_asset_domains`).

### Anti-goals (Tránh tuyệt đối — lỗi nghiêm trọng dù chạy được)
- **Không commit hoặc đẩy dữ liệu thật** (danh sách cổng nhạy cảm, bộ từ khóa nghiệp vụ, `.env`, DB SQLite, báo cáo) lên repo Git công khai `DanLeecool/blank-app`.
- **Không gửi trích đoạn văn bản hoặc file báo cáo đính kèm** qua Email/Telegram (có tùy chọn tắt gửi URL nếu sau này cần).
- **Không lưu trữ tích lũy** các file PDF/Word/Excel/ZIP tải về trên ổ đĩa; đọc trong bộ nhớ hoặc thư mục tạm rồi xóa ngay trong khối `finally`.
- **Không gây quá tải cho cổng thông tin** (luôn giới hạn tốc độ truy cập và chỉ 1 luồng tại một thời điểm trên mỗi domain).

---

## 3. Ràng buộc & giả định kỹ thuật (Constraints)

1. **Bảo mật repo công khai:** `DanLeecool/blank-app` là repo `PUBLIC` (đã xác nhận dọn template cũ và giữ `.git`). `.gitignore` phải chặn toàn bộ `data/`, `config/`, `reports/`, `*.db`, `*.sqlite*`, `.env`, `*.xlsx` (chỉ cho phép file mẫu minh họa trong `templates/`). Không commit bất kỳ dữ liệu thật nào.
2. **Vị trí mạng & môi trường chạy:** Nhiều cổng `.gov.vn` chặn/bóp băng thông IP nước ngoài nên công cụ được thiết kế chạy cục bộ trên **máy/VPS đặt tại Việt Nam** (hỗ trợ cả **Windows** và **Linux**), **1 người dùng duy nhất** mở trên `127.0.0.1` (đã xác nhận — không cần hệ thống đăng nhập trong Streamlit).
3. **Tần suất vận hành mục tiêu:** Chạy định kỳ **1 lần/tuần** (đã xác nhận) — do đó ưu tiên mức quét lịch sự cho các cổng (`rate_limit_sec = 1.0`, `max_concurrent_portals = 4`) và ngân sách trang đủ rộng (`incremental_max_pages = 40`) để không bỏ sót bài mới trong cả tuần.
4. **Chứng chỉ SSL/TLS trên cổng cũ:** Mặc định luôn `verify_tls=True`, cho phép tắt theo từng cổng khi quản trị viên chủ động cấu hình (hiển thị cảnh báo rõ trên giao diện).
5. **File Word nhị phân cũ (`.doc`):** Định dạng OLE2 không đọc được bằng `python-docx`. Sử dụng adapter gọi LibreOffice headless (`soffice --headless --convert-to docx`, hỗ trợ cả Windows và Linux) trong thư mục tạm rồi xóa ngay; trên Linux hỗ trợ fallback `antiword` nếu có. Nếu máy chạy chưa cài converter, ghi nhận rõ vào `unparsed_items` với `reason = "unsupported_no_converter"`.
6. **Đặc thù từ ghép tiếng Việt:** Tiếng Việt tách âm tiết bằng khoảng trắng, nên regex `\b` **không thể** tự chặn `"mật"` khớp `"mật khẩu"`, `"bảo mật"`, `"mật độ"`, `"mật thiết"`. Thay vì kéo thư viện NLP nặng ở v1, công cụ tách rõ kiểu khớp `exact` (chỉ khớp token/dòng/ô/tiêu đề đứng độc lập) so với `phrase` (cụm nhiều từ), kết hợp bộ ngoại lệ khởi tạo sẵn (`exclusions`) áp dụng theo cửa sổ cục bộ ±80 ký tự.
7. **Không chứa dữ liệu mật trong mã nguồn:** Các file trong `templates/` chỉ dùng nhãn pháp lý phổ thông mang tính minh họa (`TUYỆT MẬT`, `TỐI MẬT`, `MẬT`, ngoại lệ `"Luật Bảo vệ bí mật nhà nước"`, `"mật khẩu"`...).

---

## 4. Các phương án đã cân nhắc (Approaches)

| Phương án | Mô tả | Ưu / Nhược điểm | Kết quả |
|---|---|---|---|
| **Cách A: Python CLI + Excel + SQLite** | Cấu hình bằng Excel, chạy bằng CLI/Task Scheduler/Cron, xuất Excel/HTML + tùy chọn cảnh báo. | Nhẹ, ổn định, bảo mật nội bộ tốt; thiếu màn hình trực quan duyệt cảnh báo và cập nhật trạng thái khắc phục. | Không chọn. |
| **Cách B: Lõi Python CLI + Giao diện Web nội bộ Streamlit** | Dùng chung lõi quét/lưu vết/xuất báo cáo như Cách A, bọc thêm UI Streamlit chạy `127.0.0.1` để quản lý cổng/từ khóa, bấm quét, lọc cảnh báo và theo dõi tiến độ xử lý (`Mới` → `Đã gỡ`). | Vừa chạy ngầm định kỳ tốt qua CLI, vừa trực quan cho quy trình khắc phục; 100% dữ liệu nằm nội bộ. | **Đã chọn.** |
| **Cách C: GitHub Actions (repo private)** | Chạy Python theo lịch trên máy chủ GitHub. | Không cần bật máy; rủi ro lớn bị cổng `.gov.vn` chặn IP nước ngoài và không phù hợp khi đơn vị hạn chế đưa dữ liệu liên quan BMNN lên cloud nước ngoài. | Loại bỏ. |

---

## 5. Kiến trúc tổng thể

```mermaid
flowchart LR
    UI["Giao diện Streamlit<br/>(127.0.0.1)"] --> CORE["bmnn_scanner Core"]
    CLI["CLI / Cron /<br/>Task Scheduler"] --> CORE
    XLS_IN["Import/Export Excel<br/>(upsert khóa tự nhiên)"] <--> DB[("SQLite<br/>data/scanner.db")]
    CORE <--> DB
    CORE --> CRAWL["Crawler & Fetcher<br/>(lịch sự, 1 luồng/domain)"]
    CRAWL --> PARSE["Extractors<br/>HTML / PDF / DOCX / DOC / XLSX / XLS / ZIP"]
    PARSE --> OCR["OcrProvider Hook<br/>(Stub v1, mở rộng v2)"]
    PARSE --> MATCH["Bộ so khớp tiếng Việt<br/>(NFC, exact/phrase/regex, ngoại lệ ±80 ký tự)"]
    MATCH --> DB
    CORE --> EXP["Xuất báo cáo cục bộ<br/>Excel (.xlsx) + HTML offline"]
    CORE --> NOTIFY["Notifier tùy chọn<br/>Email SMTP / Telegram<br/>(URL + metadata, không snippet)"]
    ENV[".env cục bộ"] --> NOTIFY
```

### Quy ước nguồn dữ liệu chuẩn (Single Source of Truth)
- **SQLite (`data/scanner.db`)** là nguồn dữ liệu chuẩn duy nhất khi vận hành.
- **Import Excel thực hiện `upsert` theo khóa tự nhiên** (không xóa dòng vắng mặt trong file Excel và **không làm thay đổi `id` nội bộ** để bảo toàn lịch sử xử lý `false_positive`/`resolved`):
  - `portals`: khớp theo `base_url` chuẩn hóa.
  - `keywords`: khớp theo `rule_code`.
  - `exclusions`: khớp theo `(normalized_phrase, rule_code_or_global)`.

---

## 6. Thiết kế chi tiết các thành phần

### 6.1. Mô hình dữ liệu SQLite (`data/scanner.db`)

- `portals`: `id`, `name`, `base_url` (UNIQUE sau chuẩn hóa), `enabled`, `scan_mode_default`, `incremental_max_pages` (mặc định `40`), `max_depth` (mặc định `2`, dùng cho `deep`), `max_pages` (mặc định `100`, dùng cho `deep`), `rate_limit_sec` (mặc định `1.0`), `verify_tls` (mặc định `1`), `allowed_asset_domains` (JSON list), `seed_paths` (JSON list), `last_scanned_at`, `created_at`.
- `keywords`: `id`, `rule_code` (UNIQUE, ví dụ `BM-01` để ẩn từ khóa gốc khi gửi cảnh báo), `label`, `pattern`, `match_type` (`exact` | `phrase` | `regex`), `severity` (`high` | `medium` | `low`), `accent_sensitive` (`0` | `1`), `case_sensitive` (`0` | `1`), `target_scope` (`all` | `html` | `attachment`), `enabled`, `note`.
- `exclusions`: `id`, `phrase`, `normalized_phrase`, `applies_to_keyword_id` (nullable = toàn cục), `is_regex`, `enabled`, `note`.
- `scan_runs`: `id`, `started_at`, `finished_at`, `mode` (`incremental` | `deep`), `force_rescan` (`0` | `1`), `triggered_by` (`cli` | `ui`), `status` (`running` | `completed` | `partial` | `failed`), `portals_total`, `pages_scanned`, `files_scanned`, `findings_new`, `findings_removed_suspected`, `needs_ocr_count`, `errors_count`, `report_xlsx_path`, `report_html_path`.
- `seen_urls`: `portal_id`, `url` (canonicalized), `url_type` (`html` | `file`), `etag`, `last_modified`, `content_hash` (SHA-256 của văn bản trích xuất), `first_seen_at`, `last_checked_at`, `last_status`, `error_message`. Khóa chính `(portal_id, url)`.
- `findings`: `id`, `scan_run_id`, `portal_id`, `url`, `source_type` (`html` | `pdf` | `docx` | `doc` | `xlsx` | `xls` | `zip:pdf` ...), `parent_page_url`, `page_title`, `keyword_id`, `rule_code`, `severity`, `match_count`, `snippet` (ngữ cảnh ngắn ~120 ký tự; rỗng nếu `store_snippets = false`), `content_hash`, `status` (`new` | `investigating` | `false_positive` | `resolved`), `removed_detected_at` (nullable — khác null nghĩa là `"Nghi đã gỡ — chờ xác nhận"`), `reviewer_note`, `detected_at`, `updated_at`.
  - **Chống báo trùng:** Unique index trên `(portal_id, url, keyword_id, content_hash)`. Nếu bộ khóa này đã tồn tại (kể cả `false_positive` / `resolved`), không tạo cảnh báo mới; nếu nội dung thay đổi (`content_hash` mới), tạo bản ghi mới để kiểm tra lại.
- `unparsed_items`: `id`, `portal_id`, `url`, `parent_page_url`, `source_type`, `reason` (`needs_ocr` | `unsupported_no_converter` | `unsupported_archive` | `archive_encrypted` | `archive_limit_exceeded` | `skipped_too_large` | `js_warning` | `http_error` | `tls_error`), `detail`, `first_seen_at`, `last_seen_at`, `status` (`new` | `checked` | `ignored`), `reviewer_note`. Unique `(portal_id, url, reason)` để người vận hành không phải duyệt lại cùng một file PDF scan cũ mỗi lần quét.
- `settings`: key-value cho tham số không mật: `request_timeout_sec` (`20`), `max_file_mb` (`25`), `max_concurrent_portals` (`4`), `max_zip_uncompressed_mb` (`50`), `max_zip_files` (`30`), `store_snippets` (`true`), `report_retention_days` (`90`, `0` = không tự xóa), `notify_enabled` (`false`), `notify_min_severity` (`high`), `notify_redact_keyword` (`true`), `notify_include_url` (`true`), `smtp_host`, `smtp_port`, `smtp_use_tls`, `smtp_from`, `smtp_to`, `telegram_chat_id`. **Secrets (`SMTP_PASSWORD`, `TELEGRAM_BOT_TOKEN`) chỉ đọc từ biến môi trường / `.env`, tuyệt đối không lưu trong SQLite.**

### 6.2. Crawler, ngân sách quét & giới hạn an toàn
- Sử dụng `httpx` (`timeout = 20s`, tối đa `2` retry cho lỗi mạng/5xx tạm thời).
- Quét song song tối đa `max_concurrent_portals = 4` cổng khác nhau, nhưng **tuần tự theo từng domain** với `rate_limit_sec = 1.0s` (tùy chỉnh theo cổng).
- Ngân sách thời gian ước tính: ở chế độ `incremental` (`incremental_max_pages = 40`), 100 cổng mất khoảng **15–30 phút** tùy số file đính kèm (phù hợp lịch chạy 1 lần/tuần và đủ rộng để bắt trọn bài mới cả tuần). Chế độ `deep` (`max_pages = 100`, `max_depth = 2`) chạy khi quét lần đầu hoặc rà sâu định kỳ (tháng/quý).
- Chuẩn hóa URL: bỏ `#fragment`, bỏ query tracking (`utm_*`, `fbclid`), xử lý link tương đối, giới hạn trong host của `base_url` (cộng `allowed_asset_domains` nếu khai báo cho file đính kèm).
- Nhận diện file đính kèm qua `<a href>`, `<iframe src>`, `<embed src>`, `<object data>` và các đường dẫn tải động (`/download?id=...`) dựa trên header `Content-Type` / `Content-Disposition` / magic bytes.
- Ở chế độ `incremental`:
  - Luôn truy cập lại các URL của **findings đang mở (`new`/`investigating`)** kể cả khi đã trôi khỏi trang chủ; nếu HTTP `404`/`410` hoặc quét lại không còn khớp từ khóa thì cập nhật `removed_detected_at` (giữ nguyên `status` để người dùng xác nhận `Đã gỡ`).
  - Đối với file đính kèm đã thấy trong `seen_urls`: gửi `If-None-Match` / `If-Modified-Since` nếu có `ETag`/`Last-Modified`; nếu server không trả header này, **mặc định bỏ qua** khi `incremental` (trừ khi bật `--force-rescan` hoặc chạy `deep`) để tránh tải lại toàn bộ kho file mỗi lần quét.
- Giới hạn file tải về `max_file_mb = 25`; vượt ngưỡng thì ghi nhận `skipped_too_large` vào `unparsed_items`.
- Phát hiện trang render JS: HTML sau khi bỏ script/style có < 50 ký tự chữ, không có link bài/file nhưng có dấu hiệu SPA (`#root`, `#app`, `__NEXT_DATA__`) → ghi nhận `js_warning`.
- Lỗi 1 cổng không làm sập cả đợt quét; nếu có cổng lỗi thì `scan_runs.status = "partial"`.

### 6.3. Bộ trích xuất nội dung (Extractors) & Hook OCR
Mỗi extractor trả về danh sách `ExtractedDocument(text, title, source_type, sub_path, needs_ocr, warning)`:
- **HTML** (`beautifulsoup4` + `lxml`, fallback `html.parser`): tách `<title>`, `<h1>`, nội dung chính (bỏ `script`, `style`, `noscript`).
- **PDF** (`pypdf`): nối chữ từng trang; nếu số trang > 0 nhưng tổng ký tự sau trim < `40` ký tự/trang, đặt `needs_ocr = True` và gọi `ocr_provider.extract(bytes)` (mặc định `NullOcrProvider` trả rỗng → ghi vào `unparsed_items` với `reason = "needs_ocr"`).
- **DOCX** (`python-docx`): đọc **headers, footers**, đoạn văn và bảng (ký hiệu độ mật hay nằm trong header hoặc bảng tiêu ngữ).
- **XLSX** (`openpyxl`, `read_only=True`, `data_only=True`) và **XLS** (`xlrd`): đọc tên sheet và ô (có giới hạn số dòng/cột để chống file rác treo RAM).
- **DOC** (`.doc` cũ): gọi `soffice --headless --convert-to docx` trong `tempfile.TemporaryDirectory()` rồi đọc qua extractor DOCX và xóa ngay thư mục tạm; trên Linux fallback `antiword` nếu không có LibreOffice. Nếu thiếu cả hai, ghi `unsupported_no_converter`.
- **ZIP** (`zipfile` stdlib): đọc an toàn trong bộ nhớ, từ chối file có mật khẩu (`archive_encrypted`), từ chối entry đường dẫn `..` / tuyệt đối (chống Zip Slip), giới hạn tổng kích thước giải nén `max_zip_uncompressed_mb = 50` và `max_zip_files = 30` (chống Zip Bomb, vượt ngưỡng ghi `archive_limit_exceeded`), không giải nén lồng quá 1 cấp, rồi chuyển các file hợp lệ bên trong (`.pdf`/`.docx`/`.doc`/`.xlsx`/`.xls`/`.html`/`.txt`) cho extractor tương ứng với `source_type = "zip:<ext>"`.
- **RAR:** chưa giải nén ở v1 → ghi `unsupported_archive` vào `unparsed_items`.
- **Dọn dẹp:** Mọi dữ liệu tải về nằm trong `io.BytesIO`; file tạm (chỉ dùng cho `.doc` converter) luôn xóa trong khối `finally`.

### 6.4. Bộ so khớp tiếng Việt (Keyword Matcher)
1. Chuẩn hóa văn bản và pattern về `NFC`.
2. Áp dụng `case_sensitive` và `accent_sensitive` (khi `accent_sensitive = 0`, bỏ dấu qua `unicodedata` + ánh xạ `đ/Đ -> d/D`).
3. Phân biệt rõ 3 kiểu `match_type`:
   - **`exact`:** chỉ khớp khi cụm từ đứng độc lập (cả dòng, cả ô Excel, hoặc bao quanh bởi ký tự không phải chữ/số và **đứng tách biệt** — ví dụ đầu/cuối dòng hoặc giữa dấu ngoặc/dấu hai chấm/dấu gạch ngang/khoảng trắng kép; có tùy chọn kiểm tra tiêu đề/header). Thiết kế này giúp bắt nhãn độ mật như `"MẬT"`, `"TỐI MẬT"` mà giảm tối đa báo nhầm trong câu văn thường.
   - **`phrase`:** khớp cụm nhiều từ nằm trong văn bản với ranh giới chữ cái/số Unicode (không dính liền ký tự chữ/số ngay trước hoặc sau).
   - **`regex`:** chạy biểu thức chính quy chuẩn Python `re` với cờ tương ứng (giới hạn an toàn compile lỗi khi nhập liệu trên UI/Import).
4. **Cơ chế ngoại lệ cục bộ (`exclusions`):** Kiểm tra vùng ngữ cảnh xung quanh **từng vị trí khớp** (cửa sổ ±80 ký tự); nếu vị trí khớp nằm trong một cụm ngoại lệ (toàn cục hoặc gắn riêng cho từ khóa đó), bỏ qua **đúng lần xuất hiện đó** (nếu cùng tài liệu có vị trí khớp khác không thuộc ngoại lệ thì vẫn cảnh báo).
5. Cung cấp sẵn bộ mẫu minh họa trong `templates/keywords_example.xlsx` (chỉ dùng nhãn pháp lý phổ thông + các ngoại lệ thường gặp như `"mật khẩu"`, `"bảo mật"`, `"mật độ"`, `"mật thiết"`, `"mật ong"`, `"Luật Bảo vệ bí mật nhà nước"`).

### 6.5. Báo cáo cục bộ & Cảnh báo tối giản
- **Excel (`.xlsx`, `openpyxl`)** lưu tại `data/reports/scan_<YYYYMMDD_HHMMSS>.xlsx`:
  1. Sheet `Tong_quan`: thời gian, chế độ, số cổng, số trang/file đã quét, cảnh báo mới theo mức độ, số nghi đã gỡ, số PDF scan chưa OCR, số lỗi.
  2. Sheet `Canh_bao`: mức độ (tô màu), trạng thái xử lý, cờ nghi đã gỡ, tên cổng, loại nguồn, mã quy tắc, tên từ khóa, số lần khớp, URL (hyperlink), trang nguồn chứa file, ngữ cảnh ngắn (nếu bật `store_snippets`), ghi chú.
  3. Sheet `Can_kiem_tra_thu_cong`: lấy từ `unparsed_items` đang mở (`new`) — gồm PDF scan (`needs_ocr`), `.doc` thiếu converter, `.rar`/`.zip` khóa/quá cỡ, file vượt dung lượng, `js_warning`, lỗi HTTP/TLS.
  4. Sheet `Chi_tiet_cong`: thống kê theo từng cổng.
- **HTML offline** lưu tại `data/reports/scan_<YYYYMMDD_HHMMSS>.html`: 1 file tự chứa không gọi CDN, lọc/tìm kiếm bằng JS thuần theo mức độ, cổng, trạng thái và xem mục cần kiểm tra thủ công.
- **Tự dọn báo cáo cũ:** cuối mỗi đợt quét, nếu `report_retention_days > 0`, xóa các file báo cáo trong `data/reports/` cũ hơn số ngày đó (không tự xóa DB để giữ lịch sử xử lý).
- **Email SMTP / Telegram Bot (tùy chọn, mặc định tắt):**
  - Chỉ gửi khi có phát hiện mới có mức độ ≥ `notify_min_severity` (mặc định `high`).
  - Mặc định `notify_include_url = true` (theo lựa chọn **4a**) và `notify_redact_keyword = true`: gửi thời gian, chế độ, tổng số cảnh báo theo mức độ, và tối đa 20 dòng tóm tắt `[Mức độ] Tên cổng — rule_code (số lần) — URL`. Có công tắc tắt gửi URL trong Cài đặt nếu cần. **Không bao giờ gửi `snippet` hay file báo cáo đính kèm.**
  - Lỗi gửi thông báo không làm hỏng kết quả quét cục bộ (chỉ ghi log).

### 6.6. Giao diện Streamlit (`app.py`) & CLI (`bmnn_scanner/__main__.py`)
- **CLI:**
  - `python -m bmnn_scanner init` — khởi tạo DB, tạo file mẫu trong `templates/` nếu chưa có.
  - `python -m bmnn_scanner scan --mode incremental|deep [--portal-id N] [--force-rescan] [--no-notify]`
  - `python -m bmnn_scanner import-portals <path.xlsx>` / `import-keywords <path.xlsx>` (chế độ upsert).
  - `python -m bmnn_scanner export [--run-id N]`
  - `python -m bmnn_scanner test-notify`
  - Cung cấp sẵn `scripts/run_scan.sh` (Linux Cron) và `scripts/run_scan.bat` (Windows Task Scheduler).
- **Khóa chống chạy chồng:** File lock `data/.scan.lock` dùng chung giữa UI và CLI (tự kiểm tra PID chết/stale lock timeout) để tránh chạy trùng DB.
- **Streamlit UI (`streamlit run app.py --server.address 127.0.0.1`):**
  1. **Tổng quan:** thẻ KPI (cổng bật, cảnh báo `Mới`, mức `Cao`, nghi đã gỡ chờ xác nhận, mục chưa đọc được/PDF scan, lần quét gần nhất) + bảng lịch sử đợt quét.
  2. **Cảnh báo & Xử lý:** lọc theo trạng thái/mức độ/cổng/nghi đã gỡ/đợt quét, cập nhật trạng thái & ghi chú ngay trên bảng, tải về file Excel/HTML.
  3. **Cần kiểm tra thủ công (`unparsed_items`):** duyệt danh sách PDF scan/file lỗi đã khử trùng, đánh dấu `checked`/`ignored` kèm ghi chú.
  4. **Danh sách cổng:** CRUD, bật/tắt, chỉnh `incremental_max_pages`, `max_depth`, `max_pages`, `rate_limit_sec`, `verify_tls`, `seed_paths`, `allowed_asset_domains`, Import/Export Excel (upsert).
  5. **Bộ từ khóa & Ngoại lệ:** CRUD + công cụ **thử nghiệm nhanh trên đoạn văn bản dán tay** để kiểm tra `exact`/`phrase`/`regex` và ngoại lệ trước khi quét thật, Import/Export Excel (upsert).
  6. **Chạy rà soát & Cài đặt:** chọn chế độ (`Định kỳ` / `Quét sâu` / `Force rescan`), chọn cổng, xem tiến độ trực tiếp, cấu hình tham số không mật (`store_snippets`, `report_retention_days`, `notify_include_url`, `notify_redact_keyword`, SMTP/Telegram non-secret) & nút test thông báo.

---

## 7. Cấu trúc thư mục dự kiến

```text
.
├── app.py                          # Giao diện Streamlit nội bộ
├── requirements.txt                # Dependencies Python
├── .env.example                    # Mẫu biến môi trường (không chứa secret thật)
├── .gitignore                      # Chặn data/, config/, reports/, *.db, .env, *.xlsx (trừ templates/)
├── README.md                       # Hướng dẫn cài đặt, bảo mật (cả VPS/tunnel), đặt lịch Windows/Linux
├── bmnn_scanner/
│   ├── __init__.py
│   ├── __main__.py                 # CLI entrypoint
│   ├── config.py                   # Settings & đọc .env
│   ├── db.py                       # SQLite schema, CRUD, lockfile
│   ├── crawler.py                  # Crawler politeness, canonicalize URL, sitemap/RSS, HEAD/304
│   ├── extractors/
│   │   ├── __init__.py             # Router theo Content-Type / extension / magic bytes
│   │   ├── base.py                 # ExtractedDocument & OcrProvider interface
│   │   ├── html.py
│   │   ├── pdf.py
│   │   ├── office.py               # DOCX, DOC (LibreOffice/antiword), XLSX, XLS
│   │   ├── archive.py              # ZIP an toàn (chống Zip Slip / Zip Bomb) + phát hiện RAR
│   │   └── ocr.py                  # NullOcrProvider (hook mở rộng v2)
│   ├── matcher.py                  # NFC, accent/case folding, exact/phrase/regex, ngoại lệ ±80 ký tự
│   ├── runner.py                   # Orchestrator quét, re-check finding mở, chống trùng, retention
│   ├── reports.py                  # Xuất Excel (.xlsx) và HTML offline
│   ├── notifier.py                 # Email SMTP & Telegram (URL + metadata, không snippet)
│   └── io_excel.py                 # Import (upsert)/Export cổng, từ khóa & ngoại lệ
├── scripts/
│   ├── run_scan.sh                 # Chạy định kỳ Linux/Cron
│   └── run_scan.bat                # Chạy định kỳ Windows Task Scheduler
├── templates/                      # File Excel mẫu (chỉ dữ liệu minh họa an toàn)
│   ├── portals_example.xlsx
│   └── keywords_example.xlsx
├── docs/superpowers/specs/         # Tài liệu thiết kế
└── tests/                          # Unit & integration tests (fixture cục bộ)
```

---

## 8. Chiến lược kiểm thử (Verification)

- **Unit tests (`pytest`):**
  - Bộ so khớp tiếng Việt: NFC/NFD, bỏ dấu (`đ`/`d`), `exact` vs `phrase` vs `regex`, ngoại lệ cục bộ cửa sổ ±80 ký tự (bỏ qua đúng chỗ ngoại lệ, vẫn bắt chỗ khác trong cùng bài).
  - Các extractor trên fixture giả lập: HTML, PDF text, PDF rỗng/scan → `needs_ocr`, DOCX (đọc header/footer/table), XLSX/XLS, DOC khi thiếu converter → `unsupported_no_converter`, ZIP hợp lệ + ZIP có mật khẩu + ZIP chứa `../` (bị chặn Zip Slip) + ZIP vượt ngưỡng giải nén.
  - Upsert Excel: import lại không làm mất `status`/`reviewer_note` của các `findings` hiện có.
  - Deduplication, `--force-rescan`, đổi `content_hash` tạo finding mới, và `404`/`410` gắn `removed_detected_at` (không tự đóng `resolved`).
  - `unparsed_items`: PDF scan cũ không sinh bản ghi trùng qua các lần chạy.
  - Notifier: khẳng định payload Email/Telegram **không bao giờ** chứa `snippet`; mặc định kèm `url` gốc (`notify_include_url = true`), ẩn URL khi tắt cờ, và tuân thủ `notify_redact_keyword`.
  - Xuất báo cáo Excel & HTML hợp lệ, đầy đủ sheet/phần; retention xóa đúng file báo cáo quá hạn.
- **Integration test cục bộ:** Dựng HTTP server giả lập ngay trong `pytest` (nhiều trang, liên kết PDF/DOCX/XLSX/ZIP, redirect, `ETag`/`304`, lỗi 500, `404` cho finding cũ, PDF scan rỗng, trang SPA giả lập) để kiểm tra trọn luồng `incremental`, `deep`, và `force-rescan`.

---

## 9. Tóm tắt các quyết định mặc định (để bạn kiểm tra khi duyệt)

- **Repo:** Đã dọn file template cũ của `DanLeecool/blank-app`, giữ `.git` (chỉ push mã nguồn khung, tuyệt đối không push dữ liệu thật).
- **Môi trường & tần suất (đã xác nhận):** 1 người dùng duy nhất trên `127.0.0.1` (hỗ trợ cả Windows và Linux), quét định kỳ **1 lần/tuần** (`incremental_max_pages = 40`, `max_concurrent_portals = 4`, `rate_limit_sec = 1.0`).
- **Định dạng đính kèm:** Quét HTML, PDF text, DOCX, DOC (qua LibreOffice/antiword nếu có), XLSX, XLS, và **thêm giải nén an toàn `.zip`**; PDF scan và `.rar` đưa vào bảng `unparsed_items` theo dõi khử trùng để kiểm tra thủ công (OCR để v2).
- **So khớp tiếng Việt:** Tách `exact` (từ/dòng/ô đứng độc lập) và `phrase` (cụm từ), kết hợp bộ ngoại lệ khởi tạo sẵn + kiểm tra ngoại lệ cục bộ ±80 ký tự (chưa kéo NLP nặng).
- **Bảo mật cảnh báo & lưu trữ (4a đã xác nhận):** Email/Telegram mặc định tắt; khi bật sẽ **kèm URL gốc** (`notify_include_url = true`) và **ẩn từ khóa gốc** (`notify_redact_keyword = true`), luôn cấm gửi `snippet`/file đính kèm. File báo cáo cục bộ tự dọn sau `90` ngày (`report_retention_days = 90`, đổi được hoặc đặt `0`).
- **Quy trình khắc phục:** URL cảnh báo trả `404`/`410` hoặc không còn khớp sẽ gắn cờ `"Nghi đã gỡ — chờ xác nhận"` thay vì tự đóng thành `Đã gỡ`.
- **Import Excel:** `upsert` theo khóa tự nhiên (`base_url` / `rule_code`) để bảo toàn lịch sử xử lý.

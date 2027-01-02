"""Standard BMNN detection rule pack derived from all 33 public State Secret Lists (updated 01/01/2027).

Grounded in Law No. 117/2025/QH15 (effective 01/03/2026), Decree 63/2026/ND-CP,
Prime Minister Decision 54/2026/QD-TTg (electronic BMNN documents), and the 33 public
sector lists (including 2025-2027 replacements/consolidations).

Contains ONLY benign legal classification markers, structural patterns, and false-positive
exclusions — safe for public repositories.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from bmnn_scanner.db import Database


DEFAULT_BMNN_RULES: list[dict[str, Any]] = [
    # ------------------------------------------------------------------
    # Tầng 1: Dấu hiệu hình thức, mẫu dấu (TT 24/2020 + cập nhật 2026) & cấm phát tán
    # ------------------------------------------------------------------
    {
        "rule_code": "BM-01",
        "label": "Nhãn độ mật TUYỆT MẬT",
        "pattern": "TUYỆT MẬT",
        "match_type": "exact",
        "severity": "high",
        "accent_sensitive": False,
        "case_sensitive": False,
        "target_scope": "all",
        "enabled": True,
        "note": "Tầng 1 (Luật 117/2025/QH15): Dấu chỉ độ mật Tuyệt mật (exact standalone, bắt được cả scan mờ dấu)",
    },
    {
        "rule_code": "BM-02",
        "label": "Nhãn độ mật TỐI MẬT",
        "pattern": "TỐI MẬT",
        "match_type": "exact",
        "severity": "high",
        "accent_sensitive": False,
        "case_sensitive": False,
        "target_scope": "all",
        "enabled": True,
        "note": "Tầng 1 (Luật 117/2025/QH15): Dấu chỉ độ mật Tối mật (exact standalone, bắt được cả scan mờ dấu)",
    },
    {
        "rule_code": "BM-03",
        "label": "Nhãn độ mật MẬT",
        "pattern": "MẬT",
        "match_type": "exact",
        "severity": "medium",
        "accent_sensitive": True,
        "case_sensitive": False,
        "target_scope": "all",
        "enabled": True,
        "note": "Tầng 1 (Luật 117/2025/QH15): Dấu chỉ độ mật Mật (chế độ exact để giảm báo nhầm)",
    },
    {
        "rule_code": "BM-04",
        "label": "Cụm từ bí mật nhà nước",
        "pattern": "bí mật nhà nước",
        "match_type": "phrase",
        "severity": "low",
        "accent_sensitive": False,
        "case_sensitive": False,
        "target_scope": "all",
        "enabled": True,
        "note": "Tầng 1: Theo dõi tham chiếu BMNN (kết hợp ngoại lệ tuyên truyền pháp luật)",
    },
    {
        "rule_code": "BM-05",
        "label": "Lưu hành nội bộ",
        "pattern": "lưu hành nội bộ",
        "match_type": "phrase",
        "severity": "high",
        "accent_sensitive": False,
        "case_sensitive": False,
        "target_scope": "all",
        "enabled": True,
        "note": "Tầng 1: Dấu hiệu văn bản hạn chế phổ biến không được đăng công khai",
    },
    {
        "rule_code": "BM-06",
        "label": "Không phổ biến",
        "pattern": "không phổ biến",
        "match_type": "phrase",
        "severity": "medium",
        "accent_sensitive": False,
        "case_sensitive": False,
        "target_scope": "all",
        "enabled": True,
        "note": "Tầng 1: Dấu hiệu tài liệu hạn chế công khai",
    },
    {
        "rule_code": "BM-07",
        "label": "Tài liệu nội bộ",
        "pattern": "tài liệu nội bộ",
        "match_type": "phrase",
        "severity": "medium",
        "accent_sensitive": False,
        "case_sensitive": False,
        "target_scope": "all",
        "enabled": True,
        "note": "Tầng 1: Cần kiểm tra thẩm quyền công khai trên cổng TTĐT",
    },
    {
        "rule_code": "BM-08",
        "label": "Từ khóa cao điểm",
        "pattern": "cao điểm",
        "match_type": "phrase",
        "severity": "medium",
        "accent_sensitive": False,
        "case_sensitive": False,
        "target_scope": "all",
        "enabled": True,
        "note": "Tầng 1/Địa phương: Theo dõi kế hoạch/đợt cao điểm ANTT (đã loại trừ cao điểm dân sự)",
    },
    {
        "rule_code": "BM-09",
        "label": "Từ khóa trấn áp",
        "pattern": "trấn áp",
        "match_type": "phrase",
        "severity": "medium",
        "accent_sensitive": False,
        "case_sensitive": False,
        "target_scope": "all",
        "enabled": True,
        "note": "Tầng 1/Địa phương: Theo dõi kế hoạch tấn công, trấn áp tội phạm",
    },
    {
        "rule_code": "BM-10",
        "label": "Từ khóa phòng thủ",
        "pattern": "phòng thủ",
        "match_type": "phrase",
        "severity": "medium",
        "accent_sensitive": True,
        "case_sensitive": False,
        "target_scope": "all",
        "enabled": True,
        "note": "Tầng 1/Địa phương: Theo dõi phương án/diễn tập phòng thủ (có dấu tránh báo nhầm 'phong thư')",
    },
    {
        "rule_code": "BM-11",
        "label": "Tổ hợp văn bản/kế hoạch + từ khóa trọng tâm",
        "pattern": (
            r"(?<!\w)(?:kế hoạch|phương án|công văn|chỉ thị|điện mật)(?!\w)"
            r"[\s\S]{0,80}"
            r"(?<!\w)(?:cao điểm|trấn áp|phòng thủ|lưu hành nội bộ|không phổ biến|tài liệu nội bộ|mật|tối mật|tuyệt mật)(?!\w)"
        ),
        "match_type": "regex",
        "severity": "high",
        "accent_sensitive": True,
        "case_sensitive": False,
        "target_scope": "all",
        "enabled": True,
        "note": "Tầng 1: Ưu tiên cao khi xuất hiện chung (hỗ trợ tiêu đề xuống dòng trên PDF/OCR)",
    },
    {
        "rule_code": "BM-12",
        "label": "Mẫu dấu BMNN 2026, văn bản điện tử BMNN & dấu thu hồi/bản số",
        "pattern": (
            r"(?<!\w)(?:"
            r"bản in văn bản điện tử bí mật nhà nước|"
            r"bản in văn bản điện tử bmnn|"
            r"bản sao bí mật nhà nước|"
            r"bản sao bmnn|"
            r"thời hạn bảo vệ bí mật nhà nước|"
            r"gia hạn thời hạn bảo vệ bí mật nhà nước|"
            r"tài liệu thu hồi|"
            r"chỉ người có tên mới được bóc bì|"
            r"(?:^|[\n\r|\[(\t])\s*bản số\s*:\s*\d{1,4}|"
            r"bản sao số\s*:\s*\d{1,4}|"
            r"giảm xuống tối mật|"
            r"giảm xuống mật|"
            r"tăng lên tuyệt mật|"
            r"tăng lên tối mật"
            r")(?!\w)"
        ),
        "match_type": "regex",
        "severity": "high",
        "accent_sensitive": False,
        "case_sensitive": False,
        "target_scope": "all",
        "enabled": True,
        "note": "Tầng 1 (Luật 117/2025/QH15, QĐ 54/2026/QĐ-TTg, TT 24/2020): Mẫu dấu mật mới 2026 & dấu bản số cũ",
    },
    {
        "rule_code": "BM-13",
        "label": "Khuyến cáo cấm phổ biến báo chí / cấm đăng tải Internet",
        "pattern": (
            r"(?<!\w)(?:"
            r"(?:không phổ biến|không đăng tải|không đưa tin|cấm sao chụp|không sao chụp)"
            r"[\s\S]{0,45}"
            r"(?:phương tiện thông tin đại chúng|báo chí|mạng internet|không gian mạng|cổng thông tin|mạng viễn thông)|"
            r"chỉ lưu hành nội bộ"
            r")(?!\w)"
        ),
        "match_type": "regex",
        "severity": "high",
        "accent_sensitive": False,
        "case_sensitive": False,
        "target_scope": "all",
        "enabled": True,
        "note": "Tầng 1 (QĐ 1630/QĐ-TTg, QĐ 19/QĐ-TTg): Dấu hiệu trực tiếp văn bản Đảng/Nhà nước cấm đăng công khai",
    },
    {
        "rule_code": "BM-14",
        "label": "Số ký hiệu văn bản có hậu tố độ mật (-M, -TM, /ĐM)",
        "pattern": (
            r"(?:"
            r"Số\s*:?\s*\d{1,5}\s*[-/]\s*(?:CV|BC|KH|TB|QĐ|KL|TTr|PA|ĐA|CT|NQ|GM|ĐM|HD|BB)[-–](?:M|TM|TUYỆT\s*MẬT|TỐI\s*MẬT|MẬT)|"
            r"(?<!\w)\d{1,5}/(?:ĐM|CV-M|BC-M|KH-M|TB-M|QĐ-M|KL-M|TTr-M|PA-M|CT-M|NQ-M)"
            r")(?!\w)"
        ),
        "match_type": "regex",
        "severity": "high",
        "accent_sensitive": True,
        "case_sensitive": True,
        "target_scope": "all",
        "enabled": True,
        "note": "Tầng 1: Số ký hiệu thể thức văn bản mật (phân biệt HOA/thường để tránh báo nhầm)",
    },
    # ------------------------------------------------------------------
    # Tầng 2: Tổ hợp ngữ cảnh 2 vế theo 8 trục nội dung của 33 danh mục BMNN
    # ------------------------------------------------------------------
    {
        "rule_code": "BM-15",
        "label": "Trục 1 — Văn bản Đảng, BCĐ 35, dư luận & thông tin xuyên tạc chưa công khai",
        "pattern": (
            r"(?<!\w)(?:"
            r"báo cáo đánh giá dư luận[\s\S]{0,60}(?:chưa công khai|nội bộ|vụ án|nhạy cảm)|"
            r"báo cáo tình hình tư tưởng[\s\S]{0,60}(?:chưa công khai|nội bộ|phức tạp)|"
            r"(?:báo cáo|văn bản|công văn|tờ trình)[\s\S]{0,90}(?:thông tin xuyên tạc.{0,30}lãnh đạo|trái với quan điểm của đảng|thông tin sai lệch.{0,30}chủ quyền)|"
            r"(?:chỉ đạo|phương án|kế hoạch)[\s\S]{0,80}ban chỉ đạo 35[\s\S]{0,60}(?:chưa công khai|nội bộ|xử lý tài khoản|đấu tranh phản bác)|"
            r"(?:kết luận|biên bản họp)[\s\S]{0,40}(?:bộ chính trị|ban bí thư|ban thường vụ tỉnh ủy)[\s\S]{0,60}(?:chưa công khai|không phổ biến)"
            r")(?!\w)"
        ),
        "match_type": "regex",
        "severity": "high",
        "accent_sensitive": True,
        "case_sensitive": False,
        "target_scope": "all",
        "enabled": True,
        "note": "Trục 1 (QĐ 1630/2025 Đảng, QĐ 19/2026 Văn hóa-Thông tin, QĐ 211/2021 Chính phủ)",
    },
    {
        "rule_code": "BM-16",
        "label": "Trục 2 — Tổ chức cán bộ, thẩm tra chính trị & bảo vệ chính trị nội bộ",
        "pattern": (
            r"(?<!\w)(?:thẩm tra|xác minh|kết luận|hồ sơ|tờ trình|đề án|phương án|nhận xét)(?!\w)"
            r"[\s\S]{0,100}"
            r"(?<!\w)(?:"
            r"bảo vệ chính trị nội bộ|"
            r"vấn đề chính trị hiện nay|"
            r"lịch sử chính trị|"
            r"tiêu chuẩn chính trị|"
            r"nhân sự diện ban thường vụ|"
            r"cán bộ diện bộ chính trị|"
            r"quy hoạch cấp ủy[\s\S]{0,30}chưa công khai|"
            r"kỷ luật cán bộ[\s\S]{0,30}chưa công khai|"
            r"cải cách tiền lương[\s\S]{0,30}chưa thông qua"
            r")(?!\w)"
        ),
        "match_type": "regex",
        "severity": "high",
        "accent_sensitive": True,
        "case_sensitive": False,
        "target_scope": "all",
        "enabled": True,
        "note": "Trục 2 (QĐ 2500/2025 TCCB-LĐXH, QĐ 1630/2025 Đảng)",
    },
    {
        "rule_code": "BM-17",
        "label": "Trục 3A — Nguy cơ lộ họ tên, địa chỉ, danh tính người tố cáo / báo tin",
        "pattern": (
            r"(?<!\w)(?:người tố cáo|công dân tố cáo|đơn tố cáo của|người báo tin.{0,20}(?:tham nhũng|buôn lậu))(?!\w)"
            r"[\s\S]{0,120}"
            r"(?<!\w)(?:họ và tên|họ tên|ông|bà|địa chỉ|thường trú|cư trú|số cccd|căn cước công dân|cmnd|điện thoại|sinh năm|bút tích)(?!\w)"
        ),
        "match_type": "regex",
        "severity": "high",
        "accent_sensitive": True,
        "case_sensitive": False,
        "target_scope": "all",
        "enabled": True,
        "note": "Trục 3A (QĐ 774/2020 Thanh tra-KNTC-PCTN, QĐ 2165/2026 Tài chính/Hải quan): Lộ danh tính người tố cáo",
    },
    {
        "rule_code": "BM-18",
        "label": "Trục 3B — Kiểm tra dấu hiệu vi phạm, thanh tra/kiểm toán, tố tụng đặc biệt",
        "pattern": (
            r"(?<!\w)(?:"
            r"kiểm tra khi có dấu hiệu vi phạm[\s\S]{0,60}(?:chưa công khai|kế hoạch|kết luận|tổ kiểm tra|đoàn kiểm tra)|"
            r"biện pháp điều tra tố tụng đặc biệt|"
            r"cơ sở bí mật|"
            r"chi mua tin|"
            r"ban chuyên án|"
            r"trinh sát ngoại tuyến|"
            r"kế hoạch thanh tra[\s\S]{0,35}(?:đột xuất|chưa công khai)|"
            r"kết luận thanh tra[\s\S]{0,35}chưa công khai|"
            r"lệnh[\s\S]{0,25}(?:khám xét|bắt bị can|kê biên tài sản|phong tỏa tài khoản)[\s\S]{0,35}chưa thực hiện|"
            r"thi hành án tử hình[\s\S]{0,35}chưa công khai|"
            r"(?:vụ án|tội phạm) xâm phạm an ninh quốc gia"
            r")(?!\w)"
        ),
        "match_type": "regex",
        "severity": "high",
        "accent_sensitive": True,
        "case_sensitive": False,
        "target_scope": "all",
        "enabled": True,
        "note": "Trục 3B (QĐ 774/2020, QĐ 504/2022 Kiểm toán, QĐ 970/2020 TAND, QĐ 2326/2026 VKSND, QĐ 2165/2026)",
    },
    {
        "rule_code": "BM-19",
        "label": "Trục 4A — Tác chiến phòng thủ, diễn tập KVPT & xử lý điểm nóng ANTT",
        "pattern": (
            r"(?<!\w)(?:kế hoạch|phương án|văn kiện|báo cáo|chỉ thị|nghị quyết)(?!\w)"
            r"[\s\S]{0,100}"
            r"(?<!\w)(?:"
            r"tác chiến phòng thủ|"
            r"tác chiến khu vực phòng thủ|"
            r"văn kiện diễn tập khu vực phòng thủ|"
            r"xử lý tình huống chiến tranh|"
            r"xử lý điểm nóng an ninh|"
            r"tình trạng khẩn cấp[\s\S]{0,30}phát sóng|"
            r"bố trí lực lượng[\s\S]{0,35}(?:an ninh|cảnh vệ|bảo vệ mục tiêu)|"
            r"quân số sẵn sàng chiến đấu"
            r")(?!\w)"
        ),
        "match_type": "regex",
        "severity": "high",
        "accent_sensitive": True,
        "case_sensitive": False,
        "target_scope": "all",
        "enabled": True,
        "note": "Trục 4A (QĐ 1630/2025, QĐ 19/2026, danh mục QP/CA)",
    },
    {
        "rule_code": "BM-20",
        "label": "Trục 4B — Bản vẽ thiết kế/hoàn công, sơ đồ an ninh trụ sở & công trình trọng yếu",
        "pattern": (
            r"(?<!\w)(?:bản vẽ thiết kế|bản vẽ hoàn công|sơ đồ hệ thống|sơ đồ cấp điện|sơ đồ bố trí|thiết kế kỹ thuật)(?!\w)"
            r"[\s\S]{0,100}"
            r"(?<!\w)(?:"
            r"trụ sở tỉnh ủy|"
            r"trụ sở ủy ban|"
            r"kho bạc nhà nước|"
            r"kho tiền|"
            r"kho lưu trữ lịch sử|"
            r"hệ thống giám sát an ninh|"
            r"công trình an ninh quốc gia|"
            r"công trình quốc phòng|"
            r"trạm biến áp[\s\S]{0,20}500\s*kv|"
            r"lọc hóa dầu|"
            r"điện hạt nhân|"
            r"bảo tàng[\s\S]{0,25}hạn chế"
            r")(?!\w)"
        ),
        "match_type": "regex",
        "severity": "high",
        "accent_sensitive": True,
        "case_sensitive": False,
        "target_scope": "all",
        "enabled": True,
        "note": "Trục 4B (QĐ 2440/2025 XD-GTVT, QĐ 476/2026 Công Thương, QĐ 2165/2026, QĐ 2500/2025, QĐ 19/2026)",
    },
    {
        "rule_code": "BM-21",
        "label": "Trục 5 — Ngân sách QP-AN, dự trữ quốc gia, tiền tệ & tranh chấp đầu tư quốc tế",
        "pattern": (
            r"(?<!\w)(?:dự toán|quyết toán|kế hoạch|báo cáo|chiến lược|phương án|số liệu|tờ trình)(?!\w)"
            r"[\s\S]{0,100}"
            r"(?<!\w)(?:"
            r"ngân sách quốc phòng|"
            r"ngân sách an ninh|"
            r"hàng dự trữ quốc gia|"
            r"dự trữ chiến lược|"
            r"vận chuyển tiền[\s\S]{0,25}kim loại quý|"
            r"in, đúc tiền|"
            r"thu đổi tiền|"
            r"tranh chấp đầu tư quốc tế|"
            r"điều chỉnh giá điện[\s\S]{0,35}xin ý kiến|"
            r"điều chỉnh giá xăng dầu[\s\S]{0,35}xin ý kiến"
            r")(?!\w)"
        ),
        "match_type": "regex",
        "severity": "high",
        "accent_sensitive": True,
        "case_sensitive": False,
        "target_scope": "all",
        "enabled": True,
        "note": "Trục 5 (QĐ 2165/2026 Tài chính, QĐ 2182/2020 Ngân hàng, QĐ 476/2026, QĐ 8/2027 Tư pháp)",
    },
    {
        "rule_code": "BM-22",
        "label": "Trục 6 — Bản đồ nguyên thủy, đất QP-AN, khoáng sản & KH&CN chiến lược",
        "pattern": (
            r"(?<!\w)(?:bản đồ|tọa độ|số liệu|hồ sơ|trữ lượng|nhiệm vụ khoa học|thiết kế)(?!\w)"
            r"[\s\S]{0,100}"
            r"(?<!\w)(?:"
            r"đất quốc phòng|"
            r"đất an ninh|"
            r"địa hình nguyên thủy|"
            r"biên giới quốc gia[\s\S]{0,35}chưa công khai|"
            r"thềm lục địa[\s\S]{0,35}chưa công khai|"
            r"khoáng sản[\s\S]{0,25}(?:uran|thori|đất hiếm)|"
            r"mạng truyền số liệu chuyên dùng|"
            r"an toàn mật mã|"
            r"nhiệm vụ khoa học.{0,20}đặc biệt"
            r")(?!\w)"
        ),
        "match_type": "regex",
        "severity": "high",
        "accent_sensitive": True,
        "case_sensitive": False,
        "target_scope": "all",
        "enabled": True,
        "note": "Trục 6 (QĐ 562/2025 TN&MT, QĐ 137/2026 KH&CN, QĐ 476/2026, QĐ 2238/2020)",
    },
    {
        "rule_code": "BM-23",
        "label": "Trục 7 — Đề thi chính thức/dự bị, đáp án & hội đồng ra đề chưa công khai",
        "pattern": (
            r"(?<!\w)(?:đề thi chính thức|đề thi dự bị|hội đồng ra đề|in sao đề thi|vận chuyển đề thi|địa điểm in sao|đáp án chính thức)(?!\w)"
            r"[\s\S]{0,100}"
            r"(?<!\w)(?:"
            r"tốt nghiệp thpt|"
            r"học sinh giỏi quốc gia|"
            r"olympic quốc tế|"
            r"tuyển dụng công chức|"
            r"tuyển dụng viên chức|"
            r"thi tuyển lãnh đạo|"
            r"chưa công khai|"
            r"niêm phong"
            r")(?!\w)"
        ),
        "match_type": "regex",
        "severity": "high",
        "accent_sensitive": True,
        "case_sensitive": False,
        "target_scope": "all",
        "enabled": True,
        "note": "Trục 7 (QĐ 531/2023 GD&ĐT, QĐ 2500/2025 TCCB-LĐXH)",
    },
    {
        "rule_code": "BM-24",
        "label": "Trục 8 — Y tế cấp cao/dịch bệnh chưa công bố, cốt cán tôn giáo–dân tộc, đối ngoại",
        "pattern": (
            r"(?<!\w)(?:"
            r"(?:bệnh án|sức khỏe)[\s\S]{0,25}lãnh đạo cấp cao|"
            r"(?:ca mắc|tử vong|dịch bệnh nguy hiểm)[\s\S]{0,35}chưa công bố|"
            r"(?:lực lượng cốt cán|xây dựng cốt cán|bồi dưỡng cốt cán)[\s\S]{0,45}(?:tôn giáo|dân tộc|tín ngưỡng)|"
            r"tranh thủ người có uy tín[\s\S]{0,45}(?:tôn giáo|dân tộc)|"
            r"(?:báo cáo|phương án)[\s\S]{0,50}đình công bất hợp pháp|"
            r"đàm phán[\s\S]{0,40}(?:chủ quyền|biên giới|fta|phòng vệ thương mại)[\s\S]{0,40}chưa công khai"
            r")(?!\w)"
        ),
        "match_type": "regex",
        "severity": "high",
        "accent_sensitive": True,
        "case_sensitive": False,
        "target_scope": "all",
        "enabled": True,
        "note": "Trục 8 (QĐ 440/2024 Y tế, QĐ 971/2020 Dân tộc, QĐ 1178/2020 Đối ngoại, QĐ 277/2021 MTTQ, QĐ 2500/2025)",
    },
]


DEFAULT_BMNN_EXCLUSIONS: list[dict[str, Any]] = [
    # Ngoại lệ toàn cục cho từ ghép / tuyên truyền pháp luật BMNN
    {"phrase": "Luật Bảo vệ bí mật nhà nước", "keyword_rule_code": "", "is_regex": False, "enabled": True, "note": "Bỏ qua khi bài viết chỉ nhắc tên Luật"},
    {"phrase": "Nghị định quy định chi tiết Luật Bảo vệ bí mật nhà nước", "keyword_rule_code": "", "is_regex": False, "enabled": True, "note": "Bỏ qua văn bản tuyên truyền pháp luật"},
    {"phrase": "công tác bảo vệ bí mật nhà nước", "keyword_rule_code": "BM-04", "is_regex": False, "enabled": True, "note": "Bỏ qua tin hội nghị/tập huấn công tác bảo vệ BMNN"},
    {"phrase": "tập huấn bảo vệ bí mật nhà nước", "keyword_rule_code": "BM-04", "is_regex": False, "enabled": True, "note": "Bỏ qua tin tập huấn"},
    {"phrase": "danh mục bí mật nhà nước", "keyword_rule_code": "BM-04", "is_regex": False, "enabled": True, "note": "Bỏ qua bài phổ biến 33 danh mục BMNN công khai"},
    {"phrase": "quy chế bảo vệ bí mật nhà nước", "keyword_rule_code": "BM-04", "is_regex": False, "enabled": True, "note": "Bỏ qua đăng tải quy chế nội bộ công khai"},
    {"phrase": "tuyên truyền bảo vệ bí mật nhà nước", "keyword_rule_code": "BM-04", "is_regex": False, "enabled": True, "note": "Bỏ qua bài tuyên truyền pháp luật"},
    {"phrase": "mật khẩu", "keyword_rule_code": "", "is_regex": False, "enabled": True, "note": "Tránh báo nhầm từ phổ thông"},
    {"phrase": "bảo mật", "keyword_rule_code": "", "is_regex": False, "enabled": True, "note": "Tránh báo nhầm từ phổ thông"},
    {"phrase": "chính sách bảo mật", "keyword_rule_code": "", "is_regex": False, "enabled": True, "note": "Tránh báo nhầm chân trang"},
    {"phrase": "mật độ", "keyword_rule_code": "", "is_regex": False, "enabled": True, "note": "Tránh báo nhầm từ ghép"},
    {"phrase": "mật thiết", "keyword_rule_code": "", "is_regex": False, "enabled": True, "note": "Tránh báo nhầm từ ghép"},
    {"phrase": "mật ong", "keyword_rule_code": "", "is_regex": False, "enabled": True, "note": "Tránh báo nhầm từ ghép"},
    # Ngoại lệ giảm báo nhầm dân sự cho BM-08 ("cao điểm")
    {"phrase": "giờ cao điểm", "keyword_rule_code": "BM-08", "is_regex": False, "enabled": True, "note": "Tránh báo nhầm giao thông/điện lực"},
    {"phrase": "mùa cao điểm", "keyword_rule_code": "BM-08", "is_regex": False, "enabled": True, "note": "Tránh báo nhầm du lịch/mùa vụ"},
    {"phrase": "cao điểm nắng nóng", "keyword_rule_code": "BM-08", "is_regex": False, "enabled": True, "note": "Tránh báo nhầm thời tiết/điện lực"},
    {"phrase": "cao điểm du lịch", "keyword_rule_code": "BM-08", "is_regex": False, "enabled": True, "note": "Tránh báo nhầm du lịch"},
    {"phrase": "cao điểm hè", "keyword_rule_code": "BM-08", "is_regex": False, "enabled": True, "note": "Tránh báo nhầm sinh hoạt hè/điện lực"},
    {"phrase": "cao điểm tiêm chủng", "keyword_rule_code": "BM-08", "is_regex": False, "enabled": True, "note": "Tránh báo nhầm y tế cộng đồng"},
    {"phrase": "cao điểm tiêu dùng", "keyword_rule_code": "BM-08", "is_regex": False, "enabled": True, "note": "Tránh báo nhầm thương mại"},
    {"phrase": "tháng cao điểm vì người nghèo", "keyword_rule_code": "BM-08", "is_regex": False, "enabled": True, "note": "Tránh báo nhầm vận động an sinh xã hội"},
    {"phrase": "cao điểm tổng vệ sinh môi trường", "keyword_rule_code": "BM-08", "is_regex": False, "enabled": True, "note": "Tránh báo nhầm vệ sinh môi trường"},
    {"phrase": "cao điểm tổng vệ sinh môi trường", "keyword_rule_code": "BM-11", "is_regex": False, "enabled": True, "note": "Tránh báo nhầm kế hoạch vệ sinh môi trường"},
    {"phrase": "cao điểm khám sức khỏe định kỳ", "keyword_rule_code": "BM-08", "is_regex": False, "enabled": True, "note": "Tránh báo nhầm y tế cơ sở"},
    {"phrase": "cao điểm khám sức khỏe định kỳ", "keyword_rule_code": "BM-11", "is_regex": False, "enabled": True, "note": "Tránh báo nhầm kế hoạch khám sức khỏe"},
    {"phrase": "cao điểm tuyên truyền, hướng dẫn người dân", "keyword_rule_code": "BM-08", "is_regex": False, "enabled": True, "note": "Tránh báo nhầm chiến dịch hướng dẫn Zalo/VNeID"},
    {"phrase": "cao điểm tuyên truyền, hướng dẫn người dân", "keyword_rule_code": "BM-11", "is_regex": False, "enabled": True, "note": "Tránh báo nhầm kế hoạch tuyên truyền dịch vụ công"},
    {"phrase": "cao điểm thu nhận, kích hoạt tài khoản định danh", "keyword_rule_code": "BM-08", "is_regex": False, "enabled": True, "note": "Tránh báo nhầm chiến dịch kích hoạt định danh điện tử"},
    {"phrase": "cao điểm hướng dẫn người dân tích hợp", "keyword_rule_code": "BM-08", "is_regex": False, "enabled": True, "note": "Tránh báo nhầm chiến dịch chuyển đổi số"},
    {"phrase": "cao điểm 100 ngày xử lý các điểm nghẽn về chuyển đổi số", "keyword_rule_code": "BM-08", "is_regex": False, "enabled": True, "note": "Tránh báo nhầm chiến dịch chuyển đổi số"},
    {"phrase": "cao điểm 100 ngày xử lý các điểm nghẽn về chuyển đổi số", "keyword_rule_code": "BM-11", "is_regex": False, "enabled": True, "note": "Tránh báo nhầm kế hoạch chuyển đổi số"},
    # Ngoại lệ thể thao cho BM-10 ("phòng thủ")
    {"phrase": "lối chơi phòng thủ", "keyword_rule_code": "BM-10", "is_regex": False, "enabled": True, "note": "Tránh báo nhầm tin thể thao"},
    {"phrase": "bóng đá phòng thủ", "keyword_rule_code": "BM-10", "is_regex": False, "enabled": True, "note": "Tránh báo nhầm tin thể thao"},
    # Ngoại lệ tránh báo nhầm cho BM-12 ("bản số") & BM-17 (thủ tục tố cáo công khai)
    {"phrase": "văn bản số", "keyword_rule_code": "BM-12", "is_regex": False, "enabled": True, "note": "Tránh báo nhầm số hiệu văn bản công khai"},
    {"phrase": "xuất bản số", "keyword_rule_code": "BM-12", "is_regex": False, "enabled": True, "note": "Tránh báo nhầm giấy phép xuất bản/Cổng TTĐT"},
    {"phrase": "thủ tục giải quyết tố cáo", "keyword_rule_code": "BM-17", "is_regex": False, "enabled": True, "note": "Tránh báo nhầm văn bản hướng dẫn TTHC tố cáo"},
    {"phrase": "điều kiện thụ lý tố cáo", "keyword_rule_code": "BM-17", "is_regex": False, "enabled": True, "note": "Tránh báo nhầm quy trình thụ lý tố cáo công khai"},
    {"phrase": "trình tự giải quyết tố cáo", "keyword_rule_code": "BM-17", "is_regex": False, "enabled": True, "note": "Tránh báo nhầm quy trình giải quyết tố cáo"},
]


def seed_bmnn_rule_pack(db: Database) -> dict[str, int]:
    """Idempotently upsert the full 33-list BMNN rule pack (BM-01..BM-24) and exclusions into SQLite."""
    existing_codes = {k["rule_code"] for k in db.list_keywords(enabled_only=False)}
    stats = {"keywords_inserted": 0, "keywords_updated": 0, "exclusions_upserted": 0}
    for rule in DEFAULT_BMNN_RULES:
        is_update = rule["rule_code"] in existing_codes
        db.upsert_keyword(rule)
        existing_codes.add(rule["rule_code"])
        stats["keywords_updated" if is_update else "keywords_inserted"] += 1

    for excl in DEFAULT_BMNN_EXCLUSIONS:
        kw_id = None
        rc = str(excl.get("keyword_rule_code") or "").strip()
        if rc:
            kw = db.get_keyword_by_code(rc)
            if kw:
                kw_id = int(kw["id"])
        db.upsert_exclusion(
            {
                "phrase": excl["phrase"],
                "applies_to_keyword_id": kw_id,
                "is_regex": bool(excl.get("is_regex", False)),
                "enabled": bool(excl.get("enabled", True)),
                "note": str(excl.get("note", "")),
            }
        )
        stats["exclusions_upserted"] += 1

    return stats

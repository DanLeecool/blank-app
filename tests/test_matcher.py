from bmnn_scanner.matcher import (
    ExclusionRule,
    KeywordRule,
    fold_vietnamese,
    match_document,
    validate_regex,
)


def _kw(
    id_: int = 1,
    code: str = "BM-01",
    pattern: str = "MẬT",
    match_type: str = "exact",
    severity: str = "high",
    accent_sensitive: bool = True,
    case_sensitive: bool = False,
    target_scope: str = "all",
) -> KeywordRule:
    return KeywordRule(
        id=id_,
        rule_code=code,
        label=pattern,
        pattern=pattern,
        match_type=match_type,
        severity=severity,
        accent_sensitive=accent_sensitive,
        case_sensitive=case_sensitive,
        target_scope=target_scope,
    )


def test_nfc_and_nfd_equivalence():
    nfd_text = "BA\u0301O CA\u0301O\nMA\u0302\u0323T\nSo: 12/CV"
    res = match_document(nfd_text, "html", [_kw(pattern="MẬT", match_type="exact")], [])
    assert len(res) == 1
    assert res[0].match_count == 1
    assert "MẬT" in res[0].snippet


def test_accent_folding_including_d_stroke():
    folded, idx_map = fold_vietnamese("Đặc biệt tối mật")
    assert folded == "Dac biet toi mat"
    assert len(idx_map) == len(folded) + 1

    rule_toi = _kw(id_=1, code="BM-01", pattern="tối mật", match_type="phrase", accent_sensitive=False)
    rule_dac = _kw(id_=2, code="BM-02", pattern="đặc biệt", match_type="phrase", accent_sensitive=False)
    res = match_document("Noi dung toi mat va dac biet quan trong.", "pdf", [rule_toi, rule_dac], [])
    assert {r.rule_code for r in res} == {"BM-01", "BM-02"}


def test_exact_vs_phrase_matching():
    rule = _kw(pattern="MẬT", match_type="exact", case_sensitive=False)
    assert len(match_document("MẬT\nSố: 12/CV", "docx", [rule], [])) == 1
    assert len(match_document("| MẬT | Số 01 |", "docx", [rule], [])) == 1
    assert len(match_document("Độ mật: [MẬT]", "pdf", [rule], [])) == 1
    assert match_document("Đây là mật độ dân số cao.", "html", [rule], []) == []
    assert match_document("Vui lòng đổi mật khẩu ngay.", "html", [rule], []) == []
    assert match_document("Quan hệ mật thiết với đơn vị.", "html", [rule], []) == []

    phrase = _kw(pattern="báo cáo tài chính nội bộ", match_type="phrase")
    assert len(match_document("Kèm theo báo cáo tài chính nội bộ năm 2026.", "pdf", [phrase], [])) == 1

    bound = _kw(pattern="abc", match_type="phrase")
    assert match_document("Token xabcy khong khop.", "html", [bound], []) == []


def test_local_exclusion_window_per_occurrence():
    rule = _kw(pattern="bí mật nhà nước", match_type="phrase")
    excl = ExclusionRule(
        id=10,
        phrase="Luật Bảo vệ bí mật nhà nước",
        applies_to_keyword_id=None,
        is_regex=False,
    )
    filler = " x" * 120
    text = f"Theo Luật Bảo vệ bí mật nhà nước năm 2018.{filler} Nghi lo bí mật nhà nước trong phu luc."
    res = match_document(text, "html", [rule], [excl])
    assert len(res) == 1
    assert res[0].match_count == 1
    assert "Nghi lo bí mật nhà nước" in res[0].snippet


def test_exclusion_scoping():
    r1 = _kw(id_=1, code="BM-01", pattern="bí mật nhà nước", match_type="phrase")
    r2 = _kw(id_=2, code="BM-02", pattern="bí mật", match_type="phrase")
    excl = ExclusionRule(
        id=1,
        phrase="Luật Bảo vệ bí mật nhà nước",
        applies_to_keyword_id=1,
        is_regex=False,
    )
    text = "Theo Luật Bảo vệ bí mật nhà nước."
    res = match_document(text, "html", [r1, r2], [excl])
    assert [r.rule_code for r in res] == ["BM-02"]


def test_target_scope_and_store_snippets_false():
    rule = _kw(pattern="TỐI MẬT", match_type="exact", target_scope="attachment")
    assert match_document("TỐI MẬT", "html", [rule], []) == []
    res_pdf = match_document("TỐI MẬT", "pdf", [rule], [], store_snippets=False)
    assert len(res_pdf) == 1
    assert res_pdf[0].snippet == ""
    assert len(match_document("TỐI MẬT", "zip:pdf", [rule], [])) == 1


def test_nfd_offset_alignment_for_snippet_and_exclusion():
    prefix = "Từ đệm có nhiều dấu: " + ("ệ\u0300a\u0301 " * 15)
    nfd_text = prefix + "toi mat trong cong van " + ("ệ\u0300 " * 20)
    rule = _kw(pattern="tối mật", match_type="phrase", accent_sensitive=False)
    res = match_document(nfd_text, "pdf", [rule], [], store_snippets=True)
    assert len(res) == 1
    assert "toi mat trong cong van" in res[0].snippet
    assert len(res[0].snippet) <= 130


def test_invalid_regex_rejected_and_skipped():
    ok, err = validate_regex("(unclosed")
    assert not ok
    assert err
    ok2, _ = validate_regex(r"\bBM-\d+\b")
    assert ok2

    bad = _kw(id_=1, code="BAD", pattern="(unclosed", match_type="regex")
    good = _kw(id_=2, code="GOOD", pattern=r"BM-\d+", match_type="regex")
    res = match_document("Ma ho so BM-99", "html", [bad, good], [])
    assert [r.rule_code for r in res] == ["GOOD"]

"""Vietnamese-aware keyword matcher with NFC normalization, accent folding, and local exclusions."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

_EXACT_DELIMS = set("|:\n\r\t[](){};\"'«»<>/\\-–—\ufeff")
_EXACT_WS = {" ", "\xa0", "\u200b"}
_EXCLUSION_WINDOW = 80
_SNIPPET_RADIUS = 60


@dataclass(frozen=True)
class KeywordRule:
    id: int
    rule_code: str
    label: str
    pattern: str
    match_type: str = "phrase"  # exact | phrase | regex
    severity: str = "medium"  # high | medium | low
    accent_sensitive: bool = True
    case_sensitive: bool = False
    target_scope: str = "all"  # all | html | attachment
    enabled: bool = True


@dataclass(frozen=True)
class ExclusionRule:
    id: int
    phrase: str
    applies_to_keyword_id: int | None = None
    is_regex: bool = False
    enabled: bool = True


@dataclass(frozen=True)
class MatchResult:
    keyword_id: int
    rule_code: str
    label: str
    severity: str
    match_count: int
    snippet: str


def fold_vietnamese(text: str) -> tuple[str, list[int]]:
    """Return NFC-derived accent-folded string plus index map back to NFC text.

    The returned ``idx_map`` has length ``len(folded) + 1`` with sentinel ``len(nfc)``
    so any slice ``folded[s:e]`` maps cleanly to ``nfc[idx_map[s]:idx_map[e]]``.
    """
    nfc = unicodedata.normalize("NFC", text)
    out_chars: list[str] = []
    idx_map: list[int] = []
    for i, ch in enumerate(nfc):
        if ch == "đ":
            out_chars.append("d")
            idx_map.append(i)
        elif ch == "Đ":
            out_chars.append("D")
            idx_map.append(i)
        else:
            decomp = unicodedata.normalize("NFD", ch)
            base_chars = [c for c in decomp if unicodedata.category(c) != "Mn"]
            for bc in base_chars:
                out_chars.append(bc)
                idx_map.append(i)
    idx_map.append(len(nfc))
    return "".join(out_chars), idx_map


def validate_regex(pattern: str) -> tuple[bool, str]:
    """Validate a Python regex pattern cleanly without crashing callers."""
    if not pattern:
        return False, "Biểu thức regex không được để trống."
    try:
        re.compile(pattern)
        return True, ""
    except re.error as exc:
        return False, str(exc)


def _scope_matches(target_scope: str, source_type: str) -> bool:
    scope = (target_scope or "all").lower()
    src = (source_type or "").lower()
    if scope == "all":
        return True
    if scope == "html":
        return src == "html"
    if scope == "attachment":
        return src != "html"
    return True


def _is_word_char(ch: str) -> bool:
    return ch.isalnum() or ch == "_"


def _has_phrase_boundaries(text: str, start: int, end: int) -> bool:
    if start > 0 and _is_word_char(text[start - 1]):
        return False
    if end < len(text) and _is_word_char(text[end]):
        return False
    return True


def _is_exact_standalone(text: str, start: int, end: int) -> bool:
    """True when match stands alone on a line, table cell, header, or bracketed label."""
    if not _has_phrase_boundaries(text, start, end):
        return False

    i = start - 1
    spaces_left = 0
    while i >= 0 and text[i] in _EXACT_WS:
        spaces_left += 1
        i -= 1
    if i >= 0 and spaces_left < 2 and text[i] not in _EXACT_DELIMS:
        # Allow single NBSP flanking a standalone token if bounded by delimiters/start/end or >=1 NBSP.
        return False

    j = end
    spaces_right = 0
    while j < len(text) and text[j] in _EXACT_WS:
        spaces_right += 1
        j += 1
    if j < len(text) and spaces_right < 2 and text[j] not in _EXACT_DELIMS:
        if text[j] in ".,!":
            k = j + 1
            while k < len(text) and text[k] in _EXACT_WS:
                k += 1
            if k < len(text) and text[k] not in "\n\r|":
                return False
        else:
            return False

    return True


def _build_snippet(nfc_text: str, start: int, end: int) -> str:
    s = max(0, start - _SNIPPET_RADIUS)
    e = min(len(nfc_text), end + _SNIPPET_RADIUS)
    raw = nfc_text[s:e].replace("\r", " ").replace("\n", " ")
    collapsed = " ".join(raw.split())
    prefix = "..." if s > 0 else ""
    suffix = "..." if e < len(nfc_text) else ""
    snippet = f"{prefix}{collapsed}{suffix}"
    return snippet[:126]


def _compile_exclusions(
    exclusions: list[ExclusionRule],
    keyword_id: int,
    fold_accent: bool = False,
) -> list[re.Pattern[str]]:
    compiled: list[re.Pattern[str]] = []
    for excl in exclusions:
        if not excl.enabled:
            continue
        if excl.applies_to_keyword_id is not None and excl.applies_to_keyword_id != keyword_id:
            continue
        phrase_nfc = unicodedata.normalize("NFC", excl.phrase.strip())
        if not phrase_nfc:
            continue
        try:
            if excl.is_regex:
                compiled.append(re.compile(phrase_nfc, re.IGNORECASE))
            else:
                target = fold_vietnamese(phrase_nfc)[0] if fold_accent else phrase_nfc
                compiled.append(re.compile(re.escape(target), re.IGNORECASE))
        except re.error:
            continue
    return compiled


def _is_excluded_at(
    text: str,
    match_start: int,
    match_end: int,
    compiled_exclusions: list[re.Pattern[str]],
) -> bool:
    if not compiled_exclusions:
        return False
    win_start = max(0, match_start - _EXCLUSION_WINDOW)
    win_end = min(len(text), match_end + _EXCLUSION_WINDOW)
    window = text[win_start:win_end]
    rel_start = match_start - win_start
    rel_end = match_end - win_start
    for pat in compiled_exclusions:
        for em in pat.finditer(window):
            if em.start() <= rel_start and rel_end <= em.end():
                return True
            if not (em.end() <= rel_start or em.start() >= rel_end):
                return True
    return False


_SEVERITY_DOWNGRADE = {"high": "medium", "medium": "low", "low": "low"}

# Explicit Tier 1 stamps / sensitive PII rules never downgraded on public draft consultations.
_CONSULTATION_PROTECTED_RULES = {
    "BM-01",
    "BM-02",
    "BM-03",
    "BM-05",
    "BM-06",
    "BM-07",
    "BM-12",
    "BM-13",
    "BM-14",
    "BM-17",
}

# Even inside BMNN training articles, real numbered secret dispatches and whistleblower PII stay high.
_TRAINING_PROTECTED_RULES = {"BM-14", "BM-17"}

_BMNN_TRAINING_RE = re.compile(
    r"(?:"
    r"(?:tap huan|tuyen truyen|pho bien|quan triet|trien khai thi hanh|hoi nghi|tim hieu|quy dinh|quy che|huong dan)"
    r"[\s\S]{0,45}"
    r"(?:luat bao ve bi mat nha nuoc|cong tac bao ve bi mat nha nuoc|danh muc bi mat nha nuoc|bao ve bi mat nha nuoc|van ban dien tu bi mat)"
    r"|tong hop\s+\d{1,2}\s+danh muc bi mat nha nuoc"
    r"|van ban co do\s*[\"“”']?(?:mat|toi mat|tuyet mat)[\"“”']?\s*(?:va\s*[\"“”']?(?:toi mat|tuyet mat)[\"“”']?\s*)?(?:phai|duoc)"
    r")",
    re.IGNORECASE,
)

_PUBLIC_CONSULTATION_RE = re.compile(
    r"(?:"
    r"lay y kien[\s\S]{0,25}gop y[\s\S]{0,25}du thao"
    r"|gop y du thao van ban quy pham phap luat"
    r"|cong khai lay y kien nhan dan"
    r")",
    re.IGNORECASE,
)


def detect_public_context(text: str, source_type: str = "") -> str | None:
    """Detect benign public legal-training or draft-consultation context for Tier 4 severity downgrade."""
    if not text:
        return None
    folded, _ = fold_vietnamese(text)
    if _BMNN_TRAINING_RE.search(folded):
        return "bmnn_training"
    if (source_type or "").lower() == "html" and _PUBLIC_CONSULTATION_RE.search(folded):
        return "public_consultation"
    return None


def match_document(
    text: str,
    source_type: str,
    keywords: list[KeywordRule],
    exclusions: list[ExclusionRule],
    store_snippets: bool = True,
    downgrade_public_context: bool = True,
) -> list[MatchResult]:
    """Match enabled keyword rules against extracted document text with local exclusions and Tier 4 context filtering."""
    if not text:
        return []

    nfc_text = unicodedata.normalize("NFC", text)
    folded_text: str | None = None
    folded_map: list[int] | None = None
    public_ctx = detect_public_context(nfc_text, source_type) if downgrade_public_context else None
    results: list[MatchResult] = []

    for rule in keywords:
        if not rule.enabled or not _scope_matches(rule.target_scope, source_type):
            continue
        raw_pattern = unicodedata.normalize("NFC", rule.pattern)
        if not raw_pattern.strip():
            continue

        if rule.accent_sensitive:
            haystack = nfc_text
            needle = raw_pattern
            idx_map = None
        else:
            if folded_text is None or folded_map is None:
                folded_text, folded_map = fold_vietnamese(nfc_text)
            haystack = folded_text
            needle, _ = fold_vietnamese(raw_pattern)
            idx_map = folded_map

        flags = 0 if rule.case_sensitive else re.IGNORECASE
        match_type = (rule.match_type or "phrase").lower()
        try:
            if match_type == "regex":
                compiled = re.compile(needle, flags)
            else:
                compiled = re.compile(re.escape(needle), flags)
        except re.error:
            continue

        excl_patterns = _compile_exclusions(exclusions, rule.id, fold_accent=False)
        folded_excl_patterns = (
            _compile_exclusions(exclusions, rule.id, fold_accent=True)
            if not rule.accent_sensitive
            else []
        )
        count = 0
        first_span: tuple[int, int] | None = None

        for m in compiled.finditer(haystack):
            h_start, h_end = m.start(), m.end()
            if h_start == h_end:
                continue

            if match_type == "exact" and not _is_exact_standalone(haystack, h_start, h_end):
                continue
            if match_type == "phrase" and not _has_phrase_boundaries(haystack, h_start, h_end):
                continue

            if idx_map is not None:
                orig_start = idx_map[h_start]
                orig_end = idx_map[h_end]
            else:
                orig_start, orig_end = h_start, h_end

            if _is_excluded_at(nfc_text, orig_start, orig_end, excl_patterns):
                continue
            if folded_excl_patterns and _is_excluded_at(haystack, h_start, h_end, folded_excl_patterns):
                continue

            count += 1
            if first_span is None:
                first_span = (orig_start, orig_end)

        if count > 0 and first_span is not None:
            eff_severity = rule.severity
            ctx_tag = ""
            if public_ctx == "bmnn_training" and rule.rule_code not in _TRAINING_PROTECTED_RULES:
                eff_severity = _SEVERITY_DOWNGRADE.get(eff_severity, eff_severity)
                ctx_tag = "[Tuyên truyền/Tập huấn BMNN] "
            elif public_ctx == "public_consultation" and rule.rule_code not in _CONSULTATION_PROTECTED_RULES:
                eff_severity = _SEVERITY_DOWNGRADE.get(eff_severity, eff_severity)
                ctx_tag = "[Góp ý dự thảo công khai] "

            if store_snippets:
                raw_snip = _build_snippet(nfc_text, first_span[0], first_span[1])
                snippet = f"{ctx_tag}{raw_snip}"[:160] if ctx_tag else raw_snip
            else:
                snippet = ""

            results.append(
                MatchResult(
                    keyword_id=rule.id,
                    rule_code=rule.rule_code,
                    label=rule.label,
                    severity=eff_severity,
                    match_count=count,
                    snippet=snippet,
                )
            )

    return results

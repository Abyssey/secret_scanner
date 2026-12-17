use memchr::{memchr_iter, memmem};
use zeroize::Zeroizing;

use crate::model::{FindingCategory, RawFinding, Severity};

use super::TextScanOptions;
use super::context::PreparedTextContext;
pub(super) use super::pii_prefilter::PiiMatchers;
use super::pii_prefilter::{
    DIGIT_CARD_HYPHEN, DIGIT_DRIVER_HYPHEN, DIGIT_RRN_HYPHEN, PiiKeywordWindows,
    for_each_regex_window_match, scan_digit_pii_candidate_bits,
};
use super::validators::{current_utc_year, format_location, snap_ceil_char, snap_floor_char};

pub(super) const CONFIDENCE_THRESHOLD: i32 = 75;
pub(super) const MAX_PII_HITS_PER_RULE: usize = 8;

pub(super) fn scan_text_pii_with_bits(
    m: &PiiMatchers,
    text: &str,
    opts: &TextScanOptions<'_>,
    prep: &PreparedTextContext,
    precomputed_digit_bits: Option<u8>,
    out: &mut Vec<RawFinding>,
) {
    if text.is_empty() || out.len() >= 64 {
        return;
    }
    let digit_bits =
        precomputed_digit_bits.unwrap_or_else(|| scan_digit_pii_candidate_bits(text.as_bytes()));
    let (kw_hints, windows) = PiiKeywordWindows::from_text(m, text);
    if digit_bits == 0 && kw_hints == 0 {
        return;
    }

    let mut line_tracker = LineOffsetTracker::new(text);
    let ctx = PiiScanCtx { text, opts, prep };
    if ((digit_bits & DIGIT_RRN_HYPHEN) != 0 || !windows.rrn.is_empty()) && out.len() < 64 {
        scan_rrn_and_frn(m, &ctx, digit_bits, &windows.rrn, &mut line_tracker, out);
    }
    if ((digit_bits & DIGIT_CARD_HYPHEN) != 0 || !windows.card.is_empty()) && out.len() < 64 {
        scan_payment_cards(m, &ctx, digit_bits, &windows.card, &mut line_tracker, out);
    }
    if !windows.bank.is_empty() && out.len() < 64 {
        super::pii_gov_fin::scan_bank_accounts(m, &ctx, &windows.bank, &mut line_tracker, out);
    }
    if !windows.passport.is_empty() && out.len() < 64 {
        super::pii_gov_fin::scan_passports(m, &ctx, &windows.passport, &mut line_tracker, out);
    }
    if ((digit_bits & DIGIT_DRIVER_HYPHEN) != 0 || !windows.license.is_empty()) && out.len() < 64 {
        super::pii_gov_fin::scan_driver_licenses(
            m,
            &ctx,
            (digit_bits & DIGIT_DRIVER_HYPHEN) != 0,
            &windows.license,
            &mut line_tracker,
            out,
        );
    }
    if !windows.nhi.is_empty() && out.len() < 64 {
        super::pii_gov_fin::scan_health_insurance(m, &ctx, &windows.nhi, &mut line_tracker, out);
    }
}

pub(super) struct LineOffsetTracker<'a> {
    bytes: &'a [u8],
    last_pos: usize,
    last_line: usize,
}

impl<'a> LineOffsetTracker<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            bytes: text.as_bytes(),
            last_pos: 0,
            last_line: 1,
        }
    }

    pub(super) fn line_at(&mut self, offset: usize) -> usize {
        let clamped = offset.min(self.bytes.len());
        if clamped < self.last_pos {
            self.last_pos = 0;
            self.last_line = 1;
        }
        if clamped > self.last_pos {
            self.last_line += memchr_iter(b'\n', &self.bytes[self.last_pos..clamped]).count();
            self.last_pos = clamped;
        }
        self.last_line
    }
}

pub(super) fn proximity_slice(text: &str, start: usize, end: usize, radius: usize) -> &str {
    let ws = snap_floor_char(text, start.saturating_sub(radius));
    let we = snap_ceil_char(text, end.saturating_add(radius).min(text.len()));
    &text[ws..we]
}

const MAX_SAME_LINE_HALF_BYTES: usize = 1024;

pub(super) fn same_line_slice(text: &str, start: usize, end: usize) -> &str {
    let b = text.as_bytes();
    let left_bound = snap_floor_char(text, start.saturating_sub(MAX_SAME_LINE_HALF_BYTES));
    let right_bound = snap_ceil_char(
        text,
        end.saturating_add(MAX_SAME_LINE_HALF_BYTES).min(b.len()),
    );
    let ls = memchr::memrchr(b'\n', &b[left_bound..start])
        .map_or(left_bound, |i| left_bound + i + 1);
    let le = memchr::memchr(b'\n', &b[end..right_bound]).map_or(right_bound, |i| end + i);
    &text[ls..le]
}

pub(super) fn has_any_ci(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|&n| contains_ci(haystack, n))
}

pub(super) fn contains_ci(haystack: &str, needle: &str) -> bool {
    if needle.is_ascii() {
        haystack
            .as_bytes()
            .windows(needle.len())
            .any(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
    } else {
        memmem::find(haystack.as_bytes(), needle.as_bytes()).is_some()
    }
}

const NEGATIVE_ID_MARKERS: &[&str] = &[
    "법인등록번호",
    "법인번호",
    "법인등록",
    "등기번호",
    "사업자등록번호",
    "사업자번호",
    "주문번호",
    "송장번호",
    "운송장",
    "결재번호",
    "계약번호",
    "문서번호",
    "접수번호",
    "출원번호",
    "특허번호",
    "품목코드",
    "바코드",
    "시리얼번호",
    "예시",
    "샘플",
    "더미",
    "sample",
    "example",
    "dummy",
    "placeholder",
    "fixture",
];

const PLACEHOLDER_ID_MARKERS: &[&str] = &[
    "예시",
    "샘플",
    "더미",
    "sample",
    "example",
    "dummy",
    "placeholder",
    "fixture",
];

pub(super) fn negative_context_penalty(
    text: &str,
    start: usize,
    end: usize,
    tight_positive: &[&str],
) -> i32 {
    let line = same_line_slice(text, start, end);
    if has_any_ci(line, PLACEHOLDER_ID_MARKERS) {
        return -65;
    }
    let local_pos = proximity_slice(text, start, end, 48);
    if has_any_ci(local_pos, tight_positive) {
        return 0;
    }
    if has_any_ci(line, NEGATIVE_ID_MARKERS) {
        return -65;
    }
    // Check immediately preceding header/label line only when no previous number sits in between
    let pre_start = snap_floor_char(text, start.saturating_sub(64));
    let between = &text[pre_start..start];
    if !between.bytes().any(|b| b.is_ascii_digit()) && has_any_ci(between, NEGATIVE_ID_MARKERS) {
        return -65;
    }
    0
}

pub(super) fn source_or_log_penalty(prep: &PreparedTextContext) -> i32 {
    if prep.is_programming_source || prep.line_flags.is_diagnostic_log {
        -35
    } else {
        0
    }
}

const RRN_STRONG_KWS: &[&str] = &[
    "주민등록번호",
    "주민번호",
    "주민등록",
    "외국인등록번호",
    "외국인등록",
    "jumin",
    "resident_no",
    "resident_id",
    "rrn",
];

const RRN_MEDIUM_KWS: &[&str] = &[
    "생년월일",
    "성명",
    "이름",
    "사원",
    "직원",
    "원천징수",
    "연말정산",
    "부양가족",
    "급여",
    "인사",
];

const CRN_REGISTRY_PREFIXES: &[[u8; 6]] = &[
    *b"110111", *b"110112", *b"110114", *b"120111", *b"130111", *b"131111", *b"134111", *b"160111",
    *b"170111", *b"180111", *b"190111", *b"200111",
];

pub(super) struct PiiScanCtx<'a> {
    pub(super) text: &'a str,
    pub(super) opts: &'a TextScanOptions<'a>,
    pub(super) prep: &'a PreparedTextContext,
}

fn scan_rrn_and_frn(
    m: &PiiMatchers,
    ctx: &PiiScanCtx<'_>,
    digit_bits: u8,
    rrn_windows: &[(usize, usize)],
    tracker: &mut LineOffsetTracker<'_>,
    out: &mut Vec<RawFinding>,
) {
    let mut hits = 0usize;
    for_each_regex_window_match(
        &m.rrn_hyphen_re,
        ctx.text,
        (digit_bits & DIGIT_RRN_HYPHEN) != 0,
        rrn_windows,
        |_, abs_s, abs_e| {
            if eval_rrn_match(ctx, (abs_s, abs_e), true, tracker, out) {
                hits += 1;
            }
            hits < MAX_PII_HITS_PER_RULE && out.len() < 64
        },
    );
    if !rrn_windows.is_empty() && hits < MAX_PII_HITS_PER_RULE && out.len() < 64 {
        for_each_regex_window_match(
            &m.rrn_compact_re,
            ctx.text,
            false,
            rrn_windows,
            |_, abs_s, abs_e| {
                if eval_rrn_match(ctx, (abs_s, abs_e), false, tracker, out) {
                    hits += 1;
                }
                hits < MAX_PII_HITS_PER_RULE && out.len() < 64
            },
        );
    }
}

fn eval_rrn_match(
    ctx: &PiiScanCtx<'_>,
    (start, end): (usize, usize),
    hyphenated: bool,
    tracker: &mut LineOffsetTracker<'_>,
    out: &mut Vec<RawFinding>,
) -> bool {
    let text = ctx.text;
    let prep = ctx.prep;
    let mut d = Zeroizing::new([0u8; 13]);
    let mut d_len = 0usize;
    for b in text.as_bytes()[start..end].iter().copied() {
        if b.is_ascii_digit() && d_len < 13 {
            d[d_len] = b - b'0';
            d_len += 1;
        }
    }
    if d_len != 13 {
        return false;
    }
    let Some((full_year, mm, is_foreigner)) = validate_rrn_calendar_and_tail(&d) else {
        return false;
    };
    let has_spaces = text[start..end].contains(char::is_whitespace);
    let win = proximity_slice(text, start, end, 300);
    let same_line = same_line_slice(text, start, end);
    let strong_kw = has_any_ci(win, RRN_STRONG_KWS);
    let strong_same_line = has_any_ci(same_line, RRN_STRONG_KWS);
    if has_spaces && !strong_same_line {
        return false;
    }
    let id_ok = rrn_frn_checksum_ok(&d, is_foreigner);
    let crn_ok = crn_checksum_ok(&d);
    let ascii6 = &text.as_bytes()[start..start + 6];
    let is_crn_prefix = CRN_REGISTRY_PREFIXES.iter().any(|p| p == ascii6);
    if (is_crn_prefix && d[6] <= 2 && !strong_kw) || (!id_ok && crn_ok && !strong_kw) {
        return false;
    }

    let post_2020_10 = full_year > 2020 || (full_year == 2020 && mm >= 10);
    let mut score = if hyphenated && !post_2020_10 && id_ok && full_year >= 1925 {
        80
    } else if hyphenated || (id_ok && !post_2020_10) {
        40
    } else {
        35
    };
    if strong_kw {
        score += 45;
    } else if hyphenated && has_any_ci(win, RRN_MEDIUM_KWS) {
        score += 25;
    } else if !hyphenated && id_ok && contains_ci(same_line, "주민") {
        score += 35;
    }
    score += negative_context_penalty(text, start, end, RRN_STRONG_KWS);
    if !(prep.is_programming_source && strong_same_line) {
        score += source_or_log_penalty(prep);
    }
    if prep.line_flags.is_diagnostic_log && !strong_same_line {
        return false;
    }
    if score < CONFIDENCE_THRESHOLD {
        return false;
    }

    let line_no = tracker.line_at(start);
    let yymmdd = &text[start..start + 6];
    let masked = format!("{yymmdd}-*******");
    let (rule_id, rule_name, remediation) = if is_foreigner {
        (
            "pii.foreigner_reg_no",
            "외국인등록번호 노출",
            "고유식별정보(외국인등록번호)가 평문으로 저장되어 있습니다. 보관 목적이 끝났다면 즉시 삭제하거나 암호화하세요.",
        )
    } else {
        (
            "pii.resident_reg_no",
            "주민등록번호 노출",
            "고유식별정보(주민등록번호)가 평문으로 저장되어 있습니다. 업무 목적 종료 시 즉시 삭제하거나 사내 암호화 저장소로 이관하세요.",
        )
    };
    out.push(RawFinding {
        severity: Severity::Critical,
        category: FindingCategory::PersonalInfo,
        rule_id: rule_id.to_string(),
        rule_name: rule_name.to_string(),
        location: format_location(ctx.opts.section_label, Some(line_no), "문서 본문"),
        masked_match: masked,
        paired_id: None,
        remediation_hint: remediation.to_string(),
        secret_fp: None,
    });
    true
}

fn validate_rrn_calendar_and_tail(d: &[u8; 13]) -> Option<(u16, u8, bool)> {
    let g = d[6];
    let century: u16 = match g {
        1 | 2 | 5 | 6 => 1900,
        3 | 4 | 7 | 8 => 2000,
        _ => return None,
    };
    let full_year = century + u16::from(d[0]) * 10 + u16::from(d[1]);
    let mm = d[2] * 10 + d[3];
    let dd = d[4] * 10 + d[5];
    if full_year > current_utc_year() || !(1..=12).contains(&mm) || dd == 0 {
        return None;
    }
    let is_leap = full_year.is_multiple_of(4)
        && (!full_year.is_multiple_of(100) || full_year.is_multiple_of(400));
    let max_day = match mm {
        2 => {
            if is_leap {
                29
            } else {
                28
            }
        }
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if dd > max_day {
        return None;
    }
    let tail = &d[7..13];
    if tail.iter().all(|&x| x == tail[0])
        || tail[..5].iter().all(|&x| x == 0)
        || tail == [1, 2, 3, 4, 5, 6]
        || tail == [6, 5, 4, 3, 2, 1]
        || tail == [2, 3, 4, 5, 6, 7]
        || tail == [7, 6, 5, 4, 3, 2]
    {
        return None;
    }
    Some((full_year, mm, g >= 5))
}

fn rrn_frn_checksum_ok(d: &[u8; 13], is_foreigner: bool) -> bool {
    const WEIGHTS: [u8; 12] = [2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5];
    let sum: u32 = d[..12]
        .iter()
        .zip(WEIGHTS.iter())
        .map(|(&digit, &w)| u32::from(digit) * u32::from(w))
        .sum();
    let base_mod = ((11 - (sum % 11)) % 10) as u8;
    if is_foreigner {
        let agency_code = d[7] * 10 + d[8];
        agency_code.is_multiple_of(2) && ((base_mod + 2) % 10) == d[12]
    } else {
        base_mod == d[12]
    }
}

fn crn_checksum_ok(d: &[u8; 13]) -> bool {
    let sum: u32 = d[..12]
        .iter()
        .enumerate()
        .map(|(idx, &digit)| u32::from(digit) * if idx.is_multiple_of(2) { 1 } else { 2 })
        .sum();
    let check = ((10 - (sum % 10)) % 10) as u8;
    check == d[12]
}

const CARD_STRONG_KWS: &[&str] = &[
    "카드번호",
    "신용카드",
    "체크카드",
    "법인카드",
    "결제카드",
    "유효기간",
    "cvv",
    "cvc",
];

const CARD_KO_SAME_LINE_KWS: &[&str] = &["카드번호", "신용카드", "체크카드", "법인카드", "결제카드"];

fn scan_payment_cards(
    m: &PiiMatchers,
    ctx: &PiiScanCtx<'_>,
    digit_bits: u8,
    card_windows: &[(usize, usize)],
    tracker: &mut LineOffsetTracker<'_>,
    out: &mut Vec<RawFinding>,
) {
    let mut hits = 0usize;
    for_each_regex_window_match(
        &m.card_delim_re,
        ctx.text,
        (digit_bits & DIGIT_CARD_HYPHEN) != 0,
        card_windows,
        |_, abs_s, abs_e| {
            if eval_card_match(ctx, (abs_s, abs_e), true, tracker, out) {
                hits += 1;
            }
            hits < MAX_PII_HITS_PER_RULE && out.len() < 64
        },
    );
    if !card_windows.is_empty() && hits < MAX_PII_HITS_PER_RULE && out.len() < 64 {
        for_each_regex_window_match(
            &m.card_compact_re,
            ctx.text,
            false,
            card_windows,
            |_, abs_s, abs_e| {
                if eval_card_match(ctx, (abs_s, abs_e), false, tracker, out) {
                    hits += 1;
                }
                hits < MAX_PII_HITS_PER_RULE && out.len() < 64
            },
        );
    }
}

fn eval_card_match(
    ctx: &PiiScanCtx<'_>,
    (start, end): (usize, usize),
    delimited: bool,
    tracker: &mut LineOffsetTracker<'_>,
    out: &mut Vec<RawFinding>,
) -> bool {
    let text = ctx.text;
    let prep = ctx.prep;
    let mut digits = Zeroizing::new(String::with_capacity(16));
    for b in text.as_bytes()[start..end].iter().copied() {
        if b.is_ascii_digit() {
            digits.push(b as char);
        }
    }
    if !is_valid_card_bin_and_luhn(digits.as_bytes()) {
        return false;
    }
    let win = proximity_slice(text, start, end, 300);
    let same_line = same_line_slice(text, start, end);
    let has_strong_pos = has_any_ci(win, CARD_STRONG_KWS);
    let ko_same_line = has_any_ci(same_line, CARD_KO_SAME_LINE_KWS);
    let pos_same_line = has_any_ci(same_line, CARD_STRONG_KWS);
    if prep.line_flags.is_diagnostic_log && !pos_same_line {
        return false;
    }

    let is_hyphen_delim = delimited && text[start..end].contains('-');
    let mut score = if is_hyphen_delim {
        75
    } else if delimited {
        60
    } else {
        35
    };
    if has_strong_pos {
        score += 45;
    } else if contains_ci(same_line, "카드")
        || (!prep.is_programming_source && contains_ci(same_line, "card"))
    {
        score += 40;
    } else if contains_ci(win, "카드") || contains_ci(win, "card") || contains_ci(win, "결제") {
        score += 20;
    }
    score += negative_context_penalty(text, start, end, CARD_STRONG_KWS);
    if !(prep.is_programming_source && ko_same_line) {
        score += source_or_log_penalty(prep);
    }
    if score < CONFIDENCE_THRESHOLD {
        return false;
    }

    let masked = if digits.len() == 16 {
        format!("{}-{}**-****-{}", &digits[..4], &digits[4..6], &digits[12..16])
    } else {
        format!("{}-******-*{}", &digits[..4], &digits[11..15])
    };
    let line_no = tracker.line_at(start);
    out.push(RawFinding {
        severity: Severity::High,
        category: FindingCategory::PersonalInfo,
        rule_id: "pii.payment_card".to_string(),
        rule_name: "신용·체크카드 번호 노출".to_string(),
        location: format_location(ctx.opts.section_label, Some(line_no), "문서 본문"),
        masked_match: masked,
        paired_id: None,
        remediation_hint:
            "카드번호가 평문으로 기재되어 있습니다. 결제 내역이나 카드번호 메모를 삭제하거나 암호화해 보관하세요."
                .to_string(),
        secret_fp: None,
    });
    true
}

fn is_valid_card_bin_and_luhn(digits: &[u8]) -> bool {
    let len = digits.len();
    if len == 15 {
        if !(digits.starts_with(b"34") || digits.starts_with(b"37")) {
            return false;
        }
    } else if len == 16 {
        let b2 = (digits[0] - b'0') * 10 + (digits[1] - b'0');
        let b4 = u16::from(digits[0] - b'0') * 1000
            + u16::from(digits[1] - b'0') * 100
            + u16::from(digits[2] - b'0') * 10
            + u16::from(digits[3] - b'0');
        let valid_prefix = digits[0] == b'4'
            || (51..=55).contains(&b2)
            || (2221..=2720).contains(&b4)
            || matches!(b2, 35 | 62 | 64 | 65 | 94)
            || b4 == 6011;
        if !valid_prefix {
            return false;
        }
    } else {
        return false;
    }
    if digits.iter().all(|&b| b == digits[0]) {
        return false;
    }
    luhn_valid(digits)
}

fn luhn_valid(digits: &[u8]) -> bool {
    let mut sum = 0u32;
    let mut double = false;
    for &b in digits.iter().rev() {
        let mut v = u32::from(b - b'0');
        if double {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
        double = !double;
    }
    sum.is_multiple_of(10)
}

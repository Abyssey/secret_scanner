use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use memchr::memchr_iter;
use regex::Regex;
use zeroize::Zeroizing;

use crate::model::{FindingCategory, RawFinding, Severity};

use super::TextScanOptions;
use super::context::PreparedTextContext;
use super::validators::{format_location, snap_ceil_char, snap_floor_char};

pub(super) const CONFIDENCE_THRESHOLD: i32 = 75;
pub(super) const MAX_PII_HITS_PER_RULE: usize = 8;

const KW_RRN: u8 = 1 << 0;
const KW_CARD: u8 = 1 << 1;
const KW_BANK: u8 = 1 << 2;
const KW_PASSPORT: u8 = 1 << 3;
const KW_LICENSE: u8 = 1 << 4;
const KW_NHI: u8 = 1 << 5;

pub(super) struct PiiMatchers {
    kw_ac: AhoCorasick,
    kw_bits: Vec<u8>,
    rrn_hyphen_re: Regex,
    rrn_compact_re: Regex,
    card_delim_re: Regex,
    card_compact_re: Regex,
    pub(super) bank_acct_re: Regex,
    pub(super) bank_compact_re: Regex,
    pub(super) passport_re: Regex,
    pub(super) driver_re: Regex,
    pub(super) nhi_re: Regex,
}

fn pii_matchers() -> &'static PiiMatchers {
    static MATCHERS: OnceLock<PiiMatchers> = OnceLock::new();
    MATCHERS.get_or_init(|| {
        let specs: &[(&str, u8)] = &[
            ("주민", KW_RRN),
            ("외국인등록", KW_RRN),
            ("생년월일", KW_RRN),
            ("원천징수", KW_RRN),
            ("연말정산", KW_RRN),
            ("jumin", KW_RRN),
            ("resident", KW_RRN),
            ("rrn", KW_RRN),
            ("카드", KW_CARD),
            ("결제", KW_CARD),
            ("유효기간", KW_CARD),
            ("card", KW_CARD),
            ("cvv", KW_CARD),
            ("cvc", KW_CARD),
            ("계좌", KW_BANK),
            ("은행", KW_BANK),
            ("뱅크", KW_BANK),
            ("예금주", KW_BANK),
            ("통장", KW_BANK),
            ("우체국", KW_BANK),
            ("새마을금고", KW_BANK),
            ("신협", KW_BANK),
            ("수협", KW_BANK),
            ("kb국민", KW_BANK),
            ("bank", KW_BANK),
            ("여권", KW_PASSPORT),
            ("passport", KW_PASSPORT),
            ("운전면허", KW_LICENSE),
            ("면허번호", KW_LICENSE),
            ("driver", KW_LICENSE),
            ("서울-", KW_LICENSE),
            ("부산-", KW_LICENSE),
            ("경기-", KW_LICENSE),
            ("경기남부-", KW_LICENSE),
            ("경기북부-", KW_LICENSE),
            ("인천-", KW_LICENSE),
            ("대구-", KW_LICENSE),
            ("광주-", KW_LICENSE),
            ("대전-", KW_LICENSE),
            ("울산-", KW_LICENSE),
            ("강원-", KW_LICENSE),
            ("충북-", KW_LICENSE),
            ("충남-", KW_LICENSE),
            ("전북-", KW_LICENSE),
            ("전남-", KW_LICENSE),
            ("경북-", KW_LICENSE),
            ("경남-", KW_LICENSE),
            ("제주-", KW_LICENSE),
            ("건강보험", KW_NHI),
            ("보험증", KW_NHI),
        ];
        let kws: Vec<&str> = specs.iter().map(|&(k, _)| k).collect();
        let kw_bits: Vec<u8> = specs.iter().map(|&(_, b)| b).collect();
        let kw_ac = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(&kws)
            .expect("valid PII keyword AhoCorasick");
        PiiMatchers {
            kw_ac,
            kw_bits,
            rrn_hyphen_re: Regex::new(r"\d{6}\s*-\s*[1-8]\d{6}").expect("rrn hyphen regex"),
            rrn_compact_re: Regex::new(r"\d{6}[1-8]\d{6}").expect("rrn compact regex"),
            card_delim_re: Regex::new(
                r"\d{4}-\d{4}-\d{4}-\d{4}|\d{4} \d{4} \d{4} \d{4}|\d{4}-\d{6}-\d{5}|\d{4} \d{6} \d{5}",
            )
            .expect("card delim regex"),
            card_compact_re: Regex::new(r"\d{15,16}").expect("card compact regex"),
            bank_acct_re: Regex::new(r"\d{2,6}-\d{2,7}-\d{1,7}(?:-\d{1,6})?")
                .expect("bank account regex"),
            bank_compact_re: Regex::new(r"\d{11,14}").expect("bank compact regex"),
            passport_re: Regex::new(r"(?-i:[MSRGD])(?:\d{8}|\d{3}[A-HJ-NP-Z]\d{4})")
                .expect("passport regex"),
            driver_re: Regex::new(
                r"(?:(?:1[1-9]|2[0-6]|28)|(?:서울|부산|경기남부|경기북부|경기|강원|충북|충남|전북|전남|경북|경남|제주|대구|인천|광주|대전|울산))-\d{2}-\d{6}-\d{2}",
            )
            .expect("driver license regex"),
            nhi_re: Regex::new(r"[1-8]-?\d{10}").expect("nhi regex"),
        }
    })
}

fn pii_prefilter_ac() -> &'static AhoCorasick {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    AC.get_or_init(|| {
        const PATS: &[&str] = &[
            // Track A: standalone PII entities & context keywords
            "주민", "외국인등록", "생년월일", "원천징수", "연말정산", "jumin", "resident", "rrn",
            "카드", "유효기간", "card", "cvv", "cvc",
            "계좌", "은행", "뱅크", "예금주", "통장", "우체국", "새마을금고", "신협", "수협",
            "kb국민", "bank",
            "여권", "passport",
            "운전면허", "면허번호", "driver", "서울-", "부산-", "경기-", "경기남부-", "경기북부-",
            "인천-", "대구-", "광주-", "대전-", "울산-", "강원-", "충북-", "충남-", "전북-", "전남-",
            "경북-", "경남-", "제주-",
            "건강보험", "보험증",
            // Track B: roster headers & vertical HR profile keys
            "성명", "이름", "사원명", "직원명", "임직원", "대상자", "가입자", "지원자",
            "fullname", "employeename", "staffname",
            "사번", "직번", "empno", "employeeid", "staffid",
            "휴대폰", "휴대전화", "핸드폰", "연락처", "전화번호", "모바일", "비상연락", "연락망",
            "mobile", "cellphone", "phonenumber",
            "출생일", "급여", "연봉", "기본급", "실수령액", "지급액", "인사평가", "고과",
            "평가등급", "주소", "거주지", "이력서", "인사카드",
        ];
        AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(PATS)
            .expect("valid unified PII prefilter AhoCorasick")
    })
}

/// Fast SIMD prefilter combining structured digit-shape candidates with unified Track A/B PII
/// keywords so UTF-8 plaintext/CSV documents never bypass PII or employee roster inspection.
pub fn has_pii_prefilter_bytes(bytes: &[u8]) -> bool {
    has_digit_pii_candidate_bytes(bytes) || pii_prefilter_ac().is_match(bytes)
}

/// Ultra-fast SIMD `memchr('-', bytes)` byte pre-check so unlabeled RRNs/FRNs and formatted payment
/// cards trigger inspection without penalizing non-PII source code or text files.
pub fn has_digit_pii_candidate_bytes(bytes: &[u8]) -> bool {
    for idx in memchr_iter(b'-', bytes) {
        if is_rrn_hyphen_byte_candidate(bytes, idx) || is_card_hyphen_byte_candidate(bytes, idx) {
            return true;
        }
    }
    false
}

#[inline]
fn is_bad_left_boundary(bytes: &[u8], start: usize) -> bool {
    start > 0 && {
        let prev = bytes[start - 1];
        prev.is_ascii_alphanumeric() || matches!(prev, b'-' | b'_' | b'/' | b'.')
    }
}

#[inline]
fn is_bad_right_boundary(bytes: &[u8], end: usize) -> bool {
    end < bytes.len() && {
        let next = bytes[end];
        next.is_ascii_alphanumeric()
            || matches!(next, b'-' | b'_' | b'/')
            || (next == b'.' && bytes.get(end + 1).is_some_and(u8::is_ascii_alphanumeric))
    }
}

#[inline]
pub(super) fn clean_span_boundaries(bytes: &[u8], start: usize, end: usize) -> bool {
    !is_bad_left_boundary(bytes, start) && !is_bad_right_boundary(bytes, end)
}

#[inline]
fn is_rrn_hyphen_byte_candidate(bytes: &[u8], dash_idx: usize) -> bool {
    if dash_idx < 6 || dash_idx + 7 >= bytes.len() {
        return false;
    }
    let start = dash_idx - 6;
    let end = dash_idx + 8;
    if !clean_span_boundaries(bytes, start, end) {
        return false;
    }
    if !bytes[start..dash_idx].iter().all(u8::is_ascii_digit)
        || !(b'1'..=b'8').contains(&bytes[dash_idx + 1])
        || !bytes[dash_idx + 2..end].iter().all(u8::is_ascii_digit)
    {
        return false;
    }
    let mm = (bytes[start + 2] - b'0') * 10 + (bytes[start + 3] - b'0');
    let dd = (bytes[start + 4] - b'0') * 10 + (bytes[start + 5] - b'0');
    (1..=12).contains(&mm) && (1..=31).contains(&dd)
}

#[inline]
fn is_card_hyphen_byte_candidate(bytes: &[u8], dash_idx: usize) -> bool {
    if dash_idx < 4 {
        return false;
    }
    let start = dash_idx - 4;
    if is_bad_left_boundary(bytes, start)
        || !bytes[start..dash_idx].iter().all(u8::is_ascii_digit)
        || !matches!(bytes[start], b'2'..=b'6' | b'9')
    {
        return false;
    }
    if dash_idx + 14 < bytes.len()
        && bytes[dash_idx + 5] == b'-'
        && bytes[dash_idx + 10] == b'-'
        && bytes[dash_idx + 1..dash_idx + 5]
            .iter()
            .all(u8::is_ascii_digit)
        && bytes[dash_idx + 6..dash_idx + 10]
            .iter()
            .all(u8::is_ascii_digit)
        && bytes[dash_idx + 11..dash_idx + 15]
            .iter()
            .all(u8::is_ascii_digit)
        && !is_bad_right_boundary(bytes, dash_idx + 15)
    {
        return true;
    }
    dash_idx + 13 < bytes.len()
        && bytes[dash_idx + 7] == b'-'
        && bytes[dash_idx + 1..dash_idx + 7]
            .iter()
            .all(u8::is_ascii_digit)
        && bytes[dash_idx + 8..dash_idx + 13]
            .iter()
            .all(u8::is_ascii_digit)
        && !is_bad_right_boundary(bytes, dash_idx + 13)
}

pub(super) fn scan_text_pii(
    text: &str,
    opts: &TextScanOptions<'_>,
    prep: &PreparedTextContext,
    out: &mut Vec<RawFinding>,
) {
    if text.is_empty() || out.len() >= 64 {
        return;
    }
    let m = pii_matchers();
    let has_digit_cand = has_digit_pii_candidate_bytes(text.as_bytes());
    let mut kw_hints = 0u8;
    for mat in m.kw_ac.find_iter(text.as_bytes()) {
        kw_hints |= m.kw_bits[mat.pattern().as_usize()];
    }
    if !has_digit_cand && kw_hints == 0 {
        return;
    }

    let mut line_tracker = LineOffsetTracker::new(text);
    let ctx = PiiScanCtx { text, opts, prep };
    if (has_digit_cand || (kw_hints & KW_RRN) != 0) && out.len() < 64 {
        scan_rrn_and_frn(m, &ctx, kw_hints, &mut line_tracker, out);
    }
    if (has_digit_cand || (kw_hints & KW_CARD) != 0) && out.len() < 64 {
        scan_payment_cards(m, &ctx, kw_hints, &mut line_tracker, out);
    }
    if (kw_hints & KW_BANK) != 0 && out.len() < 64 {
        super::pii_gov_fin::scan_bank_accounts(m, &ctx, &mut line_tracker, out);
    }
    if (kw_hints & KW_PASSPORT) != 0 && out.len() < 64 {
        super::pii_gov_fin::scan_passports(m, &ctx, &mut line_tracker, out);
    }
    if (kw_hints & KW_LICENSE) != 0 && out.len() < 64 {
        super::pii_gov_fin::scan_driver_licenses(m, &ctx, &mut line_tracker, out);
    }
    if (kw_hints & KW_NHI) != 0 && out.len() < 64 {
        super::pii_gov_fin::scan_health_insurance(m, &ctx, &mut line_tracker, out);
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

pub(super) fn same_line_slice(text: &str, start: usize, end: usize) -> &str {
    let b = text.as_bytes();
    let ls = memchr::memrchr(b'\n', &b[..start]).map_or(0, |i| i + 1);
    let le = memchr::memchr(b'\n', &b[end..]).map_or(b.len(), |i| end + i);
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
        haystack.contains(needle)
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
    kw_hints: u8,
    tracker: &mut LineOffsetTracker<'_>,
    out: &mut Vec<RawFinding>,
) {
    let mut hits = 0usize;
    let bytes = ctx.text.as_bytes();
    for mat in m.rrn_hyphen_re.find_iter(ctx.text) {
        if hits >= MAX_PII_HITS_PER_RULE || out.len() >= 64 {
            break;
        }
        if !clean_span_boundaries(bytes, mat.start(), mat.end()) {
            continue;
        }
        if eval_rrn_match(ctx, (mat.start(), mat.end()), true, tracker, out) {
            hits += 1;
        }
    }
    if (kw_hints & KW_RRN) != 0 && hits < MAX_PII_HITS_PER_RULE && out.len() < 64 {
        for mat in m.rrn_compact_re.find_iter(ctx.text) {
            if hits >= MAX_PII_HITS_PER_RULE || out.len() >= 64 {
                break;
            }
            if !clean_span_boundaries(bytes, mat.start(), mat.end()) {
                continue;
            }
            if eval_rrn_match(ctx, (mat.start(), mat.end()), false, tracker, out) {
                hits += 1;
            }
        }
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
    if full_year > 2026 || !(1..=12).contains(&mm) || dd == 0 {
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
    kw_hints: u8,
    tracker: &mut LineOffsetTracker<'_>,
    out: &mut Vec<RawFinding>,
) {
    let mut hits = 0usize;
    let bytes = ctx.text.as_bytes();
    for mat in m.card_delim_re.find_iter(ctx.text) {
        if hits >= MAX_PII_HITS_PER_RULE || out.len() >= 64 {
            break;
        }
        if !clean_span_boundaries(bytes, mat.start(), mat.end()) {
            continue;
        }
        if eval_card_match(ctx, (mat.start(), mat.end()), true, tracker, out) {
            hits += 1;
        }
    }
    if (kw_hints & KW_CARD) != 0 && hits < MAX_PII_HITS_PER_RULE && out.len() < 64 {
        for mat in m.card_compact_re.find_iter(ctx.text) {
            if hits >= MAX_PII_HITS_PER_RULE || out.len() >= 64 {
                break;
            }
            if !clean_span_boundaries(bytes, mat.start(), mat.end()) {
                continue;
            }
            if eval_card_match(ctx, (mat.start(), mat.end()), false, tracker, out) {
                hits += 1;
            }
        }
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

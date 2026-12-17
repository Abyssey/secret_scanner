use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use memchr::memchr_iter;
use regex::Regex;

use super::validators::{snap_ceil_char, snap_floor_char};

const KW_WINDOW_RADIUS: usize = 360;
const FULL_SCAN_FAST_THRESHOLD: usize = 2048;

pub(super) const KW_RRN: u8 = 1 << 0;
pub(super) const KW_CARD: u8 = 1 << 1;
pub(super) const KW_BANK: u8 = 1 << 2;
pub(super) const KW_PASSPORT: u8 = 1 << 3;
pub(super) const KW_LICENSE: u8 = 1 << 4;
pub(super) const KW_NHI: u8 = 1 << 5;

pub(super) const DIGIT_RRN_HYPHEN: u8 = 1 << 0;
pub(super) const DIGIT_CARD_HYPHEN: u8 = 1 << 1;
pub(super) const DIGIT_DRIVER_HYPHEN: u8 = 1 << 2;

#[derive(Clone)]
pub(crate) struct PiiMatchers {
    kw_ac: AhoCorasick,
    kw_bits: Arc<[u8]>,
    pub(super) rrn_hyphen_re: Regex,
    pub(super) rrn_compact_re: Regex,
    pub(super) card_delim_re: Regex,
    pub(super) card_compact_re: Regex,
    pub(super) bank_acct_re: Regex,
    pub(super) bank_compact_re: Regex,
    pub(super) passport_re: Regex,
    pub(super) driver_re: Regex,
    pub(super) nhi_re: Regex,
}

pub(crate) fn compile_pii_matchers() -> PiiMatchers {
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
        ("sc제일", KW_BANK),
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
        kw_bits: Arc::from(kw_bits),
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
}

const PRE_TRACK_A: u8 = 1 << 0;
const PRE_TAB_ID: u8 = 1 << 1;
const PRE_TAB_SEC: u8 = 1 << 2;
const PRE_CARD_WORD: u8 = 1 << 3;
const PRE_TAB_PAIR: u8 = PRE_TAB_ID | PRE_TAB_SEC;

#[derive(Clone, Copy, Default)]
pub(crate) struct PiiPrecheckResult {
    pub(crate) digit_bits: u8,
    pub(crate) has_track_a: bool,
    pub(crate) has_tabular_pair: bool,
    pub(crate) tabular_known: bool,
}

impl PiiPrecheckResult {
    pub(crate) fn any_for_surface(self, check_tabular_headers: bool) -> bool {
        self.digit_bits != 0
            || self.has_track_a
            || (check_tabular_headers && self.has_tabular_pair)
    }
}

struct UnifiedPiiPrecheck {
    ac: AhoCorasick,
    masks: Box<[u8]>,
}

fn unified_pii_precheck() -> &'static UnifiedPiiPrecheck {
    static AC: OnceLock<UnifiedPiiPrecheck> = OnceLock::new();
    AC.get_or_init(|| {
        const TRACK_A_PATS: &[&str] = &[
            "주민", "외국인등록", "생년월일", "원천징수", "연말정산", "jumin", "resident", "rrn",
            "카드", "결제", "유효기간", "cvv", "cvc",
            "계좌", "은행", "뱅크", "예금주", "통장", "우체국", "새마을금고", "신협", "수협",
            "kb국민", "sc제일",
            "여권", "passport",
            "운전면허", "면허번호", "driver", "서울-", "부산-", "경기-", "경기남부-", "경기북부-",
            "인천-", "대구-", "광주-", "대전-", "울산-", "강원-", "충북-", "충남-", "전북-", "전남-",
            "경북-", "경남-", "제주-",
            "건강보험", "보험증",
        ];
        const TAB_ID_PATS: &[&str] = &[
            "성명", "성 명", "이름", "이 름", "사원명", "직원명", "임직원명", "대상자", "가입자",
            "지원자", "사번", "사 번", "사원번호", "직번", "직 번",
            "fullname", "full name", "full-name", "full_name",
            "employeename", "employee name", "employee-name", "employee_name",
            "staffname", "staff name", "staff-name", "staff_name",
            "empno", "emp no", "emp-no", "emp_no",
            "employeeid", "employee id", "employee-id", "employee_id",
            "staffid", "staff id", "staff-id", "staff_id",
        ];
        const TAB_SEC_PATS: &[&str] = &[
            "휴대폰", "휴 대 폰", "휴대전화", "휴 대 전 화", "핸드폰", "연락처", "연 락 처",
            "전화번호", "전 화 번 호", "모바일", "mobile",
            "cellphone", "cell phone", "cell-phone", "cell_phone",
            "phonenumber", "phone number", "phone-number", "phone_number",
            "주민번호", "주 민 번 호", "주민등록", "주 민 등 록", "외국인등록",
            "생년월일", "생 년 월 일", "출생일", "계좌", "계 좌", "여권번호", "운전면허",
            "면허번호", "건강보험", "급여", "급 여", "연봉", "기본급", "실수령액", "지급액", "인사평가",
            "고과", "평가등급", "주소", "주 소", "거주지", "병역", "가족", "학력", "경력",
        ];

        let mut merged: HashMap<&'static str, u8> = HashMap::with_capacity(128);
        for &p in TRACK_A_PATS {
            *merged.entry(p).or_insert(0) |= PRE_TRACK_A;
        }
        for &p in TAB_ID_PATS {
            *merged.entry(p).or_insert(0) |= PRE_TAB_ID;
        }
        for &p in TAB_SEC_PATS {
            *merged.entry(p).or_insert(0) |= PRE_TAB_SEC;
        }
        *merged.entry("card").or_insert(0) |= PRE_CARD_WORD;

        let mut entries: Vec<(&'static str, u8)> = merged.into_iter().collect();
        entries.sort_unstable_by(|a, b| a.0.cmp(b.0));
        let pats: Vec<&str> = entries.iter().map(|&(p, _)| p).collect();
        let masks: Vec<u8> = entries.iter().map(|&(_, m)| m).collect();
        let ac = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(&pats)
            .expect("valid unified PII prefilter AhoCorasick");
        UnifiedPiiPrecheck {
            ac,
            masks: masks.into_boxed_slice(),
        }
    })
}

fn has_card_digit_shape(bytes: &[u8]) -> bool {
    let mut run = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            run += 1;
            if run >= 15 {
                return true;
            }
        } else {
            if run == 4
                && matches!(bytes[i], b'-' | b' ')
                && i + 4 < bytes.len()
                && bytes[i + 1..i + 5].iter().all(u8::is_ascii_digit)
            {
                return true;
            }
            run = 0;
        }
        i += 1;
    }
    false
}

fn has_bank_digit_shape(bytes: &[u8]) -> bool {
    let mut run = 0usize;
    for i in 0..bytes.len() {
        if bytes[i].is_ascii_digit() {
            run += 1;
            if run >= 11 {
                return true;
            }
        } else {
            if run >= 2
                && bytes[i] == b'-'
                && i + 2 < bytes.len()
                && bytes[i + 1].is_ascii_digit()
                && bytes[i + 2].is_ascii_digit()
            {
                return true;
            }
            run = 0;
        }
    }
    false
}

fn max_contiguous_digit_run(bytes: &[u8]) -> usize {
    let mut best = 0usize;
    let mut cur = 0usize;
    for &b in bytes {
        if b.is_ascii_digit() {
            cur += 1;
            best = best.max(cur);
            if best >= 15 {
                return best;
            }
        } else {
            cur = 0;
        }
    }
    best
}

pub(crate) fn scan_pii_prefilter_bytes_for_surface(
    bytes: &[u8],
    check_tabular_headers: bool,
) -> PiiPrecheckResult {
    let digit_bits = scan_digit_pii_candidate_bits(bytes);
    let table = unified_pii_precheck();
    let mut seen = 0u8;
    let mut card_hit = false;
    let mut card_checked_until = 0usize;

    let mut broke_early_without_tabular = false;
    let small_doc = bytes.len() <= FULL_SCAN_FAST_THRESHOLD;
    for mat in table.ac.find_overlapping_iter(bytes) {
        let mask = table.masks[mat.pattern().as_usize()];
        seen |= mask;
        if (mask & PRE_CARD_WORD) != 0 && (seen & PRE_TRACK_A) == 0 && !card_hit {
            if small_doc {
                if has_card_digit_shape(bytes) {
                    card_hit = true;
                }
            } else {
                let line_start =
                    memchr::memrchr(b'\n', &bytes[..mat.start()]).map_or(0, |rel| rel + 1);
                let line_end = memchr::memchr(b'\n', &bytes[mat.end()..])
                    .map_or(bytes.len(), |rel| mat.end() + rel);
                let ws = mat.start().saturating_sub(1024).max(line_start);
                let we = mat.end().saturating_add(1024).min(line_end);
                if we > card_checked_until {
                    let scan_start = ws.max(card_checked_until.saturating_sub(24));
                    if has_card_digit_shape(&bytes[scan_start..we]) {
                        card_hit = true;
                    } else {
                        card_checked_until = we;
                    }
                }
            }
        }
        let has_track = (seen & PRE_TRACK_A) != 0 || card_hit;
        let has_tab = (seen & PRE_TAB_PAIR) == PRE_TAB_PAIR;
        if has_track && (!check_tabular_headers || has_tab) {
            broke_early_without_tabular = !has_tab;
            break;
        }
    }

    PiiPrecheckResult {
        digit_bits,
        has_track_a: (seen & PRE_TRACK_A) != 0 || card_hit,
        has_tabular_pair: (seen & PRE_TAB_PAIR) == PRE_TAB_PAIR,
        tabular_known: !broke_early_without_tabular,
    }
}

pub fn has_pii_prefilter_bytes(bytes: &[u8]) -> bool {
    has_pii_prefilter_bytes_for_surface(bytes, true)
}

pub fn has_pii_prefilter_bytes_for_surface(bytes: &[u8], check_tabular_headers: bool) -> bool {
    scan_pii_prefilter_bytes_for_surface(bytes, check_tabular_headers)
        .any_for_surface(check_tabular_headers)
}

/// Ultra-fast SIMD `memchr('-', bytes)` byte pre-check so unlabeled RRNs/FRNs and formatted payment
/// cards trigger inspection without penalizing non-PII source code or text files.
pub fn has_digit_pii_candidate_bytes(bytes: &[u8]) -> bool {
    scan_digit_pii_candidate_bits(bytes) != 0
}

pub(super) fn scan_digit_pii_candidate_bits(bytes: &[u8]) -> u8 {
    let mut bits = 0u8;
    for idx in memchr_iter(b'-', bytes) {
        if (bits & DIGIT_RRN_HYPHEN) == 0 && is_rrn_hyphen_byte_candidate(bytes, idx) {
            bits |= DIGIT_RRN_HYPHEN;
        }
        if (bits & DIGIT_CARD_HYPHEN) == 0 && is_card_hyphen_byte_candidate(bytes, idx) {
            bits |= DIGIT_CARD_HYPHEN;
        }
        if (bits & DIGIT_DRIVER_HYPHEN) == 0 && is_driver_hyphen_byte_candidate(bytes, idx) {
            bits |= DIGIT_DRIVER_HYPHEN;
        }
        if bits == (DIGIT_RRN_HYPHEN | DIGIT_CARD_HYPHEN | DIGIT_DRIVER_HYPHEN) {
            break;
        }
    }
    bits
}

#[inline]
fn is_bad_left_boundary(bytes: &[u8], start: usize) -> bool {
    start > 0 && {
        let prev = bytes[start - 1];
        prev.is_ascii_alphanumeric() || matches!(prev, b'-' | b'_' | b'.')
    }
}

#[inline]
fn is_bad_right_boundary(bytes: &[u8], end: usize) -> bool {
    end < bytes.len() && {
        let next = bytes[end];
        next.is_ascii_alphanumeric()
            || matches!(next, b'-' | b'_')
            || (next == b'.' && bytes.get(end + 1).is_some_and(u8::is_ascii_alphanumeric))
    }
}

fn is_slash_url_or_path_context(bytes: &[u8], start: usize, end: usize) -> bool {
    let has_left_slash = start > 0 && bytes[start - 1] == b'/';
    let has_right_slash = end < bytes.len() && bytes[end] == b'/';
    if !has_left_slash && !has_right_slash {
        return false;
    }
    let tok_start = bytes[..start]
        .iter()
        .rposition(|b| b.is_ascii_whitespace() || matches!(b, b'\r' | b'\n'))
        .map_or(0, |i| i + 1);
    let left_tok = &bytes[tok_start..start];
    if left_tok.windows(3).any(|w| w == b"://") {
        return true;
    }
    if has_left_slash {
        if start >= 2 && bytes[start - 2] == b'/' {
            return true;
        }
        if left_tok.starts_with(b"/") {
            return true;
        }
        let left_slashes = left_tok.iter().filter(|&&b| b == b'/').count();
        if left_slashes >= 2 {
            return true;
        }
    }
    if has_right_slash {
        if end + 1 < bytes.len() && bytes[end + 1] == b'/' {
            return true;
        }
        let tok_end = bytes[end..]
            .iter()
            .position(|b| b.is_ascii_whitespace() || matches!(b, b'\r' | b'\n'))
            .map_or(bytes.len(), |i| end + i);
        let right_tail = &bytes[end + 1..tok_end];
        if right_tail.windows(3).any(|w| w == b"://")
            || (has_left_slash
                && left_tok.iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'-' | b'_'))
                && right_tail.iter().any(|b| b.is_ascii_alphabetic()))
        {
            return true;
        }
    }
    false
}

#[inline]
pub(super) fn clean_span_boundaries(bytes: &[u8], start: usize, end: usize) -> bool {
    !is_bad_left_boundary(bytes, start)
        && !is_bad_right_boundary(bytes, end)
        && !is_slash_url_or_path_context(bytes, start, end)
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

#[inline]
fn is_driver_hyphen_byte_candidate(bytes: &[u8], dash_idx: usize) -> bool {
    if dash_idx < 2 || dash_idx + 12 >= bytes.len() {
        return false;
    }
    let start = dash_idx - 2;
    let end = dash_idx + 13;
    if !clean_span_boundaries(bytes, start, end) {
        return false;
    }
    bytes[start].is_ascii_digit()
        && bytes[start + 1].is_ascii_digit()
        && bytes[dash_idx + 1].is_ascii_digit()
        && bytes[dash_idx + 2].is_ascii_digit()
        && bytes[dash_idx + 3] == b'-'
        && bytes[dash_idx + 4..dash_idx + 10]
            .iter()
            .all(u8::is_ascii_digit)
        && bytes[dash_idx + 10] == b'-'
        && bytes[dash_idx + 11].is_ascii_digit()
        && bytes[dash_idx + 12].is_ascii_digit()
}

fn window_matches_digit_shape(slice: &[u8], bit: u8) -> bool {
    match bit {
        KW_RRN => {
            let max_run = max_contiguous_digit_run(slice);
            max_run >= 13 || (max_run >= 6 && slice.contains(&b'-'))
        }
        KW_CARD => has_card_digit_shape(slice),
        KW_BANK => has_bank_digit_shape(slice),
        KW_PASSPORT => slice
            .windows(4)
            .any(|w| matches!(w[0], b'M' | b'S' | b'R' | b'G' | b'D') && w[1..4].iter().all(u8::is_ascii_digit)),
        KW_LICENSE => max_contiguous_digit_run(slice) >= 6 && slice.contains(&b'-'),
        KW_NHI => max_contiguous_digit_run(slice) >= 10,
        _ => false,
    }
}

fn push_merged_window(
    windows: &mut Vec<(usize, usize)>,
    text: &str,
    start: usize,
    end: usize,
    radius: usize,
) {
    let ws = snap_floor_char(text, start.saturating_sub(radius));
    let we = snap_ceil_char(text, end.saturating_add(radius).min(text.len()));
    if let Some(&mut (ref mut prev_s, ref mut prev_e)) = windows.last_mut()
        && ws <= *prev_e
    {
        *prev_s = (*prev_s).min(ws);
        *prev_e = (*prev_e).max(we);
    } else {
        windows.push((ws, we));
    }
}

pub(super) struct PiiKeywordWindows {
    pub(super) rrn: Vec<(usize, usize)>,
    pub(super) card: Vec<(usize, usize)>,
    pub(super) bank: Vec<(usize, usize)>,
    pub(super) passport: Vec<(usize, usize)>,
    pub(super) license: Vec<(usize, usize)>,
    pub(super) nhi: Vec<(usize, usize)>,
}

impl PiiKeywordWindows {
    pub(super) fn from_text(m: &PiiMatchers, text: &str) -> (u8, Self) {
        let bytes = text.as_bytes();
        let mut kw_hints = 0u8;
        let small_doc = text.len() <= FULL_SCAN_FAST_THRESHOLD;
        let mut windows = Self {
            rrn: Vec::new(),
            card: Vec::new(),
            bank: Vec::new(),
            passport: Vec::new(),
            license: Vec::new(),
            nhi: Vec::new(),
        };
        const KW_BITS_ORDER: [u8; 6] = [
            KW_RRN, KW_CARD, KW_BANK, KW_PASSPORT, KW_LICENSE, KW_NHI,
        ];
        let mut last_checked_until = [0usize; 6];
        for mat in m.kw_ac.find_iter(bytes) {
            let bits = m.kw_bits[mat.pattern().as_usize()];
            kw_hints |= bits;
            if small_doc {
                continue;
            }
            let ws = mat.start().saturating_sub(KW_WINDOW_RADIUS);
            let we = mat.end().saturating_add(KW_WINDOW_RADIUS).min(bytes.len());
            let mut buckets = [
                &mut windows.rrn,
                &mut windows.card,
                &mut windows.bank,
                &mut windows.passport,
                &mut windows.license,
                &mut windows.nhi,
            ];
            for (idx, (&bit, bucket)) in KW_BITS_ORDER.iter().zip(buckets.iter_mut()).enumerate() {
                if (bits & bit) == 0 {
                    continue;
                }
                if we <= last_checked_until[idx] && bucket.last().is_none_or(|&(_, pe)| pe < ws) {
                    continue;
                }
                let scan_start = if bucket.last().is_some_and(|&(_, pe)| pe >= ws) {
                    ws
                } else {
                    ws.max(last_checked_until[idx].saturating_sub(24))
                };
                if window_matches_digit_shape(&bytes[scan_start..we], bit) {
                    push_merged_window(bucket, text, mat.start(), mat.end(), KW_WINDOW_RADIUS);
                } else {
                    last_checked_until[idx] = we;
                }
            }
        }
        if small_doc {
            let full = (0, text.len());
            let mut buckets = [
                &mut windows.rrn,
                &mut windows.card,
                &mut windows.bank,
                &mut windows.passport,
                &mut windows.license,
                &mut windows.nhi,
            ];
            for (&bit, bucket) in KW_BITS_ORDER.iter().zip(buckets.iter_mut()) {
                if (kw_hints & bit) != 0 {
                    bucket.push(full);
                }
            }
        }
        (kw_hints, windows)
    }
}

pub(super) fn for_each_regex_window_match<'t>(
    re: &Regex,
    text: &'t str,
    full_scan: bool,
    windows: &[(usize, usize)],
    mut on_match: impl FnMut(&'t str, usize, usize) -> bool,
) {
    let bytes = text.as_bytes();
    if full_scan {
        for mat in re.find_iter(text) {
            if !clean_span_boundaries(bytes, mat.start(), mat.end()) {
                continue;
            }
            if !on_match(mat.as_str(), mat.start(), mat.end()) {
                break;
            }
        }
        return;
    }
    for &(ws, we) in windows {
        for mat in re.find_iter(&text[ws..we]) {
            let abs_s = ws + mat.start();
            let abs_e = ws + mat.end();
            if !clean_span_boundaries(bytes, abs_s, abs_e) {
                continue;
            }
            if !on_match(mat.as_str(), abs_s, abs_e) {
                return;
            }
        }
    }
}

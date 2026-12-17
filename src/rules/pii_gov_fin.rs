use zeroize::Zeroizing;

use crate::model::{FindingCategory, RawFinding, Severity};

use super::pii::{
    CONFIDENCE_THRESHOLD, LineOffsetTracker, MAX_PII_HITS_PER_RULE, PiiMatchers, PiiScanCtx,
    contains_ci, has_any_ci, negative_context_penalty, proximity_slice, same_line_slice,
    source_or_log_penalty,
};
use super::pii_prefilter::for_each_regex_window_match;
use super::validators::{current_utc_year, format_location};

const BANK_ACCOUNT_STRONG_KWS: &[&str] = &[
    "계좌번호",
    "급여계좌",
    "입금계좌",
    "이체계좌",
    "환급계좌",
    "통장번호",
    "통장사본",
    "예금주",
    "국민은행",
    "kb국민",
    "신한은행",
    "우리은행",
    "하나은행",
    "keb하나",
    "농협은행",
    "nh농협",
    "기업은행",
    "ibk기업",
    "카카오뱅크",
    "토스뱅크",
    "케이뱅크",
    "sc제일",
    "씨티은행",
    "우체국",
    "새마을금고",
    "수협은행",
    "신협",
    "부산은행",
    "대구은행",
    "im뱅크",
    "경남은행",
    "광주은행",
    "전북은행",
    "제주은행",
];

const SHORT_BANK_WITH_ACCOUNT: &[&str] = &[
    "국민", "신한", "우리", "하나", "농협", "기업", "카카오", "토스", "수협", "신협",
];

const NON_ACCOUNT_PHONE_PREFIXES: &[&str] = &[
    "010", "011", "016", "017", "018", "019", "02", "031", "032", "033", "041", "042", "043",
    "044", "050", "051", "052", "053", "054", "055", "061", "062", "063", "064", "070", "080",
    "1544", "1566", "1577", "1588", "1599", "1600", "1644", "1661", "1670", "1688", "1800", "1899",
];

const COMPETING_LINE_KWS: &[&str] = &[
    "운전면허",
    "여권",
    "카드",
    "건강보험",
    "주민등록",
    "주민번호",
    "외국인등록",
    "사업자",
    "법인등록",
];

fn is_valid_bank_digits(digits: &str, check_phone_prefix: bool) -> bool {
    let b = digits.as_bytes();
    if b.iter().all(|&x| x == b[0]) {
        return false;
    }
    if check_phone_prefix && NON_ACCOUNT_PHONE_PREFIXES.iter().any(|p| digits.starts_with(p)) {
        return false;
    }
    let asc = b.windows(2).all(|w| (w[0] - b'0' + 1) % 10 == (w[1] - b'0'));
    let desc = b.windows(2).all(|w| (w[1] - b'0' + 1) % 10 == (w[0] - b'0'));
    if asc || desc {
        return false;
    }
    if digits.len() == 14 {
        let yr: u16 = digits[..4].parse().unwrap_or(0);
        let mo: u8 = digits[4..6].parse().unwrap_or(0);
        let da: u8 = digits[6..8].parse().unwrap_or(0);
        let hh: u8 = digits[8..10].parse().unwrap_or(99);
        let mi: u8 = digits[10..12].parse().unwrap_or(99);
        let ss: u8 = digits[12..14].parse().unwrap_or(99);
        if (1990..=2039).contains(&yr)
            && (1..=12).contains(&mo)
            && (1..=31).contains(&da)
            && hh <= 23
            && mi <= 59
            && ss <= 59
        {
            return false;
        }
    }
    true
}

fn eval_bank_match(
    ctx: &PiiScanCtx<'_>,
    (start, end): (usize, usize),
    delimited: bool,
    tracker: &mut LineOffsetTracker<'_>,
    out: &mut Vec<RawFinding>,
) -> bool {
    let text = ctx.text;
    let raw = &text[start..end];
    let mut digits = Zeroizing::new(String::with_capacity(16));
    for ch in raw.bytes().filter(u8::is_ascii_digit) {
        digits.push(ch as char);
    }
    let min_len = if delimited { 10 } else { 11 };
    if !(min_len..=14).contains(&digits.len()) || !is_valid_bank_digits(&digits, !delimited) {
        return false;
    }
    let same_line = same_line_slice(text, start, end);
    if has_any_ci(same_line, COMPETING_LINE_KWS) {
        return false;
    }
    let win = if delimited {
        proximity_slice(text, start, end, 120)
    } else {
        same_line
    };
    let has_strong = has_any_ci(win, BANK_ACCOUNT_STRONG_KWS)
        || (contains_ci(win, "계좌") && has_any_ci(win, SHORT_BANK_WITH_ACCOUNT))
        || contains_ci(same_line, "계좌");
    if !has_strong {
        return false;
    }
    let mut score = 85 + negative_context_penalty(text, start, end, BANK_ACCOUNT_STRONG_KWS);
    score += source_or_log_penalty(ctx.prep);
    if score < CONFIDENCE_THRESHOLD {
        return false;
    }
    let head = &digits[..digits.len().min(3)];
    let tail = &digits[digits.len().saturating_sub(2)..];
    let line_no = tracker.line_at(start);
    out.push(RawFinding {
        severity: Severity::High,
        category: FindingCategory::PersonalInfo,
        rule_id: "pii.bank_account".to_string(),
        rule_name: "은행 계좌번호 노출".to_string(),
        location: format_location(ctx.opts.section_label, Some(line_no), "문서 본문"),
        masked_match: format!("{head}-****-****{tail}"),
        paired_id: None,
        remediation_hint:
            "은행 계좌번호가 포함되어 있습니다. 개인정보·급여 정산 완료 후 불필요한 문서를 정리하세요."
                .to_string(),
        secret_fp: None,
    });
    true
}

fn overlaps_sorted_spans(spans: &[(usize, usize)], start: usize, end: usize) -> bool {
    let idx = spans.partition_point(|&(_, e)| e <= start);
    idx < spans.len() && spans[idx].0 < end
}

pub(super) fn scan_bank_accounts(
    m: &PiiMatchers,
    ctx: &PiiScanCtx<'_>,
    bank_windows: &[(usize, usize)],
    tracker: &mut LineOffsetTracker<'_>,
    out: &mut Vec<RawFinding>,
) {
    if ctx.prep.line_flags.is_diagnostic_log {
        return;
    }
    let mut hits = 0usize;
    let mut seen_spans: Vec<(usize, usize)> = Vec::new();
    for_each_regex_window_match(
        &m.bank_acct_re,
        ctx.text,
        false,
        bank_windows,
        |raw, abs_s, abs_e| {
            let segs: Vec<&str> = raw.split('-').collect();
            if segs.len() < 3 || NON_ACCOUNT_PHONE_PREFIXES.contains(&segs[0]) {
                return true;
            }
            if (segs.len() == 3 && segs[0].len() == 3 && segs[1].len() == 2 && segs[2].len() == 5)
                || (segs.len() == 4
                    && segs[0].len() == 2
                    && segs[1].len() == 2
                    && segs[2].len() == 6
                    && segs[3].len() == 2)
                || (segs.len() == 4 && segs.iter().all(|s| s.len() == 4))
            {
                return true;
            }
            seen_spans.push((abs_s, abs_e));
            if eval_bank_match(ctx, (abs_s, abs_e), true, tracker, out) {
                hits += 1;
            }
            hits < MAX_PII_HITS_PER_RULE && out.len() < 64
        },
    );
    if hits < MAX_PII_HITS_PER_RULE && out.len() < 64 {
        for_each_regex_window_match(
            &m.bank_compact_re,
            ctx.text,
            false,
            bank_windows,
            |_, abs_s, abs_e| {
                if overlaps_sorted_spans(&seen_spans, abs_s, abs_e) {
                    return true;
                }
                if eval_bank_match(ctx, (abs_s, abs_e), false, tracker, out) {
                    hits += 1;
                }
                hits < MAX_PII_HITS_PER_RULE && out.len() < 64
            },
        );
    }
}

const PASSPORT_KWS: &[&str] = &["여권번호", "여권", "passport"];

pub(super) fn scan_passports(
    m: &PiiMatchers,
    ctx: &PiiScanCtx<'_>,
    passport_windows: &[(usize, usize)],
    tracker: &mut LineOffsetTracker<'_>,
    out: &mut Vec<RawFinding>,
) {
    let mut hits = 0usize;
    let text = ctx.text;
    for_each_regex_window_match(
        &m.passport_re,
        text,
        false,
        passport_windows,
        |tok, abs_s, abs_e| {
            if tok[1..].bytes().filter(u8::is_ascii_digit).all(|b| b == b'0')
                || tok[1..].bytes().filter(u8::is_ascii_digit).all(|b| b == b'9')
            {
                return true;
            }
            let win = proximity_slice(text, abs_s, abs_e, 300);
            if !has_any_ci(win, PASSPORT_KWS) {
                return true;
            }
            let same_line_kw = has_any_ci(same_line_slice(text, abs_s, abs_e), PASSPORT_KWS);
            if ctx.prep.line_flags.is_diagnostic_log && !same_line_kw {
                return true;
            }
            let mut score = 85 + negative_context_penalty(text, abs_s, abs_e, PASSPORT_KWS);
            if !(ctx.prep.is_programming_source && contains_ci(win, "여권")) {
                score += source_or_log_penalty(ctx.prep);
            }
            if score < CONFIDENCE_THRESHOLD {
                return true;
            }
            let masked = format!("{}****{}", &tok[..3], &tok[7..9]);
            let line_no = tracker.line_at(abs_s);
            out.push(RawFinding {
                severity: Severity::High,
                category: FindingCategory::PersonalInfo,
                rule_id: "pii.passport_no".to_string(),
                rule_name: "여권번호 노출".to_string(),
                location: format_location(ctx.opts.section_label, Some(line_no), "문서 본문"),
                masked_match: masked,
                paired_id: None,
                remediation_hint:
                    "고유식별정보(여권번호)가 평문으로 기재되어 있습니다. 출장·비자 처리 완료 후 삭제하거나 암호화하세요."
                        .to_string(),
                secret_fp: None,
            });
            hits += 1;
            hits < MAX_PII_HITS_PER_RULE && out.len() < 64
        },
    );
}

const DRIVER_KWS: &[&str] = &["운전면허번호", "운전면허증", "운전면허", "면허번호", "driver"];

fn eval_driver_match(
    ctx: &PiiScanCtx<'_>,
    (start, end): (usize, usize),
    raw: &str,
    tracker: &mut LineOffsetTracker<'_>,
    out: &mut Vec<RawFinding>,
) -> bool {
    let text = ctx.text;
    let parts: Vec<&str> = raw.split('-').collect();
    if parts.len() != 4 {
        return false;
    }
    let yy: u8 = parts[1].parse().unwrap_or(255);
    let max_yy = ((current_utc_year() % 100) + 1) as u8;
    if !(yy <= max_yy || (70..=99).contains(&yy)) {
        return false;
    }
    let mid = parts[2].as_bytes();
    if mid.iter().all(|&b| b == mid[0]) {
        return false;
    }
    let win = proximity_slice(text, start, end, 300);
    let is_kor_region = !parts[0].bytes().all(|b| b.is_ascii_digit());
    let has_kw = has_any_ci(win, DRIVER_KWS);
    if !is_kor_region && !has_kw {
        return false;
    }
    if ctx.prep.line_flags.is_diagnostic_log
        && !has_any_ci(same_line_slice(text, start, end), DRIVER_KWS)
    {
        return false;
    }
    let mut score = if has_kw { 90 } else { 80 };
    score += negative_context_penalty(text, start, end, DRIVER_KWS);
    score += source_or_log_penalty(ctx.prep);
    if score < CONFIDENCE_THRESHOLD {
        return false;
    }
    let masked = format!("{}-{}-******-{}", parts[0], parts[1], parts[3]);
    let line_no = tracker.line_at(start);
    out.push(RawFinding {
        severity: Severity::High,
        category: FindingCategory::PersonalInfo,
        rule_id: "pii.driver_license".to_string(),
        rule_name: "운전면허번호 노출".to_string(),
        location: format_location(ctx.opts.section_label, Some(line_no), "문서 본문"),
        masked_match: masked,
        paired_id: None,
        remediation_hint:
            "고유식별정보(운전면허번호)가 포함되어 있습니다. 업무 처리 완료 후 PC에서 삭제하거나 암호화하세요."
                .to_string(),
        secret_fp: None,
    });
    true
}

pub(super) fn scan_driver_licenses(
    m: &PiiMatchers,
    ctx: &PiiScanCtx<'_>,
    has_numeric_driver_hyphen: bool,
    license_windows: &[(usize, usize)],
    tracker: &mut LineOffsetTracker<'_>,
    out: &mut Vec<RawFinding>,
) {
    let mut hits = 0usize;
    for_each_regex_window_match(
        &m.driver_re,
        ctx.text,
        has_numeric_driver_hyphen,
        license_windows,
        |raw, abs_s, abs_e| {
            if eval_driver_match(ctx, (abs_s, abs_e), raw, tracker, out) {
                hits += 1;
            }
            hits < MAX_PII_HITS_PER_RULE && out.len() < 64
        },
    );
}

const NHI_KWS: &[&str] = &["건강보험증", "건강보험", "보험증번호", "건강보험번호"];

pub(super) fn scan_health_insurance(
    m: &PiiMatchers,
    ctx: &PiiScanCtx<'_>,
    nhi_windows: &[(usize, usize)],
    tracker: &mut LineOffsetTracker<'_>,
    out: &mut Vec<RawFinding>,
) {
    if ctx.prep.line_flags.is_diagnostic_log || ctx.prep.is_programming_source {
        return;
    }
    let mut hits = 0usize;
    let text = ctx.text;
    for_each_regex_window_match(&m.nhi_re, text, false, nhi_windows, |raw, abs_s, abs_e| {
        let mut digits = Zeroizing::new(String::with_capacity(11));
        for b in raw.bytes().filter(u8::is_ascii_digit) {
            digits.push(b as char);
        }
        if digits.len() != 11
            || digits[1..].bytes().all(|b| b == digits.as_bytes()[1])
            || &digits[1..] == "1234567890"
        {
            return true;
        }
        let win = proximity_slice(text, abs_s, abs_e, 300);
        if !has_any_ci(win, NHI_KWS) {
            return true;
        }
        let score = 80 + negative_context_penalty(text, abs_s, abs_e, NHI_KWS);
        if score < CONFIDENCE_THRESHOLD {
            return true;
        }
        let masked = format!("{}-{}****{}", &digits[..1], &digits[1..3], &digits[7..11]);
        let line_no = tracker.line_at(abs_s);
        out.push(RawFinding {
            severity: Severity::High,
            category: FindingCategory::PersonalInfo,
            rule_id: "pii.health_insurance_no".to_string(),
            rule_name: "건강보험증번호 노출".to_string(),
            location: format_location(ctx.opts.section_label, Some(line_no), "문서 본문"),
            masked_match: masked,
            paired_id: None,
            remediation_hint:
                "건강보험증번호가 기재되어 있습니다. 민감한 인사·보험 자료는 불필요 시 삭제하거나 암호화 보관하세요."
                    .to_string(),
            secret_fp: None,
        });
        hits += 1;
        hits < MAX_PII_HITS_PER_RULE && out.len() < 64
    });
}

use std::borrow::Cow;

use zeroize::Zeroizing;

use crate::model::{FindingCategory, RawFinding, Severity};

use super::context::PreparedTextContext;
use super::filename::is_excluded_doc_filename;
use super::paired_id::has_hangul_char;
use super::validators::{format_location, split_line_strs};
use super::{TextScanOptions, TextScanState};

const MAX_PII_TABLE_SCAN_ROWS: usize = 512;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ColKind {
    None,
    Identity,
    EmployeeId,
    Contact,
    SensitiveHr,
    SensitiveHrText,
}

pub(super) fn has_table_delimiter_hint(text: &str) -> bool {
    text.bytes().any(|b| b == b'\t' || b == b'|')
}

pub(super) fn scan_pii_tables_and_profiles<'t>(
    text: &'t str,
    opts: &TextScanOptions<'_>,
    prep: &PreparedTextContext,
    state: &mut TextScanState<'t>,
    out: &mut Vec<RawFinding>,
) {
    if out.len() >= 64
        || prep.is_programming_source
        || prep.line_flags.is_diagnostic_log
        || is_excluded_doc_filename(&prep.file_name_lower)
    {
        return;
    }

    let lines = state
        .lazy_lines
        .get_or_insert_with(|| split_line_strs(text));
    if lines.is_empty() {
        return;
    }

    let mut claimed = vec![false; lines.len()];
    for &idx in &state.matched_line_set {
        if idx < claimed.len() {
            claimed[idx] = true;
        }
    }

    if prep.is_tabular || has_table_delimiter_hint(text) {
        scan_horizontal_rosters(lines, opts.section_label, &mut claimed, out);
    }

    if !prep.is_structured && out.len() < 64 {
        scan_vertical_hr_profiles(lines, opts.section_label, &claimed, out);
    }
}

fn scan_horizontal_rosters(
    lines: &[&str],
    section_label: Option<&str>,
    claimed: &mut [bool],
    out: &mut Vec<RawFinding>,
) {
    let mut table_hits = 0usize;
    let mut idx = 0usize;
    while idx < lines.len() && out.len() < 64 && table_hits < 8 {
        if claimed[idx] || lines[idx].len() > 2048 {
            idx += 1;
            continue;
        }
        let Some(delim) = detect_delim(lines[idx]) else {
            idx += 1;
            continue;
        };
        if let Some(end_row) =
            eval_delimited_roster_table(lines, idx, delim, section_label, claimed, out)
        {
            table_hits += 1;
            idx = end_row + 1;
        } else {
            idx += 1;
        }
    }
}

fn detect_delim(line: &str) -> Option<char> {
    if line.contains('\t') {
        Some('\t')
    } else if line.contains('|') {
        Some('|')
    } else if line.contains(',') && !line.contains(": ") {
        Some(',')
    } else {
        None
    }
}

fn split_cells<'a>(line: &'a str, delim: char) -> Vec<Cow<'a, str>> {
    match delim {
        '\t' => line.split('\t').map(|s| Cow::Borrowed(s.trim())).collect(),
        '|' => {
            let trimmed = line.trim().trim_start_matches('|').trim_end_matches('|');
            trimmed.split('|').map(|s| Cow::Borrowed(s.trim())).collect()
        }
        ',' => split_csv_cells(line),
        _ => vec![Cow::Borrowed(line.trim())],
    }
}

fn split_csv_cells(line: &str) -> Vec<Cow<'_, str>> {
    if !line.contains('"') {
        return line.split(',').map(|s| Cow::Borrowed(s.trim())).collect();
    }
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '"' {
            if in_quotes && chars.peek() == Some(&'"') {
                cur.push('"');
                let _ = chars.next();
            } else {
                in_quotes = !in_quotes;
            }
        } else if ch == ',' && !in_quotes {
            out.push(Cow::Owned(cur.trim().to_string()));
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    out.push(Cow::Owned(cur.trim().to_string()));
    out
}

fn is_md_separator_row(trimmed: &str) -> bool {
    !trimmed.is_empty()
        && trimmed
            .bytes()
            .all(|b| matches!(b, b'|' | b'-' | b':' | b' ' | b'\t' | b'+'))
        && trimmed.contains('-')
}

fn normalize_header_token(raw: &str) -> String {
    let mut s = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if matches!(ch, ' ' | '\t' | '*' | '_' | '"' | '\'' | ':' | '-' | '/') {
            continue;
        }
        if ch.is_ascii() {
            s.push(ch.to_ascii_lowercase());
        } else {
            s.push(ch);
        }
    }
    s
}

fn classify_header_cell(raw: &str) -> ColKind {
    let norm = normalize_header_token(raw);
    if norm.is_empty() || norm.chars().count() > 24 {
        return ColKind::None;
    }
    if matches!(
        norm.as_str(),
        "성명"
            | "이름"
            | "사원명"
            | "직원명"
            | "임직원명"
            | "대상자"
            | "가입자"
            | "가입자명"
            | "지원자"
            | "fullname"
            | "employeename"
            | "staffname"
    ) {
        return ColKind::Identity;
    }
    if matches!(
        norm.as_str(),
        "사번" | "사원번호" | "직번" | "empno" | "employeeid" | "staffid"
    ) {
        return ColKind::EmployeeId;
    }
    if is_sensitive_hr_numeric_header(&norm) {
        return ColKind::SensitiveHr;
    }
    if is_sensitive_hr_text_header(&norm) {
        return ColKind::SensitiveHrText;
    }
    if matches!(
        norm.as_str(),
        "휴대폰"
            | "휴대전화"
            | "휴대폰번호"
            | "핸드폰"
            | "핸드폰번호"
            | "연락처"
            | "개인연락처"
            | "비상연락처"
            | "전화번호"
            | "모바일"
            | "mobile"
            | "cellphone"
            | "phonenumber"
    ) {
        return ColKind::Contact;
    }
    ColKind::None
}

fn is_sensitive_hr_numeric_header(norm: &str) -> bool {
    norm.contains("주민번호")
        || norm.contains("주민등록번호")
        || norm.contains("외국인등록번호")
        || norm.contains("생년월일")
        || norm.contains("출생일")
        || norm.contains("계좌번호")
        || norm.contains("급여계좌")
        || norm.contains("여권번호")
        || norm.contains("운전면허")
        || norm.contains("면허번호")
        || norm.contains("건강보험")
        || matches!(
            norm,
            "급여" | "연봉" | "기본급" | "실수령액" | "지급액" | "월급여" | "계좌" | "주민등록"
        )
}

fn is_sensitive_hr_text_header(norm: &str) -> bool {
    if norm.contains("인사평가") || norm.contains("고과") || norm.contains("평가등급") {
        return true;
    }
    let has_address_word = norm == "주소"
        || norm.contains("집주소")
        || norm.contains("자택주소")
        || norm.contains("현주소")
        || norm.contains("거주지")
        || norm.contains("실거주지");
    has_address_word
        && !norm.contains("이메일")
        && !norm.contains("메일")
        && !norm.contains("ip")
        && !norm.contains("url")
        && !norm.contains("사이트")
        && !norm.contains("서버")
        && !norm.contains("mac")
}

struct ParsedRosterTable {
    delim: char,
    col_kinds: Vec<ColKind>,
    id_cols: Vec<usize>,
    contact_cols: Vec<usize>,
    hr_cols: Vec<usize>,
    header_labels: Vec<String>,
}

fn eval_delimited_roster_table(
    lines: &[&str],
    hdr_idx: usize,
    delim: char,
    section_label: Option<&str>,
    claimed: &mut [bool],
    out: &mut Vec<RawFinding>,
) -> Option<usize> {
    let hcells = split_cells(lines[hdr_idx], delim);
    if hcells.len() < 2 {
        return None;
    }
    let mut name_cols = Vec::new();
    let mut emp_id_cols = Vec::new();
    let mut contact_cols = Vec::new();
    let mut hr_cols = Vec::new();
    let mut col_kinds = Vec::with_capacity(hcells.len());
    for (ci, cell) in hcells.iter().enumerate() {
        let kind = classify_header_cell(cell);
        col_kinds.push(kind);
        match kind {
            ColKind::Identity => name_cols.push(ci),
            ColKind::EmployeeId => emp_id_cols.push(ci),
            ColKind::Contact => contact_cols.push(ci),
            ColKind::SensitiveHr | ColKind::SensitiveHrText => hr_cols.push(ci),
            ColKind::None => {}
        }
    }
    name_cols.extend(emp_id_cols);
    let id_cols = name_cols;
    let is_hr_table = !id_cols.is_empty() && !hr_cols.is_empty();
    let is_contact_table = !id_cols.is_empty() && !contact_cols.is_empty();
    if !is_hr_table && !is_contact_table {
        return None;
    }

    let meta = ParsedRosterTable {
        delim,
        col_kinds,
        id_cols,
        contact_cols,
        hr_cols,
        header_labels: hcells
            .iter()
            .filter(|c| !c.trim().is_empty())
            .take(5)
            .map(|c| c.trim().to_string())
            .collect(),
    };
    collect_roster_rows(lines, hdr_idx, &meta, section_label, claimed, out)
}

fn collect_roster_rows_inner(
    lines: &[&str],
    hdr_idx: usize,
    meta: &ParsedRosterTable,
) -> (usize, usize, Option<(String, String)>) {
    let mut valid_rows = 0usize;
    let mut last_row_idx = hdr_idx;
    let mut consecutive_misses = 0usize;
    let mut first_preview: Option<(String, String)> = None;
    let is_hr_mode = !meta.hr_cols.is_empty();

    for (row_idx, row_raw) in lines
        .iter()
        .enumerate()
        .skip(hdr_idx + 1)
        .take(MAX_PII_TABLE_SCAN_ROWS)
    {
        let row = row_raw.trim();
        if row.is_empty() || is_md_separator_row(row) {
            continue;
        }
        if !row.contains(meta.delim) {
            consecutive_misses += 1;
            if consecutive_misses >= 2 {
                break;
            }
            continue;
        }
        let cells = split_cells(row, meta.delim);
        let id_hit = meta.id_cols.iter().find_map(|&ci| {
            let val = cells.get(ci).map(|c| c.as_ref()).unwrap_or("");
            let is_emp_id = meta.col_kinds[ci] == ColKind::EmployeeId;
            validate_identity_cell(val, is_emp_id).then(|| val.trim())
        });
        let Some(id_val) = id_hit else {
            consecutive_misses += 1;
            if consecutive_misses >= 3 {
                break;
            }
            continue;
        };

        let phone_val = meta
            .contact_cols
            .iter()
            .find_map(|&ci| extract_valid_kr_mobile(cells.get(ci).map(|c| c.as_ref()).unwrap_or("")));
        let hr_ok = is_hr_mode
            && meta.hr_cols.iter().any(|&ci| {
                let val = cells.get(ci).map(|c| c.as_ref()).unwrap_or("");
                validate_sensitive_hr_cell(val, meta.col_kinds[ci] == ColKind::SensitiveHr)
            });

        if (is_hr_mode && hr_ok) || (!is_hr_mode && phone_val.is_some()) {
            valid_rows += 1;
            last_row_idx = row_idx;
            consecutive_misses = 0;
            if first_preview.is_none() {
                let masked_name = mask_person_name(id_val);
                let detail = match phone_val {
                    Some(p) => mask_mobile_phone(&p),
                    None => "민감항목 ****".to_string(),
                };
                first_preview = Some((masked_name, detail));
            }
        } else {
            consecutive_misses += 1;
            if consecutive_misses >= 3 {
                break;
            }
        }
    }
    (valid_rows, last_row_idx, first_preview)
}

fn collect_roster_rows(
    lines: &[&str],
    hdr_idx: usize,
    meta: &ParsedRosterTable,
    section_label: Option<&str>,
    claimed: &mut [bool],
    out: &mut Vec<RawFinding>,
) -> Option<usize> {
    let (valid_rows, last_row_idx, first_preview) =
        collect_roster_rows_inner(lines, hdr_idx, meta);
    let is_hr_mode = !meta.hr_cols.is_empty();
    let required_rows = if is_hr_mode { 1 } else { 3 };
    if valid_rows < required_rows {
        return None;
    }

    let clamp_end = last_row_idx.min(claimed.len().saturating_sub(1));
    for slot in &mut claimed[hdr_idx..=clamp_end] {
        *slot = true;
    }

    let (masked_name, detail) =
        first_preview.unwrap_or_else(|| ("***".to_string(), "****".to_string()));
    let count_tail = if valid_rows > 1 {
        format!(" 외 {}명", valid_rows - 1)
    } else {
        String::new()
    };
    let summary_head = format!("{masked_name} · {detail}{count_tail}");
    let cols_preview = meta.header_labels.join(", ");
    let (rule_id, rule_name, hint) = if is_hr_mode {
        (
            "pii.hr_sensitive_table",
            "임직원 민감 인사·급여 표 감지",
            "성명과 생년월일·집주소·급여·계좌 등 민감한 인사 정보가 함께 정리된 표입니다. 업무 완료 후 암호화 저장소로 이관하거나 삭제하세요.",
        )
    } else {
        (
            "pii.employee_roster_table",
            "임직원 명부·비상연락망 표 감지",
            "임직원 성명·휴대폰 연락처가 다수 포함된 명부 파일입니다. 최신 보관 필요가 없다면 PC에서 삭제하세요.",
        )
    };

    out.push(RawFinding {
        severity: Severity::Critical,
        category: FindingCategory::PersonalInfo,
        rule_id: rule_id.to_string(),
        rule_name: rule_name.to_string(),
        location: format_location(section_label, Some(hdr_idx + 1), "표 영역"),
        masked_match: format!("{summary_head} · 열: {cols_preview}"),
        paired_id: None,
        remediation_hint: hint.to_string(),
        secret_fp: None,
    });
    Some(last_row_idx)
}

fn scan_vertical_hr_profiles(
    lines: &[&str],
    section_label: Option<&str>,
    claimed: &[bool],
    out: &mut Vec<RawFinding>,
) {
    let mut idx = 0usize;
    while idx < lines.len() && out.len() < 64 {
        if claimed[idx] {
            idx += 1;
            continue;
        }
        if let Some(next_idx) = eval_vertical_profile_window(lines, idx, section_label, claimed, out) {
            idx = next_idx;
        } else {
            idx += 1;
        }
    }
}

fn eval_vertical_profile_window(
    lines: &[&str],
    idx: usize,
    section_label: Option<&str>,
    claimed: &[bool],
    out: &mut Vec<RawFinding>,
) -> Option<usize> {
    let (key, val) = parse_kv_entry(lines, idx)?;
    if !matches!(
        key.as_str(),
        "성명" | "이름" | "지원자" | "지원자명" | "사원명"
    ) || !validate_identity_cell(val, false)
    {
        return None;
    }
    let window_end = (idx + 24).min(lines.len());
    let mut has_birth = false;
    let mut has_addr = false;
    let mut has_pay_acct = false;
    let mut has_family_mil = false;
    let mut has_contact = false;
    let mut has_edu_career = false;

    for (j, &is_claimed) in claimed.iter().enumerate().take(window_end).skip(idx + 1) {
        if is_claimed {
            continue;
        }
        let Some((k2, v2)) = parse_kv_entry(lines, j) else {
            continue;
        };
        if k2.contains("생년월일") && validate_sensitive_hr_cell(v2, true) {
            has_birth = true;
        } else if matches!(
            k2.as_str(),
            "주소" | "집주소" | "자택주소" | "거주지" | "현주소"
        ) && has_korean_address_marker(v2)
        {
            has_addr = true;
        } else if (k2.contains("급여") || k2.contains("연봉") || k2.contains("계좌"))
            && validate_sensitive_hr_cell(v2, true)
        {
            has_pay_acct = true;
        } else if (k2.contains("병역") || k2.contains("가족"))
            && validate_sensitive_hr_cell(v2, false)
        {
            has_family_mil = true;
        } else if (k2.contains("휴대폰") || k2.contains("연락처") || k2.contains("핸드폰"))
            && extract_valid_kr_mobile(v2).is_some()
        {
            has_contact = true;
        } else if (k2.contains("학력") || k2.contains("경력"))
            && validate_sensitive_hr_cell(v2, false)
        {
            has_edu_career = true;
        }
    }

    let sensitive_count = usize::from(has_birth)
        + usize::from(has_addr)
        + usize::from(has_pay_acct)
        + usize::from(has_family_mil);
    let extra_count = usize::from(has_contact) + usize::from(has_edu_career);
    if sensitive_count < 1 || (sensitive_count + extra_count) < 2 {
        return None;
    }

    let masked_name = mask_person_name(val);
    let mut tags = Vec::new();
    if has_birth {
        tags.push("생년월일");
    }
    if has_addr {
        tags.push("자택주소");
    }
    if has_pay_acct {
        tags.push("급여·계좌");
    }
    if has_family_mil {
        tags.push("병역·가족");
    }
    if has_contact {
        tags.push("휴대폰");
    }
    out.push(RawFinding {
        severity: Severity::Critical,
        category: FindingCategory::PersonalInfo,
        rule_id: "pii.hr_profile_document".to_string(),
        rule_name: "개인 이력서·인사 프로필 문서 감지".to_string(),
        location: format_location(section_label, Some(idx + 1), "세로 인사 서식"),
        masked_match: format!("{masked_name} · 민감서식 **** · 항목: 성명, {}", tags.join(", ")),
        paired_id: None,
        remediation_hint:
            "개인 이력서 또는 인사기록 카드 서식이 포함되어 있습니다. 보관 기한 종료 시 삭제하거나 암호화하세요."
                .to_string(),
        secret_fp: None,
    });
    Some(window_end)
}

fn parse_kv_entry<'a>(lines: &'a [&'a str], idx: usize) -> Option<(String, &'a str)> {
    let raw = lines[idx].trim();
    if raw.is_empty() || raw.len() > 160 {
        return None;
    }
    if let Some((lhs, rhs)) = raw.split_once(':').or_else(|| raw.split_once('\t')) {
        let norm_key = normalize_header_token(lhs);
        let val = rhs.trim();
        if !norm_key.is_empty() && !val.is_empty() && norm_key.chars().count() <= 14 {
            return Some((norm_key, val));
        }
    }
    if idx + 1 < lines.len() {
        let norm_key = normalize_header_token(raw);
        let next = lines[idx + 1].trim();
        if !norm_key.is_empty()
            && norm_key.chars().count() <= 10
            && !next.is_empty()
            && next.len() <= 120
            && !next.contains(':')
        {
            return Some((norm_key, next));
        }
    }
    None
}

fn has_korean_address_marker(val: &str) -> bool {
    let trimmed = val.trim();
    trimmed.chars().count() >= 6
        && has_hangul_char(trimmed)
        && ["시", "도", "구", "군", "읍", "면", "동", "로", "길", "아파트"]
            .iter()
            .any(|m| trimmed.contains(m))
}

fn validate_identity_cell(raw: &str, allow_emp_id: bool) -> bool {
    let trimmed = raw.trim().trim_matches('"');
    if trimmed.is_empty() || trimmed.chars().count() > 40 {
        return false;
    }
    let core = trimmed.split(['(', '[']).next().unwrap_or(trimmed).trim();
    if core.is_empty()
        || matches!(
            core,
            "-" | "/"
                | "없음"
                | "미정"
                | "비고"
                | "합계"
                | "총계"
                | "소계"
                | "평균"
                | "담당자"
                | "관리자"
                | "성명"
                | "이름"
                | "사번"
                | "사원명"
                | "직원명"
                | "예시"
                | "샘플"
                | "테스트"
                | "N/A"
                | "n/a"
        )
    {
        return false;
    }
    if allow_emp_id {
        let clean = core.trim();
        let alnum = clean
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'));
        let digits = clean.bytes().filter(u8::is_ascii_digit).count();
        if alnum && (3..=16).contains(&clean.len()) && digits >= 2 {
            return true;
        }
    }
    let char_count = core.chars().count();
    let all_hangul = core.chars().all(is_hangul_syllable);
    if all_hangul && (2..=5).contains(&char_count) {
        return true;
    }
    let words: Vec<&str> = core.split_whitespace().collect();
    words.len() == 2
        && words
            .iter()
            .all(|w| w.len() >= 2 && w.bytes().all(|b| b.is_ascii_alphabetic()))
}

#[inline]
fn is_hangul_syllable(ch: char) -> bool {
    ('\u{AC00}'..='\u{D7A3}').contains(&ch)
}

fn validate_sensitive_hr_cell(raw: &str, prefer_digits: bool) -> bool {
    let trimmed = raw.trim().trim_matches('"');
    if trimmed.chars().count() < 2
        || matches!(
            trimmed,
            "-" | "--" | "/" | "없음" | "해당없음" | "미입력" | "비고" | "N/A" | "n/a"
        )
    {
        return false;
    }
    if trimmed.contains("생년월일") || trimmed.contains("주민번호") {
        return false;
    }
    if prefer_digits {
        trimmed.bytes().filter(u8::is_ascii_digit).count() >= 4
    } else {
        true
    }
}

fn extract_valid_kr_mobile(raw: &str) -> Option<Zeroizing<String>> {
    let trimmed = raw.trim();
    if trimmed.len() < 10 || trimmed.len() > 48 {
        return None;
    }
    let bytes = trimmed.as_bytes();
    for i in 0..bytes.len().saturating_sub(9) {
        if bytes[i] == b'0' && bytes[i + 1] == b'1' && matches!(bytes[i + 2], b'0' | b'1' | b'6'..=b'9')
        {
            if i > 0 && bytes[i - 1].is_ascii_digit() {
                continue;
            }
            let mut digits = Zeroizing::new(String::with_capacity(11));
            for &b in &bytes[i..] {
                if b.is_ascii_digit() {
                    digits.push(b as char);
                    if digits.len() > 11 {
                        break;
                    }
                } else if !matches!(b, b'-' | b'.' | b' ' | b')' | b'(') {
                    break;
                }
            }
            if matches!(digits.len(), 10 | 11) {
                return Some(digits);
            }
        }
    }
    None
}

pub(crate) fn mask_person_name(raw: &str) -> String {
    let core = raw.trim().split(['(', '[']).next().unwrap_or(raw).trim();
    let chars: Vec<char> = core.chars().collect();
    if chars.iter().all(|c| is_hangul_syllable(*c)) {
        match chars.len() {
            0 => "****".to_string(),
            1 => "*".to_string(),
            2 => format!("{}*", chars[0]),
            3 => format!("{}*{}", chars[0], chars[2]),
            n => format!("{}**{}", chars[0], chars[n - 1]),
        }
    } else if chars.len() > 2 {
        format!("{}{}***", chars[0], chars[1])
    } else {
        "***".to_string()
    }
}

pub(crate) fn mask_mobile_phone(digits: &str) -> String {
    if digits.len() >= 10 {
        let head = &digits[..3];
        let tail = &digits[digits.len() - 4..];
        format!("{head}-****-{tail}")
    } else {
        "010-****-****".to_string()
    }
}

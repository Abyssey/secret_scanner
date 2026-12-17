use std::borrow::Cow;
use std::collections::HashSet;
use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};

use crate::model::{FindingCategory, RawFinding, Severity};

use super::context::PreparedTextContext;
use super::filename::is_excluded_doc_filename;
pub(super) use super::pii_cells::{
    extract_valid_kr_mobile, mask_mobile_phone, mask_person_name, validate_hr_cell_by_kind,
    validate_identity_cell,
};
use super::pii_profile::{scan_cell_per_line_rosters, scan_vertical_hr_profiles};
use super::validators::{format_location, split_line_strs};
use super::{TextScanOptions, TextScanState};

const MAX_PII_TABLE_SCAN_ROWS: usize = 512;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ColKind {
    None,
    Identity,
    EmployeeId,
    Contact,
    ResidentId,
    BankAccount,
    PassportOrLicense,
    HealthInsurance,
    Salary,
    BirthDate,
    Address,
    EvalGrade,
}

impl ColKind {
    pub(super) fn is_strong_hr(self) -> bool {
        matches!(
            self,
            ColKind::ResidentId
                | ColKind::BankAccount
                | ColKind::PassportOrLicense
                | ColKind::HealthInsurance
                | ColKind::Salary
        )
    }

    pub(super) fn is_hr_col(self) -> bool {
        self.is_strong_hr()
            || matches!(
                self,
                ColKind::BirthDate | ColKind::Address | ColKind::EvalGrade
            )
    }
}

pub(super) fn has_table_delimiter_hint(text: &str) -> bool {
    text.bytes().any(|b| b == b'\t' || b == b'|')
}

const HEADER_ID_BIT: u8 = 1;
const HEADER_SEC_BIT: u8 = 2;

const HEADER_PAIR_SPECS: &[(&str, u8)] = &[
    ("성명", HEADER_ID_BIT),
    ("성 명", HEADER_ID_BIT),
    ("이름", HEADER_ID_BIT),
    ("이 름", HEADER_ID_BIT),
    ("사원명", HEADER_ID_BIT),
    ("직원명", HEADER_ID_BIT),
    ("임직원명", HEADER_ID_BIT),
    ("대상자", HEADER_ID_BIT),
    ("가입자", HEADER_ID_BIT),
    ("지원자", HEADER_ID_BIT),
    ("사번", HEADER_ID_BIT),
    ("사 번", HEADER_ID_BIT),
    ("사원번호", HEADER_ID_BIT),
    ("직번", HEADER_ID_BIT),
    ("직 번", HEADER_ID_BIT),
    ("fullname", HEADER_ID_BIT),
    ("full name", HEADER_ID_BIT),
    ("full-name", HEADER_ID_BIT),
    ("full_name", HEADER_ID_BIT),
    ("employeename", HEADER_ID_BIT),
    ("employee name", HEADER_ID_BIT),
    ("employee-name", HEADER_ID_BIT),
    ("employee_name", HEADER_ID_BIT),
    ("staffname", HEADER_ID_BIT),
    ("staff name", HEADER_ID_BIT),
    ("staff-name", HEADER_ID_BIT),
    ("staff_name", HEADER_ID_BIT),
    ("empno", HEADER_ID_BIT),
    ("emp no", HEADER_ID_BIT),
    ("emp-no", HEADER_ID_BIT),
    ("emp_no", HEADER_ID_BIT),
    ("employeeid", HEADER_ID_BIT),
    ("employee id", HEADER_ID_BIT),
    ("employee-id", HEADER_ID_BIT),
    ("employee_id", HEADER_ID_BIT),
    ("staffid", HEADER_ID_BIT),
    ("staff id", HEADER_ID_BIT),
    ("staff-id", HEADER_ID_BIT),
    ("staff_id", HEADER_ID_BIT),
    ("휴대폰", HEADER_SEC_BIT),
    ("휴 대 폰", HEADER_SEC_BIT),
    ("휴대전화", HEADER_SEC_BIT),
    ("휴 대 전 화", HEADER_SEC_BIT),
    ("핸드폰", HEADER_SEC_BIT),
    ("연락처", HEADER_SEC_BIT),
    ("연 락 처", HEADER_SEC_BIT),
    ("전화번호", HEADER_SEC_BIT),
    ("전 화 번 호", HEADER_SEC_BIT),
    ("모바일", HEADER_SEC_BIT),
    ("mobile", HEADER_SEC_BIT),
    ("cellphone", HEADER_SEC_BIT),
    ("cell phone", HEADER_SEC_BIT),
    ("cell-phone", HEADER_SEC_BIT),
    ("cell_phone", HEADER_SEC_BIT),
    ("phonenumber", HEADER_SEC_BIT),
    ("phone number", HEADER_SEC_BIT),
    ("phone-number", HEADER_SEC_BIT),
    ("phone_number", HEADER_SEC_BIT),
    ("주민번호", HEADER_SEC_BIT),
    ("주 민 번 호", HEADER_SEC_BIT),
    ("주민등록", HEADER_SEC_BIT),
    ("주 민 등 록", HEADER_SEC_BIT),
    ("외국인등록", HEADER_SEC_BIT),
    ("생년월일", HEADER_SEC_BIT),
    ("생 년 월 일", HEADER_SEC_BIT),
    ("출생일", HEADER_SEC_BIT),
    ("계좌", HEADER_SEC_BIT),
    ("계 좌", HEADER_SEC_BIT),
    ("여권번호", HEADER_SEC_BIT),
    ("운전면허", HEADER_SEC_BIT),
    ("면허번호", HEADER_SEC_BIT),
    ("건강보험", HEADER_SEC_BIT),
    ("급여", HEADER_SEC_BIT),
    ("급 여", HEADER_SEC_BIT),
    ("연봉", HEADER_SEC_BIT),
    ("기본급", HEADER_SEC_BIT),
    ("실수령액", HEADER_SEC_BIT),
    ("지급액", HEADER_SEC_BIT),
    ("인사평가", HEADER_SEC_BIT),
    ("고과", HEADER_SEC_BIT),
    ("평가등급", HEADER_SEC_BIT),
    ("주소", HEADER_SEC_BIT),
    ("주 소", HEADER_SEC_BIT),
    ("거주지", HEADER_SEC_BIT),
    ("병역", HEADER_SEC_BIT),
    ("가족", HEADER_SEC_BIT),
    ("학력", HEADER_SEC_BIT),
    ("경력", HEADER_SEC_BIT),
];

pub(super) fn has_tabular_or_profile_header_pair(bytes: &[u8]) -> bool {
    struct HeaderPairAc {
        ac: AhoCorasick,
        bits: Vec<u8>,
    }
    static HEADER_PAIR_AC: OnceLock<HeaderPairAc> = OnceLock::new();
    let gate = HEADER_PAIR_AC.get_or_init(|| {
        let pats: Vec<&str> = HEADER_PAIR_SPECS.iter().map(|&(p, _)| p).collect();
        let bits: Vec<u8> = HEADER_PAIR_SPECS.iter().map(|&(_, b)| b).collect();
        let ac = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(&pats)
            .expect("valid tabular PII gate AhoCorasick");
        HeaderPairAc { ac, bits }
    });
    let mut seen = 0u8;
    for mat in gate.ac.find_iter(bytes) {
        seen |= gate.bits[mat.pattern().as_usize()];
        if seen == (HEADER_ID_BIT | HEADER_SEC_BIT) {
            return true;
        }
    }
    false
}

pub(super) fn is_tabular_pii_surface(prep: &PreparedTextContext, section_label: Option<&str>) -> bool {
    !prep.is_programming_source
        && !prep.line_flags.is_diagnostic_log
        && !is_excluded_doc_filename(&prep.file_name_lower)
        && !(section_label.is_none()
            && matches!(
                prep.ext.as_str(),
                "html" | "htm" | "css" | "svg" | "xml" | "json" | "yaml" | "yml" | "toml"
            ))
}

pub(super) fn scan_pii_tables_and_profiles<'t>(
    text: &'t str,
    opts: &TextScanOptions<'_>,
    prep: &PreparedTextContext,
    state: &mut TextScanState<'t>,
    precomputed_header_pair: Option<bool>,
    out: &mut Vec<RawFinding>,
) {
    if out.len() >= 64 || !is_tabular_pii_surface(prep, opts.section_label) {
        return;
    }

    let has_pair = precomputed_header_pair
        .unwrap_or_else(|| has_tabular_or_profile_header_pair(text.as_bytes()));
    if !has_pair {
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

    let allow_cell_per_line = !prep.is_structured
        && !has_table_delimiter_hint(text)
        && (opts.section_label.is_some()
            || matches!(prep.ext.as_str(), "hwp" | "doc" | "xls" | "ppt" | "rtf"));
    if allow_cell_per_line && out.len() < 64 {
        scan_cell_per_line_rosters(lines, opts.section_label, &mut claimed, out);
    }

    if !prep.is_structured && out.len() < 64 {
        scan_vertical_hr_profiles(lines, opts.section_label, &mut claimed, out);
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

pub(super) fn normalize_header_token(raw: &str) -> String {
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

pub(super) fn classify_header_cell(raw: &str) -> ColKind {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return ColKind::None;
    }
    let norm = normalize_header_token(trimmed);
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
    if let Some(strong_kind) = classify_strong_sensitive_hr_kind(&norm) {
        return strong_kind;
    }
    if norm.contains("생년월일") || norm.contains("출생일") {
        return ColKind::BirthDate;
    }
    if is_address_header(&norm) {
        return ColKind::Address;
    }
    if norm.contains("인사평가") || norm.contains("고과") || norm.contains("평가등급") {
        return ColKind::EvalGrade;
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

fn classify_strong_sensitive_hr_kind(norm: &str) -> Option<ColKind> {
    if norm.contains("주민번호")
        || norm.contains("주민등록번호")
        || norm.contains("외국인등록번호")
        || norm == "주민등록"
    {
        return Some(ColKind::ResidentId);
    }
    if norm.contains("계좌번호") || norm.contains("급여계좌") || norm == "계좌" {
        return Some(ColKind::BankAccount);
    }
    if norm.contains("여권번호") || norm.contains("운전면허") || norm.contains("면허번호") {
        return Some(ColKind::PassportOrLicense);
    }
    if norm.contains("건강보험") {
        return Some(ColKind::HealthInsurance);
    }
    if matches!(
        norm,
        "급여" | "연봉" | "기본급" | "실수령액" | "지급액" | "월급여"
    ) {
        return Some(ColKind::Salary);
    }
    None
}

fn is_address_header(norm: &str) -> bool {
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

pub(super) struct ParsedRosterTable {
    pub(super) delim: char,
    pub(super) col_kinds: Vec<ColKind>,
    pub(super) id_cols: Vec<usize>,
    pub(super) contact_cols: Vec<usize>,
    pub(super) hr_cols: Vec<usize>,
    pub(super) header_labels: Vec<String>,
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
            _ if kind.is_hr_col() => hr_cols.push(ci),
            _ => {}
        }
    }
    if hcells
        .windows(2)
        .any(|w| classify_header_cell(w[0].as_ref()) != ColKind::None && w[1].trim().is_empty())
    {
        return None;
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
    collect_roster_rows(lines, hdr_idx, &meta, section_label, claimed, out, None)
}

struct RosterSummary {
    valid_rows: usize,
    distinct_ids: usize,
    distinct_phones: usize,
    has_strong_hr_row: bool,
    last_row_idx: usize,
    first_preview: Option<(String, String)>,
}

fn eval_row_hr_cols(meta: &ParsedRosterTable, cells: &[Cow<'_, str>]) -> (usize, bool) {
    let mut hr_kinds = 0usize;
    let mut strong = false;
    for &ci in &meta.hr_cols {
        let val = cells.get(ci).map(|c| c.as_ref()).unwrap_or("");
        let kind = meta.col_kinds[ci];
        if validate_hr_cell_by_kind(kind, val) {
            hr_kinds += 1;
            if kind.is_strong_hr() {
                strong = true;
            }
        }
    }
    (hr_kinds, strong)
}

fn collect_roster_rows_inner(
    lines: &[&str],
    hdr_idx: usize,
    meta: &ParsedRosterTable,
) -> RosterSummary {
    let mut valid_rows = 0usize;
    let mut last_row_idx = hdr_idx;
    let mut consecutive_misses = 0usize;
    let mut first_preview: Option<(String, String)> = None;
    let mut distinct_ids: HashSet<String> = HashSet::new();
    let mut distinct_phones: HashSet<String> = HashSet::new();
    let mut has_strong_hr_row = false;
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
        let (hr_kinds, strong_hr) = if is_hr_mode {
            eval_row_hr_cols(meta, &cells)
        } else {
            (0, false)
        };

        if (is_hr_mode && hr_kinds > 0) || (!is_hr_mode && phone_val.is_some()) {
            valid_rows += 1;
            distinct_ids.insert(id_val.to_ascii_lowercase());
            if strong_hr || hr_kinds >= 2 {
                has_strong_hr_row = true;
            }
            last_row_idx = row_idx;
            consecutive_misses = 0;
            if let Some(p) = &phone_val {
                distinct_phones.insert(p.to_string());
            }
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
    RosterSummary {
        valid_rows,
        distinct_ids: distinct_ids.len(),
        distinct_phones: distinct_phones.len(),
        has_strong_hr_row,
        last_row_idx,
        first_preview,
    }
}

pub(super) fn collect_roster_rows(
    lines: &[&str],
    hdr_idx: usize,
    meta: &ParsedRosterTable,
    section_label: Option<&str>,
    claimed: &mut [bool],
    out: &mut Vec<RawFinding>,
    min_rows_override: Option<usize>,
) -> Option<usize> {
    let summary = collect_roster_rows_inner(lines, hdr_idx, meta);
    let is_hr_mode = !meta.hr_cols.is_empty();
    let valid_rows = summary.valid_rows;
    let last_row_idx = summary.last_row_idx;
    if is_hr_mode {
        let base_required = if summary.has_strong_hr_row { 1 } else { 2 };
        let required_rows = min_rows_override.unwrap_or(base_required).max(base_required);
        if valid_rows < required_rows || (!summary.has_strong_hr_row && summary.distinct_ids < 2) {
            return None;
        }
    } else {
        let required_rows = min_rows_override.unwrap_or(3).max(3);
        if valid_rows < required_rows || summary.distinct_ids < 2 || summary.distinct_phones < 2 {
            return None;
        }
    }

    let clamp_end = last_row_idx.min(claimed.len().saturating_sub(1));
    for slot in &mut claimed[hdr_idx..=clamp_end] {
        *slot = true;
    }

    let (masked_name, detail) = summary
        .first_preview
        .unwrap_or_else(|| ("***".to_string(), "****".to_string()));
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

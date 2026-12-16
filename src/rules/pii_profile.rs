use super::pii_tabular::{
    ColKind, ParsedRosterTable, classify_header_cell, collect_roster_rows,
    extract_valid_kr_mobile, mask_person_name, normalize_header_token, validate_address_cell,
    validate_identity_cell, validate_sensitive_hr_cell,
};
use super::validators::format_location;
use crate::model::{FindingCategory, RawFinding, Severity};

#[derive(Default)]
struct ProfileHits {
    has_birth: bool,
    has_addr: bool,
    has_pay_acct: bool,
    has_family_mil: bool,
    has_contact: bool,
    has_edu_career: bool,
}

impl ProfileHits {
    fn absorb(&mut self, norm_key: &str, val: &str) {
        if norm_key.contains("생년월일") && validate_sensitive_hr_cell(val, true) {
            self.has_birth = true;
        } else if matches!(
            norm_key,
            "주소" | "집주소" | "자택주소" | "거주지" | "현주소"
        ) && validate_address_cell(val)
        {
            self.has_addr = true;
        } else if (norm_key.contains("급여")
            || norm_key.contains("연봉")
            || norm_key.contains("계좌"))
            && validate_sensitive_hr_cell(val, true)
        {
            self.has_pay_acct = true;
        } else if (norm_key.contains("병역") || norm_key.contains("가족"))
            && validate_sensitive_hr_cell(val, false)
        {
            self.has_family_mil = true;
        } else if (norm_key.contains("휴대폰")
            || norm_key.contains("연락처")
            || norm_key.contains("핸드폰"))
            && extract_valid_kr_mobile(val).is_some()
        {
            self.has_contact = true;
        } else if (norm_key.contains("학력") || norm_key.contains("경력"))
            && validate_sensitive_hr_cell(val, false)
        {
            self.has_edu_career = true;
        }
    }

    fn tags(&self) -> Option<Vec<&'static str>> {
        let sensitive = usize::from(self.has_birth)
            + usize::from(self.has_addr)
            + usize::from(self.has_pay_acct)
            + usize::from(self.has_family_mil);
        let extra = usize::from(self.has_contact) + usize::from(self.has_edu_career);
        if sensitive < 1 || (sensitive + extra) < 2 {
            return None;
        }
        let mut tags = Vec::new();
        if self.has_birth {
            tags.push("생년월일");
        }
        if self.has_addr {
            tags.push("자택주소");
        }
        if self.has_pay_acct {
            tags.push("급여·계좌");
        }
        if self.has_family_mil {
            tags.push("병역·가족");
        }
        if self.has_contact {
            tags.push("휴대폰");
        }
        Some(tags)
    }
}

fn is_profile_kv_key(norm_key: &str) -> bool {
    matches!(
        norm_key,
        "성명"
            | "이름"
            | "지원자"
            | "지원자명"
            | "사원명"
            | "주소"
            | "집주소"
            | "자택주소"
            | "거주지"
            | "현주소"
    ) || norm_key.contains("생년월일")
        || norm_key.contains("급여")
        || norm_key.contains("연봉")
        || norm_key.contains("계좌")
        || norm_key.contains("병역")
        || norm_key.contains("가족")
        || norm_key.contains("휴대폰")
        || norm_key.contains("연락처")
        || norm_key.contains("핸드폰")
        || norm_key.contains("학력")
        || norm_key.contains("경력")
}

fn extract_delim_kv_pairs(raw: &str, delim: char) -> Vec<(String, &str)> {
    let trimmed = if delim == '|' {
        raw.trim().trim_start_matches('|').trim_end_matches('|')
    } else {
        raw.trim()
    };
    let cells: Vec<&str> = trimmed.split(delim).map(str::trim).collect();
    let mut pairs = Vec::new();
    let mut i = 0usize;
    while i + 1 < cells.len() {
        let norm_k = normalize_header_token(cells[i]);
        let val = cells[i + 1];
        if !norm_k.is_empty()
            && norm_k.chars().count() <= 14
            && is_profile_kv_key(&norm_k)
            && !val.is_empty()
            && val.len() <= 160
        {
            pairs.push((norm_k, val));
            i += 2;
        } else {
            i += 1;
        }
    }
    pairs
}

fn extract_kv_pairs_on_line<'a>(lines: &'a [&'a str], idx: usize) -> Vec<(String, &'a str)> {
    let raw = lines[idx].trim();
    if raw.is_empty() || raw.len() > 320 {
        return Vec::new();
    }
    if raw.contains('\t') {
        let pairs = extract_delim_kv_pairs(raw, '\t');
        if !pairs.is_empty() {
            return pairs;
        }
    }
    if raw.contains('|') {
        let pairs = extract_delim_kv_pairs(raw, '|');
        if !pairs.is_empty() {
            return pairs;
        }
    }
    if let Some((lhs, rhs)) = raw.split_once(':') {
        let lhs_trim = lhs.trim();
        let val = rhs.trim();
        if !lhs_trim.is_empty() && lhs_trim.len() <= 32 && !val.is_empty() && val.len() <= 160 {
            let norm_k = normalize_header_token(lhs_trim);
            if !norm_k.is_empty() && norm_k.chars().count() <= 14 && is_profile_kv_key(&norm_k) {
                return vec![(norm_k, val)];
            }
        }
    }
    if raw.len() <= 32 && !raw.contains([':', '\t', '|']) && idx + 1 < lines.len() {
        let next = lines[idx + 1].trim();
        if !next.is_empty() && next.len() <= 120 && !next.contains([':', '\t', '|']) {
            let norm_k = normalize_header_token(raw);
            if !norm_k.is_empty()
                && norm_k.chars().count() <= 10
                && is_profile_kv_key(&norm_k)
            {
                let next_norm = normalize_header_token(next);
                if !is_profile_kv_key(&next_norm) {
                    return vec![(norm_k, next)];
                }
            }
        }
    }
    Vec::new()
}

pub(super) fn scan_vertical_hr_profiles(
    lines: &[&str],
    section_label: Option<&str>,
    claimed: &mut [bool],
    out: &mut Vec<RawFinding>,
) {
    let mut idx = 0usize;
    while idx < lines.len() && out.len() < 64 {
        if claimed[idx] {
            idx += 1;
            continue;
        }
        let pairs = extract_kv_pairs_on_line(lines, idx);
        let name_val = pairs.iter().find_map(|(k, v)| {
            (matches!(
                k.as_str(),
                "성명" | "이름" | "지원자" | "지원자명" | "사원명"
            ) && validate_identity_cell(v, false))
            .then_some(*v)
        });
        let Some(val) = name_val else {
            idx += 1;
            continue;
        };
        let win_start = idx.saturating_sub(6);
        let win_end = (idx + 24).min(lines.len());
        let mut hits = ProfileHits::default();
        for (j, &is_claimed) in claimed.iter().enumerate().take(win_end).skip(win_start) {
            if is_claimed {
                continue;
            }
            for (k2, v2) in extract_kv_pairs_on_line(lines, j) {
                hits.absorb(&k2, v2);
            }
        }
        if let Some(tags) = hits.tags() {
            for slot in &mut claimed[win_start..win_end] {
                *slot = true;
            }
            let masked_name = mask_person_name(val);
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
            idx = win_end;
        } else {
            idx += 1;
        }
    }
}

fn is_clean_cell_header_candidate(raw: &str) -> bool {
    let trimmed = raw.trim();
    !trimmed.is_empty()
        && trimmed.chars().count() <= 16
        && !trimmed.bytes().any(|b| b.is_ascii_digit())
        && !trimmed.contains([':', '\t', '|', ','])
}

fn build_cell_per_line_meta(lines: &[&str], hdr_idx: usize, col_count: usize) -> Option<ParsedRosterTable> {
    let kinds: Vec<ColKind> = (hdr_idx..hdr_idx + col_count)
        .map(|k| classify_header_cell(lines[k]))
        .collect();
    let has_id = kinds
        .iter()
        .any(|k| matches!(k, ColKind::Identity | ColKind::EmployeeId));
    let has_hr = kinds.iter().any(|k| {
        matches!(
            k,
            ColKind::StrongSensitiveHr | ColKind::BirthDate | ColKind::Address | ColKind::EvalGrade
        )
    });
    let has_contact = kinds.contains(&ColKind::Contact);
    if !has_id || (!has_hr && !has_contact) {
        return None;
    }
    if kinds[0] == ColKind::Identity
        && classify_header_cell(lines[hdr_idx + col_count]) != ColKind::None
    {
        return None;
    }
    let mut id_cols: Vec<usize> = kinds
        .iter()
        .enumerate()
        .filter_map(|(ci, &k)| (k == ColKind::Identity).then_some(ci))
        .collect();
    for (ci, &k) in kinds.iter().enumerate() {
        if k == ColKind::EmployeeId {
            id_cols.push(ci);
        }
    }
    let contact_cols: Vec<usize> = kinds
        .iter()
        .enumerate()
        .filter_map(|(ci, &k)| (k == ColKind::Contact).then_some(ci))
        .collect();
    let hr_cols: Vec<usize> = kinds
        .iter()
        .enumerate()
        .filter_map(|(ci, &k)| {
            matches!(
                k,
                ColKind::StrongSensitiveHr
                    | ColKind::BirthDate
                    | ColKind::Address
                    | ColKind::EvalGrade
            )
            .then_some(ci)
        })
        .collect();
    Some(ParsedRosterTable {
        delim: '\t',
        col_kinds: kinds,
        id_cols,
        contact_cols,
        hr_cols,
        header_labels: (hdr_idx..hdr_idx + col_count)
            .map(|k| lines[k].trim().to_string())
            .filter(|s| !s.is_empty())
            .take(5)
            .collect(),
    })
}

fn try_eval_cell_per_line_block(
    lines: &[&str],
    hdr_idx: usize,
    section_label: Option<&str>,
    claimed: &mut [bool],
    out: &mut Vec<RawFinding>,
) -> Option<usize> {
    if !is_clean_cell_header_candidate(lines[hdr_idx])
        || classify_header_cell(lines[hdr_idx]) == ColKind::None
    {
        return None;
    }
    for col_count in 2..=8usize {
        if hdr_idx + col_count * 2 > lines.len() {
            break;
        }
        if (hdr_idx..hdr_idx + col_count)
            .any(|k| claimed[k] || !is_clean_cell_header_candidate(lines[k]))
        {
            continue;
        }
        let Some(meta) = build_cell_per_line_meta(lines, hdr_idx, col_count) else {
            continue;
        };
        let mut synthetic_rows = Vec::new();
        synthetic_rows.push(
            (hdr_idx..hdr_idx + col_count)
                .map(|k| lines[k].trim())
                .collect::<Vec<_>>()
                .join("\t"),
        );
        let max_scan_rows = ((lines.len() - hdr_idx - col_count) / col_count).min(512);
        for r in 0..max_scan_rows {
            let rs = hdr_idx + col_count + r * col_count;
            if (rs..rs + col_count).any(|k| claimed[k]) {
                break;
            }
            synthetic_rows.push(
                (rs..rs + col_count)
                    .map(|k| lines[k].trim())
                    .collect::<Vec<_>>()
                    .join("\t"),
            );
        }
        let row_refs: Vec<&str> = synthetic_rows.iter().map(String::as_str).collect();
        let mut local_claimed = vec![false; row_refs.len()];
        let before = out.len();
        if let Some(end_synth_row) =
            collect_roster_rows(&row_refs, 0, &meta, section_label, &mut local_claimed, out)
            && out.len() > before
        {
            let real_end = (hdr_idx + (end_synth_row + 1) * col_count).min(claimed.len()) - 1;
            for slot in &mut claimed[hdr_idx..=real_end] {
                *slot = true;
            }
            return Some(real_end);
        }
    }
    None
}

/// Detects rosters in legacy `.hwp` BodyText and `.xls` carved streams where each cell is emitted
/// on its own line in row-major order.
pub(super) fn scan_cell_per_line_rosters(
    lines: &[&str],
    section_label: Option<&str>,
    claimed: &mut [bool],
    out: &mut Vec<RawFinding>,
) {
    let mut idx = 0usize;
    let mut hits = 0usize;
    while idx < lines.len() && out.len() < 64 && hits < 8 {
        if claimed[idx] {
            idx += 1;
            continue;
        }
        if let Some(end_idx) =
            try_eval_cell_per_line_block(lines, idx, section_label, claimed, out)
        {
            hits += 1;
            idx = end_idx + 1;
        } else {
            idx += 1;
        }
    }
}

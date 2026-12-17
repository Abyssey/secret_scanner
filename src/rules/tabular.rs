use std::borrow::Cow;

use crate::model::{FindingCategory, RawFinding, Severity};

use super::RuleEngine;
use super::filename::is_excluded_doc_filename;
use super::paired_id::is_uuid_or_hex_digest;
use super::validators::{
    format_location, is_dummy_id_pw_pair, is_valid_paired_pw_val, sanitize_paired_id,
    trim_trailing_punct,
};

struct DelimTableCtx<'a> {
    hdr_idx: usize,
    delim: char,
    section_label: Option<&'a str>,
}

/// Stage 3A: Detects structured delimited or vertical tables with explicit
/// Account (`아이디`/`ID`) and Password (`비밀번호`/`PW`) headers and valid password cells.
pub(crate) fn scan_tabular_headers(
    engine: &RuleEngine,
    lines: &[&str],
    section_label: Option<&str>,
    file_name_lower: &str,
    matched_lines: &mut [bool],
    out: &mut Vec<RawFinding>,
) {
    if is_excluded_doc_filename(file_name_lower) {
        return;
    }
    for (idx, line) in lines.iter().enumerate() {
        if out.len() >= 64 {
            break;
        }
        if matched_lines[idx] || line.len() > 1024 {
            continue;
        }
        let trimmed_hdr = line.trim();
        if trimmed_hdr.is_empty() || trimmed_hdr.starts_with(['{', '[']) {
            continue;
        }
        if let Some(delim) = detect_header_delim(line) {
            let ctx = DelimTableCtx {
                hdr_idx: idx,
                delim,
                section_label,
            };
            scan_delimited_table(engine, lines, &ctx, matched_lines, out);
        } else if idx + 1 < lines.len() && !matched_lines[idx + 1] {
            scan_vertical_table(engine, lines, idx, section_label, matched_lines, out);
        }
    }
}

fn detect_header_delim(line: &str) -> Option<char> {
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

fn scan_delimited_table(
    engine: &RuleEngine,
    lines: &[&str],
    ctx: &DelimTableCtx<'_>,
    matched_lines: &mut [bool],
    out: &mut Vec<RawFinding>,
) {
    let hcells = split_table_cells_for_delim(lines[ctx.hdr_idx], ctx.delim);
    let acc_idx = hcells
        .iter()
        .position(|c| is_account_header_cell(engine, c));
    let pw_idx = hcells
        .iter()
        .position(|c| is_password_header_cell(engine, c));
    let (Some(a), Some(p)) = (acc_idx, pw_idx) else {
        return;
    };
    if a == p {
        return;
    }
    let mut table_hits = 0usize;
    let mut consecutive_misses = 0usize;
    for (row_idx, row_raw) in lines.iter().enumerate().skip(ctx.hdr_idx + 1).take(32) {
        if out.len() >= 64 || table_hits >= 16 {
            break;
        }
        if matched_lines[row_idx] {
            continue;
        }
        let row = row_raw.trim();
        if row.is_empty()
            || is_markdown_separator(row)
            || row.starts_with('#')
            || row.starts_with("---")
        {
            continue;
        }
        if !row.contains(ctx.delim) {
            consecutive_misses += 1;
            if consecutive_misses >= 2 {
                break;
            }
            continue;
        }
        let cells = split_table_cells_for_delim(row, ctx.delim);
        let acc_cell = cells.get(a).map(|c| c.as_ref()).unwrap_or("");
        let pw_cell = cells.get(p).map(|c| c.as_ref()).unwrap_or("");
        if is_valid_tabular_account_cell(acc_cell)
            && is_valid_tabular_password_cell(pw_cell)
            && !is_dummy_id_pw_pair(acc_cell, pw_cell)
        {
            matched_lines[ctx.hdr_idx] = true;
            matched_lines[row_idx] = true;
            table_hits += 1;
            consecutive_misses = 0;
            let clean_acc = sanitize_paired_id(acc_cell);
            let acc_display = clean_acc.as_deref().unwrap_or("****");
            let masked_row = format!("{acc_display} | **** (총 {}개 열)", cells.len());
            out.push(RawFinding {
                severity: if clean_acc.is_some() {
                    Severity::Critical
                } else {
                    Severity::High
                },
                category: FindingCategory::PasswordDocument,
                rule_id: "doc.tabular_password_header".to_string(),
                rule_name: "표 형식 계정·비밀번호 목록 감지".to_string(),
                location: format_location(ctx.section_label, Some(row_idx + 1), "표 헤더·데이터 행"),
                masked_match: masked_row,
                paired_id: clean_acc,
                remediation_hint:
                    "계정/비밀번호 표 문서는 전 계정을 새 비밀번호로 변경한 뒤 PC에서 삭제해야 합니다."
                        .to_string(),
                secret_fp: engine.secret_fingerprint(pw_cell),
            });
        } else {
            if cells.iter().any(|c| is_password_header_cell(engine, c))
                && cells.iter().any(|c| is_account_header_cell(engine, c))
            {
                break;
            }
            consecutive_misses += 1;
            if consecutive_misses >= 2 {
                break;
            }
        }
    }
}

struct VerticalTableChoice<'a> {
    pw_row_idx: usize,
    pw_cell: &'a str,
    acc_line_opt: Option<usize>,
    acc_opt: Option<&'a str>,
}

fn scan_vertical_table(
    engine: &RuleEngine,
    lines: &[&str],
    hdr_idx: usize,
    section_label: Option<&str>,
    matched_lines: &mut [bool],
    out: &mut Vec<RawFinding>,
) {
    let trimmed_hdr = lines[hdr_idx].trim();
    let l1 = lines[hdr_idx + 1].trim();
    if !is_account_header_cell(engine, trimmed_hdr)
        || is_password_header_cell(engine, trimmed_hdr)
        || !is_password_header_cell(engine, l1)
    {
        return;
    }
    let end_row = (hdr_idx + 7).min(lines.len() - 1);
    let choice = find_paired_vertical_choice(engine, lines, hdr_idx, end_row, matched_lines)
        .or_else(|| find_unpaired_vertical_choice(lines, hdr_idx, end_row, matched_lines));
    let Some(chosen) = choice else {
        return;
    };
    let clean_acc = chosen.acc_opt.and_then(sanitize_paired_id);
    matched_lines[hdr_idx] = true;
    matched_lines[hdr_idx + 1] = true;
    if let Some(acc_idx) = chosen.acc_line_opt {
        matched_lines[acc_idx] = true;
    }
    matched_lines[chosen.pw_row_idx] = true;
    let masked = match clean_acc.as_deref() {
        Some(acc) => format!("{trimmed_hdr}/{l1} | {acc} | ****"),
        None => format!("{trimmed_hdr} / {l1} | ****"),
    };
    out.push(RawFinding {
        severity: if clean_acc.is_some() {
            Severity::Critical
        } else {
            Severity::High
        },
        category: FindingCategory::PasswordDocument,
        rule_id: "doc.tabular_password_header".to_string(),
        rule_name: "표 형식 계정·비밀번호 목록 감지".to_string(),
        location: format_location(
            section_label,
            Some(chosen.pw_row_idx + 1),
            "세로 표 헤더·데이터",
        ),
        masked_match: masked,
        paired_id: clean_acc,
        remediation_hint:
            "계정/비밀번호 표 문서는 전 계정을 새 비밀번호로 변경한 뒤 PC에서 삭제해야 합니다."
                .to_string(),
        secret_fp: engine.secret_fingerprint(chosen.pw_cell),
    });
}

fn find_paired_vertical_choice<'a>(
    engine: &RuleEngine,
    lines: &[&'a str],
    hdr_idx: usize,
    end_row: usize,
    matched_lines: &[bool],
) -> Option<VerticalTableChoice<'a>> {
    let mut prev_acc_cand: Option<(usize, &str)> = None;
    for (r_idx, row) in lines.iter().enumerate().take(end_row + 1).skip(hdr_idx + 2) {
        if matched_lines[r_idx] {
            continue;
        }
        let rtrim = row.trim();
        if rtrim.is_empty() || rtrim.len() > 256 {
            continue;
        }
        let row_cells = split_table_cells(rtrim);
        if row_cells.len() >= 2
            && let Some(pw_cell) = row_cells
                .iter()
                .copied()
                .find(|c| is_valid_tabular_password_cell(c))
            && let Some(acc_cell) = row_cells.iter().copied().find(|c| {
                *c != pw_cell
                    && is_valid_tabular_account_cell(c)
                    && !is_dummy_id_pw_pair(c, pw_cell)
            })
        {
            return Some(VerticalTableChoice {
                pw_row_idx: r_idx,
                pw_cell,
                acc_line_opt: None,
                acc_opt: Some(acc_cell),
            });
        }
        if let Some((acc_idx, acc_cell)) = prev_acc_cand
            && is_valid_tabular_password_cell(rtrim)
            && !is_dummy_id_pw_pair(acc_cell, rtrim)
        {
            return Some(VerticalTableChoice {
                pw_row_idx: r_idx,
                pw_cell: rtrim,
                acc_line_opt: Some(acc_idx),
                acc_opt: Some(acc_cell),
            });
        }
        if !is_account_header_cell(engine, rtrim)
            && !is_password_header_cell(engine, rtrim)
            && is_valid_tabular_account_cell(rtrim)
        {
            prev_acc_cand = Some((r_idx, rtrim));
        }
    }
    None
}

fn find_unpaired_vertical_choice<'a>(
    lines: &[&'a str],
    hdr_idx: usize,
    end_row: usize,
    matched_lines: &[bool],
) -> Option<VerticalTableChoice<'a>> {
    for (r_idx, row) in lines.iter().enumerate().take(end_row + 1).skip(hdr_idx + 2) {
        if matched_lines[r_idx] {
            continue;
        }
        let rtrim = row.trim();
        if rtrim.is_empty() || rtrim.len() > 256 {
            continue;
        }
        let row_pw = if is_valid_tabular_password_cell(rtrim) {
            Some(rtrim)
        } else {
            split_table_cells(rtrim)
                .into_iter()
                .find(|c| is_valid_tabular_password_cell(c))
        };
        if let Some(pw_cell) = row_pw {
            return Some(VerticalTableChoice {
                pw_row_idx: r_idx,
                pw_cell,
                acc_line_opt: None,
                acc_opt: None,
            });
        }
    }
    None
}

fn is_account_header_cell(engine: &RuleEngine, cell: &str) -> bool {
    let c = cell.trim().trim_matches(['*', '`', '[', ']']);
    let len = c.chars().count();
    (1..=20).contains(&len)
        && !c.contains(['.', '?', '!', ':', '='])
        && engine.table_account_hdr.is_match(c)
}

fn is_password_header_cell(engine: &RuleEngine, cell: &str) -> bool {
    let c = cell.trim().trim_matches(['*', '`', '[', ']']);
    let len = c.chars().count();
    if !(2..=20).contains(&len) || c.contains(['.', '?', '!', ':', '=']) {
        return false;
    }
    if engine.table_password_hdr.is_match(c) {
        return true;
    }
    let lower = c.to_ascii_lowercase();
    lower.ends_with("비밀번호") || lower.ends_with("패스워드") || lower.ends_with("비번")
}

fn is_valid_tabular_password_cell(cell: &str) -> bool {
    let pw = trim_trailing_punct(cell.trim());
    !pw.contains(char::is_whitespace) && pw.chars().count() <= 48 && is_valid_paired_pw_val(pw)
}

fn is_valid_tabular_account_cell(cell: &str) -> bool {
    let trimmed = cell.trim();
    let len = trimmed.chars().count();
    (1..=40).contains(&len)
        && !trimmed.starts_with("---")
        && !is_uuid_or_hex_digest(trimmed)
        && trimmed.chars().any(char::is_alphanumeric)
}

fn parse_csv_cells(row: &str) -> Vec<Cow<'_, str>> {
    if !row.contains('"') {
        return row.split(',').map(|c| Cow::Borrowed(c.trim())).collect();
    }
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = row.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                if in_quotes && chars.peek() == Some(&'"') {
                    chars.next();
                    cur.push('"');
                } else {
                    in_quotes = !in_quotes;
                }
            }
            ',' if !in_quotes => {
                out.push(Cow::Owned(cur.trim().to_string()));
                cur.clear();
            }
            _ => cur.push(c),
        }
    }
    out.push(Cow::Owned(cur.trim().to_string()));
    out
}

fn split_table_cells_for_delim(row: &str, delim: char) -> Vec<Cow<'_, str>> {
    if delim == '|' {
        let trimmed = row.trim();
        let inner = trimmed.strip_prefix('|').unwrap_or(trimmed);
        let inner = inner.strip_suffix('|').unwrap_or(inner);
        return inner.split('|').map(|s| Cow::Borrowed(s.trim())).collect();
    }
    if delim == ',' {
        return parse_csv_cells(row);
    }
    row.split(delim).map(|s| Cow::Borrowed(s.trim())).collect()
}

fn split_table_cells(row: &str) -> Vec<&str> {
    if row.contains('\t') {
        return row
            .split('\t')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
    }
    if row.contains('|') {
        return row
            .split('|')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
    }
    if row.contains(',') {
        return row
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
    }
    row.split_whitespace().collect()
}

fn is_markdown_separator(row: &str) -> bool {
    row.chars()
        .all(|c| matches!(c, '-' | '=' | '|' | '+' | ':' | ' ' | '\t'))
}

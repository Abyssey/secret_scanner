use std::collections::HashMap;

use crate::model::{FindingCategory, RawFinding, Severity};
use crate::security::mask_context_line_with_spans;

use super::RuleEngine;
use super::validators::{
    format_location, is_dummy_id_pw_pair, is_unquoted_call_target, is_valid_paired_id_val,
    is_valid_paired_pw_val, sanitize_paired_id, trim_match_with_offsets,
};

type PwCandidateMap<'a> = HashMap<usize, Vec<(&'a str, usize, usize)>>;

/// Stage 3A-2 (High-Precision Default): Detects explicit co-occurring `ID` + `PW`
/// assignments on the same line or adjacent lines (`abs_diff <= 3`) in user memos/documents,
/// including short or low-entropy passwords like `id : dty` + `pw : ww111`.
pub(crate) fn scan_explicit_id_pw_pairs(
    engine: &RuleEngine,
    lines: &[&str],
    section_label: Option<&str>,
    matched_lines: &mut [bool],
    out: &mut Vec<RawFinding>,
) {
    let (pw_line_indices, pw_candidates) =
        collect_explicit_pw_candidates(engine, lines, matched_lines);
    if pw_line_indices.is_empty() {
        return;
    }
    let mut id_cache: PwCandidateMap<'_> = HashMap::new();
    for pw_idx in pw_line_indices {
        if out.len() >= 64 {
            break;
        }
        if matched_lines[pw_idx] {
            continue;
        }
        let Some(row_pws) = pw_candidates.get(&pw_idx) else {
            continue;
        };
        let all_pw_spans: Vec<(usize, usize)> = row_pws.iter().map(|&(_, s, e)| (s, e)).collect();
        id_cache
            .entry(pw_idx)
            .or_insert_with(|| extract_id_candidates_in_line(engine, lines[pw_idx]));
        for &(pw_val, pw_start, pw_end) in row_pws {
            if let Some(id_val) = find_matching_explicit_id(
                engine,
                lines,
                &pw_candidates,
                &mut id_cache,
                pw_idx,
                (pw_val, pw_start, pw_end),
            ) {
                matched_lines[pw_idx] = true;
                out.push(RawFinding {
                    severity: Severity::Critical,
                    category: FindingCategory::PasswordDocument,
                    rule_id: "doc.explicit_id_pw_pair".to_string(),
                    rule_name: "계정(ID)·비밀번호(PW) 쌍 기재".to_string(),
                    location: format_location(section_label, Some(pw_idx + 1), "메모 본문"),
                    masked_match: mask_context_line_with_spans(
                        lines[pw_idx],
                        pw_start,
                        pw_end,
                        &all_pw_spans,
                    ),
                    paired_id: sanitize_paired_id(id_val),
                    remediation_hint:
                        "메모·문서에 계정(ID)과 비밀번호(PW)가 함께 기록되어 있습니다. 실제 계정 비밀번호를 변경한 뒤 PC에서 파일을 삭제하세요."
                            .to_string(),
                    secret_fp: engine.secret_fingerprint(pw_val),
                });
                break;
            }
        }
    }
}

pub(crate) fn find_nearby_paired_id<'a>(
    engine: &RuleEngine,
    lines: &[&'a str],
    pw_idx: usize,
    (pw_start, pw_end): (usize, usize),
    pw_val: &str,
    is_diagnostic_log: bool,
) -> Option<&'a str> {
    if pw_idx >= lines.len() || lines[pw_idx].len() > 8192 {
        return None;
    }
    if let Some((id_val, _, _)) =
        extract_id_candidates_in_line_with_mode(engine, lines[pw_idx], is_diagnostic_log)
            .into_iter()
            .find(|&(id_val, id_s, id_e)| {
                (id_e <= pw_start || pw_end <= id_s) && !is_dummy_id_pw_pair(id_val, pw_val)
            })
    {
        return Some(id_val);
    }
    for dist in 1usize..=3 {
        for cand_idx in [
            pw_idx.checked_sub(dist),
            (pw_idx + dist < lines.len()).then_some(pw_idx + dist),
        ]
        .into_iter()
        .flatten()
        {
            if !has_clean_pair_gap(lines, |_| false, cand_idx, pw_idx) {
                continue;
            }
            if let Some((id_val, _, _)) =
                extract_id_candidates_in_line_with_mode(engine, lines[cand_idx], is_diagnostic_log)
                    .into_iter()
                    .find(|&(id_val, _, _)| !is_dummy_id_pw_pair(id_val, pw_val))
            {
                return Some(id_val);
            }
        }
    }
    None
}

fn collect_explicit_pw_candidates<'a>(
    engine: &RuleEngine,
    lines: &[&'a str],
    matched_lines: &[bool],
) -> (Vec<usize>, PwCandidateMap<'a>) {
    let mut pw_candidates: PwCandidateMap<'a> = HashMap::new();
    let mut pw_line_indices: Vec<usize> = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        if matched_lines[idx] || line.trim().is_empty() || line.len() > 512 {
            continue;
        }
        let mut row_cands: Vec<(&str, usize, usize)> = Vec::new();
        for cap in engine.explicit_pw_assign.captures_iter(line) {
            let Some(m) = cap.get(1) else { continue };
            let was_quoted = line
                .as_bytes()
                .get(m.start().saturating_sub(1))
                .is_some_and(|b| matches!(b, b'"' | b'\''))
                && line
                    .as_bytes()
                    .get(m.end())
                    .is_some_and(|b| matches!(b, b'"' | b'\''));
            let (val, s, e) = trim_match_with_offsets(line, m.start(), m.end());
            if !is_unquoted_call_target(val, &line[m.end()..], was_quoted)
                && is_valid_paired_pw_val(val)
            {
                row_cands.push((val, s, e));
            }
        }
        if row_cands.is_empty()
            && let Some((key, val, s, e)) = extract_two_token_kv_line(line)
            && is_explicit_two_token_pw_key(&key)
            && !is_unquoted_call_target(val, &line[e..], false)
            && is_valid_paired_pw_val(val)
        {
            row_cands.push((val, s, e));
        }
        if !row_cands.is_empty() {
            pw_line_indices.push(idx);
            pw_candidates.insert(idx, row_cands);
        }
    }
    (pw_line_indices, pw_candidates)
}

fn find_matching_explicit_id<'a>(
    engine: &RuleEngine,
    lines: &[&'a str],
    pw_candidates: &PwCandidateMap<'a>,
    id_cache: &mut PwCandidateMap<'a>,
    pw_idx: usize,
    (pw_val, pw_start, pw_end): (&str, usize, usize),
) -> Option<&'a str> {
    if let Some(&(id_val, _, _)) = id_cache
        .get(&pw_idx)
        .map(Vec::as_slice)
        .unwrap_or(&[])
        .iter()
        .find(|&&(id_val, id_s, id_e)| {
            (id_e <= pw_start || pw_end <= id_s) && !is_dummy_id_pw_pair(id_val, pw_val)
        })
    {
        return Some(id_val);
    }
    for dist in 1usize..=3 {
        for cand_idx in [
            pw_idx.checked_sub(dist),
            (pw_idx + dist < lines.len()).then_some(pw_idx + dist),
        ]
        .into_iter()
        .flatten()
        {
            if !has_clean_pair_gap(lines, |i| pw_candidates.contains_key(&i), cand_idx, pw_idx) {
                continue;
            }
            let cands = id_cache
                .entry(cand_idx)
                .or_insert_with(|| extract_id_candidates_in_line(engine, lines[cand_idx]));
            if let Some(&(id_val, _, _)) = cands
                .iter()
                .find(|&&(id_val, _, _)| !is_dummy_id_pw_pair(id_val, pw_val))
            {
                return Some(id_val);
            }
        }
    }
    None
}

fn extract_id_candidates_in_line<'a>(
    engine: &RuleEngine,
    line: &'a str,
) -> Vec<(&'a str, usize, usize)> {
    extract_id_candidates_in_line_with_mode(engine, line, false)
}

fn is_bare_generic_id_prefix(prefix: &str) -> bool {
    let before_val =
        prefix.trim_end_matches(|c: char| c.is_ascii_whitespace() || matches!(c, '"' | '\''));
    let sep_trimmed = before_val
        .strip_suffix(':')
        .or_else(|| before_val.strip_suffix('='))
        .unwrap_or(before_val)
        .trim_end();
    let key_unquoted = sep_trimmed
        .trim_end_matches(['"', '\''])
        .rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '/')
        .next()
        .unwrap_or("");
    key_unquoted.eq_ignore_ascii_case("id") || key_unquoted.eq_ignore_ascii_case("i/d")
}

fn extract_id_candidates_in_line_with_mode<'a>(
    engine: &RuleEngine,
    line: &'a str,
    is_diagnostic_log: bool,
) -> Vec<(&'a str, usize, usize)> {
    if line.trim().is_empty() || line.len() > 512 {
        return Vec::new();
    }
    let mut ids = Vec::new();
    for cap in engine.explicit_id_assign.captures_iter(line) {
        if let (Some(full_m), Some(m)) = (cap.get(0), cap.get(1)) {
            let prefix = &line[full_m.start()..m.start()];
            if is_quoted_generic_resource_id_key(prefix)
                || (is_diagnostic_log && is_bare_generic_id_prefix(prefix))
            {
                continue;
            }
            let (val, s, e) = trim_match_with_offsets(line, m.start(), m.end());
            if is_valid_paired_id_val(val) {
                ids.push((val, s, e));
            }
        }
    }
    if ids.is_empty()
        && let Some((key, val, s, e)) = extract_two_token_kv_line(line)
        && (!is_diagnostic_log || key != "id")
        && is_explicit_two_token_id_key(&key)
        && is_valid_paired_id_val(val)
    {
        ids.push((val, s, e));
    }
    ids
}

fn has_clean_pair_gap(
    lines: &[&str],
    has_pw_at: impl Fn(usize) -> bool,
    a: usize,
    b: usize,
) -> bool {
    let lo = a.min(b);
    let hi = a.max(b);
    let mut non_empty = 0usize;
    for (i, line) in lines.iter().enumerate().take(hi).skip(lo + 1) {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if t.starts_with("---") || t.starts_with("===") || t.starts_with('#') || t.len() > 120 {
            return false;
        }
        if has_pw_at(i) {
            return false;
        }
        non_empty += 1;
        if non_empty > 1 {
            return false;
        }
    }
    true
}

fn extract_two_token_kv_line(line: &str) -> Option<(String, &str, usize, usize)> {
    let mut spans = [(0usize, 0usize); 3];
    let mut count = 0usize;
    let mut in_tok = false;
    let mut tok_start = 0usize;
    for (idx, ch) in line.char_indices() {
        if ch.is_whitespace() {
            if in_tok {
                if count < 3 {
                    spans[count] = (tok_start, idx);
                }
                count += 1;
                in_tok = false;
            }
        } else if !in_tok {
            tok_start = idx;
            in_tok = true;
        }
    }
    if in_tok {
        if count < 3 {
            spans[count] = (tok_start, line.len());
        }
        count += 1;
    }
    if count != 2 {
        return None;
    }
    let key_raw = &line[spans[0].0..spans[0].1];
    let key_clean = key_raw
        .trim_start_matches(['-', '*', '•', '·', '[', '('])
        .trim_end_matches([':', '=', ')', ']'])
        .to_ascii_lowercase();
    if key_clean.is_empty() {
        return None;
    }
    let (val, val_start, val_end) = trim_match_with_offsets(line, spans[1].0, spans[1].1);
    Some((key_clean, val, val_start, val_end))
}

fn is_explicit_two_token_id_key(key_lower: &str) -> bool {
    matches!(
        key_lower,
        "아이디"
            | "계정"
            | "계정명"
            | "사용자명"
            | "사번"
            | "id"
            | "userid"
            | "user_id"
            | "username"
            | "user_name"
            | "login"
            | "account"
    )
}

fn is_explicit_two_token_pw_key(key_lower: &str) -> bool {
    matches!(
        key_lower,
        "비밀번호"
            | "패스워드"
            | "초기비번"
            | "관리자비번"
            | "접속비번"
            | "접속암호"
            | "비번"
            | "암호"
            | "pw"
            | "p/w"
            | "pwd"
            | "passwd"
            | "password"
            | "passphrase"
            | "pass"
    )
}

fn is_quoted_generic_resource_id_key(prefix: &str) -> bool {
    let before_val =
        prefix.trim_end_matches(|c: char| c.is_ascii_whitespace() || matches!(c, '"' | '\''));
    let Some(sep_trimmed) = before_val
        .strip_suffix(':')
        .or_else(|| before_val.strip_suffix('='))
    else {
        return false;
    };
    let key_part = sep_trimmed.trim_end();
    if !(key_part.ends_with('"') || key_part.ends_with('\'')) {
        return false;
    }
    let key_unquoted = key_part
        .trim_end_matches(['"', '\''])
        .trim_start_matches(|c: char| !c.is_ascii_alphanumeric());
    key_unquoted.eq_ignore_ascii_case("id") || key_unquoted.eq_ignore_ascii_case("account")
}

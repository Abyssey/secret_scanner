use crate::filters::{has_gitleaks_stopword, is_indirect_reference};
use crate::model::{FindingCategory, RawFinding, Severity};
use crate::security::{mask_context_line_with_spans, mask_secret};

use super::RuleEngine;
use super::explicit_pairs::find_nearby_paired_id;
use super::validators::{
    format_location, has_ignored_filename_or_domain_suffix, is_dummy_id_pw_pair,
    is_non_secret_value, is_placeholder, is_valid_id_column_cell, sanitize_paired_id,
    shannon_entropy, trim_match_with_offsets, trim_trailing_punct,
};

pub(crate) struct MemoLayerOptions<'a> {
    pub(crate) section_label: Option<&'a str>,
    pub(crate) custom_keywords: &'a [String],
    pub(crate) allow_heuristic_layers: bool,
    pub(crate) require_strong_default: bool,
    pub(crate) allow_standalone: bool,
}

/// Layers A-D: Handles unlabeled plain-text memos containing custom keywords,
/// workplace services, `<id> / <pw>` pairs, or standalone naked passwords.
pub(crate) fn scan_unlabeled_memo_layers(
    engine: &RuleEngine,
    lines: &[&str],
    opts: &MemoLayerOptions<'_>,
    matched_lines: &[bool],
    out: &mut Vec<RawFinding>,
) {
    let mut consumed = matched_lines.to_vec();
    for idx in 0..lines.len() {
        if out.len() >= 64 {
            break;
        }
        if consumed[idx] || should_skip_memo_line(lines[idx]) {
            continue;
        }
        if try_custom_keyword_layer(engine, lines, idx, opts, &mut consumed, out) {
            continue;
        }
        if !opts.allow_heuristic_layers {
            continue;
        }
        if try_builtin_anchor_layer(engine, lines, idx, opts, &mut consumed, out) {
            continue;
        }
        if try_delimited_pair_layer(engine, lines, idx, opts.section_label, &mut consumed, out) {
            continue;
        }
        if opts.allow_standalone
            && let Some(tok) = find_standalone_password_token(engine, lines[idx].trim())
        {
            consumed[idx] = true;
            out.push(RawFinding {
                severity: Severity::Medium,
                category: FindingCategory::PasswordDocument,
                rule_id: "memo.standalone_password_line".to_string(),
                rule_name: "단서 없는 소형 메모 내 단독 비밀번호 형태 문자열".to_string(),
                location: format_location(opts.section_label, Some(idx + 1), "메모 본문"),
                masked_match: mask_secret(tok),
                paired_id: None,
                remediation_hint:
                    "제목·키워드 없이 비밀번호 규칙(영문·숫자·특수문자 조합)에 부합하는 단독 문자열이 발견되었습니다. 비밀번호 메모라면 교체 후 삭제하세요."
                        .to_string(),
                secret_fp: engine.secret_fingerprint(tok),
            });
        }
    }
}

fn should_skip_memo_line(raw: &str) -> bool {
    let line = raw.trim();
    line.is_empty()
        || line.len() > 512
        || line.starts_with('#')
        || line.starts_with('|')
        || line.starts_with("> ")
        || line.starts_with("```")
        || line.starts_with("- [ ]")
        || line.starts_with("- [x]")
        || line.starts_with("- [X]")
        || line.starts_with("//")
        || line.starts_with("/*")
}

fn try_custom_keyword_layer(
    engine: &RuleEngine,
    lines: &[&str],
    idx: usize,
    opts: &MemoLayerOptions<'_>,
    consumed: &mut [bool],
    out: &mut Vec<RawFinding>,
) -> bool {
    if opts.custom_keywords.is_empty() {
        return false;
    }
    let line_lower = lines[idx].trim().to_lowercase();
    let Some(matched_kw) = opts
        .custom_keywords
        .iter()
        .find(|kw| !kw.is_empty() && line_lower.contains(kw.as_str()))
    else {
        return false;
    };
    let Some((ci, start, end)) =
        find_best_anchored_password(engine, lines, idx, consumed, Some(matched_kw), false)
    else {
        return false;
    };
    consumed[idx] = true;
    consumed[ci] = true;
    let pw_val = &lines[ci][start..end];
    let paired = find_memo_paired_id(engine, lines, (idx, ci), (start, end), pw_val);
    let spans = collect_memo_password_spans(engine, lines[ci], start, end);
    out.push(RawFinding {
        severity: if paired.is_some() {
            Severity::Critical
        } else {
            Severity::Medium
        },
        category: FindingCategory::PasswordDocument,
        rule_id: "memo.custom_keyword_credential".to_string(),
        rule_name: "사용자 지정 키워드 인접 비밀번호 추정".to_string(),
        location: format_location(opts.section_label, Some(ci + 1), "메모 본문"),
        masked_match: mask_context_line_with_spans(lines[ci], start, end, &spans),
        paired_id: paired,
        remediation_hint:
            "입력한 사내 시스템/계정 키워드 주변에서 비밀번호 형태 문자열이 발견되었습니다. 실제 비밀번호라면 변경 후 삭제하세요."
                .to_string(),
        secret_fp: engine.secret_fingerprint(pw_val),
    });
    true
}

fn try_builtin_anchor_layer(
    engine: &RuleEngine,
    lines: &[&str],
    idx: usize,
    opts: &MemoLayerOptions<'_>,
    consumed: &mut [bool],
    out: &mut Vec<RawFinding>,
) -> bool {
    let line = lines[idx].trim();
    let has_builtin_anchor = engine.memo_ipv4.is_match(line)
        || engine.memo_email.is_match(line)
        || engine.memo_account.is_match(line)
        || engine.memo_id_assign.is_match(line)
        || engine.memo_service_en.is_match(line)
        || engine.memo_service_ko.is_match(line);
    let is_url_anchor =
        !has_builtin_anchor && (line.contains("https://") || line.contains("http://"));
    if !(has_builtin_anchor || is_url_anchor) {
        return false;
    }
    let Some((ci, start, end)) = find_best_anchored_password(
        engine,
        lines,
        idx,
        consumed,
        None,
        is_url_anchor || opts.require_strong_default,
    ) else {
        return false;
    };
    consumed[idx] = true;
    consumed[ci] = true;
    let pw_val = &lines[ci][start..end];
    let paired = find_memo_paired_id(engine, lines, (idx, ci), (start, end), pw_val);
    let spans = collect_memo_password_spans(engine, lines[ci], start, end);
    out.push(RawFinding {
        severity: if paired.is_some() {
            Severity::Critical
        } else {
            Severity::Medium
        },
        category: FindingCategory::PasswordDocument,
        rule_id: "memo.adjacent_credential".to_string(),
        rule_name: "메모 내 서비스·계정 인접 비밀번호 추정".to_string(),
        location: format_location(opts.section_label, Some(ci + 1), "메모 본문"),
        masked_match: mask_context_line_with_spans(lines[ci], start, end, &spans),
        paired_id: paired,
        remediation_hint:
            "서비스명·IP·이메일·계정 주변에 비밀번호 형태 문자열이 발견되었습니다. 실제 비밀번호라면 교체 후 삭제하세요."
                .to_string(),
        secret_fp: engine.secret_fingerprint(pw_val),
    });
    true
}

fn try_delimited_pair_layer(
    engine: &RuleEngine,
    lines: &[&str],
    idx: usize,
    section_label: Option<&str>,
    consumed: &mut [bool],
    out: &mut Vec<RawFinding>,
) -> bool {
    let Some((left_id, start, end)) = find_delimited_id_pw_pair(engine, lines[idx]) else {
        return false;
    };
    consumed[idx] = true;
    let clean_id = sanitize_paired_id(left_id);
    let spans = collect_memo_password_spans(engine, lines[idx], start, end);
    out.push(RawFinding {
        severity: if clean_id.is_some() {
            Severity::Critical
        } else {
            Severity::Medium
        },
        category: FindingCategory::PasswordDocument,
        rule_id: "memo.delimited_id_password".to_string(),
        rule_name: "단서 없는 아이디/비밀번호 쌍 추정 패턴".to_string(),
        location: format_location(section_label, Some(idx + 1), "메모 본문"),
        masked_match: mask_context_line_with_spans(lines[idx], start, end, &spans),
        paired_id: clean_id,
        remediation_hint:
            "키워드 없이 `아이디 / 비밀번호` 형태로 기록된 항목으로 추정됩니다. 확인 후 비밀번호 변경 및 파일 삭제를 권장합니다."
                .to_string(),
        secret_fp: engine.secret_fingerprint(&lines[idx][start..end]),
    });
    true
}

fn find_best_anchored_password(
    engine: &RuleEngine,
    lines: &[&str],
    anchor_idx: usize,
    consumed: &[bool],
    exclude_keyword: Option<&str>,
    require_strong: bool,
) -> Option<(usize, usize, usize)> {
    let mut candidate_indices = vec![anchor_idx];
    if let Some(n1) = next_non_empty_idx(lines, anchor_idx) {
        candidate_indices.push(n1);
        if let Some(n2) = next_non_empty_idx(lines, n1) {
            candidate_indices.push(n2);
        }
    }
    let mut best: Option<(u8, usize, usize, usize)> = None;
    for ci in candidate_indices {
        if consumed.get(ci).copied().unwrap_or(false) {
            continue;
        }
        let line = lines[ci];
        let ctrim = line.trim();
        if ctrim.starts_with('#')
            || ctrim.starts_with('|')
            || ctrim.starts_with("> ")
            || ctrim.starts_with("```")
            || (ctrim.contains('=') && (ci != anchor_idx || !engine.memo_id_assign.is_match(ctrim)))
        {
            continue;
        }
        if let Some((score, start, end)) =
            find_best_memo_token_in_line(engine, line, require_strong, exclude_keyword)
            && best.is_none_or(|(best_score, _, _, _)| score > best_score)
        {
            best = Some((score, ci, start, end));
        }
    }
    best.map(|(_, ci, s, e)| (ci, s, e))
}

fn find_best_memo_token_in_line(
    engine: &RuleEngine,
    line: &str,
    require_strong: bool,
    exclude_keyword: Option<&str>,
) -> Option<(u8, usize, usize)> {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut best: Option<(u8, usize, usize)> = None;
    while i < bytes.len() {
        while i < bytes.len() && is_token_delimiter(bytes[i]) {
            i += 1;
        }
        let raw_start = i;
        while i < bytes.len() && !is_token_delimiter(bytes[i]) {
            i += 1;
        }
        if raw_start < i {
            let raw_tok = &line[raw_start..i];
            consider_memo_token_slice(
                engine,
                line,
                (raw_start, i),
                require_strong,
                exclude_keyword,
                &mut best,
            );
            let is_fs_path = raw_tok.starts_with(['/', '.'])
                || raw_tok.contains('\\')
                || raw_tok.matches('/').count() > 1;
            if !raw_tok.contains("://")
                && !is_fs_path
                && (raw_tok.contains(':') || raw_tok.contains('/'))
            {
                let mut sub_start = 0usize;
                for (rel_idx, ch) in raw_tok.char_indices() {
                    if ch == ':' || ch == '/' {
                        if sub_start < rel_idx {
                            consider_memo_token_slice(
                                engine,
                                line,
                                (raw_start + sub_start, raw_start + rel_idx),
                                require_strong,
                                exclude_keyword,
                                &mut best,
                            );
                        }
                        sub_start = rel_idx + 1;
                    }
                }
                if sub_start < raw_tok.len() {
                    consider_memo_token_slice(
                        engine,
                        line,
                        (raw_start + sub_start, i),
                        require_strong,
                        exclude_keyword,
                        &mut best,
                    );
                }
            }
        }
    }
    best
}

fn consider_memo_token_slice(
    engine: &RuleEngine,
    line: &str,
    (raw_start, raw_end): (usize, usize),
    require_strong: bool,
    exclude_keyword: Option<&str>,
    best: &mut Option<(u8, usize, usize)>,
) {
    let raw_slice = &line[raw_start..raw_end];
    let unwrapped = unwrap_matching_enclosure(raw_slice);
    let unwrap_offset = raw_slice.len().saturating_sub(unwrapped.len()) / 2;
    let base_start = if unwrapped.len() < raw_slice.len()
        && raw_slice.get(unwrap_offset..unwrap_offset + unwrapped.len()) == Some(unwrapped)
    {
        raw_start + unwrap_offset
    } else {
        raw_start
    };
    let (tok, start, end) = trim_match_with_offsets(line, base_start, base_start + unwrapped.len());
    if let Some(kw) = exclude_keyword
        && tok.to_lowercase() == kw
    {
        return;
    }
    if let Some(score) = score_memo_password_candidate(engine, tok, require_strong)
        && best.is_none_or(|(bs, _, _)| score > bs)
    {
        *best = Some((score, start, end));
    }
}

const DOCKER_VERBS: &[&str] = &[
    "FROM",
    "RUN",
    "COPY",
    "ADD",
    "CMD",
    "ENTRYPOINT",
    "WORKDIR",
    "EXPOSE",
    "ENV",
    "ARG",
    "LABEL",
    "VOLUME",
    "USER",
];

fn find_delimited_id_pw_pair<'a>(
    engine: &RuleEngine,
    raw_line: &'a str,
) -> Option<(&'a str, usize, usize)> {
    let trimmed = raw_line.trim();
    let tab_count = trimmed.matches('\t').count();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || trimmed.starts_with('|')
        || trimmed.matches('|').count() >= 2
        || tab_count >= 5
        || trimmed.contains("://")
        || trimmed.contains('=')
        || trimmed.contains(['{', '}'])
    {
        return None;
    }
    if let Some(first_word) = trimmed.split_whitespace().next()
        && DOCKER_VERBS.contains(&first_word.to_ascii_uppercase().as_str())
    {
        return None;
    }
    if tab_count >= 2 {
        return find_tab_delimited_pair(engine, raw_line);
    }
    find_single_delim_pair(engine, raw_line, trimmed)
}

fn find_tab_delimited_pair<'a>(
    engine: &RuleEngine,
    raw_line: &'a str,
) -> Option<(&'a str, usize, usize)> {
    let mut cols: Vec<(usize, &str)> = Vec::new();
    let mut offset = 0usize;
    for part in raw_line.split('\t') {
        cols.push((offset, part));
        offset += part.len() + 1;
    }
    for win in cols.windows(2) {
        let left = win[0].1.trim();
        let (right_col_start, right_col_raw) = win[1];
        let right_trimmed_ws = right_col_raw.len() - right_col_raw.trim_start().len();
        let Some(pw_tok_raw) = right_col_raw.split_whitespace().next() else {
            continue;
        };
        if !is_valid_id_column_cell(left) {
            continue;
        }
        let raw_s = right_col_start + right_trimmed_ws;
        let (pw_tok, start, end) =
            trim_match_with_offsets(raw_line, raw_s, raw_s + pw_tok_raw.len());
        if !left.eq_ignore_ascii_case(pw_tok) && score_strong_delimited_pw(engine, pw_tok) {
            return Some((left, start, end));
        }
    }
    None
}

fn find_single_delim_pair<'a>(
    engine: &RuleEngine,
    raw_line: &'a str,
    trimmed: &'a str,
) -> Option<(&'a str, usize, usize)> {
    let leading_ws = raw_line.len() - raw_line.trim_start().len();
    let (sep_pos, sep_len) = [" / ", " | ", "\t", " : "]
        .iter()
        .filter_map(|sep| trimmed.find(sep).map(|pos| (pos, sep.len())))
        .min_by_key(|(pos, _)| *pos)
        .or_else(|| find_compact_delimiter(trimmed))?;
    let left = trimmed[..sep_pos].trim();
    let right_full = &trimmed[sep_pos + sep_len..];
    let right_trimmed_start = right_full.len() - right_full.trim_start().len();
    let right_part = right_full.trim_start();
    if !is_valid_id_column_cell(left) {
        return None;
    }
    let pw_tok_raw = right_part.split_whitespace().next()?;
    let raw_start = leading_ws + sep_pos + sep_len + right_trimmed_start;
    let (pw_tok, start, end) =
        trim_match_with_offsets(raw_line, raw_start, raw_start + pw_tok_raw.len());
    (!left.eq_ignore_ascii_case(pw_tok) && score_strong_delimited_pw(engine, pw_tok))
        .then_some((left, start, end))
}

fn find_compact_delimiter(trimmed: &str) -> Option<(usize, usize)> {
    if let Some(pos) = trimmed.find('|') {
        return Some((pos, 1));
    }
    if let Some(pos) = trimmed.find('/') {
        let left = &trimmed[..pos];
        let right = &trimmed[pos + 1..];
        let right_first = right.split_whitespace().next().unwrap_or("");
        let valid_slash = !left.is_empty()
            && !left.contains(char::is_whitespace)
            && !left.contains('\\')
            && !right.contains(['/', '\\'])
            && !right_first.contains(':')
            && !left.chars().all(|c| c.is_ascii_digit());
        return valid_slash.then_some((pos, 1));
    }
    if trimmed.matches(',').count() == 1
        && let Some(pos) = trimmed.find(',')
    {
        let left = trimmed[..pos].trim();
        let right = trimmed[pos + 1..].trim();
        if !left.contains(char::is_whitespace) && !right.contains(char::is_whitespace) {
            return Some((pos, 1));
        }
    }
    None
}

fn find_memo_paired_id(
    engine: &RuleEngine,
    lines: &[&str],
    (anchor_idx, pw_idx): (usize, usize),
    (pw_start, pw_end): (usize, usize),
    pw_val: &str,
) -> Option<String> {
    if let Some(id_val) =
        find_nearby_paired_id(engine, lines, pw_idx, (pw_start, pw_end), pw_val, false)
        && let Some(clean) = sanitize_paired_id(id_val)
    {
        return Some(clean);
    }
    let line = lines.get(pw_idx).copied().unwrap_or("");
    if pw_start > 1 && line.as_bytes().get(pw_start - 1) == Some(&b'/') {
        let before = &line[..pw_start - 1];
        let left_tok = before
            .rsplit(|c: char| is_token_delimiter(c as u8) || c == '/')
            .next()
            .unwrap_or("")
            .trim();
        if is_valid_id_column_cell(left_tok)
            && !is_dummy_id_pw_pair(left_tok, pw_val)
            && let Some(clean) = sanitize_paired_id(left_tok)
        {
            return Some(clean);
        }
    }
    if let Some(anchor_line) = lines.get(anchor_idx).copied()
        && let Some(m) = engine.memo_email.find(anchor_line)
    {
        let email = m.as_str();
        if !is_dummy_id_pw_pair(email, pw_val)
            && let Some(clean) = sanitize_paired_id(email)
        {
            return Some(clean);
        }
    }
    if anchor_idx < pw_idx {
        for mid_line in lines.iter().take(pw_idx).skip(anchor_idx + 1) {
            let mid = mid_line.trim();
            if !mid.is_empty()
                && !mid.contains(char::is_whitespace)
                && !mid.contains("://")
                && !engine.memo_ipv4.is_match(mid)
                && is_valid_id_column_cell(mid)
                && !is_dummy_id_pw_pair(mid, pw_val)
                && score_memo_password_candidate(engine, mid, true).is_none()
                && let Some(clean) = sanitize_paired_id(mid)
            {
                return Some(clean);
            }
        }
    }
    None
}

fn collect_memo_password_spans(
    engine: &RuleEngine,
    line: &str,
    primary_start: usize,
    primary_end: usize,
) -> Vec<(usize, usize)> {
    let mut spans = vec![(primary_start, primary_end)];
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && is_token_delimiter(bytes[i]) {
            i += 1;
        }
        let raw_start = i;
        while i < bytes.len() && !is_token_delimiter(bytes[i]) {
            i += 1;
        }
        if raw_start < i {
            let raw_tok = &line[raw_start..i];
            let (tok, s, e) = trim_match_with_offsets(line, raw_start, i);
            if (s != primary_start || e != primary_end)
                && score_memo_password_candidate(engine, tok, false).is_some()
            {
                spans.push((s, e));
            }
            if !raw_tok.contains("://") && (raw_tok.contains(':') || raw_tok.contains('/')) {
                collect_sub_token_spans(
                    engine,
                    line,
                    raw_start,
                    i,
                    (primary_start, primary_end),
                    &mut spans,
                );
            }
        }
    }
    spans
}

fn collect_sub_token_spans(
    engine: &RuleEngine,
    line: &str,
    raw_start: usize,
    raw_end: usize,
    (primary_start, primary_end): (usize, usize),
    spans: &mut Vec<(usize, usize)>,
) {
    let raw_tok = &line[raw_start..raw_end];
    let mut sub_s = 0usize;
    for (rel_idx, ch) in raw_tok.char_indices() {
        if ch == ':' || ch == '/' {
            if sub_s < rel_idx {
                let (st, ss, se) =
                    trim_match_with_offsets(line, raw_start + sub_s, raw_start + rel_idx);
                if (ss != primary_start || se != primary_end)
                    && score_memo_password_candidate(engine, st, false).is_some()
                {
                    spans.push((ss, se));
                }
            }
            sub_s = rel_idx + 1;
        }
    }
    if sub_s < raw_tok.len() {
        let (st, ss, se) = trim_match_with_offsets(line, raw_start + sub_s, raw_end);
        if (ss != primary_start || se != primary_end)
            && score_memo_password_candidate(engine, st, false).is_some()
        {
            spans.push((ss, se));
        }
    }
}

fn find_standalone_password_token<'a>(
    engine: &RuleEngine,
    trimmed_line: &'a str,
) -> Option<&'a str> {
    if trimmed_line.contains(char::is_whitespace) || trimmed_line.contains(['=', '/', '\\']) {
        return None;
    }
    let tok = trim_trailing_punct(trimmed_line);
    if !(7..=36).contains(&tok.chars().count()) || is_non_password_artifact(engine, tok) {
        return None;
    }
    let has_alpha = tok.chars().any(|c| c.is_ascii_alphabetic());
    let has_lower = tok.chars().any(|c| c.is_ascii_lowercase());
    let has_upper = tok.chars().any(|c| c.is_ascii_uppercase());
    let digit_count = tok.chars().filter(|c| c.is_ascii_digit()).count();
    let has_pw_special = tok.chars().any(|c| {
        matches!(
            c,
            '!' | '@' | '#' | '$' | '%' | '^' | '&' | '*' | '?' | '+' | '~' | '_' | '-'
        )
    });
    let strong_three_class =
        has_alpha && digit_count >= 1 && has_pw_special && shannon_entropy(tok) >= 2.5;
    let strong_mixed_alnum =
        has_lower && has_upper && digit_count >= 2 && shannon_entropy(tok) >= 3.0;
    (strong_three_class || strong_mixed_alnum).then_some(tok)
}

fn score_strong_delimited_pw(engine: &RuleEngine, tok: &str) -> bool {
    if score_memo_password_candidate(engine, tok, true).is_none() {
        return false;
    }
    let has_special = tok.chars().any(|c| {
        matches!(
            c,
            '!' | '@' | '#' | '$' | '%' | '^' | '&' | '*' | '?' | '+' | '~' | '_' | '-'
        )
    });
    let digit_count = tok.chars().filter(|c| c.is_ascii_digit()).count();
    has_special || digit_count >= 3
}

fn score_memo_password_candidate(
    engine: &RuleEngine,
    tok: &str,
    require_strong: bool,
) -> Option<u8> {
    let char_len = tok.chars().count();
    let min_len = if require_strong { 7 } else { 6 };
    if !(min_len..=40).contains(&char_len) || is_non_password_artifact(engine, tok) {
        return None;
    }
    let has_alpha = tok.chars().any(|c| c.is_ascii_alphabetic());
    let has_lower = tok.chars().any(|c| c.is_ascii_lowercase());
    let upper_count = tok.chars().filter(|c| c.is_ascii_uppercase()).count();
    let has_upper = upper_count > 0;
    let digit_count = tok.chars().filter(|c| c.is_ascii_digit()).count();
    let has_digit = digit_count > 0;
    let has_pw_special = tok.chars().any(|c| {
        matches!(
            c,
            '!' | '@' | '#' | '$' | '%' | '^' | '&' | '*' | '?' | '+' | '~' | '_' | '-'
        )
    });
    let has_strong_pw_special = tok
        .chars()
        .any(|c| matches!(c, '!' | '@' | '#' | '$' | '%' | '^' | '&' | '*' | '?' | '~'));
    let class_count = u8::from(has_alpha) + u8::from(has_digit) + u8::from(has_pw_special);
    let entropy = shannon_entropy(tok);

    let ok = if require_strong {
        let is_upper_hyphen_code =
            has_upper && !has_lower && has_digit && !has_strong_pw_special && tok.contains('-');
        !is_upper_hyphen_code
            && ((has_alpha && has_digit && has_pw_special && entropy >= 2.4)
                || (has_lower
                    && has_upper
                    && (digit_count >= 2 || (upper_count >= 2 && has_digit))
                    && entropy >= 2.8)
                || (has_lower && has_upper && has_strong_pw_special && entropy >= 2.8))
    } else {
        (has_alpha && has_digit && entropy >= 2.2)
            || (has_lower && has_upper && has_strong_pw_special && entropy >= 2.5)
    };
    if !ok {
        return None;
    }
    let bonus = u8::from(has_lower && has_upper);
    let strong_special_bonus = u8::from(has_strong_pw_special) * 4;
    let len_bonus = u8::from(char_len >= 8);
    Some(class_count * 10 + bonus * 3 + strong_special_bonus + len_bonus)
}

fn is_non_password_artifact(engine: &RuleEngine, tok: &str) -> bool {
    let lower = tok.to_ascii_lowercase();
    if is_path_or_markup_artifact(tok, &lower)
        || engine.memo_email.is_match(tok)
        || engine.memo_ipv4.is_match(tok)
        || engine.uuid_re.is_match(tok)
        || engine.semver_re.is_match(tok)
        || is_placeholder(tok)
        || has_gitleaks_stopword(tok)
        || is_non_secret_value(tok, true)
        || is_indirect_reference(tok, false, false)
        || has_ignored_filename_or_domain_suffix(&lower)
    {
        return true;
    }
    is_structured_format_artifact(tok)
}

fn is_path_or_markup_artifact(tok: &str, lower: &str) -> bool {
    lower.starts_with("http://")
        || lower.starts_with("https://")
        || tok.contains("://")
        || tok.contains(['/', '\\', '=', '`', '(', ')', '[', ']', '<', '>'])
        || tok.starts_with("./")
        || tok.starts_with("../")
        || (tok.len() >= 3
            && tok.as_bytes()[1] == b':'
            && (tok.as_bytes()[2] == b'\\' || tok.as_bytes()[2] == b'/'))
}

fn is_structured_format_artifact(tok: &str) -> bool {
    if let Some((w, h)) = tok.split_once(['x', 'X'])
        && !w.is_empty()
        && !h.is_empty()
        && w.bytes().all(|b| b.is_ascii_digit())
        && h.bytes().all(|b| b.is_ascii_digit())
    {
        return true;
    }
    if (tok.len() >= 16 && tok.bytes().all(|b| b.is_ascii_hexdigit()))
        || tok
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '-' | ':' | '.' | '/' | 'T' | 'Z'))
        || ["()", "{}", "[]", "=>", "->", "::", "==", "!="]
            .iter()
            .any(|p| tok.contains(p))
        || !tok.is_ascii()
        || tok.starts_with("**")
        || tok.ends_with("**")
        || tok.starts_with("__")
        || tok.ends_with("__")
    {
        return true;
    }
    if let Some(handle) = tok.strip_prefix('@')
        && handle.len() >= 2
        && handle
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return true;
    }
    if let Some(stem) = tok.strip_suffix(['h', 'm', 's', 'H', 'M', 'S'])
        && stem.contains(':')
        && stem
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b':' || b == b'.')
    {
        return true;
    }
    is_identifier_or_ticket_artifact(tok)
}

fn is_identifier_or_ticket_artifact(tok: &str) -> bool {
    if tok.matches('_').count() >= 2
        && tok
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return true;
    }
    if let Some((num_pfx, word)) = tok.split_once('-')
        && (1..=3).contains(&num_pfx.len())
        && num_pfx.bytes().all(|b| b.is_ascii_digit())
        && word.len() >= 2
        && word.bytes().all(|b| b.is_ascii_alphabetic())
    {
        return true;
    }
    if let Some((prefix, num)) = tok.split_once('-')
        && (2..=6).contains(&prefix.len())
        && prefix.bytes().all(|b| b.is_ascii_uppercase())
        && !num.is_empty()
        && num.bytes().all(|b| b.is_ascii_digit())
    {
        return true;
    }
    false
}

fn next_non_empty_idx(lines: &[&str], idx: usize) -> Option<usize> {
    lines
        .iter()
        .enumerate()
        .take((idx + 2).min(lines.len().saturating_sub(1)) + 1)
        .skip(idx + 1)
        .find(|(_, line)| !line.trim().is_empty())
        .map(|(i, _)| i)
}

fn is_token_delimiter(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b',' | b'|' | b';' | b'"' | b'\'') || b == b'\r' || b == b'\n'
}

fn unwrap_matching_enclosure(s: &str) -> &str {
    if s.len() >= 6
        && ((s.starts_with('(') && s.ends_with(')')) || (s.starts_with('[') && s.ends_with(']')))
    {
        return &s[1..s.len() - 1];
    }
    s
}

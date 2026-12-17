use crate::filters::{is_indirect_reference, is_templated_secret};
use crate::security::mask_secret;
use crate::text_util::with_ascii_lower;

use super::validators::{
    has_ignored_filename_or_domain_suffix, has_mixed_secret_classes, is_css_hex_color,
    is_css_or_time_unit, is_textbook_dummy_or_ko_placeholder, shannon_entropy, trim_trailing_punct,
};

const KNOWN_SANITIZE_PREFIXES: &[&str] = &[
    "sk-",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "xox",
    "akia",
    "asia",
    "aiza",
    "gocspx-",
    "lin_api_",
    "ntn_",
    "gsk_",
    "pplx-",
    "xai-",
    "eyj",
    "hf_",
    "npm_",
    "dapi",
    "sbp_",
    "hvs.",
    "dp.st.",
    "dp.pt.",
    "dp.sa.",
    "pscale_",
    "vcp_",
    "pmak-",
    "pul-",
    "glsa_",
    "glc_",
    "dckr_pat_",
];

pub fn sanitize_paired_id(raw_id: &str) -> Option<String> {
    let clean = trim_trailing_punct(raw_id.trim());
    if clean.is_empty()
        || clean
            .chars()
            .all(|c| matches!(c, '*' | '•' | '●' | 'x' | 'X' | '#' | '-' | '_' | '.'))
    {
        return None;
    }
    let known_token_prefix = with_ascii_lower(clean, |lower| {
        KNOWN_SANITIZE_PREFIXES.iter().any(|p| lower.starts_with(p))
    });
    let high_entropy_token = clean.len() >= 24
        && !clean.contains('@')
        && !clean.contains('.')
        && has_mixed_secret_classes(clean)
        && shannon_entropy(clean) >= 3.8;
    if known_token_prefix || high_entropy_token {
        Some(mask_secret(clean))
    } else {
        Some(clean.to_string())
    }
}

const PAIRED_ID_PLACEHOLDERS: &[&str] = &[
    "id",
    "userid",
    "user_id",
    "username",
    "user_name",
    "account",
    "login",
    "example",
    "sample",
    "dummy",
    "placeholder",
    "your_id",
    "my_id",
    "insert_here",
    "required",
    "optional",
    "none",
    "null",
    "undefined",
    "empty",
    "true",
    "false",
    "string",
    "number",
    "boolean",
    "integer",
    "n/a",
    "tbd",
    "todo",
    "unknown",
    "아이디",
    "계정",
    "입력",
    "없음",
    "미정",
    "예시",
    "선택",
];

pub(crate) fn is_uuid_or_hex_digest(val: &str) -> bool {
    let bytes = val.as_bytes();
    if bytes.len() >= 16 && bytes.iter().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    bytes.len() == 36
        && bytes
            .iter()
            .enumerate()
            .all(|(idx, b)| match idx {
                8 | 13 | 18 | 23 => *b == b'-',
                _ => b.is_ascii_hexdigit(),
            })
}

pub(crate) fn is_valid_paired_id_val(raw: &str) -> bool {
    let val = trim_trailing_punct(raw.trim());
    let char_count = val.chars().count();
    if !(2..=64).contains(&char_count)
        || val.starts_with(['=', '.', '?', '-', '$', '<'])
        || val.contains("://")
        || is_templated_secret(val)
        || is_indirect_reference(val, false, false)
        || is_uuid_or_hex_digest(val)
        || val
            .chars()
            .all(|c| matches!(c, '*' | '•' | '●' | 'x' | 'X' | '#' | '-' | '_' | '?' | '.'))
        || !val.chars().any(char::is_alphanumeric)
    {
        return false;
    }
    let lower = val.to_ascii_lowercase();
    !(PAIRED_ID_PLACEHOLDERS.contains(&lower.as_str())
        || lower.starts_with("your_")
        || lower.starts_with("example_")
        || lower.starts_with("dummy_")
        || lower.ends_with(".."))
}

const PAIRED_PW_PLACEHOLDERS: &[&str] = &[
    "password",
    "passwd",
    "pass",
    "pwd",
    "secret",
    "token",
    "apikey",
    "api_key",
    "changeme",
    "change_me",
    "example",
    "sample",
    "dummy",
    "placeholder",
    "your_password",
    "your_pw",
    "my_password",
    "insert_here",
    "required",
    "optional",
    "none",
    "null",
    "undefined",
    "empty",
    "true",
    "false",
    "string",
    "number",
    "boolean",
    "integer",
    "hidden",
    "masked",
    "default",
    "same",
    "auto",
    "manual",
    "unknown",
    "todo",
    "tbd",
    "n/a",
    "test",
    "fail",
    "strict",
    "enabled",
    "disabled",
    "yes",
    "no",
    "ok",
];

pub(crate) fn is_valid_paired_pw_val(raw: &str) -> bool {
    let val = trim_trailing_punct(raw.trim());
    let char_count = val.chars().count();
    let has_ascii_digit = val.bytes().any(|b| b.is_ascii_digit());
    let len_ok = (4..=64).contains(&char_count) || (char_count == 3 && has_ascii_digit);
    if !len_ok
        || !val.chars().any(|c| c.is_ascii_alphanumeric())
        || has_hangul_char(val)
        || val
            .chars()
            .all(|c| matches!(c, '*' | '•' | '●' | 'x' | 'X' | '#' | '-' | '_' | '?' | '.'))
        || val.starts_with(['=', '.', '?', '-', '$', '<'])
        || val.contains("://")
        || is_templated_secret(val)
        || is_indirect_reference(val, false, false)
    {
        return false;
    }
    let lower = val.to_ascii_lowercase();
    if is_css_hex_color(val)
        || val.starts_with("./")
        || val.starts_with("../")
        || val.starts_with('/')
        || is_css_or_time_unit(&lower)
        || (val
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b'.' || b == b'-' || b == b':')
            && (val.contains('.') || val.contains('-') || val.contains(':')))
        || has_ignored_filename_or_domain_suffix(&lower)
        || is_textbook_dummy_or_ko_placeholder(&lower)
    {
        return false;
    }
    !(PAIRED_PW_PLACEHOLDERS.contains(&lower.as_str())
        || lower.starts_with("your_")
        || lower.starts_with("example_")
        || lower.starts_with("dummy_")
        || lower.ends_with(".."))
}

pub(crate) fn has_hangul_char(s: &str) -> bool {
    s.chars()
        .any(|c| ('\u{AC00}'..='\u{D7A3}').contains(&c) || ('\u{3131}'..='\u{318E}').contains(&c))
}

pub(crate) fn is_dummy_id_pw_pair(id_val: &str, pw_val: &str) -> bool {
    let id_lower = trim_trailing_punct(id_val.trim()).to_ascii_lowercase();
    let pw_lower = trim_trailing_punct(pw_val.trim()).to_ascii_lowercase();
    matches!(
        id_lower.as_str(),
        "test" | "demo" | "foo" | "bar" | "user" | "testuser" | "test_user"
    ) && matches!(
        pw_lower.as_str(),
        "1234" | "12345" | "123456" | "12345678" | "test1234" | "demo" | "bar" | "foo" | "test"
    )
}

pub(crate) fn is_valid_id_column_cell(left: &str) -> bool {
    let left_chars = left.chars().count();
    let left_lower = left.to_ascii_lowercase();
    let is_metadata_label = matches!(
        left_lower.as_str(),
        "path"
            | "file"
            | "line"
            | "url"
            | "date"
            | "time"
            | "viewport"
            | "title"
            | "status"
            | "error"
            | "warning"
            | "note"
            | "step"
            | "feature"
            | "version"
            | "host"
    );
    (2..=32).contains(&left_chars)
        && left.split_whitespace().count() <= 2
        && !is_metadata_label
        && !is_uuid_or_hex_digest(left)
        && !PAIRED_ID_PLACEHOLDERS.contains(&left_lower.as_str())
        && left.chars().any(char::is_alphanumeric)
        && left
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '.' | '_' | '-' | '@' | ' '))
        && !has_ignored_filename_or_domain_suffix(&left_lower)
}

use std::path::Path;

use crate::filters::{is_sequential_string, is_templated_secret};
use crate::text_util::with_file_ext_lower;

use super::LineHit;
use super::log_uri_filter::{has_secret_query_param, is_credentialless_uri};

pub use super::paired_id::sanitize_paired_id;
pub(crate) use super::paired_id::{
    has_hangul_char, is_dummy_id_pw_pair, is_valid_id_column_cell, is_valid_paired_id_val,
    is_valid_paired_pw_val,
};

pub(crate) fn format_location(
    section_label: Option<&str>,
    line_no: Option<usize>,
    fallback: &str,
) -> String {
    match (section_label, line_no) {
        (Some(sec), Some(ln)) => format!("{sec} · {ln}행"),
        (Some(sec), None) => sec.to_string(),
        (None, Some(ln)) => format!("{ln}행"),
        (None, None) => fallback.to_string(),
    }
}

pub(crate) fn split_line_strs(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    for chunk in text.split_inclusive('\n') {
        let no_lf = chunk.strip_suffix('\n').unwrap_or(chunk);
        out.push(no_lf.strip_suffix('\r').unwrap_or(no_lf));
    }
    if out.is_empty() && !text.is_empty() {
        out.push(text);
    }
    out
}

pub(crate) fn split_lines_with_offsets(text: &str) -> Vec<(&str, usize)> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    for chunk in text.split_inclusive('\n') {
        let no_lf = chunk.strip_suffix('\n').unwrap_or(chunk);
        let line = no_lf.strip_suffix('\r').unwrap_or(no_lf);
        out.push((line, offset));
        offset += chunk.len();
    }
    if out.is_empty() && !text.is_empty() {
        out.push((text, 0));
    }
    out
}

pub(crate) fn overlaps_any(accepted: &[LineHit], start: usize, end: usize) -> bool {
    accepted
        .iter()
        .any(|h| start < h.val_end && h.val_start < end)
}

pub(crate) fn snap_floor_char(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

pub(crate) fn snap_ceil_char(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

pub(crate) fn starts_with_ascii_ci(hay: &[u8], prefix: &[u8]) -> bool {
    hay.len() >= prefix.len() && hay[..prefix.len()].eq_ignore_ascii_case(prefix)
}

pub(crate) fn strip_escaped_suffix_tail(mut s: &str) -> &str {
    if let Some(idx) = [r"\r", r"\n"].iter().filter_map(|esc| s.find(esc)).min() {
        s = &s[..idx];
    }
    while let Some(stripped) = s
        .strip_suffix(r"\n")
        .or_else(|| s.strip_suffix(r"\r"))
        .or_else(|| s.strip_suffix(r"\t"))
    {
        s = stripped;
    }
    s
}

pub(crate) fn trim_trailing_punct(s: &str) -> &str {
    let mut out = s.trim_start_matches(['"', '\'']);
    while let Some(last) = out.chars().next_back() {
        let strip = match last {
            '"' | '\'' | ',' | ';' => true,
            ')' => {
                out.bytes().filter(|&b| b == b')').count()
                    > out.bytes().filter(|&b| b == b'(').count()
            }
            ']' => {
                out.bytes().filter(|&b| b == b']').count()
                    > out.bytes().filter(|&b| b == b'[').count()
            }
            '}' => {
                out.bytes().filter(|&b| b == b'}').count()
                    > out.bytes().filter(|&b| b == b'{').count()
            }
            _ => false,
        };
        if strip {
            out = &out[..out.len() - last.len_utf8()];
        } else {
            break;
        }
    }
    out
}

pub(crate) fn trim_match_with_offsets(
    line: &str,
    raw_start: usize,
    raw_end: usize,
) -> (&str, usize, usize) {
    let raw = &line[raw_start..raw_end];
    let no_esc = strip_escaped_suffix_tail(raw);
    let lead = no_esc.len() - no_esc.trim_start_matches(['"', '\'']).len();
    let cleaned = trim_trailing_punct(&no_esc[lead..]);
    let start = raw_start + lead;
    let end = start + cleaned.len();
    (cleaned, start, end)
}

pub(crate) fn clean_escaped_suffix(s: &str) -> &str {
    trim_trailing_punct(strip_escaped_suffix_tail(s))
}

pub(crate) fn has_three_alnum_classes(s: &str) -> bool {
    let has_lower = s.chars().any(|c| c.is_ascii_lowercase());
    let has_upper = s.chars().any(|c| c.is_ascii_uppercase());
    let has_digit = s.chars().any(|c| c.is_ascii_digit());
    has_lower && has_upper && has_digit
}

pub(crate) fn has_ascii_credential_char(s: &str) -> bool {
    s.chars()
        .any(|c| c.is_ascii_alphanumeric() || c.is_ascii_punctuation())
}

pub(crate) fn has_mixed_secret_classes(s: &str) -> bool {
    let alpha = s.chars().any(|c| c.is_ascii_alphabetic());
    let digit_or_sym = s
        .chars()
        .any(|c| c.is_ascii_digit() || c.is_ascii_punctuation());
    alpha && digit_or_sym
}

pub fn shannon_entropy(s: &str) -> f64 {
    let mut counts = [0u32; 256];
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return 0.0;
    }
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = f64::from(c) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

pub(crate) fn is_hard_db_placeholder(val: &str) -> bool {
    let lower = clean_escaped_suffix(val.trim()).to_ascii_lowercase();
    if lower.is_empty() {
        return true;
    }
    matches!(
        lower.as_str(),
        "password"
            | "passwd"
            | "pass"
            | "pwd"
            | "changeme"
            | "change_me"
            | "example"
            | "sample"
            | "dummy"
            | "placeholder"
            | "your_password"
            | "your_pass"
            | "insert_here"
            | "required"
            | "optional"
            | "none"
            | "null"
            | "empty"
    ) || lower.starts_with("your_")
        || lower.starts_with("example_")
        || lower.starts_with("dummy_")
        || val
            .chars()
            .all(|c| c == '*' || c == 'x' || c == 'X' || c == '#')
}

pub(crate) fn is_localization_or_enum_token(val: &str, val_lower: &str) -> bool {
    if !val.contains('_') {
        return false;
    }
    if val
        .bytes()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        return true;
    }
    ["_name", "_desc", "_title", "_label", "_text", "_msg", "_id"]
        .iter()
        .any(|suf| val_lower.ends_with(suf))
}

pub(crate) fn is_unquoted_call_target(val: &str, after_match: &str, was_quoted: bool) -> bool {
    if was_quoted {
        return false;
    }
    let tail = after_match.trim_start();
    if !tail.starts_with('(') {
        return false;
    }
    tail.starts_with("()")
        || tail.starts_with("('")
        || tail.starts_with("(\"")
        || val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':'))
}

const NON_SECRET_EXACT: &[&str] = &[
    "token_type",
    "token_count",
    "token_limit",
    "token_id",
    "token_name",
    "token_url",
    "token_uri",
    "token_endpoint",
    "token_header",
    "secret_name",
    "secret_id",
    "secret_arn",
    "secret_path",
    "secret_ref",
    "secret_key_ref",
    "password_hash",
    "passwd_hash",
    "pw_hash",
    "hashed_password",
    "hashedpassword",
    "hashed_passwd",
    "hashed_pw",
    "password_digest",
    "passwd_digest",
    "password_salt",
    "password_policy",
    "pw_policy",
    "password_length",
    "pw_length",
    "password_min",
    "password_max",
    "password_regex",
    "password_pattern",
    "password_hint",
    "password_label",
    "password_placeholder",
    "password_field",
    "password_input",
    "password_type",
    "password_error",
    "confirm_password",
    "reset_password",
    "forgot_password",
    "change_password",
    "show_password",
    "hide_password",
    "has_password",
    "is_password",
    "require_password",
    "requires_password",
    "validate_password",
    "check_password",
    "verify_password",
    "hash_password",
    "encode_password",
    "encrypt_password",
    "decrypt_password",
    "prompt_password",
    "is_secret",
    "has_secret",
    "max_tokens",
    "min_tokens",
    "event_pass",
    "battle_pass",
    "season_pass",
    "game_pass",
    "depth_pass",
    "blur_pass",
    "final_pass",
    "day_pass",
    "vip_pass",
    "free_pass",
    "compass",
    "surpass",
    "trespass",
];

const NON_SECRET_SUFFIXES: &[&str] = &[
    "bypass",
    "by_pass",
    "_event_pass",
    "_render_pass",
    "_shadow_pass",
    "_depth_pass",
    "_test_pass",
    "max-pw",
    "min-pw",
    "render_pass",
    "forward_pass",
    "backward_pass",
    "shadow_pass",
    "geometry_pass",
    "lighting_pass",
    "post_pass",
    "pre_pass",
    "test_pass",
    "check_pass",
    "build_pass",
    "lint_pass",
    "compile_pass",
    "opt_pass",
    "low_pass",
    "high_pass",
    "band_pass",
    "single_pass",
    "multi_pass",
    "two_pass",
    "first_pass",
    "second_pass",
    "fast_pass",
    "boarding_pass",
    "hall_pass",
    "csrf_token",
    "xsrf_token",
    "cancel_token",
    "cancellation_token",
    "page_token",
    "next_page_token",
    "prev_page_token",
    "sync_token",
    "continuation_token",
    "cursor_token",
    "color_token",
    "design_token",
    "theme_token",
    "space_token",
    "spacing_token",
    "font_token",
    "radius_token",
    "syntax_token",
    "lexer_token",
    "parser_token",
    "max_token",
    "min_token",
    "bos_token",
    "eos_token",
    "pad_token",
    "unk_token",
    "cls_token",
    "sep_token",
    "mask_token",
    "stop_token",
];

pub(crate) fn is_non_secret_en_key(key_lower: &str) -> bool {
    NON_SECRET_EXACT.contains(&key_lower)
        || NON_SECRET_SUFFIXES
            .iter()
            .any(|suf| key_lower.ends_with(suf))
}

pub(crate) fn is_css_hex_color(val: &str) -> bool {
    val.starts_with('#')
        && matches!(val.len(), 4 | 5 | 7 | 9)
        && val[1..].bytes().all(|b| b.is_ascii_hexdigit())
}

pub(crate) fn is_css_or_time_unit(lower: &str) -> bool {
    ["px", "em", "rem", "vh", "vw", "pt", "ms", "%"]
        .iter()
        .any(|unit| {
            lower.strip_suffix(unit).is_some_and(|stem| {
                !stem.is_empty() && stem.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            })
        })
}

pub(crate) fn is_non_secret_value(val: &str, is_pw_key: bool) -> bool {
    let lower = val.to_ascii_lowercase();
    if is_css_hex_color(val) {
        return true;
    }
    if val.starts_with("http://")
        || val.starts_with("https://")
        || val.starts_with("./")
        || val.starts_with("../")
        || val.starts_with('/')
    {
        return !val.contains('@')
            && !has_secret_query_param(&lower)
            && !lower.contains("/webhooks/")
            && !lower.contains("/services/t");
    }
    if !is_pw_key && is_credentialless_uri(val) {
        return true;
    }
    if is_css_or_time_unit(&lower) {
        return true;
    }
    if val
        .bytes()
        .all(|b| b.is_ascii_digit() || b == b'.' || b == b'-' || b == b':')
    {
        return !is_pw_key || val.len() < 8 || val.contains('.') || val.contains('-');
    }
    false
}

const TEXTBOOK_DUMMY_LOWERS: &[&str] = &[
    "secret123",
    "password123",
    "pass123",
    "pass1234",
    "mysecret",
    "mysecret123",
    "changeme123",
    "qwerty123",
    "admin123",
    "admin1234",
    "test123",
];

const KO_PLACEHOLDER_SUBSTRINGS: &[&str] = &[
    "입력하세요",
    "입력해주세요",
    "입력해 주세요",
    "넣으세요",
    "넣어주세요",
    "여기에 입력",
    "여기에_입력",
    "발급받은",
    "여러분의",
    "본인의",
    "변경하세요",
    "교체하세요",
];

pub(crate) fn is_textbook_dummy_or_ko_placeholder(lower: &str) -> bool {
    TEXTBOOK_DUMMY_LOWERS.contains(&lower)
        || KO_PLACEHOLDER_SUBSTRINGS
            .iter()
            .any(|kw| lower.contains(kw))
}

const PLACEHOLDER_EXACT: &[&str] = &[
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
    "your_api_key",
    "your_key",
    "your_password",
    "insert_here",
    "root",
    "admin",
    "test",
    "test1234",
    "1234",
    "12345",
    "123456",
    "12345678",
    "required",
    "optional",
    "none",
    "null",
    "empty",
];

const KO_NON_SECRETS: &[&str] = &[
    "변경",
    "안내",
    "정책",
    "입력",
    "확인",
    "초기화",
    "설정",
    "삭제",
    "재발급",
    "관리",
    "규칙",
    "분실",
    "찾기",
    "유출",
    "보호",
    "암호화",
    "사용",
    "저장",
    "파일",
    "목록",
    "생성",
    "공유",
    "노출",
    "여부",
    "없음",
    "미설정",
    "필요",
    "필수",
    "완료",
    "대응",
    "대상",
    "모두",
    "참고",
    "예시",
    "입력하세요",
    "변경하세요",
    "바랍니다",
];

pub fn is_placeholder(val: &str) -> bool {
    let lower = clean_escaped_suffix(val.trim()).to_ascii_lowercase();
    if lower.is_empty() {
        return true;
    }
    if PLACEHOLDER_EXACT.contains(&lower.as_str())
        || lower.starts_with("your_")
        || lower.starts_with("example_")
        || lower.starts_with("dummy_")
        || lower.starts_with("123456789")
        || lower.ends_with("...")
        || lower.ends_with("..")
        || is_textbook_dummy_or_ko_placeholder(&lower)
    {
        return true;
    }
    let mut chars = lower.chars();
    if let Some(first) = chars.next()
        && chars.all(|c| c == first)
    {
        return true;
    }
    if val
        .chars()
        .all(|c| c == '*' || c == 'x' || c == 'X' || c == '#')
    {
        return true;
    }
    KO_NON_SECRETS
        .iter()
        .any(|w| val == *w || val.starts_with(w))
}

const IGNORED_FILE_OR_DOMAIN_SUFFIXES: &[&str] = &[
    ".txt",
    ".md",
    ".pdf",
    ".xlsx",
    ".xls",
    ".docx",
    ".doc",
    ".pptx",
    ".ppt",
    ".hwp",
    ".hwpx",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".webp",
    ".zip",
    ".7z",
    ".rar",
    ".exe",
    ".dll",
    ".rs",
    ".py",
    ".js",
    ".ts",
    ".tsx",
    ".jsx",
    ".json",
    ".yml",
    ".yaml",
    ".xml",
    ".html",
    ".css",
    ".log",
    ".csv",
    ".tsv",
    ".toml",
    ".lock",
    ".def",
    ".sh",
    ".bat",
    ".ps1",
    ".cmd",
    ".cfg",
    ".conf",
    ".ini",
    ".env",
    ".sum",
    ".map",
    ".so",
    ".dylib",
    ".whl",
    ".gz",
    ".tar",
    ".dmg",
    ".msi",
    ".bak",
    ".old",
    ".tmp",
    ".com",
    ".net",
    ".org",
    ".kr",
    ".io",
    ".dev",
    ".ai",
    ".local",
    ".internal",
];

pub(crate) fn has_ignored_filename_or_domain_suffix(lower: &str) -> bool {
    if lower.bytes().any(|b| {
        !(b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b'\\' | b'@'))
    }) {
        return false;
    }
    IGNORED_FILE_OR_DOMAIN_SUFFIXES
        .iter()
        .any(|ext| lower.ends_with(ext))
}

pub(crate) fn current_utc_year() -> u16 {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let mut days = secs / 86_400;
    let mut year: u16 = 1970;
    loop {
        let leap = year.is_multiple_of(4)
            && (!year.is_multiple_of(100) || year.is_multiple_of(400));
        let year_days = if leap { 366 } else { 365 };
        if days < year_days {
            break;
        }
        days -= year_days;
        year = year.saturating_add(1);
    }
    year.max(2026)
}

pub(crate) fn is_eligible_for_reuse_fingerprint(raw: &str) -> bool {
    let s = raw.trim();
    let len = s.len();
    if !(8..=512).contains(&len) || s.bytes().any(|b| b.is_ascii_whitespace()) {
        return false;
    }
    if is_placeholder(s) || is_sequential_string(s) || is_templated_secret(s) {
        return false;
    }
    let (mut has_lower, mut has_upper, mut has_digit, mut has_other) = (false, false, false, false);
    for b in s.bytes() {
        if b.is_ascii_lowercase() {
            has_lower = true;
        } else if b.is_ascii_uppercase() {
            has_upper = true;
        } else if b.is_ascii_digit() {
            has_digit = true;
        } else {
            has_other = true;
        }
    }
    let classes =
        u8::from(has_lower) + u8::from(has_upper) + u8::from(has_digit) + u8::from(has_other);
    classes >= 2 || len >= 16
}

pub(crate) fn path_ext_lower(path: &Path) -> String {
    with_file_ext_lower(path, str::to_owned)
}

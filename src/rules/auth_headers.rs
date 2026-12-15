use zeroize::Zeroizing;

use crate::ast_filter::AstContextMap;
use crate::context_filter::AstContext;
use crate::filters::{has_gitleaks_stopword, is_sequential_string, is_templated_secret};
use crate::model::{FindingCategory, Severity};

use super::jwt::{JwtValidity, classify_jwt};
use super::line_match::{LineMatchCtx, classify_ast_context};
use super::log_uri_filter::is_local_or_example_host;
use super::validators::{
    has_mixed_secret_classes, has_three_alnum_classes, is_hard_db_placeholder, is_non_secret_value,
    is_placeholder, overlaps_any, sanitize_paired_id, shannon_entropy, trim_match_with_offsets,
};
use super::{LineHit, RuleEngine};
use crate::context_filter::is_natural_language_identifier;

/// Decodes a standard Base64 HTTP `Basic` or container-registry `auth` credential (`user:pass`)
/// strictly in memory using `Zeroizing` buffers and rejects placeholder or trivial pairs.
pub(crate) fn decode_basic_auth_pair(b64: &str) -> Option<(String, Zeroizing<String>)> {
    let trimmed = b64.trim();
    if trimmed.len() < 8 || trimmed.len() > 512 || trimmed.len() % 4 == 1 {
        return None;
    }
    let decoded_bytes = decode_base64_zeroizing(trimmed)?;
    let decoded_str = std::str::from_utf8(&decoded_bytes).ok()?;
    let (raw_user, raw_pass) = decoded_str.split_once(':')?;
    let user = raw_user.trim();
    let pass = raw_pass.trim();
    if user.is_empty()
        || user.len() > 64
        || pass.chars().count() < 4
        || user.chars().any(char::is_control)
        || pass.chars().any(char::is_control)
    {
        return None;
    }
    if user.eq_ignore_ascii_case(pass)
        || is_placeholder(pass)
        || is_hard_db_placeholder(pass)
        || is_templated_secret(pass)
        || has_gitleaks_stopword(pass)
        || is_sequential_string(pass)
        || is_non_secret_value(pass, true)
    {
        return None;
    }
    if is_trivial_basic_pair(user, pass) {
        return None;
    }
    Some((user.to_string(), Zeroizing::new(pass.to_string())))
}

fn is_trivial_basic_pair(user: &str, pass: &str) -> bool {
    let ul = user.to_ascii_lowercase();
    let pl = pass.to_ascii_lowercase();
    let u_trivial = matches!(
        ul.as_str(),
        "admin" | "user" | "test" | "root" | "demo" | "guest" | "username"
    );
    let p_trivial = matches!(
        pl.as_str(),
        "admin" | "pass" | "password" | "test" | "1234" | "root" | "demo" | "guest" | "secret"
    );
    u_trivial && p_trivial
}

fn decode_base64_zeroizing(input: &str) -> Option<Zeroizing<Vec<u8>>> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    }
    let bytes = input.as_bytes();
    let pad = bytes.iter().rev().take_while(|&&b| b == b'=').count();
    if pad > 2 || bytes.iter().take(bytes.len() - pad).any(|&b| b == b'=') {
        return None;
    }
    let mut out = Zeroizing::new(Vec::with_capacity((bytes.len() * 3) / 4));
    let mut acc: u32 = 0;
    let mut bits: u8 = 0;
    for &b in &bytes[..bytes.len() - pad] {
        let v = val(b)?;
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

pub(crate) fn match_auth_headers_and_cli(
    engine: &RuleEngine,
    ctx: &LineMatchCtx<'_, '_>,
    ast_cache: &mut Option<Option<AstContextMap>>,
    base_cat: FindingCategory,
    hits: &mut Vec<LineHit>,
) {
    match_bearer_header(engine, ctx, ast_cache, base_cat, hits);
    match_basic_header(engine, ctx, ast_cache, base_cat, hits);
    if is_cli_flag_surface(ctx) {
        match_cli_password_flags(engine, ctx, base_cat, hits);
    }
}

fn is_cli_flag_surface(ctx: &LineMatchCtx<'_, '_>) -> bool {
    ctx.flags.is_shell_history
        || matches!(
            ctx.ext,
            "sh" | "bash" | "zsh" | "ps1" | "bat" | "cmd" | "txt" | "md" | "http" | "rest"
        )
}

fn match_bearer_header(
    engine: &RuleEngine,
    ctx: &LineMatchCtx<'_, '_>,
    ast_cache: &mut Option<Option<AstContextMap>>,
    base_cat: FindingCategory,
    hits: &mut Vec<LineHit>,
) {
    for cap in engine.auth_bearer.captures_iter(ctx.line) {
        let Some(m) = cap.get(1) else { continue };
        let (val, val_start, val_end) = trim_match_with_offsets(ctx.line, m.start(), m.end());
        if val.chars().count() < 16 || overlaps_any(hits, val_start, val_end) {
            continue;
        }
        let jwt_v = classify_jwt(val, ctx.flags.now_secs);
        if jwt_v == JwtValidity::InactiveOrNonAuth
            || (ctx.flags.is_diagnostic_log && jwt_v == JwtValidity::ActiveShortLived)
        {
            continue;
        }
        if is_placeholder(val)
            || is_templated_secret(val)
            || is_sequential_string(val)
            || has_gitleaks_stopword(val)
            || is_natural_language_identifier(val)
            || is_non_secret_value(val, false)
        {
            continue;
        }
        if shannon_entropy(val) < 3.2 || (val.len() < 20 && !has_three_alnum_classes(val)) {
            continue;
        }
        let ast_ctx = classify_ast_context(
            ctx.ext,
            ctx.section_label,
            ctx.full_text,
            (ctx.line_byte_offset, val_start, val_end),
            ctx.include_test_files,
            ast_cache,
        );
        if matches!(ast_ctx, AstContext::Comment | AstContext::NonLiteralCode)
            || (!ctx.include_test_files && ast_ctx == AstContext::TestScope)
        {
            continue;
        }
        hits.push(LineHit {
            severity: Severity::High,
            category: base_cat,
            rule_id: "secret.http_bearer_token".to_string(),
            rule_name: "HTTP Authorization Bearer 토큰".to_string(),
            location_kind: "헤더",
            remediation_hint:
                "노출된 Bearer 액세스 토큰·API 키를 폐기(Revoke)하고 파일·설정에서 제거하세요."
                    .to_string(),
            val_start,
            val_end,
            paired_id: None,
        });
    }
}

fn match_basic_header(
    engine: &RuleEngine,
    ctx: &LineMatchCtx<'_, '_>,
    ast_cache: &mut Option<Option<AstContextMap>>,
    base_cat: FindingCategory,
    hits: &mut Vec<LineHit>,
) {
    for cap in engine.auth_basic.captures_iter(ctx.line) {
        let Some(m) = cap.get(1) else { continue };
        let (val, val_start, val_end) = trim_match_with_offsets(ctx.line, m.start(), m.end());
        if overlaps_any(hits, val_start, val_end) {
            continue;
        }
        let Some((user, _pass)) = decode_basic_auth_pair(val) else {
            continue;
        };
        let ast_ctx = classify_ast_context(
            ctx.ext,
            ctx.section_label,
            ctx.full_text,
            (ctx.line_byte_offset, val_start, val_end),
            ctx.include_test_files,
            ast_cache,
        );
        if matches!(ast_ctx, AstContext::Comment | AstContext::NonLiteralCode)
            || (!ctx.include_test_files && ast_ctx == AstContext::TestScope)
        {
            continue;
        }
        hits.push(LineHit {
            severity: Severity::Critical,
            category: base_cat,
            rule_id: "secret.http_basic_auth_header".to_string(),
            rule_name: "HTTP Basic 인증 헤더 (Base64 계정·비밀번호)".to_string(),
            location_kind: "헤더",
            remediation_hint:
                "Base64로 인코딩된 HTTP Basic 인증 정보입니다. 해당 계정 비밀번호를 즉시 변경한 뒤 헤더 기록을 삭제하세요."
                    .to_string(),
            val_start,
            val_end,
            paired_id: sanitize_paired_id(&user),
        });
    }
}

fn line_targets_only_local_host(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    let has_local =
        lower.contains("localhost") || lower.contains("127.0.0.1") || lower.contains("example.com");
    if !has_local {
        return false;
    }
    !lower.split_whitespace().any(|tok| {
        tok.contains("://")
            && tok
                .split("://")
                .nth(1)
                .map(|r| r.split(['/', '?', '#']).next().unwrap_or(""))
                .is_some_and(|h| !is_local_or_example_host(h))
    })
}

fn match_cli_password_flags(
    engine: &RuleEngine,
    ctx: &LineMatchCtx<'_, '_>,
    base_cat: FindingCategory,
    hits: &mut Vec<LineHit>,
) {
    let cat = if ctx.flags.is_shell_history {
        FindingCategory::ShellHistory
    } else {
        base_cat
    };
    let local_only = line_targets_only_local_host(ctx.line);
    for cap in engine.cli_curl_user.captures_iter(ctx.line) {
        let (Some(u), Some(p)) = (cap.get(1), cap.get(2)) else {
            continue;
        };
        let user = u.as_str();
        let (pw, pw_start, pw_end) = trim_match_with_offsets(ctx.line, p.start(), p.end());
        if overlaps_any(hits, pw_start, pw_end)
            || user.eq_ignore_ascii_case(pw)
            || is_placeholder(pw)
            || is_hard_db_placeholder(pw)
            || is_templated_secret(pw)
            || has_gitleaks_stopword(pw)
            || is_sequential_string(pw)
            || is_non_secret_value(pw, true)
            || is_trivial_basic_pair(user, pw)
        {
            continue;
        }
        if local_only && (shannon_entropy(pw) < 3.0 || !has_mixed_secret_classes(pw)) {
            continue;
        }
        hits.push(LineHit {
            severity: Severity::Critical,
            category: cat,
            rule_id: "secret.cli_credential_flag".to_string(),
            rule_name: "CLI 명령행 인증 계정·비밀번호 인자 (curl -u)".to_string(),
            location_kind: "명령어",
            remediation_hint:
                "명령 이력·스크립트에 평문 계정·비밀번호가 남아 있습니다. 비밀번호 변경 후 셸 히스토리·스크립트를 정리하세요."
                    .to_string(),
            val_start: pw_start,
            val_end: pw_end,
            paired_id: sanitize_paired_id(user),
        });
    }
    for cap in engine.cli_pass_flag.captures_iter(ctx.line) {
        let Some(p) = cap.get(1) else { continue };
        let (pw, pw_start, pw_end) = trim_match_with_offsets(ctx.line, p.start(), p.end());
        if overlaps_any(hits, pw_start, pw_end)
            || pw.starts_with("port=")
            || pw.starts_with("protocol=")
            || is_placeholder(pw)
            || is_hard_db_placeholder(pw)
            || is_templated_secret(pw)
            || has_gitleaks_stopword(pw)
            || is_sequential_string(pw)
            || is_non_secret_value(pw, true)
            || (pw.chars().count() < 6 && !has_mixed_secret_classes(pw))
        {
            continue;
        }
        hits.push(LineHit {
            severity: Severity::High,
            category: cat,
            rule_id: "secret.cli_credential_flag".to_string(),
            rule_name: "CLI 명령행 비밀번호 인자 (sshpass/docker/mysql)".to_string(),
            location_kind: "명령어",
            remediation_hint:
                "명령행 인자로 전달된 평문 비밀번호입니다. 비밀번호를 변경하고 셸 히스토리·스크립트에서 제거하세요."
                    .to_string(),
            val_start: pw_start,
            val_end: pw_end,
            paired_id: None,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::decode_basic_auth_pair;

    #[test]
    fn decodes_valid_basic_auth_and_rejects_placeholders() {
        // admin:S3rv!ce#2026 -> YWRtaW46UzNydiFjZSMyMDI2
        let (u, p) = decode_basic_auth_pair("YWRtaW46UzNydiFjZSMyMDI2").expect("valid pair");
        assert_eq!(u, "admin");
        assert_eq!(p.as_str(), "S3rv!ce#2026");

        // user:pass -> dXNlcjpwYXNz (trivial pair rejected)
        assert!(decode_basic_auth_pair("dXNlcjpwYXNz").is_none());
        // admin:admin -> YWRtaW46YWRtaW4= (same user/pass rejected)
        assert!(decode_basic_auth_pair("YWRtaW46YWRtaW4=").is_none());
        // invalid base64
        assert!(decode_basic_auth_pair("not!base64!").is_none());
    }
}

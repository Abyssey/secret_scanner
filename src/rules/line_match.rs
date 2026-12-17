use std::path::Path;

use crate::ast_filter::AstContextMap;
use crate::context_filter::AstContext;
use crate::filters::{
    has_gitleaks_stopword, is_local_dummy_db_uri, is_sequential_string, is_templated_secret,
};
use crate::model::{FindingCategory, RawFinding, Severity};
use crate::security::mask_context_line_with_spans;

use super::auth_headers::match_auth_headers_and_cli;
use super::filename::is_source_code_ext;
use super::generic_assign::{match_generic_en, match_generic_ko};
use super::jwt::{JwtValidity, classify_jwt};
use super::log_uri_filter::{is_ai_cli_auth_file, is_local_or_example_host};
use super::validators::{
    format_location, is_hard_db_placeholder, is_placeholder, overlaps_any, sanitize_paired_id,
    shannon_entropy, trim_match_with_offsets,
};
use super::vendor::{VendorMatchCtx, is_valid_github_token_crc32, match_vendor_rules};
use super::{
    AI_CLI_SESSION_REMEDIATION, AI_CLI_SESSION_RULE_ID, AI_CLI_SESSION_RULE_NAME, B_AUTH_HEADER,
    B_AWS_ACCESS, B_AWS_SECRET, B_AZURE_KEY, B_DISCORD, B_EN, B_FILEZILLA, B_GITHUB_CLASSIC, B_JWT,
    B_KO, B_NPM_AUTH, B_PACK, B_PRIVATE_KEY, B_REMOTE_PASS, B_STRUCT_ANY, B_URI, B_VENDOR_ANY,
    B_WIREGUARD, LineHit, RuleEngine, ScanLineFlags,
};

pub(crate) struct LineMatchCtx<'a, 't> {
    pub(crate) path: &'a Path,
    pub(crate) line: &'t str,
    pub(crate) line_no: usize,
    pub(crate) full_text: &'t str,
    pub(crate) line_byte_offset: usize,
    pub(crate) host_line_bounds: (usize, usize),
    pub(crate) include_test_files: bool,
    pub(crate) section_label: Option<&'a str>,
    pub(crate) flags: ScanLineFlags,
    pub(crate) ext: &'a str,
    pub(crate) file_name_lower: &'a str,
    pub(crate) mask: u64,
    pub(crate) pack_mask: u64,
    pub(crate) orig_line_idx: usize,
}

pub(crate) struct LineMatchOut<'a, 't> {
    pub(crate) out: &'a mut Vec<RawFinding>,
    pub(crate) stage2_vals_on_line: &'a mut Vec<&'t str>,
    pub(crate) stage2_pw_targets: &'a mut Vec<(usize, usize, usize, usize, &'t str)>,
}

pub(crate) fn classify_ast_context(
    ext: &str,
    section_label: Option<&str>,
    text: &str,
    span: (usize, usize, usize),
    include_test_files: bool,
    ast_cache: &mut Option<Option<AstContextMap>>,
) -> AstContext {
    let (line_byte_offset, val_start, val_end) = span;
    if section_label.is_some() || !is_source_code_ext(ext) || !AstContextMap::supports_ext(ext) {
        return if is_source_code_ext(ext) {
            AstContext::Assignment
        } else {
            AstContext::PlainText
        };
    }
    let parsed = ast_cache.get_or_insert_with(|| AstContextMap::parse_if_supported(ext, text));
    match parsed {
        Some(map) => map.classify_span(
            text,
            line_byte_offset.saturating_add(val_start),
            line_byte_offset.saturating_add(val_end),
            include_test_files,
        ),
        None => AstContext::Assignment,
    }
}

pub(crate) fn match_high_confidence_line<'t>(
    engine: &RuleEngine,
    ctx: &LineMatchCtx<'_, 't>,
    ast_cache: &mut Option<Option<AstContextMap>>,
    state_out: &mut LineMatchOut<'_, 't>,
) {
    let base_cat = if ctx.flags.is_shell_history {
        FindingCategory::ShellHistory
    } else if ctx.flags.is_remote_tool {
        FindingCategory::RemoteDbTool
    } else {
        FindingCategory::SecretPattern
    };
    let mut hits: Vec<LineHit> = Vec::new();
    let mut pw_hit_indices: Vec<usize> = Vec::new();

    match_aws_rules(engine, ctx.line, ctx.mask, base_cat, &mut hits);
    match_github_and_npm(engine, ctx.line, ctx.mask, base_cat, &mut hits);
    if (ctx.mask & B_VENDOR_ANY) != 0 {
        let vctx = VendorMatchCtx {
            path: ctx.path,
            line: ctx.line,
            full_text: ctx.full_text,
            host_line_bounds: ctx.host_line_bounds,
            mask: ctx.mask,
            base_cat,
        };
        match_vendor_rules(&engine.vendor_rules, &vctx, &mut hits);
    }
    if (ctx.mask & B_STRUCT_ANY) != 0 {
        match_structural_rules(engine, ctx, ast_cache, base_cat, &mut hits);
    }
    if (ctx.mask & B_PACK) != 0 && !engine.pack.rules.is_empty() {
        match_pack_rules(engine, ctx, ast_cache, &mut hits);
    }
    if (ctx.mask & B_EN) != 0 && ctx.line.contains([':', '=']) {
        match_generic_en(engine, ctx, ast_cache, &mut hits, &mut pw_hit_indices);
    }
    if (ctx.mask & B_KO) != 0 {
        match_generic_ko(engine, ctx, &mut hits, &mut pw_hit_indices);
    }
    if !hits.is_empty() {
        emit_line_hits(engine, ctx, hits, &pw_hit_indices, state_out);
    }
}

fn is_valid_aws_access_key_span(bytes: &[u8], start: usize, end: usize, val: &str) -> bool {
    if start > 0 {
        let prev = bytes[start - 1];
        if prev == b'+'
            || matches!(prev, b'-' | b'_' | b'.')
            || (prev == b'/' && !(start >= 2 && bytes[start - 2] == b'/'))
        {
            return false;
        }
    }
    if let Some(&next) = bytes.get(end) {
        if matches!(next, b'+' | b'/' | b'=' | b'-' | b'_') {
            return false;
        }
        if next == b'.' && bytes.get(end + 1).is_some_and(u8::is_ascii_alphanumeric) {
            return false;
        }
    }
    let suffix = val.as_bytes().get(4..).unwrap_or(&[]);
    if suffix.len() < 16 {
        return false;
    }
    let mut seen = [false; 36];
    let mut distinct = 0usize;
    let mut all_asc = true;
    for (idx, &b) in suffix.iter().enumerate() {
        let slot = match b {
            b'0'..=b'9' => (b - b'0') as usize,
            b'A'..=b'Z' => (b - b'A' + 10) as usize,
            _ => return false,
        };
        if !seen[slot] {
            seen[slot] = true;
            distinct += 1;
        }
        if idx > 0 && b != suffix[idx - 1].wrapping_add(1) {
            all_asc = false;
        }
    }
    distinct >= 4 && !all_asc
}

fn match_aws_rules(
    engine: &RuleEngine,
    line: &str,
    mask: u64,
    base_cat: FindingCategory,
    hits: &mut Vec<LineHit>,
) {
    if (mask & B_AWS_ACCESS) != 0 && (line.contains("AKIA") || line.contains("ASIA")) {
        let line_bytes = line.as_bytes();
        for m in engine.aws_access_key.find_iter(line) {
            let val = m.as_str();
            if val != "AKIAIOSFODNN7EXAMPLE"
                && val != "AKIAI44QH8DHBEXAMPLE"
                && is_valid_aws_access_key_span(line_bytes, m.start(), m.end(), val)
                && !has_gitleaks_stopword(val)
                && !overlaps_any(hits, m.start(), m.end())
            {
                hits.push(LineHit {
                    severity: Severity::Critical,
                    category: base_cat,
                    rule_id: "secret.aws_access_key".to_string(),
                    rule_name: "AWS Access Key ID".to_string(),
                    location_kind: "텍스트",
                    remediation_hint:
                        "AWS IAM에서 해당 Access Key를 즉시 비활성화/폐기하고 신규 발급하세요."
                            .to_string(),
                    val_start: m.start(),
                    val_end: m.end(),
                    paired_id: None,
                });
            }
        }
    }
    if (mask & B_AWS_SECRET) != 0 {
        for cap in engine.aws_secret_key.captures_iter(line) {
            let Some(m) = cap.get(1) else { continue };
            let s = m.as_str();
            if !overlaps_any(hits, m.start(), m.end())
                && !is_placeholder(s)
                && !has_gitleaks_stopword(s)
                && !is_templated_secret(s)
                && !is_sequential_string(s)
                && shannon_entropy(s) >= 3.0
            {
                hits.push(LineHit {
                    severity: Severity::Critical,
                    category: base_cat,
                    rule_id: "secret.aws_secret_key".to_string(),
                    rule_name: "AWS Secret Access Key".to_string(),
                    location_kind: "텍스트",
                    remediation_hint:
                        "AWS IAM Secret Access Key를 즉시 폐기하고 파일에서 제거하세요."
                            .to_string(),
                    val_start: m.start(),
                    val_end: m.end(),
                    paired_id: None,
                });
            }
        }
    }
}

fn match_github_and_npm(
    engine: &RuleEngine,
    line: &str,
    mask: u64,
    base_cat: FindingCategory,
    hits: &mut Vec<LineHit>,
) {
    if (mask & B_GITHUB_CLASSIC) != 0 {
        for m in engine.github_classic.find_iter(line) {
            if is_valid_github_token_crc32(m.as_str()) && !overlaps_any(hits, m.start(), m.end()) {
                hits.push(LineHit {
                    severity: Severity::Critical,
                    category: base_cat,
                    rule_id: "secret.github_token".to_string(),
                    rule_name: "GitHub Access Token (CRC32 검증됨)".to_string(),
                    location_kind: "텍스트",
                    remediation_hint:
                        "GitHub Developer Settings에서 해당 토큰을 즉시 Revoke하고 재발급하세요."
                            .to_string(),
                    val_start: m.start(),
                    val_end: m.end(),
                    paired_id: None,
                });
            }
        }
    }
    if (mask & B_NPM_AUTH) != 0 {
        for cap in engine.npm_auth_token.captures_iter(line) {
            if let Some(m) = cap.get(1)
                && !overlaps_any(hits, m.start(), m.end())
                && !is_placeholder(m.as_str())
                && !is_templated_secret(m.as_str())
            {
                hits.push(LineHit {
                    severity: Severity::Critical,
                    category: FindingCategory::CredentialFile,
                    rule_id: "secret.npm_auth_token".to_string(),
                    rule_name: "NPM 레지스트리 인증 토큰 (.npmrc)".to_string(),
                    location_kind: "설정",
                    remediation_hint:
                        "npm 계정에서 해당 Access Token을 즉시 폐기하고 .npmrc의 평문 토큰을 제거하세요."
                            .to_string(),
                    val_start: m.start(),
                    val_end: m.end(),
                    paired_id: None,
                });
            }
        }
    }
}

fn match_structural_rules(
    engine: &RuleEngine,
    ctx: &LineMatchCtx<'_, '_>,
    ast_cache: &mut Option<Option<AstContextMap>>,
    base_cat: FindingCategory,
    hits: &mut Vec<LineHit>,
) {
    match_discord_and_keys(engine, ctx.line, ctx.mask, base_cat, hits);
    match_azure_and_remote_tools(engine, ctx, base_cat, hits);
    if (ctx.mask & B_URI) != 0 && ctx.line.contains('@') {
        match_credential_uris(engine, ctx.line, base_cat, hits);
    }
    if (ctx.mask & B_JWT) != 0 {
        match_jwt_hits(engine, ctx, base_cat, hits);
    }
    if (ctx.mask & B_AUTH_HEADER) != 0 {
        match_auth_headers_and_cli(engine, ctx, ast_cache, base_cat, hits);
    }
}

fn match_discord_and_keys(
    engine: &RuleEngine,
    line: &str,
    mask: u64,
    base_cat: FindingCategory,
    hits: &mut Vec<LineHit>,
) {
    if (mask & B_DISCORD) != 0 {
        for cap in engine.discord_webhook.captures_iter(line) {
            if let Some(m) = cap.get(1)
                && !overlaps_any(hits, m.start(), m.end())
                && !is_placeholder(m.as_str())
            {
                hits.push(LineHit {
                    severity: Severity::High,
                    category: base_cat,
                    rule_id: "secret.discord_webhook".to_string(),
                    rule_name: "Discord Webhook 시크릿 URL".to_string(),
                    location_kind: "텍스트",
                    remediation_hint:
                        "노출된 웹훅 URL을 재생성하거나 폐기하고 파일에서 제거하세요.".to_string(),
                    val_start: m.start(),
                    val_end: m.end(),
                    paired_id: None,
                });
            }
        }
    }
    if (mask & B_WIREGUARD) != 0
        && let Some(cap) = engine.wireguard_private_key.captures(line)
        && let Some(m) = cap.get(1)
        && !overlaps_any(hits, m.start(), m.end())
    {
        hits.push(LineHit {
            severity: Severity::Critical,
            category: FindingCategory::PrivateKeyCert,
            rule_id: "secret.wireguard_private_key".to_string(),
            rule_name: "WireGuard VPN 개인키".to_string(),
            location_kind: "설정",
            remediation_hint: "노출된 WireGuard 개인키를 폐기하고 새 키 쌍으로 재발급하세요."
                .to_string(),
            val_start: m.start(),
            val_end: m.end(),
            paired_id: None,
        });
    }
    if (mask & B_PRIVATE_KEY) != 0
        && !line.contains(r"PRIVATE KEY-----\n")
        && let Some(m) = engine
            .private_key_header
            .find(line)
            .or_else(|| engine.putty_header.find(line))
        && !overlaps_any(hits, m.start(), m.end())
    {
        hits.push(LineHit {
            severity: Severity::Critical,
            category: FindingCategory::PrivateKeyCert,
            rule_id: "secret.private_key_block".to_string(),
            rule_name: "개인키 블록 (PEM/PuTTY)".to_string(),
            location_kind: "텍스트",
            remediation_hint: "해당 개인키를 교체하고 평문으로 노출된 키 파일을 정리하세요."
                .to_string(),
            val_start: m.start(),
            val_end: m.end(),
            paired_id: None,
        });
    }
}

fn match_azure_and_remote_tools(
    engine: &RuleEngine,
    ctx: &LineMatchCtx<'_, '_>,
    base_cat: FindingCategory,
    hits: &mut Vec<LineHit>,
) {
    if (ctx.mask & B_AZURE_KEY) != 0 {
        for cap in engine.azure_account_key.captures_iter(ctx.line) {
            let Some(m) = cap.get(1) else { continue };
            let s = m.as_str();
            if !overlaps_any(hits, m.start(), m.end())
                && !is_placeholder(s)
                && !has_gitleaks_stopword(s)
                && !is_templated_secret(s)
                && !is_sequential_string(s)
                && shannon_entropy(s) >= 3.0
            {
                hits.push(LineHit {
                    severity: Severity::Critical,
                    category: base_cat,
                    rule_id: "secret.azure_account_key".to_string(),
                    rule_name: "Azure Storage AccountKey".to_string(),
                    location_kind: "텍스트",
                    remediation_hint:
                        "Azure Portal에서 스토리지 액세스 키를 재발급(Rotate)하고 파일에서 삭제하세요."
                            .to_string(),
                    val_start: m.start(),
                    val_end: m.end(),
                    paired_id: None,
                });
            }
        }
    }
    if (ctx.mask & B_FILEZILLA) != 0 {
        for cap in engine.filezilla_pass.captures_iter(ctx.line) {
            if let Some(m) = cap.get(1)
                && !overlaps_any(hits, m.start(), m.end())
            {
                hits.push(LineHit {
                    severity: Severity::Critical,
                    category: FindingCategory::RemoteDbTool,
                    rule_id: "tool.filezilla_pass".to_string(),
                    rule_name: "FileZilla 저장 비밀번호".to_string(),
                    location_kind: "XML",
                    remediation_hint:
                        "FileZilla 사이트 관리자 저장 비밀번호를 제거하고 원격 FTP/SFTP 계정을 변경하세요."
                            .to_string(),
                    val_start: m.start(),
                    val_end: m.end(),
                    paired_id: None,
                });
            }
        }
    }
    if (ctx.mask & B_REMOTE_PASS) != 0
        && (ctx.flags.is_remote_tool || ctx.ext == "ini")
        && let Some(cap) = engine
            .winscp_pass
            .captures(ctx.line)
            .or_else(|| engine.xshell_pass.captures(ctx.line))
        && let Some(m) = cap.get(1)
        && !overlaps_any(hits, m.start(), m.end())
        && !is_placeholder(m.as_str())
    {
        hits.push(LineHit {
            severity: Severity::Critical,
            category: FindingCategory::RemoteDbTool,
            rule_id: "tool.remote_saved_password".to_string(),
            rule_name: "원격 접속 툴 저장 비밀번호".to_string(),
            location_kind: "설정",
            remediation_hint:
                "Xshell/WinSCP 세션에 저장된 비밀번호를 지우고 원격 서버 계정 비밀번호를 변경하세요."
                    .to_string(),
            val_start: m.start(),
            val_end: m.end(),
            paired_id: None,
        });
    }
}

fn match_credential_uris(
    engine: &RuleEngine,
    line: &str,
    base_cat: FindingCategory,
    hits: &mut Vec<LineHit>,
) {
    for cap in engine.db_uri.captures_iter(line) {
        let (Some(u), Some(m), Some(h)) = (cap.get(1), cap.get(2), cap.get(3)) else {
            continue;
        };
        let user = u.as_str();
        let (pw, pw_start, pw_end) = trim_match_with_offsets(line, m.start(), m.end());
        let host = h.as_str();
        let is_local = is_local_dummy_db_uri(user, pw, host);
        let reject_pw = if !is_local_or_example_host(host) {
            is_hard_db_placeholder(pw)
        } else {
            is_placeholder(pw) || is_sequential_string(pw)
        };
        if !overlaps_any(hits, pw_start, pw_end)
            && !reject_pw
            && !is_templated_secret(pw)
            && !has_gitleaks_stopword(pw)
            && !is_local
        {
            hits.push(LineHit {
                severity: Severity::Critical,
                category: base_cat,
                rule_id: "secret.db_connection_uri".to_string(),
                rule_name: "DB/서비스 접속 문자열 내 비밀번호".to_string(),
                location_kind: "텍스트",
                remediation_hint:
                    "연결 문자열에 포함된 계정 비밀번호를 즉시 변경하고 설정 파일을 정리하세요."
                        .to_string(),
                val_start: pw_start,
                val_end: pw_end,
                paired_id: (!user.is_empty())
                    .then(|| sanitize_paired_id(user))
                    .flatten(),
            });
        }
    }
    for cap in engine.http_basic_auth_url.captures_iter(line) {
        let (Some(u), Some(m), Some(host_m)) = (cap.get(1), cap.get(2), cap.get(3)) else {
            continue;
        };
        let user = u.as_str();
        let (pw, pw_start, pw_end) = trim_match_with_offsets(line, m.start(), m.end());
        if !overlaps_any(hits, pw_start, pw_end)
            && !is_local_or_example_host(host_m.as_str())
            && !is_placeholder(pw)
            && !is_templated_secret(pw)
            && !has_gitleaks_stopword(pw)
            && !is_sequential_string(pw)
        {
            hits.push(LineHit {
                severity: Severity::Critical,
                category: base_cat,
                rule_id: "secret.http_basic_auth_url".to_string(),
                rule_name: "Git/HTTP URL 내 포함된 토큰·비밀번호".to_string(),
                location_kind: "URL",
                remediation_hint:
                    ".git/config 또는 스크립트 URL에 박힌 토큰·비밀번호를 폐기하고 Credential Manager 방식으로 전환하세요."
                        .to_string(),
                val_start: pw_start,
                val_end: pw_end,
                paired_id: (!user.is_empty()).then(|| sanitize_paired_id(user)).flatten(),
            });
        }
    }
}

fn match_jwt_hits(
    engine: &RuleEngine,
    ctx: &LineMatchCtx<'_, '_>,
    base_cat: FindingCategory,
    hits: &mut Vec<LineHit>,
) {
    let diag_log_non_ai = ctx.flags.is_diagnostic_log && !is_ai_cli_auth_file(ctx.path);
    for m in engine.jwt_token.find_iter(ctx.line) {
        let starts_after_dot = m.start() > 0 && ctx.line.as_bytes()[m.start() - 1] == b'.';
        let jwt_v = classify_jwt(m.as_str(), ctx.flags.now_secs);
        let accept_jwt = if diag_log_non_ai {
            jwt_v == JwtValidity::ActiveLongLivedOrPermanent
        } else {
            matches!(
                jwt_v,
                JwtValidity::ActiveShortLived | JwtValidity::ActiveLongLivedOrPermanent
            )
        };
        if starts_after_dot || overlaps_any(hits, m.start(), m.end()) || !accept_jwt {
            continue;
        }
        if is_ai_cli_auth_file(ctx.path) {
            hits.push(LineHit {
                severity: Severity::High,
                category: FindingCategory::CredentialFile,
                rule_id: AI_CLI_SESSION_RULE_ID.to_string(),
                rule_name: AI_CLI_SESSION_RULE_NAME.to_string(),
                location_kind: "인증 파일",
                remediation_hint: AI_CLI_SESSION_REMEDIATION.to_string(),
                val_start: m.start(),
                val_end: m.end(),
                paired_id: None,
            });
        } else {
            hits.push(LineHit {
                severity: Severity::High,
                category: base_cat,
                rule_id: "secret.jwt_token".to_string(),
                rule_name: "JWT 인증 토큰".to_string(),
                location_kind: "텍스트",
                remediation_hint:
                    "장기 유효 JWT 토큰이거나 서명키 노출 우려가 있다면 세션을 만료하고 파일에서 제거하세요."
                        .to_string(),
                val_start: m.start(),
                val_end: m.end(),
                paired_id: None,
            });
        }
    }
}

fn match_pack_rules(
    engine: &RuleEngine,
    ctx: &LineMatchCtx<'_, '_>,
    ast_cache: &mut Option<Option<AstContextMap>>,
    hits: &mut Vec<LineHit>,
) {
    let many_pack_rules = engine.pack.rules.len() > 64;
    for (rule_idx, rule) in engine.pack.rules.iter().enumerate() {
        if !many_pack_rules
            && !rule.keywords.is_empty()
            && (ctx.pack_mask & (1u64 << rule_idx)) == 0
        {
            continue;
        }
        for cap in rule.regex.captures_iter(ctx.line) {
            let Some(m) = cap.get(rule.group).or_else(|| cap.get(0)) else {
                continue;
            };
            let (val, val_start, val_end) = trim_match_with_offsets(ctx.line, m.start(), m.end());
            if val.is_empty()
                || overlaps_any(hits, val_start, val_end)
                || is_placeholder(val)
                || has_gitleaks_stopword(val)
                || is_templated_secret(val)
                || is_sequential_string(val)
            {
                continue;
            }
            if let Some(min_ent) = rule.require_entropy
                && (shannon_entropy(val) as f32) < min_ent
            {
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
            if (!ctx.include_test_files && ast_ctx == AstContext::TestScope)
                || (rule.require_entropy.is_some()
                    && matches!(ast_ctx, AstContext::Comment | AstContext::NonLiteralCode))
            {
                continue;
            }
            hits.push(LineHit {
                severity: rule.severity,
                category: if ctx.flags.is_shell_history {
                    FindingCategory::ShellHistory
                } else {
                    rule.category
                },
                rule_id: rule.id.clone(),
                rule_name: rule.name.clone(),
                location_kind: "텍스트",
                remediation_hint: rule.remediation.clone(),
                val_start,
                val_end,
                paired_id: None,
            });
        }
    }
}

fn emit_line_hits<'t>(
    engine: &RuleEngine,
    ctx: &LineMatchCtx<'_, 't>,
    hits: Vec<LineHit>,
    pw_hit_indices: &[usize],
    state_out: &mut LineMatchOut<'_, 't>,
) {
    let all_spans: Vec<(usize, usize)> = hits.iter().map(|h| (h.val_start, h.val_end)).collect();
    for (hit_idx, h) in hits.into_iter().enumerate() {
        let raw_val = &ctx.line[h.val_start..h.val_end];
        state_out.stage2_vals_on_line.push(raw_val);
        let track_pair = h.paired_id.is_none()
            && pw_hit_indices.contains(&hit_idx)
            && matches!(
                h.rule_id.as_str(),
                "secret.generic_en_password" | "secret.generic_ko_password"
            )
            && ctx.line_byte_offset <= ctx.full_text.len();
        let out_idx = state_out.out.len();
        let secret_fp = if h.rule_id == "secret.private_key_block" {
            None
        } else {
            engine.secret_fingerprint(raw_val)
        };
        state_out.out.push(RawFinding {
            severity: h.severity,
            category: h.category,
            rule_id: h.rule_id,
            rule_name: h.rule_name,
            location: format_location(ctx.section_label, Some(ctx.line_no), h.location_kind),
            masked_match: mask_context_line_with_spans(
                ctx.line,
                h.val_start,
                h.val_end,
                &all_spans,
            ),
            paired_id: h.paired_id,
            remediation_hint: h.remediation_hint,
            secret_fp,
        });
        if track_pair {
            state_out.stage2_pw_targets.push((
                out_idx,
                ctx.orig_line_idx,
                h.val_start,
                h.val_end,
                raw_val,
            ));
        }
    }
}

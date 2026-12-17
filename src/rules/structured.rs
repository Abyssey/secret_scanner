use std::path::Path;

use crate::ast_filter::AstContextMap;
use crate::context_filter::{
    AstContext, CandidateContext, KeySignal, SurfaceKind, is_likely_real_secret,
    is_natural_language_identifier,
};
use crate::filters::{
    has_gitleaks_stopword, is_indirect_reference, is_likely_id_string, is_sequential_string,
    is_templated_secret,
};
use crate::model::{FindingCategory, RawFinding, Severity};
use crate::security::mask_secret;
use crate::structured_config::{
    StructuredEntry, extract_structured_secret_entries, is_structured_config_ext,
};
use crate::text_util::{path_bytes_contains_ci, with_ascii_lower};

use super::auth_headers::decode_basic_auth_pair;
use super::filename::is_source_code_ext;
use super::jwt::{JwtValidity, classify_jwt};
use super::line_match::classify_ast_context;
use super::log_uri_filter::{find_real_pem_private_key, is_ephemeral_log_key};
use super::validators::{
    format_location, has_ignored_filename_or_domain_suffix, has_mixed_secret_classes,
    is_non_secret_en_key, is_non_secret_value, is_placeholder, sanitize_paired_id, shannon_entropy,
    split_line_strs, starts_with_ascii_ci, trim_trailing_punct,
};
use super::{
    AI_CLI_SESSION_REMEDIATION, AI_CLI_SESSION_RULE_ID, AI_CLI_SESSION_RULE_NAME, RuleEngine,
    ScanLineFlags, TextScanState,
};

const STRUCTURED_SECRET_EXACT: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "pw",
    "passphrase",
    "secret",
    "secretkey",
    "secret_key",
    "clientsecret",
    "client_secret",
    "appsecret",
    "app_secret",
    "jwtsecret",
    "jwt_secret",
    "apikey",
    "api_key",
    "accesskey",
    "access_key",
    "privatekey",
    "private_key",
    "masterkey",
    "master_key",
    "encryptionkey",
    "encryption_key",
    "signingkey",
    "signing_key",
    "authkey",
    "auth_key",
    "authtoken",
    "auth_token",
    "accesstoken",
    "access_token",
    "refreshtoken",
    "refresh_token",
    "oauthtoken",
    "oauth_token",
    "sessiontoken",
    "session_token",
    "servicerolekey",
    "service_role_key",
    "apitoken",
    "api_token",
    "bottoken",
    "bot_token",
    "bearertoken",
    "bearer_token",
    "connectionstring",
    "connection_string",
    "connstr",
    "authorization",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "auth-token",
    "access-token",
    "refresh-token",
    "client-secret",
    "secret-key",
    "private-key",
    "bearer-token",
    "x-access-token",
    "비밀번호",
    "패스워드",
    "비번",
    "암호",
    "인증키",
    "접속키",
    "시크릿",
];

const STRUCTURED_SECRET_SUFFIXES: &[&str] = &[
    "_password",
    "password",
    "_passwd",
    "_pwd",
    "pwd",
    "_pw",
    "_pass",
    "passphrase",
    "_secret",
    "secretkey",
    "secret_key",
    "_api_key",
    "apikey",
    "_access_key",
    "accesskey",
    "_private_key",
    "privatekey",
    "_auth_token",
    "authtoken",
    "_access_token",
    "accesstoken",
    "_refresh_token",
    "refreshtoken",
    "_oauth_token",
    "_session_token",
    "_token",
    "_client_secret",
    "clientsecret",
    "-password",
    "-passwd",
    "-pwd",
    "-secret",
    "-api-key",
    "-access-key",
    "-private-key",
    "-auth-token",
    "-access-token",
    "-refresh-token",
    "-token",
    "-client-secret",
    "비밀번호",
    "패스워드",
    "비번",
];

pub(crate) struct StructuredScanCtx<'a> {
    pub(crate) path: &'a Path,
    pub(crate) ext: &'a str,
    pub(crate) file_name_lower: &'a str,
    pub(crate) section_label: Option<&'a str>,
    pub(crate) flags: ScanLineFlags,
    pub(crate) is_ai_cli: bool,
}

pub(crate) fn surface_kind_for(
    path: &Path,
    ext: &str,
    file_name_lower: &str,
    is_shell_history: bool,
    is_remote_tool: bool,
) -> SurfaceKind {
    if is_shell_history {
        return SurfaceKind::ShellHistory;
    }
    if is_remote_tool {
        return SurfaceKind::RemoteTool;
    }
    if file_name_lower == ".env"
        || file_name_lower.starts_with(".env.")
        || matches!(ext, "env" | "ini" | "conf" | "cfg" | "toml")
    {
        return SurfaceKind::EnvOrConfig;
    }
    if is_structured_config_ext(ext) {
        return SurfaceKind::StructuredNode;
    }
    if is_memo_app_path(path, ext) {
        return SurfaceKind::MemoApp;
    }
    if is_source_code_ext(ext) {
        return SurfaceKind::SourceCode;
    }
    if matches!(
        ext,
        "txt" | "md" | "csv" | "tsv" | "rtf" | "eml" | "msg" | "hwp" | "hwpx" | "pdf"
    ) || ext.is_empty()
    {
        return SurfaceKind::UserDocument;
    }
    SurfaceKind::Unknown
}

fn is_memo_app_path(path: &Path, ext: &str) -> bool {
    if !(path_bytes_contains_ci(path, b"stickynotes")
        || path_bytes_contains_ci(path, b"sticky notes")
        || path_bytes_contains_ci(path, b"onenote")
        || path_bytes_contains_ci(path, b"notes.sdk")
        || path_bytes_contains_ci(path, b"backups")
        || ext == "snt")
    {
        return false;
    }
    let path_lower = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    path_lower.contains("stickynotes")
        || path_lower.contains("sticky notes")
        || path_lower.contains("onenote")
        || path_lower.contains("notes.sdk")
        || path_lower.contains("/backups/")
        || ext == "snt"
}

pub(crate) fn is_structured_secret_key(leaf_key: &str, key_path: &str) -> bool {
    with_ascii_lower(leaf_key.trim(), |leaf_lower| {
        if is_non_secret_en_key(leaf_lower) || leaf_lower.contains("public") {
            return false;
        }
        with_ascii_lower(key_path.trim(), |path_lower| {
            if path_lower.contains("publickey")
                || path_lower.contains(".i18n.")
                || path_lower.contains(".locale")
                || path_lower.contains("translations.")
                || path_lower.ends_with(".description")
                || path_lower.ends_with(".title")
                || path_lower.ends_with(".placeholder")
            {
                return false;
            }
            if leaf_lower == "auth" && path_lower.contains("auths.") {
                return true;
            }
            STRUCTURED_SECRET_EXACT.contains(&leaf_lower)
                || leaf_key.ends_with("Pass")
                || leaf_key.ends_with("Pw")
                || STRUCTURED_SECRET_SUFFIXES
                    .iter()
                    .any(|suf| leaf_lower.ends_with(suf))
        })
    })
}

pub(crate) fn is_structured_password_leaf(leaf_lower: &str) -> bool {
    matches!(
        leaf_lower,
        "password"
            | "passwd"
            | "pwd"
            | "pw"
            | "user_pw"
            | "db_pw"
            | "passphrase"
            | "비밀번호"
            | "패스워드"
            | "비번"
    ) || leaf_lower.ends_with("_password")
        || leaf_lower.ends_with("_passwd")
        || leaf_lower.ends_with("_pwd")
        || leaf_lower.ends_with("_pw")
}

pub(crate) fn maybe_push_gcp_service_account(
    text: &str,
    ext: &str,
    section_label: Option<&str>,
    include_test_files: bool,
    ast_cache: &mut Option<Option<AstContextMap>>,
    findings: &mut Vec<RawFinding>,
) {
    let bytes = text.as_bytes();
    let Some(sa_pos) = memchr::memmem::find(bytes, b"\"service_account\"")
        .or_else(|| memchr::memmem::find(bytes, b"\\\"service_account\\\""))
    else {
        return;
    };
    let has_pk_key = memchr::memmem::find(bytes, b"\"private_key\"").is_some()
        || memchr::memmem::find(bytes, b"\\\"private_key\\\"").is_some();
    if !has_pk_key {
        return;
    }
    let Some(pem_pos) = find_real_pem_private_key(bytes) else {
        return;
    };
    if is_source_code_ext(ext) {
        let ctx = classify_ast_context(
            ext,
            section_label,
            text,
            (0, sa_pos, sa_pos + "\"service_account\"".len()),
            include_test_files,
            ast_cache,
        );
        let pem_ctx = classify_ast_context(
            ext,
            section_label,
            text,
            (0, pem_pos, (pem_pos + 24).min(bytes.len())),
            include_test_files,
            ast_cache,
        );
        if matches!(ctx, AstContext::Comment)
            || matches!(pem_ctx, AstContext::Comment)
            || (!include_test_files
                && (ctx == AstContext::TestScope || pem_ctx == AstContext::TestScope))
        {
            return;
        }
    }
    findings.push(RawFinding {
        severity: Severity::Critical,
        category: FindingCategory::CredentialFile,
        rule_id: "secret.gcp_service_account".to_string(),
        rule_name: "GCP 서비스 계정 개인키 JSON".to_string(),
        location: format_location(section_label, None, "JSON 전체"),
        masked_match: "\"type\": \"service_account\", \"private_key\": \"****\"".to_string(),
        paired_id: None,
        remediation_hint:
            "GCP IAM에서 서비스 계정 키를 즉시 폐기/재발급하고 JSON 파일을 삭제하세요.".to_string(),
        secret_fp: None,
    });
}

struct MatchedStructuredEntry<'a> {
    entry: &'a StructuredEntry,
    val: &'a str,
    leaf_lower: &'a str,
}

pub(crate) fn emit_structured_findings<'t>(
    engine: &RuleEngine,
    ctx: &StructuredScanCtx<'_>,
    text: &'t str,
    state: &mut TextScanState<'t>,
    findings: &mut Vec<RawFinding>,
) {
    let surface = surface_kind_for(
        ctx.path,
        ctx.ext,
        ctx.file_name_lower,
        ctx.flags.is_shell_history,
        ctx.flags.is_remote_tool,
    );
    let mut seen_structured = Vec::new();
    for entry in extract_structured_secret_entries(ctx.ext, text, is_structured_secret_key) {
        if findings.len() >= 64 {
            break;
        }
        let val = trim_trailing_punct(entry.value.trim());
        let line_idx = entry.line_no.saturating_sub(1);
        if state
            .stage2_matched_map
            .get(&line_idx)
            .is_some_and(|vals| vals.contains(&val))
        {
            continue;
        }
        let leaf_lower = entry.leaf_key.to_ascii_lowercase();
        let dedup_key = format!("{}:{}", entry.line_no, entry.key_path);
        if seen_structured.contains(&dedup_key) {
            continue;
        }
        if try_emit_special_structured_entry(
            engine,
            ctx,
            &entry,
            (val, &leaf_lower, surface),
            state,
            findings,
        ) {
            seen_structured.push(dedup_key);
            continue;
        }
        if !structured_candidate_passes(&entry, val, &leaf_lower, surface, ctx.flags) {
            continue;
        }
        state.matched_line_set.insert(line_idx);
        seen_structured.push(dedup_key);
        let matched = MatchedStructuredEntry {
            entry: &entry,
            val,
            leaf_lower: &leaf_lower,
        };
        push_structured_finding(engine, ctx, text, &matched, state, findings);
    }
}

fn try_emit_special_structured_entry<'t>(
    engine: &RuleEngine,
    ctx: &StructuredScanCtx<'_>,
    entry: &StructuredEntry,
    (val, leaf_lower, surface): (&str, &str, SurfaceKind),
    state: &mut TextScanState<'t>,
    findings: &mut Vec<RawFinding>,
) -> bool {
    let line_idx = entry.line_no.saturating_sub(1);
    if leaf_lower == "auth" && entry.key_path.to_ascii_lowercase().contains("auths.") {
        if let Some((user, _pass)) = decode_basic_auth_pair(val) {
            state.matched_line_set.insert(line_idx);
            findings.push(RawFinding {
                severity: Severity::Critical,
                category: FindingCategory::CredentialFile,
                rule_id: "secret.container_registry_auth".to_string(),
                rule_name: "컨테이너 레지스트리 평문 인증 (Base64)".to_string(),
                location: format_location(ctx.section_label, Some(entry.line_no), &entry.key_path),
                masked_match: format!("{} = ****", entry.key_path),
                paired_id: sanitize_paired_id(&user),
                remediation_hint:
                    "컨테이너 레지스트리 설정(config.json/auth.json)에 Base64로 저장된 평문 인증 정보입니다. 레지스트리 토큰·비밀번호를 폐기하고 credential helper(credsStore)로 전환하세요."
                        .to_string(),
                secret_fp: engine.secret_fingerprint(val),
            });
        }
        return true;
    }
    let is_auth_hdr = leaf_lower == "authorization"
        || leaf_lower.ends_with("_authorization")
        || leaf_lower.ends_with("-authorization");
    if !is_auth_hdr {
        return false;
    }
    if starts_with_ascii_ci(val.as_bytes(), b"basic ") {
        let payload = trim_trailing_punct(val[6..].trim());
        if !state
            .stage2_matched_map
            .get(&line_idx)
            .is_some_and(|vals| vals.contains(&payload))
            && let Some((user, _pass)) = decode_basic_auth_pair(payload)
        {
            state.matched_line_set.insert(line_idx);
            findings.push(RawFinding {
                severity: Severity::Critical,
                category: FindingCategory::CredentialFile,
                rule_id: "secret.http_basic_auth_header".to_string(),
                rule_name: "HTTP Basic 인증 헤더 (Base64 계정·비밀번호)".to_string(),
                location: format_location(ctx.section_label, Some(entry.line_no), &entry.key_path),
                masked_match: format!("{} = Basic ****", entry.key_path),
                paired_id: sanitize_paired_id(&user),
                remediation_hint:
                    "MCP·HTTP 설정 헤더에 Base64 인코딩된 계정/비밀번호가 포함되어 있습니다. 비밀번호를 변경하고 환경변수로 분리하세요."
                        .to_string(),
                secret_fp: engine.secret_fingerprint(payload),
            });
        }
        return true;
    }
    if starts_with_ascii_ci(val.as_bytes(), b"bearer ") {
        let tok = trim_trailing_punct(val[7..].trim());
        if !state
            .stage2_matched_map
            .get(&line_idx)
            .is_some_and(|vals| vals.contains(&tok))
            && tok.chars().count() >= 16
            && shannon_entropy(tok) >= 3.2
            && structured_candidate_passes(entry, tok, leaf_lower, surface, ctx.flags)
        {
            state.matched_line_set.insert(line_idx);
            findings.push(RawFinding {
                severity: Severity::High,
                category: FindingCategory::CredentialFile,
                rule_id: "secret.structured_config".to_string(),
                rule_name: "구조화 설정 HTTP Bearer 헤더".to_string(),
                location: format_location(ctx.section_label, Some(entry.line_no), &entry.key_path),
                masked_match: format!("{} = Bearer {}", entry.key_path, mask_secret(tok)),
                paired_id: None,
                remediation_hint:
                    "MCP·HTTP 설정 헤더에 평문 Bearer 토큰이 포함되어 있습니다. 토큰을 폐기/재발급하고 헤더에서 제거하세요."
                        .to_string(),
                secret_fp: engine.secret_fingerprint(tok),
            });
        }
        return true;
    }
    false
}

fn structured_candidate_passes(
    _entry: &StructuredEntry,
    val: &str,
    leaf_lower: &str,
    surface: SurfaceKind,
    flags: ScanLineFlags,
) -> bool {
    let jwt_v = classify_jwt(val, flags.now_secs);
    if jwt_v == JwtValidity::InactiveOrNonAuth
        || (flags.is_diagnostic_log && jwt_v == JwtValidity::ActiveShortLived)
        || (flags.is_diagnostic_log && is_ephemeral_log_key(leaf_lower, val, jwt_v, false))
    {
        return false;
    }
    let val_lower = val.to_ascii_lowercase();
    if leaf_lower.contains("connection") {
        if !(val_lower.contains("password=") || val_lower.contains("pwd=")) {
            return false;
        }
    } else if val.contains(char::is_whitespace) {
        return false;
    }
    if val.chars().count() < 6
        || is_placeholder(val)
        || is_templated_secret(val)
        || is_sequential_string(val)
        || is_indirect_reference(val, true, false)
        || is_likely_id_string(val)
        || has_gitleaks_stopword(val)
        || has_ignored_filename_or_domain_suffix(&val_lower)
        || is_non_secret_value(val, is_structured_password_leaf(leaf_lower))
        || is_natural_language_identifier(val)
    {
        return false;
    }
    let ent = shannon_entropy(val);
    if ent < 2.5 || (!has_mixed_secret_classes(val) && ent < 3.2) {
        return false;
    }
    is_likely_real_secret(&CandidateContext {
        value: val,
        shannon_entropy: ent as f32,
        surface,
        key_signal: KeySignal::ExplicitSecretKey,
        ast_context: AstContext::StructuredCredentialNode,
        has_id_anchor: false,
        has_service_anchor: false,
        was_quoted: true,
    })
}

fn push_structured_finding<'t>(
    engine: &RuleEngine,
    ctx: &StructuredScanCtx<'_>,
    text: &'t str,
    matched: &MatchedStructuredEntry<'_>,
    state: &mut TextScanState<'t>,
    findings: &mut Vec<RawFinding>,
) {
    let entry = matched.entry;
    let val = matched.val;
    let f_idx = findings.len();
    let line_idx = entry.line_no.saturating_sub(1);
    let is_ai_session = ctx.is_ai_cli
        && !val.starts_with("sk-ant-api")
        && !val.starts_with("sk-proj-")
        && !val.starts_with("AKIA")
        && !val.starts_with("ghp_")
        && !val.starts_with("gho_")
        && !val.starts_with("github_pat_")
        && !val.starts_with("glpat-")
        && !val.starts_with("AIza")
        && !val.starts_with("xox");
    if is_ai_session {
        findings.push(RawFinding {
            severity: Severity::High,
            category: FindingCategory::CredentialFile,
            rule_id: AI_CLI_SESSION_RULE_ID.to_string(),
            rule_name: AI_CLI_SESSION_RULE_NAME.to_string(),
            location: format_location(ctx.section_label, Some(entry.line_no), &entry.key_path),
            masked_match: format!("{} = {}", entry.key_path, mask_secret(val)),
            paired_id: None,
            remediation_hint: AI_CLI_SESSION_REMEDIATION.to_string(),
            secret_fp: engine.secret_fingerprint(val),
        });
        return;
    }
    findings.push(RawFinding {
        severity: Severity::High,
        category: FindingCategory::CredentialFile,
        rule_id: "secret.structured_config".to_string(),
        rule_name: "구조화 설정 파일 자격증명 노드".to_string(),
        location: format_location(ctx.section_label, Some(entry.line_no), &entry.key_path),
        masked_match: format!("{} = {}", entry.key_path, mask_secret(val)),
        paired_id: None,
        remediation_hint:
            "설정 파일(JSON/XML/TOML/YAML/INI)에 평문 저장된 자격증명을 제거하고 시크릿 값을 교체하세요."
                .to_string(),
        secret_fp: engine.secret_fingerprint(val),
    });
    if is_structured_password_leaf(matched.leaf_lower) {
        let lines = state
            .lazy_lines
            .get_or_insert_with(|| split_line_strs(text));
        if let Some(line_str) = lines.get(line_idx).copied()
            && let Some(pos) = line_str.find(val)
        {
            state.stage2_pw_targets.push((
                f_idx,
                line_idx,
                pos,
                pos + val.len(),
                &line_str[pos..pos + val.len()],
            ));
        }
    }
}

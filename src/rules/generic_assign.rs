use crate::ast_filter::AstContextMap;
use crate::context_filter::{
    AstContext, CandidateContext, KeySignal, is_likely_real_secret, is_natural_language_identifier,
};
use crate::filters::{
    has_gitleaks_stopword, is_indirect_reference, is_likely_id_string, is_sequential_string,
    is_templated_secret,
};
use crate::model::{FindingCategory, Severity};
use crate::text_util::with_ascii_lower;

use super::filename::{
    is_document_or_memo_ext, is_excluded_doc_filename, is_explicit_pair_document_ext,
    is_hash_comment_config_ext, is_source_code_ext,
};
use super::jwt::{JwtValidity, classify_jwt};
use super::line_match::{LineMatchCtx, classify_ast_context};
use super::log_uri_filter::{is_ai_cli_auth_file, is_ephemeral_log_key, line_has_local_ipc_arg};
use super::structured::surface_kind_for;
use super::validators::{
    has_ascii_credential_char, has_hangul_char, has_ignored_filename_or_domain_suffix,
    has_mixed_secret_classes, is_localization_or_enum_token, is_non_secret_en_key,
    is_non_secret_value, is_placeholder, is_unquoted_call_target, is_valid_paired_pw_val,
    overlaps_any, shannon_entropy, trim_match_with_offsets,
};
use super::vendor::is_firebase_public_web_config_around;
use super::{
    AI_CLI_SESSION_REMEDIATION, AI_CLI_SESSION_RULE_ID, AI_CLI_SESSION_RULE_NAME, LineHit,
    RuleEngine,
};

struct EnKeyFlags {
    ignored: bool,
    is_pw_key: bool,
    is_bare_ambiguous: bool,
    is_token_key: bool,
}

fn evaluate_en_key(key: &str) -> EnKeyFlags {
    let mut flags = EnKeyFlags {
        ignored: false,
        is_pw_key: false,
        is_bare_ambiguous: false,
        is_token_key: false,
    };
    with_ascii_lower(key, |key_lower| {
        flags.ignored = is_non_secret_en_key(key_lower);
        if !flags.ignored {
            flags.is_pw_key = key_lower.ends_with("password")
                || key_lower.ends_with("passwd")
                || key_lower.ends_with("pwd")
                || key_lower.ends_with("pw")
                || key_lower.ends_with("pass")
                || key_lower.ends_with("passphrase");
            flags.is_token_key = key_lower == "token" || key_lower.ends_with("_token");
            flags.is_bare_ambiguous =
                matches!(key_lower, "token" | "secret" | "pw" | "pass" | "pwd");
        }
    });
    flags
}

pub(crate) fn match_generic_en(
    engine: &RuleEngine,
    ctx: &LineMatchCtx<'_, '_>,
    ast_cache: &mut Option<Option<AstContextMap>>,
    hits: &mut Vec<LineHit>,
    pw_hit_indices: &mut Vec<usize>,
) {
    let is_code = is_source_code_ext(ctx.ext);
    for cap in engine.generic_en_assign.captures_iter(ctx.line) {
        let (Some(key_m), Some(m)) = (cap.get(1), cap.get(3)) else {
            continue;
        };
        let key_flags = evaluate_en_key(key_m.as_str());
        if key_flags.ignored {
            continue;
        }
        let was_quoted = cap.get(2).is_some_and(|q| !q.as_str().is_empty());
        let raw_end = if m.as_str().ends_with('\\') && ctx.line[m.end()..].starts_with('"') {
            m.end() - 1
        } else {
            m.end()
        };
        let (val, val_start, val_end) = trim_match_with_offsets(ctx.line, m.start(), raw_end);
        if val.starts_with('=')
            || val.chars().count() < 6
            || overlaps_any(hits, val_start, val_end)
            || is_unquoted_call_target(val, &ctx.line[m.end()..], was_quoted)
        {
            continue;
        }
        if !en_candidate_passes(ctx, key_m.as_str(), val, was_quoted, is_code, &key_flags) {
            continue;
        }
        let ent = shannon_entropy(val);
        if !en_entropy_ok(
            val,
            ent,
            is_code,
            was_quoted,
            key_flags.is_bare_ambiguous,
            ctx.ext,
        ) {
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
        if (is_code || key_flags.is_bare_ambiguous)
            && !en_ast_context_passes(ctx, val, ent, &key_flags, ast_ctx, was_quoted)
        {
            continue;
        }
        let hit = build_en_hit(ctx, val, val_start, val_end, key_flags.is_pw_key);
        if key_flags.is_pw_key && hit.rule_id == "secret.generic_en_password" {
            pw_hit_indices.push(hits.len());
        }
        hits.push(hit);
    }
}

fn en_candidate_passes(
    ctx: &LineMatchCtx<'_, '_>,
    key_raw: &str,
    val: &str,
    was_quoted: bool,
    is_code: bool,
    key_flags: &EnKeyFlags,
) -> bool {
    let jwt_v = classify_jwt(val, ctx.flags.now_secs);
    if jwt_v == JwtValidity::InactiveOrNonAuth
        || (ctx.flags.is_diagnostic_log && jwt_v == JwtValidity::ActiveShortLived)
    {
        return false;
    }
    if ctx.flags.is_diagnostic_log {
        let has_local_ipc = line_has_local_ipc_arg(ctx.line);
        let skip = with_ascii_lower(key_raw, |kl| {
            is_ephemeral_log_key(kl, val, jwt_v, has_local_ipc)
        });
        if skip {
            return false;
        }
    }
    let is_hash_comment_in_cfg = is_hash_comment_config_ext(ctx.ext)
        && ctx
            .full_text
            .get(ctx.host_line_bounds.0..ctx.host_line_bounds.1)
            .is_some_and(|hl| hl.trim_start().starts_with('#'));
    if is_hash_comment_in_cfg && is_natural_language_identifier(val) {
        return false;
    }
    if val.starts_with("AIza")
        && is_firebase_public_web_config_around(
            ctx.full_text,
            ctx.host_line_bounds.0,
            ctx.host_line_bounds.1,
        )
    {
        return false;
    }
    if is_non_secret_value(val, key_flags.is_pw_key) {
        return false;
    }
    let val_rejected = with_ascii_lower(val, |val_lower| {
        (key_flags.is_token_key
            && ((val.len() == 16 && val.bytes().all(|b| b.is_ascii_hexdigit()))
                || ctx.line.contains("PublicKey=")
                || is_localization_or_enum_token(val, val_lower)))
            || matches!(
                val_lower,
                "bearer"
                    | "basic"
                    | "oauth"
                    | "oauth2"
                    | "oidc"
                    | "undefined"
                    | "localhost"
                    | "required"
                    | "enabled"
                    | "disabled"
                    | "default"
            )
            || has_ignored_filename_or_domain_suffix(val_lower)
    });
    !val_rejected
        && !(ctx.flags.is_diagnostic_log
            && !key_flags.is_pw_key
            && is_natural_language_identifier(val))
        && !is_placeholder(val)
        && !is_indirect_reference(val, was_quoted, is_code)
        && !is_templated_secret(val)
        && !is_likely_id_string(val)
        && !is_sequential_string(val)
        && !has_gitleaks_stopword(val)
}

fn en_entropy_ok(
    val: &str,
    ent: f64,
    is_code: bool,
    was_quoted: bool,
    is_bare_ambiguous: bool,
    ext: &str,
) -> bool {
    if is_bare_ambiguous {
        ent >= 2.9 && has_mixed_secret_classes(val)
    } else if is_code {
        ((was_quoted || matches!(ext, "sh" | "bash" | "zsh"))
            && ent >= 2.8
            && has_mixed_secret_classes(val))
            || ent >= 3.5
    } else {
        (ent >= 2.6 && has_mixed_secret_classes(val)) || (ent >= 3.2 && val.chars().count() >= 8)
    }
}

fn en_ast_context_passes(
    ctx: &LineMatchCtx<'_, '_>,
    val: &str,
    ent: f64,
    key_flags: &EnKeyFlags,
    ast_ctx: AstContext,
    was_quoted: bool,
) -> bool {
    !is_natural_language_identifier(val)
        && is_likely_real_secret(&CandidateContext {
            value: val,
            shannon_entropy: ent as f32,
            surface: surface_kind_for(
                ctx.path,
                ctx.ext,
                ctx.file_name_lower,
                ctx.flags.is_shell_history,
                ctx.flags.is_remote_tool,
            ),
            key_signal: if key_flags.is_bare_ambiguous {
                KeySignal::AmbiguousKey
            } else {
                KeySignal::ExplicitSecretKey
            },
            ast_context: ast_ctx,
            has_id_anchor: false,
            has_service_anchor: false,
            was_quoted,
        })
}

fn build_en_hit(
    ctx: &LineMatchCtx<'_, '_>,
    val: &str,
    val_start: usize,
    val_end: usize,
    is_pw_key: bool,
) -> LineHit {
    let is_ai_session = is_ai_cli_auth_file(ctx.path)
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
        return LineHit {
            severity: Severity::High,
            category: FindingCategory::CredentialFile,
            rule_id: AI_CLI_SESSION_RULE_ID.to_string(),
            rule_name: AI_CLI_SESSION_RULE_NAME.to_string(),
            location_kind: "인증 파일",
            remediation_hint: AI_CLI_SESSION_REMEDIATION.to_string(),
            val_start,
            val_end,
            paired_id: None,
        };
    }
    let category = if ctx.flags.is_shell_history {
        FindingCategory::ShellHistory
    } else if is_pw_key && is_document_or_memo_ext(ctx.ext, ctx.section_label) {
        FindingCategory::PasswordDocument
    } else {
        FindingCategory::SecretPattern
    };
    LineHit {
        severity: Severity::High,
        category,
        rule_id: "secret.generic_en_password".to_string(),
        rule_name: "비밀번호·API 키 할당 패턴 (영문)".to_string(),
        location_kind: "텍스트",
        remediation_hint:
            "실제 비밀번호·키가 맞다면 즉시 새 비밀번호로 변경한 뒤 파일을 삭제하세요.".to_string(),
        val_start,
        val_end,
        paired_id: None,
    }
}

pub(crate) fn match_generic_ko(
    engine: &RuleEngine,
    ctx: &LineMatchCtx<'_, '_>,
    hits: &mut Vec<LineHit>,
    pw_hit_indices: &mut Vec<usize>,
) {
    let is_code = is_source_code_ext(ctx.ext);
    let is_explicit_ko_doc = !is_code
        && is_explicit_pair_document_ext(ctx.ext, ctx.section_label)
        && !is_excluded_doc_filename(ctx.file_name_lower);
    for cap in engine.generic_ko_assign.captures_iter(ctx.line) {
        let (Some(full_m), Some(m)) = (cap.get(0), cap.get(1)) else {
            continue;
        };
        let head_prefix = &ctx.line[full_m.start()..m.start()];
        let cap0_has_hangul = full_m
            .as_str()
            .chars()
            .any(|c| ('\u{AC00}'..='\u{D7A3}').contains(&c));
        if !cap0_has_hangul && is_code {
            continue;
        }
        let (val, val_start, val_end) = trim_match_with_offsets(ctx.line, m.start(), m.end());
        if overlaps_any(hits, val_start, val_end) {
            continue;
        }
        let was_quoted = ctx
            .line
            .as_bytes()
            .get(m.start().saturating_sub(1))
            .is_some_and(|b| matches!(b, b'"' | b'\''))
            && ctx
                .line
                .as_bytes()
                .get(m.end())
                .is_some_and(|b| matches!(b, b'"' | b'\''));
        if is_unquoted_call_target(val, &ctx.line[m.end()..], was_quoted) {
            continue;
        }
        let has_explicit_ko_pw_key = cap0_has_hangul
            && (head_prefix.contains(':') || head_prefix.contains('='))
            && ["비밀번호", "패스워드", "비번", "접속암호"]
                .iter()
                .any(|kw| head_prefix.contains(kw));
        let accepted = if is_explicit_ko_doc && has_explicit_ko_pw_key {
            is_valid_paired_pw_val(val)
        } else {
            ko_fallback_candidate_passes(val, cap0_has_hangul, is_code)
        };
        if accepted {
            pw_hit_indices.push(hits.len());
            hits.push(LineHit {
                severity: Severity::High,
                category: if ctx.flags.is_shell_history {
                    FindingCategory::ShellHistory
                } else {
                    FindingCategory::PasswordDocument
                },
                rule_id: "secret.generic_ko_password".to_string(),
                rule_name: "비밀번호 기재 패턴 (한글·명시적 할당)".to_string(),
                location_kind: "텍스트",
                remediation_hint:
                    "문서에 기록된 비밀번호를 즉시 신규 비밀번호로 교체하고 PC에서 파일을 삭제하세요."
                        .to_string(),
                val_start,
                val_end,
                paired_id: None,
            });
        }
    }
}

fn ko_fallback_candidate_passes(val: &str, cap0_has_hangul: bool, is_code: bool) -> bool {
    if val.chars().count() < 6 || has_hangul_char(val) {
        return false;
    }
    let has_alpha = val.chars().any(|c| c.is_ascii_alphabetic());
    let has_lower = val.chars().any(|c| c.is_ascii_lowercase());
    let has_upper = val.chars().any(|c| c.is_ascii_uppercase());
    let has_ascii_digit = val.chars().any(|c| c.is_ascii_digit());
    let has_pw_sym = val.chars().any(|c| {
        matches!(
            c,
            '!' | '@' | '#' | '$' | '%' | '^' | '&' | '*' | '_' | '-' | '+' | '=' | '?' | '~'
        )
    });
    let min_ent = if cap0_has_hangul { 2.4 } else { 2.8 };
    let val_lower = val.to_ascii_lowercase();
    has_alpha
        && !is_non_secret_value(val, true)
        && !val.starts_with(['=', '.', '?', '-'])
        && !is_placeholder(val)
        && !has_gitleaks_stopword(val)
        && !is_templated_secret(val)
        && !is_sequential_string(val)
        && !is_indirect_reference(val, false, is_code)
        && !is_likely_id_string(val)
        && !has_ignored_filename_or_domain_suffix(&val_lower)
        && !val.contains("://")
        && (has_ascii_digit || has_pw_sym || (has_lower && has_upper && val.chars().count() >= 10))
        && shannon_entropy(val) >= min_ent
        && has_ascii_credential_char(val)
}

use std::path::Path;

use regex::Regex;

use crate::filters::{has_gitleaks_stopword, is_sequential_string, is_templated_secret};
use crate::model::{FindingCategory, Severity};

use super::log_uri_filter::is_ai_cli_auth_file;
use super::validators::{has_three_alnum_classes, is_placeholder, overlaps_any, shannon_entropy};
use super::{
    AI_CLI_SESSION_REMEDIATION, AI_CLI_SESSION_RULE_ID, AI_CLI_SESSION_RULE_NAME, LineHit,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum VendorGuard {
    None,
    SkipFirebaseWebConfig,
    RequireThreeAlnum,
    DemoteAnthropicOauth,
    PrivateKey,
}

pub(crate) struct VendorRuleSpec {
    pub(crate) rule_id: &'static str,
    pub(crate) rule_name: &'static str,
    pub(crate) pattern: &'static str,
    pub(crate) min_entropy: f64,
    pub(crate) keywords: &'static [&'static str],
    pub(crate) guard: VendorGuard,
}

pub(crate) const VENDOR_RULE_SPECS: &[VendorRuleSpec] = &[
    VendorRuleSpec {
        rule_id: "secret.github_pat",
        rule_name: "GitHub Fine-Grained PAT",
        pattern: r"\b(github_pat_[A-Za-z0-9_]{82})\b",
        min_entropy: 3.0,
        keywords: &["github_pat_"],
        guard: VendorGuard::None,
    },
    VendorRuleSpec {
        rule_id: "secret.gitlab_pat",
        rule_name: "GitLab Access / Runner / Deploy Token",
        pattern: r"\b(gl(?:pat|oas|rt|dt|ptt)-[A-Za-z0-9_\-]{20,})\b",
        min_entropy: 2.8,
        keywords: &["glpat-", "gloas-", "glrt-", "gldt-", "glptt-"],
        guard: VendorGuard::None,
    },
    VendorRuleSpec {
        rule_id: "secret.slack_token",
        rule_name: "Slack API Token",
        pattern: r"\b(xox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{20,}|xox[baprs]-[0-9A-Za-z]{10,}-[0-9A-Za-z\-]{14,})\b",
        min_entropy: 3.2,
        keywords: &["xox"],
        guard: VendorGuard::None,
    },
    VendorRuleSpec {
        rule_id: "secret.anthropic_key",
        rule_name: "Anthropic API Key",
        pattern: r"\b(sk-ant-(?:api|admin|oat|ort)[0-9]{2}-[A-Za-z0-9_\-]{40,})\b",
        min_entropy: 3.5,
        keywords: &["sk-"],
        guard: VendorGuard::DemoteAnthropicOauth,
    },
    VendorRuleSpec {
        rule_id: "secret.openai_key",
        rule_name: "OpenAI API Key",
        pattern: r"\b(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{32,}|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}|sk-[A-Za-z0-9]{48})\b",
        min_entropy: 3.5,
        keywords: &["sk-"],
        guard: VendorGuard::None,
    },
    VendorRuleSpec {
        rule_id: "secret.google_api_key",
        rule_name: "Google / Gemini API Key",
        pattern: r"\b(AIza[0-9A-Za-z_\-]{35})\b",
        min_entropy: 3.0,
        keywords: &["aiza"],
        guard: VendorGuard::SkipFirebaseWebConfig,
    },
    VendorRuleSpec {
        rule_id: "secret.google_oauth_secret",
        rule_name: "Google OAuth Client Secret",
        pattern: r"\b(GOCSPX-[A-Za-z0-9_\-]{28})\b",
        min_entropy: 3.2,
        keywords: &["gocspx-"],
        guard: VendorGuard::None,
    },
    VendorRuleSpec {
        rule_id: "secret.huggingface_token",
        rule_name: "HuggingFace Token",
        pattern: r"\b(hf_[A-Za-z0-9]{30,})\b",
        min_entropy: 2.8,
        keywords: &["hf_"],
        guard: VendorGuard::None,
    },
    VendorRuleSpec {
        rule_id: "secret.npm_token",
        rule_name: "npm Access Token",
        pattern: r"\b(npm_[A-Za-z0-9]{36})\b",
        min_entropy: 3.0,
        keywords: &["npm_"],
        guard: VendorGuard::None,
    },
    VendorRuleSpec {
        rule_id: "secret.stripe_live",
        rule_name: "Stripe Live API Key",
        pattern: r"\b((?:sk|rk)_live_[0-9A-Za-z]{24,})\b",
        min_entropy: 3.0,
        keywords: &["sk_live_", "rk_live_"],
        guard: VendorGuard::None,
    },
    VendorRuleSpec {
        rule_id: "secret.sendgrid_key",
        rule_name: "SendGrid API Key",
        pattern: r"\b(SG\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{30,})\b",
        min_entropy: 3.0,
        keywords: &["sg."],
        guard: VendorGuard::None,
    },
    VendorRuleSpec {
        rule_id: "secret.telegram_bot",
        rule_name: "Telegram Bot Token",
        pattern: r"\b(\d{8,10}:AA[A-Za-z0-9_\-]{33})\b",
        min_entropy: 2.8,
        keywords: &[":aa"],
        guard: VendorGuard::None,
    },
    VendorRuleSpec {
        rule_id: "secret.pypi_token",
        rule_name: "PyPI 배포 API Token",
        pattern: r"\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,})\b",
        min_entropy: 3.0,
        keywords: &["pypi-"],
        guard: VendorGuard::None,
    },
    VendorRuleSpec {
        rule_id: "secret.docker_pat",
        rule_name: "Docker Hub Access Token",
        pattern: r"\b(dckr_pat_[A-Za-z0-9_\-]{24,})\b",
        min_entropy: 2.8,
        keywords: &["dckr_pat_"],
        guard: VendorGuard::None,
    },
    VendorRuleSpec {
        rule_id: "secret.supabase_token",
        rule_name: "Supabase Access / Secret Key",
        pattern: r"\b(sbp_[a-f0-9]{40}|sb_secret_[A-Za-z0-9_\-]{24,})\b",
        min_entropy: 2.8,
        keywords: &["sbp_", "sb_secret_"],
        guard: VendorGuard::None,
    },
    VendorRuleSpec {
        rule_id: "secret.databricks_pat",
        rule_name: "Databricks Access Token",
        pattern: r"\b(dapi[a-f0-9]{32})\b",
        min_entropy: 2.8,
        keywords: &["dapi"],
        guard: VendorGuard::None,
    },
    VendorRuleSpec {
        rule_id: "secret.payment_live_sk",
        rule_name: "결제 PG Live Secret Key",
        pattern: r"\b(live_sk_[A-Za-z0-9_\-]{20,})\b",
        min_entropy: 2.8,
        keywords: &["live_sk_"],
        guard: VendorGuard::None,
    },
    VendorRuleSpec {
        rule_id: "secret.vault_token",
        rule_name: "HashiCorp Vault Token",
        pattern: r"\b(hv[sbr]\.[A-Za-z0-9_\-]{24,})\b",
        min_entropy: 2.8,
        keywords: &["hvs.", "hvb.", "hvr."],
        guard: VendorGuard::None,
    },
    VendorRuleSpec {
        rule_id: "secret.linear_api_key",
        rule_name: "Linear API Key",
        pattern: r"\b(lin_api_[A-Za-z0-9]{40})\b",
        min_entropy: 3.2,
        keywords: &["lin_api_"],
        guard: VendorGuard::None,
    },
    VendorRuleSpec {
        rule_id: "secret.notion_token",
        rule_name: "Notion Integration Token",
        pattern: r"\b(ntn_[A-Za-z0-9]{40,})\b",
        min_entropy: 3.2,
        keywords: &["ntn_"],
        guard: VendorGuard::None,
    },
    VendorRuleSpec {
        rule_id: "secret.notion_token",
        rule_name: "Notion Integration Token",
        pattern: r"\b(secret_[A-Za-z0-9]{43})\b",
        min_entropy: 3.5,
        keywords: &["secret_"],
        guard: VendorGuard::RequireThreeAlnum,
    },
    VendorRuleSpec {
        rule_id: "secret.groq_api_key",
        rule_name: "Groq API Key",
        pattern: r"\b(gsk_[A-Za-z0-9]{48,})\b",
        min_entropy: 3.2,
        keywords: &["gsk_"],
        guard: VendorGuard::None,
    },
    VendorRuleSpec {
        rule_id: "secret.perplexity_api_key",
        rule_name: "Perplexity API Key",
        pattern: r"\b(pplx-[A-Za-z0-9]{48})\b",
        min_entropy: 3.2,
        keywords: &["pplx-"],
        guard: VendorGuard::None,
    },
    VendorRuleSpec {
        rule_id: "secret.xai_api_key",
        rule_name: "xAI API Key",
        pattern: r"\b(xai-[A-Za-z0-9]{60,})\b",
        min_entropy: 3.2,
        keywords: &["xai-"],
        guard: VendorGuard::None,
    },
    VendorRuleSpec {
        rule_id: "secret.openrouter_key",
        rule_name: "OpenRouter API Key",
        pattern: r"\b(sk-or-v1-[a-f0-9]{64})\b",
        min_entropy: 3.0,
        keywords: &["sk-or-v1-"],
        guard: VendorGuard::None,
    },
    VendorRuleSpec {
        rule_id: "secret.terraform_cloud_token",
        rule_name: "Terraform Cloud / HCP Token",
        pattern: r"\b([A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9\-_]{60,75})\b",
        min_entropy: 3.5,
        keywords: &[".atlasv1."],
        guard: VendorGuard::None,
    },
    VendorRuleSpec {
        rule_id: "secret.tailscale_key",
        rule_name: "Tailscale Auth / API Key",
        pattern: r"\b(tskey-(?:auth|api|client)-[A-Za-z0-9]+-[A-Za-z0-9]{20,})\b",
        min_entropy: 3.0,
        keywords: &["tskey-"],
        guard: VendorGuard::None,
    },
    VendorRuleSpec {
        rule_id: "secret.onepassword_sa",
        rule_name: "1Password Service Account Token",
        pattern: r"\b(ops_eyJ[A-Za-z0-9_\-+/.]{80,}={0,2})",
        min_entropy: 3.5,
        keywords: &["ops_eyj"],
        guard: VendorGuard::None,
    },
    VendorRuleSpec {
        rule_id: "secret.atlassian_token",
        rule_name: "Atlassian / Jira / Confluence API Token",
        pattern: r"\b(ATATT3xFfGF0[A-Za-z0-9_\-]{40,}={0,2})",
        min_entropy: 3.5,
        keywords: &["atatt3xffgf0"],
        guard: VendorGuard::None,
    },
    VendorRuleSpec {
        rule_id: "secret.digitalocean_token",
        rule_name: "DigitalOcean Personal / OAuth Token",
        pattern: r"\b(do[po]_v1_[a-f0-9]{64})\b",
        min_entropy: 3.0,
        keywords: &["dop_v1_", "doo_v1_"],
        guard: VendorGuard::None,
    },
    VendorRuleSpec {
        rule_id: "secret.sentry_org_token",
        rule_name: "Sentry Organization Auth Token",
        pattern: r"\b(sntrys_eyJ[A-Za-z0-9_\-+/.]{40,}={0,2})",
        min_entropy: 3.5,
        keywords: &["sntrys_eyj"],
        guard: VendorGuard::None,
    },
    VendorRuleSpec {
        rule_id: "secret.shopify_token",
        rule_name: "Shopify Admin / Access Token",
        pattern: r"\b(shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32})\b",
        min_entropy: 2.8,
        keywords: &["shpat_", "shpca_", "shppa_", "shpss_"],
        guard: VendorGuard::None,
    },
    VendorRuleSpec {
        rule_id: "secret.figma_pat",
        rule_name: "Figma Personal Access Token",
        pattern: r"\b(figd_[A-Za-z0-9_\-]{40,})\b",
        min_entropy: 3.2,
        keywords: &["figd_"],
        guard: VendorGuard::None,
    },
    VendorRuleSpec {
        rule_id: "secret.langsmith_key",
        rule_name: "LangSmith API Key",
        pattern: r"\b(lsv2_(?:pt|sk)_[a-f0-9]{32}_[a-f0-9]{10})\b",
        min_entropy: 2.8,
        keywords: &["lsv2_"],
        guard: VendorGuard::None,
    },
    VendorRuleSpec {
        rule_id: "secret.tavily_key",
        rule_name: "Tavily API Key",
        pattern: r"\b(tvly-(?:dev-|prod-)?[A-Za-z0-9_\-]{28,})\b",
        min_entropy: 3.0,
        keywords: &["tvly-"],
        guard: VendorGuard::None,
    },
    VendorRuleSpec {
        rule_id: "secret.age_secret_key",
        rule_name: "age 암호화 개인키 (AGE-SECRET-KEY)",
        pattern: r"\b(AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58})\b",
        min_entropy: 3.0,
        keywords: &["age-secret-key-1"],
        guard: VendorGuard::PrivateKey,
    },
];

const _: () = assert!(VENDOR_RULE_SPECS.len() <= 40);

#[derive(Clone)]
pub(crate) struct CompiledVendorRule {
    pub(crate) bit: u64,
    pub(crate) regex: Regex,
    pub(crate) spec: &'static VendorRuleSpec,
}

pub(crate) fn compile_vendor_rules() -> Vec<CompiledVendorRule> {
    VENDOR_RULE_SPECS
        .iter()
        .enumerate()
        .map(|(idx, spec)| CompiledVendorRule {
            bit: 1u64 << idx,
            regex: Regex::new(spec.pattern).expect("valid vendor regex"),
            spec,
        })
        .collect()
}

pub(crate) struct VendorMatchCtx<'a> {
    pub(crate) path: &'a Path,
    pub(crate) line: &'a str,
    pub(crate) full_text: &'a str,
    pub(crate) host_line_bounds: (usize, usize),
    pub(crate) mask: u64,
    pub(crate) base_cat: FindingCategory,
}

pub(crate) fn match_vendor_rules(
    vendor_rules: &[CompiledVendorRule],
    ctx: &VendorMatchCtx<'_>,
    hits: &mut Vec<LineHit>,
) {
    for rule in vendor_rules {
        if (ctx.mask & rule.bit) == 0 {
            continue;
        }
        for m in rule.regex.find_iter(ctx.line) {
            let s = m.as_str();
            if overlaps_any(hits, m.start(), m.end()) {
                continue;
            }
            if !vendor_candidate_passes(s, rule.spec, ctx.full_text, ctx.host_line_bounds) {
                continue;
            }
            let is_ai_oauth = rule.spec.guard == VendorGuard::DemoteAnthropicOauth
                && (s.starts_with("sk-ant-oat")
                    || s.starts_with("sk-ant-ort")
                    || (is_ai_cli_auth_file(ctx.path)
                        && !s.starts_with("sk-ant-api")
                        && !s.starts_with("sk-proj-")));
            hits.push(build_vendor_hit(
                rule.spec,
                m.start(),
                m.end(),
                ctx.base_cat,
                is_ai_oauth,
            ));
        }
    }
}

fn vendor_candidate_passes(
    s: &str,
    spec: &VendorRuleSpec,
    full_text: &str,
    (host_line_start, host_line_end): (usize, usize),
) -> bool {
    if spec.guard == VendorGuard::SkipFirebaseWebConfig
        && is_firebase_public_web_config_around(full_text, host_line_start, host_line_end)
    {
        return false;
    }
    if spec.guard == VendorGuard::RequireThreeAlnum && !has_three_alnum_classes(s) {
        return false;
    }
    !is_placeholder(s)
        && !has_gitleaks_stopword(s)
        && !is_sequential_string(s)
        && !is_templated_secret(s)
        && shannon_entropy(s) >= spec.min_entropy
}

fn build_vendor_hit(
    spec: &VendorRuleSpec,
    val_start: usize,
    val_end: usize,
    base_cat: FindingCategory,
    is_ai_oauth: bool,
) -> LineHit {
    if is_ai_oauth {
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
    let category = if spec.guard == VendorGuard::PrivateKey {
        FindingCategory::PrivateKeyCert
    } else {
        base_cat
    };
    LineHit {
        severity: Severity::Critical,
        category,
        rule_id: spec.rule_id.to_string(),
        rule_name: spec.rule_name.to_string(),
        location_kind: "텍스트",
        remediation_hint:
            "해당 API 키·토큰을 공급자 콘솔에서 즉시 폐기(Revoke)하고 신규 발급한 뒤 파일에서 삭제하세요."
                .to_string(),
        val_start,
        val_end,
        paired_id: None,
    }
}

pub(crate) fn is_firebase_public_web_config_around(
    text: &str,
    line_start: usize,
    line_end: usize,
) -> bool {
    let bytes = text.as_bytes();
    let mut back_start = line_start.min(bytes.len());
    for _ in 0..5 {
        if back_start == 0 {
            break;
        }
        back_start =
            memchr::memrchr(b'\n', &bytes[..back_start.saturating_sub(1)]).map_or(0, |p| p + 1);
    }
    let mut fwd_end = line_end.min(bytes.len());
    for _ in 0..5 {
        if fwd_end >= bytes.len() {
            break;
        }
        if bytes[fwd_end] == b'\r' {
            fwd_end += 1;
        }
        if fwd_end < bytes.len() && bytes[fwd_end] == b'\n' {
            fwd_end += 1;
        }
        if fwd_end >= bytes.len() {
            break;
        }
        fwd_end = memchr::memchr(b'\n', &bytes[fwd_end..]).map_or(bytes.len(), |p| fwd_end + p);
    }
    let contains_ci = |hay: &[u8], needle: &[u8]| {
        hay.len() >= needle.len()
            && hay
                .windows(needle.len())
                .any(|w| w.eq_ignore_ascii_case(needle))
    };
    text[back_start..fwd_end].lines().any(|l| {
        let lb = l.as_bytes();
        contains_ci(lb, b"authdomain")
            || contains_ci(lb, b".firebaseapp.com")
            || contains_ci(lb, b"messagingsenderid")
            || contains_ci(lb, b"measurementid")
    })
}

pub fn base62_encode_6(mut val: u32) -> [u8; 6] {
    const ALPHABET: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut out = [b'0'; 6];
    for idx in (0..6).rev() {
        out[idx] = ALPHABET[(val % 62) as usize];
        val /= 62;
    }
    out
}

pub fn is_valid_github_token_crc32(token: &str) -> bool {
    let bytes = token.as_bytes();
    if bytes.len() != 40 {
        return false;
    }
    let entropy = &bytes[4..34];
    let expected = base62_encode_6(crc32fast::hash(entropy));
    &bytes[34..40] == expected.as_slice()
}

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};

use aho_corasick::AhoCorasick;
use regex::Regex;
use zeroize::{Zeroize, Zeroizing};

use crate::ast_filter::AstContextMap;
use crate::context_filter::{
    AstContext, CandidateContext, KeySignal, SurfaceKind, is_likely_real_secret,
    is_natural_language_identifier,
};
use crate::extractors::structured::{extract_structured_secret_entries, is_structured_config_ext};
use crate::filters::{
    has_gitleaks_stopword, is_indirect_reference, is_likely_id_string, is_local_dummy_db_uri,
    is_sequential_string, is_templated_secret,
};
use crate::model::{FindingCategory, RawFinding, Severity};
use crate::rule_pack::RulePack;
use crate::security::{mask_context_line_with_spans, mask_secret};
use crate::targets::{is_manual_memo_priority_dir, with_ascii_lower};

const AI_CLI_SESSION_RULE_ID: &str = "secret.ai_cli_session_token";
const AI_CLI_SESSION_RULE_NAME: &str = "AI CLI 로컬 로그인 세션 토큰 (실제 평문 자격증명)";
const AI_CLI_SESSION_REMEDIATION: &str = "실제 로그인된 AI CLI 세션 토큰(JWT/OAuth)이 평문으로 저장된 파일입니다. 해당 도구 사용 중이라면 정상 생성 파일이나, 유출 우려 시 로그아웃·재로그인(토큰 갱신) 후 불필요한 PC에서는 삭제하세요.";

const B_AWS_ACCESS: u64 = 1 << 0;
const B_AWS_SECRET: u64 = 1 << 1;
const B_GITHUB_CLASSIC: u64 = 1 << 2;
const B_GITHUB_FINE: u64 = 1 << 3;
const B_GITLAB: u64 = 1 << 4;
const B_SLACK: u64 = 1 << 5;
const B_OPENAI: u64 = 1 << 6;
const B_ANTHROPIC: u64 = 1 << 7;
const B_GOOGLE_API: u64 = 1 << 8;
const B_GOOGLE_OAUTH: u64 = 1 << 9;
const B_HF: u64 = 1 << 10;
const B_NPM_TOK: u64 = 1 << 11;
const B_STRIPE: u64 = 1 << 12;
const B_SENDGRID: u64 = 1 << 13;
const B_TELEGRAM: u64 = 1 << 14;
const B_PYPI: u64 = 1 << 15;
const B_DOCKER: u64 = 1 << 16;
const B_SUPABASE: u64 = 1 << 17;
const B_DATABRICKS: u64 = 1 << 18;
const B_PAYMENT_SK: u64 = 1 << 19;
const B_VAULT: u64 = 1 << 20;
const B_LINEAR: u64 = 1 << 21;
const B_NOTION: u64 = 1 << 22;
const B_NOTION_LEGACY: u64 = 1 << 23;
const B_GROQ: u64 = 1 << 24;
const B_PERPLEXITY: u64 = 1 << 25;
const B_XAI: u64 = 1 << 26;
const B_DISCORD: u64 = 1 << 27;
const B_NPM_AUTH: u64 = 1 << 28;
const B_PRIVATE_KEY: u64 = 1 << 29;
const B_WIREGUARD: u64 = 1 << 30;
const B_AZURE_KEY: u64 = 1 << 31;
const B_URI: u64 = 1 << 32;
const B_FILEZILLA: u64 = 1 << 33;
const B_REMOTE_PASS: u64 = 1 << 34;
const B_JWT: u64 = 1 << 35;
const B_GCP_SA: u64 = 1 << 36;
const B_EN: u64 = 1 << 37;
const B_KO: u64 = 1 << 38;
const B_PACK: u64 = 1 << 39;

const B_VENDOR_ANY: u64 = B_GITHUB_FINE
    | B_GITLAB
    | B_SLACK
    | B_OPENAI
    | B_ANTHROPIC
    | B_GOOGLE_API
    | B_GOOGLE_OAUTH
    | B_HF
    | B_NPM_TOK
    | B_STRIPE
    | B_SENDGRID
    | B_TELEGRAM
    | B_PYPI
    | B_DOCKER
    | B_SUPABASE
    | B_DATABRICKS
    | B_PAYMENT_SK
    | B_VAULT
    | B_LINEAR
    | B_NOTION
    | B_NOTION_LEGACY
    | B_GROQ
    | B_PERPLEXITY
    | B_XAI;

const B_STRUCT_ANY: u64 = B_DISCORD
    | B_NPM_AUTH
    | B_PRIVATE_KEY
    | B_WIREGUARD
    | B_AZURE_KEY
    | B_URI
    | B_FILEZILLA
    | B_REMOTE_PASS
    | B_JWT;

#[derive(Clone, Copy)]
struct ScanLineFlags {
    is_shell_history: bool,
    is_remote_tool: bool,
    is_diagnostic_log: bool,
    now_secs: u64,
}

struct LineHit {
    severity: Severity,
    category: FindingCategory,
    rule_id: String,
    rule_name: String,
    location_kind: &'static str,
    remediation_hint: String,
    val_start: usize,
    val_end: usize,
    paired_id: Option<String>,
}

pub struct RuleEngine {
    pack: RulePack,
    ephemeral_salt: RwLock<Zeroizing<[u8; 32]>>,
    prefilter: AhoCorasick,
    prefilter_masks: Vec<u64>,
    prefilter_pack_masks: Vec<u64>,
    aws_access_key: Regex,
    aws_secret_key: Regex,
    github_classic: Regex,
    github_fine: Regex,
    gitlab_pat: Regex,
    slack_token: Regex,
    openai_key: Regex,
    anthropic_key: Regex,
    google_api_key: Regex,
    google_oauth_secret: Regex,
    hf_token: Regex,
    npm_token: Regex,
    stripe_live_key: Regex,
    sendgrid_key: Regex,
    telegram_bot_token: Regex,
    discord_webhook: Regex,
    pypi_token: Regex,
    docker_pat: Regex,
    supabase_token: Regex,
    databricks_pat: Regex,
    payment_live_sk: Regex,
    private_key_header: Regex,
    putty_header: Regex,
    wireguard_private_key: Regex,
    npm_auth_token: Regex,
    vault_token: Regex,
    linear_api_key: Regex,
    notion_token: Regex,
    notion_legacy_token: Regex,
    groq_api_key: Regex,
    perplexity_api_key: Regex,
    xai_api_key: Regex,
    azure_account_key: Regex,
    db_uri: Regex,
    http_basic_auth_url: Regex,
    jwt_token: Regex,
    generic_en_assign: Regex,
    generic_ko_assign: Regex,
    explicit_id_assign: Regex,
    explicit_pw_assign: Regex,
    xshell_pass: Regex,
    filezilla_pass: Regex,
    winscp_pass: Regex,
    table_account_hdr: Regex,
    table_password_hdr: Regex,
    memo_ipv4: Regex,
    memo_email: Regex,
    memo_account: Regex,
    memo_id_assign: Regex,
    memo_service_en: Regex,
    memo_service_ko: AhoCorasick,
    uuid_re: Regex,
    semver_re: Regex,
}

impl Default for RuleEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for RuleEngine {
    fn drop(&mut self) {
        self.zeroize_ephemeral_salt();
    }
}

impl RuleEngine {
    pub fn new() -> Self {
        Self::with_rule_pack(RulePack::builtin_default())
    }

    /// Creates an O(1) per-scan view sharing immutable compiled regex NFAs and Aho-Corasick
    /// automatons via internal `Arc`s while starting with empty `Regex` `Pool<Cache>` scratch
    /// pools and a zeroed ephemeral salt. Dropping the returned instance at scan end immediately
    /// frees all multi-thread lazy-DFA caches accumulated during the scan.
    pub fn fresh_scan_instance(&self) -> Self {
        Self {
            pack: self.pack.clone(),
            ephemeral_salt: RwLock::new(Zeroizing::new([0u8; 32])),
            prefilter: self.prefilter.clone(),
            prefilter_masks: self.prefilter_masks.clone(),
            prefilter_pack_masks: self.prefilter_pack_masks.clone(),
            aws_access_key: self.aws_access_key.clone(),
            aws_secret_key: self.aws_secret_key.clone(),
            github_classic: self.github_classic.clone(),
            github_fine: self.github_fine.clone(),
            gitlab_pat: self.gitlab_pat.clone(),
            slack_token: self.slack_token.clone(),
            openai_key: self.openai_key.clone(),
            anthropic_key: self.anthropic_key.clone(),
            google_api_key: self.google_api_key.clone(),
            google_oauth_secret: self.google_oauth_secret.clone(),
            hf_token: self.hf_token.clone(),
            npm_token: self.npm_token.clone(),
            stripe_live_key: self.stripe_live_key.clone(),
            sendgrid_key: self.sendgrid_key.clone(),
            telegram_bot_token: self.telegram_bot_token.clone(),
            discord_webhook: self.discord_webhook.clone(),
            pypi_token: self.pypi_token.clone(),
            docker_pat: self.docker_pat.clone(),
            supabase_token: self.supabase_token.clone(),
            databricks_pat: self.databricks_pat.clone(),
            payment_live_sk: self.payment_live_sk.clone(),
            private_key_header: self.private_key_header.clone(),
            putty_header: self.putty_header.clone(),
            wireguard_private_key: self.wireguard_private_key.clone(),
            npm_auth_token: self.npm_auth_token.clone(),
            vault_token: self.vault_token.clone(),
            linear_api_key: self.linear_api_key.clone(),
            notion_token: self.notion_token.clone(),
            notion_legacy_token: self.notion_legacy_token.clone(),
            groq_api_key: self.groq_api_key.clone(),
            perplexity_api_key: self.perplexity_api_key.clone(),
            xai_api_key: self.xai_api_key.clone(),
            azure_account_key: self.azure_account_key.clone(),
            db_uri: self.db_uri.clone(),
            http_basic_auth_url: self.http_basic_auth_url.clone(),
            jwt_token: self.jwt_token.clone(),
            generic_en_assign: self.generic_en_assign.clone(),
            generic_ko_assign: self.generic_ko_assign.clone(),
            explicit_id_assign: self.explicit_id_assign.clone(),
            explicit_pw_assign: self.explicit_pw_assign.clone(),
            xshell_pass: self.xshell_pass.clone(),
            filezilla_pass: self.filezilla_pass.clone(),
            winscp_pass: self.winscp_pass.clone(),
            table_account_hdr: self.table_account_hdr.clone(),
            table_password_hdr: self.table_password_hdr.clone(),
            memo_ipv4: self.memo_ipv4.clone(),
            memo_email: self.memo_email.clone(),
            memo_account: self.memo_account.clone(),
            memo_id_assign: self.memo_id_assign.clone(),
            memo_service_en: self.memo_service_en.clone(),
            memo_service_ko: self.memo_service_ko.clone(),
            uuid_re: self.uuid_re.clone(),
            semver_re: self.semver_re.clone(),
        }
    }

    pub fn with_rule_pack(pack: RulePack) -> Self {
        let keyword_specs: &[(&str, u64)] = &[
            ("akia", B_AWS_ACCESS),
            ("asia", B_AWS_ACCESS),
            ("agpa", B_AWS_ACCESS),
            ("aida", B_AWS_ACCESS),
            ("aroa", B_AWS_ACCESS),
            ("aipa", B_AWS_ACCESS),
            ("anpa", B_AWS_ACCESS),
            ("anva", B_AWS_ACCESS),
            ("aws_secret", B_AWS_SECRET | B_EN),
            ("aws-secret", B_AWS_SECRET | B_EN),
            ("awssecret", B_AWS_SECRET | B_EN),
            ("ghp_", B_GITHUB_CLASSIC),
            ("gho_", B_GITHUB_CLASSIC),
            ("ghu_", B_GITHUB_CLASSIC),
            ("ghs_", B_GITHUB_CLASSIC),
            ("ghr_", B_GITHUB_CLASSIC),
            ("github_pat_", B_GITHUB_FINE),
            ("glpat-", B_GITLAB),
            ("xox", B_SLACK),
            ("sk-", B_OPENAI | B_ANTHROPIC),
            ("sk_live_", B_STRIPE),
            ("rk_live_", B_STRIPE),
            ("sg.", B_SENDGRID),
            (":aa", B_TELEGRAM),
            ("pypi-", B_PYPI),
            ("dckr_pat_", B_DOCKER),
            ("sbp_", B_SUPABASE),
            ("dapi", B_DATABRICKS),
            ("live_sk_", B_PAYMENT_SK),
            ("aiza", B_GOOGLE_API),
            ("hf_", B_HF),
            ("npm_", B_NPM_TOK),
            ("hvs.", B_VAULT),
            ("lin_api_", B_LINEAR),
            ("ntn_", B_NOTION),
            ("secret_", B_NOTION_LEGACY | B_EN),
            ("gocspx-", B_GOOGLE_OAUTH),
            ("gsk_", B_GROQ),
            ("pplx-", B_PERPLEXITY),
            ("xai-", B_XAI),
            ("webhooks/", B_DISCORD),
            ("_authtoken", B_NPM_AUTH | B_EN),
            ("-----begin", B_PRIVATE_KEY),
            ("putty-user-key-file", B_PRIVATE_KEY),
            ("accountkey=", B_AZURE_KEY | B_EN),
            ("://", B_URI),
            ("<pass", B_FILEZILLA),
            ("eyj", B_JWT),
            ("password", B_EN | B_REMOTE_PASS),
            ("passwd", B_EN),
            ("pwd", B_EN),
            ("_pass", B_EN),
            ("-pass", B_EN),
            ("dbpass", B_EN),
            ("passphrase", B_EN),
            ("secret", B_EN),
            ("token", B_EN),
            ("api_key", B_EN),
            ("apikey", B_EN),
            ("access_key", B_EN),
            ("accesskey", B_EN),
            ("private_key", B_EN | B_GCP_SA),
            ("privatekey", B_EN | B_WIREGUARD),
            ("master_key", B_EN),
            ("masterkey", B_EN),
            ("encryption_key", B_EN),
            ("encryptionkey", B_EN),
            ("signing_key", B_EN),
            ("signingkey", B_EN),
            ("service_role_key", B_EN),
            ("service_key", B_EN),
            ("auth_key", B_EN),
            ("비밀번호", B_KO),
            ("패스워드", B_KO),
            ("비번", B_KO),
            ("암호", B_KO),
            ("인증키", B_KO),
            ("접속키", B_KO),
            ("시크릿", B_KO),
            ("pw", B_KO | B_EN),
            ("p/w", B_KO),
            ("pass", B_EN),
            ("service_account", B_GCP_SA),
            ("private_key_id", B_GCP_SA),
            ("connectionstring", B_EN),
            ("connstr", B_EN),
        ];
        let mut kw_map: BTreeMap<String, (u64, u64)> = BTreeMap::new();
        for &(k, m) in keyword_specs {
            let entry = kw_map.entry(k.to_ascii_lowercase()).or_insert((0, 0));
            entry.0 |= m;
        }
        let many_pack_rules = pack.rules.len() > 64;
        for (rule_idx, rule) in pack.rules.iter().enumerate() {
            let pack_bit = if many_pack_rules {
                u64::MAX
            } else {
                1u64 << rule_idx
            };
            for kw in &rule.keywords {
                let entry = kw_map.entry(kw.clone()).or_insert((0, 0));
                entry.0 |= B_PACK;
                entry.1 |= pack_bit;
            }
        }
        let keywords: Vec<String> = kw_map.keys().cloned().collect();
        let prefilter_masks: Vec<u64> = kw_map.values().map(|&(m, _)| m).collect();
        let prefilter_pack_masks: Vec<u64> = kw_map.values().map(|&(_, pm)| pm).collect();
        let prefilter = AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build(&keywords)
            .expect("valid prefilter keywords");
        let mut ephemeral_salt = Zeroizing::new([0u8; 32]);
        let _ = getrandom::fill(&mut *ephemeral_salt);

        Self {
            pack,
            ephemeral_salt: RwLock::new(ephemeral_salt),
            prefilter,
            prefilter_masks,
            prefilter_pack_masks,
            aws_access_key: Regex::new(
                r"\b((?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16})\b",
            )
            .unwrap(),
            aws_secret_key: Regex::new(
                r#"(?i)(?:aws[_-]?secret[_-]?(?:access[_-]?)?key)["']?\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})(?:["'\s,;]|$)"#,
            )
            .unwrap(),
            github_classic: Regex::new(r"\b(gh[pousr]_[A-Za-z0-9]{36})\b").unwrap(),
            github_fine: Regex::new(r"\b(github_pat_[A-Za-z0-9_]{82})\b").unwrap(),
            gitlab_pat: Regex::new(r"\b(glpat-[A-Za-z0-9_\-]{20,})\b").unwrap(),
            slack_token: Regex::new(
                r"\b(xox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{20,}|xox[baprs]-[0-9A-Za-z]{10,}-[0-9A-Za-z\-]{14,})\b",
            )
            .unwrap(),
            openai_key: Regex::new(
                r"\b(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{32,}|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}|sk-[A-Za-z0-9]{48})\b",
            )
            .unwrap(),
            anthropic_key: Regex::new(
                r"\b(sk-ant-(?:api|admin|oat|ort)[0-9]{2}-[A-Za-z0-9_\-]{40,})\b",
            )
            .unwrap(),
            google_api_key: Regex::new(r"\b(AIza[0-9A-Za-z_\-]{35})\b").unwrap(),
            google_oauth_secret: Regex::new(r"\b(GOCSPX-[A-Za-z0-9_\-]{28})\b").unwrap(),
            hf_token: Regex::new(r"\b(hf_[A-Za-z0-9]{30,})\b").unwrap(),
            npm_token: Regex::new(r"\b(npm_[A-Za-z0-9]{36})\b").unwrap(),
            stripe_live_key: Regex::new(r"\b((?:sk|rk)_live_[0-9A-Za-z]{24,})\b").unwrap(),
            sendgrid_key: Regex::new(r"\b(SG\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{30,})\b")
                .unwrap(),
            telegram_bot_token: Regex::new(r"\b(\d{8,10}:AA[A-Za-z0-9_\-]{33})\b").unwrap(),
            discord_webhook: Regex::new(
                r"(?i)discord(?:app)?\.com/api/webhooks/\d+/([A-Za-z0-9_\-]{50,})",
            )
            .unwrap(),
            pypi_token: Regex::new(r"\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,})\b").unwrap(),
            docker_pat: Regex::new(r"\b(dckr_pat_[A-Za-z0-9_\-]{24,})\b").unwrap(),
            supabase_token: Regex::new(r"\b(sbp_[a-f0-9]{40})\b").unwrap(),
            databricks_pat: Regex::new(r"\b(dapi[a-f0-9]{32})\b").unwrap(),
            payment_live_sk: Regex::new(r"\b(live_sk_[A-Za-z0-9_\-]{20,})\b").unwrap(),
            private_key_header: Regex::new(
                r"(-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----)",
            )
            .unwrap(),
            putty_header: Regex::new(r"(PuTTY-User-Key-File-[23]:)").unwrap(),
            wireguard_private_key: Regex::new(
                r"(?i)^\s*PrivateKey\s*=\s*([A-Za-z0-9+/]{42,43}=)\s*$",
            )
            .unwrap(),
            npm_auth_token: Regex::new(
                r"//[^\s]+/:_authToken=([A-Za-z0-9._\-]{16,})",
            )
            .unwrap(),
            vault_token: Regex::new(r"\b(hvs\.[A-Za-z0-9_\-]{24,})\b").unwrap(),
            linear_api_key: Regex::new(r"\b(lin_api_[A-Za-z0-9]{40})\b").unwrap(),
            notion_token: Regex::new(r"\b(ntn_[A-Za-z0-9]{40,})\b").unwrap(),
            notion_legacy_token: Regex::new(r"\b(secret_[A-Za-z0-9]{43})\b").unwrap(),
            groq_api_key: Regex::new(r"\b(gsk_[A-Za-z0-9]{48,})\b").unwrap(),
            perplexity_api_key: Regex::new(r"\b(pplx-[A-Za-z0-9]{48})\b").unwrap(),
            xai_api_key: Regex::new(r"\b(xai-[A-Za-z0-9]{60,})\b").unwrap(),
            azure_account_key: Regex::new(r"(?i)AccountKey=([A-Za-z0-9+/=]{40,})").unwrap(),
            db_uri: Regex::new(
                r#"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql|oracle|jdbc:[a-z0-9]+)://([^\s:/@'"]*):([^\s/@'"]{3,})@([^\s/'"]+)"#,
            )
            .unwrap(),
            http_basic_auth_url: Regex::new(
                r#"(?i)\bhttps?://([^\s:/@'"]+):([^\s/@'"]{6,})@(\[[0-9a-fA-F:]+\]|[A-Za-z0-9.\-]+)"#,
            )
            .unwrap(),
            jwt_token: Regex::new(
                r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b",
            )
            .unwrap(),
            generic_en_assign: Regex::new(
                r#"(?i)(?:^|[\s"'(\[{,;])((?:(?:[A-Za-z0-9.\-]*[_.\-])?(?:password|passwd|pwd|passphrase)|[A-Za-z0-9.\-]+[_.\-](?:pass|pw)|(?:[A-Za-z0-9.\-]*[_.\-])?(?:secret|secret_?key|client_?secret|app_?secret|jwt_?secret|session_?secret|auth_?secret|webhook_?secret|signing_?secret|cookie_?secret|api_?key|access_?key|private_?key|master_?key|encryption_?key|signing_?key|service_?role_?key|service_?key|auth_?key|(?:auth|oauth|access|refresh|api|bot|bearer|private|session|webhook|signing|vault|pat|npm|github|gitlab|slack|vercel|cloudflare|supabase|sentry)_?token|token)|pw|pass|(?-i:[a-z][A-Za-z0-9]{0,32}(?:Password|Passwd|Pwd|Pw|Passphrase|SecretKey|ClientSecret|ApiKey|AccessKey|PrivateKey|EncryptionKey|MasterKey|SigningKey|AuthKey|AuthToken|AccessToken|RefreshToken|ApiToken|PrivateToken|BotToken|BearerToken|Secret))))(?:\\?["'])?\s*[:=]\s*(?:\\?(["']))?([^\s"'#,;}\]]{6,})["']?"#,
            )
            .unwrap(),
            generic_ko_assign: Regex::new(
                r#"(?:(?:비밀번호|패스워드|초기비번|관리자비번|접속암호|접속비번|비번)(?:\([^)\r\n]{1,16}\))?(?:\s*[:=]\s*|(?:은|는)?\s+)|(?:^|[\s,/|(\[-])(?:암호|인증키|접속키|시크릿키?)(?:\([^)\r\n]{1,16}\))?\s*[:=]\s*|(?:^|[\s"'(\[{,;|/])[Pp]/?[Ww](?:\([^)\r\n]{1,16}\))?\s*[:=]\s*)["'(\[]?([^\s"',;|`·()\[\]{}]{4,})["')\]]?"#,
            )
            .unwrap(),
            explicit_id_assign: Regex::new(
                r#"(?i)(?:^|[\s"'(\[{,;|/·\-•*])(?:아이디|계정명?|로그인\s*id|사용자\s*id|사용자명|사번|i/?d|(?:[A-Za-z0-9_]+_)?user(?:_?id|_?name|name)?|(?:[A-Za-z0-9_]+_)?login(?:_?id)?|(?:[A-Za-z0-9_]+_)?account(?:_?(?:id|name))?)(?:\([^)\r\n]{1,16}\))?["']?\s*[:=]\s*["']?([^\s"',;|`()\[\]{}]{2,64})["']?"#,
            )
            .unwrap(),
            explicit_pw_assign: Regex::new(
                r#"(?i)(?:^|[\s"'(\[{,;|/·\-•*])(?:비밀번호|패스워드|초기비번|관리자비번|접속비번|접속암호|비번|암호|p/?w|pwd|passwd|password|passphrase|pass|user_?pw)(?:\([^)\r\n]{1,16}\))?\s*[:=]\s*["']?([^\s"',;|`()\[\]{}]{3,64})["']?"#,
            )
            .unwrap(),
            xshell_pass: Regex::new(r"(?i)^Password=([^\r\n]{4,})").unwrap(),
            filezilla_pass: Regex::new(
                r#"(?i)<Pass(?:\s+encoding="[^"]*")?>([^<]{4,})</Pass>"#,
            )
            .unwrap(),
            winscp_pass: Regex::new(r"(?i)^Password=([0-9A-Fa-f]{12,})").unwrap(),
            table_account_hdr: Regex::new(
                r"(?i)^(?:아이디|계정|계정명|사용자|사용자명|사용자id|로그인id|사번|id|user|userid|user_id|username|user_name|account|login|login_id)$",
            )
            .unwrap(),
            table_password_hdr: Regex::new(
                r"(?i)^(?:비밀번호|패스워드|비번|초기비번|접속암호|접속비번|현재비번|변경비번|암호|p/w|pw|password|passwd|pwd|pass|user_pw)$",
            )
            .unwrap(),
            memo_ipv4: Regex::new(
                r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b",
            )
            .unwrap(),
            memo_email: Regex::new(
                r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}",
            )
            .unwrap(),
            memo_account: Regex::new(
                r"(?i)(?:^|[\s,/|])(?:root|admin|administrator|sa|sys|oracle|postgres|mysql|ubuntu|ec2-user|관리자|계정|어드민)(?:$|[\s:/|,=])",
            )
            .unwrap(),
            memo_id_assign: Regex::new(r"(?i)\b(?:id|user(?:name)?|login)\s*[:=]").unwrap(),
            memo_service_en: Regex::new(
                r"(?i)\b(?:erp|vpn|gw|jira|confluence|notion|slack|gitlab|github|jenkins|wiki|nas|rdp|ssh|ftp|sftp|wifi|wi-fi|was|aws|gcp|azure|portal|intranet|webmail|login)\b",
            )
            .unwrap(),
            memo_service_ko: AhoCorasick::builder()
                .build([
                    "그룹웨어",
                    "사내포털",
                    "포털",
                    "인트라넷",
                    "웹메일",
                    "사내메일",
                    "메일",
                    "지라",
                    "컨플루언스",
                    "노션",
                    "슬랙",
                    "깃랩",
                    "깃허브",
                    "젠킨스",
                    "위키",
                    "방화벽",
                    "나스",
                    "원격",
                    "공유기",
                    "와이파이",
                    "도메인",
                    "호스팅",
                    "운영서버",
                    "개발서버",
                    "스테이징",
                    "테스트서버",
                    "서버",
                    "오라클",
                    "네이버",
                    "카카오",
                    "구글",
                    "아이디",
                    "로그인",
                    "비밀번호",
                    "패스워드",
                    "비번",
                    "암호",
                ])
                .expect("valid Korean workplace service keywords"),
            uuid_re: Regex::new(
                r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
            )
            .unwrap(),
            semver_re: Regex::new(
                r"(?i)^v?\d+\.\d+(?:\.\d+)?(?:-[0-9a-z.\-]+)?(?:\+[0-9a-z.\-]+)?$",
            )
            .unwrap(),
        }
    }

    pub fn has_keywordless_pack_rules(&self) -> bool {
        self.pack.has_keywordless_rules()
    }

    pub fn prefilter_matches_bytes(&self, bytes: &[u8]) -> bool {
        self.pack.has_keywordless_rules() || self.prefilter.is_match(bytes)
    }

    pub fn rotate_ephemeral_salt(&self) {
        if let Ok(mut guard) = self.ephemeral_salt.write() {
            let _ = getrandom::fill(&mut **guard);
        }
    }

    pub fn zeroize_ephemeral_salt(&self) {
        if let Ok(mut guard) = self.ephemeral_salt.write() {
            guard.as_mut_slice().zeroize();
        }
    }

    pub fn is_ephemeral_salt_zeroed(&self) -> bool {
        self.ephemeral_salt
            .read()
            .is_ok_and(|guard| guard.iter().all(|&b| b == 0))
    }

    fn secret_fingerprint(&self, raw: &str) -> Option<u64> {
        if !is_eligible_for_reuse_fingerprint(raw) {
            return None;
        }
        let guard = self.ephemeral_salt.read().ok()?;
        if guard.iter().all(|&b| b == 0) {
            return None;
        }
        Some(crate::sha256::salted_u64(&guard, raw.trim().as_bytes()))
    }

    /// Stage 1: Attacker-style filename/path classification before reading content.
    pub fn scan_filename(&self, path: &Path) -> Option<RawFinding> {
        let name = path.file_name()?.to_string_lossy();
        let lower = name.to_ascii_lowercase();
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .unwrap_or_default();

        // 1. .env* files (skip safe example templates)
        let is_env_name = (lower == ".env"
            || lower == ".envrc"
            || lower.starts_with(".env.")
            || lower.starts_with(".env_")
            || lower.starts_with(".env-")
            || ext == "env")
            && !is_safe_env_template(&lower);
        if is_env_name {
            return Some(RawFinding {
                severity: Severity::High,
                category: FindingCategory::CredentialFile,
                rule_id: "file.env".to_string(),
                rule_name: "환경변수 자격증명 파일 (.env)".to_string(),
                location: "파일명".to_string(),
                masked_match: name.into_owned(),
                paired_id: None,
                remediation_hint: "사용 중인 API 키·DB 비밀번호를 폐기/재발급한 뒤 파일 내 민감값을 제거하세요.".to_string(),
                secret_fp: None,
            });
        }

        // 2. Credential config files (avoid allocating norm_path unless filename is a candidate)
        let is_exact_cred_file = matches!(
            lower.as_str(),
            ".npmrc"
                | ".pypirc"
                | ".netrc"
                | "_netrc"
                | ".pgpass"
                | "pgpass.conf"
                | ".my.cnf"
                | ".vault-token"
                | ".git-credentials"
                | "settings-security.xml"
                | "terraform.tfvars"
                | "credentials.tfrc.json"
                | "rclone.conf"
                | ".s3cfg"
                | ".boto"
                | ".dockercfg"
                | "ngrok.yml"
                | "application_default_credentials.json"
                | "secrets.yml"
                | "secrets.yaml"
                | "secrets.json"
                | "kubeconfig"
        );
        let is_path_cred_candidate = matches!(
            lower.as_str(),
            "credentials"
                | "credentials.toml"
                | "config"
                | "hosts.yml"
                | "auth.json"
                | ".credentials.json"
                | "credentials.json"
        );
        if is_exact_cred_file || is_path_cred_candidate {
            let norm_path = path.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
            let is_extension_or_dep =
                norm_path.contains("/extensions/") || norm_path.contains("/node_modules/");
            let path_matched = norm_path.ends_with("/.aws/credentials")
                || norm_path.ends_with("/.kube/config")
                || norm_path.ends_with("/gh/hosts.yml")
                || norm_path.ends_with("/github cli/hosts.yml")
                || norm_path.ends_with("/.cargo/credentials")
                || norm_path.ends_with("/.cargo/credentials.toml")
                || norm_path.ends_with("/.composer/auth.json")
                || norm_path.ends_with("/.gem/credentials")
                || norm_path.ends_with("/.claude/.credentials.json")
                || norm_path.ends_with("/.claude/credentials.json");
            if !is_extension_or_dep && (is_exact_cred_file || path_matched) {
                if norm_path.ends_with("/.claude/.credentials.json")
                    || norm_path.ends_with("/.claude/credentials.json")
                {
                    return Some(RawFinding {
                        severity: Severity::High,
                        category: FindingCategory::CredentialFile,
                        rule_id: AI_CLI_SESSION_RULE_ID.to_string(),
                        rule_name: AI_CLI_SESSION_RULE_NAME.to_string(),
                        location: "인증 파일명".to_string(),
                        masked_match: name.into_owned(),
                        paired_id: None,
                        remediation_hint: AI_CLI_SESSION_REMEDIATION.to_string(),
                        secret_fp: None,
                    });
                }
                return Some(RawFinding {
                    severity: Severity::High,
                    category: FindingCategory::CredentialFile,
                    rule_id: "file.credential_config".to_string(),
                    rule_name: "CLI·클라우드·DB 자격증명 설정 파일".to_string(),
                    location: "파일명".to_string(),
                    masked_match: name.into_owned(),
                    paired_id: None,
                    remediation_hint: "저장된 액세스 키/토큰/DB 비밀번호를 재발급하고 불필요한 평문 자격증명 파일을 정리하세요.".to_string(),
                    secret_fp: None,
                });
            }
        }

        // 3. Private keys & certificates (skip .pub public keys and CA bundles)
        if ext != "pub"
            && !lower.contains("cacert")
            && !lower.contains("ca-bundle")
            && !lower.contains("root-ca")
            && (matches!(
                lower.as_str(),
                "id_rsa" | "id_ed25519" | "id_ecdsa" | "id_dsa"
            ) || lower.starts_with("id_rsa_")
                || lower.starts_with("id_ed25519_")
                || matches!(
                    ext.as_str(),
                    "pem" | "key" | "ppk" | "p12" | "pfx" | "jks" | "keystore"
                ))
        {
            return Some(RawFinding {
                severity: Severity::Critical,
                category: FindingCategory::PrivateKeyCert,
                rule_id: "file.private_key".to_string(),
                rule_name: "SSH 개인키 / 인증서 파일".to_string(),
                location: "파일명".to_string(),
                masked_match: name.into_owned(),
                paired_id: None,
                remediation_hint: "서버/서비스에 등록된 기존 SSH 키·인증서를 폐기하고 신규 발급 후 교체하세요.".to_string(),
                secret_fp: None,
            });
        }

        // 4. Remote access / DB / API client credential stores
        if matches!(ext.as_str(), "xsh" | "xfp" | "rdg")
            || matches!(
                lower.as_str(),
                "sitemanager.xml"
                    | "recentservers.xml"
                    | "credentials-config.json"
                    | "mobaxterm.ini"
                    | "winscp.ini"
                    | "confcons.xml"
                    | "portable_settings.txt"
            )
            || lower.ends_with(".postman_environment.json")
        {
            return Some(RawFinding {
                severity: Severity::Critical,
                category: FindingCategory::RemoteDbTool,
                rule_id: "file.remote_db_tool".to_string(),
                rule_name: "원격·DB·API 툴 저장 자격증명 파일".to_string(),
                location: "파일명".to_string(),
                masked_match: name.into_owned(),
                paired_id: None,
                remediation_hint: "Xshell/FileZilla/DBeaver/RDP 등에 저장된 접속 비밀번호를 삭제하고 해당 서버·DB 계정을 즉시 변경하세요.".to_string(),
                secret_fp: None,
            });
        }

        // 5. Korean/English suspicious password document filenames
        let is_doc_or_archive = ext.is_empty()
            || matches!(
                ext.as_str(),
                "txt"
                    | "md"
                    | "csv"
                    | "tsv"
                    | "log"
                    | "ini"
                    | "conf"
                    | "json"
                    | "yaml"
                    | "yml"
                    | "xml"
                    | "xlsx"
                    | "xls"
                    | "docx"
                    | "doc"
                    | "pptx"
                    | "ppt"
                    | "hwp"
                    | "hwpx"
                    | "pdf"
                    | "zip"
                    | "7z"
                    | "rar"
                    | "odt"
                    | "ods"
                    | "rtf"
            );
        if is_doc_or_archive {
            let suspicious_name_tokens = [
                "비밀번호",
                "패스워드",
                "비번",
                "계정정보",
                "접속정보",
                "암호목록",
                "계정목록",
                "password",
                "passwd",
                "credential",
                "apikey",
                "api_key",
                "account_list",
            ];
            if suspicious_name_tokens.iter().any(|tok| lower.contains(tok))
                && !is_excluded_doc_filename(&lower)
            {
                let norm_path = path.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
                let is_hidden_app_config_dir = norm_path.contains("/.config/")
                    || norm_path.contains("/.local/")
                    || norm_path.contains("/.cache/")
                    || norm_path.contains("/appdata/")
                    || norm_path.contains("/library/application support/");
                if !is_hidden_app_config_dir {
                    return Some(RawFinding {
                        severity: Severity::High,
                        category: FindingCategory::PasswordDocument,
                        rule_id: "file.password_filename".to_string(),
                        rule_name: "비밀번호·계정 정보 의심 파일명".to_string(),
                        location: "파일명".to_string(),
                        masked_match: name.into_owned(),
                        paired_id: None,
                        remediation_hint: "파일 내 기록된 비밀번호를 변경한 뒤 보안 공지에 따라 PC에서 영구 삭제하세요.".to_string(),
                        secret_fp: None,
                    });
                }
            }
        }

        None
    }

    /// Stage 2 + Stage 3 (high-precision default; opt-in `allow_wide_memo` adds unlabeled memo heuristics).
    pub fn scan_text(
        &self,
        path: &Path,
        section_label: Option<&str>,
        text: &str,
        file_size: u64,
        allow_wide_memo: bool,
        custom_keywords: &[String],
    ) -> Vec<RawFinding> {
        self.scan_text_with_options(
            path,
            section_label,
            text,
            file_size,
            allow_wide_memo,
            custom_keywords,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn scan_text_with_options(
        &self,
        path: &Path,
        section_label: Option<&str>,
        text: &str,
        file_size: u64,
        allow_wide_memo: bool,
        custom_keywords: &[String],
        include_test_files: bool,
    ) -> Vec<RawFinding> {
        let mut findings = Vec::new();
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .unwrap_or_default();
        let file_name_lower = path
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| n.to_ascii_lowercase())
            .unwrap_or_default();
        let is_shell_history = matches!(
            file_name_lower.as_str(),
            ".bash_history" | ".zsh_history" | "consolehost_history.txt"
        );
        let is_remote_tool = matches!(ext.as_str(), "xsh" | "xfp" | "rdg")
            || matches!(
                file_name_lower.as_str(),
                "sitemanager.xml"
                    | "recentservers.xml"
                    | "winscp.ini"
                    | "mobaxterm.ini"
                    | "confcons.xml"
            );

        let has_keywordless_pack = self.pack.has_keywordless_rules();
        let text_has_prefilter = if has_keywordless_pack {
            self.prefilter.is_match(text)
        } else {
            false
        };

        let is_tabular = is_tabular_document_ext(&ext, section_label);
        let is_dotfile = file_name_lower.starts_with('.');
        let excluded_doc_name = is_excluded_doc_filename(&file_name_lower);
        let mut priority_dir_cache: Option<bool> = None;
        let mut is_in_priority_dir = || -> bool {
            *priority_dir_cache.get_or_insert_with(|| is_manual_memo_priority_dir(path))
        };

        let needs_doc_path_md = ext == "md"
            && !is_dotfile
            && !excluded_doc_name
            && (allow_wide_memo || is_explicit_pair_document_ext(&ext, section_label));
        let is_doc_path_md = if needs_doc_path_md {
            let path_lower = path.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
            path_lower.contains("/skills/")
                || path_lower.contains("/templates/")
                || path_lower.contains("/docs/archive/")
                || (!is_in_priority_dir()
                    && (path_lower.contains("/docs/") || path_lower.contains("/archive/")))
        } else {
            false
        };

        let is_sticky_or_notepad_tab = section_label
            .is_some_and(|s| s == "메모장 임시탭" || s.starts_with("Sticky Notes"));
        let allow_heuristic_layers = allow_wide_memo
            && !is_dotfile
            && !matches!(ext.as_str(), "log" | "xml" | "html" | "htm" | "json" | "jsonl")
            && !excluded_doc_name
            && !is_doc_path_md
            && (ext != "md" || file_size <= 8_192)
            && (section_label.is_none()
                || is_personal_memo_app_section(section_label)
                || section_label.is_some_and(|s| s.starts_with("ZIP(")));

        // Dedicated personal memo apps (Sticky Notes, Notepad TabState) commonly record
        // `<IP/Service> -> <ID> -> <Password>` without explicit `pw:` keys; scan anchored
        // Layers A/B with strict strong-password thresholds in default mode as well.
        let allow_anchored_memo_in_default =
            !allow_heuristic_layers && is_sticky_or_notepad_tab && text.len() <= 16_384;

        let is_compact_memo_surface = ((file_size <= 16_384 && is_memo_candidate_ext(&ext))
            || (section_label.is_some() && text.len() <= 32_768))
            && (allow_heuristic_layers
                || allow_anchored_memo_in_default
                || !custom_keywords.is_empty());

        let allow_explicit_pair_scan = is_explicit_pair_document_ext(&ext, section_label)
            && !is_dotfile
            && !excluded_doc_name
            && !is_doc_path_md;

        let is_structured = is_structured_config_ext(&ext);
        let is_ai_cli = if is_structured {
            is_ai_cli_auth_file(path)
        } else {
            false
        };
        let is_diagnostic_log = is_diagnostic_log_file(path, &ext, &file_name_lower);
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let line_flags = ScanLineFlags {
            is_shell_history,
            is_remote_tool,
            is_diagnostic_log,
            now_secs,
        };

        if !has_keywordless_pack {
            // Single fast SIMD prefilter scan of the first match before allocating anything.
            let first_mat = self.prefilter.find(text.as_bytes());
            if first_mat.is_none() && !is_tabular && !is_compact_memo_surface && !is_ai_cli {
                return findings;
            }
            let text_has_prefilter = first_mat.is_some();

            let mut lazy_lines: Option<Vec<&str>> = None;
            let mut matched_line_set: HashSet<usize> = HashSet::new();
            let mut stage2_matched_map: HashMap<usize, Vec<&str>> = HashMap::new();
            let mut stage2_pw_targets: Vec<(usize, usize, usize, usize, &str)> = Vec::new();
            let mut ast_cache: Option<Option<AstContextMap>> = None;

            // Check Critical GCP Service Account key cleanly BEFORE Stage 2's 64-finding /
            // 64-window caps while requiring real PEM private key material + AST context check.
            if text_has_prefilter {
                self.maybe_push_gcp_service_account(
                    text,
                    &ext,
                    section_label,
                    include_test_files,
                    &mut ast_cache,
                    &mut findings,
                );
            }

            if let Some(mut mat) = first_mat {
                let bytes = text.as_bytes();
                let mut pos = 0usize;
                let mut line_no_at_pos = 1usize;

                loop {
                    if findings.len() >= 64 {
                        break;
                    }
                    let abs_start = pos + mat.start();
                    let abs_end = pos + mat.end();

                    let ls = memchr::memrchr(b'\n', &bytes[pos..abs_start])
                        .map_or(pos, |rel| pos + rel + 1);
                    let newlines_before = memchr::memchr_iter(b'\n', &bytes[pos..ls]).count();
                    let line_no = line_no_at_pos + newlines_before;
                    let idx = line_no - 1;

                    let raw_le = memchr::memchr(b'\n', &bytes[abs_end..])
                        .map_or(bytes.len(), |rel| abs_end + rel);
                    let mut le = raw_le;
                    if le > ls && bytes[le - 1] == b'\r' {
                        le -= 1;
                    }

                    let line = &text[ls..le];
                    let trimmed = line.trim();
                    if !trimmed.is_empty() {
                        if trimmed.len() > 8192 {
                            for (ws, we) in self.extract_long_line_windows(line) {
                                if findings.len() >= 64 {
                                    break;
                                }
                                let window = &line[ws..we];
                                let (wmask, wpack) = self.compute_prefilter_masks(window);
                                if wmask != 0 {
                                    let before = findings.len();
                                    let vals = stage2_matched_map.entry(idx).or_default();
                                    self.match_high_confidence_line(
                                        path,
                                        window,
                                        line_no,
                                        text,
                                        ls + ws,
                                        ls,
                                        le,
                                        &mut ast_cache,
                                        include_test_files,
                                        section_label,
                                        line_flags,
                                        &ext,
                                        &file_name_lower,
                                        wmask,
                                        wpack,
                                        &mut findings,
                                        vals,
                                        &mut stage2_pw_targets,
                                        idx,
                                    );
                                    if vals.is_empty() {
                                        stage2_matched_map.remove(&idx);
                                    }
                                    if findings.len() > before {
                                        matched_line_set.insert(idx);
                                    }
                                }
                            }
                        } else {
                            let (mask, pack_mask) = self.compute_prefilter_masks(line);
                            if mask != 0 {
                                let before = findings.len();
                                let mut line_vals = Vec::new();
                                self.match_high_confidence_line(
                                    path,
                                    line,
                                    line_no,
                                    text,
                                    ls,
                                    ls,
                                    le,
                                    &mut ast_cache,
                                    include_test_files,
                                    section_label,
                                    line_flags,
                                    &ext,
                                    &file_name_lower,
                                    mask,
                                    pack_mask,
                                    &mut findings,
                                    &mut line_vals,
                                    &mut stage2_pw_targets,
                                    idx,
                                );
                                if !line_vals.is_empty() {
                                    stage2_matched_map.insert(idx, line_vals);
                                }
                                if findings.len() > before {
                                    matched_line_set.insert(idx);
                                }
                            }
                        }
                    }

                    if raw_le >= bytes.len() || findings.len() >= 64 {
                        break;
                    }
                    pos = raw_le + 1;
                    line_no_at_pos = line_no + 1;
                    let Some(next_mat) = self.prefilter.find(&bytes[pos..]) else {
                        break;
                    };
                    mat = next_mat;
                }
            }

            // Structured config AST / key-path pass (JSON, XML/.config, TOML, YAML, INI)
            if is_structured && (text_has_prefilter || is_ai_cli) && findings.len() < 64 {
                self.emit_structured_findings(
                    path,
                    &ext,
                    &file_name_lower,
                    text,
                    section_label,
                    line_flags,
                    is_ai_cli,
                    &stage2_matched_map,
                    &mut matched_line_set,
                    &mut lazy_lines,
                    &mut stage2_pw_targets,
                    &mut findings,
                );
            }

            if !stage2_pw_targets.is_empty() {
                let lines = lazy_lines.get_or_insert_with(|| split_line_strs(text));
                for (f_idx, line_idx, pw_start, pw_end, pw_val) in stage2_pw_targets {
                    if f_idx >= findings.len()
                        || findings[f_idx].paired_id.is_some()
                        || findings[f_idx].rule_id == AI_CLI_SESSION_RULE_ID
                    {
                        continue;
                    }
                    if let Some(id_val) =
                        self.find_nearby_paired_id(lines, line_idx, pw_start, pw_end, pw_val)
                        && let Some(clean_id) = sanitize_paired_id(id_val)
                    {
                        findings[f_idx].paired_id = Some(clean_id);
                        findings[f_idx].severity = Severity::Critical;
                    }
                }
            }

            let need_stage3_a = findings.len() < 64 && is_tabular;
            let need_stage3_a2 = allow_explicit_pair_scan && text_has_prefilter && findings.len() < 64;
            let need_stage3_b = is_compact_memo_surface && findings.len() < 64;

            if need_stage3_a || need_stage3_a2 || need_stage3_b {
                let lines = lazy_lines.get_or_insert_with(|| split_line_strs(text));
                let mut matched_lines: Vec<bool> = vec![false; lines.len()];
                for &idx in &matched_line_set {
                    if idx < matched_lines.len() {
                        matched_lines[idx] = true;
                    }
                }
                if need_stage3_a {
                    self.scan_tabular_headers(
                        lines,
                        section_label,
                        &file_name_lower,
                        &mut matched_lines,
                        &mut findings,
                    );
                }
                if need_stage3_a2 && findings.len() < 64 {
                    self.scan_explicit_id_pw_pairs(
                        lines,
                        section_label,
                        &mut matched_lines,
                        &mut findings,
                    );
                }
                if need_stage3_b && findings.len() < 64 {
                    let non_empty_count = lines.iter().filter(|l| !l.trim().is_empty()).count();
                    let allow_standalone = allow_heuristic_layers
                        && non_empty_count <= 40
                        && ((section_label.is_none()
                            && file_size <= 8_192
                            && is_standalone_memo_ext(&ext))
                            || (section_label.is_some()
                                && file_size <= 65_536
                                && text.len() <= 2_048
                                && non_empty_count <= 20
                                && (is_sticky_or_notepad_tab || is_in_priority_dir())));
                    self.scan_unlabeled_memo_layers(
                        lines,
                        section_label,
                        &matched_lines,
                        custom_keywords,
                        allow_heuristic_layers || allow_anchored_memo_in_default,
                        !allow_heuristic_layers && allow_anchored_memo_in_default,
                        allow_standalone,
                        &mut findings,
                    );
                }
            }

            return findings;
        }

        // Custom `--rules` with keywordless rule fallback path
        let line_slices = split_lines_with_offsets(text);
        let lines: Vec<&str> = line_slices.iter().map(|&(l, _)| l).collect();
        let mut matched_line_set: HashSet<usize> = HashSet::new();
        let mut stage2_matched_map: HashMap<usize, Vec<&str>> = HashMap::new();
        let mut stage2_pw_targets: Vec<(usize, usize, usize, usize, &str)> = Vec::new();
        let mut ast_cache: Option<Option<AstContextMap>> = None;

        self.maybe_push_gcp_service_account(
            text,
            &ext,
            section_label,
            include_test_files,
            &mut ast_cache,
            &mut findings,
        );

        for (idx, &(line, line_byte_offset)) in line_slices.iter().enumerate() {
            if findings.len() >= 64 {
                break;
            }
            let line_no = idx + 1;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.len() > 8192 {
                for (ws, we) in self.extract_long_line_windows(line) {
                    if findings.len() >= 64 {
                        break;
                    }
                    let window = &line[ws..we];
                    let (mut mask, _) = self.compute_prefilter_masks(window);
                    mask |= B_PACK;
                    let pack_mask = u64::MAX;
                    let before = findings.len();
                    let vals = stage2_matched_map.entry(idx).or_default();
                    self.match_high_confidence_line(
                        path,
                        window,
                        line_no,
                        text,
                        line_byte_offset + ws,
                        line_byte_offset,
                        line_byte_offset + line.len(),
                        &mut ast_cache,
                        include_test_files,
                        section_label,
                        line_flags,
                        &ext,
                        &file_name_lower,
                        mask,
                        pack_mask,
                        &mut findings,
                        vals,
                        &mut stage2_pw_targets,
                        idx,
                    );
                    if vals.is_empty() {
                        stage2_matched_map.remove(&idx);
                    }
                    if findings.len() > before {
                        matched_line_set.insert(idx);
                    }
                }
                continue;
            }
            let (mut mask, _) = self.compute_prefilter_masks(line);
            mask |= B_PACK;
            let before = findings.len();
            let mut line_vals = Vec::new();
            self.match_high_confidence_line(
                path,
                line,
                line_no,
                text,
                line_byte_offset,
                line_byte_offset,
                line_byte_offset + line.len(),
                &mut ast_cache,
                include_test_files,
                section_label,
                line_flags,
                &ext,
                &file_name_lower,
                mask,
                u64::MAX,
                &mut findings,
                &mut line_vals,
                &mut stage2_pw_targets,
                idx,
            );
            if !line_vals.is_empty() {
                stage2_matched_map.insert(idx, line_vals);
            }
            if findings.len() > before {
                matched_line_set.insert(idx);
            }
        }

        let mut lazy_lines = Some(lines);
        if is_structured && findings.len() < 64 {
            self.emit_structured_findings(
                path,
                &ext,
                &file_name_lower,
                text,
                section_label,
                line_flags,
                is_ai_cli,
                &stage2_matched_map,
                &mut matched_line_set,
                &mut lazy_lines,
                &mut stage2_pw_targets,
                &mut findings,
            );
        }
        let lines = lazy_lines.unwrap();

        if !stage2_pw_targets.is_empty() {
            for (f_idx, line_idx, pw_start, pw_end, pw_val) in stage2_pw_targets {
                if f_idx >= findings.len()
                    || findings[f_idx].paired_id.is_some()
                    || findings[f_idx].rule_id == AI_CLI_SESSION_RULE_ID
                {
                    continue;
                }
                if let Some(id_val) =
                    self.find_nearby_paired_id(&lines, line_idx, pw_start, pw_end, pw_val)
                    && let Some(clean_id) = sanitize_paired_id(id_val)
                {
                    findings[f_idx].paired_id = Some(clean_id);
                    findings[f_idx].severity = Severity::Critical;
                }
            }
        }

        let need_stage3_a = findings.len() < 64 && is_tabular;
        let need_stage3_a2 = allow_explicit_pair_scan && findings.len() < 64;
        let need_stage3_b = is_compact_memo_surface && findings.len() < 64;
        if need_stage3_a || need_stage3_a2 || need_stage3_b {
            let mut matched_lines: Vec<bool> = vec![false; lines.len()];
            for &idx in &matched_line_set {
                if idx < matched_lines.len() {
                    matched_lines[idx] = true;
                }
            }
            if need_stage3_a {
                self.scan_tabular_headers(
                    &lines,
                    section_label,
                    &file_name_lower,
                    &mut matched_lines,
                    &mut findings,
                );
            }
            if need_stage3_a2 && findings.len() < 64 {
                self.scan_explicit_id_pw_pairs(
                    &lines,
                    section_label,
                    &mut matched_lines,
                    &mut findings,
                );
            }
            if need_stage3_b && findings.len() < 64 {
                let non_empty_count = lines.iter().filter(|l| !l.trim().is_empty()).count();
                let allow_standalone = allow_heuristic_layers
                    && non_empty_count <= 40
                    && ((section_label.is_none()
                        && file_size <= 8_192
                        && is_standalone_memo_ext(&ext))
                        || (section_label.is_some()
                            && file_size <= 65_536
                            && text.len() <= 2_048
                            && non_empty_count <= 20
                            && (is_sticky_or_notepad_tab || is_in_priority_dir())));
                self.scan_unlabeled_memo_layers(
                    &lines,
                    section_label,
                    &matched_lines,
                    custom_keywords,
                    allow_heuristic_layers || allow_anchored_memo_in_default,
                    !allow_heuristic_layers && allow_anchored_memo_in_default,
                    allow_standalone,
                    &mut findings,
                );
            }
        }

        let _ = text_has_prefilter;
        findings
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_structured_findings<'t>(
        &self,
        path: &Path,
        ext: &str,
        file_name_lower: &str,
        text: &'t str,
        section_label: Option<&str>,
        flags: ScanLineFlags,
        is_ai_cli: bool,
        stage2_matched_map: &HashMap<usize, Vec<&str>>,
        matched_line_set: &mut HashSet<usize>,
        lazy_lines: &mut Option<Vec<&'t str>>,
        stage2_pw_targets: &mut Vec<(usize, usize, usize, usize, &'t str)>,
        findings: &mut Vec<RawFinding>,
    ) {
        let surface = surface_kind_for(
            path,
            ext,
            file_name_lower,
            flags.is_shell_history,
            flags.is_remote_tool,
        );
        let mut seen_structured = Vec::new();
        for entry in extract_structured_secret_entries(ext, text, is_structured_secret_key) {
            if findings.len() >= 64 {
                break;
            }
            let val = trim_trailing_punct(entry.value.trim());
            let line_idx = entry.line_no.saturating_sub(1);
            if stage2_matched_map
                .get(&line_idx)
                .is_some_and(|vals| vals.contains(&val))
            {
                continue;
            }
            let leaf_lower = entry.leaf_key.to_ascii_lowercase();
            let jwt_v = classify_jwt(val, flags.now_secs);
            if jwt_v == JwtValidity::InactiveOrNonAuth
                || (flags.is_diagnostic_log && jwt_v == JwtValidity::ActiveShortLived)
            {
                continue;
            }
            if flags.is_diagnostic_log && is_ephemeral_log_key(&leaf_lower, val, jwt_v, false) {
                continue;
            }
            let is_conn_str = leaf_lower.contains("connection");
            let val_lower = val.to_ascii_lowercase();
            if is_conn_str {
                if !(val_lower.contains("password=") || val_lower.contains("pwd=")) {
                    continue;
                }
            } else if val.contains(char::is_whitespace) {
                continue;
            }
            if val.chars().count() < 6
                || is_placeholder(val)
                || is_templated_secret(val)
                || is_sequential_string(val)
                || is_indirect_reference(val, true, false)
                || is_likely_id_string(val)
                || has_gitleaks_stopword(val)
                || has_ignored_filename_or_domain_suffix(&val_lower)
                || is_non_secret_value(val, is_structured_password_leaf(&leaf_lower))
                || is_natural_language_identifier(val)
            {
                continue;
            }
            let ent = shannon_entropy(val);
            if ent < 2.5 || (!has_mixed_secret_classes(val) && ent < 3.2) {
                continue;
            }
            if !is_likely_real_secret(&CandidateContext {
                value: val,
                shannon_entropy: ent as f32,
                surface,
                key_signal: KeySignal::ExplicitSecretKey,
                ast_context: AstContext::StructuredCredentialNode,
                has_id_anchor: false,
                has_service_anchor: false,
                was_quoted: true,
            }) {
                continue;
            }
            matched_line_set.insert(line_idx);
            let dedup_key = format!("{}:{}", entry.line_no, entry.key_path);
            if seen_structured.contains(&dedup_key) {
                continue;
            }
            seen_structured.push(dedup_key);
            let f_idx = findings.len();
            let is_ai_session = is_ai_cli
                && !val.starts_with("sk-ant-api")
                && !val.starts_with("sk-proj-")
                && !val.starts_with("AKIA");
            if is_ai_session {
                findings.push(RawFinding {
                    severity: Severity::High,
                    category: FindingCategory::CredentialFile,
                    rule_id: AI_CLI_SESSION_RULE_ID.to_string(),
                    rule_name: AI_CLI_SESSION_RULE_NAME.to_string(),
                    location: format_location(
                        section_label,
                        Some(entry.line_no),
                        &entry.key_path,
                    ),
                    masked_match: format!("{} = {}", entry.key_path, mask_secret(val)),
                    paired_id: None,
                    remediation_hint: AI_CLI_SESSION_REMEDIATION.to_string(),
                    secret_fp: self.secret_fingerprint(val),
                });
            } else {
                findings.push(RawFinding {
                    severity: Severity::High,
                    category: FindingCategory::CredentialFile,
                    rule_id: "secret.structured_config".to_string(),
                    rule_name: "구조화 설정 파일 자격증명 노드".to_string(),
                    location: format_location(
                        section_label,
                        Some(entry.line_no),
                        &entry.key_path,
                    ),
                    masked_match: format!("{} = {}", entry.key_path, mask_secret(val)),
                    paired_id: None,
                    remediation_hint: "설정 파일(JSON/XML/TOML/YAML/INI)에 평문 저장된 자격증명을 제거하고 시크릿 값을 교체하세요.".to_string(),
                    secret_fp: self.secret_fingerprint(val),
                });
                if is_structured_password_leaf(&leaf_lower) {
                    let lines = lazy_lines.get_or_insert_with(|| split_line_strs(text));
                    if let Some(line_str) = lines.get(line_idx).copied()
                        && let Some(pos) = line_str.find(val)
                    {
                        stage2_pw_targets.push((
                            f_idx,
                            line_idx,
                            pos,
                            pos + val.len(),
                            &line_str[pos..pos + val.len()],
                        ));
                    }
                }
            }
        }
    }

    fn maybe_push_gcp_service_account(
        &self,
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
                0,
                sa_pos,
                sa_pos + "\"service_account\"".len(),
                include_test_files,
                ast_cache,
            );
            let pem_ctx = classify_ast_context(
                ext,
                section_label,
                text,
                0,
                pem_pos,
                (pem_pos + 24).min(bytes.len()),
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
            remediation_hint: "GCP IAM에서 서비스 계정 키를 즉시 폐기/재발급하고 JSON 파일을 삭제하세요.".to_string(),
            secret_fp: None,
        });
    }

    fn compute_prefilter_masks(&self, line: &str) -> (u64, u64) {
        let mut mask = 0u64;
        let mut pack_mask = 0u64;
        for mat in self.prefilter.find_overlapping_iter(line) {
            let pid = mat.pattern().as_usize();
            mask |= self.prefilter_masks[pid];
            pack_mask |= self.prefilter_pack_masks[pid];
        }
        (mask, pack_mask)
    }

    fn extract_long_line_windows(&self, line: &str) -> Vec<(usize, usize)> {
        let mut windows: Vec<(usize, usize)> = Vec::new();
        for mat in self.prefilter.find_iter(line) {
            let ws = snap_floor_char(line, mat.start().saturating_sub(128));
            let we = snap_ceil_char(line, mat.end().saturating_add(384).min(line.len()));
            if let Some(&mut (prev_s, ref mut prev_e)) = windows.last_mut()
                && ws <= *prev_e
                && we.saturating_sub(prev_s) <= 4096
            {
                *prev_e = (*prev_e).max(we);
            } else {
                windows.push((ws, we));
                if windows.len() >= 64 {
                    break;
                }
            }
        }
        windows
    }

    #[allow(clippy::too_many_arguments)]
    fn match_high_confidence_line<'t>(
        &self,
        path: &Path,
        line: &'t str,
        line_no: usize,
        full_text: &'t str,
        line_byte_offset: usize,
        host_line_start: usize,
        host_line_end: usize,
        ast_cache: &mut Option<Option<AstContextMap>>,
        include_test_files: bool,
        section_label: Option<&str>,
        flags: ScanLineFlags,
        ext: &str,
        file_name_lower: &str,
        mask: u64,
        pack_mask: u64,
        out: &mut Vec<RawFinding>,
        stage2_vals_on_line: &mut Vec<&'t str>,
        stage2_pw_targets: &mut Vec<(usize, usize, usize, usize, &'t str)>,
        orig_line_idx: usize,
    ) {
        let is_shell_history = flags.is_shell_history;
        let is_remote_tool = flags.is_remote_tool;
        let base_cat = if is_shell_history {
            FindingCategory::ShellHistory
        } else if is_remote_tool {
            FindingCategory::RemoteDbTool
        } else {
            FindingCategory::SecretPattern
        };
        let mut hits: Vec<LineHit> = Vec::new();

        // AWS Access Key ID & Secret Access Key
        if (mask & B_AWS_ACCESS) != 0 {
            for m in self.aws_access_key.find_iter(line) {
                let val = m.as_str();
                if val != "AKIAIOSFODNN7EXAMPLE"
                    && val != "AKIAI44QH8DHBEXAMPLE"
                    && !has_gitleaks_stopword(val)
                    && !overlaps_any(&hits, m.start(), m.end())
                {
                    hits.push(LineHit {
                        severity: Severity::Critical,
                        category: base_cat,
                        rule_id: "secret.aws_access_key".to_string(),
                        rule_name: "AWS Access Key ID".to_string(),
                        location_kind: "텍스트",
                        remediation_hint: "AWS IAM에서 해당 Access Key를 즉시 비활성화/폐기하고 신규 발급하세요.".to_string(),
                        val_start: m.start(),
                        val_end: m.end(),
                        paired_id: None,
                    });
                }
            }
        }
        if (mask & B_AWS_SECRET) != 0 {
            for cap in self.aws_secret_key.captures_iter(line) {
                if let Some(m) = cap.get(1) {
                    let s = m.as_str();
                    if !overlaps_any(&hits, m.start(), m.end())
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
                            remediation_hint: "AWS IAM Secret Access Key를 즉시 폐기하고 파일에서 제거하세요.".to_string(),
                            val_start: m.start(),
                            val_end: m.end(),
                            paired_id: None,
                        });
                    }
                }
            }
        }

        // GitHub Classic Token (CRC32 offline checksum verified!)
        if (mask & B_GITHUB_CLASSIC) != 0 {
            for m in self.github_classic.find_iter(line) {
                if is_valid_github_token_crc32(m.as_str())
                    && !overlaps_any(&hits, m.start(), m.end())
                {
                    hits.push(LineHit {
                        severity: Severity::Critical,
                        category: base_cat,
                        rule_id: "secret.github_token".to_string(),
                        rule_name: "GitHub Access Token (CRC32 검증됨)".to_string(),
                        location_kind: "텍스트",
                        remediation_hint: "GitHub Developer Settings에서 해당 토큰을 즉시 Revoke하고 재발급하세요.".to_string(),
                        val_start: m.start(),
                        val_end: m.end(),
                        paired_id: None,
                    });
                }
            }
        }

        // NPM registry _authToken in .npmrc (check before generic npm_ token rule)
        if (mask & B_NPM_AUTH) != 0 {
            for cap in self.npm_auth_token.captures_iter(line) {
                if let Some(m) = cap.get(1)
                    && !overlaps_any(&hits, m.start(), m.end())
                    && !is_placeholder(m.as_str())
                    && !is_templated_secret(m.as_str())
                {
                    hits.push(LineHit {
                        severity: Severity::Critical,
                        category: FindingCategory::CredentialFile,
                        rule_id: "secret.npm_auth_token".to_string(),
                        rule_name: "NPM 레지스트리 인증 토큰 (.npmrc)".to_string(),
                        location_kind: "설정",
                        remediation_hint: "npm 계정에서 해당 Access Token을 즉시 폐기하고 .npmrc의 평문 토큰을 제거하세요.".to_string(),
                        val_start: m.start(),
                        val_end: m.end(),
                        paired_id: None,
                    });
                }
            }
        }

        // Vendor API keys & cloud/SaaS tokens (dispatched strictly per matching rule bit!)
        if (mask & B_VENDOR_ANY) != 0 {
            let vendor_checks: &[(u64, &Regex, &'static str, &'static str, f64)] = &[
                (B_GITHUB_FINE, &self.github_fine, "secret.github_pat", "GitHub Fine-Grained PAT", 3.0),
                (B_GITLAB, &self.gitlab_pat, "secret.gitlab_pat", "GitLab Personal Access Token", 2.8),
                (B_SLACK, &self.slack_token, "secret.slack_token", "Slack API Token", 3.2),
                (B_ANTHROPIC, &self.anthropic_key, "secret.anthropic_key", "Anthropic API Key", 3.5),
                (B_OPENAI, &self.openai_key, "secret.openai_key", "OpenAI API Key", 3.5),
                (B_GOOGLE_API, &self.google_api_key, "secret.google_api_key", "Google / Gemini API Key", 3.0),
                (B_GOOGLE_OAUTH, &self.google_oauth_secret, "secret.google_oauth_secret", "Google OAuth Client Secret", 3.2),
                (B_HF, &self.hf_token, "secret.huggingface_token", "HuggingFace Token", 2.8),
                (B_NPM_TOK, &self.npm_token, "secret.npm_token", "npm Access Token", 3.0),
                (B_STRIPE, &self.stripe_live_key, "secret.stripe_live", "Stripe Live API Key", 3.0),
                (B_SENDGRID, &self.sendgrid_key, "secret.sendgrid_key", "SendGrid API Key", 3.0),
                (B_TELEGRAM, &self.telegram_bot_token, "secret.telegram_bot", "Telegram Bot Token", 2.8),
                (B_PYPI, &self.pypi_token, "secret.pypi_token", "PyPI 배포 API Token", 3.0),
                (B_DOCKER, &self.docker_pat, "secret.docker_pat", "Docker Hub Access Token", 2.8),
                (B_SUPABASE, &self.supabase_token, "secret.supabase_token", "Supabase Access Token", 2.8),
                (B_DATABRICKS, &self.databricks_pat, "secret.databricks_pat", "Databricks Access Token", 2.8),
                (B_PAYMENT_SK, &self.payment_live_sk, "secret.payment_live_sk", "결제 PG Live Secret Key", 2.8),
                (B_VAULT, &self.vault_token, "secret.vault_token", "HashiCorp Vault Token", 2.8),
                (B_LINEAR, &self.linear_api_key, "secret.linear_api_key", "Linear API Key", 3.2),
                (B_NOTION, &self.notion_token, "secret.notion_token", "Notion Integration Token", 3.2),
                (B_NOTION_LEGACY, &self.notion_legacy_token, "secret.notion_token", "Notion Integration Token", 3.5),
                (B_GROQ, &self.groq_api_key, "secret.groq_api_key", "Groq API Key", 3.2),
                (B_PERPLEXITY, &self.perplexity_api_key, "secret.perplexity_api_key", "Perplexity API Key", 3.2),
                (B_XAI, &self.xai_api_key, "secret.xai_api_key", "xAI API Key", 3.2),
            ];
            for &(bit, re, rule_id, rule_name, min_ent) in vendor_checks {
                if (mask & bit) == 0 {
                    continue;
                }
                for m in re.find_iter(line) {
                    let s = m.as_str();
                    if overlaps_any(&hits, m.start(), m.end()) {
                        continue;
                    }
                    if bit == B_GOOGLE_API
                        && is_firebase_public_web_config_around(
                            full_text,
                            host_line_start,
                            host_line_end,
                        )
                    {
                        continue;
                    }
                    if bit == B_NOTION_LEGACY && !has_three_alnum_classes(s) {
                        continue;
                    }
                    if !is_placeholder(s)
                        && !has_gitleaks_stopword(s)
                        && !is_sequential_string(s)
                        && !is_templated_secret(s)
                        && shannon_entropy(s) >= min_ent
                    {
                        let is_ai_oauth = bit == B_ANTHROPIC
                            && (s.starts_with("sk-ant-oat")
                                || s.starts_with("sk-ant-ort")
                                || (is_ai_cli_auth_file(path) && !s.starts_with("sk-ant-api")));
                        if is_ai_oauth {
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
                                severity: Severity::Critical,
                                category: base_cat,
                                rule_id: rule_id.to_string(),
                                rule_name: rule_name.to_string(),
                                location_kind: "텍스트",
                                remediation_hint: "해당 API 키·토큰을 공급자 콘솔에서 즉시 폐기(Revoke)하고 신규 발급한 뒤 파일에서 삭제하세요.".to_string(),
                                val_start: m.start(),
                                val_end: m.end(),
                                paired_id: None,
                            });
                        }
                    }
                }
            }
        }

        if (mask & B_STRUCT_ANY) != 0 {
            // Discord Webhook Secret URL
            if (mask & B_DISCORD) != 0 {
                for cap in self.discord_webhook.captures_iter(line) {
                    if let Some(m) = cap.get(1)
                        && !overlaps_any(&hits, m.start(), m.end())
                        && !is_placeholder(m.as_str())
                    {
                        hits.push(LineHit {
                            severity: Severity::High,
                            category: base_cat,
                            rule_id: "secret.discord_webhook".to_string(),
                            rule_name: "Discord Webhook 시크릿 URL".to_string(),
                            location_kind: "텍스트",
                            remediation_hint: "노출된 웹훅 URL을 재생성하거나 폐기하고 파일에서 제거하세요.".to_string(),
                            val_start: m.start(),
                            val_end: m.end(),
                            paired_id: None,
                        });
                    }
                }
            }

            // WireGuard private key
            if (mask & B_WIREGUARD) != 0
                && let Some(cap) = self.wireguard_private_key.captures(line)
                && let Some(m) = cap.get(1)
                && !overlaps_any(&hits, m.start(), m.end())
            {
                hits.push(LineHit {
                    severity: Severity::Critical,
                    category: FindingCategory::PrivateKeyCert,
                    rule_id: "secret.wireguard_private_key".to_string(),
                    rule_name: "WireGuard VPN 개인키".to_string(),
                    location_kind: "설정",
                    remediation_hint: "노출된 WireGuard 개인키를 폐기하고 새 키 쌍으로 재발급하세요.".to_string(),
                    val_start: m.start(),
                    val_end: m.end(),
                    paired_id: None,
                });
            }

            // Private key PEM / PuTTY header (skip single-line escaped test literals)
            if (mask & B_PRIVATE_KEY) != 0
                && !line.contains(r"PRIVATE KEY-----\n")
                && let Some(m) = self
                    .private_key_header
                    .find(line)
                    .or_else(|| self.putty_header.find(line))
                && !overlaps_any(&hits, m.start(), m.end())
            {
                hits.push(LineHit {
                    severity: Severity::Critical,
                    category: FindingCategory::PrivateKeyCert,
                    rule_id: "secret.private_key_block".to_string(),
                    rule_name: "개인키 블록 (PEM/PuTTY)".to_string(),
                    location_kind: "텍스트",
                    remediation_hint: "해당 개인키를 교체하고 평문으로 노출된 키 파일을 정리하세요.".to_string(),
                    val_start: m.start(),
                    val_end: m.end(),
                    paired_id: None,
                });
            }

            // Azure Storage AccountKey
            if (mask & B_AZURE_KEY) != 0 {
                for cap in self.azure_account_key.captures_iter(line) {
                    if let Some(m) = cap.get(1) {
                        let s = m.as_str();
                        if !overlaps_any(&hits, m.start(), m.end())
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
                                remediation_hint: "Azure Portal에서 스토리지 액세스 키를 재발급(Rotate)하고 파일에서 삭제하세요.".to_string(),
                                val_start: m.start(),
                                val_end: m.end(),
                                paired_id: None,
                            });
                        }
                    }
                }
            }

            // DB / WAS / Git URIs with embedded credentials (fast '@' gate)
            if (mask & B_URI) != 0 && line.contains('@') {
                for cap in self.db_uri.captures_iter(line) {
                    if let (Some(u), Some(m), Some(h)) = (cap.get(1), cap.get(2), cap.get(3)) {
                        let user = u.as_str();
                        let (pw, pw_start, pw_end) = trim_match_with_offsets(line, m.start(), m.end());
                        let host = h.as_str();
                        let is_local = is_local_dummy_db_uri(user, pw, host);
                        let is_remote = !is_local_or_example_host(host);
                        let reject_pw = if is_remote {
                            is_hard_db_placeholder(pw)
                        } else {
                            is_placeholder(pw) || is_sequential_string(pw)
                        };
                        if !overlaps_any(&hits, pw_start, pw_end)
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
                                remediation_hint: "연결 문자열에 포함된 계정 비밀번호를 즉시 변경하고 설정 파일을 정리하세요.".to_string(),
                                val_start: pw_start,
                                val_end: pw_end,
                                paired_id: (!user.is_empty()).then(|| sanitize_paired_id(user)).flatten(),
                            });
                        }
                    }
                }

                for cap in self.http_basic_auth_url.captures_iter(line) {
                    if let (Some(u), Some(m), Some(host_m)) = (cap.get(1), cap.get(2), cap.get(3)) {
                        let user = u.as_str();
                        let (pw, pw_start, pw_end) = trim_match_with_offsets(line, m.start(), m.end());
                        if !overlaps_any(&hits, pw_start, pw_end)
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
                                remediation_hint: ".git/config 또는 스크립트 URL에 박힌 토큰·비밀번호를 폐기하고 Credential Manager 방식으로 전환하세요.".to_string(),
                                val_start: pw_start,
                                val_end: pw_end,
                                paired_id: (!user.is_empty()).then(|| sanitize_paired_id(user)).flatten(),
                            });
                        }
                    }
                }
            }

            // Remote tool internal credentials (Xshell / FileZilla / WinSCP)
            if (mask & B_FILEZILLA) != 0 {
                for cap in self.filezilla_pass.captures_iter(line) {
                    if let Some(m) = cap.get(1)
                        && !overlaps_any(&hits, m.start(), m.end())
                    {
                        hits.push(LineHit {
                            severity: Severity::Critical,
                            category: FindingCategory::RemoteDbTool,
                            rule_id: "tool.filezilla_pass".to_string(),
                            rule_name: "FileZilla 저장 비밀번호".to_string(),
                            location_kind: "XML",
                            remediation_hint: "FileZilla 사이트 관리자 저장 비밀번호를 제거하고 원격 FTP/SFTP 계정을 변경하세요.".to_string(),
                            val_start: m.start(),
                            val_end: m.end(),
                            paired_id: None,
                        });
                    }
                }
            }

            if (mask & B_REMOTE_PASS) != 0
                && (is_remote_tool || ext == "ini")
                && let Some(cap) = self
                    .winscp_pass
                    .captures(line)
                    .or_else(|| self.xshell_pass.captures(line))
                && let Some(m) = cap.get(1)
                && !overlaps_any(&hits, m.start(), m.end())
                && !is_placeholder(m.as_str())
            {
                hits.push(LineHit {
                    severity: Severity::Critical,
                    category: FindingCategory::RemoteDbTool,
                    rule_id: "tool.remote_saved_password".to_string(),
                    rule_name: "원격 접속 툴 저장 비밀번호".to_string(),
                    location_kind: "설정",
                    remediation_hint: "Xshell/WinSCP 세션에 저장된 비밀번호를 지우고 원격 서버 계정 비밀번호를 변경하세요.".to_string(),
                    val_start: m.start(),
                    val_end: m.end(),
                    paired_id: None,
                });
            }

            // JWT Token (zero-copy offline RFC 7519 header & payload validation:
            // filter expired >24h / unsigned / non-auth profile JWTs; in diagnostic logs
            // skip short-lived session traces while ALWAYS keeping permanent/long-lived JWTs)
            if (mask & B_JWT) != 0 {
                let diag_log_non_ai = flags.is_diagnostic_log && !is_ai_cli_auth_file(path);
                for m in self.jwt_token.find_iter(line) {
                    let starts_after_dot = m.start() > 0 && line.as_bytes()[m.start() - 1] == b'.';
                    let jwt_v = classify_jwt(m.as_str(), flags.now_secs);
                    let accept_jwt = if diag_log_non_ai {
                        jwt_v == JwtValidity::ActiveLongLivedOrPermanent
                    } else {
                        matches!(
                            jwt_v,
                            JwtValidity::ActiveShortLived | JwtValidity::ActiveLongLivedOrPermanent
                        )
                    };
                    if !starts_after_dot && !overlaps_any(&hits, m.start(), m.end()) && accept_jwt {
                        if is_ai_cli_auth_file(path) {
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
                                remediation_hint: "장기 유효 JWT 토큰이거나 서명키 노출 우려가 있다면 세션을 만료하고 파일에서 제거하세요.".to_string(),
                                val_start: m.start(),
                                val_end: m.end(),
                                paired_id: None,
                            });
                        }
                    }
                }
            }
        }

        // Declarative TOML rule pack (builtin_default + `--rules <TOML>`) runs BEFORE generic English assignment
        if (mask & B_PACK) != 0 && !self.pack.rules.is_empty() {
            let many_pack_rules = self.pack.rules.len() > 64;
            for (rule_idx, rule) in self.pack.rules.iter().enumerate() {
                if !many_pack_rules && !rule.keywords.is_empty() && (pack_mask & (1u64 << rule_idx)) == 0
                {
                    continue;
                }
                for cap in rule.regex.captures_iter(line) {
                    let Some(m) = cap.get(rule.group).or_else(|| cap.get(0)) else {
                        continue;
                    };
                    let (val, val_start, val_end) =
                        trim_match_with_offsets(line, m.start(), m.end());
                    if val.is_empty() || overlaps_any(&hits, val_start, val_end) {
                        continue;
                    }
                    if is_placeholder(val)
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
                        ext,
                        section_label,
                        full_text,
                        line_byte_offset,
                        val_start,
                        val_end,
                        include_test_files,
                        ast_cache,
                    );
                    if !include_test_files && ast_ctx == AstContext::TestScope {
                        continue;
                    }
                    if rule.require_entropy.is_some()
                        && matches!(ast_ctx, AstContext::Comment | AstContext::NonLiteralCode)
                    {
                        continue;
                    }
                    hits.push(LineHit {
                        severity: rule.severity,
                        category: if is_shell_history {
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

        // Generic English assignment (env vars, JSON keys, configs, quoted code literals)
        if (mask & B_EN) != 0 {
            let is_code = is_source_code_ext(ext);
            for cap in self.generic_en_assign.captures_iter(line) {
                let Some(key_m) = cap.get(1) else {
                    continue;
                };
                let Some(m) = cap.get(3) else {
                    continue;
                };
                let mut key_ignored = false;
                let mut is_pw_key = false;
                let mut is_bare_ambiguous = false;
                let mut is_token_key = false;
                with_ascii_lower(key_m.as_str(), |key_lower| {
                    key_ignored = is_non_secret_en_key(key_lower);
                    if !key_ignored {
                        is_pw_key = key_lower.ends_with("password")
                            || key_lower.ends_with("passwd")
                            || key_lower.ends_with("pwd")
                            || key_lower.ends_with("pw")
                            || key_lower.ends_with("pass")
                            || key_lower.ends_with("passphrase");
                        is_token_key = key_lower == "token" || key_lower.ends_with("_token");
                        is_bare_ambiguous = matches!(
                            key_lower,
                            "token" | "secret" | "pw" | "pass" | "pwd"
                        );
                    }
                });
                if key_ignored {
                    continue;
                }
                let was_quoted = cap.get(2).is_some_and(|q| !q.as_str().is_empty());
                let raw_end = if m.as_str().ends_with('\\') && line[m.end()..].starts_with('"') {
                    m.end() - 1
                } else {
                    m.end()
                };
                let (val, val_start, val_end) = trim_match_with_offsets(line, m.start(), raw_end);
                if val.starts_with('=')
                    || val.chars().count() < 6
                    || overlaps_any(&hits, val_start, val_end)
                {
                    continue;
                }
                if is_unquoted_call_target(val, &line[m.end()..], was_quoted) {
                    continue;
                }
                let jwt_v = classify_jwt(val, flags.now_secs);
                if jwt_v == JwtValidity::InactiveOrNonAuth
                    || (flags.is_diagnostic_log && jwt_v == JwtValidity::ActiveShortLived)
                {
                    continue;
                }
                if flags.is_diagnostic_log {
                    let has_local_ipc = line_has_local_ipc_arg(line);
                    let mut skip_log_key = false;
                    with_ascii_lower(key_m.as_str(), |key_lower| {
                        skip_log_key =
                            is_ephemeral_log_key(key_lower, val, jwt_v, has_local_ipc);
                    });
                    if skip_log_key {
                        continue;
                    }
                }
                let is_hash_comment_in_cfg = is_hash_comment_config_ext(ext)
                    && full_text
                        .get(host_line_start..host_line_end)
                        .is_some_and(|hl| hl.trim_start().starts_with('#'));
                if is_hash_comment_in_cfg && is_natural_language_identifier(val) {
                    continue;
                }
                if val.starts_with("AIza")
                    && is_firebase_public_web_config_around(
                        full_text,
                        host_line_start,
                        host_line_end,
                    )
                {
                    continue;
                }
                if is_non_secret_value(val, is_pw_key) {
                    continue;
                }
                let val_rejected = with_ascii_lower(val, |val_lower| {
                    (is_token_key
                        && ((val.len() == 16 && val.bytes().all(|b| b.is_ascii_hexdigit()))
                            || line.contains("PublicKey=")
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
                if val_rejected
                    || is_placeholder(val)
                    || is_indirect_reference(val, was_quoted, is_code)
                    || is_templated_secret(val)
                    || is_likely_id_string(val)
                    || is_sequential_string(val)
                    || has_gitleaks_stopword(val)
                {
                    continue;
                }

                let ent = shannon_entropy(val);
                let ent_ok = if is_bare_ambiguous {
                    ent >= 2.9 && has_mixed_secret_classes(val)
                } else if is_code {
                    ((was_quoted || matches!(ext, "sh" | "bash" | "zsh"))
                        && ent >= 2.8
                        && has_mixed_secret_classes(val))
                        || ent >= 3.5
                } else {
                    (ent >= 2.6 && has_mixed_secret_classes(val))
                        || (ent >= 3.2 && val.chars().count() >= 8)
                };
                if ent_ok {
                    let ast_ctx = classify_ast_context(
                        ext,
                        section_label,
                        full_text,
                        line_byte_offset,
                        val_start,
                        val_end,
                        include_test_files,
                        ast_cache,
                    );
                    if matches!(ast_ctx, AstContext::Comment | AstContext::NonLiteralCode)
                        || (!include_test_files && ast_ctx == AstContext::TestScope)
                    {
                        continue;
                    }
                    if (is_code || is_bare_ambiguous)
                        && (is_natural_language_identifier(val)
                            || !is_likely_real_secret(&CandidateContext {
                                value: val,
                                shannon_entropy: ent as f32,
                                surface: surface_kind_for(
                                    path,
                                    ext,
                                    file_name_lower,
                                    is_shell_history,
                                    is_remote_tool,
                                ),
                                key_signal: if is_bare_ambiguous {
                                    KeySignal::AmbiguousKey
                                } else {
                                    KeySignal::ExplicitSecretKey
                                },
                                ast_context: ast_ctx,
                                has_id_anchor: false,
                                has_service_anchor: false,
                                was_quoted,
                            }))
                    {
                        continue;
                    }
                    let is_ai_session = is_ai_cli_auth_file(path)
                        && !val.starts_with("sk-ant-api")
                        && !val.starts_with("sk-proj-")
                        && !val.starts_with("AKIA");
                    if is_ai_session {
                        hits.push(LineHit {
                            severity: Severity::High,
                            category: FindingCategory::CredentialFile,
                            rule_id: AI_CLI_SESSION_RULE_ID.to_string(),
                            rule_name: AI_CLI_SESSION_RULE_NAME.to_string(),
                            location_kind: "인증 파일",
                            remediation_hint: AI_CLI_SESSION_REMEDIATION.to_string(),
                            val_start,
                            val_end,
                            paired_id: None,
                        });
                    } else {
                        hits.push(LineHit {
                            severity: Severity::High,
                            category: if is_shell_history {
                                FindingCategory::ShellHistory
                            } else if is_pw_key && is_document_or_memo_ext(ext, section_label) {
                                FindingCategory::PasswordDocument
                            } else {
                                FindingCategory::SecretPattern
                            },
                            rule_id: "secret.generic_en_password".to_string(),
                            rule_name: "비밀번호·API 키 할당 패턴 (영문)".to_string(),
                            location_kind: "텍스트",
                            remediation_hint: "실제 비밀번호·키가 맞다면 즉시 새 비밀번호로 변경한 뒤 파일을 삭제하세요.".to_string(),
                            val_start,
                            val_end,
                            paired_id: None,
                        });
                    }
                }
            }
        }

        // Korean password assignment & explicit `PW:` / `P/W:`
        if (mask & B_KO) != 0 {
            let is_code = is_source_code_ext(ext);
            let is_explicit_ko_doc = !is_code
                && is_explicit_pair_document_ext(ext, section_label)
                && !is_excluded_doc_filename(file_name_lower);
            for cap in self.generic_ko_assign.captures_iter(line) {
                let Some(full_m) = cap.get(0) else {
                    continue;
                };
                let Some(m) = cap.get(1) else {
                    continue;
                };
                let matched_head = full_m.as_str();
                let head_prefix = &line[full_m.start()..m.start()];
                let cap0_has_hangul = matched_head
                    .chars()
                    .any(|c| ('\u{AC00}'..='\u{D7A3}').contains(&c));
                if !cap0_has_hangul && is_code {
                    continue;
                }
                let (val, val_start, val_end) = trim_match_with_offsets(line, m.start(), m.end());
                if overlaps_any(&hits, val_start, val_end) {
                    continue;
                }
                let was_quoted = line
                    .as_bytes()
                    .get(m.start().saturating_sub(1))
                    .is_some_and(|b| matches!(b, b'"' | b'\''))
                    && line
                        .as_bytes()
                        .get(m.end())
                        .is_some_and(|b| matches!(b, b'"' | b'\''));
                if is_unquoted_call_target(val, &line[m.end()..], was_quoted) {
                    continue;
                }
                let has_explicit_ko_pw_key = cap0_has_hangul
                    && (head_prefix.contains(':') || head_prefix.contains('='))
                    && ["비밀번호", "패스워드", "비번", "접속암호"]
                        .iter()
                        .any(|kw| head_prefix.contains(kw));
                if is_explicit_ko_doc && has_explicit_ko_pw_key {
                    if is_valid_paired_pw_val(val) {
                        hits.push(LineHit {
                            severity: Severity::High,
                            category: if is_shell_history {
                                FindingCategory::ShellHistory
                            } else {
                                FindingCategory::PasswordDocument
                            },
                            rule_id: "secret.generic_ko_password".to_string(),
                            rule_name: "비밀번호 기재 패턴 (한글·명시적 할당)".to_string(),
                            location_kind: "텍스트",
                            remediation_hint: "문서에 기록된 비밀번호를 즉시 신규 비밀번호로 교체하고 PC에서 파일을 삭제하세요.".to_string(),
                            val_start,
                            val_end,
                            paired_id: None,
                        });
                    }
                    continue;
                }
                if val.chars().count() < 6 {
                    continue;
                }
                let val_lower = val.to_ascii_lowercase();
                let has_hangul = val.chars().any(|c| {
                    ('\u{AC00}'..='\u{D7A3}').contains(&c)
                        || ('\u{3131}'..='\u{318E}').contains(&c)
                });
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
                if !has_hangul
                    && has_alpha
                    && !is_non_secret_value(val, true)
                    && !val.starts_with('=')
                    && !val.starts_with('.')
                    && !val.starts_with('?')
                    && !val.starts_with('-')
                    && val.chars().count() >= 6
                    && !is_placeholder(val)
                    && !has_gitleaks_stopword(val)
                    && !is_templated_secret(val)
                    && !is_sequential_string(val)
                    && !is_indirect_reference(val, false, is_code)
                    && !is_likely_id_string(val)
                    && !has_ignored_filename_or_domain_suffix(&val_lower)
                    && !val.contains("://")
                    && ((has_ascii_digit || has_pw_sym || (has_lower && has_upper && val.chars().count() >= 10))
                        && shannon_entropy(val) >= min_ent)
                    && has_ascii_credential_char(val)
                {
                    hits.push(LineHit {
                        severity: Severity::High,
                        category: if is_shell_history {
                            FindingCategory::ShellHistory
                        } else {
                            FindingCategory::PasswordDocument
                        },
                        rule_id: "secret.generic_ko_password".to_string(),
                        rule_name: "비밀번호 기재 패턴 (한글·명시적 할당)".to_string(),
                        location_kind: "텍스트",
                        remediation_hint: "문서에 기록된 비밀번호를 즉시 신규 비밀번호로 교체하고 PC에서 파일을 삭제하세요.".to_string(),
                        val_start,
                        val_end,
                        paired_id: None,
                    });
                }
            }
        }

        if !hits.is_empty() {
            let all_spans: Vec<(usize, usize)> =
                hits.iter().map(|h| (h.val_start, h.val_end)).collect();
            for h in hits {
                let raw_val = &line[h.val_start..h.val_end];
                stage2_vals_on_line.push(raw_val);
                let track_pair = h.paired_id.is_none()
                    && matches!(
                        h.rule_id.as_str(),
                        "secret.generic_en_password" | "secret.generic_ko_password"
                    )
                    && line_byte_offset <= full_text.len();
                let out_idx = out.len();
                let secret_fp = if h.rule_id == "secret.private_key_block" {
                    None
                } else {
                    self.secret_fingerprint(raw_val)
                };
                out.push(RawFinding {
                    severity: h.severity,
                    category: h.category,
                    rule_id: h.rule_id,
                    rule_name: h.rule_name,
                    location: format_location(section_label, Some(line_no), h.location_kind),
                    masked_match: mask_context_line_with_spans(
                        line,
                        h.val_start,
                        h.val_end,
                        &all_spans,
                    ),
                    paired_id: h.paired_id,
                    remediation_hint: h.remediation_hint,
                    secret_fp,
                });
                if track_pair {
                    stage2_pw_targets.push((out_idx, orig_line_idx, h.val_start, h.val_end, raw_val));
                }
            }
        }
    }

    /// Stage 3A: Detects structured delimited or vertical tables with explicit
    /// Account (`아이디`/`ID`) and Password (`비밀번호`/`PW`) headers and valid password cells.
    fn scan_tabular_headers(
        &self,
        lines: &[&str],
        section_label: Option<&str>,
        file_name_lower: &str,
        matched_lines: &mut [bool],
        out: &mut Vec<RawFinding>,
    ) {
        let excluded_doc = is_excluded_doc_filename(file_name_lower);
        if excluded_doc {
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
            let header_delim = if line.contains('\t') {
                Some('\t')
            } else if line.contains('|') {
                Some('|')
            } else if line.contains(',') && !line.contains(": ") {
                Some(',')
            } else {
                None
            };

            if let Some(delim) = header_delim {
                let hcells = split_table_cells_for_delim(line, delim);
                let acc_idx = hcells.iter().position(|c| self.is_account_header_cell(c));
                let pw_idx = hcells.iter().position(|c| self.is_password_header_cell(c));
                if let (Some(a), Some(p)) = (acc_idx, pw_idx)
                    && a != p
                {
                    let mut table_hits = 0usize;
                    let mut consecutive_misses = 0usize;
                    for (row_idx, row_raw) in lines.iter().enumerate().skip(idx + 1).take(32) {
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
                        if !row.contains(delim) {
                            consecutive_misses += 1;
                            if consecutive_misses >= 2 {
                                break;
                            }
                            continue;
                        }
                        let cells = split_table_cells_for_delim(row, delim);
                        let acc_cell = cells.get(a).map(|c| c.as_ref()).unwrap_or("");
                        let pw_cell = cells.get(p).map(|c| c.as_ref()).unwrap_or("");
                        if is_valid_tabular_account_cell(acc_cell)
                            && self.is_valid_tabular_password_cell(pw_cell)
                            && !is_dummy_id_pw_pair(acc_cell, pw_cell)
                        {
                            matched_lines[idx] = true;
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
                                location: format_location(
                                    section_label,
                                    Some(row_idx + 1),
                                    "표 헤더·데이터 행",
                                ),
                                masked_match: masked_row,
                                paired_id: clean_acc,
                                remediation_hint: "계정/비밀번호 표 문서는 전 계정을 새 비밀번호로 변경한 뒤 PC에서 삭제해야 합니다.".to_string(),
                                secret_fp: self.secret_fingerprint(pw_cell),
                            });
                        } else {
                            // Stop if another header row or non-matching rows end this table
                            if cells.iter().any(|c| self.is_password_header_cell(c))
                                && cells.iter().any(|c| self.is_account_header_cell(c))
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
            } else if idx + 1 < lines.len() && !matched_lines[idx + 1] {
                // Consecutive vertical table header cells (e.g. HWP 5.0 paragraph-per-cell:
                // `아이디\n비밀번호\n...\nhong_gd\nKorP@ss2026!`)
                let l1 = lines[idx + 1].trim();
                if self.is_account_header_cell(trimmed_hdr)
                    && !self.is_password_header_cell(trimmed_hdr)
                    && self.is_password_header_cell(l1)
                {
                    let end_row = (idx + 7).min(lines.len() - 1);
                    let mut chosen: Option<(usize, &str, Option<usize>, Option<&str>)> = None;

                    // Pass 1: Prefer paired (inline columns OR consecutive vertical ID -> PW)
                    // before matching a single cell as an unpaired password.
                    let mut prev_acc_cand: Option<(usize, &str)> = None;
                    for (r_idx, row) in lines.iter().enumerate().take(end_row + 1).skip(idx + 2) {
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
                                .find(|c| self.is_valid_tabular_password_cell(c))
                            && let Some(acc_cell) = row_cells.iter().copied().find(|c| {
                                *c != pw_cell
                                    && is_valid_tabular_account_cell(c)
                                    && !is_dummy_id_pw_pair(c, pw_cell)
                            })
                        {
                            chosen = Some((r_idx, pw_cell, None, Some(acc_cell)));
                            break;
                        }
                        if let Some((acc_idx, acc_cell)) = prev_acc_cand
                            && self.is_valid_tabular_password_cell(rtrim)
                            && !is_dummy_id_pw_pair(acc_cell, rtrim)
                        {
                            chosen = Some((r_idx, rtrim, Some(acc_idx), Some(acc_cell)));
                            break;
                        }
                        if !self.is_account_header_cell(rtrim)
                            && !self.is_password_header_cell(rtrim)
                            && is_valid_tabular_account_cell(rtrim)
                        {
                            prev_acc_cand = Some((r_idx, rtrim));
                        }
                    }

                    // Pass 2: Unpaired vertical password fallback.
                    if chosen.is_none() {
                        for (r_idx, row) in lines.iter().enumerate().take(end_row + 1).skip(idx + 2) {
                            if matched_lines[r_idx] {
                                continue;
                            }
                            let rtrim = row.trim();
                            if rtrim.is_empty() || rtrim.len() > 256 {
                                continue;
                            }
                            let row_pw = if self.is_valid_tabular_password_cell(rtrim) {
                                Some(rtrim)
                            } else {
                                split_table_cells(rtrim)
                                    .into_iter()
                                    .find(|c| self.is_valid_tabular_password_cell(c))
                            };
                            if let Some(pw_cell) = row_pw {
                                chosen = Some((r_idx, pw_cell, None, None));
                                break;
                            }
                        }
                    }

                    if let Some((r_idx, pw_cell, acc_line_opt, acc_opt)) = chosen {
                        let clean_acc = acc_opt.and_then(sanitize_paired_id);
                        matched_lines[idx] = true;
                        matched_lines[idx + 1] = true;
                        if let Some(acc_idx) = acc_line_opt {
                            matched_lines[acc_idx] = true;
                        }
                        matched_lines[r_idx] = true;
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
                                Some(r_idx + 1),
                                "세로 표 헤더·데이터",
                            ),
                            masked_match: masked,
                            paired_id: clean_acc,
                            remediation_hint: "계정/비밀번호 표 문서는 전 계정을 새 비밀번호로 변경한 뒤 PC에서 삭제해야 합니다.".to_string(),
                            secret_fp: self.secret_fingerprint(pw_cell),
                        });
                    }
                }
            }
        }
    }

    /// Stage 3A-2 (High-Precision Default): Detects explicit co-occurring `ID` + `PW`
    /// assignments on the same line or adjacent lines (`abs_diff <= 3`) in user memos/documents,
    /// including short or low-entropy passwords like `id : dty` + `pw : ww111`.
    fn scan_explicit_id_pw_pairs(
        &self,
        lines: &[&str],
        section_label: Option<&str>,
        matched_lines: &mut [bool],
        out: &mut Vec<RawFinding>,
    ) {
        let mut pw_candidates: std::collections::HashMap<usize, Vec<(&str, usize, usize)>> =
            std::collections::HashMap::new();
        let mut pw_line_indices: Vec<usize> = Vec::new();

        for (idx, line) in lines.iter().enumerate() {
            if matched_lines[idx] || line.trim().is_empty() || line.len() > 512 {
                continue;
            }
            let mut row_cands: Vec<(&str, usize, usize)> = Vec::new();
            for cap in self.explicit_pw_assign.captures_iter(line) {
                if let Some(m) = cap.get(1) {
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

        if pw_line_indices.is_empty() {
            return;
        }

        let mut id_cache: std::collections::HashMap<usize, Vec<(&str, usize, usize)>> =
            std::collections::HashMap::new();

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
            let all_pw_spans: Vec<(usize, usize)> =
                row_pws.iter().map(|&(_, s, e)| (s, e)).collect();

            id_cache
                .entry(pw_idx)
                .or_insert_with(|| self.extract_id_candidates_in_line(lines[pw_idx]));

            for &(pw_val, pw_start, pw_end) in row_pws {
                let same_line_id = id_cache
                    .get(&pw_idx)
                    .map(Vec::as_slice)
                    .unwrap_or(&[])
                    .iter()
                    .find(|&&(id_val, id_s, id_e)| {
                        (id_e <= pw_start || pw_end <= id_s) && !is_dummy_id_pw_pair(id_val, pw_val)
                    })
                    .map(|&(id_val, _, _)| id_val);

                let matched_id = if let Some(id_val) = same_line_id {
                    Some(id_val)
                } else {
                    let mut found: Option<&str> = None;
                    'dist_loop: for dist in 1usize..=3 {
                        for cand_idx in [
                            pw_idx.checked_sub(dist),
                            (pw_idx + dist < lines.len()).then_some(pw_idx + dist),
                        ]
                        .into_iter()
                        .flatten()
                        {
                            if !has_clean_pair_gap(lines, &pw_candidates, cand_idx, pw_idx) {
                                continue;
                            }
                            let cands = id_cache
                                .entry(cand_idx)
                                .or_insert_with(|| self.extract_id_candidates_in_line(lines[cand_idx]));
                            if let Some(&(id_val, _, _)) = cands
                                .iter()
                                .find(|&&(id_val, _, _)| !is_dummy_id_pw_pair(id_val, pw_val))
                            {
                                found = Some(id_val);
                                break 'dist_loop;
                            }
                        }
                    }
                    found
                };

                if let Some(id_val) = matched_id {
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
                        remediation_hint: "메모·문서에 계정(ID)과 비밀번호(PW)가 함께 기록되어 있습니다. 실제 계정 비밀번호를 변경한 뒤 PC에서 파일을 삭제하세요.".to_string(),
                        secret_fp: self.secret_fingerprint(pw_val),
                    });
                    break;
                }
            }
        }
    }

    fn is_account_header_cell(&self, cell: &str) -> bool {
        let c = cell.trim().trim_matches(['*', '`', '[', ']']);
        let len = c.chars().count();
        (1..=20).contains(&len)
            && !c.contains(['.', '?', '!', ':', '='])
            && self.table_account_hdr.is_match(c)
    }

    fn is_password_header_cell(&self, cell: &str) -> bool {
        let c = cell.trim().trim_matches(['*', '`', '[', ']']);
        let len = c.chars().count();
        if !(2..=20).contains(&len) || c.contains(['.', '?', '!', ':', '=']) {
            return false;
        }
        if self.table_password_hdr.is_match(c) {
            return true;
        }
        let lower = c.to_ascii_lowercase();
        lower.ends_with("비밀번호") || lower.ends_with("패스워드") || lower.ends_with("비번")
    }

    fn is_valid_tabular_password_cell(&self, cell: &str) -> bool {
        let pw = trim_trailing_punct(cell.trim());
        !pw.contains(char::is_whitespace) && pw.chars().count() <= 48 && is_valid_paired_pw_val(pw)
    }

    /// Layers A–D: Handles unlabeled plain-text memos (`새 텍스트 문서.txt`, `memo.txt`, etc.)
    /// containing custom keywords, workplace services, `<id> / <pw>` pairs, or standalone naked passwords.
    #[allow(clippy::too_many_arguments)]
    fn scan_unlabeled_memo_layers(
        &self,
        lines: &[&str],
        section_label: Option<&str>,
        matched_lines: &[bool],
        custom_keywords: &[String],
        allow_heuristic_layers: bool,
        require_strong_default: bool,
        allow_standalone: bool,
        out: &mut Vec<RawFinding>,
    ) {
        let mut consumed = matched_lines.to_vec();

        for idx in 0..lines.len() {
            if out.len() >= 64 {
                break;
            }
            if consumed[idx] {
                continue;
            }
            let line = lines[idx].trim();
            if line.is_empty()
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
            {
                continue;
            }

            // Layer D: User-supplied custom keyword anchor (company portal, user ID, etc.)
            if !custom_keywords.is_empty() {
                let line_lower = line.to_lowercase();
                if let Some(matched_kw) = custom_keywords
                    .iter()
                    .find(|kw| !kw.is_empty() && line_lower.contains(kw.as_str()))
                    && let Some((ci, start, end)) = self.find_best_anchored_password(
                        lines,
                        idx,
                        &consumed,
                        Some(matched_kw),
                        false,
                    )
                {
                    consumed[idx] = true;
                    consumed[ci] = true;
                    let pw_val = &lines[ci][start..end];
                    let paired = self.find_memo_paired_id(lines, idx, ci, start, end, pw_val);
                    let spans = self.collect_memo_password_spans(lines[ci], start, end);
                    out.push(RawFinding {
                        severity: if paired.is_some() {
                            Severity::Critical
                        } else {
                            Severity::Medium
                        },
                        category: FindingCategory::PasswordDocument,
                        rule_id: "memo.custom_keyword_credential".to_string(),
                        rule_name: "사용자 지정 키워드 인접 비밀번호 추정".to_string(),
                        location: format_location(section_label, Some(ci + 1), "메모 본문"),
                        masked_match: mask_context_line_with_spans(lines[ci], start, end, &spans),
                        paired_id: paired,
                        remediation_hint: "입력한 사내 시스템/계정 키워드 주변에서 비밀번호 형태 문자열이 발견되었습니다. 실제 비밀번호라면 변경 후 삭제하세요.".to_string(),
                        secret_fp: self.secret_fingerprint(pw_val),
                    });
                    continue;
                }
            }

            if !allow_heuristic_layers {
                continue;
            }

            // Layer A: Built-in IPv4 / Email / Account / ID= / Workplace Service / URL anchor
            let has_builtin_anchor = self.memo_ipv4.is_match(line)
                || self.memo_email.is_match(line)
                || self.memo_account.is_match(line)
                || self.memo_id_assign.is_match(line)
                || self.memo_service_en.is_match(line)
                || self.memo_service_ko.is_match(line);
            let is_url_anchor = !has_builtin_anchor
                && (line.contains("https://") || line.contains("http://"));
            if (has_builtin_anchor || is_url_anchor)
                && let Some((ci, start, end)) = self.find_best_anchored_password(
                    lines,
                    idx,
                    &consumed,
                    None,
                    is_url_anchor || require_strong_default,
                )
            {
                consumed[idx] = true;
                consumed[ci] = true;
                let pw_val = &lines[ci][start..end];
                let paired = self.find_memo_paired_id(lines, idx, ci, start, end, pw_val);
                let spans = self.collect_memo_password_spans(lines[ci], start, end);
                out.push(RawFinding {
                    severity: if paired.is_some() {
                        Severity::Critical
                    } else {
                        Severity::Medium
                    },
                    category: FindingCategory::PasswordDocument,
                    rule_id: "memo.adjacent_credential".to_string(),
                    rule_name: "메모 내 서비스·계정 인접 비밀번호 추정".to_string(),
                    location: format_location(section_label, Some(ci + 1), "메모 본문"),
                    masked_match: mask_context_line_with_spans(lines[ci], start, end, &spans),
                    paired_id: paired,
                    remediation_hint: "서비스명·IP·이메일·계정 주변에 비밀번호 형태 문자열이 발견되었습니다. 실제 비밀번호라면 교체 후 삭제하세요.".to_string(),
                    secret_fp: self.secret_fingerprint(pw_val),
                });
                continue;
            }

            // Layer B: Delimited `<id> / <password>`, `<id>, <password>`, or multi-column tab pair
            if let Some((left_id, start, end)) = self.find_delimited_id_pw_pair(lines[idx]) {
                consumed[idx] = true;
                let clean_id = sanitize_paired_id(left_id);
                let spans = self.collect_memo_password_spans(lines[idx], start, end);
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
                    remediation_hint: "키워드 없이 `아이디 / 비밀번호` 형태로 기록된 항목으로 추정됩니다. 확인 후 비밀번호 변경 및 파일 삭제를 권장합니다.".to_string(),
                    secret_fp: self.secret_fingerprint(&lines[idx][start..end]),
                });
                continue;
            }

            // Layer C: Standalone naked password token line (e.g., `blueSky99!`) in compact memos
            if allow_standalone
                && let Some(tok) = self.find_standalone_password_token(line)
            {
                consumed[idx] = true;
                out.push(RawFinding {
                    severity: Severity::Medium,
                    category: FindingCategory::PasswordDocument,
                    rule_id: "memo.standalone_password_line".to_string(),
                    rule_name: "단서 없는 소형 메모 내 단독 비밀번호 형태 문자열".to_string(),
                    location: format_location(section_label, Some(idx + 1), "메모 본문"),
                    masked_match: mask_secret(tok),
                    paired_id: None,
                    remediation_hint: "제목·키워드 없이 비밀번호 규칙(영문·숫자·특수문자 조합)에 부합하는 단독 문자열이 발견되었습니다. 비밀번호 메모라면 교체 후 삭제하세요.".to_string(),
                    secret_fp: self.secret_fingerprint(tok),
                });
            }
        }
    }

    fn find_best_anchored_password(
        &self,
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
                || (ctrim.contains('=') && (ci != anchor_idx || !self.memo_id_assign.is_match(ctrim)))
            {
                continue;
            }
            if let Some((score, start, end)) =
                self.find_best_memo_token_in_line(line, require_strong, exclude_keyword)
            {
                let replace = match best {
                    None => true,
                    Some((best_score, _, _, _)) => score > best_score,
                };
                if replace {
                    best = Some((score, ci, start, end));
                }
            }
        }
        best.map(|(_, ci, s, e)| (ci, s, e))
    }

    fn find_best_memo_token_in_line(
        &self,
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
                self.consider_memo_token_slice(
                    line,
                    raw_start,
                    i,
                    require_strong,
                    exclude_keyword,
                    &mut best,
                );

                // Also inspect sub-tokens inside `root/Tricky#2026!` or `PASS:KorP@ss2026!`,
                // while skipping filesystem paths (`/usr/bin/...`, `./a/b`, `foo/bar/baz`, `C:\...`).
                let is_fs_path = raw_tok.starts_with('/')
                    || raw_tok.starts_with('.')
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
                                self.consider_memo_token_slice(
                                    line,
                                    raw_start + sub_start,
                                    raw_start + rel_idx,
                                    require_strong,
                                    exclude_keyword,
                                    &mut best,
                                );
                            }
                            sub_start = rel_idx + 1;
                        }
                    }
                    if sub_start < raw_tok.len() {
                        self.consider_memo_token_slice(
                            line,
                            raw_start + sub_start,
                            i,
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
        &self,
        line: &str,
        raw_start: usize,
        raw_end: usize,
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
        let (tok, start, end) =
            trim_match_with_offsets(line, base_start, base_start + unwrapped.len());
        if let Some(kw) = exclude_keyword
            && tok.to_lowercase() == kw
        {
            return;
        }
        if let Some(score) = self.score_memo_password_candidate(tok, require_strong)
            && best.is_none_or(|(bs, _, _)| score > bs)
        {
            *best = Some((score, start, end));
        }
    }

    fn find_delimited_id_pw_pair<'a>(&self, raw_line: &'a str) -> Option<(&'a str, usize, usize)> {
        let trimmed = raw_line.trim();
        let tab_count = trimmed.matches('\t').count();
        if trimmed.is_empty()
            || trimmed.len() > 256
            || trimmed.starts_with('|')
            || trimmed.matches('|').count() >= 2
            || tab_count >= 5
            || trimmed.contains("://")
            || trimmed.contains('=')
            || trimmed.contains('{')
            || trimmed.contains('}')
        {
            return None;
        }

        if let Some(first_word) = trimmed.split_whitespace().next()
            && matches!(
                first_word.to_ascii_uppercase().as_str(),
                "FROM"
                    | "RUN"
                    | "COPY"
                    | "ADD"
                    | "CMD"
                    | "ENTRYPOINT"
                    | "WORKDIR"
                    | "EXPOSE"
                    | "ENV"
                    | "ARG"
                    | "LABEL"
                    | "VOLUME"
                    | "USER"
            )
        {
            return None;
        }

        // Multi-column headerless tab rows (e.g. Excel 3-col: `사내망\thong.gd\tKorP@ss2026!`)
        if tab_count >= 2 {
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
                let right_part = right_col_raw.trim_start();
                let Some(pw_tok_raw) = right_part.split_whitespace().next() else {
                    continue;
                };
                if !is_valid_id_column_cell(left) {
                    continue;
                }
                let raw_s = right_col_start + right_trimmed_ws;
                let (pw_tok, start, end) =
                    trim_match_with_offsets(raw_line, raw_s, raw_s + pw_tok_raw.len());
                if !left.eq_ignore_ascii_case(pw_tok)
                    && self.score_strong_delimited_pw(pw_tok)
                {
                    return Some((left, start, end));
                }
            }
            return None;
        }

        let leading_ws = raw_line.len() - raw_line.trim_start().len();
        let sep_match = [" / ", " | ", "\t", " : "]
            .iter()
            .filter_map(|sep| trimmed.find(sep).map(|pos| (pos, sep.len())))
            .min_by_key(|(pos, _)| *pos)
            .or_else(|| {
                // Single '|', '/', or 2-col CSV ',' when neither side looks like path/image:tag/prose
                if let Some(pos) = trimmed.find('|') {
                    Some((pos, 1))
                } else if let Some(pos) = trimmed.find('/') {
                    let left = &trimmed[..pos];
                    let right = &trimmed[pos + 1..];
                    let right_first = right.split_whitespace().next().unwrap_or("");
                    if !left.is_empty()
                        && !left.contains(char::is_whitespace)
                        && !left.contains('\\')
                        && !right.contains('/')
                        && !right.contains('\\')
                        && !right_first.contains(':')
                        && !left.chars().all(|c| c.is_ascii_digit())
                    {
                        Some((pos, 1))
                    } else {
                        None
                    }
                } else if trimmed.matches(',').count() == 1
                    && let Some(pos) = trimmed.find(',')
                {
                    let left = trimmed[..pos].trim();
                    let right = trimmed[pos + 1..].trim();
                    if !left.contains(char::is_whitespace) && !right.contains(char::is_whitespace) {
                        Some((pos, 1))
                    } else {
                        None
                    }
                } else {
                    None
                }
            });

        let (sep_pos, sep_len) = sep_match?;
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
        if !left.eq_ignore_ascii_case(pw_tok)
            && self.score_strong_delimited_pw(pw_tok)
        {
            return Some((left, start, end));
        }
        None
    }

    fn extract_id_candidates_in_line<'a>(&self, line: &'a str) -> Vec<(&'a str, usize, usize)> {
        if line.trim().is_empty() || line.len() > 512 {
            return Vec::new();
        }
        let mut ids = Vec::new();
        for cap in self.explicit_id_assign.captures_iter(line) {
            if let (Some(full_m), Some(m)) = (cap.get(0), cap.get(1)) {
                if is_quoted_generic_resource_id_key(&line[full_m.start()..m.start()]) {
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
            && is_explicit_two_token_id_key(&key)
            && is_valid_paired_id_val(val)
        {
            ids.push((val, s, e));
        }
        ids
    }

    fn find_nearby_paired_id<'a>(
        &self,
        lines: &[&'a str],
        pw_idx: usize,
        pw_start: usize,
        pw_end: usize,
        pw_val: &str,
    ) -> Option<&'a str> {
        if pw_idx >= lines.len() || lines[pw_idx].len() > 8192 {
            return None;
        }
        let empty_pws: &[Vec<(&str, usize, usize)>] = &[];
        if let Some((id_val, _, _)) = self
            .extract_id_candidates_in_line(lines[pw_idx])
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
                if !has_clean_pair_gap_slices(lines, empty_pws, cand_idx, pw_idx) {
                    continue;
                }
                if let Some((id_val, _, _)) = self
                    .extract_id_candidates_in_line(lines[cand_idx])
                    .into_iter()
                    .find(|&(id_val, _, _)| !is_dummy_id_pw_pair(id_val, pw_val))
                {
                    return Some(id_val);
                }
            }
        }
        None
    }

    fn find_memo_paired_id(
        &self,
        lines: &[&str],
        anchor_idx: usize,
        pw_idx: usize,
        pw_start: usize,
        pw_end: usize,
        pw_val: &str,
    ) -> Option<String> {
        if let Some(id_val) = self.find_nearby_paired_id(lines, pw_idx, pw_start, pw_end, pw_val)
            && let Some(clean) = sanitize_paired_id(id_val)
        {
            return Some(clean);
        }
        // Check `user/password` left sub-token on the same token (e.g., `root/Tricky#2026!`)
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
        // Check email anchor on the anchor line
        if let Some(anchor_line) = lines.get(anchor_idx).copied()
            && let Some(m) = self.memo_email.find(anchor_line)
        {
            let email = m.as_str();
            if !is_dummy_id_pw_pair(email, pw_val)
                && let Some(clean) = sanitize_paired_id(email)
            {
                return Some(clean);
            }
        }
        // Check intermediate bare single-token ID/account line (`<IP/Host>` -> `<Account ID>` -> `<Password>`)
        if anchor_idx < pw_idx {
            for mid_line in lines.iter().take(pw_idx).skip(anchor_idx + 1) {
                let mid = mid_line.trim();
                if mid.is_empty() {
                    continue;
                }
                if !mid.contains(char::is_whitespace)
                    && !mid.contains("://")
                    && !self.memo_ipv4.is_match(mid)
                    && is_valid_id_column_cell(mid)
                    && !is_dummy_id_pw_pair(mid, pw_val)
                    && self.score_memo_password_candidate(mid, true).is_none()
                    && let Some(clean) = sanitize_paired_id(mid)
                {
                    return Some(clean);
                }
            }
        }
        None
    }

    fn collect_memo_password_spans(
        &self,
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
                    && self.score_memo_password_candidate(tok, false).is_some()
                {
                    spans.push((s, e));
                }
                if !raw_tok.contains("://") && (raw_tok.contains(':') || raw_tok.contains('/')) {
                    let mut sub_s = 0usize;
                    for (rel_idx, ch) in raw_tok.char_indices() {
                        if ch == ':' || ch == '/' {
                            if sub_s < rel_idx {
                                let (st, ss, se) = trim_match_with_offsets(
                                    line,
                                    raw_start + sub_s,
                                    raw_start + rel_idx,
                                );
                                if (ss != primary_start || se != primary_end)
                                    && self.score_memo_password_candidate(st, false).is_some()
                                {
                                    spans.push((ss, se));
                                }
                            }
                            sub_s = rel_idx + 1;
                        }
                    }
                    if sub_s < raw_tok.len() {
                        let (st, ss, se) =
                            trim_match_with_offsets(line, raw_start + sub_s, i);
                        if (ss != primary_start || se != primary_end)
                            && self.score_memo_password_candidate(st, false).is_some()
                        {
                            spans.push((ss, se));
                        }
                    }
                }
            }
        }
        spans
    }

    fn find_standalone_password_token<'a>(&self, trimmed_line: &'a str) -> Option<&'a str> {
        if trimmed_line.contains(char::is_whitespace)
            || trimmed_line.contains('=')
            || trimmed_line.contains('/')
            || trimmed_line.contains('\\')
        {
            return None;
        }
        let tok = trim_trailing_punct(trimmed_line);
        let char_len = tok.chars().count();
        if !(7..=36).contains(&char_len) {
            return None;
        }
        if self.is_non_password_artifact(tok) {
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

        if strong_three_class || strong_mixed_alnum {
            Some(tok)
        } else {
            None
        }
    }

    fn score_strong_delimited_pw(&self, tok: &str) -> bool {
        if self.score_memo_password_candidate(tok, true).is_none() {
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

    fn score_memo_password_candidate(&self, tok: &str, require_strong: bool) -> Option<u8> {
        let char_len = tok.chars().count();
        let min_len = if require_strong { 7 } else { 6 };
        if !(min_len..=40).contains(&char_len) || self.is_non_password_artifact(tok) {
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

        if require_strong {
            let is_upper_hyphen_code =
                has_upper && !has_lower && has_digit && !has_strong_pw_special && tok.contains('-');
            let ok = !is_upper_hyphen_code
                && ((has_alpha && has_digit && has_pw_special && entropy >= 2.4)
                    || (has_lower
                        && has_upper
                        && (digit_count >= 2 || (upper_count >= 2 && has_digit))
                        && entropy >= 2.8)
                    || (has_lower && has_upper && has_strong_pw_special && entropy >= 2.8));
            if !ok {
                return None;
            }
        } else {
            let ok = (has_alpha && has_digit && entropy >= 2.2)
                || (has_lower && has_upper && has_strong_pw_special && entropy >= 2.5);
            if !ok {
                return None;
            }
        }

        let bonus = u8::from(has_lower && has_upper);
        let strong_special_bonus = u8::from(has_strong_pw_special) * 4;
        let len_bonus = u8::from(char_len >= 8);
        Some(class_count * 10 + bonus * 3 + strong_special_bonus + len_bonus)
    }

    fn is_non_password_artifact(&self, tok: &str) -> bool {
        let lower = tok.to_ascii_lowercase();
        if lower.starts_with("http://")
            || lower.starts_with("https://")
            || tok.contains("://")
            || tok.contains('/')
            || tok.contains('\\')
            || tok.contains('=')
            || tok.contains('`')
            || tok.contains('(')
            || tok.contains(')')
            || tok.contains('[')
            || tok.contains(']')
            || tok.contains('<')
            || tok.contains('>')
            || tok.starts_with("./")
            || tok.starts_with("../")
            || (tok.len() >= 3
                && tok.as_bytes()[1] == b':'
                && (tok.as_bytes()[2] == b'\\' || tok.as_bytes()[2] == b'/'))
            || self.memo_email.is_match(tok)
            || self.memo_ipv4.is_match(tok)
            || self.uuid_re.is_match(tok)
            || self.semver_re.is_match(tok)
            || is_placeholder(tok)
            || has_gitleaks_stopword(tok)
            || is_non_secret_value(tok, true)
            || is_indirect_reference(tok, false, false)
            || has_ignored_filename_or_domain_suffix(&lower)
        {
            return true;
        }

        // Screen resolutions like 1440x900 or 390x844
        if let Some((w, h)) = tok.split_once(['x', 'X'])
            && !w.is_empty()
            && !h.is_empty()
            && w.bytes().all(|b| b.is_ascii_digit())
            && h.bytes().all(|b| b.is_ascii_digit())
        {
            return true;
        }

        // Pure hex (Git SHA, MD5, SHA-256)
        if tok.len() >= 16 && tok.bytes().all(|b| b.is_ascii_hexdigit()) {
            return true;
        }

        // ISO dates/timestamps/phone-like numbers (digits + separators only)
        if tok
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '-' | ':' | '.' | '/' | 'T' | 'Z'))
        {
            return true;
        }

        // Code syntax punctuation
        if tok.contains("()")
            || tok.contains("{}")
            || tok.contains("[]")
            || tok.contains("=>")
            || tok.contains("->")
            || tok.contains("::")
            || tok.contains("==")
            || tok.contains("!=")
        {
            return true;
        }

        // Non-ASCII tokens, Markdown emphasis, @handles, time durations, snake_case IDs, ticket IDs
        if !tok.is_ascii()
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
}

fn split_line_strs(text: &str) -> Vec<&str> {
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

fn split_lines_with_offsets(text: &str) -> Vec<(&str, usize)> {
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

fn surface_kind_for(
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
    if crate::targets::path_bytes_contains_ci(path, b"stickynotes")
        || crate::targets::path_bytes_contains_ci(path, b"sticky notes")
        || crate::targets::path_bytes_contains_ci(path, b"onenote")
        || crate::targets::path_bytes_contains_ci(path, b"notes.sdk")
        || crate::targets::path_bytes_contains_ci(path, b"backups")
        || ext == "snt"
    {
        let path_lower = path.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
        if path_lower.contains("stickynotes")
            || path_lower.contains("sticky notes")
            || path_lower.contains("onenote")
            || path_lower.contains("notes.sdk")
            || path_lower.contains("/backups/")
            || ext == "snt"
        {
            return SurfaceKind::MemoApp;
        }
    }
    if is_source_code_ext(ext) {
        return SurfaceKind::SourceCode;
    }
    if matches!(ext, "txt" | "md" | "csv" | "tsv" | "rtf" | "eml" | "msg" | "hwp" | "hwpx" | "pdf")
        || ext.is_empty()
    {
        return SurfaceKind::UserDocument;
    }
    SurfaceKind::Unknown
}

#[allow(clippy::too_many_arguments)]
fn classify_ast_context(
    ext: &str,
    section_label: Option<&str>,
    text: &str,
    line_byte_offset: usize,
    val_start: usize,
    val_end: usize,
    include_test_files: bool,
    ast_cache: &mut Option<Option<AstContextMap>>,
) -> AstContext {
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

fn is_structured_secret_key(leaf_key: &str, key_path: &str) -> bool {
    let leaf_lower = leaf_key.to_ascii_lowercase();
    let path_lower = key_path.to_ascii_lowercase();
    if is_non_secret_en_key(&leaf_lower)
        || leaf_lower.contains("public")
        || path_lower.contains("publickey")
        || path_lower.contains(".i18n.")
        || path_lower.contains(".locale")
        || path_lower.contains("translations.")
        || path_lower.ends_with(".description")
        || path_lower.ends_with(".title")
        || path_lower.ends_with(".placeholder")
    {
        return false;
    }
    if matches!(
        leaf_lower.as_str(),
        "password"
            | "passwd"
            | "pwd"
            | "pw"
            | "passphrase"
            | "secret"
            | "secretkey"
            | "secret_key"
            | "clientsecret"
            | "client_secret"
            | "appsecret"
            | "app_secret"
            | "jwtsecret"
            | "jwt_secret"
            | "apikey"
            | "api_key"
            | "accesskey"
            | "access_key"
            | "privatekey"
            | "private_key"
            | "masterkey"
            | "master_key"
            | "encryptionkey"
            | "encryption_key"
            | "signingkey"
            | "signing_key"
            | "authkey"
            | "auth_key"
            | "authtoken"
            | "auth_token"
            | "accesstoken"
            | "access_token"
            | "refreshtoken"
            | "refresh_token"
            | "oauthtoken"
            | "oauth_token"
            | "sessiontoken"
            | "session_token"
            | "servicerolekey"
            | "service_role_key"
            | "apitoken"
            | "api_token"
            | "bottoken"
            | "bot_token"
            | "bearertoken"
            | "bearer_token"
            | "connectionstring"
            | "connection_string"
            | "connstr"
            | "비밀번호"
            | "패스워드"
            | "비번"
            | "암호"
            | "인증키"
            | "접속키"
            | "시크릿"
    ) {
        return true;
    }
    leaf_key.ends_with("Pass")
        || leaf_key.ends_with("Pw")
        || [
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
            "비밀번호",
            "패스워드",
            "비번",
        ]
        .iter()
        .any(|suf| leaf_lower.ends_with(suf))
}

fn is_structured_password_leaf(leaf_lower: &str) -> bool {
    matches!(
        leaf_lower,
        "password" | "passwd" | "pwd" | "pw" | "user_pw" | "db_pw" | "passphrase"
            | "비밀번호" | "패스워드" | "비번"
    ) || leaf_lower.ends_with("_password")
        || leaf_lower.ends_with("_passwd")
        || leaf_lower.ends_with("_pwd")
        || leaf_lower.ends_with("_pw")
}

/// Layer E: Safety-net ManualReviewMemo (`Info`) for remaining contextless small memos,
/// surfacing metadata-only risk signals without ever exposing raw file content.
pub fn check_manual_review_memo(
    path: &Path,
    size_bytes: u64,
    modified_epoch: Option<u64>,
    text: &str,
    already_has_actionable_finding: bool,
) -> Option<RawFinding> {
    if already_has_actionable_finding || size_bytes == 0 || size_bytes > 16_384 {
        return None;
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();
    if !matches!(ext.as_str(), "txt" | "md") {
        return None;
    }

    let path_lower = path.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    if [
        ".egg-info/",
        ".dist-info/",
        "/skills/",
        "/instructions/",
        "/locales/",
        "/locale/",
    ]
    .iter()
    .any(|seg| path_lower.contains(seg))
    {
        return None;
    }

    let file_name_lower = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| n.to_ascii_lowercase())
        .unwrap_or_default();
    if is_excluded_doc_filename(&file_name_lower) {
        return None;
    }

    let non_empty_lines: Vec<&str> = text.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    if non_empty_lines.is_empty() {
        return None;
    }

    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let untitled_or_memo_name = [
        "새 텍스트 문서",
        "new text document",
        "제목 없음",
        "untitled",
        "메모",
        "memo",
        "note",
        "임시",
        "temp",
        "tmp",
        "정리",
        "todo",
        "작업",
        "목록",
        "리스트",
        "기록",
        "참고",
        "정보",
        "scratch",
        "draft",
        "list",
    ]
    .iter()
    .any(|prefix| stem.starts_with(prefix));

    let avg_line_chars = non_empty_lines
        .iter()
        .map(|l| l.chars().count())
        .sum::<usize>()
        / non_empty_lines.len().max(1);
    let small_desktop_txt = ext == "txt"
        && size_bytes <= 4_096
        && non_empty_lines.len() <= 40
        && avg_line_chars <= 90
        && (is_manual_memo_priority_dir(path) || untitled_or_memo_name);

    if (untitled_or_memo_name && size_bytes <= 4_096 && non_empty_lines.len() <= 60)
        || small_desktop_txt
    {
        let mut signals = Vec::new();
        if non_empty_lines
            .iter()
            .any(|l| l.split_whitespace().count() <= 2 && l.chars().count() <= 40)
        {
            signals.push("짧은 단일행");
        }
        if non_empty_lines
            .iter()
            .any(|l| l.chars().any(|c| c.is_ascii_digit()))
        {
            signals.push("숫자 포함");
        }
        if non_empty_lines
            .iter()
            .any(|l| l.contains('/') || l.contains(':') || l.contains('\t'))
        {
            signals.push("구분자(/, :) 행");
        }
        if let Some(mod_ts) = modified_epoch
            && let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH)
            && now.as_secs().saturating_sub(mod_ts) <= 7 * 86_400
        {
            signals.push("최근 7일 내 수정");
        }

        let signal_desc = if signals.is_empty() {
            String::new()
        } else {
            format!(" · 신호: [{}]", signals.join(" · "))
        };

        return Some(RawFinding {
            severity: Severity::Info,
            category: FindingCategory::ManualReviewMemo,
            rule_id: "memo.manual_review".to_string(),
            rule_name: "단서 없는 소형 메모 파일 (직접 확인 권장)".to_string(),
            location: "소형 텍스트 파일".to_string(),
            masked_match: format!(
                "단서 없는 소형 메모 ({}줄 · {size_bytes}B){signal_desc} — 평문 비밀번호 기재 여부 직접 확인 권장",
                non_empty_lines.len()
            ),
            paired_id: None,
            remediation_hint: "비밀번호 키워드 없이 작성된 메모 파일입니다. 파일을 열어 실제 비밀번호가 적혀 있다면 교체 후 삭제하세요.".to_string(),
            secret_fp: None,
        });
    }

    None
}

fn is_eligible_for_reuse_fingerprint(raw: &str) -> bool {
    let s = raw.trim();
    let len = s.len();
    if !(8..=512).contains(&len) || s.bytes().any(|b| b.is_ascii_whitespace()) {
        return false;
    }
    if is_placeholder(s) || is_sequential_string(s) || is_templated_secret(s) {
        return false;
    }
    let mut has_lower = false;
    let mut has_upper = false;
    let mut has_digit = false;
    let mut has_other = false;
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
    let classes = u8::from(has_lower) + u8::from(has_upper) + u8::from(has_digit) + u8::from(has_other);
    classes >= 2 || len >= 16
}

fn is_tabular_document_ext(ext: &str, section_label: Option<&str>) -> bool {
    if section_label.is_some() {
        return true;
    }
    ext.is_empty() || matches!(ext, "txt" | "csv" | "tsv" | "md" | "log")
}

fn is_document_or_memo_ext(ext: &str, section_label: Option<&str>) -> bool {
    section_label.is_some()
        || ext.is_empty()
        || matches!(
            ext,
            "txt"
                | "md"
                | "csv"
                | "tsv"
                | "log"
                | "rtf"
                | "doc"
                | "docx"
                | "xls"
                | "xlsx"
                | "ppt"
                | "pptx"
                | "hwp"
                | "hwpx"
                | "pdf"
                | "odt"
                | "ods"
        )
}

fn is_personal_memo_app_section(section_label: Option<&str>) -> bool {
    section_label.is_some_and(|s| {
        s == "메모장 임시탭"
            || s.starts_with("Sticky Notes")
            || s.starts_with("SQLite 메모")
            || s.starts_with("OneNote")
            || s == "IDE 미저장 백업"
    })
}

fn is_explicit_pair_document_ext(ext: &str, section_label: Option<&str>) -> bool {
    section_label.is_some()
        || ext.is_empty()
        || matches!(
            ext,
            "txt"
                | "md"
                | "csv"
                | "tsv"
                | "rtf"
                | "doc"
                | "docx"
                | "xls"
                | "xlsx"
                | "ppt"
                | "pptx"
                | "hwp"
                | "hwpx"
                | "pdf"
                | "odt"
                | "ods"
        )
}

fn has_clean_pair_gap(
    lines: &[&str],
    pw_candidates: &std::collections::HashMap<usize, Vec<(&str, usize, usize)>>,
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
        if pw_candidates.contains_key(&i) {
            return false;
        }
        non_empty += 1;
        if non_empty > 1 {
            return false;
        }
    }
    true
}

fn has_clean_pair_gap_slices(
    lines: &[&str],
    pw_candidates: &[Vec<(&str, usize, usize)>],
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
        if i < pw_candidates.len() && !pw_candidates[i].is_empty() {
            return false;
        }
        non_empty += 1;
        if non_empty > 1 {
            return false;
        }
    }
    true
}

/// Normalizes and validates an exposed ID for display; masks token-like strings so a
/// credential accidentally pasted into an ID field is never surfaced in plaintext.
pub fn sanitize_paired_id(raw_id: &str) -> Option<String> {
    let clean = trim_trailing_punct(raw_id.trim());
    if clean.is_empty()
        || clean
            .chars()
            .all(|c| matches!(c, '*' | '•' | '●' | 'x' | 'X' | '#' | '-' | '_' | '.'))
    {
        return None;
    }
    let lower = clean.to_ascii_lowercase();
    let known_token_prefix = [
        "sk-", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-", "xox",
        "akia", "asia", "aiza", "gocspx-", "lin_api_", "ntn_", "gsk_", "pplx-", "xai-",
        "eyj", "hf_", "npm_", "dapi", "sbp_", "hvs.", "dp.st.", "dp.pt.", "dp.sa.",
        "pscale_", "vcp_", "pmak-", "pul-", "glsa_", "glc_", "dckr_pat_",
    ]
    .iter()
    .any(|p| lower.starts_with(p));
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
    let before_val = prefix.trim_end_matches(|c: char| c.is_ascii_whitespace() || matches!(c, '"' | '\''));
    let Some(sep_trimmed) = before_val.strip_suffix(':').or_else(|| before_val.strip_suffix('=')) else {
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

fn find_real_pem_private_key(bytes: &[u8]) -> Option<usize> {
    let mut pos = 0usize;
    while let Some(rel) = memchr::memmem::find(&bytes[pos..], b"-----BEGIN ") {
        let abs = pos + rel;
        let hdr_end = (abs + 48).min(bytes.len());
        if let Some(pk_rel) = memchr::memmem::find(&bytes[abs..hdr_end], b"PRIVATE KEY-----") {
            let mut bpos = abs + pk_rel + "PRIVATE KEY-----".len();
            while bpos < bytes.len() {
                let b = bytes[bpos];
                if b.is_ascii_whitespace() {
                    bpos += 1;
                } else if b == b'\\'
                    && bytes.get(bpos + 1) == Some(&b'\\')
                    && bytes
                        .get(bpos + 2)
                        .is_some_and(|&c| c == b'n' || c == b'r' || c == b't')
                {
                    bpos += 3;
                } else if b == b'\\'
                    && bytes
                        .get(bpos + 1)
                        .is_some_and(|&c| c == b'n' || c == b'r' || c == b't')
                {
                    bpos += 2;
                } else {
                    break;
                }
            }
            let body_prefix = &bytes[bpos..(bpos + 24).min(bytes.len())];
            let mut base64_count = 0usize;
            while bpos + base64_count < bytes.len()
                && (bytes[bpos + base64_count].is_ascii_alphanumeric()
                    || matches!(bytes[bpos + base64_count], b'+' | b'/' | b'='))
            {
                base64_count += 1;
            }
            if base64_count >= 16
                && !starts_with_ascii_ci(body_prefix, b"YOUR_")
                && !starts_with_ascii_ci(body_prefix, b"EXAMPLE")
                && !starts_with_ascii_ci(body_prefix, b"DUMMY")
                && !starts_with_ascii_ci(body_prefix, b"PLACEHOLDER")
            {
                return Some(abs);
            }
        }
        pos = abs + 11;
    }
    None
}

fn starts_with_ascii_ci(hay: &[u8], prefix: &[u8]) -> bool {
    hay.len() >= prefix.len() && hay[..prefix.len()].eq_ignore_ascii_case(prefix)
}

fn is_valid_paired_id_val(raw: &str) -> bool {
    let val = trim_trailing_punct(raw.trim());
    let char_count = val.chars().count();
    if !(2..=64).contains(&char_count) {
        return false;
    }
    if val.starts_with(['=', '.', '?', '-', '$', '<']) || val.contains("://") {
        return false;
    }
    if is_templated_secret(val) || is_indirect_reference(val, false, false) {
        return false;
    }
    if val
        .chars()
        .all(|c| matches!(c, '*' | '•' | '●' | 'x' | 'X' | '#' | '-' | '_' | '?' | '.'))
    {
        return false;
    }
    if !val.chars().any(char::is_alphanumeric) {
        return false;
    }
    let lower = val.to_ascii_lowercase();
    !(matches!(
        lower.as_str(),
        "id"
            | "userid"
            | "user_id"
            | "username"
            | "user_name"
            | "account"
            | "login"
            | "example"
            | "sample"
            | "dummy"
            | "placeholder"
            | "your_id"
            | "my_id"
            | "insert_here"
            | "required"
            | "optional"
            | "none"
            | "null"
            | "undefined"
            | "empty"
            | "true"
            | "false"
            | "string"
            | "number"
            | "boolean"
            | "integer"
            | "n/a"
            | "tbd"
            | "todo"
            | "unknown"
            | "아이디"
            | "계정"
            | "입력"
            | "없음"
            | "미정"
            | "예시"
            | "선택"
    ) || lower.starts_with("your_")
        || lower.starts_with("example_")
        || lower.starts_with("dummy_")
        || lower.ends_with(".."))
}

fn is_valid_paired_pw_val(raw: &str) -> bool {
    let val = trim_trailing_punct(raw.trim());
    let char_count = val.chars().count();
    let has_ascii_digit = val.bytes().any(|b| b.is_ascii_digit());
    let len_ok = (4..=64).contains(&char_count) || (char_count == 3 && has_ascii_digit);
    if !len_ok || !val.chars().any(|c| c.is_ascii_alphanumeric()) {
        return false;
    }
    if val.chars().any(|c| {
        ('\u{AC00}'..='\u{D7A3}').contains(&c) || ('\u{3131}'..='\u{318E}').contains(&c)
    }) {
        return false;
    }
    if val
        .chars()
        .all(|c| matches!(c, '*' | '•' | '●' | 'x' | 'X' | '#' | '-' | '_' | '?' | '.'))
    {
        return false;
    }
    if val.starts_with(['=', '.', '?', '-', '$', '<']) || val.contains("://") {
        return false;
    }
    if is_templated_secret(val) || is_indirect_reference(val, false, false) {
        return false;
    }
    let lower = val.to_ascii_lowercase();
    // CSS hex colors (`#fff`, `#112233`), paths (`/a/b`), CSS/time units (`100px`), and dates/IPs (`2026-12`)
    if (val.starts_with('#')
        && matches!(val.len(), 4 | 5 | 7 | 9)
        && val[1..].bytes().all(|b| b.is_ascii_hexdigit()))
        || val.starts_with("./")
        || val.starts_with("../")
        || val.starts_with('/')
    {
        return false;
    }
    for unit in ["px", "em", "rem", "vh", "vw", "pt", "ms", "%"] {
        if let Some(stem) = lower.strip_suffix(unit)
            && !stem.is_empty()
            && stem.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        {
            return false;
        }
    }
    if val
        .bytes()
        .all(|b| b.is_ascii_digit() || b == b'.' || b == b'-' || b == b':')
        && (val.contains('.') || val.contains('-') || val.contains(':'))
    {
        return false;
    }
    if has_ignored_filename_or_domain_suffix(&lower) || is_textbook_dummy_or_ko_placeholder(&lower) {
        return false;
    }
    !(matches!(
        lower.as_str(),
        "password"
            | "passwd"
            | "pass"
            | "pwd"
            | "secret"
            | "token"
            | "apikey"
            | "api_key"
            | "changeme"
            | "change_me"
            | "example"
            | "sample"
            | "dummy"
            | "placeholder"
            | "your_password"
            | "your_pw"
            | "my_password"
            | "insert_here"
            | "required"
            | "optional"
            | "none"
            | "null"
            | "undefined"
            | "empty"
            | "true"
            | "false"
            | "string"
            | "number"
            | "boolean"
            | "integer"
            | "hidden"
            | "masked"
            | "default"
            | "same"
            | "auto"
            | "manual"
            | "unknown"
            | "todo"
            | "tbd"
            | "n/a"
            | "test"
            | "fail"
            | "strict"
            | "enabled"
            | "disabled"
            | "yes"
            | "no"
            | "ok"
    ) || lower.starts_with("your_")
        || lower.starts_with("example_")
        || lower.starts_with("dummy_")
        || lower.ends_with(".."))
}

fn is_dummy_id_pw_pair(id_val: &str, pw_val: &str) -> bool {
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

fn format_location(section_label: Option<&str>, line_no: Option<usize>, fallback: &str) -> String {
    match (section_label, line_no) {
        (Some(sec), Some(ln)) => format!("{sec} · {ln}행"),
        (Some(sec), None) => sec.to_string(),
        (None, Some(ln)) => format!("{ln}행"),
        (None, None) => fallback.to_string(),
    }
}

fn is_memo_candidate_ext(ext: &str) -> bool {
    ext.is_empty() || matches!(ext, "txt" | "md" | "csv" | "tsv" | "log" | "ini")
}

fn is_standalone_memo_ext(ext: &str) -> bool {
    ext.is_empty() || matches!(ext, "txt" | "md")
}

fn is_excluded_doc_filename(file_name_lower: &str) -> bool {
    file_name_lower.starts_with("readme")
        || file_name_lower == "dockerfile"
        || file_name_lower.starts_with("dockerfile.")
        || file_name_lower.ends_with(".dockerfile")
        || file_name_lower == "containerfile"
        || file_name_lower.starts_with("containerfile.")
        || matches!(
            file_name_lower,
            "requirements.txt"
                | "cmakelists.txt"
                | "copyright"
                | "copyright.txt"
                | "copyright.md"
                | "copying"
                | "copying.txt"
                | "history.txt"
                | "history.md"
                | "changelog.txt"
                | "license"
                | "license.txt"
                | "license.md"
                | "robots.txt"
                | "package.txt"
                | "sources.txt"
                | "top_level.txt"
                | "dependency_links.txt"
                | "entry_points.txt"
                | "requires.txt"
                | "contributing.md"
                | "code_of_conduct.md"
                | "authors.txt"
                | "notice.txt"
                | "third_party_notices.txt"
                | "changelog.md"
                | "readme.md"
                | "makefile"
                | "gnumakefile"
                | "jenkinsfile"
                | "vagrantfile"
                | "procfile"
                | "gemfile"
                | "rakefile"
                | "brewfile"
                | "justfile"
                | "caddyfile"
                | "docker-compose.yml"
                | "docker-compose.yaml"
                | "compose.yml"
                | "compose.yaml"
                | "releasenotes.txt"
                | "release_notes.txt"
                | "release-notes.txt"
                | "changes.txt"
        )
}

fn has_ignored_filename_or_domain_suffix(lower: &str) -> bool {
    [
        ".txt", ".md", ".pdf", ".xlsx", ".xls", ".docx", ".doc", ".pptx", ".ppt", ".hwp", ".hwpx",
        ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".zip", ".7z", ".rar", ".exe", ".dll",
        ".rs", ".py", ".js", ".ts", ".tsx", ".jsx", ".json", ".yml", ".yaml", ".xml", ".html",
        ".css", ".log", ".csv", ".tsv", ".toml", ".lock", ".def", ".sh", ".bat", ".ps1", ".cmd",
        ".cfg", ".conf", ".ini", ".env", ".sum", ".map", ".so", ".dylib", ".whl", ".gz", ".tar",
        ".dmg", ".msi", ".bak", ".old", ".tmp", ".com", ".net", ".org", ".kr", ".io", ".dev",
        ".ai", ".local", ".internal",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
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

fn is_valid_tabular_account_cell(cell: &str) -> bool {
    let trimmed = cell.trim();
    let len = trimmed.chars().count();
    (1..=40).contains(&len)
        && !trimmed.starts_with("---")
        && trimmed.chars().any(char::is_alphanumeric)
}

fn parse_csv_cells(row: &str) -> Vec<Cow<'_, str>> {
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

fn overlaps_any(accepted: &[LineHit], start: usize, end: usize) -> bool {
    accepted
        .iter()
        .any(|h| start < h.val_end && h.val_start < end)
}

fn snap_floor_char(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn snap_ceil_char(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

fn is_safe_env_template(lower: &str) -> bool {
    matches!(
        lower,
        ".env.example"
            | ".env.sample"
            | ".env.template"
            | ".env.dist"
            | ".env.schema"
            | "example.env"
            | "sample.env"
            | "template.env"
    ) || lower.ends_with(".env.example")
        || lower.ends_with(".env.sample")
        || lower.ends_with(".env.template")
        || lower.ends_with(".example.env")
        || lower.ends_with(".sample.env")
        || lower.ends_with(".template.env")
}

fn has_three_alnum_classes(s: &str) -> bool {
    let has_lower = s.chars().any(|c| c.is_ascii_lowercase());
    let has_upper = s.chars().any(|c| c.is_ascii_uppercase());
    let has_digit = s.chars().any(|c| c.is_ascii_digit());
    has_lower && has_upper && has_digit
}

fn is_local_or_example_host(host: &str) -> bool {
    let bare = if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next().unwrap_or(host)
    } else {
        host.split(':').next().unwrap_or(host)
    };
    let lower = bare.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "localhost" | "127.0.0.1" | "::1" | "0.0.0.0" | "example.com" | "host.docker.internal"
    ) || lower.ends_with(".example.com")
}

fn is_hard_db_placeholder(val: &str) -> bool {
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

fn unwrap_matching_enclosure(s: &str) -> &str {
    if s.len() >= 6
        && ((s.starts_with('(') && s.ends_with(')'))
            || (s.starts_with('[') && s.ends_with(']')))
    {
        return &s[1..s.len() - 1];
    }
    s
}

fn is_valid_id_column_cell(left: &str) -> bool {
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
        && left.chars().any(char::is_alphanumeric)
        && left
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '.' | '_' | '-' | '@' | ' '))
        && !has_ignored_filename_or_domain_suffix(&left_lower)
}

fn strip_escaped_suffix_tail(mut s: &str) -> &str {
    if let Some(idx) = [r"\r", r"\n"]
        .iter()
        .filter_map(|esc| s.find(esc))
        .min()
    {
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

fn trim_match_with_offsets(line: &str, raw_start: usize, raw_end: usize) -> (&str, usize, usize) {
    let raw = &line[raw_start..raw_end];
    let no_esc = strip_escaped_suffix_tail(raw);
    let lead = no_esc.len() - no_esc.trim_start_matches(['"', '\'']).len();
    let cleaned = trim_trailing_punct(&no_esc[lead..]);
    let start = raw_start + lead;
    let end = start + cleaned.len();
    (cleaned, start, end)
}

fn trim_trailing_punct(s: &str) -> &str {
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

fn clean_escaped_suffix(s: &str) -> &str {
    trim_trailing_punct(strip_escaped_suffix_tail(s))
}

fn has_ascii_credential_char(s: &str) -> bool {
    s.chars()
        .any(|c| c.is_ascii_alphanumeric() || c.is_ascii_punctuation())
}

fn has_mixed_secret_classes(s: &str) -> bool {
    let alpha = s.chars().any(|c| c.is_ascii_alphabetic());
    let digit_or_sym = s
        .chars()
        .any(|c| c.is_ascii_digit() || c.is_ascii_punctuation());
    alpha && digit_or_sym
}

fn is_localization_or_enum_token(val: &str, val_lower: &str) -> bool {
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

fn is_unquoted_call_target(val: &str, after_match: &str, was_quoted: bool) -> bool {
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

fn is_non_secret_en_key(key_lower: &str) -> bool {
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
        "boarding_pass",
        "render_pass",
        "shadow_pass",
        "depth_pass",
        "lighting_pass",
        "blur_pass",
        "shader_pass",
        "multi_pass",
        "first_pass",
        "second_pass",
        "final_pass",
        "test_pass",
        "build_pass",
        "check_pass",
        "low_pass",
        "high_pass",
        "band_pass",
        "forward_pass",
        "backward_pass",
        "day_pass",
        "vip_pass",
        "free_pass",
        "fast_pass",
        "hall_pass",
        "bypass",
        "compass",
        "surpass",
        "trespass",
    ];
    if NON_SECRET_EXACT.contains(&key_lower) {
        return true;
    }
    key_lower.ends_with("bypass")
        || key_lower.ends_with("by_pass")
        || key_lower.ends_with("_event_pass")
        || key_lower.ends_with("_render_pass")
        || key_lower.ends_with("_shadow_pass")
        || key_lower.ends_with("_depth_pass")
        || key_lower.ends_with("_test_pass")
        || key_lower.ends_with("max-pw")
        || key_lower.ends_with("min-pw")
        || [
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
        ]
        .iter()
        .any(|suf| key_lower.ends_with(suf))
}

fn is_non_secret_value(val: &str, is_pw_key: bool) -> bool {
    let lower = val.to_ascii_lowercase();
    if val.starts_with('#')
        && (val.len() == 4 || val.len() == 5 || val.len() == 7 || val.len() == 9)
        && val[1..].bytes().all(|b| b.is_ascii_hexdigit())
    {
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
    for unit in ["px", "em", "rem", "vh", "vw", "pt", "ms", "%"] {
        if let Some(stem) = lower.strip_suffix(unit)
            && !stem.is_empty()
            && stem.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        {
            return true;
        }
    }
    if val
        .bytes()
        .all(|b| b.is_ascii_digit() || b == b'.' || b == b'-' || b == b':')
    {
        return !is_pw_key || val.len() < 8 || val.contains('.') || val.contains('-');
    }
    false
}

fn is_source_code_ext(ext: &str) -> bool {
    matches!(
        ext,
        "rs" | "py"
            | "pyi"
            | "zig"
            | "js"
            | "mjs"
            | "cjs"
            | "ts"
            | "mts"
            | "cts"
            | "tsx"
            | "jsx"
            | "vue"
            | "svelte"
            | "astro"
            | "java"
            | "go"
            | "kt"
            | "cs"
            | "rb"
            | "php"
            | "c"
            | "cpp"
            | "h"
            | "hpp"
            | "swift"
            | "scala"
            | "sh"
            | "bash"
            | "zsh"
            | "ps1"
            | "psm1"
            | "bat"
            | "cmd"
            | "sql"
            | "css"
            | "scss"
            | "less"
            | "html"
            | "htm"
            | "svg"
    )
}

fn is_textbook_dummy_or_ko_placeholder(lower: &str) -> bool {
    matches!(
        lower,
        "secret123"
            | "password123"
            | "pass123"
            | "pass1234"
            | "mysecret"
            | "mysecret123"
            | "changeme123"
            | "qwerty123"
            | "admin123"
            | "admin1234"
            | "test123"
    ) || [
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
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

pub fn is_placeholder(val: &str) -> bool {
    let lower = clean_escaped_suffix(val.trim()).to_ascii_lowercase();
    if lower.is_empty() {
        return true;
    }
    if matches!(
        lower.as_str(),
        "password"
            | "passwd"
            | "pass"
            | "pwd"
            | "secret"
            | "token"
            | "apikey"
            | "api_key"
            | "changeme"
            | "change_me"
            | "example"
            | "sample"
            | "dummy"
            | "placeholder"
            | "your_api_key"
            | "your_key"
            | "your_password"
            | "insert_here"
            | "root"
            | "admin"
            | "test"
            | "test1234"
            | "1234"
            | "12345"
            | "123456"
            | "12345678"
            | "required"
            | "optional"
            | "none"
            | "null"
            | "empty"
    ) || lower.starts_with("your_")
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

    let ko_non_secrets = [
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
    ko_non_secrets
        .iter()
        .any(|w| val == *w || val.starts_with(w))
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

fn is_ai_cli_auth_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let candidate_name = with_ascii_lower(name, |lower| {
        matches!(
            lower,
            "auth.json"
                | "oauth_creds.json"
                | ".credentials.json"
                | "credentials.json"
                | ".claude.json"
                | "settings.json"
        )
    });
    if !candidate_name {
        return false;
    }
    let norm = path.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    norm.ends_with("/.codex/auth.json")
        || norm.ends_with("/.gemini/oauth_creds.json")
        || norm.ends_with("/.claude/.credentials.json")
        || norm.ends_with("/.claude/credentials.json")
        || norm.ends_with("/.claude.json")
        || norm.ends_with("/.claude/settings.json")
}

fn is_firebase_public_web_config_around(text: &str, line_start: usize, line_end: usize) -> bool {
    let bytes = text.as_bytes();
    let mut back_start = line_start.min(bytes.len());
    for _ in 0..5 {
        if back_start == 0 {
            break;
        }
        back_start = memchr::memrchr(b'\n', &bytes[..back_start.saturating_sub(1)])
            .map_or(0, |p| p + 1);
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
        fwd_end = memchr::memchr(b'\n', &bytes[fwd_end..])
            .map_or(bytes.len(), |p| fwd_end + p);
    }
    let contains_ci = |hay: &[u8], needle: &[u8]| {
        hay.len() >= needle.len()
            && hay.windows(needle.len()).any(|w| w.eq_ignore_ascii_case(needle))
    };
    let slice = &text[back_start..fwd_end];
    slice.lines().any(|l| {
        let lb = l.as_bytes();
        contains_ci(lb, b"authdomain")
            || contains_ci(lb, b".firebaseapp.com")
            || contains_ci(lb, b"messagingsenderid")
            || contains_ci(lb, b"measurementid")
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JwtValidity {
    NotJwt,
    InactiveOrNonAuth,
    ActiveShortLived,
    ActiveLongLivedOrPermanent,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum JwtTypKind {
    None,
    Other,
    NonAuthProfile,
    IdToken,
}

struct BorrowedKey<'de>(Cow<'de, str>);

impl<'de> serde::Deserialize<'de> for BorrowedKey<'de> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct KeyVisitor;
        impl<'de> serde::de::Visitor<'de> for KeyVisitor {
            type Value = BorrowedKey<'de>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object key string")
            }
            fn visit_borrowed_str<E: serde::de::Error>(self, v: &'de str) -> Result<Self::Value, E> {
                Ok(BorrowedKey(Cow::Borrowed(v)))
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(BorrowedKey(Cow::Owned(v.to_owned())))
            }
            fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(BorrowedKey(Cow::Owned(v)))
            }
        }
        deserializer.deserialize_str(KeyVisitor)
    }
}

fn is_jwt_auth_claim_key(key: &str) -> bool {
    let k = key.trim();
    k.eq_ignore_ascii_case("sub")
        || k.eq_ignore_ascii_case("iss")
        || k.eq_ignore_ascii_case("aud")
        || k.eq_ignore_ascii_case("nbf")
        || k.eq_ignore_ascii_case("jti")
        || k.eq_ignore_ascii_case("client_id")
        || k.eq_ignore_ascii_case("clientid")
        || k.eq_ignore_ascii_case("azp")
        || k.eq_ignore_ascii_case("email")
        || k.eq_ignore_ascii_case("uid")
        || k.eq_ignore_ascii_case("user_id")
        || k.eq_ignore_ascii_case("userid")
        || k.eq_ignore_ascii_case("account_id")
        || k.eq_ignore_ascii_case("accountid")
        || k.eq_ignore_ascii_case("tenant")
        || k.eq_ignore_ascii_case("tenant_id")
        || k.eq_ignore_ascii_case("tenantid")
        || k.eq_ignore_ascii_case("org")
        || k.eq_ignore_ascii_case("org_id")
        || k.eq_ignore_ascii_case("orgid")
        || k.eq_ignore_ascii_case("member_id")
        || k.eq_ignore_ascii_case("memberid")
        || k.eq_ignore_ascii_case("app_id")
        || k.eq_ignore_ascii_case("appid")
        || k.eq_ignore_ascii_case("user")
        || k.eq_ignore_ascii_case("username")
        || k.eq_ignore_ascii_case("admin")
        || k.eq_ignore_ascii_case("is_admin")
        || k.eq_ignore_ascii_case("isadmin")
        || k.eq_ignore_ascii_case("service")
        || k.eq_ignore_ascii_case("groups")
        || k.eq_ignore_ascii_case("authorities")
        || k.eq_ignore_ascii_case("claims")
        || k.eq_ignore_ascii_case("acct")
        || k.eq_ignore_ascii_case("cid")
        || k.ends_with("/claims")
        || k.ends_with("/auth")
}

struct OptAlgVal(Option<bool>);

impl<'de> serde::Deserialize<'de> for OptAlgVal {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = OptAlgVal;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("alg string or ignored JSON value")
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                if v.is_empty() {
                    Ok(OptAlgVal(None))
                } else {
                    Ok(OptAlgVal(Some(v.eq_ignore_ascii_case("none"))))
                }
            }
            fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(OptAlgVal(None))
            }
            fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(OptAlgVal(None))
            }
            fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(OptAlgVal(None))
            }
            fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(OptAlgVal(None))
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(OptAlgVal(None))
            }
            fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(OptAlgVal(None))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(OptAlgVal(None))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                while map
                    .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                    .is_some()
                {}
                Ok(OptAlgVal(None))
            }
        }
        deserializer.deserialize_any(V)
    }
}

struct OptTypVal(JwtTypKind);

impl<'de> serde::Deserialize<'de> for OptTypVal {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = OptTypVal;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("typ string or ignored JSON value")
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                if v.is_empty() {
                    return Ok(OptTypVal(JwtTypKind::None));
                }
                let norm = if v.len() >= 12
                    && v.as_bytes()[..12].eq_ignore_ascii_case(b"application/")
                {
                    &v[12..]
                } else {
                    v
                };
                let kind = if norm.eq_ignore_ascii_case("userinfo+jwt")
                    || norm.eq_ignore_ascii_case("secevent+jwt")
                    || norm.eq_ignore_ascii_case("logout+jwt")
                {
                    JwtTypKind::NonAuthProfile
                } else if norm.eq_ignore_ascii_case("id_token+jwt") {
                    JwtTypKind::IdToken
                } else {
                    JwtTypKind::Other
                };
                Ok(OptTypVal(kind))
            }
            fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(OptTypVal(JwtTypKind::None))
            }
            fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(OptTypVal(JwtTypKind::None))
            }
            fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(OptTypVal(JwtTypKind::None))
            }
            fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(OptTypVal(JwtTypKind::None))
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(OptTypVal(JwtTypKind::None))
            }
            fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(OptTypVal(JwtTypKind::None))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(OptTypVal(JwtTypKind::None))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                while map
                    .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                    .is_some()
                {}
                Ok(OptTypVal(JwtTypKind::None))
            }
        }
        deserializer.deserialize_any(V)
    }
}

struct JwtHeaderClaims {
    has_alg: bool,
    alg_is_none: bool,
    typ_kind: JwtTypKind,
}

impl<'de> serde::Deserialize<'de> for JwtHeaderClaims {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct HeaderVisitor;
        impl<'de> serde::de::Visitor<'de> for HeaderVisitor {
            type Value = JwtHeaderClaims;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JWT JSON header object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut out = JwtHeaderClaims {
                    has_alg: false,
                    alg_is_none: false,
                    typ_kind: JwtTypKind::None,
                };
                while let Some(BorrowedKey(key)) = map.next_key::<BorrowedKey<'de>>()? {
                    match key.as_ref() {
                        "alg" => {
                            if let Some(is_none) = map.next_value::<OptAlgVal>()?.0 {
                                out.has_alg = true;
                                out.alg_is_none = is_none;
                            }
                        }
                        "typ" => {
                            out.typ_kind = map.next_value::<OptTypVal>()?.0;
                        }
                        _ => {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(out)
            }
        }
        deserializer.deserialize_map(HeaderVisitor)
    }
}

struct OptEpochSecs(Option<u64>);

impl<'de> serde::Deserialize<'de> for OptEpochSecs {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct EpochVisitor;
        impl<'de> serde::de::Visitor<'de> for EpochVisitor {
            type Value = OptEpochSecs;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("numeric epoch timestamp or ignored value")
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(OptEpochSecs(normalize_jwt_epoch_i64(v)))
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(OptEpochSecs(
                    i64::try_from(v).ok().and_then(normalize_jwt_epoch_i64),
                ))
            }
            fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Self::Value, E> {
                if v.is_finite() && v > 0.0 && v < (i64::MAX as f64) {
                    Ok(OptEpochSecs(normalize_jwt_epoch_i64(v as i64)))
                } else {
                    Ok(OptEpochSecs(None))
                }
            }
            fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(OptEpochSecs(None))
            }
            fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(OptEpochSecs(None))
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(OptEpochSecs(None))
            }
            fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(OptEpochSecs(None))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(OptEpochSecs(None))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                while map
                    .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                    .is_some()
                {}
                Ok(OptEpochSecs(None))
            }
        }
        deserializer.deserialize_any(EpochVisitor)
    }
}

fn normalize_jwt_epoch_i64(raw: i64) -> Option<u64> {
    if raw <= 0 {
        return None;
    }
    if raw > 100_000_000_000 {
        Some((raw / 1000) as u64)
    } else {
        Some(raw as u64)
    }
}

struct JwtPayloadClaims {
    exp_secs: Option<u64>,
    iat_secs: Option<u64>,
    has_auth_claim: bool,
    has_at_hash: bool,
    has_role_or_scope: bool,
}

impl<'de> serde::Deserialize<'de> for JwtPayloadClaims {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct PayloadVisitor;
        impl<'de> serde::de::Visitor<'de> for PayloadVisitor {
            type Value = JwtPayloadClaims;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JWT JSON payload object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut out = JwtPayloadClaims {
                    exp_secs: None,
                    iat_secs: None,
                    has_auth_claim: false,
                    has_at_hash: false,
                    has_role_or_scope: false,
                };
                while let Some(BorrowedKey(key)) = map.next_key::<BorrowedKey<'de>>()? {
                    match key.as_ref() {
                        "exp" => {
                            out.has_auth_claim = true;
                            out.exp_secs = map.next_value::<OptEpochSecs>()?.0;
                        }
                        "iat" => {
                            out.has_auth_claim = true;
                            out.iat_secs = map.next_value::<OptEpochSecs>()?.0;
                        }
                        "at_hash" => {
                            out.has_auth_claim = true;
                            out.has_at_hash = true;
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                        "role" | "roles" | "scope" | "scp" | "permissions" | "perms" => {
                            out.has_auth_claim = true;
                            out.has_role_or_scope = true;
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                        other => {
                            if is_jwt_auth_claim_key(other) {
                                out.has_auth_claim = true;
                            }
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(out)
            }
        }
        deserializer.deserialize_map(PayloadVisitor)
    }
}

fn is_valid_jwt_sig_segment(sig_b64: &str) -> bool {
    let pad_len = sig_b64.bytes().rev().take_while(|&b| b == b'=').count();
    if pad_len > 2 || (pad_len > 0 && !sig_b64.len().is_multiple_of(4)) {
        return false;
    }
    let body = &sig_b64[..sig_b64.len() - pad_len];
    body.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn classify_jwt(token: &str, now_secs: u64) -> JwtValidity {
    if !token.starts_with("eyJ") {
        return JwtValidity::NotJwt;
    }
    let mut parts = token.split('.');
    let (Some(hdr_b64), Some(pay_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return JwtValidity::NotJwt;
    };
    if hdr_b64.len() < 8
        || pay_b64.len() < 8
        || hdr_b64.len() > 4096
        || pay_b64.len() > 16384
        || !is_valid_jwt_sig_segment(sig_b64)
    {
        return JwtValidity::NotJwt;
    }
    let Some(hdr_bytes) = decode_jwt_base64url(hdr_b64) else {
        return JwtValidity::NotJwt;
    };
    let Ok(hdr) = serde_json::from_slice::<JwtHeaderClaims>(&hdr_bytes) else {
        return JwtValidity::NotJwt;
    };
    if !hdr.has_alg && hdr.typ_kind == JwtTypKind::None {
        return JwtValidity::NotJwt;
    }
    if hdr.alg_is_none {
        if !sig_b64.is_empty() && sig_b64.len() < 10 {
            return JwtValidity::NotJwt;
        }
    } else if sig_b64.len() < 10 {
        return JwtValidity::NotJwt;
    }

    // Always validate payload JSON object BEFORE classifying as InactiveOrNonAuth
    // so malformed/evasion payloads cannot masquerade behind an `alg: "none"` header.
    let Some(pay_bytes) = decode_jwt_base64url(pay_b64) else {
        return JwtValidity::NotJwt;
    };
    let Ok(pay) = serde_json::from_slice::<JwtPayloadClaims>(&pay_bytes) else {
        return JwtValidity::NotJwt;
    };

    // Never drop tokens that explicitly declare a JWT media type (`typ: "JWT"`, etc.) for custom claims;
    // only filter typ-less JWS data blobs (`hdr.typ_kind == JwtTypKind::None`) with zero auth claims.
    if hdr.alg_is_none
        || hdr.typ_kind == JwtTypKind::NonAuthProfile
        || (hdr.typ_kind == JwtTypKind::None && !pay.has_auth_claim)
    {
        return JwtValidity::InactiveOrNonAuth;
    }

    // Offline RFC 7519 `exp` expiration & TTL classification:
    // - Expired >24h ago -> InactiveOrNonAuth (suppressed everywhere)
    // - Short-lived session token (already expired within 24h grace, or TTL <= 7d expiring within 7d) -> ActiveShortLived
    // - Non-expiring or long-lived (>7d) token -> ActiveLongLivedOrPermanent (caught even in diagnostic logs)
    if now_secs >= 1_700_000_000
        && let Some(exp_secs) = pay.exp_secs
    {
        if exp_secs.saturating_add(86_400) < now_secs {
            return JwtValidity::InactiveOrNonAuth;
        }
        if exp_secs < now_secs {
            return JwtValidity::ActiveShortLived;
        }
        let seven_days = 7 * 86_400;
        if exp_secs <= now_secs.saturating_add(seven_days)
            && pay
                .iat_secs
                .is_none_or(|iat| exp_secs.saturating_sub(iat) <= seven_days)
        {
            return JwtValidity::ActiveShortLived;
        }
    }

    // OIDC Core §3.3.2.11: `id_token+jwt` and `at_hash` (without role/scope) mark ID/assertion tokens.
    if hdr.typ_kind == JwtTypKind::IdToken || (pay.has_at_hash && !pay.has_role_or_scope) {
        return JwtValidity::ActiveShortLived;
    }

    JwtValidity::ActiveLongLivedOrPermanent
}

fn is_diagnostic_log_file(path: &Path, ext: &str, file_name_lower: &str) -> bool {
    if ext == "log" || file_name_lower.contains(".log.") {
        return true;
    }
    // Check only parent or grandparent (up to 2 levels, e.g. `Logs/file.json` or `Logs/Sub Logs/file.json`)
    // rather than arbitrary deep workspace ancestors like `/projects/log/...`.
    let mut in_log_dir = false;
    let mut cur = path.parent();
    for _ in 0..2 {
        let Some(dir) = cur else {
            break;
        };
        if dir
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|s| s.eq_ignore_ascii_case("logs") || s.eq_ignore_ascii_case("log"))
        {
            in_log_dir = true;
            break;
        }
        cur = dir.parent();
    }
    if !in_log_dir {
        return false;
    }
    if matches!(ext, "trace" | "jsonl") {
        return true;
    }
    if ext != "json" {
        return false;
    }
    let stem = file_name_lower.strip_suffix(".json").unwrap_or(file_name_lower);
    stem.split(['-', '_', '.', ' ']).any(|tok| {
        matches!(
            tok,
            "log"
                | "logs"
                | "trace"
                | "tracing"
                | "diag"
                | "diagnostics"
                | "telemetry"
                | "metric"
                | "metrics"
                | "perf"
        )
    })
}

fn line_has_local_ipc_arg(line: &str) -> bool {
    fn has_ci(hay: &[u8], needle: &[u8]) -> bool {
        hay.len() >= needle.len() && hay.windows(needle.len()).any(|w| w.eq_ignore_ascii_case(needle))
    }
    let b = line.as_bytes();
    has_ci(b, b"--app-pid=")
        || has_ci(b, b"--app-port=")
        || has_ci(b, b"-app-port=")
        || has_ci(b, b"--remoting-auth-token=")
        || has_ci(b, b"--ipc-")
}

fn is_ephemeral_log_key(
    key_lower: &str,
    val: &str,
    jwt_v: JwtValidity,
    line_has_local_ipc: bool,
) -> bool {
    // Permanent or long-lived JWTs MUST always be reported even inside diagnostic logs.
    if jwt_v == JwtValidity::ActiveLongLivedOrPermanent {
        return false;
    }
    // Always preserve known static/long-lived service & OAuth refresh token prefixes even in logs.
    if val.starts_with("1//0")
        || val.starts_with("rt.")
        || val.starts_with("ya29.")
        || val.starts_with("shpat_")
        || val.starts_with("shpca_")
        || val.starts_with("shpss_")
        || val.starts_with("shppa_")
        || val.starts_with("tskey-")
        || val.starts_with("whsec_")
    {
        return false;
    }
    let k = key_lower.trim_start_matches('-');
    let leaf = k.rsplit('.').next().unwrap_or(k);
    // Local loopback IPC process launch flags (`--remoting-auth-token=...`, or `--*-auth-token=...` paired with `--app-pid`/`-app-port`)
    if key_lower.starts_with("--")
        && (k == "remoting-auth-token"
            || k == "remoting_auth_token"
            || k.ends_with("-remoting-auth-token")
            || k.ends_with("-remoting-token")
            || (k.ends_with("-auth-token") && line_has_local_ipc))
    {
        return true;
    }
    // Always-ephemeral CSRF / loopback IPC / rolling ID/session token keys in diagnostic logs
    if matches!(
        leaf,
        "remoting-auth-token"
            | "remoting_auth_token"
            | "csrf-token"
            | "csrf_token"
            | "csrftoken"
            | "xsrf-token"
            | "xsrf_token"
            | "xsrftoken"
            | "id-token"
            | "id_token"
            | "idtoken"
            | "session-token"
            | "session_token"
            | "sessiontoken"
    ) {
        return true;
    }
    // Short opaque loopback/session nonces (<=24B strict base64url) or short-lived JWTs under generic token keys in logs;
    // longer static opaque service tokens (e.g. Okta/Shopify/K8s >=25 chars or special chars) stay detected.
    if matches!(
        leaf,
        "token"
            | "auth-token"
            | "auth_token"
            | "authtoken"
            | "access-token"
            | "access_token"
            | "accesstoken"
    ) && (jwt_v == JwtValidity::ActiveShortLived
        || (val.len() <= 24
            && val
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')))
    {
        return true;
    }
    // Fail-closed explicit deny-list of known non-credential multiplayer/presence lobby telemetry fields
    matches!(
        leaf,
        "joinsecret"
            | "spectatesecret"
            | "matchsecret"
            | "presencesecret"
            | "lobbysecret"
            | "partysecret"
    )
}

fn is_hash_comment_config_ext(ext: &str) -> bool {
    matches!(ext, "template" | "sample" | "dist" | "example")
}

fn has_secret_query_param(lower: &str) -> bool {
    fn check_kv_segment(seg: &str) -> bool {
        seg.contains("key=")
            || seg.contains("token=")
            || seg.contains("secret=")
            || seg.contains("password=")
            || seg.contains("passwd=")
            || seg.contains("pwd=")
            || seg.contains("pass=")
            || seg.contains("pw=")
            || seg.contains("auth=")
            || seg.contains("jwt=")
            || seg.contains("bearer=")
            || seg.contains("sig=")
            || seg.contains("signature=")
            || seg.contains("credential=")
    }
    lower
        .split_once('?')
        .is_some_and(|(_, q)| check_kv_segment(q))
        || lower
            .split_once('#')
            .is_some_and(|(_, frag)| check_kv_segment(frag))
}

fn is_credentialless_uri(val: &str) -> bool {
    let Some((scheme, rest)) = val.split_once("://") else {
        return false;
    };
    if scheme.len() < 2 || scheme.len() > 24 || rest.is_empty() {
        return false;
    }
    let sb = scheme.as_bytes();
    if !sb[0].is_ascii_lowercase()
        || !sb[1..]
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'+' | b'-' | b'.'))
    {
        return false;
    }
    if rest.contains('@') || rest.contains('?') || (rest.contains('#') && rest.contains('=')) {
        return false;
    }
    // Require a URI structure (`/` or `.`) and a strictly lowercase authority/host label
    // so opaque mixed-case secrets like `ab://CdEfGhIjKlMnOpQrStUv12` are never misclassified.
    if !rest.contains('/') && !rest.contains('.') {
        return false;
    }
    let authority = rest.split(['/', ':', '#']).next().unwrap_or("");
    if authority.is_empty()
        || !authority
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_'))
    {
        return false;
    }
    rest.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(b, b'/' | b'.' | b'-' | b'_' | b':' | b'~' | b'%' | b'#')
    })
}

fn decode_jwt_base64url(input: &str) -> Option<Zeroizing<Vec<u8>>> {
    let pad_len = input.bytes().rev().take_while(|&b| b == b'=').count();
    if pad_len > 2 || (pad_len > 0 && !input.len().is_multiple_of(4)) {
        return None;
    }
    let body = &input[..input.len() - pad_len];
    if body.is_empty() || body.len() % 4 == 1 {
        return None;
    }
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    let mut out = Zeroizing::new(Vec::with_capacity(body.len() * 3 / 4));
    for b in body.bytes() {
        let val: u32 = match b {
            b'A'..=b'Z' => u32::from(b - b'A'),
            b'a'..=b'z' => u32::from(b - b'a') + 26,
            b'0'..=b'9' => u32::from(b - b'0') + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn github_crc32_validation_accepts_valid_and_rejects_fake() {
        let entropy = "1234567890ABCDEFabcdef12345678";
        let crc = crc32fast::hash(entropy.as_bytes());
        let suffix = String::from_utf8(base62_encode_6(crc).to_vec()).unwrap();
        let valid = format!("ghp_{entropy}{suffix}");
        assert!(is_valid_github_token_crc32(&valid));

        let fake = "ghp_111111111111111111111111111111111111";
        assert!(!is_valid_github_token_crc32(fake));
    }

    #[test]
    fn placeholder_korean_english_and_escaped_literals_filtered() {
        let engine = RuleEngine::new();
        let sample = "PASSWORD=changeme\n\"PASSWORD=changeme\\n\"\n비밀번호 변경 안내\n비밀번호: ******\n";
        let res = engine.scan_text(Path::new("/tmp/policy.rs"), None, sample, 128, false, &[]);
        assert!(res.is_empty(), "expected no findings, got {res:?}");
    }

    #[test]
    fn detects_git_basic_auth_url_and_modern_keys() {
        let engine = RuleEngine::new();
        let git_cfg = "[remote \"origin\"]\n\turl = https://devuser:MyGitPatToken_2026!@github.com/corp/app.git\n";
        let res = engine.scan_text(Path::new("/tmp/.git/config"), None, git_cfg, 120, false, &[]);
        assert!(res.iter().any(|f| f.rule_id == "secret.http_basic_auth_url"));
        assert!(!res[0].masked_match.contains("MyGitPatToken_2026!"));

        // 2026 infostealer targets: WireGuard PrivateKey, NPM _authToken, Linear/Groq/xAI/Vault
        let wg_cfg = "[Interface]\nPrivateKey = oL3x9mP2rT5vW8yB1nD4qF7jK0cM6sZ9aH2eU5iY8kE=\n";
        let wg_res = engine.scan_text(Path::new("/tmp/wg0.conf"), None, wg_cfg, 80, false, &[]);
        assert!(wg_res.iter().any(|f| f.rule_id == "secret.wireguard_private_key"));

        let npmrc = "//registry.npmjs.org/:_authToken=npm_secret_token_9876543210abcd\n";
        let npm_res = engine.scan_text(Path::new("/tmp/.npmrc"), None, npmrc, 80, false, &[]);
        assert!(npm_res.iter().any(|f| f.rule_id == "secret.npm_auth_token"));

        let fake_linear = format!("{}{}", "lin_api_", "AbCdEf0123456789GhIjKlMnOpQrStUvWxYz1234");
        let mcp_json = format!(
            "{{\n  \"mcpServers\": {{\n    \"linear\": {{ \"env\": {{ \"LINEAR_API_KEY\": \"{fake_linear}\" }} }}\n  }}\n}}\n"
        );
        let mcp_res = engine.scan_text(Path::new("/tmp/mcp.json"), None, &mcp_json, mcp_json.len() as u64, false, &[]);
        assert!(mcp_res.iter().any(|f| f.rule_id == "secret.linear_api_key"));

        assert!(engine.scan_filename(Path::new("/home/u/.config/gh/hosts.yml")).is_some());
        assert!(engine.scan_filename(Path::new("/home/u/.config/rclone/rclone.conf")).is_some());
        assert!(engine.scan_filename(Path::new("/home/u/.vscode-server/extensions/foo/.npmrc")).is_none());
        assert!(engine.scan_filename(Path::new("/home/u/.config/antigravity/credential-user-scope")).is_none());
        assert!(engine.scan_filename(Path::new("/home/u/.config/antigravity/plugin-secrets.json")).is_none());

        // Trailing-punct dotted attr & ASCII `pw:` in zig/py & Firebase Web SDK public apiKey must stay suppressed
        let src_fp = "api_key=chosen_key,\napi_key=chosen.api_key,\npub extern \"c\" fn pw_dup(pw: [*c]const u8) ?*passwd\n";
        assert!(engine.scan_text(Path::new("/tmp/openbsd.zig"), None, src_fp, 120, false, &[]).is_empty());

        let fake_firebase = format!("{}SyCqyCcs2R2e7AegGjvFAwG98wlamtbHvZY", "AIza");
        let fb_html = format!(
            "<script>const cfg = {{ apiKey: \"{fake_firebase}\", authDomain: \"app.firebaseapp.com\" }};</script>"
        );
        assert!(engine.scan_text(Path::new("/tmp/app.html"), None, &fb_html, fb_html.len() as u64, false, &[]).is_empty());
        let env_google = format!("GOOGLE_API_KEY={fake_firebase}\n");
        assert!(!engine.scan_text(Path::new("/tmp/.env"), None, &env_google, env_google.len() as u64, false, &[]).is_empty());

        // Large long-line court judgment prose under Desktop should not trigger Layer E manual review memo
        let long_prose = format!("{}\n", "판결 주문 및 변론 요지 ".repeat(20)).repeat(15);
        assert!(
            check_manual_review_memo(
                Path::new("/mnt/c/Users/User/Desktop/수원지방법원_판결.txt"),
                long_prose.len() as u64,
                None,
                &long_prose,
                false,
            )
            .is_none()
        );
    }

    #[test]
    fn detects_tabular_and_five_layer_unlabeled_memos() {
        let engine = RuleEngine::new();
        let table = "시스템\t아이디\t비밀번호\n운영ERP\tadmin\tRealPass!2026\n";
        let res = engine.scan_text(Path::new("/tmp/accounts.txt"), None, table, 128, false, &[]);
        assert!(res.iter().any(|f| f.rule_id == "doc.tabular_password_header"));

        // Layer A: IP/account adjacent & Korean workplace service adjacent
        let memo_ip = "10.20.30.40 root\nTricky#2026!\n";
        let res2 = engine.scan_text(Path::new("/tmp/memo.txt"), None, memo_ip, 128, true, &[]);
        assert!(res2.iter().any(|f| f.rule_id == "memo.adjacent_credential"));
        assert!(!res2[0].masked_match.contains("Tricky#2026!"));

        let memo_svc = "네이버 홍길동 qwer1234!\n";
        let res3 = engine.scan_text(Path::new("/tmp/새 텍스트 문서.txt"), None, memo_svc, 64, true, &[]);
        assert!(res3.iter().any(|f| f.rule_id == "memo.adjacent_credential"));
        assert!(!res3[0].masked_match.contains("qwer1234!"));

        // Layer B: Delimited id / pw without keyword
        let pair_memo = "hong.gildong / Pass2026!\n";
        let res4 = engine.scan_text(Path::new("/tmp/memo.txt"), None, pair_memo, 64, true, &[]);
        assert!(res4.iter().any(|f| f.rule_id == "memo.delimited_id_password"));
        assert!(!res4[0].masked_match.contains("Pass2026!"));

        // Layer C: Standalone naked password line
        let naked = "blueSky99!\n";
        let res5 = engine.scan_text(Path::new("/tmp/새 텍스트 문서.txt"), None, naked, 20, true, &[]);
        assert!(res5.iter().any(|f| f.rule_id == "memo.standalone_password_line"));
        assert!(!res5[0].masked_match.contains("blueSky99!"));

        // Layer D: Custom keyword
        let custom = "우리회사포털 kim01 abcd1234\n";
        let res6 = engine.scan_text(
            Path::new("/tmp/note.txt"),
            None,
            custom,
            64,
            true,
            &["우리회사포털".to_string()],
        );
        assert!(res6.iter().any(|f| f.rule_id == "memo.custom_keyword_credential"));
        assert!(!res6[0].masked_match.contains("abcd1234"));

        // Anti-FP negative checks (UUID, semver, ISO date, URL, filename)
        let benign = "550e8400-e29b-41d4-a716-446655440000\nv2.4.1-beta.1\n2026-12-13T12:00:00Z\nreport_2026.pdf\nhttps://example.com/a/b\n";
        let res_fp = engine.scan_text(Path::new("/tmp/memo.txt"), None, benign, 160, true, &[]);
        assert!(res_fp.is_empty(), "expected 0 false positives, got {res_fp:?}");

        // Dedicated personal memo app (`Sticky Notes(WAL)`) in default mode:
        // must catch `<IP> -> <Host/Account ID> -> <Password>` and promote to Critical with paired ID,
        // while keeping ordinary personal notes clean.
        let sticky_login = "FTP서버\n호스트 /사용자명/비번/포트\n10.20.30.40\nOPS-BIG-01\nops_big01_999_pwd!\n22\n";
        let sticky_path = Path::new(r"C:\Users\User\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite-wal");
        let sticky_hits = engine.scan_text(sticky_path, Some("Sticky Notes(WAL) #1"), sticky_login, 96, false, &[]);
        assert_eq!(sticky_hits.len(), 1, "expected 1 Sticky Notes hit, got {sticky_hits:#?}");
        assert_eq!(sticky_hits[0].severity, Severity::Critical);
        assert_eq!(sticky_hits[0].paired_id.as_deref(), Some("OPS-BIG-01"));
        assert!(!sticky_hits[0].masked_match.contains("ops_big01_999_pwd!"));

        let benign_sticky = "1. 데이터 학습\n2. 시각화 보드 만들기\n3. 버스 정류장 노선\n";
        let benign_sticky_hits = engine.scan_text(sticky_path, Some("Sticky Notes(WAL) #2"), benign_sticky, 80, false, &[]);
        assert!(benign_sticky_hits.is_empty(), "benign sticky note must have 0 FP, got {benign_sticky_hits:#?}");
    }

    #[test]
    fn filters_real_world_code_lockfile_and_doc_false_positives() {
        let engine = RuleEngine::new();

        // 1. Source code variable references & Base64 PW substrings & Korean prose
        let py_sample = r#"
api_key = os.getenv("OPENAI_API_KEY")
client = Client(api_key=creds.api_key)
password: redis.password
font_hash = "sha512-pPWXpBv123456AA=="
// 발견된 비밀번호·.env를 외부 서버로 전송하지 않습니다
"#;
        let py_hits = engine.scan_text(
            Path::new("/tmp/app/rotator.py"),
            None,
            py_sample,
            py_sample.len() as u64,
            true,
            &[],
        );
        assert!(py_hits.is_empty(), "unexpected py false positives: {py_hits:?}");

        // 2. Markdown tables, Viewport logs, dotfile .env non-secret vars
        let md_sample = "| 항목 | v1 (기존 방식) |\n| ---- | -------------- |\n## | **** (총 6개 열)\n";
        let md_hits = engine.scan_text(
            Path::new("/tmp/repo/docs/UPGRADE-NOTES.md"),
            None,
            md_sample,
            md_sample.len() as u64,
            true,
            &[],
        );
        assert!(md_hits.is_empty(), "unexpected md false positives: {md_hits:?}");

        let hud_sample = "Viewport: 1440x900\npath: tests/scanner.rs:511\n";
        let hud_hits = engine.scan_text(
            Path::new("/tmp/notes.txt"),
            None,
            hud_sample,
            hud_sample.len() as u64,
            true,
            &[],
        );
        assert!(hud_hits.is_empty(), "unexpected hud/path false positives: {hud_hits:?}");

        let dotenv_sample = "PORT=3000\n# 2. Internal Self-Hosted GitLab\nPRIMARY_CTX=foo\n";
        let dotenv_hits = engine.scan_text(
            Path::new("/tmp/project/.env"),
            None,
            dotenv_sample,
            dotenv_sample.len() as u64,
            true,
            &[],
        );
        assert!(dotenv_hits.is_empty(), "unexpected .env non-secret hits: {dotenv_hits:?}");

        // 3. Layer E exclusions: .egg-info, README, skills
        assert!(
            check_manual_review_memo(
                Path::new("/home/user/repo/skills/deploy/notes.txt"),
                209,
                None,
                "deploy step 1\n",
                false,
            )
            .is_none()
        );
        assert!(
            check_manual_review_memo(
                Path::new("/tmp/pkg/foo.egg-info/SOURCES.txt"),
                1815,
                None,
                "setup.py\nREADME.md\n",
                false,
            )
            .is_none()
        );
        assert!(
            check_manual_review_memo(
                Path::new("/mnt/c/Users/User/Downloads/Tool/README.txt"),
                382,
                None,
                "1. Run setup\n2. Click activate\n",
                false,
            )
            .is_none()
        );
    }

    #[test]
    fn manual_review_memo_never_exposes_content() {
        let f = check_manual_review_memo(
            Path::new("/home/user/Desktop/새 텍스트 문서 (2).txt"),
            32,
            None,
            "사과나무 1234\n",
            false,
        )
        .expect("should flag contextless weak desktop memo");
        assert_eq!(f.severity, Severity::Info);
        assert_eq!(f.category, FindingCategory::ManualReviewMemo);
        assert!(!f.masked_match.contains("사과나무"));
        assert!(!f.masked_match.contains("1234"));
    }

    #[test]
    fn red_team_prefixed_env_json_multisecret_and_korean_memos() {
        let engine = RuleEngine::new();

        // 1. Filenames: .envrc, .env_prod, prod.env, .claude/.credentials.json vs *.example.env
        assert!(engine.scan_filename(Path::new("/app/.envrc")).is_some());
        assert!(engine.scan_filename(Path::new("/app/prod.env")).is_some());
        assert!(engine.scan_filename(Path::new("/app/.env_prod")).is_some());
        assert!(
            engine
                .scan_filename(Path::new("/home/u/.claude/.credentials.json"))
                .is_some()
        );
        assert!(engine.scan_filename(Path::new("/app/sample.env")).is_none());
        assert!(engine.scan_filename(Path::new("/app/prod.env.example")).is_none());

        // 2. Prefixed .env keys, camelCase JSON keys, Redis empty-user URI, Claude OAuth, Notion legacy, Google OAuth
        let claude_oat = format!(
            "{}{}",
            "sk-ant-oat01-",
            "AbCdEf0123456789GhIjKlMnOpQrStUvWxYz0123456789"
        );
        let notion_leg = format!(
            "{}{}",
            "secret_",
            "AbCdEf0123456789GhIjKlMnOpQrStUvWxYz1234567"
        );
        let g_oauth = format!("{}{}", "GOCSPX-", "AbCdEf0123456789GhIjKlMnOpQr");
        let env_payload = format!(
            "POSTGRES_PASSWORD=PgProd!2026\n\
             JWT_SECRET=JwtSigningProdSecret_9988\n\
             ENCRYPTION_KEY=EncKeyAlphaBetaGamma_2026\n\
             ACCESS_TOKEN=Tok998877665544aaBB\n\
             REDIS_URL=redis://:RedisProd99!@10.0.1.25:6379/0\n\
             DB_REMOTE=postgres://admin:test1234@10.10.20.30:5432/prod\n\
             CLAUDE={claude_oat}\n\
             NOTION={notion_leg}\n\
             OAUTH={g_oauth}\n"
        );
        let env_hits =
            engine.scan_text(Path::new("/app/prod.env"), None, &env_payload, 512, false, &[]);
        assert_eq!(env_hits.len(), 9, "expected all 9 secrets in env, got {env_hits:#?}");

        // JSON with quoted keys, multiple secrets on one line, and >9KB minified line
        let aws_k = format!("{}{}", "AKIA", "8888JSONTESTKEY1");
        let gsk_k = format!(
            "{}{}",
            "gsk_",
            "AbCdEf0123456789GhIjKlMnOpQrStUvWxYz0123456789AbCdEf"
        );
        let single_line_json = format!(
            "{{\"padding\":\"{}\",\"password\":\"JsonPass!2026\",\"clientSecret\":\"CsProd_99887766\",\"aws\":\"{aws_k}\",\"groq\":\"{gsk_k}\",\"max_tokens\":8192,\"public_key\":\"ssh-ed25519\"}}",
            "a".repeat(9000)
        );
        let json_hits = engine.scan_text(
            Path::new("/app/mcp.json"),
            None,
            &single_line_json,
            single_line_json.len() as u64,
            false,
            &[],
        );
        assert!(json_hits.len() >= 4, "expected 4 secrets from >9KB line, got {json_hits:#?}");
        for h in &json_hits {
            assert!(!h.masked_match.contains("JsonPass!2026"));
            assert!(!h.masked_match.contains("CsProd_99887766"));
            assert!(!h.masked_match.contains(&aws_k));
            assert!(!h.masked_match.contains(&gsk_k));
            assert!(!h.rule_name.is_empty());
        }

        // Code literal quoted password & FP suppression for PUBLIC_KEY / max_tokens / auth_bypass
        let code_sample = "const DB_PASS = \"Company2026!\";\nconst PUBLIC_KEY = \"ssh-rsa\";\nlet auth_bypass = \"enabled123\";\n";
        let code_hits = engine.scan_text(Path::new("/app/cfg.ts"), None, code_sample, 128, false, &[]);
        assert_eq!(code_hits.len(), 1, "expected only DB_PASS in cfg.ts, got {code_hits:#?}");

        // 3. Casual Korean memos, wrapped parens, quoted delimited pair off-by-one check, 2-col CSV, 3-col Excel, vertical HWP cells
        let memo = concat!(
            "ID: hong_gd / PASS: KorP@ss2026!\n",
            "10.20.30.40 root/Tricky#2026!\n",
            "비밀번호(초기): (ChangeMe2026!)\n",
            "비밀번호: SEOUL_2026\n",
            "csv_user,CsvPass!2026\n",
            "quoted.user / \"Pass2026!\"\n",
            "사내망\thong.gd\tExcel3Col!2026\n",
        );
        let memo_hits = engine.scan_text(
            Path::new("/home/u/Desktop/memo.txt"),
            None,
            memo,
            memo.len() as u64,
            true,
            &[],
        );
        assert_eq!(memo_hits.len(), 7, "expected all 7 memo lines matched, got {memo_hits:#?}");
        for secret in [
            "KorP@ss2026!",
            "Tricky#2026!",
            "ChangeMe2026!",
            "SEOUL_2026",
            "CsvPass!2026",
            "Pass2026!",
            "Excel3Col!2026",
        ] {
            for h in &memo_hits {
                assert!(
                    !h.masked_match.contains(secret),
                    "secret `{secret}` leaked in `{}`",
                    h.masked_match
                );
            }
        }

        // HWP vertical cell headers (`아이디\n비밀번호\n...\nKorP@ss2026!`)
        let hwp_vertical = "구분\n아이디\n비밀번호\n사내시스템\nhong_gd\nKorP@ss2026!\n";
        let hwp_hits = engine.scan_text(
            Path::new("/home/u/Desktop/accounts.hwp"),
            Some("HWP 본문(Section0)"),
            hwp_vertical,
            128,
            false,
            &[],
        );
        assert!(
            hwp_hits.iter().any(|f| f.rule_id == "doc.tabular_password_header"),
            "expected vertical HWP table detected, got {hwp_hits:#?}"
        );

        // Live-PC FP guards: Rust namespaced call, your-*-here templates, doc prose table, git helper path,
        // XML Product ID, case-duplicate Excel SKU columns, garbled PDF stream noise, and `.env.example` parenthetical.
        assert!(
            engine
                .scan_text(
                    Path::new("/repo/src/security.rs"),
                    None,
                    "let secret = Zeroizing::new(raw.trim().to_string());\n",
                    64,
                    false,
                    &[]
                )
                .is_empty()
        );
        assert!(
            engine
                .scan_text(
                    Path::new("/repo/.env.example"),
                    None,
                    "OPENAI_API_KEY=your-openai-key-here\n# 일반 인증키 (Decoding 키 권장)\nTELEGRAM=123456:ABC-DEF1234\n",
                    128,
                    false,
                    &[]
                )
                .is_empty()
        );
        assert!(
            engine
                .scan_text(
                    Path::new("/repo/SAFETY_PROOF_SUMMARY.md"),
                    None,
                    "| 구성요소 | 사용자 우려 | 차단 | 검증 |\n| 파일 시스템 | 암호화 파일 지우나? | 읽기전용 | 0건 |\n",
                    128,
                    true,
                    &[]
                )
                .is_empty()
        );
        assert!(
            engine
                .scan_text(
                    Path::new("/repo/.git/config"),
                    None,
                    "[credential]\n\thelper = /mnt/c/Program Files/Git/mingw64/bin/git-credential-manager.exe\n",
                    128,
                    true,
                    &[]
                )
                .is_empty()
        );
        assert!(
            engine
                .scan_text(
                    Path::new("/tmp/configuration.xml"),
                    Some("ZIP(configuration.xml)"),
                    "<Configuration><Add><Product ID=\"ProPlus2019Volume\"/></Add></Configuration>\n",
                    96,
                    true,
                    &[]
                )
                .is_empty()
        );
        assert!(
            engine
                .scan_text(
                    Path::new("/home/u/Desktop/kw.xlsx"),
                    Some("Excel(sheet2)"),
                    "Spain\toled65c16la\tOled65c16la\t20\n",
                    64,
                    false,
                    &[]
                )
                .is_empty()
        );
        assert!(
            engine
                .scan_text(
                    Path::new("/home/u/Downloads/raw.pdf"),
                    Some("PDF 본문"),
                    "+! $N$ : %J28#01a!\n",
                    64,
                    false,
                    &[]
                )
                .is_empty()
        );
        assert!(
            engine
                .scan_text(
                    Path::new("/home/u/Desktop/notes.txt"),
                    None,
                    "- 상호 연결된 위키 노드와 3-Pane 시각화 대시보드\nTELEGRAM_BOT_TOKEN=123456789:AA...\n",
                    128,
                    true,
                    &[]
                )
                .is_empty()
        );
        assert!(
            engine
                .scan_text(
                    Path::new("/home/u/project/src/rules.rs"),
                    None,
                    r#"Regex::new(r"(?i)(?:접속키|인증키|(?:\A|[\s|/])암호)").unwrap();"#,
                    128,
                    false,
                    &[]
                )
                .is_empty()
        );
    }

    #[test]
    fn high_precision_default_suppresses_pw_tokens_slash_pipe_and_prose() {
        let engine = RuleEngine::new();
        let noisy_doc = concat!(
            "foo / bar123!\n",
            "alpha | Beta99!\n",
            "Model / GalaxyS24\n",
            "user_pw = my_var\n",
            "max-pw: 120px\n",
            "pw 2026-12\n",
            "비밀번호 유효기간: 90일\n",
            "비밀번호 규칙: 8~16자\n",
            "암호 알고리즘: AES-256\n",
            "render_pass = \"main_1\"\n",
            "csrf_token = \"tok_12345\"\n",
            "url | pw | status\n",
            "https://portal.corp.local | ok | 200\n",
            "단독문자열 BlueSky2026\n",
            "blueSky99!\n",
        );
        let default_hits = engine.scan_text(
            Path::new("/home/u/Desktop/notes.txt"),
            None,
            noisy_doc,
            noisy_doc.len() as u64,
            false,
            &[],
        );
        assert!(
            default_hits.is_empty(),
            "High-precision default must return 0 hits on noisy prose/pw/slash/pipe samples, got {default_hits:#?}"
        );

        let noisy_code = "const token_type = \"bearer_v2\";\nlet color_token = \"#ff00aa\";\nconst password_policy = \"min8_alnum\";\nconst ok = { pass: !patch_ok, done: true };\n";
        assert!(
            engine
                .scan_text(
                    Path::new("/home/u/proj/app.html"),
                    None,
                    noisy_code,
                    noisy_code.len() as u64,
                    false,
                    &[]
                )
                .is_empty()
        );

        assert!(
            engine
                .scan_filename(Path::new("/home/u/docs/secret_design_notes.md"))
                .is_none()
        );

        // Real explicit assignments MUST still trigger accurately in High-Precision default mode
        let real_doc = concat!(
            "관리자 비밀번호: KorP@ss2026!\n",
            "PW: Office#2026\n",
            "POSTGRES_PASSWORD=PgProd!2026\n",
            "ID: hong_gd / PASS: KorP@ss2026!\n",
            "시스템\t아이디\t비밀번호\n",
            "운영ERP\tadmin\tRealPass!2026\n",
        );
        let real_hits = engine.scan_text(
            Path::new("/home/u/Desktop/real_creds.txt"),
            None,
            real_doc,
            real_doc.len() as u64,
            false,
            &[],
        );
        assert_eq!(real_hits.len(), 5, "Expected 5 real hits in High-Precision mode, got {real_hits:#?}");

        // Wide-memo opt-in catches `blueSky99!` and `foo / bar123!` while STILL rejecting `Model / GalaxyS24` and `max-pw: 120px`
        let wide_hits = engine.scan_text(
            Path::new("/home/u/Desktop/wide_test.txt"),
            None,
            "hong.gildong / Pass2026!\nModel / GalaxyS24\nmax-pw: 120px\n",
            128,
            true,
            &[],
        );
        assert_eq!(wide_hits.len(), 1, "Wide memo should hit hong.gildong / Pass2026! only, got {wide_hits:#?}");

        // Loopback IPC basic auth URL, .NET PublicKeyToken, and localization enum tokens
        let benign_config_noise = concat!(
            "url https://ipc_user:vqt0aBcDeFgHiJkLohrw@127.0.0.1:54123/index.html\n",
            "<map Token=\"b03f5f7f11d50a3a\" PublicKey=\"0024000004800000\"/>\n",
            "\"token\": \"NEW_ACHIEVEMENT_1_0_DESC\",\n",
            "\"token\": \"achievement_01_NAME\"\n",
        );
        assert!(
            engine
                .scan_text(
                    Path::new("/home/u/app/resources.json"),
                    None,
                    benign_config_noise,
                    benign_config_noise.len() as u64,
                    false,
                    &[]
                )
                .is_empty()
        );
    }

    #[test]
    fn explicit_id_pw_pairs_and_short_ko_passwords_work_in_high_precision_default() {
        let engine = RuleEngine::new();
        let memo_path = Path::new(r"C:\Users\User\Desktop\새 텍스트 문서.txt");

        // Exact user reproducer: `id : dty` / `pw : ww111` -> Critical with exposed paired_id
        let repro = "id : dty\npw : ww111\n";
        let hits = engine.scan_text(memo_path, None, repro, repro.len() as u64, false, &[]);
        assert_eq!(hits.len(), 1, "expected desktop memo hit, got {hits:#?}");
        assert_eq!(hits[0].rule_id, "doc.explicit_id_pw_pair");
        assert_eq!(hits[0].severity, Severity::Critical);
        assert_eq!(hits[0].category, FindingCategory::PasswordDocument);
        assert_eq!(hits[0].masked_match, "pw : ****");
        assert_eq!(hits[0].paired_id.as_deref(), Some("dty"));
        assert!(!hits[0].masked_match.contains("ww111"));

        // Strong Stage-2 password near `id : dty` must STILL pair ID and upgrade to Critical
        let strong_repro = "id : dty\npw : KorP@ss2026!\n";
        let strong_hits = engine.scan_text(
            memo_path,
            None,
            strong_repro,
            strong_repro.len() as u64,
            false,
            &[],
        );
        assert_eq!(strong_hits.len(), 1);
        assert_eq!(strong_hits[0].severity, Severity::Critical);
        assert_eq!(strong_hits[0].paired_id.as_deref(), Some("dty"));

        // Password in column 0 (`p == 0`) CSV MUST never leak plaintext password
        let pw_first_csv = "PW,ID\n\"PassFirst!2026\",alice\n";
        let csv_hits = engine.scan_text(
            Path::new("/home/u/Desktop/accounts.csv"),
            None,
            pw_first_csv,
            pw_first_csv.len() as u64,
            false,
            &[],
        );
        assert_eq!(csv_hits.len(), 1);
        assert_eq!(csv_hits[0].severity, Severity::Critical);
        assert_eq!(csv_hits[0].paired_id.as_deref(), Some("alice"));
        assert!(!csv_hits[0].masked_match.contains("PassFirst!2026"));

        // AI CLI session tokens unify under secret.ai_cli_session_token (High, CredentialFile)
        let claude_oat = format!(
            "{}{}",
            "sk-ant-oat01-",
            "AbCdEf0123456789GhIjKlMnOpQrStUvWxYz0123456789"
        );
        let claude_hits = engine.scan_text(
            Path::new("/home/u/.claude/.credentials.json"),
            None,
            &format!("{{\"claudeAiOauth\":{{\"accessToken\":\"{claude_oat}\"}}}}"),
            256,
            false,
            &[],
        );
        assert_eq!(claude_hits.len(), 1);
        assert_eq!(claude_hits[0].rule_id, AI_CLI_SESSION_RULE_ID);
        assert_eq!(claude_hits[0].severity, Severity::High);
        assert_eq!(claude_hits[0].category, FindingCategory::CredentialFile);

        // Token-like ID must be masked by sanitize_paired_id
        let fake_tok_id = format!("{}{}", "sk-proj-", "AbCdEf0123456789GhIjKlMnOpQrStUvWxYz01");
        let sanitized = sanitize_paired_id(&fake_tok_id).unwrap();
        assert!(!sanitized.contains("AbCdEf0123456789"));
        assert_eq!(sanitize_paired_id("dty").as_deref(), Some("dty"));

        // Variations: same-line, 2-token without colon, reversed order, blank line, standalone Korean short pw, tabular
        for sample in [
            "id : dty / pw : ww111\n",
            "id dty\npw ww111\n",
            "pw : 1234\nid : hong\n",
            "아이디 : hong\n\n비번 : a12\n",
            "비번 : ww111\n",
            "비밀번호 : 4829\n",
            "ID\tPW\ndty\tww111\n",
        ] {
            let sample_hits =
                engine.scan_text(memo_path, None, sample, sample.len() as u64, false, &[]);
            assert!(
                !sample_hits.is_empty(),
                "expected positive hit for sample {sample:?}, got {sample_hits:#?}"
            );
            assert_eq!(sample_hits[0].category, FindingCategory::PasswordDocument);
            assert!(
                !sample_hits[0].masked_match.contains("ww111")
                    && !sample_hits[0].masked_match.contains("1234")
                    && !sample_hits[0].masked_match.contains("4829")
                    && !sample_hits[0].masked_match.contains("a12"),
                "plaintext leaked in {sample_hits:#?}"
            );
        }

        // Negative cases MUST stay clean in default high-precision mode
        for benign in [
            "pw : ww111\n",
            "id : example\npw : 123456\n",
            "id : test\npw : 1234\n",
            "id : dty\npw : 변경예정\n",
            "id : dty\npw : ****\n",
            "id : dty\npw : 100px\n",
            "id : dty\npw : string\n",
            "비밀번호 유효기간: 90일\n",
            "암호 알고리즘: AES-256\n",
        ] {
            let neg_hits =
                engine.scan_text(memo_path, None, benign, benign.len() as u64, false, &[]);
            assert!(
                neg_hits.is_empty(),
                "expected 0 FPs for benign sample {benign:?}, got {neg_hits:#?}"
            );
        }
    }

    fn b64url_encode(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        let mut i = 0;
        while i + 3 <= input.len() {
            let n = ((input[i] as u32) << 16)
                | ((input[i + 1] as u32) << 8)
                | (input[i + 2] as u32);
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
            out.push(TABLE[(n & 63) as usize] as char);
            i += 3;
        }
        let rem = input.len() - i;
        if rem == 1 {
            let n = (input[i] as u32) << 16;
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
        } else if rem == 2 {
            let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        }
        out
    }

    fn make_test_jwt(header_json: &str, payload_json: &str) -> String {
        format!(
            "{}.{}.SigAbcDef0123456789_-XYZ",
            b64url_encode(header_json.as_bytes()),
            b64url_encode(payload_json.as_bytes())
        )
    }

    #[test]
    fn offline_jwt_validation_filters_expired_and_non_auth_profile_jwts() {
        let engine = RuleEngine::new();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(1_800_000_000);

        let expired_old = make_test_jwt(
            r#"{"alg":"RS256","typ":"JWT"}"#,
            r#"{"sub":"u1","exp":1665186589}"#,
        );
        let expired_just_over_24h = make_test_jwt(
            r#"{"alg":"RS256","typ":"JWT"}"#,
            &format!(r#"{{"sub":"u1","exp":{}}}"#, now.saturating_sub(90_000)),
        );
        let expired_within_grace = make_test_jwt(
            r#"{"alg":"RS256","typ":"JWT"}"#,
            &format!(r#"{{"sub":"u1","exp":{}}}"#, now.saturating_sub(3_600)),
        );
        let active_short_lived = make_test_jwt(
            r#"{"alg":"RS256","typ":"JWT"}"#,
            &format!(
                r#"{{"sub":"u1","iat":{},"exp":{}}}"#,
                now.saturating_sub(60),
                now.saturating_add(3_600)
            ),
        );
        let active_long_lived = make_test_jwt(
            r#"{"alg":"RS256","typ":"JWT"}"#,
            &format!(
                r#"{{"sub":"u1","iat":{},"exp":{}}}"#,
                now.saturating_sub(60),
                now.saturating_add(30 * 86_400)
            ),
        );
        let non_expiring = make_test_jwt(
            r#"{"alg":"HS256","typ":"JWT"}"#,
            r#"{"sub":"svc","role":"service_role"}"#,
        );
        let userinfo_profile = make_test_jwt(
            r#"{"alg":"RS256","typ":"userinfo+jwt"}"#,
            r#"{"sub":"u1","country":"KR"}"#,
        );
        let non_auth_data_jws = make_test_jwt(
            r#"{"alg":"RS256"}"#,
            r#"{"seasons":[1,2],"queues":["ranked"]}"#,
        );
        let entitlement_receipt = make_test_jwt(
            r#"{"alg":"RS256"}"#,
            r#"{"sub":"u1","iat":1797171252,"at_hash":"abc","entitlements":["item1"]}"#,
        );
        let alg_none = make_test_jwt(
            r#"{"alg":"none","typ":"JWT"}"#,
            r#"{"sub":"u1","role":"admin"}"#,
        );
        let alg_none_empty_sig = format!(
            "{}.{}.",
            b64url_encode(br#"{"alg":"none","typ":"JWT"}"#),
            b64url_encode(br#"{"sub":"u1"}"#)
        );
        let alg_none_garbage_evasion =
            "eyJhbGciOiJub25lIn0=GARBAGE!@#.NOT_EVEN_JSON!.my_real_secret_token!99";

        assert_eq!(classify_jwt(&expired_old, now), JwtValidity::InactiveOrNonAuth);
        assert_eq!(
            classify_jwt(&expired_just_over_24h, now),
            JwtValidity::InactiveOrNonAuth
        );
        assert_eq!(
            classify_jwt(&expired_within_grace, now),
            JwtValidity::ActiveShortLived
        );
        assert_eq!(
            classify_jwt(&active_short_lived, now),
            JwtValidity::ActiveShortLived
        );
        assert_eq!(
            classify_jwt(&active_long_lived, now),
            JwtValidity::ActiveLongLivedOrPermanent
        );
        assert_eq!(
            classify_jwt(&non_expiring, now),
            JwtValidity::ActiveLongLivedOrPermanent
        );
        assert_eq!(
            classify_jwt(&userinfo_profile, now),
            JwtValidity::InactiveOrNonAuth
        );
        assert_eq!(
            classify_jwt(&non_auth_data_jws, now),
            JwtValidity::InactiveOrNonAuth
        );
        assert_eq!(
            classify_jwt(&entitlement_receipt, now),
            JwtValidity::ActiveShortLived
        );
        assert_eq!(classify_jwt(&alg_none, now), JwtValidity::InactiveOrNonAuth);
        assert_eq!(
            classify_jwt(&alg_none_empty_sig, now),
            JwtValidity::InactiveOrNonAuth
        );
        assert_eq!(classify_jwt(alg_none_garbage_evasion, now), JwtValidity::NotJwt);
        assert!(decode_jwt_base64url("eyJhIjoxMjN9A").is_none());
        assert!(decode_jwt_base64url("eyJhIjoxMjN9=XYZ").is_none());

        // Red Team N-1: custom-claim / camelCase JWTs with explicit `typ: "JWT"` MUST stay detected!
        let custom_camel_jwt = make_test_jwt(
            r#"{"alg":"HS256","typ":"JWT"}"#,
            r#"{"userId":"12345","isAdmin":true}"#,
        );
        let custom_service_jwt = make_test_jwt(
            r#"{"alg":"RS256","typ":"JWT"}"#,
            r#"{"service":"billing","env":"prod"}"#,
        );
        let hasura_jwt = make_test_jwt(
            r#"{"alg":"HS256","typ":"JWT"}"#,
            r#"{"https://hasura.io/jwt/claims":{"x-hasura-default-role":"admin"}}"#,
        );
        assert_eq!(
            classify_jwt(&custom_camel_jwt, now),
            JwtValidity::ActiveLongLivedOrPermanent
        );
        assert_eq!(
            classify_jwt(&custom_service_jwt, now),
            JwtValidity::ActiveLongLivedOrPermanent
        );
        assert_eq!(
            classify_jwt(&hasura_jwt, now),
            JwtValidity::ActiveLongLivedOrPermanent
        );

        // Red Team N-3: malformed headers (`{"typ":null}`, `{"alg":null}`, `{"alg":123}`) MUST be NotJwt!
        let typ_null_jwt = make_test_jwt(r#"{"typ":null}"#, r#"{"sub":"1"}"#);
        let alg_null_jwt = make_test_jwt(r#"{"alg":null}"#, r#"{"sub":"1"}"#);
        let alg_num_jwt = make_test_jwt(r#"{"alg":123}"#, r#"{"sub":"1"}"#);
        let multibyte_typ_jwt = make_test_jwt(r#"{"alg":"HS256","typ":"aaaaaaaaaa한글"}"#, r#"{"sub":"1"}"#);
        assert_eq!(classify_jwt(&typ_null_jwt, now), JwtValidity::NotJwt);
        assert_eq!(classify_jwt(&alg_null_jwt, now), JwtValidity::NotJwt);
        assert_eq!(classify_jwt(&alg_num_jwt, now), JwtValidity::NotJwt);
        assert_eq!(
            classify_jwt(&multibyte_typ_jwt, now),
            JwtValidity::ActiveLongLivedOrPermanent
        );

        // Expired, userinfo, non-auth data, and alg:none empty-sig JWTs in YAML -> 0 findings
        let yaml_expired = format!(
            "token: {expired_old}\nuserinfo: {userinfo_profile}\ndata: {non_auth_data_jws}\nunsigned: {alg_none_empty_sig}\n"
        );
        let yaml_hits = engine.scan_text(
            Path::new("/app/system.yaml"),
            None,
            &yaml_expired,
            yaml_expired.len() as u64,
            false,
            &[],
        );
        assert!(
            yaml_hits.is_empty(),
            "expired/userinfo/unsigned JWT in YAML must produce 0 findings, got {yaml_hits:#?}"
        );

        // Active short-lived & non-expiring JWTs in YAML MUST still be caught
        let yaml_active = format!("token: {active_short_lived}\nservice_jwt: {non_expiring}\n");
        let active_hits = engine.scan_text(
            Path::new("/app/config.yaml"),
            None,
            &yaml_active,
            yaml_active.len() as u64,
            false,
            &[],
        );
        assert_eq!(
            active_hits.len(),
            2,
            "active and non-expiring JWTs must be detected, got {active_hits:#?}"
        );
    }

    #[test]
    fn diagnostic_logs_preserve_cwe532_permanent_secrets_and_suppress_ephemeral_noise() {
        let engine = RuleEngine::new();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(1_800_000_000);
        let short_lived_jwt = make_test_jwt(
            r#"{"alg":"RS256","typ":"JWT"}"#,
            &format!(
                r#"{{"sub":"u1","iat":{},"exp":{}}}"#,
                now.saturating_sub(60),
                now.saturating_add(3_600)
            ),
        );
        let non_expiring_jwt = make_test_jwt(
            r#"{"alg":"HS256","typ":"JWT"}"#,
            r#"{"sub":"svc","role":"service_role"}"#,
        );

        // 1. Pure ephemeral runtime noise inside a diagnostic `.log` -> 0 findings
        let noisy_log = format!(
            "2026-12-13 INFO launch args: --remoting-auth-token=xG_Z9kLm2Pq8XiNw --app-pid=1234\n\
             2026-12-13 INFO args: --desktopclient-auth-token=pRb-7mN2qX8kLqFQ --desktopclient-app-port=54321\n\
             2026-12-13 DEBUG \"auth-token\": \"pRb-7mN2qX8kLqFQ\"\n\
             2026-12-13 DEBUG Updating access token: {short_lived_jwt}\n\
             2026-12-13 DEBUG Launching URL using user token: customapp://open/item/12345\n\
             2026-12-13 TRACE {{\"players\":1,\"joinSecret\":\"join9kLm2Pq8XiNw01\",\"presenceSecret\":\"pres9kLm2Pq8XiNw01\"}}\n"
        );
        let noise_hits = engine.scan_text(
            Path::new("/opt/SomeApp/Logs/client.log"),
            None,
            &noisy_log,
            noisy_log.len() as u64,
            false,
            &[],
        );
        assert!(
            noise_hits.is_empty(),
            "ephemeral runtime log telemetry must produce 0 findings, got {noise_hits:#?}"
        );

        // 2. Real CWE-532 permanent secrets (including Red Team C-1, H-1, H-3 payloads!) in `.log` -> ALL caught!
        let fake_aws = ["AKIA", "IOSFODNN7REALKEY"].concat();
        let fake_oauth = ["GOCSPX-", "RealClientSecretValue1234567"].concat();
        let fake_whsec = ["whsec_", "9kLm2Pq8XiNw01AbCdEf"].concat();
        let fake_shpat = ["shpat_", "9f8e7d6c5b4a3210fedcba9876543210"].concat();
        let fake_tskey = ["tskey-auth-", "k123456CNTRL-AbCdEfGhIjKlMnOpQrStUv"].concat();
        let cwe532_log = format!(
            "2026-12-13 ERROR AWS_ACCESS_KEY_ID={fake_aws}\n\
             2026-12-13 ERROR oauth={fake_oauth}\n\
             2026-12-13 ERROR db=postgresql://admin:ProdPass!99xZ@db.corp.internal:5432/prod\n\
             2026-12-13 ERROR DB_PASSWORD=ProdDbSecret!99xZ\n\
             2026-12-13 ERROR stripeSecret={fake_whsec}\n\
             2026-12-13 ERROR auth.clientSecret=ProdClientSecret!99xZ\n\
             2026-12-13 ERROR myServiceSecret=ProdServiceSecret!99xZ\n\
             2026-12-13 ERROR refresh_token=1//0gRealRefreshTokenValue99xZqAbc\n\
             2026-12-13 ERROR access_token={fake_shpat}\n\
             2026-12-13 ERROR token={fake_tskey}\n\
             2026-12-13 ERROR access_token=00AbCdEfGhIjKlMnOpQrStUvWxYz1234567890\n\
             2026-12-13 ERROR bearer_token=K8sProdPermanentBearerToken99xZqAbc\n\
             2026-12-13 ERROR auth_token=ProdServiceAuthToken!99xZqAbc\n\
             2026-12-13 ERROR cli --api-auth-token=ProdStaticServiceToken99xZ\n\
             2026-12-13 ERROR Authorization: Bearer {non_expiring_jwt}\n\
             2026-12-13 ERROR 관리자 비밀번호: ProdKoPass!99\n"
        );
        let real_hits = engine.scan_text(
            Path::new("/opt/SomeApp/Logs/server.log"),
            None,
            &cwe532_log,
            cwe532_log.len() as u64,
            false,
            &[],
        );
        assert_eq!(
            real_hits.len(),
            16,
            "all 16 CWE-532 permanent secrets in .log must be caught, got {}: {real_hits:#?}",
            real_hits.len()
        );

        // 3. Non-diagnostic files (`Logs/passwords.txt`, `Logs/login.json`, deep `/projects/log/app/config.json`) keep full scan!
        assert!(!is_diagnostic_log_file(
            Path::new("/srv/logs/login.json"),
            "json",
            "login.json"
        ));
        assert!(!is_diagnostic_log_file(
            Path::new("/srv/logs/catalog.json"),
            "json",
            "catalog.json"
        ));
        assert!(!is_diagnostic_log_file(
            Path::new("/home/user/projects/log/app/src/app-trace.json"),
            "json",
            "app-trace.json"
        ));
        assert!(is_diagnostic_log_file(
            Path::new("/opt/App/Logs/Sub Logs/client-tracing.json"),
            "json",
            "client-tracing.json"
        ));
        let txt_in_logs = format!("auth-token: pRb-7mN2qX8kLqFQ\n{short_lived_jwt}\n");
        let txt_hits = engine.scan_text(
            Path::new("/home/user/Desktop/Logs/passwords.txt"),
            None,
            &txt_in_logs,
            txt_in_logs.len() as u64,
            false,
            &[],
        );
        assert!(
            txt_hits.len() >= 2,
            "plain .txt inside Desktop/Logs must remain fully scanned, got {txt_hits:#?}"
        );
    }

    #[test]
    fn template_comments_hashed_password_and_credentialless_uris_filtered() {
        let engine = RuleEngine::new();

        // OpenJDK-style `.template` documentation comment & hashedPassword key -> 0 findings
        let jmx_template = "\
# Passwords can be specified via clear text or via a hash.\n\
# hashedPassword = base64_encoded_64_byte_salt W base64_encoded_hash W hash_algorithm\n\
# db_password = your_production_db_password_value\n";
        let tpl_hits = engine.scan_text(
            Path::new("/opt/jre/conf/management/jmxremote.password.template"),
            None,
            jmx_template,
            jmx_template.len() as u64,
            false,
            &[],
        );
        assert!(
            tpl_hits.is_empty(),
            "template comment identifiers & hashedPassword must produce 0 findings, got {tpl_hits:#?}"
        );

        // Commented-out REAL passphrase in live YAML config MUST still be caught (L-1)!
        let live_yaml_passphrase = "# DB_PASSWORD = correct-horse-battery-staple\n";
        let live_yaml_hits = engine.scan_text(
            Path::new("/app/prod.yaml"),
            None,
            live_yaml_passphrase,
            live_yaml_passphrase.len() as u64,
            false,
            &[],
        );
        assert!(
            !live_yaml_hits.is_empty(),
            "commented-out passphrase in live prod.yaml must still be caught"
        );

        // Commented-out REAL high-entropy secret in `.template` MUST still be caught!
        let commented_real = "# DB_PASSWORD = X9k@mP2vQ7!rL4z\n";
        let commented_hits = engine.scan_text(
            Path::new("/app/config.conf.template"),
            None,
            commented_real,
            commented_real.len() as u64,
            false,
            &[],
        );
        assert!(
            !commented_hits.is_empty(),
            "commented-out real high-entropy password must still be caught"
        );

        // Credentialless RFC 3986 URIs filtered in BOTH line scan and structured JSON/YAML (M-4)!
        let uri_samples = "\
token: customapp://open/item/12345\n\
token: vscode://file/home/user/project\n\
redirect_token: https://portal.acme-corp.io/auth/callback\n";
        let uri_fp_hits = engine.scan_text(
            Path::new("/app/config.yaml"),
            None,
            uri_samples,
            uri_samples.len() as u64,
            false,
            &[],
        );
        assert!(
            uri_fp_hits.is_empty(),
            "credentialless RFC 3986 URIs in YAML must produce 0 findings, got {uri_fp_hits:#?}"
        );
        let json_uri = r#"{"auth_token": "customapp://open/item/12345"}"#;
        let json_uri_hits = engine.scan_text(
            Path::new("/app/config.json"),
            None,
            json_uri,
            json_uri.len() as u64,
            false,
            &[],
        );
        assert!(
            json_uri_hits.is_empty(),
            "credentialless RFC 3986 URI in JSON structured config must produce 0 findings, got {json_uri_hits:#?}"
        );

        // Query/fragment secret params, opaque `ab://MixedSecret`, and password with `://` MUST stay caught (M-5)!
        let uri_real = "\
api_token: https://api.acme-corp.io/v1?pass=X9kMp2vQ7rL4z82n\n\
callback_token: https://app.acme-corp.io/cb#access_token=X9kMp2vQ7rL4z82n\n\
api_secret: ab://CdEfGhIjKlMnOpQrStUv12\n\
password: myPass://Secret!99\n";
        let uri_real_hits = engine.scan_text(
            Path::new("/app/config.ini"),
            None,
            uri_real,
            uri_real.len() as u64,
            false,
            &[],
        );
        assert_eq!(
            uri_real_hits.len(),
            4,
            "query/fragment secret URIs, opaque scheme-like secret, and password with :// must all be caught, got {uri_real_hits:#?}"
        );
    }
}

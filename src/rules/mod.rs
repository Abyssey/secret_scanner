mod auth_headers;
mod explicit_pairs;
mod filename;
mod generic_assign;
mod jwt;
mod line_match;
mod log_uri_filter;
mod memo_layers;
mod paired_id;
mod patterns;
mod structured;
mod tabular;
mod validators;
mod vendor;

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use aho_corasick::AhoCorasick;
use regex::Regex;
use zeroize::{Zeroize, Zeroizing};

use crate::ast_filter::AstContextMap;
use crate::model::{FindingCategory, RawFinding, Severity};
use crate::rule_pack::RulePack;
use crate::structured_config::is_structured_config_ext;
use crate::targets::is_manual_memo_priority_dir;

use self::explicit_pairs::{find_nearby_paired_id, scan_explicit_id_pw_pairs};
use self::filename::{
    is_excluded_doc_filename, is_explicit_pair_document_ext, is_memo_candidate_ext,
    is_personal_memo_app_section, is_standalone_memo_ext, is_tabular_document_ext,
};
use self::line_match::{LineMatchCtx, LineMatchOut, match_high_confidence_line};
use self::log_uri_filter::{is_ai_cli_auth_file, is_diagnostic_log_file};
use self::memo_layers::{MemoLayerOptions, scan_unlabeled_memo_layers};
use self::patterns::{build_prefilter, compile_core_regexes};
use self::structured::{
    StructuredScanCtx, emit_structured_findings, maybe_push_gcp_service_account,
};
use self::tabular::scan_tabular_headers;
use self::validators::{
    is_eligible_for_reuse_fingerprint, path_ext_lower, snap_ceil_char, snap_floor_char,
    split_line_strs, split_lines_with_offsets,
};
use self::vendor::{CompiledVendorRule, compile_vendor_rules};

pub use self::filename::check_manual_review_memo;
pub use self::validators::{is_placeholder, sanitize_paired_id, shannon_entropy};
pub use self::vendor::{base62_encode_6, is_valid_github_token_crc32};

pub(crate) const AI_CLI_SESSION_RULE_ID: &str = "secret.ai_cli_session_token";
pub(crate) const AI_CLI_SESSION_RULE_NAME: &str =
    "AI CLI 로컬 로그인 세션 토큰 (실제 평문 자격증명)";
pub(crate) const AI_CLI_SESSION_REMEDIATION: &str = "실제 로그인된 AI CLI 세션 토큰(JWT/OAuth)이 평문으로 저장된 파일입니다. 해당 도구 사용 중이라면 정상 생성 파일이나, 유출 우려 시 로그아웃·재로그인(토큰 갱신) 후 불필요한 PC에서는 삭제하세요.";

pub(crate) const B_VENDOR_ANY: u64 = (1u64 << 40) - 1;
pub(crate) const B_AWS_ACCESS: u64 = 1 << 40;
pub(crate) const B_AWS_SECRET: u64 = 1 << 41;
pub(crate) const B_GITHUB_CLASSIC: u64 = 1 << 42;
pub(crate) const B_DISCORD: u64 = 1 << 43;
pub(crate) const B_NPM_AUTH: u64 = 1 << 44;
pub(crate) const B_PRIVATE_KEY: u64 = 1 << 45;
pub(crate) const B_WIREGUARD: u64 = 1 << 46;
pub(crate) const B_AZURE_KEY: u64 = 1 << 47;
pub(crate) const B_URI: u64 = 1 << 48;
pub(crate) const B_FILEZILLA: u64 = 1 << 49;
pub(crate) const B_REMOTE_PASS: u64 = 1 << 50;
pub(crate) const B_JWT: u64 = 1 << 51;
pub(crate) const B_GCP_SA: u64 = 1 << 52;
pub(crate) const B_AUTH_HEADER: u64 = 1 << 53;
pub(crate) const B_EN: u64 = 1 << 54;
pub(crate) const B_KO: u64 = 1 << 55;
pub(crate) const B_PACK: u64 = 1 << 56;

pub(crate) const B_STRUCT_ANY: u64 = B_DISCORD
    | B_NPM_AUTH
    | B_PRIVATE_KEY
    | B_WIREGUARD
    | B_AZURE_KEY
    | B_URI
    | B_FILEZILLA
    | B_REMOTE_PASS
    | B_JWT
    | B_AUTH_HEADER;

#[derive(Clone, Copy)]
pub(crate) struct ScanLineFlags {
    pub(crate) is_shell_history: bool,
    pub(crate) is_remote_tool: bool,
    pub(crate) is_diagnostic_log: bool,
    pub(crate) now_secs: u64,
}

pub(crate) struct LineHit {
    pub(crate) severity: Severity,
    pub(crate) category: FindingCategory,
    pub(crate) rule_id: String,
    pub(crate) rule_name: String,
    pub(crate) location_kind: &'static str,
    pub(crate) remediation_hint: String,
    pub(crate) val_start: usize,
    pub(crate) val_end: usize,
    pub(crate) paired_id: Option<String>,
}

pub(crate) struct TextScanState<'t> {
    pub(crate) matched_line_set: HashSet<usize>,
    pub(crate) stage2_matched_map: HashMap<usize, Vec<&'t str>>,
    pub(crate) lazy_lines: Option<Vec<&'t str>>,
    pub(crate) stage2_pw_targets: Vec<(usize, usize, usize, usize, &'t str)>,
    pub(crate) ast_cache: Option<Option<AstContextMap>>,
}

impl<'t> TextScanState<'t> {
    fn new() -> Self {
        Self {
            matched_line_set: HashSet::new(),
            stage2_matched_map: HashMap::new(),
            lazy_lines: None,
            stage2_pw_targets: Vec::new(),
            ast_cache: None,
        }
    }
}

pub struct TextScanOptions<'a> {
    pub section_label: Option<&'a str>,
    pub file_size: u64,
    pub allow_wide_memo: bool,
    pub custom_keywords: &'a [String],
    pub include_test_files: bool,
}

struct PreparedTextContext {
    ext: String,
    file_name_lower: String,
    is_tabular: bool,
    allow_heuristic_layers: bool,
    allow_anchored_memo_in_default: bool,
    is_compact_memo_surface: bool,
    allow_explicit_pair_scan: bool,
    is_structured: bool,
    is_ai_cli: bool,
    is_sticky_or_notepad_tab: bool,
    in_priority_dir: bool,
    line_flags: ScanLineFlags,
}

pub struct RuleEngine {
    pub(crate) pack: Arc<RulePack>,
    ephemeral_salt: RwLock<Zeroizing<[u8; 32]>>,
    prefilter: AhoCorasick,
    prefilter_masks: Arc<[u64]>,
    prefilter_pack_masks: Arc<[u64]>,
    pub(crate) vendor_rules: Vec<CompiledVendorRule>,
    pub(crate) aws_access_key: Regex,
    pub(crate) aws_secret_key: Regex,
    pub(crate) github_classic: Regex,
    pub(crate) discord_webhook: Regex,
    pub(crate) npm_auth_token: Regex,
    pub(crate) private_key_header: Regex,
    pub(crate) putty_header: Regex,
    pub(crate) wireguard_private_key: Regex,
    pub(crate) azure_account_key: Regex,
    pub(crate) db_uri: Regex,
    pub(crate) http_basic_auth_url: Regex,
    pub(crate) jwt_token: Regex,
    pub(crate) generic_en_assign: Regex,
    pub(crate) generic_ko_assign: Regex,
    pub(crate) explicit_id_assign: Regex,
    pub(crate) explicit_pw_assign: Regex,
    pub(crate) xshell_pass: Regex,
    pub(crate) filezilla_pass: Regex,
    pub(crate) winscp_pass: Regex,
    pub(crate) table_account_hdr: Regex,
    pub(crate) table_password_hdr: Regex,
    pub(crate) memo_ipv4: Regex,
    pub(crate) memo_email: Regex,
    pub(crate) memo_account: Regex,
    pub(crate) memo_id_assign: Regex,
    pub(crate) memo_service_en: Regex,
    pub(crate) memo_service_ko: AhoCorasick,
    pub(crate) uuid_re: Regex,
    pub(crate) semver_re: Regex,
    pub(crate) auth_bearer: Regex,
    pub(crate) auth_basic: Regex,
    pub(crate) cli_curl_user: Regex,
    pub(crate) cli_pass_flag: Regex,
}

struct ScanDriver<'a, 't> {
    path: &'a Path,
    full_text: &'t str,
    opts: &'a TextScanOptions<'a>,
    prep: &'a PreparedTextContext,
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
    /// pools and a zeroed ephemeral salt.
    pub fn fresh_scan_instance(&self) -> Self {
        Self {
            pack: Arc::clone(&self.pack),
            ephemeral_salt: RwLock::new(Zeroizing::new([0u8; 32])),
            prefilter: self.prefilter.clone(),
            prefilter_masks: Arc::clone(&self.prefilter_masks),
            prefilter_pack_masks: Arc::clone(&self.prefilter_pack_masks),
            vendor_rules: self.vendor_rules.clone(),
            aws_access_key: self.aws_access_key.clone(),
            aws_secret_key: self.aws_secret_key.clone(),
            github_classic: self.github_classic.clone(),
            discord_webhook: self.discord_webhook.clone(),
            npm_auth_token: self.npm_auth_token.clone(),
            private_key_header: self.private_key_header.clone(),
            putty_header: self.putty_header.clone(),
            wireguard_private_key: self.wireguard_private_key.clone(),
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
            auth_bearer: self.auth_bearer.clone(),
            auth_basic: self.auth_basic.clone(),
            cli_curl_user: self.cli_curl_user.clone(),
            cli_pass_flag: self.cli_pass_flag.clone(),
        }
    }

    pub fn with_rule_pack(pack: RulePack) -> Self {
        let vendor_rules = compile_vendor_rules();
        let (prefilter, prefilter_masks, prefilter_pack_masks) =
            build_prefilter(&vendor_rules, &pack);
        let mut ephemeral_salt = Zeroizing::new([0u8; 32]);
        let _ = getrandom::fill(&mut *ephemeral_salt);
        let re = compile_core_regexes();

        Self {
            pack: Arc::new(pack),
            ephemeral_salt: RwLock::new(ephemeral_salt),
            prefilter,
            prefilter_masks: Arc::from(prefilter_masks),
            prefilter_pack_masks: Arc::from(prefilter_pack_masks),
            vendor_rules,
            aws_access_key: re.aws_access_key,
            aws_secret_key: re.aws_secret_key,
            github_classic: re.github_classic,
            discord_webhook: re.discord_webhook,
            npm_auth_token: re.npm_auth_token,
            private_key_header: re.private_key_header,
            putty_header: re.putty_header,
            wireguard_private_key: re.wireguard_private_key,
            azure_account_key: re.azure_account_key,
            db_uri: re.db_uri,
            http_basic_auth_url: re.http_basic_auth_url,
            jwt_token: re.jwt_token,
            generic_en_assign: re.generic_en_assign,
            generic_ko_assign: re.generic_ko_assign,
            explicit_id_assign: re.explicit_id_assign,
            explicit_pw_assign: re.explicit_pw_assign,
            xshell_pass: re.xshell_pass,
            filezilla_pass: re.filezilla_pass,
            winscp_pass: re.winscp_pass,
            table_account_hdr: re.table_account_hdr,
            table_password_hdr: re.table_password_hdr,
            memo_ipv4: re.memo_ipv4,
            memo_email: re.memo_email,
            memo_account: re.memo_account,
            memo_id_assign: re.memo_id_assign,
            memo_service_en: re.memo_service_en,
            memo_service_ko: re.memo_service_ko,
            uuid_re: re.uuid_re,
            semver_re: re.semver_re,
            auth_bearer: re.auth_bearer,
            auth_basic: re.auth_basic,
            cli_curl_user: re.cli_curl_user,
            cli_pass_flag: re.cli_pass_flag,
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

    pub(crate) fn secret_fingerprint(&self, raw: &str) -> Option<u64> {
        if !is_eligible_for_reuse_fingerprint(raw) {
            return None;
        }
        let guard = self.ephemeral_salt.read().ok()?;
        if guard.iter().all(|&b| b == 0) {
            return None;
        }
        Some(crate::sha256::salted_u64(&guard, raw.trim().as_bytes()))
    }

    pub fn scan_filename(&self, path: &Path) -> Option<RawFinding> {
        filename::scan_filename(path)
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
        let opts = TextScanOptions {
            section_label,
            file_size,
            allow_wide_memo,
            custom_keywords,
            include_test_files: true,
        };
        self.scan_text_with_options(path, text, &opts)
    }

    pub fn scan_text_with_options(
        &self,
        path: &Path,
        text: &str,
        opts: &TextScanOptions<'_>,
    ) -> Vec<RawFinding> {
        let prep = prepare_text_context(path, text, opts);
        let mut findings = Vec::new();
        let mut state = TextScanState::new();

        let drv = ScanDriver {
            path,
            full_text: text,
            opts,
            prep: &prep,
        };
        let text_has_prefilter = if !self.pack.has_keywordless_rules() {
            let first_mat = self.prefilter.find(text.as_bytes());
            if first_mat.is_none()
                && !prep.is_tabular
                && !prep.is_compact_memo_surface
                && !prep.is_ai_cli
            {
                return findings;
            }
            if first_mat.is_some() {
                maybe_push_gcp_service_account(
                    text,
                    &prep.ext,
                    opts.section_label,
                    opts.include_test_files,
                    &mut state.ast_cache,
                    &mut findings,
                );
            }
            if let Some(mat) = first_mat {
                self.scan_prefiltered_lines(&drv, mat, &mut state, &mut findings);
            }
            first_mat.is_some()
        } else {
            maybe_push_gcp_service_account(
                text,
                &prep.ext,
                opts.section_label,
                opts.include_test_files,
                &mut state.ast_cache,
                &mut findings,
            );
            self.scan_keywordless_lines(&drv, &mut state, &mut findings);
            false
        };

        let is_always_structured = prep.ext == "tfstate"
            || prep.file_name_lower == "config.json"
            || prep.file_name_lower == "auth.json"
            || prep.file_name_lower.contains("mcp");
        let structured_active = prep.is_structured
            && (self.pack.has_keywordless_rules()
                || text_has_prefilter
                || prep.is_ai_cli
                || is_always_structured);
        if structured_active && findings.len() < 64 {
            let sctx = StructuredScanCtx {
                path,
                ext: &prep.ext,
                file_name_lower: &prep.file_name_lower,
                section_label: opts.section_label,
                flags: prep.line_flags,
                is_ai_cli: prep.is_ai_cli,
            };
            emit_structured_findings(self, &sctx, text, &mut state, &mut findings);
        }

        if !state.stage2_pw_targets.is_empty() {
            self.attach_nearby_paired_ids(text, &mut state, &mut findings);
        }
        self.run_stage3_memo_passes(
            text,
            text_has_prefilter,
            opts,
            &prep,
            &mut state,
            &mut findings,
        );
        findings
    }

    fn scan_prefiltered_lines<'t>(
        &self,
        drv: &ScanDriver<'_, 't>,
        mut mat: aho_corasick::Match,
        state: &mut TextScanState<'t>,
        findings: &mut Vec<RawFinding>,
    ) {
        let bytes = drv.full_text.as_bytes();
        let mut pos = 0usize;
        let mut line_no_at_pos = 1usize;
        loop {
            if findings.len() >= 64 {
                break;
            }
            let abs_start = pos + mat.start();
            let abs_end = pos + mat.end();
            let ls =
                memchr::memrchr(b'\n', &bytes[pos..abs_start]).map_or(pos, |rel| pos + rel + 1);
            let line_no = line_no_at_pos + memchr::memchr_iter(b'\n', &bytes[pos..ls]).count();
            let raw_le =
                memchr::memchr(b'\n', &bytes[abs_end..]).map_or(bytes.len(), |rel| abs_end + rel);
            let le = if raw_le > ls && bytes[raw_le - 1] == b'\r' {
                raw_le - 1
            } else {
                raw_le
            };
            self.process_matched_line(
                drv,
                (&drv.full_text[ls..le], line_no, ls, (ls, le)),
                false,
                state,
                findings,
            );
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

    fn scan_keywordless_lines<'t>(
        &self,
        drv: &ScanDriver<'_, 't>,
        state: &mut TextScanState<'t>,
        findings: &mut Vec<RawFinding>,
    ) {
        let line_slices = split_lines_with_offsets(drv.full_text);
        let lines: Vec<&'t str> = line_slices.iter().map(|&(l, _)| l).collect();
        for (idx, &(line, line_byte_offset)) in line_slices.iter().enumerate() {
            if findings.len() >= 64 {
                break;
            }
            self.process_matched_line(
                drv,
                (
                    line,
                    idx + 1,
                    line_byte_offset,
                    (line_byte_offset, line_byte_offset + line.len()),
                ),
                true,
                state,
                findings,
            );
        }
        state.lazy_lines = Some(lines);
    }

    fn process_matched_line<'t>(
        &self,
        drv: &ScanDriver<'_, 't>,
        (line, line_no, line_byte_offset, host_line_bounds): (
            &'t str,
            usize,
            usize,
            (usize, usize),
        ),
        force_pack: bool,
        state: &mut TextScanState<'t>,
        findings: &mut Vec<RawFinding>,
    ) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return;
        }
        let idx = line_no - 1;
        if trimmed.len() > 8192 {
            for (ws, we) in self.extract_long_line_windows(line) {
                if findings.len() >= 64 {
                    break;
                }
                let window = &line[ws..we];
                let (mut mask, mut pack_mask) = self.compute_prefilter_masks(window);
                if force_pack {
                    mask |= B_PACK;
                    pack_mask = u64::MAX;
                }
                if mask == 0 {
                    continue;
                }
                let before = findings.len();
                let vals = state.stage2_matched_map.entry(idx).or_default();
                let ctx = LineMatchCtx {
                    path: drv.path,
                    line: window,
                    line_no,
                    full_text: drv.full_text,
                    line_byte_offset: line_byte_offset + ws,
                    host_line_bounds,
                    include_test_files: drv.opts.include_test_files,
                    section_label: drv.opts.section_label,
                    flags: drv.prep.line_flags,
                    ext: &drv.prep.ext,
                    file_name_lower: &drv.prep.file_name_lower,
                    mask,
                    pack_mask,
                    orig_line_idx: idx,
                };
                let mut out = LineMatchOut {
                    out: findings,
                    stage2_vals_on_line: vals,
                    stage2_pw_targets: &mut state.stage2_pw_targets,
                };
                match_high_confidence_line(self, &ctx, &mut state.ast_cache, &mut out);
                if vals.is_empty() {
                    state.stage2_matched_map.remove(&idx);
                }
                if findings.len() > before {
                    state.matched_line_set.insert(idx);
                }
            }
            return;
        }
        let (mut mask, mut pack_mask) = self.compute_prefilter_masks(line);
        if force_pack {
            mask |= B_PACK;
            pack_mask = u64::MAX;
        }
        if mask == 0 {
            return;
        }
        let before = findings.len();
        let mut line_vals = Vec::new();
        let ctx = LineMatchCtx {
            path: drv.path,
            line,
            line_no,
            full_text: drv.full_text,
            line_byte_offset,
            host_line_bounds,
            include_test_files: drv.opts.include_test_files,
            section_label: drv.opts.section_label,
            flags: drv.prep.line_flags,
            ext: &drv.prep.ext,
            file_name_lower: &drv.prep.file_name_lower,
            mask,
            pack_mask,
            orig_line_idx: idx,
        };
        let mut out = LineMatchOut {
            out: findings,
            stage2_vals_on_line: &mut line_vals,
            stage2_pw_targets: &mut state.stage2_pw_targets,
        };
        match_high_confidence_line(self, &ctx, &mut state.ast_cache, &mut out);
        if !line_vals.is_empty() {
            state.stage2_matched_map.insert(idx, line_vals);
        }
        if findings.len() > before {
            state.matched_line_set.insert(idx);
        }
    }

    fn attach_nearby_paired_ids<'t>(
        &self,
        text: &'t str,
        state: &mut TextScanState<'t>,
        findings: &mut [RawFinding],
    ) {
        let lines = state
            .lazy_lines
            .get_or_insert_with(|| split_line_strs(text));
        for &(f_idx, line_idx, pw_start, pw_end, pw_val) in &state.stage2_pw_targets {
            if f_idx >= findings.len()
                || findings[f_idx].paired_id.is_some()
                || findings[f_idx].rule_id == AI_CLI_SESSION_RULE_ID
            {
                continue;
            }
            if let Some(id_val) =
                find_nearby_paired_id(self, lines, line_idx, (pw_start, pw_end), pw_val)
                && let Some(clean_id) = sanitize_paired_id(id_val)
            {
                findings[f_idx].paired_id = Some(clean_id);
                findings[f_idx].severity = Severity::Critical;
            }
        }
    }

    fn run_stage3_memo_passes<'t>(
        &self,
        text: &'t str,
        text_has_prefilter: bool,
        opts: &TextScanOptions<'_>,
        prep: &PreparedTextContext,
        state: &mut TextScanState<'t>,
        findings: &mut Vec<RawFinding>,
    ) {
        let has_keywordless = self.pack.has_keywordless_rules();
        let need_a = findings.len() < 64 && prep.is_tabular;
        let need_a2 = prep.allow_explicit_pair_scan
            && (has_keywordless || text_has_prefilter)
            && findings.len() < 64;
        let need_b = prep.is_compact_memo_surface && findings.len() < 64;
        if !(need_a || need_a2 || need_b) {
            return;
        }
        let lines = state
            .lazy_lines
            .get_or_insert_with(|| split_line_strs(text));
        let mut matched_lines = vec![false; lines.len()];
        for &idx in &state.matched_line_set {
            if idx < matched_lines.len() {
                matched_lines[idx] = true;
            }
        }
        if need_a {
            scan_tabular_headers(
                self,
                lines,
                opts.section_label,
                &prep.file_name_lower,
                &mut matched_lines,
                findings,
            );
        }
        if need_a2 && findings.len() < 64 {
            scan_explicit_id_pw_pairs(
                self,
                lines,
                opts.section_label,
                &mut matched_lines,
                findings,
            );
        }
        if need_b && findings.len() < 64 {
            let non_empty_count = lines.iter().filter(|l| !l.trim().is_empty()).count();
            let allow_standalone = prep.allow_heuristic_layers
                && non_empty_count <= 40
                && ((opts.section_label.is_none()
                    && opts.file_size <= 8_192
                    && is_standalone_memo_ext(&prep.ext))
                    || (opts.section_label.is_some()
                        && opts.file_size <= 65_536
                        && text.len() <= 2_048
                        && non_empty_count <= 20
                        && (prep.is_sticky_or_notepad_tab || prep.in_priority_dir)));
            let memo_opts = MemoLayerOptions {
                section_label: opts.section_label,
                custom_keywords: opts.custom_keywords,
                allow_heuristic_layers: prep.allow_heuristic_layers
                    || prep.allow_anchored_memo_in_default,
                require_strong_default: !prep.allow_heuristic_layers
                    && prep.allow_anchored_memo_in_default,
                allow_standalone,
            };
            scan_unlabeled_memo_layers(self, lines, &memo_opts, &matched_lines, findings);
        }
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
}

fn prepare_text_context(
    path: &Path,
    text: &str,
    opts: &TextScanOptions<'_>,
) -> PreparedTextContext {
    let ext = path_ext_lower(path);
    let file_name_lower = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| n.to_ascii_lowercase())
        .unwrap_or_default();
    let is_shell_history = matches!(
        file_name_lower.as_str(),
        ".bash_history"
            | ".zsh_history"
            | "consolehost_history.txt"
            | "fish_history"
            | ".mysql_history"
            | ".psql_history"
            | ".rediscli_history"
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
    let is_dotfile = file_name_lower.starts_with('.');
    let excluded_doc_name = is_excluded_doc_filename(&file_name_lower);
    let in_priority_dir = is_manual_memo_priority_dir(path);
    let needs_doc_path_md = ext == "md"
        && !is_dotfile
        && !excluded_doc_name
        && (opts.allow_wide_memo || is_explicit_pair_document_ext(&ext, opts.section_label));
    let is_doc_path_md = needs_doc_path_md && is_excluded_md_doc_path(path, in_priority_dir);
    let is_sticky_or_notepad_tab = opts
        .section_label
        .is_some_and(|s| s == "메모장 임시탭" || s.starts_with("Sticky Notes"));
    let allow_heuristic_layers = opts.allow_wide_memo
        && !is_dotfile
        && !matches!(
            ext.as_str(),
            "log" | "xml" | "html" | "htm" | "json" | "jsonl"
        )
        && !excluded_doc_name
        && !is_doc_path_md
        && (ext != "md" || opts.file_size <= 8_192)
        && (opts.section_label.is_none()
            || is_personal_memo_app_section(opts.section_label)
            || opts.section_label.is_some_and(|s| s.starts_with("ZIP(")));
    let allow_anchored_memo_in_default =
        !allow_heuristic_layers && is_sticky_or_notepad_tab && text.len() <= 16_384;
    let is_compact_memo_surface = ((opts.file_size <= 16_384 && is_memo_candidate_ext(&ext))
        || (opts.section_label.is_some() && text.len() <= 32_768))
        && (allow_heuristic_layers
            || allow_anchored_memo_in_default
            || !opts.custom_keywords.is_empty());
    let is_structured = is_structured_config_ext(&ext);
    let is_ai_cli = is_structured && is_ai_cli_auth_file(path);
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    PreparedTextContext {
        is_tabular: is_tabular_document_ext(&ext, opts.section_label),
        allow_explicit_pair_scan: is_explicit_pair_document_ext(&ext, opts.section_label)
            && !is_dotfile
            && !excluded_doc_name
            && !is_doc_path_md,
        is_compact_memo_surface,
        allow_heuristic_layers,
        allow_anchored_memo_in_default,
        is_structured,
        is_ai_cli,
        is_sticky_or_notepad_tab,
        in_priority_dir,
        line_flags: ScanLineFlags {
            is_shell_history,
            is_remote_tool,
            is_diagnostic_log: is_diagnostic_log_file(path, &ext, &file_name_lower),
            now_secs,
        },
        ext,
        file_name_lower,
    }
}

fn is_excluded_md_doc_path(path: &Path, in_priority_dir: bool) -> bool {
    let path_lower = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    path_lower.contains("/skills/")
        || path_lower.contains("/templates/")
        || path_lower.contains("/docs/archive/")
        || (!in_priority_dir && (path_lower.contains("/docs/") || path_lower.contains("/archive/")))
}

#[cfg(test)]
#[allow(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::wildcard_imports
)]
mod tests;

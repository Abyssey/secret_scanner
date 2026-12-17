use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::model::{FindingCategory, RawFinding, Severity};
use crate::targets::is_manual_memo_priority_dir;

use super::validators::path_ext_lower;
use super::{AI_CLI_SESSION_REMEDIATION, AI_CLI_SESSION_RULE_ID, AI_CLI_SESSION_RULE_NAME};

const EXACT_CRED_FILES: &[&str] = &[
    ".npmrc",
    ".pypirc",
    ".netrc",
    "_netrc",
    ".pgpass",
    "pgpass.conf",
    ".my.cnf",
    ".vault-token",
    ".git-credentials",
    "settings-security.xml",
    "terraform.tfvars",
    "credentials.tfrc.json",
    "rclone.conf",
    ".s3cfg",
    ".boto",
    ".dockercfg",
    "ngrok.yml",
    "application_default_credentials.json",
    "secrets.yml",
    "secrets.yaml",
    "secrets.json",
    "kubeconfig",
    ".terraformrc",
    "terraform.tfstate",
    "terraform.tfstate.backup",
    "msal_token_cache.json",
    "accesstokens.json",
];

const PATH_CRED_CANDIDATES: &[&str] = &[
    "credentials",
    "credentials.toml",
    "config",
    "config.yml",
    "config.json",
    "hosts.yml",
    "auth.json",
    "auth.toml",
    ".credentials.json",
    "credentials.json",
];

const PATH_CRED_SUFFIXES: &[&str] = &[
    "/.aws/credentials",
    "/.kube/config",
    "/gh/hosts.yml",
    "/github cli/hosts.yml",
    "/glab-cli/config.yml",
    "/pypoetry/auth.toml",
    "/containers/auth.json",
    "/helm/registry/config.json",
    "/opencode/auth.json",
    "/.cargo/credentials",
    "/.cargo/credentials.toml",
    "/.composer/auth.json",
    "/.gem/credentials",
    "/.claude/.credentials.json",
    "/.claude/credentials.json",
];

const SUSPICIOUS_DOC_TOKENS: &[&str] = &[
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

const EXCLUDED_DOC_FILENAMES: &[&str] = &[
    "requirements.txt",
    "cmakelists.txt",
    "copyright",
    "copyright.txt",
    "copyright.md",
    "copying",
    "copying.txt",
    "history.txt",
    "history.md",
    "changelog.txt",
    "license",
    "license.txt",
    "license.md",
    "robots.txt",
    "package.txt",
    "sources.txt",
    "top_level.txt",
    "dependency_links.txt",
    "entry_points.txt",
    "requires.txt",
    "contributing.md",
    "code_of_conduct.md",
    "authors.txt",
    "notice.txt",
    "third_party_notices.txt",
    "changelog.md",
    "readme.md",
    "makefile",
    "gnumakefile",
    "jenkinsfile",
    "vagrantfile",
    "procfile",
    "gemfile",
    "rakefile",
    "brewfile",
    "justfile",
    "caddyfile",
    "docker-compose.yml",
    "docker-compose.yaml",
    "compose.yml",
    "compose.yaml",
    "releasenotes.txt",
    "release_notes.txt",
    "release-notes.txt",
    "changes.txt",
];

/// Stage 1: Attacker-style filename/path classification before reading content.
pub(crate) fn scan_filename(path: &Path) -> Option<RawFinding> {
    scan_filename_with_options(path, true)
}

pub(crate) fn scan_filename_with_options(path: &Path, include_pii: bool) -> Option<RawFinding> {
    let name = path.file_name()?.to_string_lossy();
    let lower = name.to_ascii_lowercase();
    let ext = path_ext_lower(path);

    check_env_filename(&name, &lower, &ext)
        .or_else(|| check_credential_config_filename(path, &name, &lower))
        .or_else(|| check_private_key_filename(&name, &lower, &ext))
        .or_else(|| check_remote_tool_filename(&name, &lower, &ext))
        .or_else(|| check_password_doc_filename(path, &name, &lower, &ext))
        .or_else(|| include_pii.then(|| check_pii_doc_filename(path, &name, &lower, &ext)).flatten())
}

fn check_env_filename(name: &str, lower: &str, ext: &str) -> Option<RawFinding> {
    let is_env_name = (lower == ".env"
        || lower == ".envrc"
        || lower.starts_with(".env.")
        || lower.starts_with(".env_")
        || lower.starts_with(".env-")
        || ext == "env")
        && !is_safe_env_template(lower);
    is_env_name.then(|| RawFinding {
        severity: Severity::High,
        category: FindingCategory::CredentialFile,
        rule_id: "file.env".to_string(),
        rule_name: "환경변수 자격증명 파일 (.env)".to_string(),
        location: "파일명".to_string(),
        masked_match: name.to_string(),
        paired_id: None,
        remediation_hint:
            "사용 중인 API 키·DB 비밀번호를 폐기/재발급한 뒤 파일 내 민감값을 제거하세요."
                .to_string(),
        secret_fp: None,
    })
}

fn check_credential_config_filename(path: &Path, name: &str, lower: &str) -> Option<RawFinding> {
    let is_exact = EXACT_CRED_FILES.contains(&lower);
    let is_path_cand = PATH_CRED_CANDIDATES.contains(&lower);
    if !is_exact && !is_path_cand {
        return None;
    }
    let norm_path = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    if norm_path.contains("/extensions/") || norm_path.contains("/node_modules/") {
        return None;
    }
    let path_matched = PATH_CRED_SUFFIXES.iter().any(|s| norm_path.ends_with(s));
    if !is_exact && !path_matched {
        return None;
    }
    if norm_path.ends_with("/.claude/.credentials.json")
        || norm_path.ends_with("/.claude/credentials.json")
        || norm_path.ends_with("/opencode/auth.json")
    {
        return Some(RawFinding {
            severity: Severity::High,
            category: FindingCategory::CredentialFile,
            rule_id: AI_CLI_SESSION_RULE_ID.to_string(),
            rule_name: AI_CLI_SESSION_RULE_NAME.to_string(),
            location: "인증 파일명".to_string(),
            masked_match: name.to_string(),
            paired_id: None,
            remediation_hint: AI_CLI_SESSION_REMEDIATION.to_string(),
            secret_fp: None,
        });
    }
    Some(RawFinding {
        severity: Severity::High,
        category: FindingCategory::CredentialFile,
        rule_id: "file.credential_config".to_string(),
        rule_name: "CLI·클라우드·DB 자격증명 설정 파일".to_string(),
        location: "파일명".to_string(),
        masked_match: name.to_string(),
        paired_id: None,
        remediation_hint:
            "저장된 액세스 키/토큰/DB 비밀번호를 재발급하고 불필요한 평문 자격증명 파일을 정리하세요."
                .to_string(),
        secret_fp: None,
    })
}

fn check_private_key_filename(name: &str, lower: &str, ext: &str) -> Option<RawFinding> {
    if ext == "pub"
        || lower.contains("cacert")
        || lower.contains("ca-bundle")
        || lower.contains("root-ca")
    {
        return None;
    }
    let is_key = matches!(lower, "id_rsa" | "id_ed25519" | "id_ecdsa" | "id_dsa")
        || lower.starts_with("id_rsa_")
        || lower.starts_with("id_ed25519_")
        || matches!(
            ext,
            "pem" | "key" | "ppk" | "p12" | "pfx" | "jks" | "keystore"
        );
    is_key.then(|| RawFinding {
        severity: Severity::Critical,
        category: FindingCategory::PrivateKeyCert,
        rule_id: "file.private_key".to_string(),
        rule_name: "SSH 개인키 / 인증서 파일".to_string(),
        location: "파일명".to_string(),
        masked_match: name.to_string(),
        paired_id: None,
        remediation_hint:
            "서버/서비스에 등록된 기존 SSH 키·인증서를 폐기하고 신규 발급 후 교체하세요."
                .to_string(),
        secret_fp: None,
    })
}

fn check_remote_tool_filename(name: &str, lower: &str, ext: &str) -> Option<RawFinding> {
    let is_remote = matches!(ext, "xsh" | "xfp" | "rdg")
        || matches!(
            lower,
            "sitemanager.xml"
                | "recentservers.xml"
                | "credentials-config.json"
                | "mobaxterm.ini"
                | "winscp.ini"
                | "confcons.xml"
                | "portable_settings.txt"
        )
        || lower.ends_with(".postman_environment.json");
    is_remote.then(|| RawFinding {
        severity: Severity::Critical,
        category: FindingCategory::RemoteDbTool,
        rule_id: "file.remote_db_tool".to_string(),
        rule_name: "원격·DB·API 툴 저장 자격증명 파일".to_string(),
        location: "파일명".to_string(),
        masked_match: name.to_string(),
        paired_id: None,
        remediation_hint:
            "Xshell/FileZilla/DBeaver/RDP 등에 저장된 접속 비밀번호를 삭제하고 해당 서버·DB 계정을 즉시 변경하세요."
                .to_string(),
        secret_fp: None,
    })
}

fn check_password_doc_filename(
    path: &Path,
    name: &str,
    lower: &str,
    ext: &str,
) -> Option<RawFinding> {
    let is_doc_or_archive = ext.is_empty()
        || matches!(
            ext,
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
    if !is_doc_or_archive
        || !SUSPICIOUS_DOC_TOKENS.iter().any(|tok| lower.contains(tok))
        || is_excluded_doc_filename(lower)
    {
        return None;
    }
    let norm_path = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    let is_hidden_app_config_dir = norm_path.contains("/.config/")
        || norm_path.contains("/.local/")
        || norm_path.contains("/.cache/")
        || norm_path.contains("/appdata/")
        || norm_path.contains("/library/application support/");
    if is_hidden_app_config_dir {
        return None;
    }
    Some(RawFinding {
        severity: Severity::High,
        category: FindingCategory::PasswordDocument,
        rule_id: "file.password_filename".to_string(),
        rule_name: "비밀번호·계정 정보 의심 파일명".to_string(),
        location: "파일명".to_string(),
        masked_match: name.to_string(),
        paired_id: None,
        remediation_hint:
            "파일 내 기록된 비밀번호를 변경한 뒤 보안 공지에 따라 PC에서 영구 삭제하세요."
                .to_string(),
        secret_fp: None,
    })
}

const PII_DOC_FILENAME_TOKENS: &[&str] = &[
    "주민등록등본",
    "주민등록초본",
    "가족관계증명서",
    "원천징수영수증",
    "근로소득원천징수",
    "연말정산간소화",
    "급여명세서",
    "임직원명부",
    "사원명부",
    "직원명부",
    "비상연락망",
    "인사기록카드",
    "4대보험가입자명부",
    "건강보험자격득실",
    "신분증사본",
    "주민등록증사본",
    "주민등록증",
    "여권사본",
    "통장사본",
    "운전면허증사본",
    "운전면허증",
    "면허증사본",
    "외국인등록증",
    "건강보험증",
    "원천징수부",
    "연봉계약서",
    "근로계약서",
];

fn check_pii_doc_filename(
    path: &Path,
    name: &str,
    lower: &str,
    ext: &str,
) -> Option<RawFinding> {
    let allowed_ext = matches!(
        ext,
        "pdf"
            | "hwp"
            | "hwpx"
            | "docx"
            | "doc"
            | "xlsx"
            | "xls"
            | "csv"
            | "tsv"
            | "txt"
            | "rtf"
            | "jpg"
            | "jpeg"
            | "png"
            | "bmp"
            | "tif"
            | "tiff"
    );
    if !allowed_ext || is_excluded_doc_filename(lower) {
        return None;
    }
    if lower.contains("sample")
        || lower.contains("example")
        || lower.contains("template")
        || lower.contains("양식")
        || lower.contains("샘플")
        || lower.contains("예시")
    {
        return None;
    }
    let norm_path = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    if norm_path.contains("/.config/")
        || norm_path.contains("/.local/")
        || norm_path.contains("/.cache/")
        || norm_path.contains("/appdata/")
        || norm_path.contains("/library/application support/")
        || norm_path.contains("/node_modules/")
        || norm_path.contains("/target/")
        || norm_path.contains("/.git/")
    {
        return None;
    }
    let compact: String = name
        .chars()
        .filter(|c| !matches!(c, '_' | '-' | ' '))
        .collect();
    if !PII_DOC_FILENAME_TOKENS
        .iter()
        .any(|&tok| compact.contains(tok))
    {
        return None;
    }
    Some(RawFinding {
        severity: Severity::High,
        category: FindingCategory::PersonalInfo,
        rule_id: "pii.personal_doc_filename".to_string(),
        rule_name: "개인정보 포함 가능 서류·사본 파일".to_string(),
        location: "파일명 기준".to_string(),
        masked_match: format!("파일명: {name}"),
        paired_id: None,
        remediation_hint:
            "주민등록등본·원천징수·신분증 사본·인사명부 파일명으로 보입니다. 파일을 직접 열어 확인한 뒤 보관 목적이 끝났다면 삭제하거나 암호화하세요."
                .to_string(),
        secret_fp: None,
    })
}

pub(crate) fn is_safe_env_template(lower: &str) -> bool {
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

pub(crate) fn is_excluded_doc_filename(file_name_lower: &str) -> bool {
    let is_readme_doc = matches!(
        file_name_lower,
        "readme" | "readme.md" | "readme.txt" | "readme.rst" | "readme.adoc" | "readme.markdown"
    ) || ((file_name_lower.starts_with("readme.")
        || file_name_lower.starts_with("readme-"))
        && !SUSPICIOUS_DOC_TOKENS.iter().any(|t| file_name_lower.contains(t)));
    is_readme_doc
        || file_name_lower == "dockerfile"
        || file_name_lower.starts_with("dockerfile.")
        || file_name_lower.ends_with(".dockerfile")
        || file_name_lower == "containerfile"
        || file_name_lower.starts_with("containerfile.")
        || EXCLUDED_DOC_FILENAMES.contains(&file_name_lower)
}

pub(crate) fn is_allowed_extensionless_doc(path: &Path, ext: &str, file_name_lower: &str) -> bool {
    if !ext.is_empty() {
        return true;
    }
    if file_name_lower.is_empty()
        || (file_name_lower.is_ascii()
            && (file_name_lower.len() <= 2
                || (file_name_lower.len() >= 8
                    && file_name_lower.bytes().all(|b| b.is_ascii_hexdigit()))))
    {
        return false;
    }
    let norm = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    ![
        "/.cache/",
        "/cache/",
        "/caches/",
        "/code cache/",
        "/gpucache/",
        "/blob_storage/",
        "/indexeddb/",
        "/local storage/",
        "/session storage/",
        "/appdata/",
        "/.config/",
        "/.local/",
        "/node_modules/",
    ]
    .iter()
    .any(|seg| norm.contains(seg))
}

pub(crate) fn is_tabular_document_ext(ext: &str, section_label: Option<&str>) -> bool {
    if section_label.is_some() {
        return true;
    }
    ext.is_empty() || matches!(ext, "txt" | "csv" | "tsv" | "md")
}

pub(crate) fn is_document_or_memo_ext(ext: &str, section_label: Option<&str>) -> bool {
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

pub(crate) fn is_personal_memo_app_section(section_label: Option<&str>) -> bool {
    section_label.is_some_and(|s| {
        s == "메모장 임시탭"
            || s.starts_with("Sticky Notes")
            || s.starts_with("SQLite 메모")
            || s.starts_with("OneNote")
            || s == "IDE 미저장 백업"
    })
}

pub(crate) fn is_explicit_pair_document_ext(ext: &str, section_label: Option<&str>) -> bool {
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

pub(crate) fn is_memo_candidate_ext(ext: &str) -> bool {
    ext.is_empty() || matches!(ext, "txt" | "md" | "csv" | "tsv" | "log" | "ini")
}

pub(crate) fn is_standalone_memo_ext(ext: &str) -> bool {
    ext.is_empty() || matches!(ext, "txt" | "md")
}

const MEMO_PREFIX_NAMES: &[&str] = &[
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
];

fn is_manual_review_excluded_path(path: &Path) -> bool {
    let path_lower = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    [
        ".egg-info/",
        ".dist-info/",
        "/skills/",
        "/instructions/",
        "/locales/",
        "/locale/",
    ]
    .iter()
    .any(|seg| path_lower.contains(seg))
}

fn collect_manual_memo_signals(
    non_empty_lines: &[&str],
    modified_epoch: Option<u64>,
) -> Vec<&'static str> {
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
    signals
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
    let ext = path_ext_lower(path);
    if !matches!(ext.as_str(), "txt" | "md") || is_manual_review_excluded_path(path) {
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
    let non_empty_lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if non_empty_lines.is_empty() {
        return None;
    }
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let untitled_or_memo_name = MEMO_PREFIX_NAMES.iter().any(|p| stem.starts_with(p));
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
    if !((untitled_or_memo_name && size_bytes <= 4_096 && non_empty_lines.len() <= 60)
        || small_desktop_txt)
    {
        return None;
    }
    let signals = collect_manual_memo_signals(&non_empty_lines, modified_epoch);
    let signal_desc = if signals.is_empty() {
        String::new()
    } else {
        format!(" · 신호: [{}]", signals.join(" · "))
    };
    Some(RawFinding {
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
        remediation_hint:
            "비밀번호 키워드 없이 작성된 메모 파일입니다. 파일을 열어 실제 비밀번호가 적혀 있다면 교체 후 삭제하세요."
                .to_string(),
        secret_fp: None,
    })
}

pub(crate) fn is_source_code_ext(ext: &str) -> bool {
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

pub(crate) fn is_hash_comment_config_ext(ext: &str) -> bool {
    matches!(ext, "template" | "sample" | "dist" | "example")
}

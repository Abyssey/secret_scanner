use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn rank(self) -> u8 {
        match self {
            Severity::Critical => 4,
            Severity::High => 3,
            Severity::Medium => 2,
            Severity::Info => 1,
        }
    }

    pub fn label_ko(self) -> &'static str {
        match self {
            Severity::Critical => "긴급",
            Severity::High => "주의",
            Severity::Medium => "점검 권장",
            Severity::Info => "수동 확인",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingCategory {
    SecretPattern,
    CredentialFile,
    RemoteDbTool,
    PrivateKeyCert,
    EncryptedFile,
    PasswordDocument,
    PersonalInfo,
    ShellHistory,
    ManualReviewMemo,
}

impl FindingCategory {
    pub fn label_ko(self) -> &'static str {
        match self {
            FindingCategory::SecretPattern => "API·인증키·접속문",
            FindingCategory::CredentialFile => "환경·자격증명 파일",
            FindingCategory::RemoteDbTool => "원격·DB 툴 설정",
            FindingCategory::PrivateKeyCert => "개인키·인증서",
            FindingCategory::EncryptedFile => "암호화 파일",
            FindingCategory::PasswordDocument => "비밀번호 문서",
            FindingCategory::PersonalInfo => "개인정보·명부",
            FindingCategory::ShellHistory => "셸 명령 기록",
            FindingCategory::ManualReviewMemo => "수동 확인 메모",
        }
    }
}

#[derive(Debug, Clone)]
pub struct RawFinding {
    pub severity: Severity,
    pub category: FindingCategory,
    pub rule_id: String,
    pub rule_name: String,
    pub location: String,
    pub masked_match: String,
    pub paired_id: Option<String>,
    pub remediation_hint: String,
    pub secret_fp: Option<u64>,
}

impl Drop for RawFinding {
    fn drop(&mut self) {
        self.masked_match.zeroize();
        if let Some(ref mut id) = self.paired_id {
            id.zeroize();
        }
        self.secret_fp = None;
    }
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

impl RawFinding {
    pub fn into_finding(
        mut self,
        id: String,
        path: String,
        file_name: String,
        size_bytes: u64,
        modified_epoch: Option<u64>,
    ) -> Finding {
        Finding {
            id,
            path,
            file_name,
            size_bytes,
            modified_epoch,
            severity: self.severity,
            category: self.category,
            rule_id: std::mem::take(&mut self.rule_id),
            rule_name: std::mem::take(&mut self.rule_name),
            location: std::mem::take(&mut self.location),
            masked_match: std::mem::take(&mut self.masked_match),
            paired_id: self.paired_id.take(),
            remediation_hint: std::mem::take(&mut self.remediation_hint),
            removed: false,
            reuse_group: None,
            reuse_file_count: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub path: String,
    pub file_name: String,
    pub size_bytes: u64,
    pub modified_epoch: Option<u64>,
    pub severity: Severity,
    pub category: FindingCategory,
    pub rule_id: String,
    pub rule_name: String,
    pub location: String,
    pub masked_match: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paired_id: Option<String>,
    pub remediation_hint: String,
    pub removed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reuse_group: Option<String>,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub reuse_file_count: usize,
}

impl Drop for Finding {
    fn drop(&mut self) {
        self.masked_match.zeroize();
        if let Some(ref mut id) = self.paired_id {
            id.zeroize();
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanPreset {
    FullAudit,
    WslEnvironment,
    QuickAttackerTargets,
    FullHome,
    CustomPaths,
    WslWindowsUsers,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanRequest {
    pub preset: ScanPreset,
    #[serde(default)]
    pub custom_paths: Vec<String>,
    #[serde(default = "default_true")]
    pub include_encrypted: bool,
    #[serde(default = "default_true")]
    pub include_pii: bool,
    #[serde(default)]
    pub custom_keywords: Vec<String>,
    #[serde(default)]
    pub include_test_files: bool,
    #[serde(default)]
    pub include_wide_memo: bool,
}

impl Drop for ScanRequest {
    fn drop(&mut self) {
        for kw in &mut self.custom_keywords {
            kw.zeroize();
        }
        for p in &mut self.custom_paths {
            p.zeroize();
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanStatus {
    Idle,
    Running,
    Completed,
    Cancelled,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PresetPreview {
    pub preset: ScanPreset,
    pub resolved_count: usize,
    pub sample_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafetyProofInfo {
    pub binary_path: String,
    pub binary_sha256: String,
    pub binary_size_bytes: u64,
    pub pid: u32,
    pub bound_address: String,
    pub outbound_network_compiled: bool,
    pub file_delete_write_compiled: bool,
    pub os_vault_access_compiled: bool,
    pub memory_zeroization: bool,
    pub direct_dependency_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSnapshot {
    pub status: ScanStatus,
    pub scanned_files: usize,
    pub skipped_files: usize,
    pub elapsed_ms: u64,
    pub current_path: String,
    pub target_roots: Vec<String>,
    pub findings: Vec<Finding>,
    pub error_message: Option<String>,
    pub read_only_mode: bool,
    pub offline_only: bool,
}

impl ScanSnapshot {
    pub fn idle() -> Self {
        Self {
            status: ScanStatus::Idle,
            scanned_files: 0,
            skipped_files: 0,
            elapsed_ms: 0,
            current_path: String::new(),
            target_roots: Vec::new(),
            findings: Vec::new(),
            error_message: None,
            read_only_mode: true,
            offline_only: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppInfo {
    pub app_name: String,
    pub version: String,
    pub os: String,
    pub arch: String,
    pub is_wsl: bool,
    pub read_only_mode: bool,
    pub offline_only: bool,
    pub default_custom_hint: String,
    pub preset_previews: Vec<PresetPreview>,
    pub safety_proof: SafetyProofInfo,
}

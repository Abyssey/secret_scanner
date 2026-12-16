export type Severity = "info" | "medium" | "high" | "critical";

export type FindingCategory =
  | "secret_pattern"
  | "credential_file"
  | "remote_db_tool"
  | "private_key_cert"
  | "encrypted_file"
  | "password_document"
  | "personal_info"
  | "shell_history"
  | "manual_review_memo";

export type ScanPreset =
  | "full_audit"
  | "wsl_environment"
  | "custom_paths";

export type ScanStatus = "idle" | "running" | "completed" | "cancelled" | "error";

export interface Finding {
  id: string;
  path: string;
  file_name: string;
  size_bytes: number;
  modified_epoch: number | null;
  severity: Severity;
  category: FindingCategory;
  rule_id: string;
  rule_name: string;
  location: string;
  masked_match: string;
  paired_id?: string | null;
  remediation_hint: string;
  removed: boolean;
  reuse_group?: string | null;
  reuse_file_count?: number;
}

export interface PresetPreview {
  preset: ScanPreset;
  resolved_count: number;
  sample_paths: string[];
}

export interface SafetyProofInfo {
  binary_path: string;
  binary_sha256: string;
  binary_size_bytes: number;
  pid: number;
  bound_address: string;
  outbound_network_compiled: boolean;
  file_delete_write_compiled: boolean;
  os_vault_access_compiled: boolean;
  memory_zeroization: boolean;
  direct_dependency_count: number;
}

export interface ScanSnapshot {
  status: ScanStatus;
  scanned_files: number;
  skipped_files: number;
  elapsed_ms: number;
  current_path: string;
  target_roots: string[];
  findings: Finding[];
  error_message: string | null;
  read_only_mode: boolean;
  offline_only: boolean;
}

export interface AppInfo {
  app_name: string;
  version: string;
  os: string;
  arch: string;
  is_wsl: boolean;
  read_only_mode: boolean;
  offline_only: boolean;
  default_custom_hint: string;
  preset_previews: PresetPreview[];
  safety_proof: SafetyProofInfo;
}

export interface ScanStartPayload {
  preset: ScanPreset;
  custom_paths: string[];
  include_encrypted: boolean;
  include_pii: boolean;
  custom_keywords: string[];
  include_test_files: boolean;
  include_wide_memo: boolean;
}

export interface FileGroup {
  path: string;
  fileName: string;
  displayTitle: string;
  sizeBytes: number;
  modifiedEpoch: number | null;
  removed: boolean;
  maxSeverity: Severity;
  firstId: string;
  hasPairedId: boolean;
  pairedIds: string[];
  hasPersonalInfo: boolean;
  isEncryptedOnly: boolean;
  items: Finding[];
}

export interface SeveritySection {
  severity: Severity;
  label: string;
  hint: string;
  groups: FileGroup[];
}

export type ResultsTab =
  | "unresolved"
  | "documents"
  | "pii"
  | "configs"
  | "encrypted";

export type SeverityFilter = "all" | "critical" | "warning";

export type FileIconKind =
  | "sticky_note"
  | "document"
  | "table"
  | "archive"
  | "log"
  | "code"
  | "key"
  | "lock";

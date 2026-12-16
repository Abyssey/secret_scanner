use std::path::Path;

use crate::model::FindingCategory;

const AI_CACHE_ROOT_SEGMENTS: &[&str] = &[
    "/.codex/",
    "/.gemini/",
    "/.claude/",
    "/.cursor/",
    "/.windsurf/",
];

const DOC_MEMO_EXTS: &[&str] = &[
    "txt", "md", "xlsx", "xls", "docx", "doc", "pptx", "ppt", "hwp", "hwpx", "pdf", "csv", "tsv",
    "rtf", "odt", "ods", "eml", "msg", "one", "snt",
];

const MEMO_PATH_MARKERS: &[&str] = &[
    "/microsoft.microsoftstickynotes_",
    "/microsoft.office.onenote_",
    "/microsoft/onenote/",
    "/microsoft/stickynotes/",
    "/microsoft/sticky notes/",
    "/notes.sdk",
    "/backups/",
];

const CONFIG_FILENAMES: &[&str] = &[
    "mcp.json",
    ".mcp.json",
    "rclone.conf",
    "hosts.yml",
    "credentials.tfrc.json",
];

const CONFIG_EXTS: &[&str] = &[
    "zip", "7z", "rar", "kdbx", "pem", "key", "ppk", "p12", "pfx", "xsh", "xfp", "rdg", "ovpn",
    "tfvars", "yaml", "yml", "ini", "conf",
];

/// 6-tier priority for result triage ordering:
/// - `5`: Paired ID + Password inside user documents, memos, spreadsheets, or Sticky Notes
/// - `4`: Paired ID + Password inside `.env`, config files, or database URIs
/// - `3`: Unpaired user documents, memos, spreadsheets, PDFs, HWP, Sticky Notes, OneNote, encrypted archives
/// - `2`: Standard config credential stores, `.env` files, archives, remote tools, SSH keys
/// - `1`: Unified AI CLI local login session tokens (`secret.ai_cli_session_token`)
/// - `0`: Source code, HTML dumps, and hidden AI CLI local caches
pub(crate) fn finding_priority_tier(
    path: &Path,
    category: FindingCategory,
    rule_id: &str,
    has_paired_id: bool,
) -> u8 {
    let is_paired = has_paired_id
        || matches!(
            rule_id,
            "doc.explicit_id_pw_pair"
                | "doc.tabular_password_header"
                | "memo.delimited_id_password"
        );
    let doc_tier = document_priority_tier(path, category);
    if is_paired {
        return if doc_tier == 2 { 5 } else { 4 };
    }
    if rule_id == "secret.ai_cli_session_token" {
        return 1;
    }

    match doc_tier {
        2 => 3,
        1 => 2,
        _ => 0,
    }
}

/// Priority tier for result triage ordering:
/// - `2`: User documents, memos, spreadsheets, PDFs, HWP, and password-protected files
/// - `1`: Config credential stores, `.env` files, archives, remote tools, SSH keys
/// - `0`: Source code, HTML dumps, and hidden AI CLI local caches
fn norm_path_byte_eq(a: u8, pat_lower: u8) -> bool {
    let norm = if a == b'\\' { b'/' } else { a.to_ascii_lowercase() };
    norm == pat_lower
}

fn path_contains_norm_ascii(path_bytes: &[u8], needle_lower: &str) -> bool {
    let needle = needle_lower.as_bytes();
    if needle.is_empty() || path_bytes.len() < needle.len() {
        return false;
    }
    let first = needle[0];
    let limit = path_bytes.len() - needle.len() + 1;
    let mut i = 0usize;
    while i < limit {
        if norm_path_byte_eq(path_bytes[i], first)
            && path_bytes[i + 1..i + needle.len()]
                .iter()
                .zip(needle[1..].iter())
                .all(|(&hb, &nb)| norm_path_byte_eq(hb, nb))
        {
            return true;
        }
        i += 1;
    }
    false
}

fn is_env_filename(name: &str) -> bool {
    let b = name.as_bytes();
    b.eq_ignore_ascii_case(b".env")
        || b.eq_ignore_ascii_case(b".envrc")
        || (b.len() >= 5 && b[..4].eq_ignore_ascii_case(b".env") && matches!(b[4], b'.' | b'_' | b'-'))
}

pub(crate) fn document_priority_tier(path: &Path, category: FindingCategory) -> u8 {
    if matches!(
        category,
        FindingCategory::PasswordDocument
            | FindingCategory::PersonalInfo
            | FindingCategory::EncryptedFile
            | FindingCategory::ManualReviewMemo
    ) {
        return 2;
    }

    let ext = path.extension().and_then(|e| e.to_str());
    if ext.is_some_and(|e| DOC_MEMO_EXTS.iter().any(|cand| e.eq_ignore_ascii_case(cand))) {
        return 2;
    }

    let path_bytes = path.as_os_str().as_encoded_bytes();
    if MEMO_PATH_MARKERS
        .iter()
        .any(|marker| path_contains_norm_ascii(path_bytes, marker))
    {
        return 2;
    }

    if AI_CACHE_ROOT_SEGMENTS
        .iter()
        .any(|seg| path_contains_norm_ascii(path_bytes, seg))
    {
        return 0;
    }

    let file_name = path.file_name().and_then(|n| n.to_str());
    let is_env_name = file_name.is_some_and(is_env_filename)
        || ext.is_some_and(|e| e.eq_ignore_ascii_case("env"));

    if matches!(
        category,
        FindingCategory::RemoteDbTool | FindingCategory::PrivateKeyCert
    ) || is_env_name
        || file_name.is_some_and(|n| CONFIG_FILENAMES.iter().any(|c| n.eq_ignore_ascii_case(c)))
        || ext.is_some_and(|e| CONFIG_EXTS.iter().any(|c| e.eq_ignore_ascii_case(c)))
    {
        return 1;
    }

    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn triage_priority_ranks_paired_docs_above_configs_and_ai_caches() {
        assert_eq!(
            document_priority_tier(
                Path::new("/home/user/Desktop/새 텍스트 문서.txt"),
                FindingCategory::PasswordDocument
            ),
            2
        );
        assert_eq!(
            document_priority_tier(
                Path::new("/repo/.env.local"),
                FindingCategory::CredentialFile
            ),
            1
        );
        assert_eq!(
            document_priority_tier(
                Path::new("/home/user/.codex/auth.json"),
                FindingCategory::CredentialFile
            ),
            0
        );
        assert_eq!(
            document_priority_tier(
                Path::new("/repo/src/components/Button.tsx"),
                FindingCategory::SecretPattern
            ),
            0
        );

        assert_eq!(
            finding_priority_tier(
                Path::new("/home/user/Desktop/memo.txt"),
                FindingCategory::PasswordDocument,
                "doc.explicit_id_pw_pair",
                true
            ),
            5
        );
        assert_eq!(
            finding_priority_tier(
                Path::new("/repo/.env"),
                FindingCategory::CredentialFile,
                "secret.db_connection_uri",
                true
            ),
            4
        );
        assert_eq!(
            finding_priority_tier(
                Path::new("/home/user/Desktop/memo.txt"),
                FindingCategory::PasswordDocument,
                "secret.generic_ko_password",
                false
            ),
            3
        );
        assert_eq!(
            finding_priority_tier(
                Path::new("/home/user/Downloads/인사기록카드.pdf"),
                FindingCategory::PersonalInfo,
                "pii.resident_reg_no",
                false
            ),
            3
        );
        assert_eq!(
            finding_priority_tier(
                Path::new("/repo/.env.local"),
                FindingCategory::CredentialFile,
                "file.env",
                false
            ),
            2
        );
        assert_eq!(
            finding_priority_tier(
                Path::new("/home/user/.claude/.credentials.json"),
                FindingCategory::CredentialFile,
                "secret.ai_cli_session_token",
                false
            ),
            1
        );
        assert_eq!(
            finding_priority_tier(
                Path::new("/repo/src/components/Button.tsx"),
                FindingCategory::SecretPattern,
                "secret.generic_en_secret",
                false
            ),
            0
        );
    }
}

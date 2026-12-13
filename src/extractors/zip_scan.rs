use std::io::{Cursor, Read, Seek};
use std::path::Path;

use zeroize::Zeroizing;
use zip::ZipArchive;

use crate::extractors::{encrypted, hwp, ole_strings, ooxml, pdf, text};
use crate::model::{FindingCategory, RawFinding};
use crate::rules::RuleEngine;

const MAX_ZIP_INSPECT_ENTRIES: usize = 128;
const MAX_SINGLE_ENTRY_BYTES: u64 = 2 * 1024 * 1024;
const MAX_CUMULATIVE_ZIP_BYTES: usize = 4 * 1024 * 1024;

/// Inspects unencrypted `.zip` archives purely in memory (zero temporary files written to disk)
/// with strict Zip-Bomb extraction budgets.
pub fn scan_zip_in_memory(
    bytes: &[u8],
    rules: &RuleEngine,
    include_encrypted: bool,
    custom_keywords: &[String],
    include_wide_memo: bool,
) -> Vec<RawFinding> {
    scan_zip_reader(
        Cursor::new(bytes),
        rules,
        include_encrypted,
        custom_keywords,
        include_wide_memo,
    )
}

pub fn scan_zip_reader<R: Read + Seek>(
    reader: R,
    rules: &RuleEngine,
    include_encrypted: bool,
    custom_keywords: &[String],
    include_wide_memo: bool,
) -> Vec<RawFinding> {
    let Ok(mut archive) = ZipArchive::new(reader) else {
        return Vec::new();
    };
    scan_zip_archive(
        &mut archive,
        rules,
        include_encrypted,
        custom_keywords,
        include_wide_memo,
    )
}

pub fn scan_zip_archive<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    rules: &RuleEngine,
    include_encrypted: bool,
    custom_keywords: &[String],
    include_wide_memo: bool,
) -> Vec<RawFinding> {

    let mut findings = Vec::new();
    let mut cumulative_bytes: usize = 0;
    let limit = archive.len().min(MAX_ZIP_INSPECT_ENTRIES);

    for idx in 0..limit {
        if findings.len() >= 64 || cumulative_bytes >= MAX_CUMULATIVE_ZIP_BYTES {
            break;
        }

        let (entry_name, is_dir, is_enc, uncomp_size) = {
            let Ok(raw) = archive.by_index_raw(idx) else {
                continue;
            };
            let Ok(name_cow) = raw.name() else {
                continue;
            };
            (
                name_cow.into_owned(),
                raw.is_dir(),
                raw.encrypted(),
                raw.size(),
            )
        };

        if is_dir || is_enc {
            continue;
        }

        let inner_path = Path::new(&entry_name);

        if let Some(mut name_hit) = rules.scan_filename(inner_path) {
            name_hit.location = format!("ZIP 내부: {entry_name}");
            findings.push(name_hit);
        }

        if uncomp_size == 0 || uncomp_size > MAX_SINGLE_ENTRY_BYTES {
            continue;
        }

        let inner_ext = inner_path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .unwrap_or_default();

        if !should_inspect_zip_entry(inner_path, &inner_ext) {
            continue;
        }

        let Ok(entry) = archive.by_index(idx) else {
            continue;
        };

        let remaining_budget = (MAX_CUMULATIVE_ZIP_BYTES - cumulative_bytes) as u64;
        let read_cap = MAX_SINGLE_ENTRY_BYTES.min(remaining_budget);
        let mut entry_bytes = Zeroizing::new(Vec::new());
        if entry.take(read_cap).read_to_end(&mut entry_bytes).is_err() {
            continue;
        }
        cumulative_bytes += entry_bytes.len();

        if let Some(enc_hit) = encrypted::detect_encrypted(inner_path, &entry_bytes) {
            if include_encrypted {
                findings.push(RawFinding {
                    severity: enc_hit.severity,
                    category: FindingCategory::EncryptedFile,
                    rule_id: enc_hit.rule_id.to_string(),
                    rule_name: enc_hit.rule_name.to_string(),
                    location: format!("ZIP 내부 암호화 파일: {entry_name}"),
                    masked_match: enc_hit.detail,
                    remediation_hint: "긴급 공지에 따라 압축 내부의 암호화된 파일 비밀번호를 교체하고 정리하세요.".to_string(),
                });
            }
            continue;
        }

        let prefix = format!("ZIP({entry_name})");

        if matches!(inner_ext.as_str(), "xlsx" | "docx" | "pptx" | "hwpx") {
            for (sec_label, sec_text) in ooxml::extract_ooxml_sections(&entry_bytes, &inner_ext) {
                let sec_zero = Zeroizing::new(sec_text);
                let combined_label = format!("{prefix} · {sec_label}");
                let mut hits = rules.scan_text(
                    inner_path,
                    Some(&combined_label),
                    &sec_zero,
                    entry_bytes.len() as u64,
                    false,
                    custom_keywords,
                );
                findings.append(&mut hits);
            }
        } else if inner_ext == "hwp" {
            for (sec_label, sec_text) in hwp::extract_hwp_sections(&entry_bytes) {
                let sec_zero = Zeroizing::new(sec_text);
                let combined_label = format!("{prefix} · {sec_label}");
                let mut hits = rules.scan_text(
                    inner_path,
                    Some(&combined_label),
                    &sec_zero,
                    entry_bytes.len() as u64,
                    false,
                    custom_keywords,
                );
                findings.append(&mut hits);
            }
        } else if matches!(inner_ext.as_str(), "xls" | "doc" | "ppt") {
            for (sec_label, sec_text) in ole_strings::extract_ole_office_sections(&entry_bytes) {
                let sec_zero = Zeroizing::new(sec_text);
                let combined_label = format!("{prefix} · {sec_label}");
                let mut hits = rules.scan_text(
                    inner_path,
                    Some(&combined_label),
                    &sec_zero,
                    entry_bytes.len() as u64,
                    false,
                    custom_keywords,
                );
                findings.append(&mut hits);
            }
        } else if inner_ext == "pdf" {
            for (sec_label, sec_text) in pdf::extract_pdf_sections(&entry_bytes) {
                let sec_zero = Zeroizing::new(sec_text);
                let combined_label = format!("{prefix} · {sec_label}");
                let mut hits = rules.scan_text(
                    inner_path,
                    Some(&combined_label),
                    &sec_zero,
                    entry_bytes.len() as u64,
                    false,
                    custom_keywords,
                );
                findings.append(&mut hits);
            }
        } else if !matches!(
            inner_ext.as_str(),
            "kdbx" | "gpg" | "pgp" | "age" | "p12" | "pfx" | "jks" | "keystore"
        ) && let Some(decoded) = text::decode_text_bytes(&entry_bytes)
        {
            let mut hits = rules.scan_text(
                inner_path,
                Some(&prefix),
                &decoded,
                entry_bytes.len() as u64,
                include_wide_memo,
                custom_keywords,
            );
            findings.append(&mut hits);
        }
    }

    findings
}

fn should_inspect_zip_entry(path: &Path, ext: &str) -> bool {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| n.to_ascii_lowercase())
        .unwrap_or_default();

    if name == ".env"
        || name == ".envrc"
        || name.starts_with(".env.")
        || name.starts_with(".env_")
        || name.starts_with(".env-")
        || matches!(
            name.as_str(),
            "id_rsa"
                | "id_ed25519"
                | "id_ecdsa"
                | ".npmrc"
                | ".pypirc"
                | ".netrc"
                | "_netrc"
                | ".pgpass"
                | ".git-credentials"
                | "kubeconfig"
                | "credentials"
                | "config"
        )
    {
        return true;
    }

    matches!(
        ext,
        "txt"
            | "md"
            | "csv"
            | "tsv"
            | "json"
            | "yaml"
            | "yml"
            | "toml"
            | "ini"
            | "conf"
            | "cfg"
            | "properties"
            | "xml"
            | "env"
            | "pem"
            | "key"
            | "ppk"
            | "xsh"
            | "xfp"
            | "sh"
            | "ps1"
            | "bat"
            | "sql"
            | "xlsx"
            | "docx"
            | "pptx"
            | "hwpx"
            | "hwp"
            | "xls"
            | "doc"
            | "ppt"
            | "pdf"
            | "kdbx"
            | "gpg"
            | "pgp"
            | "age"
    )
}

use std::io::{Cursor, Read};
use std::path::Path;

use zeroize::Zeroizing;
use zip::ZipArchive;

use crate::extractors::{ooxml, pdf, text};
use crate::model::RawFinding;
use crate::rules::RuleEngine;

const MAX_ZIP_INSPECT_ENTRIES: usize = 128;
const MAX_SINGLE_ENTRY_BYTES: u64 = 2 * 1024 * 1024;
const MAX_CUMULATIVE_ZIP_BYTES: usize = 4 * 1024 * 1024;

/// Inspects unencrypted `.zip` archives purely in memory (zero temporary files written to disk)
/// with strict Zip-Bomb extraction budgets.
pub fn scan_zip_in_memory(
    bytes: &[u8],
    rules: &RuleEngine,
    custom_keywords: &[String],
) -> Vec<RawFinding> {
    let Ok(mut archive) = ZipArchive::new(Cursor::new(bytes)) else {
        return Vec::new();
    };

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
        } else if let Some(decoded) = text::decode_text_bytes(&entry_bytes) {
            let decoded_zero = Zeroizing::new(decoded);
            let mut hits = rules.scan_text(
                inner_path,
                Some(&prefix),
                &decoded_zero,
                entry_bytes.len() as u64,
                true,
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
        || name.starts_with(".env.")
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
            | "pdf"
    )
}

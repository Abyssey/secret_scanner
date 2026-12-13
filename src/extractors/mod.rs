pub mod encrypted;
pub mod hwp;
pub mod ole_strings;
pub mod ooxml;
pub mod pdf;
pub mod text;
pub mod zip_scan;

use std::collections::HashSet;
use std::fs::{File, Metadata};
use std::io::Read;
use std::path::Path;

use zeroize::Zeroizing;

use crate::model::{FindingCategory, RawFinding};
use crate::rules::{RuleEngine, check_manual_review_memo};
use crate::targets::{is_cloud_placeholder_file, is_test_source_file};

pub const MAX_TEXT_FILE_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_CONTAINER_FILE_BYTES: u64 = 25 * 1024 * 1024;

pub fn extract_and_scan_file(
    path: &Path,
    meta: &Metadata,
    modified_epoch: Option<u64>,
    rules: &RuleEngine,
    include_encrypted: bool,
    custom_keywords: &[String],
    include_test_files: bool,
) -> Vec<RawFinding> {
    if !include_test_files && is_test_source_file(path) {
        return Vec::new();
    }
    let mut results: Vec<RawFinding> = Vec::new();
    let size_bytes = meta.len();

    // Stage 1: Filename/path rules
    if let Some(name_finding) = rules.scan_filename(path) {
        results.push(name_finding);
    }

    // Never open dehydrated OneDrive cloud-only files so Windows does not trigger cloud downloads
    if size_bytes == 0
        || size_bytes > MAX_CONTAINER_FILE_BYTES
        || is_cloud_placeholder_file(meta)
        || is_lockfile_or_generated_artifact(path)
    {
        return results;
    }

    let Ok(mut file) = File::open(path) else {
        return results;
    };

    let mut header = Zeroizing::new([0u8; 4096]);
    let Ok(hdr_len) = file.read(&mut *header) else {
        return results;
    };
    let header_slice = &header[..hdr_len];

    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();

    let is_container = encrypted::needs_container_inspection(path, header_slice);

    if !is_container && size_bytes > MAX_TEXT_FILE_BYTES {
        return results;
    }

    let limit = if is_container {
        MAX_CONTAINER_FILE_BYTES
    } else {
        MAX_TEXT_FILE_BYTES
    };
    let mut bytes = Zeroizing::new(header_slice.to_vec());
    if size_bytes as usize > hdr_len {
        let rem = limit.saturating_sub(hdr_len as u64);
        if file.take(rem).read_to_end(&mut bytes).is_err() {
            return results;
        }
    }

    // Encrypted file check (Notice Mandatory Action #2)
    if let Some(enc_hit) = encrypted::detect_encrypted(path, &bytes) {
        if include_encrypted {
            results.push(RawFinding {
                severity: enc_hit.severity,
                category: FindingCategory::EncryptedFile,
                rule_id: enc_hit.rule_id,
                rule_name: enc_hit.rule_name,
                location: "파일 헤더(암호화됨)".to_string(),
                masked_match: enc_hit.detail,
                remediation_hint: "긴급 공지에 따라 암호화된 파일 내부의 비밀번호를 교체하고 해당 파일도 PC에서 삭제하세요.".to_string(),
            });
        }
        return deduplicate_findings(results);
    }

    // Dispatch content extraction based on container/file type (all buffers zeroized on drop)
    if matches!(ext.as_str(), "xlsx" | "docx" | "pptx" | "hwpx") {
        let sections = ooxml::extract_ooxml_sections(&bytes, &ext);
        for (label, section_text) in sections {
            let sec_zero = Zeroizing::new(section_text);
            let mut hits = rules.scan_text(
                path,
                Some(&label),
                &sec_zero,
                size_bytes,
                false,
                custom_keywords,
            );
            results.append(&mut hits);
        }
    } else if ext == "hwp" {
        let sections = hwp::extract_hwp_sections(&bytes);
        for (label, section_text) in sections {
            let sec_zero = Zeroizing::new(section_text);
            let mut hits = rules.scan_text(
                path,
                Some(&label),
                &sec_zero,
                size_bytes,
                false,
                custom_keywords,
            );
            results.append(&mut hits);
        }
    } else if matches!(ext.as_str(), "xls" | "doc" | "ppt") {
        let sections = ole_strings::extract_ole_office_sections(&bytes);
        for (label, section_text) in sections {
            let sec_zero = Zeroizing::new(section_text);
            let mut hits = rules.scan_text(
                path,
                Some(&label),
                &sec_zero,
                size_bytes,
                false,
                custom_keywords,
            );
            results.append(&mut hits);
        }
    } else if ext == "pdf" {
        let sections = pdf::extract_pdf_sections(&bytes);
        for (label, section_text) in sections {
            let sec_zero = Zeroizing::new(section_text);
            let mut hits = rules.scan_text(
                path,
                Some(&label),
                &sec_zero,
                size_bytes,
                false,
                custom_keywords,
            );
            results.append(&mut hits);
        }
    } else if ext == "zip" {
        let mut hits = zip_scan::scan_zip_in_memory(&bytes, rules, custom_keywords);
        results.append(&mut hits);
    } else if !is_binary_archive_ext(&ext)
        && let Some(decoded) = text::decode_text_bytes(&bytes)
    {
        let decoded_zero = Zeroizing::new(decoded);
        let scan_body: &str = if ext == "rs" && !include_test_files {
            strip_rust_cfg_test_block(&decoded_zero)
        } else {
            &decoded_zero
        };
        let mut hits = rules.scan_text(
            path,
            None,
            scan_body,
            size_bytes,
            true,
            custom_keywords,
        );
        let has_actionable = !results.is_empty() || !hits.is_empty();
        results.append(&mut hits);

        // Layer E: Unlabeled small text memo manual-review bucket (metadata-only!)
        if let Some(memo_hit) = check_manual_review_memo(
            path,
            size_bytes,
            modified_epoch,
            scan_body,
            has_actionable,
        ) {
            results.push(memo_hit);
        }
    }

    deduplicate_findings(results)
}

fn strip_rust_cfg_test_block(text: &str) -> &str {
    let mut offset = 0usize;
    for line in text.split_inclusive('\n') {
        if line.trim() == "#[cfg(test)]" {
            return &text[..offset];
        }
        offset += line.len();
    }
    text
}

fn is_lockfile_or_generated_artifact(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "package-lock.json"
            | "yarn.lock"
            | "pnpm-lock.yaml"
            | "bun.lock"
            | "bun.lockb"
            | "cargo.lock"
            | "poetry.lock"
            | "uv.lock"
            | "composer.lock"
            | "gemfile.lock"
            | "pipfile.lock"
            | "flake.lock"
            | "go.sum"
    ) || lower.ends_with(".min.js")
        || lower.ends_with(".min.css")
        || lower.ends_with(".js.map")
        || lower.ends_with(".css.map")
}

fn is_binary_archive_ext(ext: &str) -> bool {
    matches!(
        ext,
        "7z"
            | "rar"
            | "tar"
            | "gz"
            | "tgz"
            | "xz"
            | "bz2"
            | "exe"
            | "dll"
            | "so"
            | "dylib"
            | "bin"
            | "png"
            | "jpg"
            | "jpeg"
            | "gif"
            | "webp"
            | "ico"
            | "mp4"
            | "mp3"
            | "wav"
            | "woff"
            | "woff2"
            | "ttf"
            | "otf"
            | "sqlite"
            | "db"
            | "kdbx"
            | "gpg"
            | "pgp"
            | "age"
    )
}

fn deduplicate_findings(items: Vec<RawFinding>) -> Vec<RawFinding> {
    let mut seen: HashSet<(&'static str, String, String)> = HashSet::new();
    let mut deduped = Vec::with_capacity(items.len());
    for item in items {
        let key = (
            item.rule_id,
            item.location.clone(),
            item.masked_match.clone(),
        );
        if seen.insert(key) {
            deduped.push(item);
        }
    }
    deduped
}

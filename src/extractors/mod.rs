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

pub fn file_ext_lower(path: &Path) -> String {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default()
}

#[allow(clippy::too_many_arguments)]
pub fn extract_and_scan_file(
    path: &Path,
    meta: &Metadata,
    modified_epoch: Option<u64>,
    rules: &RuleEngine,
    include_encrypted: bool,
    custom_keywords: &[String],
    include_test_files: bool,
    include_wide_memo: bool,
) -> Vec<RawFinding> {
    if !include_test_files && is_test_source_file(path) {
        return Vec::new();
    }
    let mut results: Vec<RawFinding> = Vec::new();

    // Stage 1: Filename/path rules
    if let Some(name_finding) = rules.scan_filename(path) {
        results.push(name_finding);
    }

    let size_bytes = meta.len();
    let ext = file_ext_lower(path);
    let header_only_enc_ext = encrypted::is_header_only_encrypted_ext(&ext);

    // Pre-open fast skip BEFORE touching disk: avoids thousands of wasted open()/read() syscalls
    // on binary/media/compiled/lockfile artifacts and dehydrated OneDrive cloud placeholders.
    if size_bytes == 0
        || (!header_only_enc_ext && size_bytes > MAX_CONTAINER_FILE_BYTES)
        || is_cloud_placeholder_file(meta)
        || should_skip_content_open(path, &ext, include_encrypted)
    {
        return deduplicate_findings(results);
    }

    let Ok(mut file) = File::open(path) else {
        return deduplicate_findings(results);
    };

    let mut header = Zeroizing::new([0u8; 4096]);
    let Ok(hdr_len) = file.read(&mut *header) else {
        return deduplicate_findings(results);
    };
    let header_slice = &header[..hdr_len];

    // Header-only encrypted containers (kdbx, 7z, rar, gpg, pgp, age): inspect header (+7z footer seek)
    // without allocating or reading 25 MB of opaque ciphertext.
    if header_only_enc_ext || encrypted::is_magic_header_only_encrypted(header_slice) {
        if include_encrypted
            && let Some(enc_hit) = encrypted::detect_7z_encrypted_seek(&mut file, header_slice, size_bytes)
                .or_else(|| encrypted::detect_encrypted(path, header_slice))
        {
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

    // Windows 11 Notepad unsaved tab cache (`TabState/*.bin`)
    if is_notepad_tabstate_file(path, &ext) {
        if size_bytes <= MAX_TEXT_FILE_BYTES {
            let mut bytes = Zeroizing::new(header_slice.to_vec());
            if size_bytes as usize > hdr_len {
                let rem = MAX_TEXT_FILE_BYTES.saturating_sub(hdr_len as u64);
                if file.take(rem).read_to_end(&mut bytes).is_err() {
                    return deduplicate_findings(results);
                }
            }
            if let Some(decoded) = text::decode_notepad_tabstate_bytes(&bytes) {
                let mut hits = rules.scan_text(
                    path,
                    Some("메모장 임시탭"),
                    &decoded,
                    size_bytes,
                    include_wide_memo,
                    custom_keywords,
                );
                results.append(&mut hits);
            }
        }
        return deduplicate_findings(results);
    }

    let is_container = encrypted::needs_container_inspection(path, header_slice);

    if !is_container
        && (size_bytes > MAX_TEXT_FILE_BYTES || text::is_likely_binary_header(header_slice))
    {
        return deduplicate_findings(results);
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
            return deduplicate_findings(results);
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
        let mut hits = zip_scan::scan_zip_in_memory(
            &bytes,
            rules,
            include_encrypted,
            custom_keywords,
            include_wide_memo,
        );
        results.append(&mut hits);
    } else if let Some(decoded) = text::decode_text_bytes(&bytes) {
        let scan_body: &str = if ext == "rs" && !include_test_files {
            strip_rust_cfg_test_block(&decoded)
        } else {
            &decoded
        };
        let mut hits = rules.scan_text(
            path,
            None,
            scan_body,
            size_bytes,
            include_wide_memo,
            custom_keywords,
        );
        let has_actionable = !results.is_empty() || !hits.is_empty();
        results.append(&mut hits);

        // Layer E: Unlabeled small text memo manual-review bucket (opt-in wide memo mode only)
        if include_wide_memo
            && let Some(memo_hit) = check_manual_review_memo(
                path,
                size_bytes,
                modified_epoch,
                scan_body,
                has_actionable,
            )
        {
            results.push(memo_hit);
        }
    }

    deduplicate_findings(results)
}

pub fn should_skip_content_open(path: &Path, ext: &str, include_encrypted: bool) -> bool {
    if is_lockfile_or_generated_artifact(path) {
        return true;
    }
    if is_notepad_tabstate_file(path, ext) {
        return false;
    }
    is_skip_binary_ext(ext) || (!include_encrypted && encrypted::is_header_only_encrypted_ext(ext))
}

pub fn is_notepad_tabstate_file(path: &Path, ext: &str) -> bool {
    if ext != "bin" {
        return false;
    }
    let lower = path.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    lower.contains("microsoft.windowsnotepad_") && lower.contains("/tabstate/")
}

fn strip_rust_cfg_test_block(text: &str) -> &str {
    let mut offset = 0usize;
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    for (idx, line) in lines.iter().enumerate() {
        if line.trim() == "#[cfg(test)]" {
            let next_code = lines[idx + 1..]
                .iter()
                .map(|l| l.trim())
                .find(|t| !t.is_empty() && !t.starts_with('#') && !t.starts_with("//"));
            if let Some(code) = next_code
                && (code.starts_with("mod ")
                    || code.starts_with("pub mod ")
                    || code.starts_with("pub(crate) mod "))
            {
                return &text[..offset];
            }
        }
        offset += line.len();
    }
    text
}

pub fn is_lockfile_or_generated_artifact(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "package-lock.json"
            | "npm-shrinkwrap.json"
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
            | "podfile.lock"
            | "pubspec.lock"
            | "gradle.lockfile"
            | "mix.lock"
            | "go.sum"
    ) || lower.ends_with(".min.js")
        || lower.ends_with(".min.mjs")
        || lower.ends_with(".min.css")
        || lower.ends_with(".js.map")
        || lower.ends_with(".mjs.map")
        || lower.ends_with(".cjs.map")
        || lower.ends_with(".css.map")
        || lower.ends_with(".tsbuildinfo")
        || lower.ends_with(".d.ts")
        || lower.ends_with(".d.mts")
        || lower.ends_with(".d.cts")
}

pub fn is_skip_binary_ext(ext: &str) -> bool {
    matches!(
        ext,
        "tar"
            | "gz"
            | "tgz"
            | "xz"
            | "bz2"
            | "zst"
            | "lz4"
            | "lzma"
            | "br"
            | "cab"
            | "iso"
            | "img"
            | "dmg"
            | "vhd"
            | "vhdx"
            | "vmdk"
            | "qcow2"
            | "whl"
            | "nupkg"
            | "deb"
            | "rpm"
            | "apk"
            | "ipa"
            | "msi"
            | "exe"
            | "dll"
            | "so"
            | "dylib"
            | "sys"
            | "drv"
            | "ocx"
            | "bin"
            | "pyc"
            | "pyo"
            | "pyd"
            | "class"
            | "o"
            | "obj"
            | "a"
            | "lib"
            | "rlib"
            | "rmeta"
            | "pdb"
            | "ilk"
            | "exp"
            | "wasm"
            | "node"
            | "dmp"
            | "etl"
            | "evtx"
            | "pcap"
            | "pcapng"
            | "lnk"
            | "ds_store"
            | "chm"
            | "png"
            | "jpg"
            | "jpeg"
            | "gif"
            | "webp"
            | "bmp"
            | "ico"
            | "cur"
            | "ani"
            | "tiff"
            | "tif"
            | "heic"
            | "heif"
            | "avif"
            | "psd"
            | "ai"
            | "eps"
            | "mp4"
            | "mkv"
            | "avi"
            | "mov"
            | "webm"
            | "flv"
            | "wmv"
            | "m4v"
            | "mp3"
            | "wav"
            | "flac"
            | "ogg"
            | "aac"
            | "m4a"
            | "opus"
            | "woff"
            | "woff2"
            | "ttf"
            | "otf"
            | "eot"
            | "ttc"
            | "fon"
            | "sqlite"
            | "sqlite3"
            | "db"
            | "db3"
            | "db-wal"
            | "db-shm"
            | "sqlite-wal"
            | "sqlite-shm"
            | "wal"
            | "shm"
            | "mdb"
            | "accdb"
            | "idx"
            | "pack"
            | "parquet"
            | "arrow"
            | "npy"
            | "npz"
            | "pkl"
            | "pickle"
            | "pt"
            | "pth"
            | "onnx"
            | "safetensors"
            | "gguf"
            | "h5"
            | "hdf5"
            | "p12"
            | "pfx"
            | "jks"
            | "keystore"
            | "der"
            | "crl"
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

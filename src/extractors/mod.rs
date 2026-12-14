pub mod email;
pub mod encrypted;
pub mod hwp;
pub mod ole_strings;
pub mod ooxml;
pub mod pdf;
pub mod recycle_bin;
pub mod sqlite_strings;
pub mod structured;
pub mod text;
pub mod zip_scan;

use std::cell::RefCell;
use std::collections::HashSet;
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use aho_corasick::AhoCorasick;
use zeroize::{Zeroize, Zeroizing};

use crate::ast_filter::AstContextMap;
use zip::ZipArchive;

use crate::fast_walk::FastFileMeta;
use crate::model::{FindingCategory, RawFinding};
use crate::rules::{RuleEngine, check_manual_review_memo};
use crate::targets::{
    is_test_source_file, path_bytes_contains_ci, with_ascii_lower, with_file_ext_lower,
};

pub const MAX_TEXT_FILE_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_CONTAINER_FILE_BYTES: u64 = 25 * 1024 * 1024;
pub const MAX_ZIP_ARCHIVE_FILE_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_SQLITE_FILE_BYTES: u64 = 16 * 1024 * 1024;

pub(crate) enum ScanFileOutcome {
    SkippedTest,
    Hits(Vec<RawFinding>),
}

thread_local! {
    static SCRATCH_BUF: RefCell<Zeroizing<Vec<u8>>> = RefCell::new(Zeroizing::new(Vec::with_capacity(64 * 1024)));
}

/// Reads up to `max_bytes` from any `Read` into `buf` strictly through a zeroized stack buffer,
/// zeroizing old backing allocations before every growth reallocation.
pub(crate) fn read_bounded_into_zeroizing<R: Read>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> std::io::Result<()> {
    let mut chunk = Zeroizing::new([0u8; 32 * 1024]);
    while buf.len() < max_bytes {
        let want = (max_bytes - buf.len()).min(chunk.len());
        match reader.read(&mut chunk[..want]) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len() + n > buf.capacity() {
                    let next_cap = (buf.capacity().max(64 * 1024) * 2)
                        .max(buf.len() + n)
                        .min(max_bytes);
                    let mut next_buf = Vec::with_capacity(next_cap);
                    next_buf.extend_from_slice(buf);
                    buf.as_mut_slice().zeroize();
                    buf.clear();
                    *buf = next_buf;
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Reads up to `max_bytes` into `buf` strictly through a zeroized stack buffer so
/// `buf`'s unused spare capacity never contains file bytes.
pub(crate) fn read_bounded_into_scratch(
    file: &mut File,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> std::io::Result<()> {
    read_bounded_into_zeroizing(file, buf, max_bytes)
}

fn with_scratch_read<R>(f: impl FnOnce(&mut Vec<u8>) -> R) -> R {
    SCRATCH_BUF.with(|cell| {
        let mut guard = cell.borrow_mut();
        guard.clear();
        let res = f(&mut guard);
        guard.as_mut_slice().zeroize();
        guard.clear();
        if guard.capacity() > 256 * 1024 {
            *guard = Zeroizing::new(Vec::with_capacity(64 * 1024));
        }
        res
    })
}

pub fn release_thread_local_scratch() {
    SCRATCH_BUF.with(|cell| {
        if let Ok(mut guard) = cell.try_borrow_mut() {
            guard.as_mut_slice().zeroize();
            guard.clear();
            *guard = Zeroizing::new(Vec::new());
        }
    });
}

pub fn file_ext_lower(path: &Path) -> String {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default()
}

pub fn is_target_note_sqlite(path: &Path) -> bool {
    let is_db_ext = with_file_ext_lower(path, |ext| {
        matches!(
            ext,
            "sqlite" | "sqlite-wal" | "sqlite3" | "sqlite3-wal" | "db" | "db-wal"
        )
    });
    if !is_db_ext {
        return false;
    }
    let Some(name_str) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let (exact_note_db, is_office_telemetry_db) = with_ascii_lower(name_str, |name| {
        let exact = matches!(
            name,
            "plum.sqlite" | "plum.sqlite-wal" | "notestore.sqlite" | "notestore.sqlite-wal"
        ) || name.starts_with("notes.sdk");
        let otele = name.ends_with(".exe.db") || name.ends_with(".exe.db-wal");
        (exact, otele)
    });
    if is_office_telemetry_db {
        return false;
    }
    if exact_note_db {
        return true;
    }
    static NOTE_SQLITE_PATH_AC: OnceLock<AhoCorasick> = OnceLock::new();
    let path_ac = NOTE_SQLITE_PATH_AC.get_or_init(|| {
        AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build([
                "microsoftstickynotes_",
                "microsoft.office.onenote_",
                "onenote",
                "stickynotes",
                "sticky notes",
                "microsoft/notes",
                "microsoft\\notes",
                "joplin",
                "smemo",
                "memoit",
                "group.com.apple.notes",
            ])
            .expect("valid note sqlite path AhoCorasick")
    });
    if !path_ac.is_match(path.as_os_str().as_encoded_bytes()) {
        return false;
    }
    let lower = path.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    lower.contains("/microsoft.microsoftstickynotes_")
        || lower.contains("/microsoft.office.onenote_")
        || lower.contains("/microsoft/onenote/")
        || lower.contains("/microsoft/stickynotes/")
        || lower.contains("/microsoft/sticky notes/")
        || lower.contains("/microsoft/notes/")
        || lower.contains("/microsoft/office/16.0/onenote/")
        || lower.contains("/microsoft/office/16.0/stickynotes/")
        || lower.contains("/microsoft/office/16.0/notes/")
        || lower.contains("/joplin/")
        || lower.contains("/joplin-desktop/")
        || lower.contains("/smemo/")
        || lower.contains("/memoit/")
        || lower.contains("/group.com.apple.notes/")
}

pub(crate) fn companion_sqlite_path(path: &Path) -> Option<PathBuf> {
    let name_str = path.file_name()?.to_str()?;
    let lower_name = name_str.to_ascii_lowercase();
    if lower_name.ends_with("-wal") && name_str.len() > 4 {
        Some(path.with_file_name(&name_str[..name_str.len() - 4]))
    } else if lower_name.ends_with(".db")
        || lower_name.ends_with(".sqlite")
        || lower_name.ends_with(".sqlite3")
    {
        let mut os = path.as_os_str().to_os_string();
        os.push("-wal");
        Some(PathBuf::from(os))
    } else {
        None
    }
}

fn read_companion_sqlite_bytes(path: &Path) -> Option<Zeroizing<Vec<u8>>> {
    let companion_path = companion_sqlite_path(path)?;

    let meta = std::fs::metadata(&companion_path).ok()?;
    let max_read = MAX_SQLITE_FILE_BYTES * 4;
    if !meta.is_file() || meta.len() < 32 || meta.len() > max_read {
        return None;
    }
    let mut comp_file = File::open(&companion_path).ok()?;
    let mut comp_buf = Zeroizing::new(Vec::with_capacity(meta.len() as usize));
    if read_bounded_into_scratch(&mut comp_file, &mut comp_buf, max_read as usize).is_ok()
        && !comp_buf.is_empty()
    {
        Some(comp_buf)
    } else {
        None
    }
}

pub fn is_ide_backup_file(path: &Path) -> bool {
    if !(path_bytes_contains_ci(path, b"backups") || path_bytes_contains_ci(path, b"scratches")) {
        return false;
    }
    let lower = path.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    lower.contains("/code/backups/")
        || lower.contains("/cursor/backups/")
        || lower.contains("/windsurf/backups/")
        || (lower.contains("/jetbrains/") && lower.contains("/scratches/"))
}

#[allow(clippy::too_many_arguments)]
pub fn extract_and_scan_file(
    path: &Path,
    meta: FastFileMeta,
    rules: &RuleEngine,
    include_encrypted: bool,
    custom_keywords: &[String],
    include_test_files: bool,
    include_wide_memo: bool,
) -> Vec<RawFinding> {
    match scan_discovered_file(
        path,
        meta,
        rules,
        include_encrypted,
        custom_keywords,
        include_test_files,
        include_wide_memo,
    ) {
        ScanFileOutcome::SkippedTest => Vec::new(),
        ScanFileOutcome::Hits(hits) => hits,
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn scan_discovered_file(
    path: &Path,
    meta: FastFileMeta,
    rules: &RuleEngine,
    include_encrypted: bool,
    custom_keywords: &[String],
    include_test_files: bool,
    include_wide_memo: bool,
) -> ScanFileOutcome {
    if recycle_bin::is_recycle_bin_index_file(path) {
        return ScanFileOutcome::Hits(Vec::new());
    }

    if !include_test_files && is_test_source_file(path) {
        return ScanFileOutcome::SkippedTest;
    }

    let recycle_orig = recycle_bin::resolve_recycle_bin_original_path(path);
    let logical_path_buf: Option<PathBuf> =
        recycle_orig.as_deref().map(recycle_bin::orig_path_for_matching);
    let logical_path: &Path = logical_path_buf.as_deref().unwrap_or(path);

    if recycle_orig.is_some() && !include_test_files && is_test_source_file(logical_path) {
        return ScanFileOutcome::Hits(Vec::new());
    }

    with_file_ext_lower(logical_path, |ext| {
        let mut results: Vec<RawFinding> = Vec::new();

        // Stage 1: Filename/path rules
        if let Some(name_finding) = rules.scan_filename(logical_path) {
            results.push(name_finding);
        }

        let size_bytes = meta.size_bytes;
        let header_only_enc_ext = encrypted::is_header_only_encrypted_ext(ext);
        let is_zip_or_ooxml = matches!(ext, "zip" | "xlsx" | "docx" | "pptx" | "hwpx");
        let is_note_sqlite = is_target_note_sqlite(logical_path);

        // Pre-open fast skip BEFORE touching disk
        if size_bytes == 0
            || (!header_only_enc_ext
                && !is_zip_or_ooxml
                && !is_note_sqlite
                && size_bytes > MAX_CONTAINER_FILE_BYTES)
            || (is_zip_or_ooxml && size_bytes > MAX_ZIP_ARCHIVE_FILE_BYTES)
            || (is_note_sqlite && size_bytes > MAX_SQLITE_FILE_BYTES * 4)
            || meta.is_cloud_placeholder
            || should_skip_content_open(logical_path, ext, include_encrypted)
        {
            return ScanFileOutcome::Hits(finalize_findings(recycle_orig.as_deref(), results));
        }

        let hits = scan_opened_file(
            path,
            logical_path,
            ext,
            meta,
            rules,
            include_encrypted,
            custom_keywords,
            include_test_files,
            include_wide_memo,
            header_only_enc_ext,
            is_zip_or_ooxml,
            is_note_sqlite,
            results,
        );
        ScanFileOutcome::Hits(finalize_findings(recycle_orig.as_deref(), hits))
    })
}

#[allow(clippy::too_many_arguments)]
fn scan_opened_file(
    path: &Path,
    logical_path: &Path,
    ext: &str,
    meta: FastFileMeta,
    rules: &RuleEngine,
    include_encrypted: bool,
    custom_keywords: &[String],
    include_test_files: bool,
    include_wide_memo: bool,
    header_only_enc_ext: bool,
    is_zip_or_ooxml: bool,
    is_note_sqlite: bool,
    mut results: Vec<RawFinding>,
) -> Vec<RawFinding> {
    let size_bytes = meta.size_bytes;
    let Ok(mut file) = File::open(path) else {
        return results;
    };

    // 1. Header-only encrypted containers (kdbx, 7z, rar, gpg, pgp, age)
    if header_only_enc_ext {
        let mut header = Zeroizing::new([0u8; 4096]);
        if let Ok(hdr_len) = file.read(&mut *header) {
            let header_slice = &header[..hdr_len];
            if include_encrypted
                && let Some(enc_hit) =
                    encrypted::detect_7z_encrypted_seek(&mut file, header_slice, size_bytes)
                        .or_else(|| encrypted::detect_encrypted(logical_path, header_slice))
            {
                results.push(RawFinding {
                    severity: enc_hit.severity,
                    category: FindingCategory::EncryptedFile,
                    rule_id: enc_hit.rule_id.to_string(),
                    rule_name: enc_hit.rule_name.to_string(),
                    location: "파일 헤더(암호화됨)".to_string(),
                    masked_match: enc_hit.detail,
                    paired_id: None,
                    remediation_hint: "긴급 공지에 따라 암호화된 파일 내부의 비밀번호를 교체하고 해당 파일도 PC에서 삭제하세요.".to_string(),
                    secret_fp: None,
                });
            }
        }
        return results;
    }

    // 2. Streaming Seek-Based ZIP / OOXML path (handles arbitrarily large archives cleanly)
    if is_zip_or_ooxml {
        let mut hdr = Zeroizing::new([0u8; 512]);
        let Ok(hdr_len) = file.read(&mut *hdr) else {
            return results;
        };
        let hdr_slice = &hdr[..hdr_len];
        if encrypted::is_ole2(hdr_slice) {
            if size_bytes <= MAX_CONTAINER_FILE_BYTES {
                let mut bytes = Zeroizing::new(Vec::with_capacity(
                    size_bytes.min(MAX_CONTAINER_FILE_BYTES) as usize,
                ));
                bytes.extend_from_slice(hdr_slice);
                let max_total = MAX_CONTAINER_FILE_BYTES as usize;
                if read_bounded_into_scratch(&mut file, &mut bytes, max_total).is_ok()
                    && let Some(enc_hit) = encrypted::detect_encrypted(logical_path, &bytes)
                    && include_encrypted
                {
                    results.push(RawFinding {
                        severity: enc_hit.severity,
                        category: FindingCategory::EncryptedFile,
                        rule_id: enc_hit.rule_id.to_string(),
                        rule_name: enc_hit.rule_name.to_string(),
                        location: "파일 헤더(암호화됨)".to_string(),
                        masked_match: enc_hit.detail,
                        paired_id: None,
                        remediation_hint: "긴급 공지에 따라 암호화된 파일 내부의 비밀번호를 교체하고 해당 파일도 PC에서 삭제하세요.".to_string(),
                        secret_fp: None,
                    });
                }
            }
            return results;
        }

        if (encrypted::is_zip(hdr_slice) || ext == "zip")
            && zip_scan::check_zip_central_directory_bounds(&mut file, size_bytes)
            && file.seek(SeekFrom::Start(0)).is_ok()
            && let Ok(mut archive) = ZipArchive::new(BufReader::new(file))
        {
            if let Some(enc_hit) = encrypted::detect_encrypted_zip_archive(&mut archive, ext) {
                if include_encrypted {
                    results.push(RawFinding {
                        severity: enc_hit.severity,
                        category: FindingCategory::EncryptedFile,
                        rule_id: enc_hit.rule_id.to_string(),
                        rule_name: enc_hit.rule_name.to_string(),
                        location: "파일 헤더(암호화됨)".to_string(),
                        masked_match: enc_hit.detail,
                        paired_id: None,
                        remediation_hint: "긴급 공지에 따라 암호화된 파일 내부의 비밀번호를 교체하고 해당 파일도 PC에서 삭제하세요.".to_string(),
                        secret_fp: None,
                    });
                }
                return results;
            }

            if ext == "zip" {
                let mut hits = zip_scan::scan_zip_archive(
                    &mut archive,
                    rules,
                    include_encrypted,
                    custom_keywords,
                    include_wide_memo,
                );
                results.append(&mut hits);
            } else {
                ooxml::for_each_ooxml_archive_section(&mut archive, ext, |label, sec_zero| {
                    if results.len() >= 64 {
                        return false;
                    }
                    let mut hits = rules.scan_text_with_options(
                        logical_path,
                        Some(&label),
                        &sec_zero,
                        size_bytes,
                        false,
                        custom_keywords,
                        include_test_files,
                    );
                    results.append(&mut hits);
                    results.len() < 64
                });
            }
        }
        return results;
    }

    // 3. Target SQLite Note DB / WAL (`plum.sqlite*`, `notes.sdk_*.db*`, `NoteStore.sqlite*`)
    if is_note_sqlite {
        let companion = read_companion_sqlite_bytes(path);
        let max_sqlite_read = MAX_SQLITE_FILE_BYTES * 4;
        with_scratch_read(|bytes| {
            let cap = size_bytes.min(max_sqlite_read) as usize;
            bytes.reserve(cap);
            let _ = read_bounded_into_scratch(&mut file, bytes, max_sqlite_read as usize);
            if sqlite_strings::is_sqlite_header(bytes) || sqlite_strings::is_wal_header(bytes) {
                for (label, section_text) in sqlite_strings::extract_sqlite_text_sections_with_companion(
                    logical_path,
                    bytes,
                    companion.as_deref().map(Vec::as_slice),
                ) {
                    let sec_len = (section_text.len() as u64).max(1);
                    let sec_zero = Zeroizing::new(section_text);
                    let mut hits = rules.scan_text_with_options(
                        logical_path,
                        Some(&label),
                        &sec_zero,
                        sec_len,
                        include_wide_memo,
                        custom_keywords,
                        include_test_files,
                    );
                    results.append(&mut hits);
                    if results.len() >= 64 {
                        break;
                    }
                }
            }
        });
        return results;
    }

    // 4. Windows 11 Notepad unsaved tab cache (`TabState/*.bin`)
    if is_notepad_tabstate_file(logical_path, ext) {
        if size_bytes <= MAX_TEXT_FILE_BYTES {
            with_scratch_read(|bytes| {
                bytes.reserve(size_bytes as usize);
                if read_bounded_into_scratch(&mut file, bytes, MAX_TEXT_FILE_BYTES as usize).is_ok()
                    && let Some(decoded) = text::decode_notepad_tabstate_bytes(bytes)
                {
                    let mut hits = rules.scan_text_with_options(
                        logical_path,
                        Some("메모장 임시탭"),
                        &decoded,
                        size_bytes,
                        include_wide_memo,
                        custom_keywords,
                        include_test_files,
                    );
                    results.append(&mut hits);
                }
            });
        }
        return results;
    }

    // 5. Standard containers (.hwp, .xls/.doc/.ppt, .pdf, .eml, .msg, .one, .snt) and plain text/configs
    let known_doc_or_mail = matches!(
        ext,
        "hwp" | "xls" | "doc" | "ppt" | "pdf" | "eml" | "msg" | "one" | "snt"
    );
    let read_limit = if known_doc_or_mail {
        MAX_CONTAINER_FILE_BYTES
    } else {
        MAX_TEXT_FILE_BYTES
    };

    with_scratch_read(|bytes| {
        if !known_doc_or_mail && size_bytes > MAX_TEXT_FILE_BYTES {
            let mut hdr = Zeroizing::new([0u8; 4096]);
            let Ok(n) = file.read(&mut *hdr) else {
                return;
            };
            let hdr_slice = &hdr[..n];
            if !encrypted::needs_container_inspection(logical_path, hdr_slice) {
                return;
            }
            bytes.reserve(size_bytes.min(MAX_CONTAINER_FILE_BYTES) as usize);
            bytes.extend_from_slice(hdr_slice);
            if read_bounded_into_scratch(&mut file, bytes, MAX_CONTAINER_FILE_BYTES as usize).is_err() {
                return;
            }
        } else {
            if let Ok(cap) = usize::try_from(size_bytes.min(read_limit)) {
                bytes.reserve(cap + 1);
            }
            if read_bounded_into_scratch(&mut file, bytes, read_limit as usize).is_err() {
                return;
            }
        }

        if encrypted::is_magic_header_only_encrypted(bytes) {
            if include_encrypted && let Some(enc_hit) = encrypted::detect_encrypted(logical_path, bytes) {
                results.push(RawFinding {
                    severity: enc_hit.severity,
                    category: FindingCategory::EncryptedFile,
                    rule_id: enc_hit.rule_id.to_string(),
                    rule_name: enc_hit.rule_name.to_string(),
                    location: "파일 헤더(암호화됨)".to_string(),
                    masked_match: enc_hit.detail,
                    paired_id: None,
                    remediation_hint: "긴급 공지에 따라 암호화된 파일 내부의 비밀번호를 교체하고 해당 파일도 PC에서 삭제하세요.".to_string(),
                    secret_fp: None,
                });
            }
            return;
        }

        let is_container = encrypted::needs_container_inspection(logical_path, bytes);
        if is_container && let Some(enc_hit) = encrypted::detect_encrypted(logical_path, bytes) {
            if include_encrypted {
                results.push(RawFinding {
                    severity: enc_hit.severity,
                    category: FindingCategory::EncryptedFile,
                    rule_id: enc_hit.rule_id.to_string(),
                    rule_name: enc_hit.rule_name.to_string(),
                    location: "파일 헤더(암호화됨)".to_string(),
                    masked_match: enc_hit.detail,
                    paired_id: None,
                    remediation_hint: "긴급 공지에 따라 암호화된 파일 내부의 비밀번호를 교체하고 해당 파일도 PC에서 삭제하세요.".to_string(),
                    secret_fp: None,
                });
            }
            return;
        }

        if ext == "hwp" {
            hwp::for_each_hwp_section(bytes, |label, sec_zero| {
                if results.len() >= 64 {
                    return false;
                }
                let mut hits = rules.scan_text_with_options(
                    logical_path,
                    Some(&label),
                    &sec_zero,
                    size_bytes,
                    false,
                    custom_keywords,
                    include_test_files,
                );
                results.append(&mut hits);
                results.len() < 64
            });
        } else if matches!(ext, "xls" | "doc" | "ppt") {
            ole_strings::for_each_ole_office_section(bytes, |label, sec_zero| {
                if results.len() >= 64 {
                    return false;
                }
                let mut hits = rules.scan_text_with_options(
                    logical_path,
                    Some(&label),
                    &sec_zero,
                    size_bytes,
                    false,
                    custom_keywords,
                    include_test_files,
                );
                results.append(&mut hits);
                results.len() < 64
            });
        } else if ext == "one" {
            for (label, section_text) in ole_strings::extract_onenote_sections(bytes) {
                if results.len() >= 64 {
                    break;
                }
                let sec_zero = Zeroizing::new(section_text);
                let mut hits = rules.scan_text_with_options(
                    logical_path,
                    Some(&label),
                    &sec_zero,
                    size_bytes,
                    include_wide_memo,
                    custom_keywords,
                    include_test_files,
                );
                results.append(&mut hits);
            }
        } else if ext == "snt" {
            for (label, section_text) in ole_strings::extract_legacy_sticky_notes_snt(bytes) {
                if results.len() >= 64 {
                    break;
                }
                let sec_len = (section_text.len() as u64).max(1);
                let sec_zero = Zeroizing::new(section_text);
                let mut hits = rules.scan_text_with_options(
                    logical_path,
                    Some(&label),
                    &sec_zero,
                    sec_len,
                    include_wide_memo,
                    custom_keywords,
                    include_test_files,
                );
                results.append(&mut hits);
            }
        } else if ext == "eml" {
            for (label, section_text) in email::extract_eml_sections(bytes) {
                if results.len() >= 64 {
                    break;
                }
                let sec_zero = Zeroizing::new(section_text);
                let mut hits = rules.scan_text_with_options(
                    logical_path,
                    Some(&label),
                    &sec_zero,
                    size_bytes,
                    include_wide_memo,
                    custom_keywords,
                    include_test_files,
                );
                results.append(&mut hits);
            }
        } else if ext == "msg" {
            for (label, section_text) in email::extract_msg_sections(bytes) {
                if results.len() >= 64 {
                    break;
                }
                let sec_zero = Zeroizing::new(section_text);
                let mut hits = rules.scan_text_with_options(
                    logical_path,
                    Some(&label),
                    &sec_zero,
                    size_bytes,
                    include_wide_memo,
                    custom_keywords,
                    include_test_files,
                );
                results.append(&mut hits);
            }
        } else if ext == "pdf" {
            for (label, section_text) in pdf::extract_pdf_sections(bytes) {
                if results.len() >= 64 {
                    break;
                }
                let sec_zero = Zeroizing::new(section_text);
                let mut hits = rules.scan_text_with_options(
                    logical_path,
                    Some(&label),
                    &sec_zero,
                    size_bytes,
                    false,
                    custom_keywords,
                    include_test_files,
                );
                results.append(&mut hits);
            }
        } else if !is_container && !text::is_likely_binary_header(&bytes[..bytes.len().min(4096)]) {
            // Raw-Byte SIMD AhoCorasick Fast-Reject BEFORE full NUL/UTF-8 check or decoding
            if !include_wide_memo
                && custom_keywords.is_empty()
                && !bytes.starts_with(&[0xFF, 0xFE])
                && !bytes.starts_with(&[0xFE, 0xFF])
                && !rules.prefilter_matches_bytes(bytes)
                && memchr::memchr(0, bytes).is_none()
                && (bytes.is_ascii() || std::str::from_utf8(bytes).is_ok())
            {
                return;
            }

            if let Some(decoded) = text::decode_text_bytes(bytes) {
                let redacted_rs = if ext == "rs" && !include_test_files {
                    blank_rust_test_ranges(&decoded)
                } else {
                    None
                };
                let scan_body: &str = match redacted_rs {
                    Some(ref z) => z.as_str(),
                    None => &decoded,
                };
                let sec_label = is_ide_backup_file(logical_path).then_some("IDE 미저장 백업");
                let mut hits = rules.scan_text_with_options(
                    logical_path,
                    sec_label,
                    scan_body,
                    size_bytes,
                    include_wide_memo,
                    custom_keywords,
                    include_test_files,
                );
                let has_actionable = !results.is_empty() || !hits.is_empty();
                results.append(&mut hits);

                if include_wide_memo
                    && let Some(memo_hit) = check_manual_review_memo(
                        logical_path,
                        size_bytes,
                        meta.modified_epoch,
                        scan_body,
                        has_actionable,
                    )
                {
                    results.push(memo_hit);
                }
            }
        }
    });

    results
}

fn finalize_findings(recycle_orig: Option<&str>, results: Vec<RawFinding>) -> Vec<RawFinding> {
    let mut deduped = deduplicate_findings(results);
    if !deduped.is_empty()
        && let Some(orig) = recycle_orig
    {
        for item in &mut deduped {
            item.location = format!("휴지통(원래 위치: {orig}) · {}", item.location);
        }
    }
    deduped
}

pub fn should_skip_content_open(path: &Path, ext: &str, include_encrypted: bool) -> bool {
    if recycle_bin::is_recycle_bin_index_file(path) {
        return true;
    }
    if is_lockfile_or_generated_artifact(path) {
        return true;
    }
    if is_notepad_tabstate_file(path, ext)
        || is_target_note_sqlite(path)
        || is_ide_backup_file(path)
    {
        return false;
    }
    is_skip_binary_ext(ext) || (!include_encrypted && encrypted::is_header_only_encrypted_ext(ext))
}

pub fn is_notepad_tabstate_file(path: &Path, ext: &str) -> bool {
    if ext != "bin" || !path_bytes_contains_ci(path, b"tabstate") {
        return false;
    }
    let lower = path.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    lower.contains("microsoft.windowsnotepad_") && lower.contains("/tabstate/")
}

fn blank_rust_test_ranges(text: &str) -> Option<Zeroizing<String>> {
    let map = AstContextMap::parse_if_supported("rs", text)?;
    let ranges = map.test_byte_ranges();
    if ranges.is_empty() {
        return None;
    }
    let mut buf = Zeroizing::new(text.as_bytes().to_vec());
    for &(s, e) in ranges {
        let mut start = (s as usize).min(buf.len());
        let mut end = (e as usize).min(buf.len());
        while start > 0 && !text.is_char_boundary(start) {
            start -= 1;
        }
        while end < buf.len() && !text.is_char_boundary(end) {
            end += 1;
        }
        for b in &mut buf[start..end] {
            if *b != b'\n' && *b != b'\r' {
                *b = b' ';
            }
        }
    }
    let raw = std::mem::take(&mut *buf);
    String::from_utf8(raw).ok().map(Zeroizing::new)
}

pub fn is_lockfile_or_generated_artifact(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    with_ascii_lower(name, |lower| {
        matches!(
            lower,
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
    })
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
            | "svg"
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
            | "sqlite3-wal"
            | "sqlite3-shm"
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

fn fnv1a_hash_parts(parts: &[&str]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for part in parts {
        for &b in part.as_bytes() {
            h ^= b as u64;
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        h ^= 0xff;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

fn deduplicate_findings(items: Vec<RawFinding>) -> Vec<RawFinding> {
    let mut seen: HashSet<u64> = HashSet::with_capacity(items.len());
    let mut deduped = Vec::with_capacity(items.len());
    for item in items {
        let key = fnv1a_hash_parts(&[&item.rule_id, &item.location, &item.masked_match]);
        if seen.insert(key) {
            deduped.push(item);
        }
    }
    deduped
}

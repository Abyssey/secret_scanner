pub mod email;
pub mod encrypted;
pub mod file_types;
pub mod hwp;
pub mod ole_strings;
pub mod ooxml;
pub mod pdf;
mod pdf_cmap;
pub mod recycle_bin;
pub mod sqlite;
pub mod text;
pub mod zip_scan;

use std::cell::RefCell;
use std::collections::HashSet;
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use zeroize::{Zeroize, Zeroizing};
use zip::ZipArchive;

use crate::ast_filter::AstContextMap;
use crate::fast_walk::FastFileMeta;
use crate::model::{FindingCategory, RawFinding};
use crate::rules::{
    PiiPrecheckResult, RuleEngine, TextPrefilterHint, TextScanOptions, check_manual_review_memo,
    scan_pii_prefilter_bytes_for_surface,
};
use crate::targets::is_test_source_file;
use crate::text_util::with_file_ext_lower;

pub(crate) use self::file_types::companion_sqlite_path;
pub use self::file_types::{
    file_ext_lower, is_ide_backup_file, is_lockfile_or_generated_artifact,
    is_notepad_tabstate_file, is_skip_binary_ext, is_target_note_sqlite, should_skip_content_open,
};

pub const MAX_TEXT_FILE_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_CONTAINER_FILE_BYTES: u64 = 25 * 1024 * 1024;
pub const MAX_ZIP_ARCHIVE_FILE_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_SQLITE_FILE_BYTES: u64 = 16 * 1024 * 1024;

pub(crate) enum ScanFileOutcome {
    SkippedTest,
    Hits(Vec<RawFinding>),
}

pub(crate) struct FileScanOptions<'a> {
    pub(crate) include_encrypted: bool,
    pub(crate) include_pii: bool,
    pub(crate) custom_keywords: &'a [String],
    pub(crate) include_test_files: bool,
    pub(crate) include_wide_memo: bool,
}

struct OpenedScanTarget<'a> {
    path: &'a Path,
    logical_path: &'a Path,
    ext: &'a str,
    meta: FastFileMeta,
    header_only_enc_ext: bool,
    is_zip_or_ooxml: bool,
    is_note_sqlite: bool,
}

thread_local! {
    static SCRATCH_BUF: RefCell<Zeroizing<Vec<u8>>> =
        RefCell::new(Zeroizing::new(Vec::with_capacity(64 * 1024)));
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

pub(crate) fn scan_discovered_file(
    path: &Path,
    meta: FastFileMeta,
    rules: &RuleEngine,
    opts: &FileScanOptions<'_>,
) -> ScanFileOutcome {
    if recycle_bin::is_recycle_bin_index_file(path) {
        return ScanFileOutcome::Hits(Vec::new());
    }

    if !opts.include_test_files && is_test_source_file(path) {
        return ScanFileOutcome::SkippedTest;
    }

    let recycle_orig = recycle_bin::resolve_recycle_bin_original_path(path);
    let logical_path_buf: Option<PathBuf> = recycle_orig
        .as_deref()
        .map(recycle_bin::orig_path_for_matching);
    let logical_path: &Path = logical_path_buf.as_deref().unwrap_or(path);

    if recycle_orig.is_some() && !opts.include_test_files && is_test_source_file(logical_path) {
        return ScanFileOutcome::Hits(Vec::new());
    }

    with_file_ext_lower(logical_path, |ext| {
        let mut results: Vec<RawFinding> = Vec::new();

        // Stage 1: Filename/path rules
        if let Some(name_finding) = rules.scan_filename_with_options(logical_path, opts.include_pii)
        {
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
            || should_skip_content_open(logical_path, ext, opts.include_encrypted)
        {
            return ScanFileOutcome::Hits(finalize_findings(recycle_orig.as_deref(), results));
        }

        let target = OpenedScanTarget {
            path,
            logical_path,
            ext,
            meta,
            header_only_enc_ext,
            is_zip_or_ooxml,
            is_note_sqlite,
        };
        let hits = scan_opened_file(&target, rules, opts, results);
        ScanFileOutcome::Hits(finalize_findings(recycle_orig.as_deref(), hits))
    })
}

fn push_encrypted_finding(results: &mut Vec<RawFinding>, enc_hit: encrypted::EncryptedHit) {
    results.push(RawFinding {
        severity: enc_hit.severity,
        category: FindingCategory::EncryptedFile,
        rule_id: enc_hit.rule_id.to_string(),
        rule_name: enc_hit.rule_name.to_string(),
        location: "파일 헤더(암호화됨)".to_string(),
        masked_match: enc_hit.detail,
        paired_id: None,
        remediation_hint:
            "긴급 공지에 따라 암호화된 파일 내부의 비밀번호를 교체하고 해당 파일도 PC에서 삭제하세요."
                .to_string(),
        secret_fp: None,
    });
}

fn scan_opened_file(
    target: &OpenedScanTarget<'_>,
    rules: &RuleEngine,
    opts: &FileScanOptions<'_>,
    mut results: Vec<RawFinding>,
) -> Vec<RawFinding> {
    let Ok(mut file) = File::open(target.path) else {
        return results;
    };

    if target.header_only_enc_ext {
        scan_header_only_encrypted_file(&mut file, target, opts.include_encrypted, &mut results);
        return results;
    }
    if target.is_zip_or_ooxml {
        scan_zip_or_ooxml_file(&mut file, target, rules, opts, &mut results);
        return results;
    }
    if target.is_note_sqlite {
        scan_sqlite_note_file(&mut file, target, rules, opts, &mut results);
        return results;
    }
    if is_notepad_tabstate_file(target.logical_path, target.ext) {
        scan_notepad_tabstate_file(&mut file, target, rules, opts, &mut results);
        return results;
    }

    scan_standard_or_text_file(&mut file, target, rules, opts, &mut results);
    results
}

fn scan_header_only_encrypted_file(
    file: &mut File,
    target: &OpenedScanTarget<'_>,
    include_encrypted: bool,
    results: &mut Vec<RawFinding>,
) {
    let mut header = Zeroizing::new([0u8; 4096]);
    if let Ok(hdr_len) = file.read(&mut *header) {
        let header_slice = &header[..hdr_len];
        if include_encrypted
            && let Some(enc_hit) =
                encrypted::detect_7z_encrypted_seek(file, header_slice, target.meta.size_bytes)
                    .or_else(|| encrypted::detect_encrypted(target.logical_path, header_slice))
        {
            push_encrypted_finding(results, enc_hit);
        }
    }
}

fn scan_zip_or_ooxml_file(
    file: &mut File,
    target: &OpenedScanTarget<'_>,
    rules: &RuleEngine,
    opts: &FileScanOptions<'_>,
    results: &mut Vec<RawFinding>,
) {
    let mut hdr = Zeroizing::new([0u8; 512]);
    let Ok(hdr_len) = file.read(&mut *hdr) else {
        return;
    };
    let hdr_slice = &hdr[..hdr_len];
    let size_bytes = target.meta.size_bytes;

    if encrypted::is_ole2(hdr_slice) {
        if size_bytes <= MAX_CONTAINER_FILE_BYTES {
            let mut bytes = Zeroizing::new(Vec::with_capacity(
                size_bytes.min(MAX_CONTAINER_FILE_BYTES) as usize,
            ));
            bytes.extend_from_slice(hdr_slice);
            if read_bounded_into_scratch(file, &mut bytes, MAX_CONTAINER_FILE_BYTES as usize)
                .is_ok()
                && opts.include_encrypted
                && let Some(enc_hit) = encrypted::detect_encrypted(target.logical_path, &bytes)
            {
                push_encrypted_finding(results, enc_hit);
            }
        }
        return;
    }

    if (encrypted::is_zip(hdr_slice) || target.ext == "zip")
        && zip_scan::check_zip_central_directory_bounds(file, size_bytes)
        && file.seek(SeekFrom::Start(0)).is_ok()
        && let Ok(mut archive) = ZipArchive::new(BufReader::new(file))
    {
        if let Some(enc_hit) = encrypted::detect_encrypted_zip_archive(&mut archive, target.ext) {
            if opts.include_encrypted {
                push_encrypted_finding(results, enc_hit);
            }
            return;
        }
        if target.ext == "zip" {
            let mut hits = zip_scan::scan_zip_archive_with_pii(
                &mut archive,
                rules,
                opts.include_encrypted,
                opts.include_pii,
                opts.custom_keywords,
                opts.include_wide_memo,
            );
            results.append(&mut hits);
        } else {
            ooxml::for_each_ooxml_archive_section(&mut archive, target.ext, |label, sec_zero| {
                scan_text_section_into(
                    target,
                    rules,
                    opts,
                    SectionInput {
                        label: &label,
                        text: &sec_zero,
                        file_size: size_bytes,
                        allow_wide_memo: false,
                    },
                    results,
                )
            });
        }
    }
}

fn scan_sqlite_note_file(
    file: &mut File,
    target: &OpenedScanTarget<'_>,
    rules: &RuleEngine,
    opts: &FileScanOptions<'_>,
    results: &mut Vec<RawFinding>,
) {
    let companion = read_companion_sqlite_bytes(target.path);
    let max_sqlite_read = MAX_SQLITE_FILE_BYTES * 4;
    with_scratch_read(|bytes| {
        let cap = target.meta.size_bytes.min(max_sqlite_read) as usize;
        bytes.reserve(cap);
        let _ = read_bounded_into_scratch(file, bytes, max_sqlite_read as usize);
        if sqlite::is_sqlite_header(bytes) || sqlite::is_wal_header(bytes) {
            for (label, section_text) in sqlite::extract_sqlite_text_sections_with_companion(
                target.logical_path,
                bytes,
                companion.as_deref().map(Vec::as_slice),
            ) {
                let sec_len = (section_text.len() as u64).max(1);
                let sec_zero = Zeroizing::new(section_text);
                if !scan_text_section_into(
                    target,
                    rules,
                    opts,
                    SectionInput {
                        label: &label,
                        text: &sec_zero,
                        file_size: sec_len,
                        allow_wide_memo: opts.include_wide_memo,
                    },
                    results,
                ) {
                    break;
                }
            }
        }
    });
}

fn scan_notepad_tabstate_file(
    file: &mut File,
    target: &OpenedScanTarget<'_>,
    rules: &RuleEngine,
    opts: &FileScanOptions<'_>,
    results: &mut Vec<RawFinding>,
) {
    let size_bytes = target.meta.size_bytes;
    if size_bytes > MAX_TEXT_FILE_BYTES {
        return;
    }
    with_scratch_read(|bytes| {
        bytes.reserve(size_bytes as usize);
        if read_bounded_into_scratch(file, bytes, MAX_TEXT_FILE_BYTES as usize).is_ok()
            && let Some(decoded) = text::decode_notepad_tabstate_bytes(bytes)
        {
            let mut hits = rules.scan_text_with_options(
                target.logical_path,
                &decoded,
                &TextScanOptions {
                    section_label: Some("메모장 임시탭"),
                    file_size: size_bytes,
                    allow_wide_memo: opts.include_wide_memo,
                    custom_keywords: opts.custom_keywords,
                    include_test_files: opts.include_test_files,
                    include_pii: opts.include_pii,
                },
            );
            results.append(&mut hits);
        }
    });
}

fn scan_standard_or_text_file(
    file: &mut File,
    target: &OpenedScanTarget<'_>,
    rules: &RuleEngine,
    opts: &FileScanOptions<'_>,
    results: &mut Vec<RawFinding>,
) {
    let known_doc_or_mail = matches!(
        target.ext,
        "hwp" | "xls" | "doc" | "ppt" | "pdf" | "eml" | "msg" | "one" | "snt"
    );
    let read_limit = if known_doc_or_mail {
        MAX_CONTAINER_FILE_BYTES
    } else {
        MAX_TEXT_FILE_BYTES
    };
    let size_bytes = target.meta.size_bytes;

    with_scratch_read(|bytes| {
        if !read_standard_file_bytes(
            file,
            target.logical_path,
            known_doc_or_mail,
            size_bytes,
            read_limit,
            bytes,
        ) {
            return;
        }
        if encrypted::is_magic_header_only_encrypted(bytes) {
            if opts.include_encrypted
                && let Some(enc_hit) = encrypted::detect_encrypted(target.logical_path, bytes)
            {
                push_encrypted_finding(results, enc_hit);
            }
            return;
        }
        let is_container = encrypted::needs_container_inspection(target.logical_path, bytes);
        if is_container
            && let Some(enc_hit) = encrypted::detect_encrypted(target.logical_path, bytes)
        {
            if opts.include_encrypted {
                push_encrypted_finding(results, enc_hit);
            }
            return;
        }
        if !scan_known_document_bytes(target, bytes, rules, opts, results)
            && !is_container
            && !text::is_likely_binary_header(&bytes[..bytes.len().min(4096)])
        {
            scan_plain_text_bytes(target, bytes, rules, opts, results);
        }
    });
}

fn read_header_prefix(file: &mut File, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut read_total = 0usize;
    while read_total < buf.len() {
        match file.read(&mut buf[read_total..]) {
            Ok(0) => break,
            Ok(n) => read_total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(read_total)
}

fn read_standard_file_bytes(
    file: &mut File,
    logical_path: &Path,
    known_doc_or_mail: bool,
    size_bytes: u64,
    read_limit: u64,
    bytes: &mut Vec<u8>,
) -> bool {
    if !known_doc_or_mail && size_bytes > 8_192 {
        let mut hdr = Zeroizing::new([0u8; 4096]);
        let Ok(n) = read_header_prefix(file, &mut *hdr) else {
            return false;
        };
        let hdr_slice = &hdr[..n];
        if encrypted::is_magic_header_only_encrypted(hdr_slice) {
            bytes.extend_from_slice(hdr_slice);
            return true;
        }
        if encrypted::needs_container_inspection(logical_path, hdr_slice) {
            if size_bytes > MAX_CONTAINER_FILE_BYTES {
                return false;
            }
            bytes.reserve(size_bytes.min(MAX_CONTAINER_FILE_BYTES) as usize);
            bytes.extend_from_slice(hdr_slice);
            return read_bounded_into_scratch(file, bytes, MAX_CONTAINER_FILE_BYTES as usize)
                .is_ok();
        }
        if size_bytes > MAX_TEXT_FILE_BYTES || text::is_likely_binary_header(hdr_slice) {
            return false;
        }
        if let Ok(cap) = usize::try_from(size_bytes.min(read_limit)) {
            bytes.reserve(cap + 1);
        }
        bytes.extend_from_slice(hdr_slice);
        return read_bounded_into_scratch(file, bytes, read_limit as usize).is_ok();
    }
    if let Ok(cap) = usize::try_from(size_bytes.min(read_limit)) {
        bytes.reserve(cap + 1);
    }
    read_bounded_into_scratch(file, bytes, read_limit as usize).is_ok()
}

fn scan_known_document_bytes(
    target: &OpenedScanTarget<'_>,
    bytes: &[u8],
    rules: &RuleEngine,
    opts: &FileScanOptions<'_>,
    results: &mut Vec<RawFinding>,
) -> bool {
    let size_bytes = target.meta.size_bytes;
    match target.ext {
        "hwp" => {
            hwp::for_each_hwp_section(bytes, |label, sec_zero| {
                scan_text_section_into(
                    target,
                    rules,
                    opts,
                    SectionInput {
                        label: &label,
                        text: &sec_zero,
                        file_size: size_bytes,
                        allow_wide_memo: false,
                    },
                    results,
                )
            });
            true
        }
        "xls" | "doc" | "ppt" => {
            ole_strings::for_each_ole_office_section(bytes, |label, sec_zero| {
                scan_text_section_into(
                    target,
                    rules,
                    opts,
                    SectionInput {
                        label: &label,
                        text: &sec_zero,
                        file_size: size_bytes,
                        allow_wide_memo: false,
                    },
                    results,
                )
            });
            true
        }
        "one" => {
            scan_extracted_sections(
                ole_strings::extract_onenote_sections(bytes),
                target,
                (false, opts.include_wide_memo),
                rules,
                opts,
                results,
            );
            true
        }
        "snt" => {
            scan_extracted_sections(
                ole_strings::extract_legacy_sticky_notes_snt(bytes),
                target,
                (true, opts.include_wide_memo),
                rules,
                opts,
                results,
            );
            true
        }
        "eml" => {
            scan_extracted_sections(
                email::extract_eml_sections(bytes),
                target,
                (false, opts.include_wide_memo),
                rules,
                opts,
                results,
            );
            true
        }
        "msg" => {
            scan_extracted_sections(
                email::extract_msg_sections(bytes),
                target,
                (false, opts.include_wide_memo),
                rules,
                opts,
                results,
            );
            true
        }
        "pdf" => {
            scan_extracted_sections(
                pdf::extract_pdf_sections(bytes),
                target,
                (false, false),
                rules,
                opts,
                results,
            );
            true
        }
        _ => false,
    }
}

fn scan_extracted_sections(
    sections: Vec<(String, String)>,
    target: &OpenedScanTarget<'_>,
    (use_section_len, allow_wide_memo): (bool, bool),
    rules: &RuleEngine,
    opts: &FileScanOptions<'_>,
    results: &mut Vec<RawFinding>,
) {
    for (label, section_text) in sections {
        let sec_size = if use_section_len {
            (section_text.len() as u64).max(1)
        } else {
            target.meta.size_bytes
        };
        let sec_zero = Zeroizing::new(section_text);
        if !scan_text_section_into(
            target,
            rules,
            opts,
            SectionInput {
                label: &label,
                text: &sec_zero,
                file_size: sec_size,
                allow_wide_memo,
            },
            results,
        ) {
            break;
        }
    }
}

struct SectionInput<'a> {
    label: &'a str,
    text: &'a str,
    file_size: u64,
    allow_wide_memo: bool,
}

fn scan_text_section_into(
    target: &OpenedScanTarget<'_>,
    rules: &RuleEngine,
    opts: &FileScanOptions<'_>,
    section: SectionInput<'_>,
    results: &mut Vec<RawFinding>,
) -> bool {
    if results.len() >= 64 {
        return false;
    }
    let mut hits = rules.scan_text_with_options(
        target.logical_path,
        section.text,
        &TextScanOptions {
            section_label: Some(section.label),
            file_size: section.file_size,
            allow_wide_memo: section.allow_wide_memo,
            custom_keywords: opts.custom_keywords,
            include_test_files: opts.include_test_files,
            include_pii: opts.include_pii,
        },
    );
    results.append(&mut hits);
    results.len() < 64
}

fn scan_plain_text_bytes(
    target: &OpenedScanTarget<'_>,
    bytes: &[u8],
    rules: &RuleEngine,
    opts: &FileScanOptions<'_>,
    results: &mut Vec<RawFinding>,
) {
    let allow_tabular_pii = !matches!(
        target.ext,
        "html" | "htm" | "css" | "svg" | "xml" | "json" | "yaml" | "yml" | "toml" | "rs" | "py"
            | "js" | "ts" | "tsx" | "jsx" | "go" | "java" | "c" | "cpp" | "h" | "hpp" | "cs"
            | "php" | "rb" | "sh" | "ps1" | "bat" | "sql" | "vue" | "svelte"
    );
    let is_utf16_bom = bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF]);
    let mut borrowed_utf8: Option<&str> = None;
    let mut hint: Option<TextPrefilterHint> = None;

    if !is_utf16_bom {
        if memchr::memchr(0, bytes).is_some() {
            return;
        }
        let first_mat = if rules.has_keywordless_pack_rules() {
            None
        } else {
            Some(rules.find_first_prefilter_match(bytes))
        };
        let fast_reject_eligible = !opts.include_wide_memo
            && opts.custom_keywords.is_empty()
            && !rules.has_keywordless_pack_rules();
        let mut precomputed_pii: Option<PiiPrecheckResult> = None;
        let utf8_res = std::str::from_utf8(bytes);
        if fast_reject_eligible && matches!(first_mat, Some(None)) {
            let pii_res = if opts.include_pii {
                let r = scan_pii_prefilter_bytes_for_surface(bytes, allow_tabular_pii);
                let hit = r.any_for_surface(allow_tabular_pii);
                precomputed_pii = Some(r);
                hit
            } else {
                false
            };
            if !pii_res && utf8_res.is_ok() {
                return;
            }
        }
        if let Ok(full_str) = utf8_res {
            let stripped = full_str.strip_prefix('\u{FEFF}');
            let no_bom = stripped.is_none();
            borrowed_utf8 = Some(stripped.unwrap_or(full_str));
            if no_bom {
                hint = Some(TextPrefilterHint {
                    first_secret_match: first_mat,
                    pii: precomputed_pii,
                });
            }
        }
    }

    let owned_decoded;
    let decoded_str: &str = match borrowed_utf8 {
        Some(s) => s,
        None => {
            let Some(dec) = text::decode_text_bytes(bytes) else {
                return;
            };
            owned_decoded = dec;
            &owned_decoded
        }
    };
    let redacted_rs = if target.ext == "rs" && !opts.include_test_files {
        blank_rust_test_ranges(decoded_str)
    } else {
        None
    };
    let (scan_body, effective_hint): (&str, Option<TextPrefilterHint>) = match redacted_rs {
        Some(ref z) => (z.as_str(), None),
        None => (decoded_str, hint),
    };
    let sec_label = is_ide_backup_file(target.logical_path).then_some("IDE 미저장 백업");
    let mut hits = rules.scan_text_with_hint(
        target.logical_path,
        scan_body,
        &TextScanOptions {
            section_label: sec_label,
            file_size: target.meta.size_bytes,
            allow_wide_memo: opts.include_wide_memo,
            custom_keywords: opts.custom_keywords,
            include_test_files: opts.include_test_files,
            include_pii: opts.include_pii,
        },
        effective_hint,
    );
    let has_actionable = !results.is_empty() || !hits.is_empty();
    results.append(&mut hits);

    if opts.include_wide_memo
        && let Some(memo_hit) = check_manual_review_memo(
            target.logical_path,
            target.meta.size_bytes,
            target.meta.modified_epoch,
            scan_body,
            has_actionable,
        )
    {
        results.push(memo_hit);
    }
}

fn finalize_findings(recycle_orig: Option<&str>, results: Vec<RawFinding>) -> Vec<RawFinding> {
    let mut deduped = deduplicate_findings(results);
    if deduped
        .iter()
        .any(|f| f.category == FindingCategory::PersonalInfo && f.rule_id != "pii.personal_doc_filename")
    {
        deduped.retain(|f| f.rule_id != "pii.personal_doc_filename");
    }
    if !deduped.is_empty()
        && let Some(orig) = recycle_orig
    {
        for item in &mut deduped {
            item.location = format!("휴지통(원래 위치: {orig}) · {}", item.location);
        }
    }
    deduped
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

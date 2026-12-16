use std::io::{Cursor, Read, Seek, SeekFrom};
use std::path::Path;

use zeroize::Zeroizing;
use zip::ZipArchive;

use crate::extractors::{encrypted, hwp, ole_strings, ooxml, pdf, text};
use crate::model::{FindingCategory, RawFinding};
use crate::rules::{RuleEngine, TextScanOptions};

const MAX_ZIP_INSPECT_ENTRIES: usize = 128;
const MAX_ZIP_CD_ENTRIES: usize = 20_000;
const MAX_SINGLE_ENTRY_BYTES: u64 = 2 * 1024 * 1024;
const MAX_CUMULATIVE_ZIP_BYTES: usize = 4 * 1024 * 1024;

const MAX_ZIP_FAST_EOCD_TAIL: u64 = 1024;
const MAX_ZIP_FULL_EOCD_TAIL: u64 = 65_557;

fn probe_zip_eocd_tail<R: Read + Seek>(
    reader: &mut R,
    tail_len: u64,
    tail_buf: &mut Vec<u8>,
) -> Option<bool> {
    if reader.seek(SeekFrom::End(-(tail_len as i64))).is_err() {
        return Some(false);
    }
    tail_buf.clear();
    if reader.take(tail_len).read_to_end(tail_buf).is_err() || tail_buf.len() < 22 {
        return Some(false);
    }
    let max_start = tail_buf.len() - 22;
    for pos in (0..=max_start).rev() {
        if tail_buf[pos..pos + 4] == [0x50, 0x4b, 0x05, 0x06] {
            let comment_len = u16::from_le_bytes([tail_buf[pos + 20], tail_buf[pos + 21]]) as usize;
            if pos + 22 + comment_len == tail_buf.len() {
                let total_entries =
                    u16::from_le_bytes([tail_buf[pos + 10], tail_buf[pos + 11]]) as usize;
                if total_entries == 0xFFFF {
                    return Some(false);
                }
                return Some(total_entries <= MAX_ZIP_CD_ENTRIES);
            }
        }
    }
    None
}

/// Verifies from the ZIP End-of-Central-Directory record at EOF that total central directory
/// entry count stays within `MAX_ZIP_CD_ENTRIES` before `ZipArchive::new` allocates entry vectors.
pub fn check_zip_central_directory_bounds<R: Read + Seek>(reader: &mut R, size_bytes: u64) -> bool {
    if size_bytes < 22 {
        return false;
    }
    let fast_len = size_bytes.min(MAX_ZIP_FAST_EOCD_TAIL);
    let mut tail = Vec::with_capacity(fast_len as usize);
    let verdict = match probe_zip_eocd_tail(reader, fast_len, &mut tail) {
        Some(ok) => ok,
        None if size_bytes > MAX_ZIP_FAST_EOCD_TAIL => {
            let full_len = size_bytes.min(MAX_ZIP_FULL_EOCD_TAIL);
            tail.reserve((full_len as usize).saturating_sub(tail.capacity()));
            probe_zip_eocd_tail(reader, full_len, &mut tail).unwrap_or(true)
        }
        None => true,
    };
    let _ = reader.seek(SeekFrom::Start(0));
    verdict
}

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

struct ZipScanCtx<'a> {
    rules: &'a RuleEngine,
    include_encrypted: bool,
    include_pii: bool,
    custom_keywords: &'a [String],
    include_wide_memo: bool,
}

pub fn scan_zip_archive<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    rules: &RuleEngine,
    include_encrypted: bool,
    custom_keywords: &[String],
    include_wide_memo: bool,
) -> Vec<RawFinding> {
    scan_zip_archive_with_pii(
        archive,
        rules,
        include_encrypted,
        true,
        custom_keywords,
        include_wide_memo,
    )
}

pub fn scan_zip_archive_with_pii<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    rules: &RuleEngine,
    include_encrypted: bool,
    include_pii: bool,
    custom_keywords: &[String],
    include_wide_memo: bool,
) -> Vec<RawFinding> {
    let ctx = ZipScanCtx {
        rules,
        include_encrypted,
        include_pii,
        custom_keywords,
        include_wide_memo,
    };
    let mut findings = Vec::new();
    let mut cumulative_bytes: usize = 0;
    let limit = archive.len().min(MAX_ZIP_INSPECT_ENTRIES);

    for idx in 0..limit {
        if findings.len() >= 64 || cumulative_bytes >= MAX_CUMULATIVE_ZIP_BYTES {
            break;
        }
        let Some((entry_name, inner_ext, uncomp_size)) =
            inspect_zip_entry_meta(archive, idx, &ctx, &mut findings)
        else {
            continue;
        };
        let Ok(mut entry) = archive.by_index(idx) else {
            continue;
        };
        let remaining_budget = (MAX_CUMULATIVE_ZIP_BYTES - cumulative_bytes) as u64;
        let read_cap = MAX_SINGLE_ENTRY_BYTES.min(remaining_budget);
        let mut entry_bytes =
            Zeroizing::new(Vec::with_capacity(uncomp_size.min(read_cap) as usize));
        if crate::extractors::read_bounded_into_zeroizing(
            &mut entry,
            &mut entry_bytes,
            read_cap as usize,
        )
        .is_err()
        {
            continue;
        }
        cumulative_bytes += entry_bytes.len();

        let inner_path = Path::new(&entry_name);
        scan_zip_entry_bytes(
            &ctx,
            &entry_name,
            inner_path,
            &inner_ext,
            &entry_bytes,
            &mut findings,
        );
    }

    findings
}

fn inspect_zip_entry_meta<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    idx: usize,
    ctx: &ZipScanCtx<'_>,
    findings: &mut Vec<RawFinding>,
) -> Option<(String, String, u64)> {
    let (entry_name, is_dir, is_enc, uncomp_size) = {
        let raw = archive.by_index_raw(idx).ok()?;
        let name_cow = raw.name().ok()?;
        (
            name_cow.into_owned(),
            raw.is_dir(),
            raw.encrypted(),
            raw.size(),
        )
    };
    if is_dir || is_enc {
        return None;
    }
    let inner_path = Path::new(&entry_name);
    if let Some(mut name_hit) = ctx
        .rules
        .scan_filename_with_options(inner_path, ctx.include_pii)
    {
        name_hit.location = format!("ZIP 내부: {entry_name}");
        findings.push(name_hit);
    }
    if uncomp_size == 0 || uncomp_size > MAX_SINGLE_ENTRY_BYTES {
        return None;
    }
    let inner_ext = inner_path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();
    should_inspect_zip_entry(inner_path, &inner_ext).then_some((entry_name, inner_ext, uncomp_size))
}

fn scan_zip_entry_bytes(
    ctx: &ZipScanCtx<'_>,
    entry_name: &str,
    inner_path: &Path,
    inner_ext: &str,
    entry_bytes: &[u8],
    findings: &mut Vec<RawFinding>,
) {
    if let Some(enc_hit) = encrypted::detect_encrypted(inner_path, entry_bytes) {
        if ctx.include_encrypted {
            findings.push(RawFinding {
                severity: enc_hit.severity,
                category: FindingCategory::EncryptedFile,
                rule_id: enc_hit.rule_id.to_string(),
                rule_name: enc_hit.rule_name.to_string(),
                location: format!("ZIP 내부 암호화 파일: {entry_name}"),
                masked_match: enc_hit.detail,
                paired_id: None,
                remediation_hint:
                    "긴급 공지에 따라 압축 내부의 암호화된 파일 비밀번호를 교체하고 정리하세요."
                        .to_string(),
                secret_fp: None,
            });
        }
        return;
    }

    let prefix = format!("ZIP({entry_name})");
    if scan_zip_document_sections(ctx, inner_path, inner_ext, &prefix, entry_bytes, findings) {
        return;
    }
    if !matches!(
        inner_ext,
        "kdbx" | "gpg" | "pgp" | "age" | "p12" | "pfx" | "jks" | "keystore"
    ) && let Some(decoded) = text::decode_text_bytes(entry_bytes)
    {
        let mut hits = ctx.rules.scan_text_with_options(
            inner_path,
            &decoded,
            &TextScanOptions {
                section_label: Some(&prefix),
                file_size: entry_bytes.len() as u64,
                allow_wide_memo: ctx.include_wide_memo,
                custom_keywords: ctx.custom_keywords,
                include_test_files: true,
                include_pii: ctx.include_pii,
            },
        );
        findings.append(&mut hits);
    }
}

fn handle_zip_doc_section(
    ctx: &ZipScanCtx<'_>,
    inner_path: &Path,
    prefix: &str,
    entry_len: u64,
    sec_label: &str,
    sec_zero: &Zeroizing<String>,
    findings: &mut Vec<RawFinding>,
) -> bool {
    if findings.len() >= 64 {
        return false;
    }
    let combined_label = format!("{prefix} · {sec_label}");
    let mut hits = ctx.rules.scan_text_with_options(
        inner_path,
        sec_zero,
        &TextScanOptions {
            section_label: Some(&combined_label),
            file_size: entry_len,
            allow_wide_memo: false,
            custom_keywords: ctx.custom_keywords,
            include_test_files: true,
            include_pii: ctx.include_pii,
        },
    );
    findings.append(&mut hits);
    findings.len() < 64
}

fn scan_zip_document_sections(
    ctx: &ZipScanCtx<'_>,
    inner_path: &Path,
    inner_ext: &str,
    prefix: &str,
    entry_bytes: &[u8],
    findings: &mut Vec<RawFinding>,
) -> bool {
    let entry_len = entry_bytes.len() as u64;
    if matches!(inner_ext, "xlsx" | "docx" | "pptx" | "hwpx") {
        ooxml::for_each_ooxml_section(entry_bytes, inner_ext, |sec_label, sec_zero| {
            handle_zip_doc_section(
                ctx, inner_path, prefix, entry_len, &sec_label, &sec_zero, findings,
            )
        });
        return true;
    }
    if inner_ext == "hwp" {
        hwp::for_each_hwp_section(entry_bytes, |sec_label, sec_zero| {
            handle_zip_doc_section(
                ctx, inner_path, prefix, entry_len, &sec_label, &sec_zero, findings,
            )
        });
        return true;
    }
    if matches!(inner_ext, "xls" | "doc" | "ppt") {
        ole_strings::for_each_ole_office_section(entry_bytes, |sec_label, sec_zero| {
            handle_zip_doc_section(
                ctx, inner_path, prefix, entry_len, &sec_label, &sec_zero, findings,
            )
        });
        return true;
    }
    if inner_ext == "pdf" {
        for (sec_label, sec_text) in pdf::extract_pdf_sections(entry_bytes) {
            let sec_zero = Zeroizing::new(sec_text);
            if !handle_zip_doc_section(
                ctx, inner_path, prefix, entry_len, &sec_label, &sec_zero, findings,
            ) {
                break;
            }
        }
        return true;
    }
    false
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

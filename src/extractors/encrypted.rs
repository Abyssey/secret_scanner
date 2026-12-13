use std::io::{Cursor, Read};
use std::path::Path;

use crate::model::Severity;

const MAX_ZIP_ENTRIES: usize = 512;

#[derive(Debug, Clone)]
pub struct EncryptedHit {
    pub rule_id: &'static str,
    pub rule_name: &'static str,
    pub severity: Severity,
    pub detail: String,
}

pub fn needs_container_inspection(path: &Path, header: &[u8]) -> bool {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();

    if matches!(
        ext.as_str(),
        "kdbx"
            | "xlsx"
            | "docx"
            | "pptx"
            | "xls"
            | "doc"
            | "ppt"
            | "hwp"
            | "hwpx"
            | "pdf"
            | "zip"
            | "7z"
            | "rar"
            | "gpg"
            | "pgp"
            | "age"
    ) {
        return true;
    }

    is_ole2(header)
        || is_zip(header)
        || is_pdf(header)
        || is_kdbx(header)
        || is_7z(header)
        || is_rar(header)
}

pub fn detect_encrypted(path: &Path, bytes: &[u8]) -> Option<EncryptedHit> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();

    // 1. KeePass vault (.kdbx)
    if is_kdbx(bytes) || ext == "kdbx" {
        return Some(EncryptedHit {
            rule_id: "enc.kdbx",
            rule_name: "KeePass 암호화 패스워드 금고 (.kdbx)",
            severity: Severity::Critical,
            detail: "KeePass 금고 파일 헤더 감지됨".to_string(),
        });
    }

    // 2. OLE2 Compound File (.xlsx/.docx/.pptx encrypted, legacy .xls/.doc, .hwp 5.0)
    if is_ole2(bytes)
        && let Some(hit) = detect_encrypted_ole2(bytes)
    {
        return Some(hit);
    }

    // 3. ZIP / HWPX / OOXML container
    if is_zip(bytes)
        && let Some(hit) = detect_encrypted_zip(bytes, &ext)
    {
        return Some(hit);
    }

    // 4. PDF (/Encrypt dictionary)
    if is_pdf(bytes) && is_pdf_encrypted(bytes) {
        return Some(EncryptedHit {
            rule_id: "enc.pdf",
            rule_name: "암호화된 PDF 문서 (비밀번호 보호됨)",
            severity: Severity::High,
            detail: "PDF /Encrypt 암호화 객체 감지됨".to_string(),
        });
    }

    // 5. 7z archive with 7zAES codec ID (06 F1 07 01)
    if is_7z(bytes) && is_7z_encrypted(bytes) {
        return Some(EncryptedHit {
            rule_id: "enc.7z",
            rule_name: "암호화된 7z 압축파일 (비밀번호 보호됨)",
            severity: Severity::High,
            detail: "7z AES-256 암호화 코덱 감지됨".to_string(),
        });
    }

    // 6. RAR4 / RAR5 encrypted archive
    if is_rar(bytes) && is_rar_encrypted(bytes) {
        return Some(EncryptedHit {
            rule_id: "enc.rar",
            rule_name: "암호화된 RAR 압축파일 (비밀번호 보호됨)",
            severity: Severity::High,
            detail: "RAR 암호화 헤더 플래그 감지됨".to_string(),
        });
    }

    // 7. PGP / GPG / Age encrypted files
    if let Some(hit) = detect_pgp_or_age(&ext, bytes) {
        return Some(hit);
    }

    None
}

fn is_kdbx(b: &[u8]) -> bool {
    b.starts_with(&[0x03, 0xD9, 0xA2, 0x9A])
}

fn is_ole2(b: &[u8]) -> bool {
    b.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1])
}

fn is_zip(b: &[u8]) -> bool {
    b.starts_with(&[0x50, 0x4B, 0x03, 0x04]) || b.starts_with(&[0x50, 0x4B, 0x05, 0x06])
}

fn is_pdf(b: &[u8]) -> bool {
    b.starts_with(b"%PDF-")
}

fn is_7z(b: &[u8]) -> bool {
    b.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C])
}

fn is_rar(b: &[u8]) -> bool {
    b.starts_with(&[0x52, 0x61, 0x72, 0x21, 0x1A, 0x07])
}

fn detect_encrypted_ole2(bytes: &[u8]) -> Option<EncryptedHit> {
    let mut comp = cfb::CompoundFile::open(Cursor::new(bytes)).ok()?;

    let mut has_encryption_info = false;
    let mut has_file_header = false;
    let mut workbook_path: Option<std::path::PathBuf> = None;
    let mut word_path: Option<std::path::PathBuf> = None;

    for entry in comp.walk() {
        if !entry.is_stream() {
            continue;
        }
        let name = entry.name();
        if name.eq_ignore_ascii_case("EncryptionInfo")
            || name.eq_ignore_ascii_case("EncryptedPackage")
        {
            has_encryption_info = true;
            break;
        }
        if name == "FileHeader" {
            has_file_header = true;
        } else if name.eq_ignore_ascii_case("Workbook") || name.eq_ignore_ascii_case("Book") {
            workbook_path = Some(entry.path().to_path_buf());
        } else if name == "WordDocument" {
            word_path = Some(entry.path().to_path_buf());
        }
    }

    if has_encryption_info {
        return Some(EncryptedHit {
            rule_id: "enc.office_ooxml",
            rule_name: "암호화된 Microsoft Office 파일 (비밀번호 보호됨)",
            severity: Severity::Critical,
            detail: "OLE2 EncryptionInfo/EncryptedPackage 스트림 감지됨".to_string(),
        });
    }

    if has_file_header && let Ok(mut stream) = comp.open_stream("/FileHeader") {
        let mut hdr = [0u8; 64];
        if let Ok(n) = stream.read(&mut hdr)
            && n >= 40
            && hdr.starts_with(b"HWP Document File")
        {
            let flags = u32::from_le_bytes([hdr[36], hdr[37], hdr[38], hdr[39]]);
            if (flags & 0x02) != 0 {
                return Some(EncryptedHit {
                    rule_id: "enc.hwp",
                    rule_name: "암호화된 한글 문서 (.hwp 비밀번호 설정됨)",
                    severity: Severity::Critical,
                    detail: "HWP FileHeader 암호화 플래그(0x02) 감지됨".to_string(),
                });
            }
        }
    }

    if let Some(wb_path) = workbook_path
        && let Ok(stream) = comp.open_stream(wb_path)
    {
        let mut buf = Vec::new();
        let _ = stream.take(32_768).read_to_end(&mut buf);
        if biff_has_filepass(&buf) {
            return Some(EncryptedHit {
                rule_id: "enc.xls_biff",
                rule_name: "암호화된 구형 Excel 파일 (.xls)",
                severity: Severity::Critical,
                detail: "Excel BIFF FILEPASS 레코드 감지됨".to_string(),
            });
        }
    }

    if let Some(wd_path) = word_path
        && let Ok(mut stream) = comp.open_stream(wd_path)
    {
        let mut fib = [0u8; 16];
        if let Ok(n) = stream.read(&mut fib)
            && n >= 12
            && (fib[11] & 0x01) != 0
        {
            return Some(EncryptedHit {
                rule_id: "enc.doc_fib",
                rule_name: "암호화된 구형 Word 파일 (.doc)",
                severity: Severity::Critical,
                detail: "Word FIB fEncrypted 플래그 감지됨".to_string(),
            });
        }
    }

    None
}

fn biff_has_filepass(data: &[u8]) -> bool {
    let mut offset = 0usize;
    while offset + 4 <= data.len() {
        let rec_id = u16::from_le_bytes([data[offset], data[offset + 1]]);
        let rec_len = u16::from_le_bytes([data[offset + 2], data[offset + 3]]) as usize;
        if rec_id == 0x002F {
            return true;
        }
        if rec_id == 0x000A {
            // EOF
            break;
        }
        let next = offset.saturating_add(4).saturating_add(rec_len);
        if next <= offset {
            break;
        }
        offset = next;
    }
    false
}

fn detect_encrypted_zip(bytes: &[u8], ext: &str) -> Option<EncryptedHit> {
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).ok()?;
    let limit = archive.len().min(MAX_ZIP_ENTRIES);

    let mut manifest_encrypted = false;
    let mut has_encrypted_entry = false;

    for i in 0..limit {
        let Ok(raw) = archive.by_index_raw(i) else {
            continue;
        };
        let Ok(name_cow) = raw.name() else {
            continue;
        };
        let name = name_cow.into_owned();
        if raw.encrypted() {
            has_encrypted_entry = true;
            break;
        }
        if name.eq_ignore_ascii_case("EncryptionInfo")
            || name.eq_ignore_ascii_case("EncryptedPackage")
        {
            return Some(EncryptedHit {
                rule_id: "enc.office_zip",
                rule_name: "암호화된 Office 문서 (비밀번호 보호됨)",
                severity: Severity::Critical,
                detail: "EncryptedPackage 엔트리 감지됨".to_string(),
            });
        }
        if name.eq_ignore_ascii_case("META-INF/manifest.xml") {
            drop(raw);
            if let Ok(entry) = archive.by_index(i) {
                let mut manifest = String::new();
                let _ = entry.take(262_144).read_to_string(&mut manifest);
                if manifest.contains("encryption-data") || manifest.contains("EncryptionData") {
                    manifest_encrypted = true;
                    break;
                }
            }
        }
    }

    if manifest_encrypted {
        let rule_name = if ext == "hwpx" {
            "암호화된 한글 문서 (.hwpx 비밀번호 설정됨)"
        } else {
            "암호화된 문서 파일 (비밀번호 설정됨)"
        };
        return Some(EncryptedHit {
            rule_id: "enc.hwpx_manifest",
            rule_name,
            severity: Severity::Critical,
            detail: "META-INF/manifest.xml encryption-data 감지됨".to_string(),
        });
    }

    if has_encrypted_entry {
        return Some(EncryptedHit {
            rule_id: "enc.zip",
            rule_name: "암호화된 ZIP 압축파일 (비밀번호 보호됨)",
            severity: Severity::High,
            detail: "ZIP 엔트리 암호화 비트(Flag bit 0) 감지됨".to_string(),
        });
    }

    None
}

fn is_pdf_encrypted(bytes: &[u8]) -> bool {
    let needle = b"/Encrypt";
    for (idx, w) in bytes.windows(needle.len()).enumerate() {
        if w == needle {
            let next = bytes.get(idx + needle.len()).copied();
            if !matches!(next, Some(b) if b.is_ascii_alphabetic()) {
                return true;
            }
        }
    }
    false
}

fn is_7z_encrypted(bytes: &[u8]) -> bool {
    // AES-256 codec ID in 7z (06 F1 07 01)
    bytes.windows(4).any(|w| w == [0x06, 0xF1, 0x07, 0x01])
}

fn is_rar_encrypted(bytes: &[u8]) -> bool {
    if bytes.len() < 12 {
        return false;
    }
    // RAR5 signature: 52 61 72 21 1A 07 01 00
    if bytes.get(6..8) == Some(&[0x01, 0x00]) {
        // First block after 8-byte signature: 4-byte CRC32 + vint header_size + vint header_type
        // Header type 4 == HEAD_CRYPT (archive header encryption)
        if bytes.len() > 14 && bytes[13] == 0x04 {
            return true;
        }
        // Also inspect block flags for encryption markers in small headers
        if bytes.windows(2).any(|w| w == [0x04, 0x01]) && bytes.len() < 1024 {
            return true;
        }
        return false;
    }
    // RAR4 signature: 52 61 72 21 1A 07 00
    if bytes.get(6) == Some(&0x00) && bytes.len() >= 20 {
        // Archive header starts at offset 7: CRC(2) + TYPE(1=0x73) + FLAGS(2)
        if bytes[9] == 0x73 {
            let flags = u16::from_le_bytes([bytes[10], bytes[11]]);
            if (flags & 0x0080) != 0 {
                return true;
            }
        }
        // Scan first few block headers for File Header (0x74) with LHD_PASSWORD (0x0004)
        let mut pos = 7usize;
        for _ in 0..8 {
            if pos + 7 > bytes.len() {
                break;
            }
            let htype = bytes[pos + 2];
            let flags = u16::from_le_bytes([bytes[pos + 3], bytes[pos + 4]]);
            let hsize = u16::from_le_bytes([bytes[pos + 5], bytes[pos + 6]]) as usize;
            if htype == 0x74 && (flags & 0x0004) != 0 {
                return true;
            }
            if hsize < 7 {
                break;
            }
            pos = pos.saturating_add(hsize);
            if htype == 0x74 && pos + 4 <= bytes.len() {
                let pack_size = u32::from_le_bytes([
                    bytes[pos - hsize + 7],
                    bytes[pos - hsize + 8],
                    bytes[pos - hsize + 9],
                    bytes[pos - hsize + 10],
                ]) as usize;
                pos = pos.saturating_add(pack_size);
            }
        }
    }
    false
}

fn detect_pgp_or_age(ext: &str, bytes: &[u8]) -> Option<EncryptedHit> {
    if bytes.starts_with(b"age-encryption.org/v1") || ext == "age" {
        return Some(EncryptedHit {
            rule_id: "enc.age",
            rule_name: "암호화된 파일 (age)",
            severity: Severity::High,
            detail: "age-encryption.org 헤더 감지됨".to_string(),
        });
    }
    let head = &bytes[..bytes.len().min(512)];
    let head_no_bom = head.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(head);
    let trimmed_start = head_no_bom
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map_or(&[][..], |idx| &head_no_bom[idx..]);
    let is_source_or_doc_ext = matches!(
        ext,
        "rs" | "py"
            | "js"
            | "ts"
            | "tsx"
            | "jsx"
            | "go"
            | "java"
            | "c"
            | "cpp"
            | "h"
            | "hpp"
            | "cs"
            | "rb"
            | "php"
            | "md"
            | "html"
            | "htm"
            | "json"
            | "jsonl"
            | "yaml"
            | "yml"
            | "toml"
            | "xml"
            | "log"
    );
    if matches!(ext, "gpg" | "pgp")
        || (!is_source_or_doc_ext && trimmed_start.starts_with(b"-----BEGIN PGP MESSAGE-----"))
    {
        return Some(EncryptedHit {
            rule_id: "enc.pgp",
            rule_name: "암호화된 파일 (PGP/GPG)",
            severity: Severity::High,
            detail: "PGP/GPG 암호화 파일 감지됨".to_string(),
        });
    }
    None
}

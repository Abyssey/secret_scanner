use std::io::{Cursor, Read, Seek, SeekFrom};
use std::path::Path;

use memchr::memmem;

use crate::model::Severity;

const MAX_ZIP_ENTRIES: usize = 512;

#[derive(Debug, Clone)]
pub struct EncryptedHit {
    pub rule_id: &'static str,
    pub rule_name: &'static str,
    pub severity: Severity,
    pub detail: String,
}

pub fn is_header_only_encrypted_ext(ext: &str) -> bool {
    matches!(ext, "kdbx" | "age" | "gpg" | "pgp" | "rar" | "7z")
}

pub fn is_magic_header_only_encrypted(header: &[u8]) -> bool {
    is_kdbx(header) || is_7z(header) || is_rar(header)
}

pub fn detect_7z_encrypted_seek(
    file: &mut std::fs::File,
    header: &[u8],
    size_bytes: u64,
) -> Option<EncryptedHit> {
    if !is_7z(header) {
        return None;
    }
    if is_7z_encrypted(header) {
        return Some(EncryptedHit {
            rule_id: "enc.7z",
            rule_name: "암호화된 7z 압축파일 (비밀번호 보호됨)",
            severity: Severity::High,
            detail: "7z AES-256 암호화 코덱 감지됨".to_string(),
        });
    }
    if header.len() >= 32 {
        let next_hdr_offset = u64::from_le_bytes([
            header[12], header[13], header[14], header[15], header[16], header[17], header[18],
            header[19],
        ]);
        let next_hdr_size = u64::from_le_bytes([
            header[20], header[21], header[22], header[23], header[24], header[25], header[26],
            header[27],
        ]);
        if let Some(footer_pos) = 32u64.checked_add(next_hdr_offset)
            && next_hdr_size > 0
            && footer_pos < size_bytes
            && file.seek(SeekFrom::Start(footer_pos)).is_ok()
        {
            let cap = next_hdr_size.min(65_536);
            let mut footer = Vec::with_capacity(cap as usize);
            if file.take(cap).read_to_end(&mut footer).is_ok() && is_7z_encrypted(&footer) {
                return Some(EncryptedHit {
                    rule_id: "enc.7z",
                    rule_name: "암호화된 7z 압축파일 (비밀번호 보호됨)",
                    severity: Severity::High,
                    detail: "7z AES-256 암호화 코덱(푸터 헤더) 감지됨".to_string(),
                });
            }
        }
    }
    None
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

pub fn is_ole2(b: &[u8]) -> bool {
    b.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1])
}

pub fn is_zip(b: &[u8]) -> bool {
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
    detect_encrypted_zip_archive(&mut archive, ext)
}

pub fn detect_encrypted_zip_archive<R: Read + Seek>(
    archive: &mut zip::ZipArchive<R>,
    ext: &str,
) -> Option<EncryptedHit> {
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
    let finder = memmem::Finder::new(needle);
    let mut pos = 0usize;
    while let Some(rel) = finder.find(&bytes[pos..]) {
        let idx = pos + rel;
        let next = bytes.get(idx + needle.len()).copied();
        if !matches!(next, Some(b) if b.is_ascii_alphabetic()) {
            return true;
        }
        pos = idx + needle.len();
    }
    false
}

fn is_7z_encrypted(bytes: &[u8]) -> bool {
    // AES-256 codec ID in 7z (06 F1 07 01)
    memmem::find(bytes, &[0x06, 0xF1, 0x07, 0x01]).is_some()
}

fn read_rar5_vint(bytes: &[u8]) -> Option<(u64, usize)> {
    let mut val = 0u64;
    for (idx, &b) in bytes.iter().take(10).enumerate() {
        val |= u64::from(b & 0x7F) << (idx * 7);
        if (b & 0x80) == 0 {
            return Some((val, idx + 1));
        }
    }
    None
}

fn is_rar_encrypted(bytes: &[u8]) -> bool {
    if bytes.len() < 12 {
        return false;
    }
    // RAR5 signature: 52 61 72 21 1A 07 01 00
    if bytes.get(6..8) == Some(&[0x01, 0x00]) {
        let mut pos = 8usize;
        for _ in 0..8 {
            if pos + 4 >= bytes.len() {
                break;
            }
            pos += 4; // header CRC32
            let Some((hdr_size_u64, sz_len)) = read_rar5_vint(&bytes[pos..]) else {
                break;
            };
            pos += sz_len;
            let Ok(hdr_size) = usize::try_from(hdr_size_u64) else {
                break;
            };
            let Some(hdr_end) = pos.checked_add(hdr_size) else {
                break;
            };
            if hdr_end > bytes.len() {
                break;
            }
            let Some((hdr_type, ty_len)) = read_rar5_vint(&bytes[pos..hdr_end]) else {
                break;
            };
            let mut hpos = pos + ty_len;
            // Header type 4 == HEAD_CRYPT (archive header encryption)
            if hdr_type == 4 {
                return true;
            }
            let Some((hdr_flags, fl_len)) = read_rar5_vint(&bytes[hpos..hdr_end]) else {
                break;
            };
            hpos += fl_len;

            let extra_size = if (hdr_flags & 0x01) != 0 {
                let Some((es, el)) = read_rar5_vint(&bytes[hpos..hdr_end]) else {
                    break;
                };
                hpos += el;
                usize::try_from(es).unwrap_or(0)
            } else {
                0
            };
            let data_size = if (hdr_flags & 0x02) != 0 {
                let Some((ds, _)) = read_rar5_vint(&bytes[hpos..hdr_end]) else {
                    break;
                };
                usize::try_from(ds).unwrap_or(0)
            } else {
                0
            };

            // HEAD_FILE (type 2): inspect extra area for FHEXTRA_CRYPT (record type 1)
            if hdr_type == 2 && extra_size > 0 && extra_size <= hdr_end - hpos {
                let mut epos = hdr_end - extra_size;
                while epos < hdr_end {
                    let Some((rec_sz_u64, rsl)) = read_rar5_vint(&bytes[epos..hdr_end]) else {
                        break;
                    };
                    epos += rsl;
                    let Ok(rec_sz) = usize::try_from(rec_sz_u64) else {
                        break;
                    };
                    let Some(rec_end) = epos.checked_add(rec_sz) else {
                        break;
                    };
                    if rec_end > hdr_end {
                        break;
                    }
                    if let Some((rec_type, _)) = read_rar5_vint(&bytes[epos..rec_end])
                        && rec_type == 1
                    {
                        return true;
                    }
                    epos = rec_end;
                }
            }

            let Some(next_pos) = hdr_end.checked_add(data_size) else {
                break;
            };
            if next_pos <= pos {
                break;
            }
            pos = next_pos;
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

fn is_openpgp_public_keyring(trimmed_start: &[u8]) -> bool {
    if trimmed_start.starts_with(b"-----BEGIN PGP PUBLIC KEY BLOCK-----") {
        return true;
    }
    if let Some(&b0) = trimmed_start.first()
        && (b0 & 0x80) != 0
    {
        let tag = if (b0 & 0x40) != 0 {
            b0 & 0x3F
        } else {
            (b0 >> 2) & 0x0F
        };
        // RFC 4880: Tag 6 = Public-Key Packet, Tag 14 = Public-Subkey Packet
        if tag == 6 || tag == 14 {
            return true;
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
    if is_openpgp_public_keyring(trimmed_start) {
        return None;
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suppresses_pgp_public_keyring_and_unencrypted_rar5_fp() {
        // ASCII armored PGP public key in .gpg file
        let pub_armor = b"-----BEGIN PGP PUBLIC KEY BLOCK-----\nVersion: GnuPG\n";
        assert!(detect_encrypted(Path::new("trusted.gpg"), pub_armor).is_none());

        // Binary OpenPGP Tag 6 (old format: 0x99 = 1001_1001 -> tag 6)
        assert!(detect_encrypted(Path::new("keyring.gpg"), &[0x99, 0x01, 0x0D, 0x04]).is_none());

        // Plaintext RAR5 HEAD_MAIN (type 1) containing [0x04, 0x01] inside body must NOT trigger
        let mut rar5_plain = vec![0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00];
        rar5_plain.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // CRC
        rar5_plain.push(0x04); // hdr_size = 4
        rar5_plain.push(0x01); // hdr_type = 1 (HEAD_MAIN)
        rar5_plain.push(0x00); // hdr_flags = 0
        rar5_plain.extend_from_slice(&[0x04, 0x01]);
        assert!(detect_encrypted(Path::new("plain.rar"), &rar5_plain).is_none());

        // Encrypted RAR5 HEAD_CRYPT (type 4) MUST trigger
        let mut rar5_crypt = vec![0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00];
        rar5_crypt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // CRC
        rar5_crypt.push(0x03); // hdr_size = 3
        rar5_crypt.push(0x04); // hdr_type = 4 (HEAD_CRYPT)
        rar5_crypt.push(0x00); // hdr_flags = 0
        rar5_crypt.push(0x00);
        assert!(detect_encrypted(Path::new("secret.rar"), &rar5_crypt).is_some());
    }
}

#![allow(clippy::too_many_lines, clippy::cognitive_complexity)]

use std::fs;
use std::io::{Cursor, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cfb::CompoundFile;
use flate2::Compression;
use flate2::write::ZlibEncoder;
use secret_scanner::context_filter::is_natural_language_identifier;
use secret_scanner::extractors::email::extract_msg_sections;
use secret_scanner::extractors::ooxml::extract_ooxml_sections;
use secret_scanner::fast_walk::walk_roots_parallel;
use secret_scanner::model::{FindingCategory, ScanPreset, ScanRequest, ScanStatus, Severity};
use secret_scanner::rule_pack::RulePack;
use secret_scanner::rules::{RuleEngine, base62_encode_6, sanitize_paired_id};
use secret_scanner::scanner::{ScannerEngine, configure_process_allocator};
use secret_scanner::targets::resolve_targets;
use secret_scanner::web::LocalWebServer;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

static SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("lsa_it_{label}_{}_{}", std::process::id(), n));
        fs::create_dir_all(&p).expect("create temp dir");
        Self { path: p }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn make_valid_ghp_token() -> String {
    let entropy = "AbCdEf1234567890GhIjKlMnOpQrSt";
    let crc = crc32fast::hash(entropy.as_bytes());
    let suffix = String::from_utf8(base62_encode_6(crc).to_vec()).expect("ascii");
    format!("ghp_{entropy}{suffix}")
}

#[test]
fn scans_env_vendor_keys_and_suppresses_invalid_and_placeholders() {
    let dir = TempDir::new("env");
    let valid_ghp = make_valid_ghp_token();
    let fake_ghp = "ghp_111111111111111111111111111111111111";
    let aws_key = ["AKIA", "9999TESTKEY12345"].concat();
    let db_pass = "S3cr3tP@ss99";
    let openai_key = ["sk", "proj", "AbCdEf1234567890GhIjKlMnOpQrStUvWxYz"].join("-");

    let env_content = format!(
        "AWS_ACCESS_KEY_ID={aws_key}\n\
         GITHUB_TOKEN={valid_ghp}\n\
         FAKE_GH={fake_ghp}\n\
         DATABASE_URL=postgres://admin:{db_pass}@db.internal:5432/prod\n\
         OPENAI_API_KEY={openai_key}\n\
         PASSWORD=changeme\n"
    );
    fs::write(dir.path.join(".env"), env_content).expect("write .env");

    let scanner = ScannerEngine::new();
    let snap = scanner.run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![dir.path.to_string_lossy().into_owned()],
        include_encrypted: true,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: false,
        include_wide_memo: false,
    });

    assert_eq!(snap.status, ScanStatus::Completed);
    let rule_ids: Vec<&str> = snap.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(rule_ids.contains(&"file.env"), "got {rule_ids:?}");
    assert!(
        rule_ids.contains(&"secret.aws_access_key"),
        "got {rule_ids:?}"
    );
    assert!(
        rule_ids.contains(&"secret.github_token"),
        "got {rule_ids:?}"
    );
    assert!(
        rule_ids.contains(&"secret.db_connection_uri"),
        "got {rule_ids:?}"
    );
    assert!(rule_ids.contains(&"secret.openai_key"), "got {rule_ids:?}");
    assert!(
        !rule_ids.contains(&"secret.generic_en_password"),
        "placeholder should be ignored"
    );

    // Verify invalid CRC32 ghp_ token was NOT flagged
    let gh_count = snap
        .findings
        .iter()
        .filter(|f| f.rule_id == "secret.github_token")
        .count();
    assert_eq!(gh_count, 1);

    // Ensure raw secrets NEVER appear in masked_match
    for f in &snap.findings {
        assert!(!f.masked_match.contains(&aws_key));
        assert!(!f.masked_match.contains(&valid_ghp));
        assert!(!f.masked_match.contains(db_pass));
        assert!(!f.masked_match.contains(&openai_key));
    }
}

#[test]
fn scans_cp949_korean_tabular_small_memos_and_recheck() {
    let dir = TempDir::new("korean_memos");
    let desktop = dir.path.join("Desktop");
    fs::create_dir_all(&desktop).expect("create desktop");

    // 1. CP949 encoded Korean password file
    let cp949_secret = "KorP@ss2026!";
    let cp949_text = format!("관리자 비밀번호: {cp949_secret}\r\n");
    let (cp949_bytes, _, _) = encoding_rs::EUC_KR.encode(&cp949_text);
    fs::write(dir.path.join("계정_메모.txt"), &cp949_bytes).expect("write cp949");

    // 2. Tabular header + data row
    let table_secret = "RealPass!2026";
    fs::write(
        dir.path.join("서버목록.txt"),
        format!("시스템\t아이디\t비밀번호\n운영ERP\tadmin\t{table_secret}\n"),
    )
    .expect("write table");

    // 3. Small adjacent memo (IP + root + complex token on next line)
    let adj_secret = "Tricky#2026!";
    let adj_path = dir.path.join("ops_note.txt");
    fs::write(&adj_path, format!("10.20.30.40 root\n{adj_secret}\n")).expect("write adj");

    // 4. Unlabeled raw memo in Desktop (standalone strong token -> Layer C Medium)
    //    + weak unlabeled Desktop memo -> Layer E Info ManualReviewMemo with ZERO content leak
    let raw_secret = "blueSky99!";
    fs::write(
        desktop.join("새 텍스트 문서.txt"),
        format!("{raw_secret}\n"),
    )
    .expect("write raw memo");
    fs::write(desktop.join("메모_약한패턴.txt"), "사과나무 1234\n")
        .expect("write weak unlabeled memo");

    let scanner = ScannerEngine::new();
    let snap = scanner.run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![dir.path.to_string_lossy().into_owned()],
        include_encrypted: true,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: false,
        include_wide_memo: true,
    });

    assert!(
        snap.findings
            .iter()
            .any(|f| f.path.ends_with("계정_메모.txt") && f.rule_id == "secret.generic_ko_password")
    );
    assert!(
        snap.findings
            .iter()
            .any(|f| f.path.ends_with("서버목록.txt") && f.rule_id == "doc.tabular_password_header")
    );
    assert!(snap.findings.iter().any(|f| {
        f.path.ends_with("ops_note.txt")
            && f.rule_id == "memo.adjacent_credential"
            && f.severity == Severity::Medium
    }));

    assert!(
        snap.findings.iter().any(|f| {
            f.path.ends_with("새 텍스트 문서.txt")
                && f.rule_id == "memo.standalone_password_line"
                && f.severity == Severity::Medium
        }),
        "expected unlabeled standalone strong password memo to trigger Layer C Medium"
    );

    let memo_finding = snap
        .findings
        .iter()
        .find(|f| f.path.ends_with("메모_약한패턴.txt"))
        .expect("weak unlabeled desktop memo should be surfaced");
    assert_eq!(memo_finding.severity, Severity::Info);
    assert_eq!(memo_finding.category, FindingCategory::ManualReviewMemo);
    assert!(!memo_finding.masked_match.contains("사과나무"));
    assert!(!memo_finding.masked_match.contains("1234"));

    for f in &snap.findings {
        assert!(!f.masked_match.contains(cp949_secret));
        assert!(!f.masked_match.contains(table_secret));
        assert!(!f.masked_match.contains(adj_secret));
        assert!(!f.masked_match.contains(raw_secret));
    }

    // Delete one file and verify recheck_removed()
    fs::remove_file(&adj_path).expect("delete ops_note.txt");
    let rechecked = scanner.recheck_removed();
    let adj_after = rechecked
        .findings
        .iter()
        .find(|f| f.path.ends_with("ops_note.txt"))
        .unwrap();
    assert!(adj_after.removed);
    let memo_after = rechecked
        .findings
        .iter()
        .find(|f| f.path.ends_with("새 텍스트 문서.txt"))
        .unwrap();
    assert!(!memo_after.removed);
}

#[test]
fn scans_plaintext_ooxml_hwp_and_pdf_documents() {
    let dir = TempDir::new("docs");

    // 1. Plaintext .xlsx
    {
        let mut buf = Vec::new();
        {
            let mut zw = ZipWriter::new(Cursor::new(&mut buf));
            let opts = SimpleFileOptions::default();
            zw.start_file("xl/sharedStrings.xml", opts).unwrap();
            zw.write_all(
                br#"<?xml version="1.0" encoding="UTF-8"?>
                <sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
                  <si><t>DB_PASSWORD=XlsxS3cr3t!99</t></si>
                  <si><t>admin</t></si>
                </sst>"#,
            )
            .unwrap();
            zw.start_file("xl/worksheets/sheet1.xml", opts).unwrap();
            zw.write_all(
                br#"<?xml version="1.0" encoding="UTF-8"?>
                <worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
                  <sheetData>
                    <row r="1"><c r="A1" t="s"><v>1</v></c><c r="B1" t="s"><v>0</v></c></row>
                  </sheetData>
                </worksheet>"#,
            )
            .unwrap();
            zw.finish().unwrap();
        }
        fs::write(dir.path.join("accounts.xlsx"), buf).unwrap();
    }

    // 2. Plaintext .docx
    {
        let mut buf = Vec::new();
        {
            let mut zw = ZipWriter::new(Cursor::new(&mut buf));
            let opts = SimpleFileOptions::default();
            zw.start_file("word/document.xml", opts).unwrap();
            zw.write_all(
                r#"<?xml version="1.0" encoding="UTF-8"?>
                <w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
                  <w:body><w:p><w:r><w:t>관리자 비밀번호: DocxP@ss2026!</w:t></w:r></w:p></w:body>
                </w:document>"#
                    .as_bytes(),
            )
            .unwrap();
            zw.finish().unwrap();
        }
        fs::write(dir.path.join("handover.docx"), buf).unwrap();
    }

    // 3. Plaintext .hwpx
    {
        let mut buf = Vec::new();
        {
            let mut zw = ZipWriter::new(Cursor::new(&mut buf));
            let opts = SimpleFileOptions::default();
            zw.start_file("META-INF/manifest.xml", opts).unwrap();
            zw.write_all(br#"<?xml version="1.0"?><manifest/>"#)
                .unwrap();
            zw.start_file("Contents/section0.xml", opts).unwrap();
            zw.write_all(
                r#"<?xml version="1.0" encoding="UTF-8"?>
                <hs:sec xmlns:hs="http://www.hancom.co.kr/hwpml/2011/section" xmlns:hp="http://www.hancom.co.kr/hwpml/2011/paragraph">
                  <hp:p><hp:run><hp:t>비밀번호: HwpxP@ss2026!</hp:t></hp:run></hp:p>
                </hs:sec>"#
                    .as_bytes(),
            )
            .unwrap();
            zw.finish().unwrap();
        }
        fs::write(dir.path.join("manual.hwpx"), buf).unwrap();
    }

    // 4. Plaintext .hwp 5.0 (OLE2 + FileHeader + BodyText/Section0 uncompressed)
    {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut comp = cfb::CompoundFile::create(&mut buf).unwrap();
            let mut fh = vec![0u8; 256];
            fh[..17].copy_from_slice(b"HWP Document File");
            fh[36..40].copy_from_slice(&0u32.to_le_bytes()); // uncompressed, unencrypted
            comp.create_stream("/FileHeader")
                .unwrap()
                .write_all(&fh)
                .unwrap();

            comp.create_storage("/BodyText").unwrap();
            let text_utf16: Vec<u8> = "비밀번호: HwpPlain2026!\r"
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect();
            let header_word: u32 = 67 | ((text_utf16.len() as u32) << 20);
            let mut sec = Vec::new();
            sec.extend_from_slice(&header_word.to_le_bytes());
            sec.extend_from_slice(&text_utf16);
            comp.create_stream("/BodyText/Section0")
                .unwrap()
                .write_all(&sec)
                .unwrap();
            comp.flush().unwrap();
        }
        fs::write(dir.path.join("report.hwp"), buf.into_inner()).unwrap();
    }

    // 5. Plaintext .pdf with FlateDecode stream
    {
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(b"BT (API_KEY=PdfS3cr3tKey2026) Tj ET")
            .unwrap();
        let compressed = enc.finish().unwrap();
        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.4\n1 0 obj << /Length ");
        pdf.extend_from_slice(compressed.len().to_string().as_bytes());
        pdf.extend_from_slice(b" /Filter /FlateDecode >>\nstream\n");
        pdf.extend_from_slice(&compressed);
        pdf.extend_from_slice(b"\nendstream\nendobj\n%%EOF\n");
        fs::write(dir.path.join("doc.pdf"), pdf).unwrap();
    }

    let scanner = ScannerEngine::new();
    let snap = scanner.run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![dir.path.to_string_lossy().into_owned()],
        include_encrypted: true,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: false,
        include_wide_memo: false,
    });

    for expected_file in [
        "accounts.xlsx",
        "handover.docx",
        "manual.hwpx",
        "report.hwp",
        "doc.pdf",
    ] {
        assert!(
            snap.findings
                .iter()
                .any(|f| f.path.ends_with(expected_file)),
            "expected finding in {expected_file}, got {:?}",
            snap.findings
        );
    }

    for f in &snap.findings {
        assert!(!f.masked_match.contains("XlsxS3cr3t!99"));
        assert!(!f.masked_match.contains("DocxP@ss2026!"));
        assert!(!f.masked_match.contains("HwpxP@ss2026!"));
        assert!(!f.masked_match.contains("HwpPlain2026!"));
        assert!(!f.masked_match.contains("PdfS3cr3tKey2026"));
    }
}

#[test]
fn detects_all_encrypted_file_formats() {
    let dir = TempDir::new("encrypted");

    // 1. Encrypted .xlsx (OLE2 EncryptionInfo + EncryptedPackage)
    {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut comp = cfb::CompoundFile::create(&mut buf).unwrap();
            comp.create_stream("/EncryptionInfo")
                .unwrap()
                .write_all(b"enc")
                .unwrap();
            comp.create_stream("/EncryptedPackage")
                .unwrap()
                .write_all(b"pkg")
                .unwrap();
            comp.flush().unwrap();
        }
        fs::write(dir.path.join("locked.xlsx"), buf.into_inner()).unwrap();
    }

    // 2. Encrypted .hwp (OLE2 FileHeader flag 0x02)
    {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut comp = cfb::CompoundFile::create(&mut buf).unwrap();
            let mut fh = vec![0u8; 256];
            fh[..17].copy_from_slice(b"HWP Document File");
            fh[36..40].copy_from_slice(&0x03u32.to_le_bytes()); // compressed + encrypted
            comp.create_stream("/FileHeader")
                .unwrap()
                .write_all(&fh)
                .unwrap();
            comp.flush().unwrap();
        }
        fs::write(dir.path.join("locked.hwp"), buf.into_inner()).unwrap();
    }

    // 3. Encrypted .hwpx (manifest encryption-data)
    {
        let mut buf = Vec::new();
        {
            let mut zw = ZipWriter::new(Cursor::new(&mut buf));
            let opts = SimpleFileOptions::default();
            zw.start_file("META-INF/manifest.xml", opts).unwrap();
            zw.write_all(br#"<manifest><file-entry><encryption-data/></file-entry></manifest>"#)
                .unwrap();
            zw.finish().unwrap();
        }
        fs::write(dir.path.join("locked.hwpx"), buf).unwrap();
    }

    // 4. Encrypted .pdf
    fs::write(
        dir.path.join("locked.pdf"),
        b"%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\ntrailer << /Encrypt 5 0 R >>\n%%EOF\n",
    )
    .unwrap();

    // 5. Encrypted .zip (General Purpose Bit 0 set in local & central header)
    {
        let mut buf = Vec::new();
        {
            let mut zw = ZipWriter::new(Cursor::new(&mut buf));
            zw.start_file("secret.txt", SimpleFileOptions::default())
                .unwrap();
            zw.write_all(b"hidden").unwrap();
            zw.finish().unwrap();
        }
        // Set bit 0 in local file header (offset 6) and central directory header (PK\x01\x02 + 8)
        buf[6] |= 0x01;
        if let Some(pos) = buf.windows(4).position(|w| w == [0x50, 0x4B, 0x01, 0x02]) {
            buf[pos + 8] |= 0x01;
        }
        fs::write(dir.path.join("locked.zip"), buf).unwrap();
    }

    // 6. KeePass .kdbx
    fs::write(
        dir.path.join("vault.kdbx"),
        [0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5],
    )
    .unwrap();

    let scanner = ScannerEngine::new();
    let snap = scanner.run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![dir.path.to_string_lossy().into_owned()],
        include_encrypted: true,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: false,
        include_wide_memo: false,
    });

    for name in [
        "locked.xlsx",
        "locked.hwp",
        "locked.hwpx",
        "locked.pdf",
        "locked.zip",
        "vault.kdbx",
    ] {
        assert!(
            snap.findings
                .iter()
                .any(|f| f.path.ends_with(name) && f.category == FindingCategory::EncryptedFile),
            "expected EncryptedFile for {name}, got {:?}",
            snap.findings
        );
    }
}

#[test]
fn detects_remote_db_tools_and_deduplicates_targets() {
    let dir = TempDir::new("tools");
    let sub = dir.path.join("sub");
    fs::create_dir_all(&sub).unwrap();

    fs::write(
        dir.path.join("prod.xsh"),
        "[CONNECTION]\nHost=10.0.0.5\nPassword=XshPass!2026\n",
    )
    .unwrap();
    fs::write(
        dir.path.join("sitemanager.xml"),
        "<FileZilla3><Servers><Server><Pass encoding=\"base64\">U2VjcmV0MTIz</Pass></Server></Servers></FileZilla3>",
    )
    .unwrap();
    fs::write(dir.path.join("credentials-config.json"), "{}").unwrap();
    fs::write(
        dir.path.join("id_rsa"),
        "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA...\n",
    )
    .unwrap();
    fs::write(dir.path.join("id_rsa.pub"), "ssh-ed25519 AAAA test@host\n").unwrap();

    // Target deduplication: parent + child collapses to parent only
    let deduped = resolve_targets(
        ScanPreset::CustomPaths,
        &[
            sub.to_string_lossy().into_owned(),
            dir.path.to_string_lossy().into_owned(),
        ],
    );
    assert_eq!(deduped.len(), 1);
    assert_eq!(deduped[0], fs::canonicalize(&dir.path).unwrap());

    let scanner = ScannerEngine::new();
    let snap = scanner.run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![dir.path.to_string_lossy().into_owned()],
        include_encrypted: true,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: false,
        include_wide_memo: false,
    });

    assert!(snap.findings.iter().any(|f| f.path.ends_with("prod.xsh")));
    assert!(
        snap.findings
            .iter()
            .any(|f| f.path.ends_with("sitemanager.xml"))
    );
    assert!(
        snap.findings
            .iter()
            .any(|f| f.path.ends_with("credentials-config.json"))
    );
    assert!(
        snap.findings
            .iter()
            .any(|f| Path::new(&f.path).file_name().unwrap() == "id_rsa")
    );
    assert!(
        !snap.findings.iter().any(|f| f.path.ends_with("id_rsa.pub")),
        "public key .pub must NOT be flagged"
    );
}

#[test]
fn scans_unencrypted_zip_archive_legacy_xls_and_git_config_in_memory() {
    let dir = TempDir::new("zip_ole_git");

    // 1. Unencrypted backup .zip containing .env and Korean password memo
    let zip_stripe = ["sk", "live", "AbCdEf1234567890GhIjKlMnOpQr"].join("_");
    let zip_ko_pw = "ZipInnerP@ss2026!";
    {
        let mut buf = Vec::new();
        {
            let mut zw = ZipWriter::new(Cursor::new(&mut buf));
            let opts = SimpleFileOptions::default();
            zw.start_file("backup/.env", opts).unwrap();
            zw.write_all(format!("STRIPE_SECRET={zip_stripe}\n").as_bytes())
                .unwrap();
            zw.start_file("backup/memo.txt", opts).unwrap();
            zw.write_all(format!("관리자 비밀번호: {zip_ko_pw}\n").as_bytes())
                .unwrap();
            zw.finish().unwrap();
        }
        fs::write(dir.path.join("handover_backup.zip"), buf).unwrap();
    }

    // 2. Unencrypted legacy .xls (OLE2 Workbook stream with UTF-16LE password string)
    let xls_pw = "LegacyXlsP@ss99!";
    {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut comp = cfb::CompoundFile::create(&mut buf).unwrap();
            let mut wb_bytes = vec![0x09, 0x08, 0x04, 0x00, 0x00, 0x06, 0x05, 0x00]; // BOF BIFF8
            for cu in format!("운영DB 비밀번호: {xls_pw}").encode_utf16() {
                wb_bytes.extend_from_slice(&cu.to_le_bytes());
            }
            comp.create_stream("/Workbook")
                .unwrap()
                .write_all(&wb_bytes)
                .unwrap();
            comp.flush().unwrap();
        }
        fs::write(dir.path.join("legacy_accounts.xls"), buf.into_inner()).unwrap();
    }

    // 3. .git/config with embedded Basic Auth token
    let git_tok = "GitEmbeddedToken_2026!";
    let git_dir = dir.path.join(".git");
    fs::create_dir_all(&git_dir).unwrap();
    fs::write(
        git_dir.join("config"),
        format!(
            "[remote \"origin\"]\n\turl = https://corpuser:{git_tok}@github.com/corp/repo.git\n"
        ),
    )
    .unwrap();

    let scanner = ScannerEngine::new();
    let snap = scanner.run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![dir.path.to_string_lossy().into_owned()],
        include_encrypted: true,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: false,
        include_wide_memo: false,
    });

    assert!(
        snap.findings.iter().any(|f| {
            f.path.ends_with("handover_backup.zip") && f.rule_id == "secret.stripe_live"
        }),
        "expected stripe key inside zip, got {:?}",
        snap.findings
    );
    assert!(
        snap.findings.iter().any(|f| {
            f.path.ends_with("handover_backup.zip") && f.rule_id == "secret.generic_ko_password"
        }),
        "expected Korean password inside zip"
    );
    assert!(
        snap.findings
            .iter()
            .any(|f| f.path.ends_with("legacy_accounts.xls")),
        "expected secret carved from legacy .xls"
    );
    assert!(
        snap.findings.iter().any(|f| {
            f.path.ends_with(".git/config")
                || f.path.ends_with(".git\\config") && f.rule_id == "secret.http_basic_auth_url"
        }),
        "expected Basic Auth token in .git/config"
    );

    for f in &snap.findings {
        assert!(!f.masked_match.contains(&zip_stripe));
        assert!(!f.masked_match.contains(zip_ko_pw));
        assert!(!f.masked_match.contains(xls_pw));
        assert!(!f.masked_match.contains(git_tok));
    }
}

#[test]
fn detects_all_five_unlabeled_memo_layers_and_avoids_false_positives() {
    let dir = TempDir::new("memo_5layer");
    let desktop = dir.path.join("Desktop");
    let docs = dir.path.join("docs");
    fs::create_dir_all(&desktop).expect("create desktop dir");
    fs::create_dir_all(&docs).expect("create docs dir");

    let service_secret = "qwer1234!";
    let delimited_secret = "Pass2026!";
    let standalone_secret = "BlueSky2026";
    let custom_secret = "abcd1234";

    fs::write(
        desktop.join("memo_service.txt"),
        format!("네이버 홍길동 {service_secret}\n"),
    )
    .expect("write service memo");
    fs::write(
        desktop.join("memo_delimited.txt"),
        format!("hong.gildong / {delimited_secret}\n"),
    )
    .expect("write delimited memo");
    fs::write(
        desktop.join("새 메모.txt"),
        format!("{standalone_secret}\n"),
    )
    .expect("write standalone memo");
    fs::write(
        desktop.join("memo_custom.txt"),
        format!("우리회사포털 kim01 {custom_secret}\n"),
    )
    .expect("write custom keyword memo");
    fs::write(desktop.join("일반메모_검토용.txt"), "사과나무 1234\n")
        .expect("write weak review memo");
    fs::write(
        docs.join("normal_identifiers.txt"),
        "550e8400-e29b-41d4-a716-446655440000\n\
         v2.4.1-beta.1\n\
         2026-12-13T12:00:00Z\n\
         report_2026.pdf\n\
         https://example.com/a/b\n",
    )
    .expect("write normal identifiers");

    let scanner = ScannerEngine::new();
    let snap = scanner.run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![dir.path.to_string_lossy().into_owned()],
        include_encrypted: true,
        include_pii: true,
        custom_keywords: vec!["우리회사포털".to_string()],
        include_test_files: false,
        include_wide_memo: true,
    });

    assert!(
        snap.findings.iter().any(|f| {
            f.path.ends_with("memo_service.txt")
                && f.rule_id == "memo.adjacent_credential"
                && f.severity == Severity::Medium
        }),
        "expected Layer A adjacent credential for 네이버 홍길동 qwer1234!"
    );
    assert!(
        snap.findings.iter().any(|f| {
            f.path.ends_with("memo_delimited.txt")
                && f.rule_id == "memo.delimited_id_password"
                && f.severity == Severity::Critical
                && f.paired_id.as_deref() == Some("hong.gildong")
        }),
        "expected Layer B delimited credential (promoted Critical with paired ID) for hong.gildong / Pass2026!"
    );
    assert!(
        snap.findings.iter().any(|f| {
            f.path.ends_with("새 메모.txt")
                && f.rule_id == "memo.standalone_password_line"
                && f.severity == Severity::Medium
        }),
        "expected Layer C standalone mixed-case+digit password BlueSky2026"
    );
    assert!(
        snap.findings.iter().any(|f| {
            f.path.ends_with("memo_custom.txt")
                && f.rule_id == "memo.custom_keyword_credential"
                && f.severity == Severity::Medium
        }),
        "expected Layer D custom keyword credential for 우리회사포털"
    );
    assert!(
        snap.findings.iter().any(|f| {
            f.path.ends_with("일반메모_검토용.txt")
                && f.rule_id == "memo.manual_review"
                && f.category == FindingCategory::ManualReviewMemo
                && f.severity == Severity::Info
        }),
        "expected Layer E manual review fallback for weak short desktop memo"
    );
    assert!(
        !snap
            .findings
            .iter()
            .any(|f| f.path.ends_with("normal_identifiers.txt")),
        "normal identifiers (UUID, semver, ISO date, filename, URL) must produce zero findings"
    );

    for f in &snap.findings {
        assert!(!f.masked_match.contains(service_secret));
        assert!(!f.masked_match.contains(delimited_secret));
        assert!(!f.masked_match.contains(standalone_secret));
        assert!(!f.masked_match.contains(custom_secret));
        assert!(!f.masked_match.contains("사과나무"));
        assert!(!f.masked_match.contains("1234"));
    }
}

#[test]
fn suppresses_real_world_lockfile_code_doc_and_dummy_false_positives() {
    let dir = TempDir::new("fp_regression");
    let desktop = dir.path.join("Desktop");
    let docs = dir.path.join("docs");
    let downloads = dir.path.join("Downloads/app_installer");
    let game_save = desktop.join("game_save/data");
    let egg = desktop.join("pkg.egg-info");
    fs::create_dir_all(&desktop).unwrap();
    fs::create_dir_all(&docs).unwrap();
    fs::create_dir_all(&downloads).unwrap();
    fs::create_dir_all(&game_save).unwrap();
    fs::create_dir_all(&egg).unwrap();

    fs::write(
        dir.path.join("package-lock.json"),
        "{\"integrity\": \"sha512-ON0kPWLOJx123456gg==\"}\n",
    )
    .unwrap();

    let dummy_test_key = ["sk", "test", "1234567890-001"].join("-");
    let dummy_local_key = ["sk", "local", "key"].join("-");
    let rotator_code = format!(
        "api_key=os.getenv(\"OPENAI_API_KEY\")\n\
         client = build(api_key=creds.api_key)\n\
         mock=\"{dummy_test_key}\"\n\
         fake=\"{dummy_local_key}\"\n\
         url=\"postgresql://winappdbg:winappdbg@localhost/Crash\"\n"
    );
    fs::write(dir.path.join("rotator.py"), rotator_code).unwrap();

    fs::write(
        dir.path.join("encrypted.rs"),
        "fn marker() -> &'static str {\n    \"-----BEGIN PGP MESSAGE-----\"\n}\n",
    )
    .unwrap();

    fs::write(
        docs.join("UPGRADE-NOTES.md"),
        "| 항목 | v1 (기존 방식) |\n| ---- | -------------- |\n",
    )
    .unwrap();

    fs::write(game_save.join("181.txt"), "call Preload(\"foo 1234\")\n").unwrap();
    fs::write(egg.join("SOURCES.txt"), "setup.py\nREADME.md\n").unwrap();
    fs::write(
        downloads.join("READ ME.txt"),
        "1. Setup guide\n2. Close window\n",
    )
    .unwrap();
    fs::write(
        dir.path.join("render_metrics.txt"),
        "Viewport: 1440x900\npath: tests/scanner.rs:511\n",
    )
    .unwrap();
    fs::write(
        dir.path.join("memo_metrics.txt"),
        "Viewport: 1440x900\npath: tests/scanner.rs:511\n",
    )
    .unwrap();
    fs::write(
        desktop.join(".env"),
        "PORT=3000\n# 2. Internal Self-Hosted GitLab\n",
    )
    .unwrap();

    let scanner = ScannerEngine::new();
    let snap = scanner.run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![dir.path.to_string_lossy().into_owned()],
        include_encrypted: true,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: false,
        include_wide_memo: true,
    });

    // Only Desktop/.env's `file.env` (High) + memo_metrics.txt's Layer E Info ManualReviewMemo may appear;
    // render_metrics.txt, lockfile, python code dummy, .rs PGP literal, markdown table, game_save, egg-info, READ ME must produce zero findings,
    // and memo_metrics.txt must produce ZERO actionable (Critical/High/Medium) Layer A-D hits.
    let actionable: Vec<_> = snap
        .findings
        .iter()
        .filter(|f| f.severity != Severity::Info)
        .collect();
    assert_eq!(
        actionable.len(),
        1,
        "expected only 1 actionable finding (file.env), got {actionable:#?}"
    );
    assert_eq!(actionable[0].rule_id, "file.env");
    assert!(
        !snap
            .findings
            .iter()
            .any(|f| f.path.ends_with("render_metrics.txt"))
    );
}

#[test]
fn suppresses_dockerfile_test_templates_tableau_and_classifies_ai_cli_tokens() {
    let dir = TempDir::new("fp_and_ai_cli");
    let tests_dir = dir.path.join("tests");
    let codex_dir = dir.path.join(".codex");
    let gemini_dir = dir.path.join(".gemini");
    fs::create_dir_all(&tests_dir).unwrap();
    fs::create_dir_all(&codex_dir).unwrap();
    fs::create_dir_all(&gemini_dir).unwrap();

    // 1. Dockerfiles (FP base images vs real hardcoded ENV secret)
    fs::write(
        dir.path.join("Dockerfile"),
        "FROM oven/bun:1-alpine AS builder\nWORKDIR /app\nRUN bun install\n",
    )
    .unwrap();
    fs::write(
        dir.path.join("Dockerfile.prod"),
        "FROM node:22-alpine\nENV AWS_ACCESS_KEY_ID=AKIA8888REALDOCKER12\n",
    )
    .unwrap();

    // 2. Unit test files (f-string placeholder FP + real secret inside test code vs .txt inside tests/)
    fs::write(
        tests_dir.join("test_internal_git.py"),
        "msg = f\"failed for 'https://oauth2:{secret}@gitlab.corp.local/team/service.git/'\"\n\
         cfg = f\"url=https://oauth2:{secret}@gitlab.internal/a/b.git\"\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_real_key.py"),
        "TEST_KEY = \"AKIA7777INTESTCODE12\"\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("비밀번호.txt"),
        "운영자 비밀번호: DocInsideTests99!\n",
    )
    .unwrap();

    // 3. AI CLI session tokens (.codex/auth.json & .gemini/oauth_creds.json -> true positive High)
    let fake_jwt = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyMTIzNCIsImVtYWlsIjoidXNlckBleGFtcGxlLmNvbSJ9.sig1234567890abcdef";
    fs::write(
        codex_dir.join("auth.json"),
        format!("{{\n  \"tokens\": {{\n    \"id_token\": \"{fake_jwt}\"\n  }}\n}}\n"),
    )
    .unwrap();
    fs::write(
        gemini_dir.join("oauth_creds.json"),
        format!("{{\n  \"id_token\": \"{fake_jwt}\"\n}}\n"),
    )
    .unwrap();

    // 4. Tableau SKU PW-19030, @chwrld24, FAQ_No columns, duration 28:48h, Markdown **GitHub, ADR-002, Rust &str
    fs::write(
        dir.path.join("noise_samples.md"),
        "- **GitHub repo**：N/A\n## ADR-002: Architecture\n",
    )
    .unwrap();
    fs::write(
        dir.path.join("table_noise.csv"),
        "FAQ_No\tCategory1\tCategory2\n테이블\t근태:l1ae_emp_att_dd_l_v, 연차:l1ae_emp_vac_use_mm_l_v\n법위반 기준(월)\t28:48h, 29:49h\n",
    )
    .unwrap();
    fs::write(
        dir.path.join("팔로잉_정리.txt"),
        "계정 목록\n---\n1. @chwrld24\n2. @won__up\n",
    )
    .unwrap();
    fs::write(
        dir.path.join("tableau_sku.txt"),
        "Order: PW-19030\nItem: PW-19240\n",
    )
    .unwrap();
    fs::write(dir.path.join("helper.rs"), "fn f(pw: &str) {}\n").unwrap();

    // Default scan (include_test_files: false)
    let scanner = ScannerEngine::new();
    let snap = scanner.run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![dir.path.to_string_lossy().into_owned()],
        include_encrypted: true,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: false,
        include_wide_memo: false,
    });

    assert!(
        !snap.findings.iter().any(|f| f.file_name == "Dockerfile"),
        "Dockerfile with FROM oven/bun:1-alpine must have 0 findings: {:#?}",
        snap.findings
    );
    assert!(
        snap.findings
            .iter()
            .any(|f| f.file_name == "Dockerfile.prod" && f.rule_id == "secret.aws_access_key"),
        "Real AWS key inside Dockerfile.prod must still be detected"
    );
    assert!(
        !snap
            .findings
            .iter()
            .any(|f| f.path.ends_with("test_internal_git.py")),
        "f-string placeholder inside test_internal_git.py must not match"
    );
    assert!(
        !snap
            .findings
            .iter()
            .any(|f| f.path.ends_with("test_real_key.py")),
        "test_real_key.py must be skipped when include_test_files=false"
    );
    assert!(
        snap.findings
            .iter()
            .any(|f| f.path.ends_with("비밀번호.txt")),
        ".txt document inside tests/ must NEVER be skipped"
    );
    assert!(
        snap.findings.iter().any(|f| {
            f.path.ends_with("auth.json")
                && f.rule_id == "secret.ai_cli_session_token"
                && f.category == FindingCategory::CredentialFile
        }),
        "Expected .codex/auth.json classified as secret.ai_cli_session_token"
    );
    assert!(
        snap.findings.iter().any(|f| {
            f.path.ends_with("oauth_creds.json")
                && f.rule_id == "secret.ai_cli_session_token"
                && f.category == FindingCategory::CredentialFile
        }),
        "Expected .gemini/oauth_creds.json classified as secret.ai_cli_session_token"
    );

    // Severity-first priority: Critical AWS key ranks above High findings,
    // and within High, user password document ranks ahead of AI CLI auth cache.
    let doc_idx = snap
        .findings
        .iter()
        .position(|f| f.path.ends_with("비밀번호.txt"))
        .expect("비밀번호.txt must exist");
    let auth_idx = snap
        .findings
        .iter()
        .position(|f| f.path.ends_with("auth.json"))
        .expect("auth.json must exist");
    let docker_idx = snap
        .findings
        .iter()
        .position(|f| f.file_name == "Dockerfile.prod")
        .expect("Dockerfile.prod must exist");
    assert!(
        docker_idx < doc_idx && doc_idx < auth_idx,
        "Expected Critical Dockerfile AWS key (idx={docker_idx}) ahead of High user document (idx={doc_idx}), and High document ahead of High AI CLI cache (idx={auth_idx})"
    );
    for noise in [
        "noise_samples.md",
        "table_noise.csv",
        "팔로잉_정리.txt",
        "tableau_sku.txt",
        "helper.rs",
    ] {
        assert!(
            !snap.findings.iter().any(|f| f.path.ends_with(noise)),
            "Expected zero findings in {noise}, got {:#?}",
            snap.findings
        );
    }

    // Opt-in include_test_files: true must detect real key in test_real_key.py,
    // while STILL filtering {secret} f-string placeholder in test_internal_git.py!
    let snap_with_tests = scanner.run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![dir.path.to_string_lossy().into_owned()],
        include_encrypted: true,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: true,
        include_wide_memo: false,
    });
    assert!(
        snap_with_tests
            .findings
            .iter()
            .any(|f| f.path.ends_with("test_real_key.py") && f.rule_id == "secret.aws_access_key")
    );
    assert!(
        !snap_with_tests
            .findings
            .iter()
            .any(|f| f.path.ends_with("test_internal_git.py")),
        "Even with include_test_files=true, f-string {{secret}} placeholder must be suppressed: {:#?}",
        snap_with_tests
            .findings
            .iter()
            .filter(|f| f.path.ends_with("test_internal_git.py"))
            .collect::<Vec<_>>()
    );
}

#[test]
fn detects_2026_config_and_vpn_targets_while_skipping_toolchain_noise() {
    let dir = TempDir::new("config2026");
    fs::create_dir_all(dir.path.join(".config/gh")).unwrap();
    let gh_tok = format!("{}{}", "gho_", "AbCdEf0123456789GhIjKlMnOpQrStUvWxYz");
    fs::write(
        dir.path.join(".config/gh/hosts.yml"),
        format!("github.com:\n    oauth_token: {gh_tok}\n"),
    )
    .unwrap();

    fs::create_dir_all(dir.path.join(".config/rclone")).unwrap();
    let aws_key = format!("{}{}", "AKIA", "55556666REAL7777");
    fs::write(
        dir.path.join(".config/rclone/rclone.conf"),
        format!("[corp-s3]\ntype = s3\naccess_key_id = {aws_key}\n"),
    )
    .unwrap();

    fs::create_dir_all(dir.path.join("vpn")).unwrap();
    fs::write(
        dir.path.join("vpn/wg0.conf"),
        "[Interface]\nPrivateKey = oL3x9mP2rT5vW8yB1nD4qF7jK0cM6sZ9aH2eU5iY8kE=\n",
    )
    .unwrap();

    fs::create_dir_all(dir.path.join(".cursor")).unwrap();
    let groq_tok = format!(
        "{}{}",
        "gsk_", "AbCdEf0123456789GhIjKlMnOpQrStUvWxYz0123456789AbCdEf"
    );
    fs::write(
        dir.path.join(".cursor/mcp.json"),
        format!(
            "{{\"mcpServers\":{{\"groq\":{{\"env\":{{\"GROQ_API_KEY\":\"{groq_tok}\"}}}}}}}}\n"
        ),
    )
    .unwrap();

    // Ignored toolchain/IDE extension caches must produce 0 findings
    fs::create_dir_all(dir.path.join(".vscode-server/extensions/pub")).unwrap();
    fs::write(
        dir.path.join(".vscode-server/extensions/pub/.npmrc"),
        "package-lock=false\n",
    )
    .unwrap();
    fs::create_dir_all(dir.path.join(".local/opt/zig/lib/std")).unwrap();
    fs::write(
        dir.path.join(".local/opt/zig/lib/std/openbsd.zig"),
        "pub extern \"c\" fn pw_dup(pw: [*c]const u8) ?*passwd\n",
    )
    .unwrap();

    let scanner = ScannerEngine::new();
    let snap = scanner.run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![dir.path.to_string_lossy().into_owned()],
        include_encrypted: true,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: false,
        include_wide_memo: false,
    });

    assert!(snap.findings.iter().any(|f| f.path.ends_with("hosts.yml")));
    assert!(
        snap.findings
            .iter()
            .any(|f| f.path.ends_with("rclone.conf"))
    );
    assert!(
        snap.findings
            .iter()
            .any(|f| f.rule_id == "secret.wireguard_private_key")
    );
    assert!(
        snap.findings
            .iter()
            .any(|f| f.rule_id == "secret.groq_api_key")
    );
    assert!(
        !snap
            .findings
            .iter()
            .any(|f| f.path.ends_with(".npmrc") || f.path.ends_with("openbsd.zig"))
    );
}

#[test]
fn suppresses_firebase_public_key_indirect_jsonl_ref_and_long_prose_txt() {
    let dir = TempDir::new("fp2026b");
    fs::create_dir_all(dir.path.join(".codex")).unwrap();
    fs::write(
        dir.path.join(".codex/auth.json"),
        "{\"token\":{\"access_token\":\"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyIn0.signaturevalue123456\"}}\n",
    )
    .unwrap();

    fs::create_dir_all(dir.path.join("Desktop")).unwrap();
    let long_verdict = format!("{}\n", "판결 요지 및 사건 경위 설명 ".repeat(15)).repeat(18);
    fs::write(dir.path.join("Desktop/판결문.txt"), &long_verdict).unwrap();
    fs::write(dir.path.join("Desktop/일반메모.txt"), "사과나무 1234\n").unwrap();

    fs::write(
        dir.path.join("transcript.jsonl"),
        "{\"line\":\"api_key=chosen.api_key,\"}\n",
    )
    .unwrap();

    let fake_g = format!("{}SyCqyCcs2R2e7AegGjvFAwG98wlamtbHvZY", "AIza");
    fs::write(
        dir.path.join("tree.html"),
        format!("<script>init(\"{{\\\"apiKey\\\":\\\"{fake_g}\\\",\\\"authDomain\\\":\\\"x.firebaseapp.com\\\"}}\")</script>"),
    )
    .unwrap();

    let scanner = ScannerEngine::new();
    let snap = scanner.run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![dir.path.to_string_lossy().into_owned()],
        include_encrypted: true,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: false,
        include_wide_memo: true,
    });

    assert!(
        !snap
            .findings
            .iter()
            .any(|f| f.path.ends_with("transcript.jsonl"))
    );
    assert!(!snap.findings.iter().any(|f| f.path.ends_with("tree.html")));
    assert!(!snap.findings.iter().any(|f| f.path.ends_with("판결문.txt")));
    assert!(
        snap.findings
            .iter()
            .any(|f| f.path.ends_with("일반메모.txt") && f.rule_id == "memo.manual_review")
    );
    assert!(snap.findings.iter().any(|f| {
        f.path.replace('\\', "/").ends_with("/.codex/auth.json")
            && f.rule_id == "secret.ai_cli_session_token"
    }));
    assert!(
        !snap
            .findings
            .iter()
            .any(|f| f.path.ends_with("plugin-secrets.json")
                && f.rule_id == "file.password_filename")
    );
}

#[test]
fn red_team_extractor_edge_cases_hwp_tab_biff8_odd_ooxml_pdf_kerning_zip_and_notepad() {
    let dir = TempDir::new("red_team_extractors");

    // 1. Odd-offset BIFF8 .xls UTF-16LE Korean table (`아이디` / `암호`)
    {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut comp = cfb::CompoundFile::create(&mut buf).unwrap();
            // 9-byte prefix => odd alignment before UTF-16LE!
            let mut wb = vec![0x09, 0x08, 0x04, 0x00, 0x00, 0x06, 0x05, 0x00, 0x01];
            for cu in "아이디\t암호\nhong_gd\tOddBiff!2026\n".encode_utf16() {
                wb.extend_from_slice(&cu.to_le_bytes());
            }
            comp.create_stream("/Workbook")
                .unwrap()
                .write_all(&wb)
                .unwrap();
            comp.flush().unwrap();
        }
        fs::write(dir.path.join("odd_biff8.xls"), buf.into_inner()).unwrap();
    }

    // 2. HWP 5.0 with 16-byte HWP Tab (`cu == 9` + 14 extra bytes ending in `9`) + `/PrvText` `<셀1><셀2>`
    let hwp_bytes = {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut comp = cfb::CompoundFile::create(&mut buf).unwrap();
            let mut fh = vec![0u8; 256];
            fh[..17].copy_from_slice(b"HWP Document File");
            fh[36..40].copy_from_slice(&0u32.to_le_bytes());
            comp.create_stream("/FileHeader")
                .unwrap()
                .write_all(&fh)
                .unwrap();

            let prv_utf16: Vec<u8> = "<시스템><아이디><비밀번호>\r\n"
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect();
            comp.create_stream("/PrvText")
                .unwrap()
                .write_all(&prv_utf16)
                .unwrap();

            comp.create_storage("/BodyText").unwrap();
            let mut text_utf16: Vec<u8> = Vec::new();
            for cu in "비밀번호:".encode_utf16() {
                text_utf16.extend_from_slice(&cu.to_le_bytes());
            }
            // HWP 5.0 16-byte inline Tab control: cu=9, 6 dummy u16, sentinel cu=9
            for w in [9u16, 0, 0, 0, 0, 0, 0, 9] {
                text_utf16.extend_from_slice(&w.to_le_bytes());
            }
            for cu in "HwpTabCtrl!2026\r".encode_utf16() {
                text_utf16.extend_from_slice(&cu.to_le_bytes());
            }
            let header_word: u32 = 67 | ((text_utf16.len() as u32) << 20);
            let mut sec = Vec::new();
            sec.extend_from_slice(&header_word.to_le_bytes());
            sec.extend_from_slice(&text_utf16);
            comp.create_stream("/BodyText/Section0")
                .unwrap()
                .write_all(&sec)
                .unwrap();
            comp.flush().unwrap();
        }
        let data = buf.into_inner();
        fs::write(dir.path.join("tab_control.hwp"), &data).unwrap();
        data
    };

    // 3. OOXML .xlsx with self-closing `<si/>`, phonetic `<rPh>`, and .docx with `<w:br/>` + `<w:tab/>`
    {
        let mut buf = Vec::new();
        {
            let mut zw = ZipWriter::new(Cursor::new(&mut buf));
            let opts = SimpleFileOptions::default();
            zw.start_file("xl/sharedStrings.xml", opts).unwrap();
            zw.write_all(
                r#"<?xml version="1.0" encoding="UTF-8"?>
                <sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
                  <si/>
                  <si><t>관리자 비밀번호: </t><rPh sb="0" eb="1"><t>NOISE</t></rPh><t>OoxmlShift!26</t></si>
                </sst>"#
                    .as_bytes(),
            )
            .unwrap();
            zw.start_file("xl/worksheets/sheet1.xml", opts).unwrap();
            zw.write_all(
                br#"<?xml version="1.0" encoding="UTF-8"?>
                <worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
                  <sheetData>
                    <row r="1"><c r="A1" t="s"><v>1</v></c></row>
                  </sheetData>
                </worksheet>"#,
            )
            .unwrap();
            zw.finish().unwrap();
        }
        fs::write(dir.path.join("shared_shift.xlsx"), buf).unwrap();
    }

    // 4. PDF with `[(AK)-15(IA...)] TJ` kerning split
    let pdf_aws = format!("{}{}", "AKIA", "7777PDFKERNKEY12");
    {
        let stream_src = format!(
            "BT [(API_KEY=)-10({})] TJ ET",
            format!("-15({})", &pdf_aws[4..]).replacen(
                "-15(",
                &format!("{}) -15 (", &pdf_aws[..4]),
                1
            )
        );
        // Clean manual TJ array without awkward nesting: `[(API_KEY=) -15 (AK) -15 (IA...)] TJ`
        let tj = format!(
            "BT [(API_KEY=) -15 ({}) -15 ({})] TJ ET",
            &pdf_aws[..4],
            &pdf_aws[4..]
        );
        let _ = stream_src;
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(tj.as_bytes()).unwrap();
        let compressed = enc.finish().unwrap();
        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.4\n1 0 obj << /Length ");
        pdf.extend_from_slice(compressed.len().to_string().as_bytes());
        pdf.extend_from_slice(b" /Filter /FlateDecode >>\nstream\n");
        pdf.extend_from_slice(&compressed);
        pdf.extend_from_slice(b"\nendstream\nendobj\n%%EOF\n");
        fs::write(dir.path.join("kerning.pdf"), pdf).unwrap();
    }

    // 5. ZIP containing plaintext .hwp + encrypted inner .pdf
    {
        let mut buf = Vec::new();
        {
            let mut zw = ZipWriter::new(Cursor::new(&mut buf));
            let opts = SimpleFileOptions::default();
            zw.start_file("inner.hwp", opts).unwrap();
            zw.write_all(&hwp_bytes).unwrap();
            zw.start_file("secret.pdf", opts).unwrap();
            zw.write_all(b"%PDF-1.7\ntrailer << /Encrypt 1 0 R >>\n%%EOF\n")
                .unwrap();
            zw.finish().unwrap();
        }
        fs::write(dir.path.join("nested_bundle.zip"), buf).unwrap();
    }

    // 6. Windows 11 Notepad TabState binary cache
    let np_dir = dir
        .path
        .join("Packages/Microsoft.WindowsNotepad_8wekyb3d8bbwe/LocalState/TabState");
    fs::create_dir_all(&np_dir).unwrap();
    let mut tab = b"NP\0\x01\x02\x00\x00".to_vec();
    for cu in "메모장 비번: NotepadTab!2026\r\n".encode_utf16() {
        tab.extend_from_slice(&cu.to_le_bytes());
    }
    fs::write(np_dir.join("draft.bin"), tab).unwrap();

    // 7. Rust production file with `#[cfg(test)] fn helper()` BEFORE a real hardcoded key
    let rs_aws = format!("{}{}", "AKIA", "6666RUSTPRODKEY1");
    fs::write(
        dir.path.join("cfg_test_helper.rs"),
        format!("#[cfg(test)]\nfn test_only() {{}}\n\nconst PROD_KEY: &str = \"{rs_aws}\";\n"),
    )
    .unwrap();

    let scanner = ScannerEngine::new();
    let snap = scanner.run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![dir.path.to_string_lossy().into_owned()],
        include_encrypted: true,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: false,
        include_wide_memo: false,
    });

    for expected in [
        "odd_biff8.xls",
        "tab_control.hwp",
        "shared_shift.xlsx",
        "kerning.pdf",
        "nested_bundle.zip",
        "draft.bin",
        "cfg_test_helper.rs",
    ] {
        assert!(
            snap.findings.iter().any(|f| f.path.ends_with(expected)),
            "expected finding in {expected}, got {:#?}",
            snap.findings
        );
    }
    assert!(
        snap.findings.iter().any(|f| {
            f.path.ends_with("nested_bundle.zip") && f.category == FindingCategory::EncryptedFile
        }),
        "expected encrypted inner pdf detected inside zip"
    );
    for secret in [
        "OddBiff!2026",
        "HwpTabCtrl!2026",
        "OoxmlShift!26",
        "NotepadTab!2026",
        &pdf_aws,
        &rs_aws,
    ] {
        for f in &snap.findings {
            assert!(!f.masked_match.contains(secret));
        }
    }
}

#[test]
fn high_precision_integration_eliminates_speculative_fp_and_supports_wide_memo_toggle() {
    let dir = TempDir::new("high_precision");
    let desktop = dir.path.join("Desktop");
    fs::create_dir_all(&desktop).unwrap();

    fs::write(
        desktop.join("일반메모_노이즈.txt"),
        "a / b123!\nfoo | Bar99!\nmax-pw: 120px\npw 2026-12\n비밀번호 유효기간: 90일\n암호 알고리즘: AES-256\nrender_pass = \"ok_123\"\n",
    )
    .unwrap();
    fs::write(desktop.join("추측메모.txt"), "hong.gildong / Pass2026!\n").unwrap();
    fs::write(
        desktop.join("사내_노트.txt"),
        "사내ERP 비밀번호: KorP@ss2026!\nPW: Office#2026\n",
    )
    .unwrap();

    let scanner = ScannerEngine::new();
    let default_snap = scanner.run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![dir.path.to_string_lossy().into_owned()],
        include_encrypted: true,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: false,
        include_wide_memo: false,
    });
    assert!(
        !default_snap
            .findings
            .iter()
            .any(|f| f.path.ends_with("일반메모_노이즈.txt"))
    );
    assert!(
        !default_snap
            .findings
            .iter()
            .any(|f| f.path.ends_with("추측메모.txt"))
    );
    assert_eq!(
        default_snap
            .findings
            .iter()
            .filter(|f| f.path.ends_with("사내_노트.txt"))
            .count(),
        2
    );

    let wide_snap = scanner.run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![dir.path.to_string_lossy().into_owned()],
        include_encrypted: true,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: false,
        include_wide_memo: true,
    });
    assert!(
        wide_snap
            .findings
            .iter()
            .any(|f| f.path.ends_with("추측메모.txt"))
    );
    let wide_noise: Vec<_> = wide_snap
        .findings
        .iter()
        .filter(|f| f.path.ends_with("일반메모_노이즈.txt") && f.severity != Severity::Info)
        .collect();
    assert!(
        wide_noise.is_empty(),
        "unexpected wide noise findings: {wide_noise:#?}"
    );
}

#[test]
fn detects_desktop_id_pw_pair_and_short_ko_memos_in_default_mode() {
    let dir = TempDir::new("desktop_id_pw_pairs");
    let desktop = dir.path.join("Desktop");
    fs::create_dir_all(&desktop).unwrap();

    fs::write(desktop.join("새 텍스트 문서.txt"), "id : dty\npw : ww111\n").unwrap();
    fs::write(desktop.join("사내비번.txt"), "비번 : 4829\n").unwrap();
    fs::write(desktop.join("예시계정.txt"), "id : test\npw : 1234\n").unwrap();
    fs::write(
        desktop.join("매뉴얼.txt"),
        "id : dty\npw : string\npw : 100px\n",
    )
    .unwrap();

    let scanner = ScannerEngine::new();
    let snap = scanner.run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![dir.path.to_string_lossy().into_owned()],
        include_encrypted: true,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: false,
        include_wide_memo: false,
    });

    let memo_hit = snap
        .findings
        .iter()
        .find(|f| f.file_name == "새 텍스트 문서.txt")
        .expect("Desktop 새 텍스트 문서.txt must be detected in default mode");
    assert_eq!(memo_hit.rule_id, "doc.explicit_id_pw_pair");
    assert_eq!(memo_hit.category, FindingCategory::PasswordDocument);
    assert_eq!(memo_hit.masked_match, "pw : ****");
    assert!(!memo_hit.masked_match.contains("ww111"));

    assert!(snap.findings.iter().any(|f| f.file_name == "사내비번.txt"));
    assert!(!snap.findings.iter().any(|f| f.file_name == "예시계정.txt"));
    assert!(!snap.findings.iter().any(|f| f.file_name == "매뉴얼.txt"));
}

fn encode_sqlite_varint(mut v: u64) -> Vec<u8> {
    if v <= 0x7F {
        return vec![v as u8];
    }
    let mut out = Vec::new();
    let mut started = false;
    for shift in (0..9).rev() {
        let chunk = ((v >> (shift * 7)) & 0x7F) as u8;
        if chunk != 0 || started || shift == 0 {
            started = true;
            if shift > 0 {
                out.push(chunk | 0x80);
            } else {
                out.push(chunk);
            }
        }
    }
    v &= u64::MAX;
    let _ = v;
    out
}

fn build_sqlite_leaf_page(page_size: usize, hdr_off: usize, text: &str) -> Vec<u8> {
    let mut page = vec![0u8; page_size];
    if hdr_off == 100 {
        page[..16].copy_from_slice(b"SQLite format 3\0");
        let ps_u16: u16 = if page_size == 65_536 {
            1
        } else {
            page_size as u16
        };
        page[16..18].copy_from_slice(&ps_u16.to_be_bytes());
    }
    page[hdr_off] = 0x0D; // leaf table B-tree page
    page[hdr_off + 3..hdr_off + 5].copy_from_slice(&1u16.to_be_bytes());

    let stype = 13u64 + (text.len() as u64) * 2;
    let mut rec_hdr_body = encode_sqlite_varint(stype);
    let hdr_len = 1 + rec_hdr_body.len();
    let mut record = vec![hdr_len as u8];
    record.append(&mut rec_hdr_body);
    record.extend_from_slice(text.as_bytes());

    let mut cell = encode_sqlite_varint(record.len() as u64);
    cell.push(1); // rowid = 1
    cell.extend_from_slice(&record);

    let cell_off = page_size - cell.len();
    page[hdr_off + 8..hdr_off + 10].copy_from_slice(&(cell_off as u16).to_be_bytes());
    page[cell_off..cell_off + cell.len()].copy_from_slice(&cell);
    page
}

#[test]
fn fast_walk_walks_parallel_and_prunes_skipped_directories() {
    let dir = TempDir::new("fastwalk");
    fs::create_dir_all(dir.path.join("sub")).unwrap();
    fs::create_dir_all(dir.path.join("node_modules")).unwrap();
    fs::write(dir.path.join("top.txt"), "hello").unwrap();
    fs::write(dir.path.join("sub").join("memo.txt"), "world").unwrap();
    fs::write(dir.path.join("node_modules").join("ignored.js"), "x").unwrap();

    let collected = Mutex::new(Vec::new());
    walk_roots_parallel(std::slice::from_ref(&dir.path), &|| false, &|path, meta| {
        collected.lock().unwrap().push((
            path.file_name().unwrap().to_string_lossy().into_owned(),
            meta.size_bytes,
        ));
    });

    let mut items = collected.into_inner().unwrap();
    items.sort();
    assert_eq!(
        items,
        vec![("memo.txt".to_string(), 5), ("top.txt".to_string(), 5)]
    );
}

#[test]
fn scans_outlook_msg_cfb_and_eml_emails_end_to_end() {
    let dir = TempDir::new("email_containers");

    let mut msg_buf = Cursor::new(Vec::new());
    {
        let mut comp = CompoundFile::create(&mut msg_buf).unwrap();
        let subj: Vec<u8> = "계정 안내"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let body: Vec<u8> = "초기 비번: MsgPass2026!"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        comp.create_stream("/__substg1.0_0037001F")
            .unwrap()
            .write_all(&subj)
            .unwrap();
        comp.create_stream("/__substg1.0_1000001F")
            .unwrap()
            .write_all(&body)
            .unwrap();
        comp.flush().unwrap();
    }
    let unit_secs = extract_msg_sections(msg_buf.get_ref());
    assert_eq!(unit_secs.len(), 1);
    assert!(unit_secs[0].1.contains("초기 비번: MsgPass2026!"));

    fs::write(dir.path.join("account_notice.msg"), msg_buf.get_ref()).unwrap();

    // Base64 of `id : admin\npw : mailPass99!` -> `aWQgOiBhZG1pbgpwdyA6IG1haWxQYXNzOTkh`
    let eml = concat!(
        "From: it@corp.local\r\n",
        "Subject: =?UTF-8?B?W+qzteyngF0g6rOE7KCVIOyViOuCtA==?=\r\n",
        "Content-Type: multipart/mixed; boundary=\"B123\"\r\n\r\n",
        "--B123\r\n",
        "Content-Type: text/plain; charset=\"utf-8\"\r\n",
        "Content-Transfer-Encoding: base64\r\n\r\n",
        "aWQgOiBhZG1pbgpwdyA6IG1haWxQYXNzOTkh\r\n",
        "--B123--\r\n"
    );
    fs::write(dir.path.join("credentials_notice.eml"), eml).unwrap();

    let scanner = ScannerEngine::new();
    let snap = scanner.run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![dir.path.to_string_lossy().into_owned()],
        include_encrypted: true,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: false,
        include_wide_memo: false,
    });

    let msg_hit = snap
        .findings
        .iter()
        .find(|f| f.file_name == "account_notice.msg")
        .expect("Outlook .msg password must be detected");
    assert!(msg_hit.location.contains("Outlook(.msg)"));
    assert!(!msg_hit.masked_match.contains("MsgPass2026!"));

    let eml_hit = snap
        .findings
        .iter()
        .find(|f| f.file_name == "credentials_notice.eml")
        .expect(".eml base64 password must be detected");
    assert!(!eml_hit.masked_match.contains("mailPass99!"));
}

#[test]
fn scans_sticky_notes_sqlite_db_and_wal_in_memory() {
    let dir = TempDir::new("sticky_notes_db");
    let state_dir = dir
        .path
        .join("Packages")
        .join("Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe")
        .join("LocalState");
    fs::create_dir_all(&state_dir).unwrap();

    let db_page = build_sqlite_leaf_page(
        4096,
        100,
        "\\id=1234abcd id : admin\n\\id=efgh5678 pw : sticky99",
    );
    fs::write(state_dir.join("plum.sqlite"), &db_page).unwrap();

    let wal_page = build_sqlite_leaf_page(4096, 0, "비번 : walLive4829");
    let mut wal = vec![0u8; 32 + 24 + 4096];
    wal[0..4].copy_from_slice(&0x377F_0682u32.to_be_bytes());
    wal[8..12].copy_from_slice(&4096u32.to_be_bytes());
    wal[32..36].copy_from_slice(&2u32.to_be_bytes());
    wal[32 + 24..].copy_from_slice(&wal_page);
    fs::write(state_dir.join("plum.sqlite-wal"), &wal).unwrap();

    let scanner = ScannerEngine::new();
    let snap = scanner.run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![dir.path.to_string_lossy().into_owned()],
        include_encrypted: true,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: false,
        include_wide_memo: false,
    });

    let db_hit = snap
        .findings
        .iter()
        .find(|f| f.file_name == "plum.sqlite")
        .expect("plum.sqlite Sticky Notes password must be detected");
    assert!(db_hit.location.contains("Sticky Notes DB"));
    assert!(!db_hit.masked_match.contains("sticky99"));

    let wal_hit = snap
        .findings
        .iter()
        .find(|f| f.file_name == "plum.sqlite-wal")
        .expect("plum.sqlite-wal Sticky Notes password must be detected");
    assert!(wal_hit.location.contains("Sticky Notes(WAL)"));
    assert!(!wal_hit.masked_match.contains("walLive4829"));
}

#[test]
fn scans_sticky_notes_anchored_ip_account_pw_without_pw_keyword_in_default_mode() {
    let dir = TempDir::new("sticky_anchored_default");
    let state_dir = dir
        .path
        .join("Packages")
        .join("Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe")
        .join("LocalState");
    fs::create_dir_all(&state_dir).unwrap();

    let login_page = build_sqlite_leaf_page(
        4096,
        0,
        "\\id=a1b2c3d4 FTP서버\n\\id=b2c3d4e5 호스트 /사용자명/비번/포트\n\\id=c3d4e5f6 10.20.30.40:5432\n\\id=d4e5f6a7 OPS-BIG-01\n\\id=e5f6a7b8 ops_big01_999_pwd!\n\\id=f6a7b8c9 22",
    );
    let benign_page = build_sqlite_leaf_page(
        4096,
        0,
        "\\id=99990001 1. 데이터 학습\n\\id=99990002 2. 시각화 보드 만들기\n\\id=99990003 3. 분기 일정 공유",
    );
    let mut wal = vec![0u8; 32 + (24 + 4096) * 2];
    wal[0..4].copy_from_slice(&0x377F_0682u32.to_be_bytes());
    wal[8..12].copy_from_slice(&4096u32.to_be_bytes());
    // Frame 1 -> page 2
    wal[32..36].copy_from_slice(&2u32.to_be_bytes());
    wal[32 + 24..32 + 24 + 4096].copy_from_slice(&login_page);
    // Frame 2 -> page 3
    let f2 = 32 + 24 + 4096;
    wal[f2..f2 + 4].copy_from_slice(&3u32.to_be_bytes());
    wal[f2 + 24..f2 + 24 + 4096].copy_from_slice(&benign_page);
    fs::write(state_dir.join("plum.sqlite-wal"), &wal).unwrap();

    let snap = ScannerEngine::new().run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![dir.path.to_string_lossy().into_owned()],
        include_encrypted: false,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: false,
        include_wide_memo: false,
    });

    assert_eq!(
        snap.findings.len(),
        1,
        "Expected exactly 1 anchored Sticky Notes hit in default mode, got {:#?}",
        snap.findings
    );
    let hit = &snap.findings[0];
    assert_eq!(hit.severity, Severity::Critical);
    assert_eq!(hit.paired_id.as_deref(), Some("OPS-BIG-01"));
    assert!(!hit.masked_match.contains("ops_big01_999_pwd!"));
    assert!(hit.location.contains("Sticky Notes(WAL) #1"));
}

#[test]
fn scans_ide_backups_onenote_sections_and_recycle_bin_payloads() {
    let dir = TempDir::new("stealth_surfaces");

    // 1. Cursor IDE unsaved draft
    let cursor_backup = dir
        .path
        .join("Roaming")
        .join("Cursor")
        .join("Backups")
        .join("17000001");
    fs::create_dir_all(&cursor_backup).unwrap();
    fs::write(
        cursor_backup.join("untitled-1"),
        "id : devops\npw : CursorDraft!99\n",
    )
    .unwrap();

    // 2. Microsoft OneNote binary section (.one) with UTF-16LE embedded note
    let mut one_bytes = vec![0xE4, 0x52, 0x5C, 0x7B, 0x8C, 0xD8, 0xA7, 0x4D];
    let one_utf16: Vec<u8> = "비번 : OneNotePass!2026"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    one_bytes.extend_from_slice(&one_utf16);
    fs::write(dir.path.join("개인노트.one"), &one_bytes).unwrap();

    // 3. Windows $Recycle.Bin ($I v2 metadata + $R deleted payload; $I itself must be skipped)
    let recycle = dir.path.join("$Recycle.Bin").join("S-1-5-21-1001");
    fs::create_dir_all(&recycle).unwrap();
    let orig = r"C:\Users\User\Desktop\삭제된비번.txt";
    let utf16: Vec<u16> = orig.encode_utf16().chain(std::iter::once(0)).collect();
    let mut meta_i = vec![0u8; 28 + utf16.len() * 2];
    meta_i[0..8].copy_from_slice(&2u64.to_le_bytes());
    meta_i[24..28].copy_from_slice(&(utf16.len() as u32).to_le_bytes());
    for (idx, u) in utf16.iter().enumerate() {
        meta_i[28 + idx * 2..28 + idx * 2 + 2].copy_from_slice(&u.to_le_bytes());
    }
    fs::write(recycle.join("$IABC123.txt"), &meta_i).unwrap();
    fs::write(
        recycle.join("$RABC123.txt"),
        "비밀번호 : DeletedPass#2026\n",
    )
    .unwrap();

    let scanner = ScannerEngine::new();
    let snap = scanner.run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![dir.path.to_string_lossy().into_owned()],
        include_encrypted: true,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: false,
        include_wide_memo: false,
    });

    let cursor_hit = snap
        .findings
        .iter()
        .find(|f| f.file_name == "untitled-1")
        .expect("Cursor backup draft must be scanned");
    assert!(cursor_hit.location.contains("IDE 미저장 백업"));
    assert!(!cursor_hit.masked_match.contains("CursorDraft!99"));

    let one_hit = snap
        .findings
        .iter()
        .find(|f| f.file_name == "개인노트.one")
        .expect("OneNote .one section must be carved and scanned");
    assert!(one_hit.location.contains("OneNote 백업"));
    assert!(!one_hit.masked_match.contains("OneNotePass!2026"));

    let recycle_hit = snap
        .findings
        .iter()
        .find(|f| f.file_name == "$RABC123.txt")
        .expect("$Recycle.Bin $R payload must be scanned");
    assert!(
        recycle_hit.location.contains("삭제된비번.txt"),
        "expected resolved original path in location, got {}",
        recycle_hit.location
    );
    assert!(!recycle_hit.masked_match.contains("DeletedPass#2026"));
    assert!(!snap.findings.iter().any(|f| f.file_name == "$IABC123.txt"));
}

#[test]
fn tree_sitter_cst_filters_comments_types_calls_and_test_scopes() {
    let dir = TempDir::new("treesitter_cst");

    let ts_src = r#"
// const API_KEY = "CommentSecret12345!";
type Props = { password: MyPasswordType };
const envPass = process.env.DB_PASSWORD;
const uiLabel = { token: "authentication_required_header" };
const realSecret = { api_key: "ProdTsSecret!2026" };
describe("auth", () => {
    const mockKey = { api_key: "UnitMockSecret!9988" };
});
"#;
    fs::write(dir.path.join("service.ts"), ts_src).unwrap();

    let py_src = concat!(
        "# db_password = \"PyCommentSecret!99\"\n",
        "cfg = {'api_key': creds.api_key}\n",
        "DB_PASSWORD = \"PyRealSecret!2026\"\n",
        "def test_auth():\n",
        "    api_key = \"PyTestScopeSecret!99\"\n",
    );
    fs::write(dir.path.join("worker.py"), py_src).unwrap();

    let sh_src = concat!(
        "# API_TOKEN=\"BashComment!99\"\n",
        "DB_PASS=$ENV_DB_PASS\n",
        "PROD_SECRET=BashProdPass!2026\n",
    );
    fs::write(dir.path.join("deploy.sh"), sh_src).unwrap();

    let scanner = ScannerEngine::new();
    let snap = scanner.run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![dir.path.to_string_lossy().into_owned()],
        include_encrypted: false,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: false,
        include_wide_memo: false,
    });

    let ts_hits: Vec<_> = snap
        .findings
        .iter()
        .filter(|f| f.file_name == "service.ts")
        .collect();
    assert_eq!(
        ts_hits.len(),
        1,
        "expected only realSecret in service.ts: {ts_hits:#?}"
    );
    assert!(ts_hits[0].location.starts_with("6행"));

    let py_hits: Vec<_> = snap
        .findings
        .iter()
        .filter(|f| f.file_name == "worker.py")
        .collect();
    assert_eq!(
        py_hits.len(),
        1,
        "expected only DB_PASSWORD in worker.py: {py_hits:#?}"
    );
    assert!(py_hits[0].location.starts_with("3행"));

    let sh_hits: Vec<_> = snap
        .findings
        .iter()
        .filter(|f| f.file_name == "deploy.sh")
        .collect();
    assert_eq!(
        sh_hits.len(),
        1,
        "expected only PROD_SECRET in deploy.sh: {sh_hits:#?}"
    );
    assert!(sh_hits[0].location.starts_with("3행"));
}

#[test]
fn structured_config_skips_dotnet_public_key_and_catches_xml_appsettings() {
    let dir = TempDir::new("structured_configs");

    let benign_dotnet = r#"
<configuration>
  <runtime>
    <assemblyBinding>
      <dependentAssembly>
        <assemblyIdentity name="System.Text.Json" publicKeyToken="cc7b13ffcd2ddd51" culture="neutral" />
      </dependentAssembly>
    </assemblyBinding>
  </runtime>
  <map Token="System.Core" PublicKey="b77a5c561934e089" />
</configuration>
"#;
    fs::write(dir.path.join("SafeApp.config"), benign_dotnet).unwrap();

    let leaky_xml = r#"
<configuration>
  <appSettings>
    <add key="AppName" value="LocalPortal" />
    <add key="DbPassword" value="ProdXmlPass!2026" />
  </appSettings>
</configuration>
"#;
    fs::write(dir.path.join("Web.config"), leaky_xml).unwrap();

    let leaky_json = r#"
{
  "service": {
    "description": "internal gateway",
    "DbPass": "NestedJsonPass#2026"
  }
}
"#;
    fs::write(dir.path.join("config.json"), leaky_json).unwrap();

    let scanner = ScannerEngine::new();
    let snap = scanner.run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![dir.path.to_string_lossy().into_owned()],
        include_encrypted: false,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: false,
        include_wide_memo: false,
    });

    assert!(
        !snap
            .findings
            .iter()
            .any(|f| f.file_name == "SafeApp.config"),
        ".NET assembly PublicKeyToken config must have zero FPs: {:#?}",
        snap.findings
    );

    let xml_hit = snap
        .findings
        .iter()
        .find(|f| f.file_name == "Web.config")
        .expect("XML <add key=\"DbPassword\" value=.../> must be caught");
    assert_eq!(xml_hit.rule_id, "secret.structured_config");
    assert!(!xml_hit.masked_match.contains("ProdXmlPass!2026"));

    assert!(
        snap.findings.iter().any(|f| f.file_name == "config.json"),
        "Nested JSON secret must be detected"
    );
}

#[test]
fn context_filter_precision_and_custom_toml_rule_pack_end_to_end() {
    assert!(is_natural_language_identifier(
        "user_authentication_session_manager"
    ));
    assert!(!is_natural_language_identifier("prod_secret_99"));
    assert!(!is_natural_language_identifier("xK9mP2qR7vL4zB8nW3cT5yH"));

    let dir = TempDir::new("custom_rule_pack");
    let pack_path = dir.path.join("corp_rules.toml");
    fs::write(
        &pack_path,
        r#"
[[rules]]
id = "custom.corp_sso"
name = "사내 SSO 커스텀 토큰"
category = "secret_pattern"
severity = "critical"
keywords = ["corpsso_"]
regex = '\b(corpsso_[A-Za-z0-9]{16,})\b'
group = 1
remediation = "사내 SSO 토큰을 즉시 재발급하세요."
"#,
    )
    .unwrap();

    let target_dir = TempDir::new("custom_rule_targets");
    let custom_token = format!("{}{}", "corpsso_", "XyZ9876543210AbCdEf");
    fs::write(
        target_dir.path.join("deploy.env"),
        format!("CORP_TOKEN={custom_token}\n"),
    )
    .unwrap();

    // Built-in rule pack check using Doppler token format (dynamically assembled)
    let doppler_tok = format!("{}{}", "dp.st.", "prod_AbCdEfGhIjKlMnOpQrStUvWxYz012345");
    fs::write(
        target_dir.path.join("doppler.env"),
        format!("DOPPLER_TOKEN={doppler_tok}\n"),
    )
    .unwrap();

    let pack = RulePack::builtin_default().merge(RulePack::from_file(&pack_path).unwrap());
    let scanner = ScannerEngine::with_rules(RuleEngine::with_rule_pack(pack));
    let snap = scanner.run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![target_dir.path.to_string_lossy().into_owned()],
        include_encrypted: false,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: false,
        include_wide_memo: false,
    });

    let custom_hit = snap
        .findings
        .iter()
        .find(|f| f.rule_id == "custom.corp_sso")
        .expect("Custom TOML rule pack hit must be detected");
    assert!(!custom_hit.masked_match.contains(&custom_token));

    let doppler_hit = snap
        .findings
        .iter()
        .find(|f| f.rule_id == "pack.doppler_token")
        .expect("Built-in rule pack Doppler token must be detected");
    assert!(!doppler_hit.masked_match.contains(&doppler_tok));
}

#[test]
fn red_team_msg_html_binary_stream_10130102_extraction() {
    let dir = TempDir::new("msg_10130102");
    let mut msg_buf = Cursor::new(Vec::new());
    {
        let mut comp = CompoundFile::create(&mut msg_buf).unwrap();
        let subj: Vec<u8> = "HTML 본문 테스트"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let html_bytes = b"<html><body><div>\xeb\xb9\x84\xeb\xb0\x80\xeb\xb2\x88\xed\x98\xb8 : HtmlMsgPass#9</div></body></html>";
        comp.create_stream("/__substg1.0_0037001F")
            .unwrap()
            .write_all(&subj)
            .unwrap();
        comp.create_stream("/__substg1.0_10130102")
            .unwrap()
            .write_all(html_bytes)
            .unwrap();
        comp.flush().unwrap();
    }

    let secs = extract_msg_sections(msg_buf.get_ref());
    assert!(
        secs.iter()
            .any(|(_, s)| s.contains("비밀번호 : HtmlMsgPass#9") && !s.contains("<body>")),
        "HTML binary stream 10130102 must be extracted and HTML tags stripped: {secs:?}"
    );

    fs::write(dir.path.join("html_only.msg"), msg_buf.get_ref()).unwrap();
    let scanner = ScannerEngine::new();
    let snap = scanner.run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![dir.path.to_string_lossy().into_owned()],
        include_encrypted: false,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: false,
        include_wide_memo: false,
    });
    let hit = snap
        .findings
        .iter()
        .find(|f| f.file_name == "html_only.msg")
        .expect("Password inside .msg HTML stream 10130102 must be detected");
    assert!(!hit.masked_match.contains("HtmlMsgPass#9"));
}

#[test]
fn red_team_tabular_csv_col0_masking_rfc4180_multi_row_and_hwp_vertical() {
    let dir = TempDir::new("tabular_v21");

    // 1. p == 0 (password in column 0) MUST never leak plaintext password
    fs::write(
        dir.path.join("col0_pw.csv"),
        "비밀번호,아이디\nColZeroP@ss9,admin_alpha\n",
    )
    .unwrap();

    // 2. RFC 4180 quoted fields with internal commas + multiple rows + multiple tables
    fs::write(
        dir.path.join("rfc4180.csv"),
        "\"서비스명\",\"아이디\",\"비밀번호\"\n\
         \"내부, 포털\",\"kim_ops\",\"RfcQuote#88\"\n\
         \"관리, 콘솔\",\"lee_sec\",\"SecondRow!77\"\n\n\
         아이디,비밀번호\n\
         park_db,SecondTbl!66\n",
    )
    .unwrap();

    // 3. HWP 5.0 paragraph-per-cell vertical table (`아이디\n비밀번호\nvert_admin\nVertHwpPass#99`)
    let mut hwp_buf = Cursor::new(Vec::new());
    {
        let mut comp = CompoundFile::create(&mut hwp_buf).unwrap();
        let mut fh = vec![0u8; 256];
        fh[..17].copy_from_slice(b"HWP Document File");
        comp.create_stream("/FileHeader")
            .unwrap()
            .write_all(&fh)
            .unwrap();
        comp.create_storage("/BodyText").unwrap();
        let text_utf16: Vec<u8> = "아이디\r비밀번호\rvert_admin\rVertHwpPass#99\r"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let header_word: u32 = 67 | ((text_utf16.len() as u32) << 20);
        let mut sec = Vec::new();
        sec.extend_from_slice(&header_word.to_le_bytes());
        sec.extend_from_slice(&text_utf16);
        comp.create_stream("/BodyText/Section0")
            .unwrap()
            .write_all(&sec)
            .unwrap();
        comp.flush().unwrap();
    }
    fs::write(dir.path.join("vertical_table.hwp"), hwp_buf.into_inner()).unwrap();

    let scanner = ScannerEngine::new();
    let snap = scanner.run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![dir.path.to_string_lossy().into_owned()],
        include_encrypted: false,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: false,
        include_wide_memo: false,
    });

    let col0_hit = snap
        .findings
        .iter()
        .find(|f| f.file_name == "col0_pw.csv")
        .expect("col0_pw.csv must be detected");
    assert!(
        !col0_hit.masked_match.contains("ColZeroP@ss9"),
        "Column-0 password must be masked: {}",
        col0_hit.masked_match
    );
    assert_eq!(col0_hit.paired_id.as_deref(), Some("admin_alpha"));
    assert_eq!(col0_hit.severity, Severity::Critical);

    let rfc_hits: Vec<_> = snap
        .findings
        .iter()
        .filter(|f| f.file_name == "rfc4180.csv")
        .collect();
    let rfc_ids: Vec<_> = rfc_hits
        .iter()
        .filter_map(|f| f.paired_id.as_deref())
        .collect();
    for expected_id in ["kim_ops", "lee_sec", "park_db"] {
        assert!(
            rfc_ids.contains(&expected_id),
            "Missing paired_id {expected_id} across multi-row/multi-table RFC 4180 CSV: {rfc_ids:?}"
        );
    }
    for hit in &rfc_hits {
        assert!(!hit.masked_match.contains("RfcQuote#88"));
        assert!(!hit.masked_match.contains("SecondRow!77"));
        assert!(!hit.masked_match.contains("SecondTbl!66"));
    }

    let hwp_hit = snap
        .findings
        .iter()
        .find(|f| f.file_name == "vertical_table.hwp")
        .expect("vertical_table.hwp must be detected");
    assert_eq!(hwp_hit.paired_id.as_deref(), Some("vert_admin"));
    assert!(!hwp_hit.masked_match.contains("VertHwpPass#99"));
}

#[test]
fn red_team_stage2_strong_pw_id_pairing_promotion_and_rank_one() {
    let dir = TempDir::new("stage2_rank1");
    let desktop = dir.path.join("Desktop");
    let codex_dir = dir.path.join(".codex");
    fs::create_dir_all(&desktop).unwrap();
    fs::create_dir_all(&codex_dir).unwrap();

    // Stage 2 strong password paired with adjacent id line in Desktop memo
    fs::write(
        desktop.join("deploy_notes.txt"),
        "Deploy guide\nid : ops_root\npw : Str0ng!Stage2Pw#\n",
    )
    .unwrap();

    let aws_key = ["AKIA", "6666STAGE2KEY123"].concat();
    fs::write(
        dir.path.join(".env"),
        format!("AWS_ACCESS_KEY_ID={aws_key}\n"),
    )
    .unwrap();

    let fake_jwt =
        "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyOTkifQ.sig9876543210abcdef";
    fs::write(
        codex_dir.join("auth.json"),
        format!("{{\n  \"tokens\": {{\n    \"id_token\": \"{fake_jwt}\"\n  }}\n}}\n"),
    )
    .unwrap();

    let scanner = ScannerEngine::new();
    let snap = scanner.run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![dir.path.to_string_lossy().into_owned()],
        include_encrypted: false,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: false,
        include_wide_memo: false,
    });

    assert!(!snap.findings.is_empty(), "Expected findings");
    let first = &snap.findings[0];
    assert_eq!(
        first.file_name, "deploy_notes.txt",
        "Paired ID/PW finding must rank #1 ahead of .env and .codex/auth.json; got findings={:#?}",
        snap.findings
    );
    assert_eq!(first.paired_id.as_deref(), Some("ops_root"));
    assert_eq!(first.severity, Severity::Critical);
    assert!(!first.masked_match.contains("Str0ng!Stage2Pw#"));

    let env_idx = snap
        .findings
        .iter()
        .position(|f| f.file_name == ".env" && f.rule_id == "secret.aws_access_key")
        .expect(".env AWS key must exist");
    let codex_idx = snap
        .findings
        .iter()
        .position(|f| f.file_name == "auth.json")
        .expect(".codex/auth.json must exist");
    assert!(0 < env_idx && env_idx < codex_idx);
}

#[test]
fn red_team_sanitize_paired_id_masks_token_like_ids() {
    assert_eq!(sanitize_paired_id("  dty  "), Some("dty".to_string()));
    assert_eq!(
        sanitize_paired_id("admin@corp.com,"),
        Some("admin@corp.com".to_string())
    );
    assert_eq!(sanitize_paired_id("****"), None);

    let ghp_like = ["ghp", "Z9yX8wV7uT6sR5qP4oN3mL2kJ1iH"].join("_");
    let sanitized_ghp = sanitize_paired_id(&ghp_like).expect("masked token ID expected");
    assert!(!sanitized_ghp.contains("Z9yX8wV7uT6sR5qP4oN3mL2kJ1iH"));
    assert!(sanitized_ghp.contains("****"));

    let sk_like = ["sk", "proj", "AbCdEf1234567890GhIjKlMnOpQrStUvWxYz"].join("-");
    let sanitized_sk = sanitize_paired_id(&sk_like).expect("masked token ID expected");
    assert!(!sanitized_sk.contains("AbCdEf1234567890GhIjKlMnOpQrStUvWxYz"));
    assert!(sanitized_sk.contains("****"));
}

#[test]
fn red_team_unified_ai_cli_session_tokens() {
    let dir = TempDir::new("ai_cli_unified");
    let claude_dir = dir.path.join(".claude");
    let codex_dir = dir.path.join(".codex");
    let gemini_dir = dir.path.join(".gemini");
    let desktop = dir.path.join("Desktop");
    fs::create_dir_all(&claude_dir).unwrap();
    fs::create_dir_all(&codex_dir).unwrap();
    fs::create_dir_all(&gemini_dir).unwrap();
    fs::create_dir_all(&desktop).unwrap();

    let claude_oat = ["sk", "ant", "oat01", "TestOAuthAccess1234567890AbCdEfGh"].join("-");
    let claude_ort = ["sk", "ant", "ort01", "TestOAuthRefresh0987654321ZyXwVuTs"].join("-");
    let fake_jwt =
        "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyNzcifQ.sig1122334455abcdef";

    fs::write(
        claude_dir.join(".credentials.json"),
        format!(
            "{{\"claudeAiOauth\":{{\"accessToken\":\"{claude_oat}\",\"refreshToken\":\"{claude_ort}\"}}}}\n"
        ),
    )
    .unwrap();
    fs::write(
        claude_dir.join("credentials.json"),
        format!("{{\"accessToken\":\"{claude_oat}\"}}\n"),
    )
    .unwrap();
    fs::write(
        dir.path.join(".claude.json"),
        format!("{{\"oauthAccount\":{{\"accessToken\":\"{claude_oat}\"}}}}\n"),
    )
    .unwrap();
    fs::write(
        claude_dir.join("settings.json"),
        format!("{{\"env\":{{\"ANTHROPIC_AUTH_TOKEN\":\"{claude_oat}\"}}}}\n"),
    )
    .unwrap();
    fs::write(
        codex_dir.join("auth.json"),
        format!("{{\"tokens\":{{\"id_token\":\"{fake_jwt}\"}}}}\n"),
    )
    .unwrap();
    fs::write(
        gemini_dir.join("oauth_creds.json"),
        format!("{{\"id_token\":\"{fake_jwt}\"}}\n"),
    )
    .unwrap();

    // Ensure higher-tier desktop ID/PW ranks ahead of AI CLI tier 1
    fs::write(desktop.join("memo.txt"), "id : alice\npw : DesktopPass!9\n").unwrap();

    let scanner = ScannerEngine::new();
    let snap = scanner.run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![dir.path.to_string_lossy().into_owned()],
        include_encrypted: false,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: false,
        include_wide_memo: false,
    });

    let memo_idx = snap
        .findings
        .iter()
        .position(|f| f.file_name == "memo.txt")
        .expect("Desktop/memo.txt must exist");
    assert_eq!(memo_idx, 0);

    for rel_name in [
        "/.claude/.credentials.json",
        "/.claude/credentials.json",
        "/.claude.json",
        "/.claude/settings.json",
        "/.codex/auth.json",
        "/.gemini/oauth_creds.json",
    ] {
        let hit_idx = snap
            .findings
            .iter()
            .position(|f| f.path.replace('\\', "/").ends_with(rel_name))
            .unwrap_or_else(|| {
                panic!(
                    "Missing unified AI CLI finding for {rel_name}: {:#?}",
                    snap.findings
                )
            });
        let hit = &snap.findings[hit_idx];
        assert_eq!(hit.rule_id, "secret.ai_cli_session_token", "for {rel_name}");
        assert_eq!(hit.severity, Severity::High, "for {rel_name}");
        assert_eq!(
            hit.category,
            FindingCategory::CredentialFile,
            "for {rel_name}"
        );
        assert!(
            hit_idx > memo_idx,
            "{rel_name} (tier 1) must rank after ID/PW memo (tier 4)"
        );
        assert!(!hit.masked_match.contains(&claude_oat));
        assert!(!hit.masked_match.contains(&claude_ort));
    }
}

#[test]
fn red_team_keywordless_toml_pack_and_rule_override() {
    let dir = TempDir::new("keywordless_override");
    let pack_path = dir.path.join("override.toml");
    fs::write(
        &pack_path,
        r#"
[[rules]]
id = "custom.keywordless_tag"
name = "키워드 없는 커스텀 태그"
category = "secret_pattern"
severity = "high"
keywords = []
regex = '\b(CUSTOMTAG_[0-9A-F]{12,})\b'
group = 1
remediation = "커스텀 태그를 제거하세요."

[[rules]]
id = "pack.doppler_token"
name = "Doppler Override Test"
category = "secret_pattern"
severity = "medium"
keywords = ["dp.st."]
regex = '\b(dp\.st\.[a-zA-Z0-9._-]{20,})\b'
group = 1
remediation = "Overridden remediation."
"#,
    )
    .unwrap();

    let target_dir = TempDir::new("keywordless_targets");
    fs::write(
        target_dir.path.join("plain_notes.txt"),
        "misc marker CUSTOMTAG_99887766AABBCC without standard secret keywords\n",
    )
    .unwrap();
    let doppler_override_tok = ["dp", "st", "prod_OverrideTest9876543210AbCdEf"].join(".");
    fs::write(
        target_dir.path.join("doppler.env"),
        format!("DOPPLER_TOKEN={doppler_override_tok}\n"),
    )
    .unwrap();

    let pack = RulePack::builtin_default().merge(RulePack::from_file(&pack_path).unwrap());
    let doppler_count = pack
        .rules
        .iter()
        .filter(|r| r.id == "pack.doppler_token")
        .count();
    assert_eq!(
        doppler_count, 1,
        "RulePack::merge must override existing rule with same id rather than duplicating"
    );

    let scanner = ScannerEngine::with_rules(RuleEngine::with_rule_pack(pack));
    let snap = scanner.run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![target_dir.path.to_string_lossy().into_owned()],
        include_encrypted: false,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: false,
        include_wide_memo: false,
    });

    let kwless = snap
        .findings
        .iter()
        .find(|f| f.rule_id == "custom.keywordless_tag")
        .expect("keywords = [] custom rule must bypass prefilter gate and match");
    assert!(!kwless.masked_match.contains("CUSTOMTAG_99887766AABBCC"));

    let overridden = snap
        .findings
        .iter()
        .find(|f| f.rule_id == "pack.doppler_token")
        .expect("Overridden pack.doppler_token must still match");
    assert_eq!(overridden.rule_name, "Doppler Override Test");
    assert_eq!(overridden.severity, Severity::Medium);
}

#[test]
fn red_team_ooxml_shared_strings_bomb_cap() {
    let mut zip_bytes = Vec::new();
    {
        let mut zw = ZipWriter::new(Cursor::new(&mut zip_bytes));
        let opts = SimpleFileOptions::default();
        zw.start_file("xl/sharedStrings.xml", opts).unwrap();
        zw.write_all(br#"<?xml version="1.0" encoding="UTF-8"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">"#).unwrap();
        zw.write_all("<si><t>비밀번호 : EarlySheetPass#9</t></si>".as_bytes())
            .unwrap();
        for _ in 0..50_020 {
            zw.write_all(b"<si><t>noise</t></si>").unwrap();
        }
        zw.write_all("<si><t>비밀번호 : PastCapSecret#999</t></si></sst>".as_bytes())
            .unwrap();
        zw.start_file("xl/worksheets/sheet1.xml", opts).unwrap();
        zw.write_all(
            br#"<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>50021</v></c></row></sheetData></worksheet>"#,
        )
        .unwrap();
        zw.finish().unwrap();
    }

    let started = Instant::now();
    let sections = extract_ooxml_sections(&zip_bytes, "xlsx");
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(3),
        "Bounded OOXML sharedStrings parse took too long: {elapsed:?}"
    );
    let joined: String = sections
        .iter()
        .map(|(_, s)| s.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(joined.contains("EarlySheetPass#9"));
    assert!(
        !joined.contains("PastCapSecret#999"),
        "Entries beyond MAX_SHARED_STRINGS_COUNT (50_000) must be truncated cleanly"
    );
}

#[test]
fn red_team_web_server_slowloris_and_max_conn_cap() {
    let scanner = Arc::new(ScannerEngine::new());
    let server = LocalWebServer::start(Arc::clone(&scanner)).expect("start server");
    let port = server.port();
    let token = server.token().to_string();
    let addr = format!("127.0.0.1:{port}");

    // 1. Hold 32 partial HTTP connections simultaneously
    let mut held = Vec::with_capacity(32);
    for _ in 0..32 {
        let mut s = TcpStream::connect(&addr).expect("connect held socket");
        s.write_all(format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n").as_bytes())
            .expect("send partial headers");
        held.push(s);
    }

    // Brief yield so accept loop acquires all 32 worker slots
    std::thread::sleep(Duration::from_millis(80));

    // 2. 33rd connection must get 503 Service Unavailable immediately
    let mut extra = TcpStream::connect(&addr).expect("connect 33rd socket");
    extra
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    extra
        .write_all(format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").as_bytes())
        .unwrap();
    let mut extra_resp = String::new();
    let _ = extra.read_to_string(&mut extra_resp);
    assert!(
        extra_resp.starts_with("HTTP/1.1 503 Service Unavailable"),
        "33rd concurrent connection must be rejected with 503, got: {extra_resp}"
    );
    drop(extra);

    // 3. Close 31 held connections; keep 1 idle socket to verify 408 Request Timeout
    held.truncate(1);
    let mut slowloris = held.pop().unwrap();
    slowloris
        .set_read_timeout(Some(Duration::from_secs(7)))
        .unwrap();
    let mut slow_resp = String::new();
    let _ = slowloris.read_to_string(&mut slow_resp);
    assert!(
        slow_resp.starts_with("HTTP/1.1 408 Request Timeout"),
        "Idle partial Slowloris connection must receive 408 Request Timeout, got: {slow_resp}"
    );
    drop(slowloris);

    // 4. Verify authenticated POST /api/shutdown succeeds cleanly
    let mut shutdown_sock = TcpStream::connect(&addr).expect("connect shutdown socket");
    shutdown_sock
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let req = format!(
        "POST /api/shutdown HTTP/1.1\r\n\
         Host: 127.0.0.1:{port}\r\n\
         Origin: http://127.0.0.1:{port}\r\n\
         X-Secret-Scanner-Client: local-ui\r\n\
         Cookie: ss_sid={token}\r\n\
         Content-Length: 2\r\n\
         \r\n\
         {{}}"
    );
    shutdown_sock.write_all(req.as_bytes()).unwrap();
    let mut sd_resp = String::new();
    let _ = shutdown_sock.read_to_string(&mut sd_resp);
    assert!(
        sd_resp.starts_with("HTTP/1.1 200 OK"),
        "Authenticated shutdown must return 200 OK, got: {sd_resp}"
    );
    assert!(server.is_shutdown());
    server.stop();
}

#[test]
fn red_team_recycle_bin_deleted_folder_dollar_r_resolution() {
    let dir = TempDir::new("recycle_folder");
    let recycle = dir.path.join("$Recycle.Bin").join("S-1-5-21-999");
    let deleted_folder = recycle.join("$RFOLD1");
    fs::create_dir_all(&deleted_folder).unwrap();

    // $I folder metadata (no extension on folder) pointing to original Desktop folder path
    let orig_dir = r"C:\Users\User\Desktop\삭제된폴더";
    let utf16: Vec<u16> = orig_dir.encode_utf16().chain(std::iter::once(0)).collect();
    let mut meta_i = vec![0u8; 28 + utf16.len() * 2];
    meta_i[0..8].copy_from_slice(&2u64.to_le_bytes());
    meta_i[24..28].copy_from_slice(&(utf16.len() as u32).to_le_bytes());
    for (idx, u) in utf16.iter().enumerate() {
        meta_i[28 + idx * 2..28 + idx * 2 + 2].copy_from_slice(&u.to_le_bytes());
    }
    fs::write(recycle.join("$IFOLD1"), &meta_i).unwrap();
    fs::write(
        deleted_folder.join("secret_memo.txt"),
        "비밀번호 : DeletedFolderPass#2026\n",
    )
    .unwrap();

    let scanner = ScannerEngine::new();
    let snap = scanner.run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![dir.path.to_string_lossy().into_owned()],
        include_encrypted: false,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: false,
        include_wide_memo: false,
    });

    let hit = snap
        .findings
        .iter()
        .find(|f| f.file_name == "secret_memo.txt")
        .expect("File inside deleted $RFOLD1 folder must be detected");
    assert!(
        hit.location.contains("삭제된폴더\\secret_memo.txt")
            || hit.location.contains("삭제된폴더/secret_memo.txt"),
        "Expected deleted folder path resolved via $IFOLD1 pre-pass, got: {}",
        hit.location
    );
    assert!(!hit.masked_match.contains("DeletedFolderPass#2026"));
}

#[test]
fn red_team_generic_fp_guards_and_six_tier_doc_id_pw_priority() {
    let dir = TempDir::new("fp_guards_tier6");
    let desktop = dir.path.join("Desktop");
    fs::create_dir_all(&desktop).unwrap();

    // 1. Function-call & JS keyword boundary guard (both .csv/.md and explicit pairs)
    fs::write(
        dir.path.join("forms.csv"),
        "toSignal: control('x'), password: fb.control('')\n",
    )
    .unwrap();
    fs::write(
        dir.path.join("guide.md"),
        "_entry_비밀번호 = function(){ return true; }\n\
         qpdf --password=secret123 --decrypt enc.pdf\n",
    )
    .unwrap();

    // 2. Non-auth *_pass keys vs real DB_PASS
    fs::write(
        dir.path.join("game_event.log"),
        "EVENT_PASS: addedApp:98\nRENDER_PASS: main_1\n",
    )
    .unwrap();
    fs::write(dir.path.join("real_db.env"), "DB_PASS=RealDbPass#2026!\n").unwrap();

    // 3. Korean placeholder & 4-segment URL token vs real 3-segment JWT
    fs::write(
        dir.path.join("tutorial.txt"),
        "SERVICE_KEY = '여러분의_서비스키를_입력하세요'\n",
    )
    .unwrap();
    let sample_jwt =
        "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyMTIzIn0.sig1234567890abcd";
    fs::write(
        dir.path.join("share_link.txt"),
        format!("https://example.org/post?art=ZXh0.{sample_jwt}\n"),
    )
    .unwrap();
    fs::write(
        dir.path.join("real_jwt.txt"),
        format!("https://api.example.org/callback?token={sample_jwt}\n"),
    )
    .unwrap();

    // 4. 6-tier priority: Desktop ID/PW doc (tier 5) MUST rank ahead of .env DB URI (tier 4)
    fs::write(desktop.join("새 텍스트 문서.txt"), "id : dty\npw : ww111\n").unwrap();
    fs::write(
        dir.path.join(".env"),
        "DATABASE_URL=postgres://dbadmin:EnvDbPass!2026@db.internal:5432/prod\n",
    )
    .unwrap();

    let scanner = ScannerEngine::new();
    let snap = scanner.run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![dir.path.to_string_lossy().into_owned()],
        include_encrypted: false,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: false,
        include_wide_memo: false,
    });

    for fp_file in [
        "forms.csv",
        "guide.md",
        "game_event.log",
        "tutorial.txt",
        "share_link.txt",
    ] {
        assert!(
            !snap.findings.iter().any(|f| f.file_name == fp_file),
            "Expected zero false positives in {fp_file}, got: {:#?}",
            snap.findings
        );
    }

    assert!(snap.findings.iter().any(|f| f.file_name == "real_db.env"));
    assert!(
        snap.findings
            .iter()
            .any(|f| f.file_name == "real_jwt.txt" && f.rule_id == "secret.jwt_token"),
        "Real 3-segment query JWT must still be detected"
    );

    let memo_idx = snap
        .findings
        .iter()
        .position(|f| f.file_name == "새 텍스트 문서.txt" && f.paired_id.as_deref() == Some("dty"))
        .expect("Desktop ID/PW memo must exist");
    let env_idx = snap
        .findings
        .iter()
        .position(|f| f.file_name == ".env" && f.paired_id.as_deref() == Some("dbadmin"))
        .expect(".env DB URI must exist");
    assert!(
        memo_idx < env_idx && memo_idx == 0,
        "Expected doc ID/PW (tier 5, idx={memo_idx}) to rank #1 ahead of .env DB URI (tier 4, idx={env_idx})"
    );
}

#[test]
fn red_team_v241_recall_regressions_end_to_end() {
    let dir = TempDir::new("v241_recall");
    fs::create_dir_all(dir.path.join(".codex")).unwrap();

    // 1. TSX </tag>, Don't, ++ / 2
    fs::write(
        dir.path.join("Login.tsx"),
        "export const Login = () => <div><span>Auth</span><Form api_key=\"TsxTagSecret!2026\" /></div>;\n\
         export function Warning() { return <p>Don't leak</p>; }\n\
         export const api_key = 'TsxAfterApos!2026';\n",
    )
    .unwrap();

    // 2. Bash strict mode IFS=$'\n\t', trailing $", declare -x, multi-export, heredoc
    fs::write(
        dir.path.join("deploy.sh"),
        "#!/usr/bin/env bash\n\
         set -euo pipefail\n\
         IFS=$'\\n\\t'\n\
         echo 'starting'\n\
         export API_KEY='ShIfsSecret!2026'\n\
         echo \"cost: 5$\"\n\
         export DB_PASS=\"ShDollarSecret!2026$\"\n\
         declare -x DECL_SECRET=ShDeclSecret!2026\n\
         export ENV=prod MULTI_PW=ShMultiSecret!2026\n",
    )
    .unwrap();

    // 3. Rust raw string in #[doc = r#"...\"#] + #[serde(rename = "latest")]
    fs::write(
        dir.path.join("settings.rs"),
        "#[doc = r#\"C:\\Users\\\"#]\n\
         struct Settings {\n\
             #[serde(rename = \"latest\")]\n\
             tag: String,\n\
         }\n\
         pub fn connect_prod() {\n\
             let db_password = \"RsProdSecret!2026\";\n\
         }\n",
    )
    .unwrap();

    // 4. Python f-string format spec & inner string
    fs::write(
        dir.path.join("client.py"),
        "banner = f\"{title:'^20}\"\n\
         api_key = \"PyAfterFill!2026\"\n\
         url = f\"https://api.example.com?{urlencode({'api_key': 'PyInnerFstr!2026'})}\"\n",
    )
    .unwrap();

    // 5. Long minified JSON (>64 URL windows before GCP SA private_key)
    let mut big_gcp = String::from("{\"urls\":[");
    for i in 0..66 {
        if i > 0 {
            big_gcp.push(',');
        }
        big_gcp.push_str(&format!(
            "\"https://example.com/{i:03}/{}\"",
            "x".repeat(520)
        ));
    }
    big_gcp.push_str(
        "],\"gcp\":{\"type\":\"service_account\",\"private_key\":\"-----BEGIN PRIVATE KEY-----\\nMIIEvQIBADANBgkqhkiG9w0testbody\\n-----END PRIVATE KEY-----\\n\"}}",
    );
    fs::write(dir.path.join("gcp_after_66_urls.json"), big_gcp).unwrap();

    // 6. Structured config paired_id promotion & AI CLI session under keywordless rule pack
    fs::write(
        dir.path.join("db_cfg.json"),
        "{\n  \"username\": \"svc_admin\",\n  \"password\": \"JsonPairedPass!2026\"\n}\n",
    )
    .unwrap();
    let fake_jwt =
        "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyMTIzNCJ9.sig9876543210abcd";
    fs::write(
        dir.path.join(".codex/auth.json"),
        format!("{{\"tokens\":{{\"id_token\":\"{fake_jwt}\"}}}}"),
    )
    .unwrap();

    // 7. CRLF Firebase web config: apiKey + authDomain 5 lines apart must still suppress on Windows CRLF
    fs::write(
        dir.path.join("firebase_crlf.js"),
        "const cfg = {\r\n  apiKey: \"AIzaSyFakeFirebasePublicKey1234567890\",\r\n  a: 1,\r\n  b: 2,\r\n  c: 3,\r\n  d: 4,\r\n  authDomain: \"app.firebaseapp.com\"\r\n};\r\n",
    )
    .unwrap();

    // First verify default engine
    let default_snap = ScannerEngine::new().run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![dir.path.to_string_lossy().into_owned()],
        include_encrypted: false,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: false,
        include_wide_memo: false,
    });

    for f in ["Login.tsx", "deploy.sh", "settings.rs", "client.py"] {
        assert!(
            default_snap.findings.iter().any(|hit| hit.file_name == f),
            "Expected findings in {f}"
        );
    }
    assert!(
        default_snap
            .findings
            .iter()
            .filter(|hit| hit.file_name == "Login.tsx")
            .count()
            >= 2,
        "Expected both TSX secrets in Login.tsx"
    );
    assert!(
        default_snap
            .findings
            .iter()
            .filter(|hit| hit.file_name == "deploy.sh")
            .count()
            >= 4,
        "Expected all 4 bash secrets in deploy.sh"
    );
    assert!(
        default_snap
            .findings
            .iter()
            .any(|hit| hit.file_name == "gcp_after_66_urls.json"
                && hit.rule_id == "secret.gcp_service_account"
                && hit.severity == Severity::Critical),
        "GCP Service Account JSON after >64 benign URLs must be Critical"
    );
    assert!(
        !default_snap
            .findings
            .iter()
            .any(|hit| hit.file_name == "firebase_crlf.js"),
        "CRLF Firebase web config 5 lines apart must stay suppressed"
    );

    // Second verify keywordless `--rules` fallback path preserves paired_id Critical & AI CLI classification
    let kl_pack = RulePack::from_toml_str(
        r#"
[[rules]]
id = "custom.kl_rule"
name = "Keywordless Custom Rule"
category = "secret_pattern"
severity = "medium"
keywords = []
regex = '\b(kl_[A-Za-z0-9]{16})\b'
group = 1
remediation = "Remove token."
"#,
    )
    .unwrap();
    let kl_snap = ScannerEngine::with_rules(RuleEngine::with_rule_pack(kl_pack)).run_blocking_scan(
        ScanRequest {
            preset: ScanPreset::CustomPaths,
            custom_paths: vec![dir.path.to_string_lossy().into_owned()],
            include_encrypted: false,
            include_pii: true,
            custom_keywords: vec![],
            include_test_files: false,
            include_wide_memo: false,
        },
    );
    assert!(
        kl_snap
            .findings
            .iter()
            .any(|hit| hit.file_name == "db_cfg.json"
                && hit.paired_id.as_deref() == Some("svc_admin")
                && hit.severity == Severity::Critical),
        "Keywordless rule path must preserve structured paired_id Critical promotion"
    );
    assert!(
        kl_snap
            .findings
            .iter()
            .any(|hit| hit.file_name == "auth.json" && hit.rule_id == "secret.ai_cli_session_token"),
        "Keywordless rule path must preserve AI CLI session token classification"
    );
}

#[test]
fn red_team_v241_wave2_end_to_end() {
    let dir = TempDir::new("v241_wave2");

    // 1. Mid-file #[cfg(test)] mod helper_tests must NOT truncate production code below it
    fs::write(
        dir.path.join("lib.rs"),
        "#[cfg(test)]\nmod helper_tests {\n    const TEST_PW: &str = \"RsWave2TestOnly!2026\";\n}\n\n\
         pub fn prod_after_mod() {\n    let db_password = \"RsWave2ProdBelowMod!2026\";\n}\n",
    )
    .unwrap();

    // 2. GCP SA: escaped JSON-in-string caught, docs & placeholder & test suppressed
    fs::write(
        dir.path.join("escaped_gcp.env"),
        "GCP_SA_JSON=\"{\\\"type\\\":\\\"service_account\\\",\\\"private_key\\\":\\\"-----BEGIN PRIVATE KEY-----\\\\nMIIEvQIBADANBgkqhkiG9w0wave2test\\\\n-----END PRIVATE KEY-----\\\\n\\\"}\"\n",
    )
    .unwrap();
    fs::write(
        dir.path.join("gcp_guide.md"),
        "To configure auth, set `\"type\": \"service_account\"` and keep `\"private_key\"` secret.\n",
    )
    .unwrap();
    fs::write(
        dir.path.join("gcp_placeholder.json"),
        "{\"type\": \"service_account\", \"private_key\": \"YOUR_PRIVATE_KEY\"}\n",
    )
    .unwrap();

    // 3. YAML CI workflow sequence `- run: |` with sibling `env:`
    fs::write(
        dir.path.join("workflow.yml"),
        "jobs:\n  - run: |\n      echo deploy\n    env:\n      DEPLOY_SECRET: YamlWave2SeqSecret!2026\n",
    )
    .unwrap();

    // 4. Quoted JSON `"id": "req-12345"` MUST NOT attach as paired_id or elevate to Critical
    fs::write(
        dir.path.join("event.json"),
        "{\n  \"id\": \"req-12345\",\n  \"api_key\": \"JsonWave2ApiKey!2026\"\n}\n",
    )
    .unwrap();

    let snap = ScannerEngine::new().run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![dir.path.to_string_lossy().into_owned()],
        include_encrypted: false,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: false,
        include_wide_memo: false,
    });

    assert!(
        snap.findings
            .iter()
            .any(|f| f.file_name == "lib.rs" && f.location.contains("7")),
        "Production secret below mid-file #[cfg(test)] mod must still be scanned"
    );
    assert!(
        !snap
            .findings
            .iter()
            .any(|f| f.file_name == "lib.rs" && f.location.contains("3")),
        "Test secret inside #[cfg(test)] mod must stay excluded when include_test_files=false"
    );
    assert!(
        snap.findings
            .iter()
            .any(|f| f.file_name == "escaped_gcp.env" && f.rule_id == "secret.gcp_service_account"),
        "Escaped JSON-in-string GCP SA private key in .env must be detected"
    );
    assert!(
        !snap.findings.iter().any(|f| f.file_name == "gcp_guide.md"),
        "Markdown doc mentioning service_account and private_key must NOT false-positive"
    );
    assert!(
        !snap
            .findings
            .iter()
            .any(|f| f.file_name == "gcp_placeholder.json"),
        "Placeholder GCP SA JSON must NOT false-positive"
    );
    assert!(
        snap.findings.iter().any(|f| f.file_name == "workflow.yml"),
        "YAML sequence sibling env.DEPLOY_SECRET after `- run: |` must be detected"
    );
    let evt = snap
        .findings
        .iter()
        .find(|f| f.file_name == "event.json")
        .expect("event.json api_key must be detected");
    assert_eq!(
        evt.paired_id, None,
        "JSON object \"id\" must not become paired_id"
    );
    assert_ne!(
        evt.severity,
        Severity::Critical,
        "JSON resource \"id\" must not elevate severity to Critical"
    );
}

#[test]
fn v242_vendor_agnostic_log_jwt_uri_and_template_precision() {
    let dir = TempDir::new("v242_precision");

    // Helper: base64url JWTs:
    // 1. Expired in 2022: {"alg":"RS256","typ":"JWT"} + {"sub":"u1","exp":1665186589}
    let expired_jwt = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1MSIsImV4cCI6MTY2NTE4NjU4OX0.SigExpired2022AbcDef012345";
    // 2. Short-lived 1h OIDC id_token+jwt: {"alg":"RS256","typ":"id_token+jwt"} + {"sub":"u1","iat":1797171252}
    let short_lived_id_jwt = "eyJhbGciOiJSUzI1NiIsInR5cCI6ImlkX3Rva2VuK2p3dCJ9.eyJzdWIiOiJ1MSIsImlhdCI6MTc5NzE3MTI1Mn0.SigShortLivedAbcDef012345";
    // 3. Permanent non-expiring service_role JWT: {"alg":"HS256","typ":"JWT"} + {"sub":"svc","role":"service_role"}
    let permanent_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJzdmMiLCJyb2xlIjoic2VydmljZV9yb2xlIn0.SigActiveLiveAbcDef012345";

    // 1. Expired JWT in system.yaml & export.html -> must produce 0 findings
    fs::write(
        dir.path.join("system.yaml"),
        format!("token: {expired_jwt}\n"),
    )
    .unwrap();
    fs::write(
        dir.path.join("export.html"),
        format!("<html><body>\"{expired_jwt}\"</body></html>\n"),
    )
    .unwrap();

    // 2. Diagnostic Logs/ folder: ephemeral trace noise skipped, CWE-532 permanent secrets (including
    //    permanent JWT, camelCase stripeSecret, and AWS/DB_PASSWORD) kept, and Logs/passwords.txt +
    //    Logs/login.json stay fully scanned!
    let logs_dir = dir.path.join("DesktopApp").join("Logs");
    fs::create_dir_all(&logs_dir).unwrap();
    fs::write(
        logs_dir.join("client.log"),
        format!(
            "INFO args: --remoting-auth-token=xG_Z9kLm2Pq8XiNw --app-pid=42\n\
             DEBUG \"auth-token\": \"pRb-7mN2qX8kLqFQ\"\n\
             DEBUG Launching URL using user token: customapp://launch/12345\n\
             DEBUG Updating id token: {short_lived_id_jwt}\n"
        ),
    )
    .unwrap();
    fs::write(
        logs_dir.join("client-tracing.json"),
        format!(r#"{{"token":"{short_lived_id_jwt}","accessToken":"{short_lived_id_jwt}"}}"#),
    )
    .unwrap();
    let fake_aws = ["AKIA", "IOSFODNN7REALKEY"].concat();
    let fake_whsec = ["whsec_", "9kLm2Pq8XiNw01AbCdEf"].concat();
    fs::write(
        logs_dir.join("backend_leak.log"),
        format!(
            "ERROR DB_PASSWORD=ProdLeakPass!99xZ\n\
             ERROR AWS={fake_aws}\n\
             ERROR stripeSecret={fake_whsec}\n\
             ERROR Authorization: Bearer {permanent_jwt}\n"
        ),
    )
    .unwrap();
    fs::write(
        logs_dir.join("passwords.txt"),
        "id : ops_admin\npw : OpsPass!99\n",
    )
    .unwrap();
    fs::write(
        logs_dir.join("login.json"),
        format!(r#"{{"access_token":"{short_lived_id_jwt}"}}"#),
    )
    .unwrap();

    // 3. Home-level dot-IDE extensions/ bundled JRE template skipped, while project `.github/extensions` stays scanned!
    let ide_ext = dir
        .path
        .join("Users")
        .join("dev")
        .join(".custom-ide")
        .join("extensions")
        .join("lang.java-1.0")
        .join("jre")
        .join("conf");
    fs::create_dir_all(&ide_ext).unwrap();
    fs::write(
        ide_ext.join("jmxremote.password.template"),
        "# hashedPassword = base64_encoded_64_byte_salt W base64_encoded_hash\n",
    )
    .unwrap();
    let repo_gh_ext = dir.path.join("repo").join(".github").join("extensions");
    fs::create_dir_all(&repo_gh_ext).unwrap();
    fs::write(
        repo_gh_ext.join("deploy.env"),
        "DEPLOY_API_KEY=RealGithubExtKey99!xZ\n",
    )
    .unwrap();

    // 4. Windows-style ProgramData/<Vendor>/Logs: ephemeral IPC noise filtered by content rules,
    //    while real CWE-532 server log leak in ProgramData/PostgreSQL/log/postgresql.log MUST be caught!
    let pd_logs = dir
        .path
        .join("ProgramData")
        .join("HardwareUtil")
        .join("Logs");
    fs::create_dir_all(&pd_logs).unwrap();
    fs::write(
        pd_logs.join("daemon.log"),
        "INFO --remoting-auth-token=aB3cD4eF5gH6iJ7k --app-pid=99\n",
    )
    .unwrap();
    let pd_pg_logs = dir.path.join("ProgramData").join("PostgreSQL").join("log");
    fs::create_dir_all(&pd_pg_logs).unwrap();
    fs::write(
        pd_pg_logs.join("postgresql.log"),
        "FATAL password authentication failed: postgresql://postgres:ProdDbPass!99@10.0.0.5/app\n",
    )
    .unwrap();

    // 5. Real auth.json with expired id_token + live refresh_token -> still caught via refresh_token
    fs::write(
        dir.path.join("auth.json"),
        format!(
            "{{\n  \"id_token\": \"{expired_jwt}\",\n  \"refresh_token\": \"rt.1RealLiveRefreshToken99xZqAbc\"\n}}\n"
        ),
    )
    .unwrap();

    let snap = ScannerEngine::new().run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![dir.path.to_string_lossy().into_owned()],
        include_encrypted: false,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: false,
        include_wide_memo: false,
    });

    for suppressed in [
        "system.yaml",
        "export.html",
        "client.log",
        "client-tracing.json",
        "jmxremote.password.template",
        "daemon.log",
    ] {
        assert!(
            !snap.findings.iter().any(|f| f.file_name == suppressed),
            "Expected {suppressed} to have 0 findings, got: {:#?}",
            snap.findings
                .iter()
                .filter(|f| f.file_name == suppressed)
                .collect::<Vec<_>>()
        );
    }

    let leak_hits: Vec<_> = snap
        .findings
        .iter()
        .filter(|f| f.file_name == "backend_leak.log")
        .collect();
    assert_eq!(
        leak_hits.len(),
        4,
        "All 4 CWE-532 permanent secrets (DB_PASSWORD, AWS, stripeSecret, permanent Bearer JWT) in backend_leak.log must be caught, got {leak_hits:#?}"
    );
    assert!(
        snap.findings
            .iter()
            .any(|f| f.file_name == "passwords.txt" && f.paired_id.as_deref() == Some("ops_admin")),
        "User passwords.txt inside Logs/ must still be detected with paired_id"
    );
    assert!(
        snap.findings.iter().any(|f| f.file_name == "login.json"),
        "Logs/login.json must NOT be misclassified as a diagnostic trace log"
    );
    assert!(
        snap.findings.iter().any(|f| f.file_name == "deploy.env"),
        "repo/.github/extensions/deploy.env must NOT be pruned"
    );
    assert!(
        snap.findings
            .iter()
            .any(|f| f.file_name == "postgresql.log" && f.rule_id == "secret.db_connection_uri"),
        "CWE-532 DB URI in ProgramData/PostgreSQL/log/postgresql.log must be detected"
    );
    let auth_hits: Vec<_> = snap
        .findings
        .iter()
        .filter(|f| f.file_name == "auth.json")
        .collect();
    assert_eq!(
        auth_hits.len(),
        1,
        "auth.json should report only live refresh_token (skipping expired id_token), got {auth_hits:#?}"
    );
}

#[test]
fn severity_first_ordering_separates_critical_high_medium_info() {
    let dir = TempDir::new("severity_order");
    let codex_dir = dir.path.join(".codex");
    fs::create_dir_all(&codex_dir).unwrap();

    // Critical (paired ID/PW memo, tier 5)
    fs::write(
        dir.path.join("accounts.txt"),
        "id : root_ops\npw : CritPass!2026\n",
    )
    .unwrap();
    // Critical (AWS key in .env, tier 2)
    let aws_key = ["AKIA", "9988776655443322"].concat();
    fs::write(
        dir.path.join(".env"),
        format!("AWS_ACCESS_KEY_ID={aws_key}\n"),
    )
    .unwrap();
    // High (unpaired password doc, tier 3)
    fs::write(
        dir.path.join("ops_note.txt"),
        "서버 비밀번호: HighNote99!\n",
    )
    .unwrap();
    // High (AI CLI session token, tier 1)
    let live_jwt =
        "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyMTIzIn0.sigLiveToken99887766";
    fs::write(
        codex_dir.join("auth.json"),
        format!("{{\"tokens\":{{\"access_token\":\"{live_jwt}\"}}}}\n"),
    )
    .unwrap();
    // Medium (wide-memo standalone password line without paired ID)
    fs::write(dir.path.join("memo_hint.txt"), "사내 메모\nMedPass99!\n").unwrap();
    // Info (manual review memo — plain filename with no secret tokens)
    fs::write(dir.path.join("메모.txt"), "사내 포털 안내 문구입니다.\n").unwrap();

    let snap = ScannerEngine::new().run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![dir.path.to_string_lossy().into_owned()],
        include_encrypted: false,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: false,
        include_wide_memo: true,
    });

    // Verify monotonically non-increasing severity ranks across all findings!
    for pair in snap.findings.windows(2) {
        let a_rank = if pair[0].severity == Severity::Info {
            0
        } else {
            pair[0].severity.rank()
        };
        let b_rank = if pair[1].severity == Severity::Info {
            0
        } else {
            pair[1].severity.rank()
        };
        assert!(
            a_rank >= b_rank,
            "Findings must be strictly sorted highest severity first, but {:?} ({}) preceded {:?} ({})",
            pair[0].severity,
            pair[0].file_name,
            pair[1].severity,
            pair[1].file_name
        );
    }

    let pos = |name: &str| {
        snap.findings
            .iter()
            .position(|f| f.file_name == name)
            .unwrap_or_else(|| panic!("expected finding for {name}, got {:#?}", snap.findings))
    };
    assert!(pos("accounts.txt") < pos(".env"));
    assert!(pos(".env") < pos("ops_note.txt"));
    assert!(pos("ops_note.txt") < pos("auth.json"));
    assert!(pos("auth.json") < pos("memo_hint.txt"));
    assert!(pos("memo_hint.txt") < pos("메모.txt"));
}

#[test]
fn scans_new_sticky_notes_notes_sdk_db_wal_and_legacy_snt_end_to_end() {
    let dir = TempDir::new("notes_sdk_e2e");

    let onenote_cache = dir
        .path
        .join("AppData")
        .join("Local")
        .join("Microsoft")
        .join("OneNote")
        .join("16.0")
        .join("cache");
    fs::create_dir_all(&onenote_cache).unwrap();

    // Build a synthetic SQLite3 `notes.sdk_9f8e7d6c.db` with a JSON rich-text Sticky Note
    // containing `<IP:port> -> <Account ID> -> <Password>` (no "비밀번호" word) + a benign note.
    let build_single_note_page = |hdr_off: usize, text: &str| -> Vec<u8> {
        let page_size = 4096usize;
        let mut page = vec![0u8; page_size];
        if hdr_off == 100 {
            page[..16].copy_from_slice(b"SQLite format 3\0");
            page[16..18].copy_from_slice(&(page_size as u16).to_be_bytes());
            page[56..60].copy_from_slice(&1u32.to_be_bytes());
        }
        page[hdr_off] = 0x0D;
        page[hdr_off + 3..hdr_off + 5].copy_from_slice(&1u16.to_be_bytes());

        let encode_varint = |v: u64| -> Vec<u8> {
            if v <= 0x7F {
                return vec![v as u8];
            }
            let mut out = Vec::new();
            let mut started = false;
            for shift in (0..9).rev() {
                let chunk = ((v >> (shift * 7)) & 0x7F) as u8;
                if chunk != 0 || started || shift == 0 {
                    started = true;
                    out.push(if shift > 0 { chunk | 0x80 } else { chunk });
                }
            }
            out
        };
        let stype = 13u64 + (text.len() as u64) * 2;
        let sb = encode_varint(stype);
        let mut rec = vec![(1 + sb.len()) as u8];
        rec.extend_from_slice(&sb);
        rec.extend_from_slice(text.as_bytes());

        let mut cell = encode_varint(rec.len() as u64);
        cell.push(1);
        cell.extend_from_slice(&rec);
        let off = page_size - cell.len();
        page[hdr_off + 8..hdr_off + 10].copy_from_slice(&(off as u16).to_be_bytes());
        page[off..off + cell.len()].copy_from_slice(&cell);
        page
    };

    let json_note = r#"{"document":{"blocks":[{"content":[{"text":"98.10.200.232:67"}]},{"content":[{"text":"NEW-SDK-01"}]},{"content":[{"text":"sdk_ops_991_pwd!"}]}]}}"#;
    let db_bytes = build_single_note_page(100, json_note);
    let db_path = onenote_cache.join("notes.sdk_9f8e7d6c.db");
    fs::write(&db_path, &db_bytes).unwrap();

    // Real Microsoft Notes SDK `notes.value` double-encoded JSON string with `document.content[*].content.text`
    let double_encoded_value = serde_json::to_string(
        r#"{"deletedAt":"0001-01-01T00:00:00Z","document":{"content":[{"type":"paragraph","content":{"text":"사내 운영 DB"}},{"type":"paragraph","content":{"text":"id : notes_sdk_admin"}},{"type":"paragraph","content":{"text":"pw : SdkDoubleQuote!2026"}}]}}"#,
    )
    .unwrap();
    let dq_db_path = onenote_cache.join("notes.sdk_double_quote.db");
    fs::write(
        &dq_db_path,
        build_single_note_page(100, &double_encoded_value),
    )
    .unwrap();

    // Companion `notes.sdk_9f8e7d6c.db-wal` holding an HTML note on page 2
    let html_note = "<p>id : wal_sdk_user</p><p>pw : <b>WalSdk&amp;Pass!2026</b></p>";
    let wal_page2 = build_single_note_page(0, html_note);
    let mut wal = vec![0u8; 32];
    wal[0..4].copy_from_slice(&0x377F_0682u32.to_be_bytes());
    wal[8..12].copy_from_slice(&4096u32.to_be_bytes());
    wal[16..20].copy_from_slice(&0x1020_3040u32.to_be_bytes());
    wal[20..24].copy_from_slice(&0x5060_7080u32.to_be_bytes());
    let mut fh = [0u8; 24];
    fh[0..4].copy_from_slice(&2u32.to_be_bytes());
    fh[8..12].copy_from_slice(&0x1020_3040u32.to_be_bytes());
    fh[12..16].copy_from_slice(&0x5060_7080u32.to_be_bytes());
    wal.extend_from_slice(&fh);
    wal.extend_from_slice(&wal_page2);
    fs::write(onenote_cache.join("notes.sdk_9f8e7d6c.db-wal"), &wal).unwrap();

    // Office telemetry `.exe.db` in OTele must NOT trigger any findings
    let otele = dir
        .path
        .join("AppData")
        .join("Local")
        .join("Microsoft")
        .join("Office")
        .join("OTele");
    fs::create_dir_all(&otele).unwrap();
    fs::write(
        otele.join("excel.exe.db"),
        build_single_note_page(100, "pw : IgnoredTelemetry!99"),
    )
    .unwrap();

    // Legacy Windows `StickyNotes.snt` OLE2/RTF compound file
    let legacy_dir = dir
        .path
        .join("AppData")
        .join("Roaming")
        .join("Microsoft")
        .join("Sticky Notes");
    fs::create_dir_all(&legacy_dir).unwrap();
    let mut snt_cur = std::io::Cursor::new(Vec::new());
    {
        let mut comp = cfb::CompoundFile::create(&mut snt_cur).unwrap();
        let mut s = comp.create_stream("/0").unwrap();
        std::io::Write::write_all(
            &mut s,
            br#"{\rtf1\ansi id : snt_admin\par pw : LegacySnt!2026\par }"#,
        )
        .unwrap();
    }
    fs::write(legacy_dir.join("StickyNotes.snt"), snt_cur.into_inner()).unwrap();

    let engine = ScannerEngine::new();
    let snap = engine.run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![dir.path.to_string_lossy().to_string()],
        include_encrypted: true,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: false,
        include_wide_memo: false,
    });

    let db_hits: Vec<_> = snap
        .findings
        .iter()
        .filter(|f| f.file_name == "notes.sdk_9f8e7d6c.db")
        .collect();
    assert_eq!(
        db_hits.len(),
        1,
        "expected 1 JSON notes.sdk DB hit, got {:#?}",
        snap.findings
    );
    assert_eq!(db_hits[0].severity, Severity::Critical);
    assert_eq!(db_hits[0].paired_id.as_deref(), Some("NEW-SDK-01"));

    let dq_hits: Vec<_> = snap
        .findings
        .iter()
        .filter(|f| f.file_name == "notes.sdk_double_quote.db")
        .collect();
    assert_eq!(
        dq_hits.len(),
        1,
        "expected 1 double-encoded notes.value hit with document.content[*].content.text, got {:#?}",
        snap.findings
    );
    assert_eq!(dq_hits[0].severity, Severity::Critical);
    assert_eq!(dq_hits[0].paired_id.as_deref(), Some("notes_sdk_admin"));

    let wal_hits: Vec<_> = snap
        .findings
        .iter()
        .filter(|f| f.file_name == "notes.sdk_9f8e7d6c.db-wal")
        .collect();
    assert_eq!(
        wal_hits.len(),
        1,
        "expected 1 HTML notes.sdk WAL hit, got {:#?}",
        snap.findings
    );
    assert_eq!(wal_hits[0].severity, Severity::Critical);
    assert_eq!(wal_hits[0].paired_id.as_deref(), Some("wal_sdk_user"));

    let snt_hits: Vec<_> = snap
        .findings
        .iter()
        .filter(|f| f.file_name == "StickyNotes.snt")
        .collect();
    assert_eq!(
        snt_hits.len(),
        1,
        "expected 1 legacy StickyNotes.snt hit, got {:#?}",
        snap.findings
    );
    assert_eq!(snt_hits[0].severity, Severity::Critical);
    assert_eq!(snt_hits[0].paired_id.as_deref(), Some("snt_admin"));

    assert!(
        snap.findings.iter().all(|f| f.file_name != "excel.exe.db"),
        "Office OTele excel.exe.db must be skipped"
    );

    // Also verify single-file `--path notes.sdk_9f8e7d6c.db` automatically pulls in companion `-wal`!
    let single_snap = engine.run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![db_path.to_string_lossy().to_string()],
        include_encrypted: true,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: false,
        include_wide_memo: false,
    });
    assert!(
        single_snap
            .findings
            .iter()
            .any(|f| f.file_name == "notes.sdk_9f8e7d6c.db"),
        "single-file scan must detect base DB"
    );
    assert!(
        single_snap
            .findings
            .iter()
            .any(|f| f.file_name == "notes.sdk_9f8e7d6c.db-wal"),
        "single-file scan of .db must also include companion -wal"
    );
}

#[test]
fn cross_file_reuse_groups_duplicate_real_secrets_and_zeroizes_salt() {
    let dir = TempDir::new("reuse_group");
    let shared_secret = "ReuseBlast!2026#Key9";
    let unique_secret = "UniqueOnlySecret!987654";

    fs::write(
        dir.path.join("memo.txt"),
        format!("id : ops_admin\npw : {shared_secret}\n"),
    )
    .unwrap();
    fs::write(
        dir.path.join(".env"),
        format!("SERVICE_PASSWORD={shared_secret}\n"),
    )
    .unwrap();

    // Also store the exact same secret inside a .zip archive entry
    let mut zip_cur = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut zip_cur);
        zw.start_file("copy.txt", SimpleFileOptions::default())
            .unwrap();
        zw.write_all(format!("pw : {shared_secret}\n").as_bytes())
            .unwrap();
        zw.finish().unwrap();
    }
    fs::write(dir.path.join("backup.zip"), zip_cur.into_inner()).unwrap();

    // Short low-entropy password across 2 files MUST NOT form a noisy reuse group
    fs::write(dir.path.join("short_a.txt"), "id : alice\npw : 1234\n").unwrap();
    fs::write(dir.path.join("short_b.txt"), "id : bob\npw : 1234\n").unwrap();

    // Distinct high-entropy singleton secret MUST stay ungrouped
    fs::write(
        dir.path.join("single.txt"),
        format!("API_TOKEN={unique_secret}\n"),
    )
    .unwrap();

    let engine = ScannerEngine::new();
    let snap = engine.run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![dir.path.to_string_lossy().to_string()],
        include_encrypted: true,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: false,
        include_wide_memo: false,
    });

    assert!(
        engine.is_ephemeral_salt_zeroed(),
        "ephemeral 256-bit salt MUST be zeroized immediately after scan completion"
    );

    let reused_files: Vec<(&str, &str, usize)> = snap
        .findings
        .iter()
        .filter_map(|f| {
            f.reuse_group
                .as_deref()
                .map(|rg| (f.file_name.as_str(), rg, f.reuse_file_count))
        })
        .collect();

    for expected_file in ["memo.txt", ".env", "backup.zip"] {
        assert!(
            reused_files
                .iter()
                .any(|&(name, rg, count)| name == expected_file && rg == "dup-1" && count == 3),
            "expected {expected_file} to belong to dup-1 with count 3; got {reused_files:#?}"
        );
    }

    for excluded in ["short_a.txt", "short_b.txt", "single.txt"] {
        assert!(
            snap.findings
                .iter()
                .filter(|f| f.file_name == excluded)
                .all(|f| f.reuse_group.is_none() && f.reuse_file_count == 0),
            "{excluded} must NOT be assigned a reuse_group; got {:#?}",
            snap.findings
        );
    }
}

#[test]
fn recheck_auto_clears_inplace_redacted_text_and_sticky_notes_wal() {
    let dir = TempDir::new("inplace_recheck");
    let shared_pw = "LiveRedact!2026#Secret";

    let memo_path = dir.path.join("memo.txt");
    let copy_path = dir.path.join("copy.env");
    let keep_path = dir.path.join("keep.txt");
    fs::write(&memo_path, format!("id : ops\npw : {shared_pw}\n")).unwrap();
    fs::write(&copy_path, format!("SERVICE_PASSWORD={shared_pw}\n")).unwrap();
    fs::write(&keep_path, "API_SECRET=StillHereSecret!2026#Stay\n").unwrap();

    let cache_dir = dir
        .path
        .join("AppData")
        .join("Local")
        .join("Microsoft")
        .join("OneNote")
        .join("16.0")
        .join("cache");
    fs::create_dir_all(&cache_dir).unwrap();

    let clean_db_page = build_sqlite_leaf_page(4096, 100, "ordinary memo note");
    let db_path = cache_dir.join("notes.sdk_recheck.db");
    fs::write(&db_path, &clean_db_page).unwrap();

    let write_wal = |wal_path: &Path, note_payload: &str| {
        let wal_page2 = build_sqlite_leaf_page(4096, 0, note_payload);
        let mut wal = vec![0u8; 32];
        wal[0..4].copy_from_slice(&0x377F_0682u32.to_be_bytes());
        wal[8..12].copy_from_slice(&4096u32.to_be_bytes());
        wal[16..20].copy_from_slice(&0x1020_3040u32.to_be_bytes());
        wal[20..24].copy_from_slice(&0x5060_7080u32.to_be_bytes());
        let mut fh = [0u8; 24];
        fh[0..4].copy_from_slice(&2u32.to_be_bytes());
        fh[8..12].copy_from_slice(&0x1020_3040u32.to_be_bytes());
        fh[12..16].copy_from_slice(&0x5060_7080u32.to_be_bytes());
        wal.extend_from_slice(&fh);
        wal.extend_from_slice(&wal_page2);
        fs::write(wal_path, &wal).unwrap();
    };

    let wal_path = cache_dir.join("notes.sdk_recheck.db-wal");
    let dirty_note = serde_json::to_string(
        r#"{"deletedAt":"0001-01-01T00:00:00Z","document":{"content":[{"type":"paragraph","content":{"text":"id : sticky_ops"}},{"type":"paragraph","content":{"text":"pw : StickyRedact!2026#Now"}}]}}"#,
    )
    .unwrap();
    write_wal(&wal_path, &dirty_note);

    let engine = ScannerEngine::new();
    let initial = engine.run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![dir.path.to_string_lossy().to_string()],
        include_encrypted: true,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: false,
        include_wide_memo: false,
    });

    assert!(
        initial
            .findings
            .iter()
            .any(|f| f.file_name == "memo.txt" && !f.removed && f.reuse_file_count == 2)
    );
    assert!(
        initial
            .findings
            .iter()
            .any(|f| f.file_name == "copy.env" && !f.removed && f.reuse_file_count == 2)
    );
    assert!(
        initial
            .findings
            .iter()
            .any(|f| f.file_name == "notes.sdk_recheck.db-wal" && !f.removed)
    );

    // Edit `memo.txt` and Sticky Notes `-wal` IN PLACE (files stay on disk, passwords removed)
    fs::write(&memo_path, "회의 메모: 비밀번호 제거 완료\n").unwrap();
    let cleaned_note = serde_json::to_string(
        r#"{"deletedAt":"0001-01-01T00:00:00Z","document":{"content":[{"type":"paragraph","content":{"text":"sticky note cleaned"}}]}}"#,
    )
    .unwrap();
    write_wal(&wal_path, &cleaned_note);

    let updated = engine.recheck_removed();

    assert!(
        updated
            .findings
            .iter()
            .filter(|f| f.file_name == "memo.txt")
            .all(|f| f.removed),
        "in-place redacted memo.txt MUST automatically mark removed=true; got {:#?}",
        updated.findings
    );
    assert!(
        updated
            .findings
            .iter()
            .filter(|f| f.file_name == "notes.sdk_recheck.db-wal")
            .all(|f| f.removed),
        "in-place cleaned Sticky Notes -wal MUST automatically mark removed=true; got {:#?}",
        updated.findings
    );

    let copy_secret = updated
        .findings
        .iter()
        .find(|f| f.file_name == "copy.env" && f.reuse_group.is_some())
        .expect("copy.env secret finding should remain active");
    assert!(!copy_secret.removed);
    assert_eq!(
        copy_secret.reuse_file_count, 1,
        "remaining active reuse count must drop to 1 after memo.txt redaction"
    );

    let keep_finding = updated
        .findings
        .iter()
        .find(|f| f.file_name == "keep.txt")
        .expect("keep.txt finding must exist");
    assert!(!keep_finding.removed);
}

#[test]
fn post_scan_reclaims_worker_threads_and_regex_caches() {
    #[cfg(target_os = "linux")]
    fn read_proc_status_kb(field: &str) -> Option<usize> {
        let txt = fs::read_to_string("/proc/self/status").ok()?;
        for line in txt.lines() {
            if let Some(rest) = line.strip_prefix(field) {
                return rest.split_whitespace().next()?.parse::<usize>().ok();
            }
        }
        None
    }

    #[cfg(target_os = "linux")]
    fn count_ss_scan_threads() -> usize {
        let Ok(entries) = fs::read_dir("/proc/self/task") else {
            return 0;
        };
        entries
            .flatten()
            .filter(|e| {
                fs::read_to_string(e.path().join("comm"))
                    .is_ok_and(|c| c.trim().starts_with("ss-scan-"))
            })
            .count()
    }

    #[cfg(target_os = "linux")]
    fn wait_for_zero_ss_scan_threads(timeout: Duration) -> usize {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            let count = count_ss_scan_threads();
            if count == 0 || std::time::Instant::now() >= deadline {
                return count;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    let dir = TempDir::new("mem_reclaim");
    let oauth_secret = ["GOCSPX-", "MemReclaimVerifyClient9988"].concat();
    for i in 0..12 {
        fs::write(
            dir.path.join(format!("service_{i}.env")),
            format!(
                "INTERNAL_API_KEY=MemReclaimSharedKey_001122_{i}\nPORT={}\n",
                3000 + i
            ),
        )
        .unwrap();
        fs::write(
            dir.path.join(format!("memo_{i}.txt")),
            format!("id : svc_user_{i}\npw : P@ssw0rdReclaim!{i}\n"),
        )
        .unwrap();
        fs::write(
            dir.path.join(format!("ads_{i}.yaml")),
            format!("client_secret: {oauth_secret}\n"),
        )
        .unwrap();
    }

    // Add valid ZIPs containing secrets and a ~512 KB log file to populate worker regex DFA caches.
    for i in 0..3 {
        let zip_buf = Vec::new();
        let mut zw = zip::ZipWriter::new(std::io::Cursor::new(zip_buf));
        let opt = zip::write::SimpleFileOptions::default();
        zw.start_file("nested.env", opt).unwrap();
        std::io::Write::write_all(&mut zw, b"INTERNAL_API_KEY=ZipReclaimSecret_778899\n").unwrap();
        let zip_cur = zw.finish().unwrap();
        fs::write(
            dir.path.join(format!("archive_{i}.zip")),
            zip_cur.into_inner(),
        )
        .unwrap();
    }

    let mut big_log = String::with_capacity(520 * 1024);
    for idx in 0..6400 {
        big_log.push_str(&format!(
            "2026-12-14T23:00:{:02} INFO worker request processed status=200 id=req_{idx}\n",
            idx % 60
        ));
    }
    big_log.push_str("PASSWORD=LogReclaimSecret_88990011\n");
    fs::write(dir.path.join("app.log"), big_log).unwrap();

    let engine = ScannerEngine::new();
    let req = ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![dir.path.to_string_lossy().to_string()],
        include_encrypted: true,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: false,
        include_wide_memo: false,
    };

    let warmup = engine.run_blocking_scan(req.clone());
    assert!(engine.is_ephemeral_salt_zeroed());
    assert!(
        !warmup.findings.is_empty(),
        "fixture scan must produce findings"
    );
    secret_scanner::scanner::trim_process_heap();

    let first = engine.run_blocking_scan(req.clone());
    assert!(engine.is_ephemeral_salt_zeroed());
    assert_eq!(first.findings.len(), warmup.findings.len());

    #[cfg(target_os = "linux")]
    assert_eq!(
        wait_for_zero_ss_scan_threads(Duration::from_secs(3)),
        0,
        "all scoped ss-scan-* worker threads must exit and join before scan returns"
    );

    #[cfg(target_os = "linux")]
    let rss_after_2 = {
        let second = engine.run_blocking_scan(req.clone());
        assert!(engine.is_ephemeral_salt_zeroed());
        assert_eq!(second.findings.len(), first.findings.len());
        secret_scanner::scanner::trim_process_heap();
        read_proc_status_kb("RssAnon:").unwrap_or(0)
    };

    for _ in 0..8 {
        let again = engine.run_blocking_scan(req.clone());
        assert!(engine.is_ephemeral_salt_zeroed());
        assert_eq!(again.findings.len(), first.findings.len());
    }

    #[cfg(target_os = "linux")]
    {
        assert_eq!(
            wait_for_zero_ss_scan_threads(Duration::from_secs(3)),
            0,
            "all scoped ss-scan-* worker threads must exit and join after repeated scans"
        );
        secret_scanner::scanner::trim_process_heap();
        let rss_after_10 = read_proc_status_kb("RssAnon:").unwrap_or(0);
        if rss_after_10 > rss_after_2 + 6144 {
            // Confirm under extra passes rather than failing on transient parallel test noise.
            for _ in 0..2 {
                let extra = engine.run_blocking_scan(req.clone());
                assert!(engine.is_ephemeral_salt_zeroed());
                assert_eq!(extra.findings.len(), first.findings.len());
            }
            assert_eq!(
                wait_for_zero_ss_scan_threads(Duration::from_secs(3)),
                0,
                "all scoped ss-scan-* worker threads must exit and join after extra passes"
            );
            secret_scanner::scanner::trim_process_heap();
            let rss_after_12 = read_proc_status_kb("RssAnon:").unwrap_or(0);
            assert!(
                rss_after_12 <= rss_after_10 + 2048 || rss_after_12 <= rss_after_2 + 12288,
                "cumulative RssAnon grew across repeated scans: pass2={rss_after_2}KB, pass10={rss_after_10}KB, pass12={rss_after_12}KB"
            );
        }
    }

    engine.clear_secrets();
    assert!(
        engine.snapshot().findings.is_empty(),
        "clear_secrets must drop all cached findings"
    );
    assert!(engine.is_ephemeral_salt_zeroed());
}

#[test]
fn binary_header_prereject_skips_multimeg_binary_while_keeping_utf16le() {
    let dir = TempDir::new("hdr_prereject");
    let mut bin_blob = vec![0x7Fu8, b'E', b'L', b'F', 0x02, 0x01, 0x01, 0x00];
    bin_blob.resize(2 * 1024 * 1024, 0u8);
    // Embed an AWS key pattern far after the 4 KB NUL-bearing binary header; pre-reject must ignore it.
    let marker = [
        b"AWS_SECRET_ACCESS_KEY=".as_slice(),
        b"Z9xY8wV7uT6sR5qP4oN3mL2kJ1iH0gF9eD8cB7aA".as_slice(),
    ]
    .concat();
    let tail_off = bin_blob.len() - marker.len() - 64;
    bin_blob[tail_off..tail_off + marker.len()].copy_from_slice(&marker);
    fs::write(dir.path.join("opaque_asset"), &bin_blob).unwrap();

    // 100 KB UTF-16LE BOM text file contains NUL bytes in ASCII ranges, must STILL be scanned.
    let mut utf16 = vec![0xFFu8, 0xFE];
    let pad_line = "INFO normal diagnostic line without secrets\r\n";
    for _ in 0..1100 {
        for cu in pad_line.encode_utf16() {
            utf16.extend_from_slice(&cu.to_le_bytes());
        }
    }
    let secret_line = "DB_PASSWORD=Utf16LargeSecret!2026\r\n";
    for cu in secret_line.encode_utf16() {
        utf16.extend_from_slice(&cu.to_le_bytes());
    }
    fs::write(dir.path.join("utf16_notes.txt"), &utf16).unwrap();

    let engine = ScannerEngine::new();
    let snap = engine.run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![dir.path.to_string_lossy().to_string()],
        include_encrypted: true,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: false,
        include_wide_memo: false,
    });
    assert_eq!(snap.findings.len(), 1, "expected only utf16_notes finding");
    assert_eq!(snap.findings[0].file_name, "utf16_notes.txt");
    assert!(snap.findings[0].masked_match.contains("Utf1****2026"));
}

#[test]
fn local_web_server_responds_without_accept_polling_stall() {
    use std::io::{Read as _, Write as _};
    use std::net::TcpStream;

    let engine = Arc::new(ScannerEngine::new());
    let server = LocalWebServer::start(Arc::clone(&engine)).expect("start server");
    let port = server.port();
    let token = server.token().to_string();

    // Wait briefly so the accept thread has entered wait_for_accept_ready()
    std::thread::sleep(Duration::from_millis(60));

    let send_status = || {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect loopback");
        let req = format!(
            "GET /api/scan/status HTTP/1.1\r\n\
             Host: 127.0.0.1:{port}\r\n\
             Cookie: ss_sid={token}\r\n\
             X-Secret-Scanner-Client: local-ui\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"));
    };

    // Warm up socket accept path, wait for accept thread re-entry, then time 8 sequential calls.
    send_status();
    std::thread::sleep(Duration::from_millis(60));

    let started = std::time::Instant::now();
    for _ in 0..8 {
        send_status();
    }
    let elapsed = started.elapsed();
    // Previously 8 sequential requests guaranteed >= 200ms due to 25ms accept polling sleeps.
    assert!(
        elapsed < Duration::from_millis(140),
        "8 loopback status requests took {elapsed:?} (accept polling stall detected)"
    );
    server.stop();
}

#[test]
fn detects_late_2026_attacker_targets_mcp_sso_docker_cli_and_vendor_tokens() {
    use secret_scanner::targets::should_skip_dir;

    let dir = TempDir::new("late2026");

    // 1) All 12 new + 3 expanded late-2026 vendor rules + negative placeholders.
    // Split prefix and payload at runtime so static push-protection scanners do not reject test fixtures.
    let tok = |k: &str, p1: &str, p2: &str, body: &str| format!("{k}={p1}{p2}{body}");
    let vendor_txt = [
        tok(
            "openrouter",
            "sk-or-",
            "v1-",
            "a8f3c91d2e7b405a6c8e910f3b2d5e7a9c1f408b2d6e7a3c9f10b4e8d2a7c5f1",
        ),
        tok(
            "tfc",
            "mK9pQ2xV7nR4wL.",
            "atlasv1.",
            "zX8cV7bN6mK5jH4gF3dS2aQ9wE8rT7yU6iO5pA4sD3fG2hJ1kL9zX8cV7bN6mQ",
        ),
        tok("vault_batch", "hv", "b.", "AAAAAQJ9xK4mN7pQ2rT8vW5zB3cF6hJ"),
        tok("vault_rec", "hv", "r.", "K9mP4xQ7wL2nR8vT5yB3cF6hJ1dG9sA4"),
        tok("gitlab_oauth", "gl", "oas-", "x9K4mQ7pW2nR8vT5yB3cF6hJ"),
        tok("gitlab_runner", "gl", "rt-", "m8N3pV6wL9kQ2xT5yC4fH7jB"),
        tok(
            "tailscale",
            "tskey-",
            "auth-",
            "k9M4pQ7xW2nR-v8T5yB3cF6hJ1dG9sA4qL2mP",
        ),
        tok(
            "op_sa",
            "ops_",
            "eyJ0eXAiOiJKV1QiLCJhbGciOiJFZERTQSJ9",
            "eyJpc3MiOiIxcGFzc3dvcmQuY29tIiwic3ViIjoiOWs0bXA3cXcybnI4dlQ1eUIzY2Y2aEoxZEc5c0E0cUwybVAifQ==",
        ),
        tok(
            "jira",
            "ATATT",
            "3xFfGF0",
            "k9mP4xQ7wL2nR8vT5yB3cF6hJ1dG9sA4qL2mP7wN5vR9xC3bH8jK=",
        ),
        tok(
            "postman",
            "PM",
            "AK-",
            "675f8a9c1b2e3d4f50617283-9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e",
        ),
        tok("doppler", "dp.", "st.prd.", "k9mP4xQ7wL2nR8vT5yB3cF6hJ1dG9sA4qL2m"),
        tok("supa", "sb_", "secret_", "k9mP4xQ7wL2nR8vT5yB3cF6hJ1dG"),
        tok("shopify", "shp", "at_", "9f8e7d6c5b4a39281726354a5b6c7d8e"),
        tok("figma", "fig", "d_", "k9mP4xQ7wL2nR8vT5yB3cF6hJ1dG9sA4qL2mP7wN5"),
        tok(
            "langsmith",
            "lsv2_",
            "pt_",
            "9f8e7d6c5b4a39281726354a5b6c7d8e_9f8e7d6c5b",
        ),
        tok("tavily", "tv", "ly-", "k9mP4xQ7wL2nR8vT5yB3cF6hJ1dG9sA4q"),
        tok(
            "do",
            "dop_",
            "v1_",
            "a8f3c91d2e7b405a6c8e910f3b2d5e7a9c1f408b2d6e7a3c9f10b4e8d2a7c5f1",
        ),
        tok(
            "sentry",
            "snt",
            "rys_",
            "eyJpYXQiOjE3MzQyMDAwMDB9eyJpc3MiOiJzZW50cnkuaW8iLCJvcmciOiJjb3JwIn0_k9mP4xQ7wL2nR8vT5yB3cF6hJ1dG9sA4",
        ),
        tok(
            "age_key",
            "AGE-SECRET-",
            "KEY-1",
            "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7LQPZRY9X8GF2TVDW0S3JN54KHCE",
        ),
    ]
    .join("\n");
    fs::write(dir.path.join("vendor_tokens.txt"), vendor_txt).unwrap();
    let vendor_safe = format!(
        "{}\n{}\n",
        tok(
            "openrouter",
            "sk-or-",
            "v1-",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ),
        tok(
            "tailscale",
            "tskey-",
            "auth-",
            "example1234-placeholderabcdef000000000",
        ),
    );
    fs::write(dir.path.join("vendor_safe.txt"), vendor_safe).unwrap();

    // 2) MCP configs (Bearer, Basic, kebab-case headers + non-secret negative check)
    let mcp_json = r#"{
  "mcpServers": {
    "internal-api": {
      "url": "https://mcp.corp.internal/sse",
      "headers": {
        "Authorization": "Bearer mQp8#kV2xZ9rW4nL7cT5bY3fH",
        "X-API-Key": "Kx9mP4qW7vN2rT8yB5cF6hJ3dG1s",
        "x-auth-token": "Zm8wK3qL9nR5vT2yB7cF4hJ1dG6s"
      }
    },
    "basic-svc": {
      "headers": {
        "Authorization": "Basic YWRtaW46UzNydiFjZSMyMDI2"
      }
    }
  }
}"#;
    fs::write(dir.path.join("mcp.json"), mcp_json).unwrap();
    fs::write(
        dir.path.join("mcp_safe.json"),
        r#"{"mcpServers":{"docs":{"headers":{"Authorization":"Requires admin role","X-API-Key":"${MY_API_KEY}"}}}}"#,
    )
    .unwrap();

    // 3) Docker config.json (real base64 auth vs credsStore-only negative)
    let docker_dir = dir.path.join(".docker");
    fs::create_dir_all(&docker_dir).unwrap();
    fs::write(
        docker_dir.join("config.json"),
        r#"{"auths":{"https://registry.corp.internal/v2/":{"auth":"ZGVwbG95OkRja3IjOTE4MiFacDR3"}}}"#,
    )
    .unwrap();
    let docker_safe_dir = dir.path.join("docker_safe").join(".docker");
    fs::create_dir_all(&docker_safe_dir).unwrap();
    fs::write(
        docker_safe_dir.join("config.json"),
        r#"{"credsStore":"desktop","auths":{"https://index.docker.io/v1/":{}}}"#,
    )
    .unwrap();

    // 4) AWS SSO cache must NOT be pruned by should_skip_dir
    let aws_sso_cache = dir.path.join(".aws").join("sso").join("cache");
    fs::create_dir_all(&aws_sso_cache).unwrap();
    assert!(!should_skip_dir(&dir.path.join(".aws").join("sso")));
    assert!(!should_skip_dir(&aws_sso_cache));
    fs::write(
        aws_sso_cache.join("token.json"),
        r#"{"startUrl":"https://sso.corp.internal/start","accessToken":"mQp8kV2xZ9rW4nL7cT5bY3fH1dG9sA4qL6wN8vR","expiresAt":"2026-12-31T00:00:00Z"}"#,
    )
    .unwrap();

    // 5) Terraform state plaintext password
    fs::write(
        dir.path.join("terraform.tfstate"),
        r#"{"version":4,"resources":[{"instances":[{"attributes":{"master_password":"TfDbPass#9182!Zp4w","engine":"postgres"}}]}]}"#,
    )
    .unwrap();

    // 6) Shell histories (bash + fish positive vs zsh safe commands)
    let bash_hist = "\
curl -H \"Authorization: Bearer qL9mP4xQ7wN2rT8vB5yC3fH6jK\" https://api.corp.internal/v1/users\n\
curl -u deploy_ops:Crl#9182!Zp4w https://api.corp.internal/v1/deploy\n\
sshpass -p SshP#8492!Kx7m ssh ops@10.0.0.12\n\
docker login -u robot -p DckLg#7291!Vm8n registry.corp.internal\n\
mysql -h db.corp.internal -u app -pSqlP#6374!Rn9w prod_db\n";
    fs::write(dir.path.join(".bash_history"), bash_hist).unwrap();
    fs::write(
        dir.path.join("fish_history"),
        "- cmd: sshpass -p FshP#8492!Kx7m ssh ops@10.0.0.12\n  when: 1734200000\n",
    )
    .unwrap();
    fs::write(
        dir.path.join(".zsh_history"),
        "mysql -h localhost -u root -p prod_db\n\
         mysql --protocol=tcp -u root\n\
         curl -u user:pass http://localhost:8080/health\n\
         docker login registry.corp.internal\n",
    )
    .unwrap();

    let engine = ScannerEngine::new();
    let snap = engine.run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![dir.path.to_string_lossy().to_string()],
        include_encrypted: true,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: false,
        include_wide_memo: false,
    });

    let for_file = |name: &str| -> Vec<_> {
        snap.findings
            .iter()
            .filter(|f| f.file_name == name)
            .collect()
    };

    let vendor_hits = for_file("vendor_tokens.txt");
    for expected_rule in [
        "secret.openrouter_key",
        "secret.terraform_cloud_token",
        "secret.vault_token",
        "secret.gitlab_pat",
        "secret.tailscale_key",
        "secret.onepassword_sa",
        "secret.atlassian_token",
        "pack.postman_api_key",
        "pack.doppler_token",
        "secret.digitalocean_token",
        "secret.sentry_org_token",
        "secret.supabase_token",
        "secret.shopify_token",
        "secret.figma_pat",
        "secret.langsmith_key",
        "secret.tavily_key",
        "secret.age_secret_key",
    ] {
        assert!(
            vendor_hits.iter().any(|f| f.rule_id == expected_rule),
            "missing vendor rule {expected_rule} in {vendor_hits:#?}"
        );
    }
    assert!(
        vendor_hits
            .iter()
            .any(|f| f.rule_id == "secret.age_secret_key"
                && f.category == FindingCategory::PrivateKeyCert)
    );
    assert!(
        for_file("vendor_safe.txt").is_empty(),
        "placeholder vendor tokens must not trigger: {:?}",
        for_file("vendor_safe.txt")
    );

    let mcp_hits = for_file("mcp.json");
    assert!(
        mcp_hits.iter().any(|f| {
            f.rule_id == "secret.http_bearer_token"
                || (f.rule_id == "secret.structured_config"
                    && f.masked_match.contains("Authorization = Bearer"))
        }),
        "expected bearer in mcp.json: {mcp_hits:#?}"
    );
    assert!(
        mcp_hits
            .iter()
            .any(|f| f.rule_id == "secret.http_basic_auth_header"
                && f.paired_id.as_deref() == Some("admin")),
        "expected basic auth in mcp.json: {mcp_hits:#?}"
    );
    assert_eq!(
        mcp_hits
            .iter()
            .filter(|f| {
                matches!(
                    f.rule_id.as_str(),
                    "secret.structured_config" | "secret.generic_en_password"
                ) && (f.masked_match.contains("X-API-Key")
                    || f.masked_match.contains("x-auth-token"))
            })
            .count(),
        2,
        "expected kebab-case X-API-Key & x-auth-token in mcp.json: {mcp_hits:#?}"
    );
    assert!(
        for_file("mcp_safe.json").is_empty(),
        "safe mcp_safe.json should have 0 findings: {:?}",
        for_file("mcp_safe.json")
    );

    let docker_hits: Vec<_> = snap
        .findings
        .iter()
        .filter(|f| f.file_name == "config.json" && !f.path.contains("docker_safe"))
        .collect();
    assert!(
        docker_hits
            .iter()
            .any(|f| f.rule_id == "secret.container_registry_auth"
                && f.paired_id.as_deref() == Some("deploy")),
        "expected docker base64 auth with paired_id=deploy: {docker_hits:#?}"
    );
    assert!(
        !snap.findings.iter().any(|f| f.path.contains("docker_safe")),
        "credsStore-only docker config must have 0 findings"
    );

    assert!(
        !for_file("token.json").is_empty(),
        "expected AWS SSO cache token.json finding (must not be pruned)"
    );
    assert!(
        for_file("terraform.tfstate").iter().any(|f| {
            matches!(
                f.rule_id.as_str(),
                "secret.structured_config" | "secret.generic_en_password"
            ) && f.masked_match.contains("TfDb****Zp4w")
        }),
        "expected terraform.tfstate master_password finding: {:?}",
        for_file("terraform.tfstate")
    );

    let bash_hits = for_file(".bash_history");
    assert!(
        bash_hits
            .iter()
            .any(|f| f.rule_id == "secret.http_bearer_token")
            && bash_hits
                .iter()
                .any(|f| f.rule_id == "secret.cli_credential_flag"
                    && f.paired_id.as_deref() == Some("deploy_ops"))
            && bash_hits
                .iter()
                .filter(|f| f.rule_id == "secret.cli_credential_flag")
                .count()
                >= 4,
        "expected curl Bearer, curl -u, sshpass -p, docker login -p, mysql -p in .bash_history: {bash_hits:#?}"
    );
    assert!(
        for_file("fish_history")
            .iter()
            .any(|f| f.category == FindingCategory::ShellHistory
                && f.rule_id == "secret.cli_credential_flag"),
        "expected fish_history ShellHistory finding"
    );
    assert!(
        for_file(".zsh_history").is_empty(),
        "safe .zsh_history commands must have 0 findings: {:?}",
        for_file(".zsh_history")
    );
}

#[test]
fn end_to_end_pii_sparse_xlsx_docx_filename_and_toggle() {
    let dir = TempDir::new("pii_e2e");
    let opts = SimpleFileOptions::default();

    // 1. Sparse Excel .xlsx employee roster (col C '비고' omitted in data rows so col D must align!)
    {
        let mut buf = Vec::new();
        {
            let mut zw = ZipWriter::new(Cursor::new(&mut buf));
            zw.start_file("xl/sharedStrings.xml", opts).unwrap();
            zw.write_all(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="13" uniqueCount="13">
  <si><t>성명</t></si>
  <si><t>부서</t></si>
  <si><t>비고</t></si>
  <si><t>휴대폰</t></si>
  <si><t>김철수</t></si>
  <si><t>개발팀</t></si>
  <si><t>010-2345-6789</t></si>
  <si><t>이영희</t></si>
  <si><t>보안팀</t></si>
  <si><t>010-8765-4321</t></si>
  <si><t>박민준</t></si>
  <si><t>인사팀</t></si>
  <si><t>010-5555-7777</t></si>
</sst>"#
                    .as_bytes(),
            )
            .unwrap();
            zw.start_file("xl/worksheets/sheet1.xml", opts).unwrap();
            zw.write_all(
                br#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c><c r="C1" t="s"><v>2</v></c><c r="D1" t="s"><v>3</v></c></row>
    <row r="2"><c r="A2" t="s"><v>4</v></c><c r="B2" t="s"><v>5</v></c><c r="D2" t="s"><v>6</v></c></row>
    <row r="3"><c r="A3" t="s"><v>7</v></c><c r="B3" t="s"><v>8</v></c><c r="D3" t="s"><v>9</v></c></row>
    <row r="4"><c r="A4" t="s"><v>10</v></c><c r="B4" t="s"><v>11</v></c><c r="D4" t="s"><v>12</v></c></row>
  </sheetData>
</worksheet>"#,
            )
            .unwrap();
            zw.finish().unwrap();
        }
        fs::write(dir.path.join("비상연락망_2026.xlsx"), buf).unwrap();
    }

    // 2. Word .docx with <w:tbl> sensitive HR salary table (multi-paragraph inside <w:tc>)
    {
        let mut buf = Vec::new();
        {
            let mut zw = ZipWriter::new(Cursor::new(&mut buf));
            zw.start_file("word/document.xml", opts).unwrap();
            zw.write_all(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:tbl>
      <w:tr>
        <w:tc><w:p><w:r><w:t>성명</w:t></w:r></w:p></w:tc>
        <w:tc><w:p><w:r><w:t>부서</w:t></w:r></w:p></w:tc>
        <w:tc><w:p><w:r><w:t>연봉</w:t></w:r></w:p></w:tc>
      </w:tr>
      <w:tr>
        <w:tc><w:p><w:r><w:t>남궁민수</w:t></w:r></w:p></w:tc>
        <w:tc><w:p><w:r><w:t>전략기획팀</w:t></w:r></w:p><w:p><w:r><w:t>(서울)</w:t></w:r></w:p></w:tc>
        <w:tc><w:p><w:r><w:t>84000000</w:t></w:r></w:p></w:tc>
      </w:tr>
    </w:tbl>
  </w:body>
</w:document>"#
                    .as_bytes(),
            )
            .unwrap();
            zw.finish().unwrap();
        }
        fs::write(dir.path.join("급여테이블.docx"), buf).unwrap();
    }

    // 3. Routine 2-person business contact table (must NOT trigger)
    fs::write(
        dir.path.join("기안서_담당자.csv"),
        "성명,부서,휴대폰\n홍길동,총무팀,010-1111-2222\n김영수,재무팀,010-3333-4444\n",
    )
    .unwrap();

    // 4. Scanned ID card filename image (Stage 1 fallback)
    fs::write(dir.path.join("신분증사본.jpg"), b"\xFF\xD8\xFF\xE0JFIF_DUMMY").unwrap();

    // 5. Text note combining valid RRN and valid Corporate Registration Number (CRN must not trigger)
    fs::write(
        dir.path.join("메모.txt"),
        "참고: 법인등록번호 110111-1482910\n담당자 번호: 900514-1482913\n",
    )
    .unwrap();

    let engine = ScannerEngine::new();
    let snap = engine.run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![dir.path.to_string_lossy().into_owned()],
        include_encrypted: true,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: false,
        include_wide_memo: false,
    });
    assert_eq!(snap.status, ScanStatus::Completed);

    let xlsx_hits: Vec<_> = snap
        .findings
        .iter()
        .filter(|f| f.file_name == "비상연락망_2026.xlsx")
        .collect();
    assert!(
        xlsx_hits
            .iter()
            .any(|f| f.rule_id == "pii.employee_roster_table"
                && f.severity == Severity::Critical
                && f.category == FindingCategory::PersonalInfo
                && f.masked_match.contains("김*수")
                && f.masked_match.contains("010-****-6789")),
        "expected sparse xlsx roster finding: {xlsx_hits:#?}"
    );
    assert!(
        !xlsx_hits
            .iter()
            .any(|f| f.rule_id == "pii.personal_doc_filename"),
        "content PII detection must subsume filename hint: {xlsx_hits:#?}"
    );

    let docx_hits: Vec<_> = snap
        .findings
        .iter()
        .filter(|f| f.file_name == "급여테이블.docx")
        .collect();
    assert!(
        docx_hits
            .iter()
            .any(|f| f.rule_id == "pii.hr_sensitive_table"
                && f.severity == Severity::Critical
                && f.masked_match.contains("남**수")),
        "expected docx <w:tbl> HR sensitive finding: {docx_hits:#?}"
    );

    assert!(
        !snap
            .findings
            .iter()
            .any(|f| f.file_name == "기안서_담당자.csv"),
        "2-person business contact table must have 0 findings: {:?}",
        snap.findings
    );

    let jpg_hits: Vec<_> = snap
        .findings
        .iter()
        .filter(|f| f.file_name == "신분증사본.jpg")
        .collect();
    assert_eq!(jpg_hits.len(), 1, "expected jpg filename finding: {jpg_hits:#?}");
    assert_eq!(jpg_hits[0].rule_id, "pii.personal_doc_filename");
    assert_eq!(jpg_hits[0].severity, Severity::High);

    let memo_hits: Vec<_> = snap
        .findings
        .iter()
        .filter(|f| f.file_name == "메모.txt")
        .collect();
    assert_eq!(memo_hits.len(), 1, "expected only RRN, zero CRN FPs: {memo_hits:#?}");
    assert_eq!(memo_hits[0].rule_id, "pii.resident_reg_no");
    assert_eq!(memo_hits[0].masked_match, "900514-*******");
    assert!(!memo_hits[0].masked_match.contains("1482913"));

    // Verify include_pii: false suppresses all PersonalInfo findings
    let snap_no_pii = engine.run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![dir.path.to_string_lossy().into_owned()],
        include_encrypted: true,
        include_pii: false,
        custom_keywords: vec![],
        include_test_files: false,
        include_wide_memo: false,
    });
    assert!(
        !snap_no_pii
            .findings
            .iter()
            .any(|f| f.category == FindingCategory::PersonalInfo),
        "include_pii: false must suppress all PersonalInfo findings: {:?}",
        snap_no_pii.findings
    );
}

fn write_test_hwp_with_text(path: &Path, utf16_body: &str) {
    let mut hwp_buf = Cursor::new(Vec::new());
    {
        let mut comp = CompoundFile::create(&mut hwp_buf).unwrap();
        let mut fh = vec![0u8; 256];
        fh[..17].copy_from_slice(b"HWP Document File");
        comp.create_stream("/FileHeader").unwrap().write_all(&fh).unwrap();
        comp.create_storage("/BodyText").unwrap();
        let text_utf16: Vec<u8> = utf16_body
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let header_word: u32 = 67 | ((text_utf16.len() as u32) << 20);
        let mut sec = Vec::new();
        sec.extend_from_slice(&header_word.to_le_bytes());
        sec.extend_from_slice(&text_utf16);
        comp.create_stream("/BodyText/Section0")
            .unwrap()
            .write_all(&sec)
            .unwrap();
        comp.flush().unwrap();
    }
    fs::write(path, hwp_buf.into_inner()).unwrap();
}

#[test]
fn v271_utf8_csv_prefilter_parity_hwp_pdf_and_4col_profiles() {
    let dir = TempDir::new("v271_pii_parity");

    // 1. UTF-8 CSV 3-person roster & 1-row HR salary CSV (previously skipped by fast-reject!)
    fs::write(
        dir.path.join("contacts_utf8.csv"),
        "성명,부서,휴대폰\n김철수,개발팀,010-2345-6789\n이영희,보안팀,010-8765-4321\n박민준,인사팀,010-5555-7777\n",
    )
    .unwrap();
    fs::write(
        dir.path.join("pay_utf8.csv"),
        "성명,부서,급여\n홍길동,개발팀,80000000\n",
    )
    .unwrap();
    fs::write(
        dir.path.join("meeting_2rows.csv"),
        "성명,부서,휴대폰\n김철수,총무팀,010-1111-2222\n이영희,보안팀,010-3333-4444\n",
    )
    .unwrap();

    // 2. UTF-8 TXT short keywords & space/compact variants + negative noise
    fs::write(
        dir.path.join("short_keywords.txt"),
        "우리은행 계좌: 1002-123-456789\n\
         신한은행 110482910472\n\
         급여계좌: 1002123456789\n\
         새마을금고 9002-1234-5678-1\n\
         카드: 9410382746192837\n\
         법인카드 9410 3827 4619 2837\n\
         주민: 9005141482913\n\
         서울-24-482910-02\n",
    )
    .unwrap();
    fs::write(dir.path.join("rrn_en.txt"), "rrn: 9005141482913\n").unwrap();
    fs::write(
        dir.path.join("noise.txt"),
        "2400\n1234\n5678\n9010\n\
         9410 3827 4619 2837\n\
         급여계좌 생성시각 20261216143022\n\
         신한은행 문의 01012345678\n",
    )
    .unwrap();

    // 3. 4-column Word .docx HR side-by-side profile
    {
        let f = fs::File::create(dir.path.join("hr_card_4col.docx")).unwrap();
        let mut zw = ZipWriter::new(f);
        let opts = zip::write::SimpleFileOptions::default();
        zw.start_file("[Content_Types].xml", opts).unwrap();
        zw.write_all(b"<?xml version=\"1.0\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"></Types>").unwrap();
        zw.start_file("word/document.xml", opts).unwrap();
        zw.write_all(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:body><w:tbl>
<w:tr><w:tc><w:p><w:r><w:t>성명</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>홍길동</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>생년월일</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>1990-05-14</w:t></w:r></w:p></w:tc></w:tr>
<w:tr><w:tc><w:p><w:r><w:t>휴대폰</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>010-1234-5678</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>자택주소</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>서울시 서초구 사평대로 100</w:t></w:r></w:p></w:tc></w:tr>
</w:tbl></w:body></w:document>"
                .as_bytes(),
        )
        .unwrap();
        zw.finish().unwrap();
    }

    // 4. Legacy .hwp BodyText cell-per-line 3-person roster vs 2-person negative HWP
    write_test_hwp_with_text(
        &dir.path.join("hwp_roster_3.hwp"),
        "성명\r부서\r휴대폰\r김철수\r개발\r010-2345-6789\r이영희\r보안\r010-8765-4321\r박민준\r인사\r010-5555-7777\r",
    );
    write_test_hwp_with_text(
        &dir.path.join("hwp_meeting_2.hwp"),
        "성명\r부서\r휴대폰\r김철수\r총무\r010-1111-2222\r이영희\r재무\r010-3333-4444\r",
    );

    // 5. CP949 & BOM-less UTF-16BE Korean PDF streams (post-2020 RRN requires decoded Korean label!)
    {
        let (cp949_bytes, _, _) = encoding_rs::EUC_KR.encode("주민등록번호: 210512-3849201");
        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.4\n1 0 obj << /Length ");
        let mut stream = Vec::from(&b"BT /F1 12 Tf ("[..]);
        stream.extend_from_slice(&cp949_bytes);
        stream.extend_from_slice(b") Tj ET");
        pdf.extend_from_slice(stream.len().to_string().as_bytes());
        pdf.extend_from_slice(b" >>\nstream\n");
        pdf.extend_from_slice(&stream);
        pdf.extend_from_slice(b"\nendstream\nendobj\n%%EOF\n");
        fs::write(dir.path.join("cp949_post2020.pdf"), pdf).unwrap();
    }
    {
        let hex_u16be: String = "주민등록번호: 210512-3849201"
            .encode_utf16()
            .map(|u| format!("{u:04X}"))
            .collect();
        let stream = format!("BT /F1 12 Tf <{hex_u16be}> Tj ET");
        let pdf = format!(
            "%PDF-1.4\n1 0 obj << /Length {} >>\nstream\n{stream}\nendstream\nendobj\n%%EOF\n",
            stream.len()
        );
        fs::write(dir.path.join("utf16be_bomless.pdf"), pdf).unwrap();
    }

    // 6. Expanded filenames + template exclusion
    fs::write(dir.path.join("홍길동_운전면허증.jpg"), b"\xFF\xD8\xFF\xE0JFIF").unwrap();
    fs::write(dir.path.join("2026_연봉계약서.pdf"), b"%PDF-1.4\n%%EOF\n").unwrap();
    fs::write(dir.path.join("연봉계약서_양식.docx"), b"").unwrap();

    let scanner = ScannerEngine::new();
    let snap = scanner.run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![dir.path.to_string_lossy().into_owned()],
        include_encrypted: false,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: false,
        include_wide_memo: false,
    });

    for expected in [
        "contacts_utf8.csv",
        "pay_utf8.csv",
        "short_keywords.txt",
        "rrn_en.txt",
        "hr_card_4col.docx",
        "hwp_roster_3.hwp",
        "cp949_post2020.pdf",
        "utf16be_bomless.pdf",
        "홍길동_운전면허증.jpg",
        "2026_연봉계약서.pdf",
    ] {
        assert!(
            snap.findings.iter().any(|f| f.file_name == expected),
            "expected finding for {expected}: {:#?}",
            snap.findings
        );
    }

    let short_hits: Vec<_> = snap
        .findings
        .iter()
        .filter(|f| f.file_name == "short_keywords.txt")
        .collect();
    assert_eq!(short_hits.len(), 8, "expected all 8 short_keywords hits: {short_hits:#?}");

    for absent in ["meeting_2rows.csv", "noise.txt", "hwp_meeting_2.hwp", "연봉계약서_양식.docx"] {
        assert!(
            !snap.findings.iter().any(|f| f.file_name == absent),
            "unexpected false positive for {absent}: {:#?}",
            snap.findings
        );
    }
}

#[test]
fn extensionless_hex_digest_not_paired_and_flate_tounicode_pdf_extracts_korean_rrn() {
    let dir = TempDir::new("hex_id_and_tounicode_pdf");

    // 1. Extensionless files `e` and `s` containing 32-char MD5 / 36-char UUID next to password
    fs::write(
        dir.path.join("e"),
        "id = 91345cad1addde34ea4cfec11df3b5ce\npassword = Alpha!987StrongPass\n",
    )
    .unwrap();
    fs::write(
        dir.path.join("s"),
        "user_id: \"550e8400-e29b-41d4-a716-446655440000\"\npassword: \"Beta!765SecretWord\"\n",
    )
    .unwrap();

    // 2. FlateDecode e-gov PDF with nested `/DecodeParms << /Predictor 1 >>` & late `/ToUnicode` CMap
    // 0001=주, 0002=민, 0003=등, 0004=록, 0005=번, 0006=호, 0007=:, 0008=' ',
    // 0009=9, 000A=0, 000B=5, 000C=1, 000D=4, 000E=-, 000F=8, 0010=2, 0011=3
    let clean_text = b"BT\n/F1 11 Tf\n<000100020003000400050006000700080009000A000A000B000C000D000E000C000D000F00100009000C0011> Tj\nET\n";
    // 0001=주, 0002=민, 0003=등, 0004=록, 0005=번, 0006=호, 0007=:, 0008=' ',
    // 0009=9, 000A=0, 000B=5, 000C=1, 000D=4, 000E=-, 000F=8, 0010=2, 0011=3
    // Sequence: 9 0 0 5 1 4 - 1 4 8 2 9 1 3 -> valid RRN!
    let clean_cmap = b"\
begincmap
1 begincodespacerange
<0000> <FFFF>
endcodespacerange
13 beginbfchar
<0001> <C8FC>
<0002> <BBFC>
<0003> <B4F1>
<0004> <B85D>
<0005> <BC88>
<0006> <D638>
<0007> <003A>
<0008> <0020>
<0009> <0039>
<000A> <0030>
<000B> <0035>
<000C> <0031>
<000D> <0034>
endbfchar
2 beginbfrange
<000E> <000E> <002D>
<000F> <0011> [<0038> <0032> <0033>]
endbfrange
endcmap";

    let mut enc_c = ZlibEncoder::new(Vec::new(), Compression::default());
    enc_c.write_all(clean_text).unwrap();
    let cz = enc_c.finish().unwrap();

    let mut enc_m = ZlibEncoder::new(Vec::new(), Compression::default());
    enc_m.write_all(clean_cmap).unwrap();
    let mz = enc_m.finish().unwrap();

    let mut pdf = Vec::new();
    pdf.extend_from_slice(
        format!(
            "%PDF-1.5\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n\
             2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n\
             3 0 obj << /Type /Page /Parent 2 0 R /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >> endobj\n\
             4 0 obj << /Length {} /Filter /FlateDecode /DecodeParms << /Predictor 1 /Colors 1 >> >>\nstream\n",
            cz.len()
        )
        .as_bytes(),
    );
    pdf.extend_from_slice(&cz);
    pdf.extend_from_slice(
        format!(
            "\nendstream\nendobj\n\
             5 0 obj << /Type /Font /Subtype /Type0 /Encoding /Identity-H /ToUnicode 6 0 R >> endobj\n\
             6 0 obj << /Length {} /Filter /FlateDecode >>\nstream\n",
            mz.len()
        )
        .as_bytes(),
    );
    pdf.extend_from_slice(&mz);
    pdf.extend_from_slice(b"\nendstream\nendobj\n%%EOF\n");

    let pdf_path = dir.path.join("주민등록초본_테스트.pdf");
    fs::write(&pdf_path, &pdf).unwrap();

    let extracted = secret_scanner::extractors::pdf::extract_pdf_sections(&pdf);
    assert!(
        extracted
            .iter()
            .any(|(sec, txt)| sec == "PDF 본문" && txt.contains("900514-1482913")),
        "expected FlateDecode + DecodeParms + ToUnicode CMap extraction, got: {extracted:#?}"
    );

    let scanner = ScannerEngine::new();
    let snap = scanner.run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![dir.path.to_string_lossy().into_owned()],
        include_encrypted: false,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: false,
        include_wide_memo: false,
    });

    for extless in ["e", "s"] {
        let hits: Vec<_> = snap.findings.iter().filter(|f| f.file_name == extless).collect();
        assert!(
            hits.iter().all(|f| f.paired_id.is_none()),
            "hex digest / UUID in extensionless file `{extless}` must NEVER become paired_id: {hits:#?}"
        );
    }

    assert!(
        snap.findings.iter().any(|f| {
            f.file_name == "주민등록초본_테스트.pdf"
                && f.rule_id == "pii.resident_reg_no"
                && f.severity == Severity::Critical
                && f.location.contains("PDF 본문")
        }),
        "expected Critical RRN inside PDF body for 주민등록초본_테스트.pdf, got: {:#?}",
        snap.findings
    );
}

#[cfg(target_os = "linux")]
fn read_proc_status_kb(key: &str) -> usize {
    let Ok(raw) = fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix(key) {
            return rest
                .trim_start_matches(':')
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(0);
        }
    }
    0
}

#[cfg(not(target_os = "linux"))]
fn read_proc_status_kb(_key: &str) -> usize {
    0
}

#[test]
#[ignore]
fn memory_return_20_cycles_reclaims_post_scan_heap() {
    configure_process_allocator();
    let dir = TempDir::new("mem_20_cycles");

    let html_payload = format!(
        "<!doctype html><html><body>{}</body></html>",
        "<div class=\"card mobile-box\">Order 202612160001 ref 4111-0000-0000-0000</div>\n"
            .repeat(1800)
    );
    let csv_payload = format!(
        "date,order,region,amount,status\n{}",
        "2026-12-16,ORD-9841,Seoul,128000,ok\n".repeat(3200)
    );
    let json_payload = format!(
        "[{}]",
        vec![r#"{"id":1029,"cardType":"transit","bankCode":"088","mobile":"na"}"#; 1800]
            .join(",")
    );
    for i in 0..25 {
        fs::write(dir.path.join(format!("p_{i:02}.html")), &html_payload).unwrap();
        fs::write(dir.path.join(format!("c_{i:02}.csv")), &csv_payload).unwrap();
        fs::write(dir.path.join(format!("j_{i:02}.json")), &json_payload).unwrap();
    }
    fs::write(
        dir.path.join("notes.txt"),
        "id = svc_ops\npassword = Alpha!9981PassKey\n주민등록번호: 900514-1482913\n",
    )
    .unwrap();
    fs::write(
        dir.path.join("roster.csv"),
        "성명,부서,휴대폰\n김철수,개발,010-2345-6789\n이영희,보안,010-8765-4321\n박민준,인사,010-5555-7777\n",
    )
    .unwrap();

    let scanner = ScannerEngine::new();
    let baseline_rss = read_proc_status_kb("VmRSS");
    let baseline_anon = read_proc_status_kb("RssAnon");
    let mut after_c1_rss = 0usize;
    let mut after_c1_anon = 0usize;
    let mut after_c20_rss = 0usize;
    let mut after_c20_anon = 0usize;
    let mut peak_rss = 0usize;
    let mut peak_anon = 0usize;

    for cycle in 1..=20 {
        let snap = scanner.run_blocking_scan(ScanRequest {
            preset: ScanPreset::CustomPaths,
            custom_paths: vec![dir.path.to_string_lossy().into_owned()],
            include_encrypted: true,
            include_pii: true,
            custom_keywords: vec![],
            include_test_files: false,
            include_wide_memo: false,
        });
        assert!(!snap.findings.is_empty(), "expected findings on cycle {cycle}");
        peak_rss = peak_rss.max(read_proc_status_kb("VmRSS"));
        peak_anon = peak_anon.max(read_proc_status_kb("RssAnon"));
        drop(snap);
        scanner.clear_secrets();
        assert!(scanner.snapshot().findings.is_empty());

        let rss = read_proc_status_kb("VmRSS");
        let anon = read_proc_status_kb("RssAnon");
        if cycle == 1 {
            after_c1_rss = rss;
            after_c1_anon = anon;
        }
        if cycle == 20 {
            after_c20_rss = rss;
            after_c20_anon = anon;
        }
        if matches!(cycle, 1 | 5 | 10 | 20) {
            println!(
                "cycle={cycle:02} | post_clear_VmRSS={rss}kB | post_clear_RssAnon={anon}kB"
            );
        }
    }

    let hwm = read_proc_status_kb("VmHWM");
    println!(
        "summary | baseline_VmRSS={baseline_rss}kB baseline_RssAnon={baseline_anon}kB | \
         peak_VmRSS={peak_rss}kB peak_RssAnon={peak_anon}kB VmHWM={hwm}kB | \
         after_c1_RssAnon={after_c1_anon}kB after_c20_RssAnon={after_c20_anon}kB \
         after_c1_VmRSS={after_c1_rss}kB after_c20_VmRSS={after_c20_rss}kB"
    );
    assert!(
        after_c20_anon <= after_c1_anon + 4096,
        "RssAnon grew between cycle 1 ({after_c1_anon}kB) and cycle 20 ({after_c20_anon}kB)"
    );
    assert!(
        after_c20_rss <= after_c1_rss + 4096,
        "VmRSS grew between cycle 1 ({after_c1_rss}kB) and cycle 20 ({after_c20_rss}kB)"
    );
}

#[test]
fn detects_docker_readme_cred_xlsx_richtext_partial_zip_jsonl_and_skips_extensionless_shards() {
    let dir = TempDir::new("reg_extractors_v274");

    let docker_dir = dir.path.join(".docker");
    fs::create_dir_all(&docker_dir).unwrap();
    fs::write(
        docker_dir.join("config.json"),
        r#"{"auths":{"ghcr.io":{"auth":"dXNlcjpzdXBlclNlY3JldFBhc3N3b3JkOTk="}}}"#,
    )
    .unwrap();

    fs::write(
        dir.path.join("README_서버접속정보.txt"),
        "운영 DB 비밀번호: ReadmePass!2026\n",
    )
    .unwrap();
    fs::write(
        dir.path.join("README.md"),
        "Project documentation\npassword: your_password_here\n",
    )
    .unwrap();
    fs::write(
        dir.path.join("e"),
        "91345cad1addde34ea4cfec11df3b5ce\nshard payload only\n",
    )
    .unwrap();

    {
        let mut xlsx_buf = Vec::new();
        {
            let mut zw = ZipWriter::new(Cursor::new(&mut xlsx_buf));
            let opt = SimpleFileOptions::default();
            zw.start_file("[Content_Types].xml", opt).unwrap();
            zw.write_all(
                br#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>"#,
            )
            .unwrap();
            zw.start_file("xl/worksheets/sheet1.xml", opt).unwrap();
            zw.write_all(
                br#"<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><r><t>DB_PASSWORD=</t></r><r><rPh><t>skip_ruby</t></rPh><t>RichXlsx!2026@</t></r></is></c></row></sheetData></worksheet>"#,
            )
            .unwrap();
            zw.finish().unwrap();
        }
        fs::write(dir.path.join("rich_inline.xlsx"), xlsx_buf).unwrap();
    }

    let partial_stripe = ["sk", "live", "PartialZip99AbCdEfGhIjKlMn"].join("_");
    {
        let mut zip_buf = Vec::new();
        {
            let mut zw = ZipWriter::new(Cursor::new(&mut zip_buf));
            let opt = SimpleFileOptions::default();
            zw.start_file("locked.bin", opt).unwrap();
            zw.write_all(b"encrypted-blob").unwrap();
            zw.start_file(".env", opt).unwrap();
            zw.write_all(format!("STRIPE_SECRET={partial_stripe}\n").as_bytes())
                .unwrap();
            zw.finish().unwrap();
        }
        zip_buf[6] |= 0x01;
        let first_cd = zip_buf
            .windows(4)
            .position(|w| w == [0x50, 0x4B, 0x01, 0x02])
            .expect("central dir entry");
        zip_buf[first_cd + 8] |= 0x01;
        fs::write(dir.path.join("partial_locked.zip"), zip_buf).unwrap();
    }

    let jsonl_stripe = ["sk", "live", "JsonlDedup88AbCdEfGhIjKlMn"].join("_");
    fs::write(
        dir.path.join("events.jsonl"),
        format!(
            "{{\"token\":\"{jsonl_stripe}\"}}\n{{\"token\":\"{jsonl_stripe}\"}}\n"
        ),
    )
    .unwrap();

    let scanner = ScannerEngine::new();
    let snap = scanner.run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![dir.path.to_string_lossy().into_owned()],
        include_encrypted: true,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: false,
        include_wide_memo: false,
    });

    assert!(
        snap.findings.iter().any(|f| f.file_name == "config.json" && f.path.contains(".docker")),
        ".docker/config.json must be detected: {:#?}",
        snap.findings
    );
    assert!(
        snap.findings.iter().any(|f| f.file_name == "README_서버접속정보.txt"),
        "README_서버접속정보.txt must not be excluded as benign README: {:#?}",
        snap.findings
    );
    assert!(
        !snap.findings.iter().any(|f| f.file_name == "README.md"),
        "standard README.md placeholder must stay excluded"
    );
    assert!(
        !snap.findings.iter().any(|f| f.file_name == "e"),
        "extensionless cache shard e must produce 0 findings: {:#?}",
        snap.findings
    );
    assert!(
        snap.findings.iter().any(|f| f.file_name == "rich_inline.xlsx"),
        "XLSX <is><r><t> rich-text inline runs must be detected: {:#?}",
        snap.findings
    );
    assert!(
        snap.findings.iter().any(|f| f.file_name == "partial_locked.zip" && f.category == FindingCategory::EncryptedFile),
        "partially encrypted zip must flag EncryptedFile: {:#?}",
        snap.findings
    );
    assert!(
        snap.findings.iter().any(|f| f.file_name == "partial_locked.zip" && f.rule_id == "secret.stripe_live"),
        "partially encrypted zip must still scan unencrypted .env entries: {:#?}",
        snap.findings
    );
    let jsonl_hits: Vec<_> = snap
        .findings
        .iter()
        .filter(|f| f.file_name == "events.jsonl" && f.rule_id == "secret.stripe_live")
        .collect();
    assert_eq!(
        jsonl_hits.len(),
        1,
        "identical secret repeated across .jsonl lines must dedup to 1 finding: {jsonl_hits:#?}"
    );
}

#[test]
fn recheck_tracks_sqlite_wal_checkpoint_and_cached_snapshot_stays_deterministic_without_plain_json() {
    let dir = TempDir::new("wal_recheck_cache_v274");
    let state_dir = dir
        .path
        .join("Packages")
        .join("Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe")
        .join("LocalState");
    fs::create_dir_all(&state_dir).unwrap();

    let clean_db = build_sqlite_leaf_page(4096, 100, "ordinary memo text");
    fs::write(state_dir.join("plum.sqlite"), &clean_db).unwrap();

    let wal_page = build_sqlite_leaf_page(4096, 0, "비번 : WalCheckPoint#99");
    let mut wal = vec![0u8; 32 + 24 + 4096];
    wal[0..4].copy_from_slice(&0x377F_0682u32.to_be_bytes());
    wal[8..12].copy_from_slice(&4096u32.to_be_bytes());
    wal[32..36].copy_from_slice(&2u32.to_be_bytes());
    wal[32 + 24..].copy_from_slice(&wal_page);
    let wal_path = state_dir.join("plum.sqlite-wal");
    fs::write(&wal_path, &wal).unwrap();

    let scanner = ScannerEngine::new();
    let _ = scanner.run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![dir.path.to_string_lossy().into_owned()],
        include_encrypted: true,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: false,
        include_wide_memo: false,
    });

    let cached = scanner.snapshot_cached();
    let snap = cached.snapshot();
    assert!(
        snap.findings.iter().any(|f| f.file_name == "plum.sqlite-wal" && !f.removed),
        "expected unresolved finding in plum.sqlite-wal: {:#?}",
        snap.findings
    );
    for (idx, f) in snap.findings.iter().enumerate() {
        let expected_id = format!("f-{}", idx + 1);
        assert_eq!(f.id, expected_id, "findings must have deterministic sequential f-N IDs");
        assert_eq!(
            cached.lookup_path(&expected_id).as_deref(),
            Some(Path::new(&f.path)),
            "O(1) arithmetic lookup_path must match finding path"
        );
    }

    let gz = cached.json_gzip_bytes();
    assert!(!gz.is_empty());
    assert!(
        !cached.has_cached_plain_json(),
        "json_gzip_bytes() must stream directly to gzip without pinning uncompressed JSON"
    );

    fs::write(&wal_path, []).unwrap();
    let updated = scanner.recheck_removed_cached();
    assert!(
        updated
            .snapshot()
            .findings
            .iter()
            .any(|f| f.file_name == "plum.sqlite-wal" && f.removed),
        "truncating plum.sqlite-wal during SQLite checkpoint must mark finding resolved on recheck: {:#?}",
        updated.snapshot().findings
    );
}

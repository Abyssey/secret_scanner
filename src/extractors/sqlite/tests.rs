use super::btree::{decode_sqlite_text_col, push_cleaned_sqlite_text};
use super::*;

fn encode_varint(mut v: u64) -> Vec<u8> {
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

fn build_single_leaf_page_with_text(page_size: usize, hdr_off: usize, text: &str) -> Vec<u8> {
    let mut page = vec![0u8; page_size];
    if hdr_off == 100 {
        page[..16].copy_from_slice(SQLITE_HEADER_MAGIC);
        let ps_u16: u16 = if page_size == 65_536 {
            1
        } else {
            page_size as u16
        };
        page[16..18].copy_from_slice(&ps_u16.to_be_bytes());
    }
    page[hdr_off] = LEAF_TABLE_PAGE_TYPE;
    page[hdr_off + 3..hdr_off + 5].copy_from_slice(&1u16.to_be_bytes());

    // Construct SQLite record: 1 TEXT column -> serial type 13 + 2 * text.len()
    let stype = 13u64 + (text.len() as u64) * 2;
    let mut rec_hdr_body = encode_varint(stype);
    let hdr_len = 1 + rec_hdr_body.len();
    let mut record = vec![hdr_len as u8];
    record.append(&mut rec_hdr_body);
    record.extend_from_slice(text.as_bytes());

    let mut cell = encode_varint(record.len() as u64);
    cell.push(1); // rowid = 1
    cell.extend_from_slice(&record);

    let cell_off = page_size - cell.len();
    page[hdr_off + 8..hdr_off + 10].copy_from_slice(&(cell_off as u16).to_be_bytes());
    page[cell_off..cell_off + cell.len()].copy_from_slice(&cell);
    page
}

#[test]
fn extracts_sticky_notes_from_sqlite_db_and_wal_frames() {
    let page = build_single_leaf_page_with_text(
        4096,
        100,
        "\\id=1234abcd id : admin\n\\id=efgh5678 pw : sticky99",
    );
    let sections = extract_sqlite_text_sections(
        Path::new(
            r"C:\Users\User\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite",
        ),
        &page,
    );
    assert_eq!(sections.len(), 1);
    assert_eq!(sections[0].0, "Sticky Notes DB");
    assert!(sections[0].1.contains("id : admin"));
    assert!(sections[0].1.contains("pw : sticky99"));
    assert!(!sections[0].1.contains("\\id="));

    // WAL simulation: 32-byte WAL header + 24-byte frame header + 4096-byte leaf page (hdr_off=0)
    let wal_page = build_single_leaf_page_with_text(4096, 0, "비번 : walLive4829");
    let mut wal = vec![0u8; 32 + 24 + 4096];
    wal[0..4].copy_from_slice(&WAL_MAGIC_LE.to_be_bytes());
    wal[8..12].copy_from_slice(&4096u32.to_be_bytes());
    wal[32..36].copy_from_slice(&2u32.to_be_bytes()); // page_no
    wal[32 + 24..].copy_from_slice(&wal_page);

    let wal_sections = extract_sqlite_text_sections(
        Path::new(
            r"C:\Users\User\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite-wal",
        ),
        &wal,
    );
    assert_eq!(wal_sections.len(), 1);
    assert_eq!(wal_sections[0].0, "Sticky Notes(WAL)");
    assert!(wal_sections[0].1.contains("비번 : walLive4829"));
}

#[test]
fn filters_all_seven_sticky_colors_supports_utf16_and_stops_cyclic_overflow() {
    let mut seen: HashSet<u64> = HashSet::new();
    let mut out = Vec::new();
    let mut total = 0usize;
    for color in [
        "Yellow", "Green", "Pink", "Purple", "Blue", "Gray", "Charcoal", "Note",
    ] {
        push_cleaned_sqlite_text(color, &mut seen, &mut out, &mut total);
    }
    assert!(out.is_empty());

    // UTF-16LE cell decoding
    let utf16_bytes: Vec<u8> = "pw : Utf16Sticky!99"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let decoded = decode_sqlite_text_col(&utf16_bytes, SqliteTextEncoding::Utf16Le).unwrap();
    assert_eq!(decoded, "pw : Utf16Sticky!99");

    // Multi-page DB with a cyclic overflow page pointing back to itself (page 2 -> page 2)
    let page_size = 512usize;
    let mut db = vec![0u8; page_size * 2];
    db[..16].copy_from_slice(SQLITE_HEADER_MAGIC);
    db[16..18].copy_from_slice(&(page_size as u16).to_be_bytes());
    db[56..60].copy_from_slice(&1u32.to_be_bytes());

    // Page 2 (index 1) overflow points to page 2 endlessly
    db[page_size..page_size + 4].copy_from_slice(&2u32.to_be_bytes());
    let tail = b"OverflowPass!2026";
    db[page_size + 4..page_size + 4 + tail.len()].copy_from_slice(tail);

    // Leaf table page 1 with 1 large overflowing cell pointing to overflow page 2
    let hdr = 100usize;
    db[hdr] = LEAF_TABLE_PAGE_TYPE;
    db[hdr + 3..hdr + 5].copy_from_slice(&1u16.to_be_bytes());
    let stype = 13u64 + 600u64 * 2;
    let mut rec_hdr = encode_varint(stype);
    let rec_hdr_len = 1 + rec_hdr.len();
    let total_p = (rec_hdr_len + 600) as u64;
    let x_max = (page_size - 35) as u64;
    let m = (((page_size - 12) * 32 / 255) - 23) as u64;
    let k = m + ((total_p - m) % ((page_size - 4) as u64));
    let local_len = if k <= x_max { k as usize } else { m as usize };
    let mut cell = encode_varint(total_p);
    cell.push(1);
    cell.push(rec_hdr_len as u8);
    cell.append(&mut rec_hdr);
    cell.extend(std::iter::repeat_n(
        b'x',
        local_len.saturating_sub(rec_hdr_len),
    ));
    cell.extend_from_slice(&2u32.to_be_bytes()); // overflow page 2 (cyclic!)

    let cell_off = page_size - cell.len();
    db[hdr + 8..hdr + 10].copy_from_slice(&(cell_off as u16).to_be_bytes());
    db[cell_off..cell_off + cell.len()].copy_from_slice(&cell);

    let extracted = extract_sqlite_bytes_only(&db);
    assert!(extracted.iter().any(|s| s.contains("OverflowPass!2026")));
}

fn build_record_with_cols(cols: &[(u64, &[u8])]) -> Vec<u8> {
    let mut hdr_body = Vec::new();
    for &(stype, _) in cols {
        hdr_body.extend(encode_varint(stype));
    }
    let hdr_len = if hdr_body.len() + 1 < 128 {
        1 + hdr_body.len()
    } else {
        2 + hdr_body.len()
    };
    let mut rec = encode_varint(hdr_len as u64);
    rec.extend(hdr_body);
    for &(_, data) in cols {
        rec.extend_from_slice(data);
    }
    rec
}

#[test]
fn wal_reassembles_overflow_dedups_note_json_skips_deleted_and_uses_latest_frame() {
    let page_size = 512usize;
    let padding_note = "A".repeat(490);
    let note1_text = format!(
        "\\id=1111aaaa FTP서버\n\\id=2222bbbb 10.20.30.40\n\\id=3333cccc OPS-BIG-01\n\\id=4444dddd ops_big01_999_pwd!\n\\id=5555eeee {padding_note}"
    );
    let json_mirror = r#"{"document":{"text":"sql 비밀번호 : dup_json"}}"#;

    // Build 19-column Sticky Notes active row (col 0 Text, col 9 JSON, col 17 DeletedAt=NULL -> stype 0)
    let mut active_cols: Vec<(u64, &[u8])> = vec![(0, &[]); 19];
    active_cols[0] = (13 + (note1_text.len() as u64) * 2, note1_text.as_bytes());
    active_cols[9] = (13 + (json_mirror.len() as u64) * 2, json_mirror.as_bytes());
    active_cols[17] = (0, &[]); // DeletedAt IS NULL
    let active_rec = build_record_with_cols(&active_cols);

    // Soft-deleted row (DeletedAt = 638000000, serial type 6 -> 8-byte int)
    let deleted_note = "\\id=9999ffff 비밀번호 : DeletedNotePass!99";
    let ts_bytes = 638_000_000_i64.to_be_bytes();
    let mut deleted_cols: Vec<(u64, &[u8])> = vec![(0, &[]); 19];
    deleted_cols[0] = (
        13 + (deleted_note.len() as u64) * 2,
        deleted_note.as_bytes(),
    );
    deleted_cols[17] = (6, &ts_bytes);
    let deleted_rec = build_record_with_cols(&deleted_cols);

    // Stale frame for page 2 (later overwritten by latest frame 1)
    let stale_page2 =
        build_single_leaf_page_with_text(page_size, 0, "\\id=0000aaaa 비밀번호 : StaleWalPass!1");

    // Latest page 2 holds cell 0 (deleted_rec) + cell 1 (overflowing active_rec pointing to WAL overflow page 3)
    let mut page2 = vec![0u8; page_size];
    page2[0] = LEAF_TABLE_PAGE_TYPE;
    page2[3..5].copy_from_slice(&2u16.to_be_bytes());
    let mut cell0 = encode_varint(deleted_rec.len() as u64);
    cell0.push(1);
    cell0.extend_from_slice(&deleted_rec);
    let cell0_off = page_size - cell0.len();
    page2[cell0_off..cell0_off + cell0.len()].copy_from_slice(&cell0);

    let total_p = active_rec.len() as u64;
    let x_max = (page_size - 35) as u64;
    let m = (((page_size - 12) * 32 / 255) - 23) as u64;
    let k = m + ((total_p - m) % ((page_size - 4) as u64));
    let local_len = if k <= x_max { k as usize } else { m as usize };
    assert!(total_p > x_max);

    let mut cell1 = encode_varint(total_p);
    cell1.push(2);
    cell1.extend_from_slice(&active_rec[..local_len]);
    cell1.extend_from_slice(&3u32.to_be_bytes()); // overflow page 3 in WAL!
    let cell1_off = cell0_off - cell1.len();
    page2[cell1_off..cell1_off + cell1.len()].copy_from_slice(&cell1);
    page2[8..10].copy_from_slice(&(cell0_off as u16).to_be_bytes());
    page2[10..12].copy_from_slice(&(cell1_off as u16).to_be_bytes());

    // WAL overflow page 3 + second note page 4 -> tests multi-section numbering `#1`, `#2`
    let mut page3 = vec![0u8; page_size];
    let mut page4_opt: Option<Vec<u8>> = None;
    let rem = &active_rec[local_len..];
    let take3 = rem.len().min(page_size - 4);
    if rem.len() > page_size - 4 {
        page3[0..4].copy_from_slice(&4u32.to_be_bytes());
        let mut p4 = vec![0u8; page_size];
        let r4 = &rem[take3..];
        p4[4..4 + r4.len()].copy_from_slice(r4);
        page4_opt = Some(p4);
    }
    page3[4..4 + take3].copy_from_slice(&rem[..take3]);

    let page5 = build_single_leaf_page_with_text(
        page_size,
        0,
        "\\id=7777aaaa sql 비밀번호 : SecondNote99!",
    );
    // Trailing stale frame with wrong salt must be ignored
    let wrong_salt_page =
        build_single_leaf_page_with_text(page_size, 0, "\\id=8888bbbb 비밀번호 : WrongSaltSecret!");

    let mut wal = Vec::new();
    // WAL header with salt = 0x11223344 / 0x55667788
    let mut hdr = vec![0u8; 32];
    hdr[0..4].copy_from_slice(&WAL_MAGIC_LE.to_be_bytes());
    hdr[8..12].copy_from_slice(&(page_size as u32).to_be_bytes());
    hdr[16..20].copy_from_slice(&0x1122_3344u32.to_be_bytes());
    hdr[20..24].copy_from_slice(&0x5566_7788u32.to_be_bytes());
    wal.extend_from_slice(&hdr);

    let push_frame = |buf: &mut Vec<u8>, pg: u32, salt1: u32, pg_data: &[u8]| {
        let mut fh = [0u8; 24];
        fh[0..4].copy_from_slice(&pg.to_be_bytes());
        fh[8..12].copy_from_slice(&salt1.to_be_bytes());
        fh[12..16].copy_from_slice(&0x5566_7788u32.to_be_bytes());
        buf.extend_from_slice(&fh);
        buf.extend_from_slice(pg_data);
    };

    push_frame(&mut wal, 2, 0x1122_3344, &stale_page2);
    push_frame(&mut wal, 2, 0x1122_3344, &page2);
    push_frame(&mut wal, 3, 0x1122_3344, &page3);
    if let Some(ref p4) = page4_opt {
        push_frame(&mut wal, 4, 0x1122_3344, p4);
    }
    push_frame(&mut wal, 5, 0x1122_3344, &page5);
    push_frame(&mut wal, 6, 0x9999_9999, &wrong_salt_page); // mismatched salt!

    let sections = extract_sqlite_text_sections(
        Path::new(
            r"C:\Users\User\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite-wal",
        ),
        &wal,
    );
    assert_eq!(
        sections.len(),
        2,
        "expected 2 active notes, got {sections:#?}"
    );
    assert_eq!(sections[0].0, "Sticky Notes(WAL) #1");
    assert_eq!(sections[1].0, "Sticky Notes(WAL) #2");

    let combined = format!("{}\n---\n{}", sections[0].1, sections[1].1);
    assert!(
        combined.contains("ops_big01_999_pwd!"),
        "overflow tail missing"
    );
    assert!(
        combined.contains(&padding_note),
        "full WAL overflow missing"
    );
    assert!(combined.contains("SecondNote99!"));
    assert!(
        !combined.contains("dup_json"),
        "JSON AST duplicate column must be skipped"
    );
    assert!(
        !combined.contains("DeletedNotePass!99"),
        "soft-deleted note must be skipped"
    );
    assert!(
        !combined.contains("StaleWalPass!1"),
        "superseded frame must be replaced by latest"
    );
    assert!(
        !combined.contains("WrongSaltSecret!"),
        "mismatched salt frame must stop WAL read"
    );
}

#[test]
fn extracts_notes_sdk_json_blocks_html_gzip_blob_and_companion_wal_overflow() {
    use flate2::{Compression, write::GzEncoder};
    use std::io::Write as _;

    let page_size = 4096usize;
    let build_record_cols = |cols: &[(bool, &[u8])]| -> Vec<u8> {
        let mut hdr_body = Vec::new();
        for &(is_blob, data) in cols {
            let stype = if is_blob {
                12u64 + (data.len() as u64) * 2
            } else {
                13u64 + (data.len() as u64) * 2
            };
            hdr_body.extend_from_slice(&encode_varint(stype));
        }
        let mut hdr_len = hdr_body.len() + 1;
        let mut hdr_prefix = encode_varint(hdr_len as u64);
        if hdr_prefix.len() + hdr_body.len() != hdr_len {
            hdr_len = hdr_prefix.len() + hdr_body.len();
            hdr_prefix = encode_varint(hdr_len as u64);
        }
        let mut rec = Vec::new();
        rec.extend_from_slice(&hdr_prefix);
        rec.extend_from_slice(&hdr_body);
        for &(_, data) in cols {
            rec.extend_from_slice(data);
        }
        rec
    };

    // Row 1: New Sticky Notes JSON rich-text block tree with bold-split inline runs + previewText
    let json_note = r#"{
        "id": "11111111-2222-3333-4444-555555555555",
        "document": {
            "type": "document",
            "blocks": [
                {"type": "paragraph", "content": [{"type": "text", "text": "10.20.30.40:5432"}]},
                {"type": "paragraph", "content": [{"type": "text", "text": "SDK-OPS-01"}]},
                {"type": "paragraph", "content": [{"type": "text", "text": "Sdk"}, {"type": "text", "text": "Note!789"}]}
            ]
        },
        "previewText": "10.20.30.40:5432 SDK-OPS-01 SdkNote!789"
    }"#;
    let rec_json = build_record_cols(&[
        (false, b"11111111-2222-3333-4444-555555555555"),
        (false, json_note.as_bytes()),
        (false, b"2026-12-14T09:00:00Z"),
    ]);

    // Row 2: HTML note body stored in a gzipped BLOB column
    let html_note = "<div class=\"note\"><p>id : html_ops</p><p>pw : <strong>Html&amp;Pass!2026</strong></p></div>";
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(html_note.as_bytes()).unwrap();
    let gz_bytes = gz.finish().unwrap();
    let rec_html_blob = build_record_cols(&[(true, &gz_bytes)]);

    // Row 3: Soft-deleted JSON note must be skipped
    let deleted_json = r#"{"isDeleted":true,"document":{"blocks":[{"content":[{"text":"pw : DeletedJson!99"}]}]}}"#;
    let rec_deleted = build_record_cols(&[(false, deleted_json.as_bytes())]);

    let mut page1 = vec![0u8; page_size];
    page1[..16].copy_from_slice(SQLITE_HEADER_MAGIC);
    page1[16..18].copy_from_slice(&(page_size as u16).to_be_bytes());
    page1[56..60].copy_from_slice(&1u32.to_be_bytes()); // UTF-8
    page1[100] = LEAF_TABLE_PAGE_TYPE;
    page1[103..105].copy_from_slice(&3u16.to_be_bytes());

    let mut cursor = page_size;
    let mut ptrs = Vec::new();
    for (rowid, rec) in [(1u8, &rec_json), (2u8, &rec_html_blob), (3u8, &rec_deleted)] {
        let mut cell = encode_varint(rec.len() as u64);
        cell.push(rowid);
        cell.extend_from_slice(rec);
        cursor -= cell.len();
        page1[cursor..cursor + cell.len()].copy_from_slice(&cell);
        ptrs.push(cursor as u16);
    }
    for (idx, ptr) in ptrs.iter().enumerate() {
        page1[108 + idx * 2..110 + idx * 2].copy_from_slice(&ptr.to_be_bytes());
    }

    // Page 2 in base DB holds an OLD note that will be overridden by companion `-wal`,
    // plus page 3 in base DB holds overflow bytes referenced by the WAL frame for page 2!
    let old_page2 = build_single_leaf_page_with_text(page_size, 0, "비밀번호 : StaleBaseDb!1");
    let pad = "a".repeat(4200);
    let wal_overflow_text = format!("98.10.200.232:67\nWAL-BASE-01\nWalOverflow!99\n{pad}");
    let wal_rec = build_record_cols(&[(false, wal_overflow_text.as_bytes())]);
    let total_p = wal_rec.len() as u64;
    let x_max = (page_size - 35) as u64;
    let m = (((page_size - 12) * 32 / 255) - 23) as u64;
    let k = m + ((total_p - m) % ((page_size - 4) as u64));
    let local_len = if k <= x_max { k as usize } else { m as usize };
    assert!(total_p > x_max);

    let mut wal_page2 = vec![0u8; page_size];
    wal_page2[0] = LEAF_TABLE_PAGE_TYPE;
    wal_page2[3..5].copy_from_slice(&1u16.to_be_bytes());
    let mut wcell = encode_varint(total_p);
    wcell.push(1);
    wcell.extend_from_slice(&wal_rec[..local_len]);
    wcell.extend_from_slice(&3u32.to_be_bytes()); // overflow page 3 lives in BASE DB!
    let woff = page_size - wcell.len();
    wal_page2[woff..woff + wcell.len()].copy_from_slice(&wcell);
    wal_page2[8..10].copy_from_slice(&(woff as u16).to_be_bytes());

    let mut base_page3_overflow = vec![0u8; page_size];
    let rem = &wal_rec[local_len..];
    let take = rem.len().min(page_size - 4);
    base_page3_overflow[4..4 + take].copy_from_slice(&rem[..take]);

    let mut base_db = Vec::new();
    base_db.extend_from_slice(&page1);
    base_db.extend_from_slice(&old_page2);
    base_db.extend_from_slice(&base_page3_overflow);

    let mut wal = vec![0u8; 32];
    wal[0..4].copy_from_slice(&WAL_MAGIC_LE.to_be_bytes());
    wal[8..12].copy_from_slice(&(page_size as u32).to_be_bytes());
    wal[16..20].copy_from_slice(&0xAABB_CCDDu32.to_be_bytes());
    wal[20..24].copy_from_slice(&0x1234_5678u32.to_be_bytes());
    let mut fh = [0u8; 24];
    fh[0..4].copy_from_slice(&2u32.to_be_bytes());
    fh[8..12].copy_from_slice(&0xAABB_CCDDu32.to_be_bytes());
    fh[12..16].copy_from_slice(&0x1234_5678u32.to_be_bytes());
    wal.extend_from_slice(&fh);
    wal.extend_from_slice(&wal_page2);

    let db_path =
        Path::new(r"C:\Users\User\AppData\Local\Microsoft\OneNote\16.0\cache\notes.sdk_a1b2c3.db");
    let wal_path = Path::new(
        r"C:\Users\User\AppData\Local\Microsoft\OneNote\16.0\cache\notes.sdk_a1b2c3.db-wal",
    );

    let db_sections = extract_sqlite_text_sections_with_companion(db_path, &base_db, Some(&wal));
    assert_eq!(
        db_sections.len(),
        2,
        "expected 2 active notes in base DB, got {db_sections:#?}"
    );
    assert!(db_sections[0].0.starts_with("Sticky Notes DB"));
    let db_all = db_sections
        .iter()
        .map(|(_, t)| t.as_str())
        .collect::<Vec<_>>()
        .join("\n---\n");
    assert!(db_all.contains("10.20.30.40:5432\nSDK-OPS-01\nSdkNote!789"));
    assert!(db_all.contains("id : html_ops\npw : Html&Pass!2026"));
    assert!(
        !db_all.contains("DeletedJson!99"),
        "soft-deleted JSON note must be skipped"
    );
    assert!(
        !db_all.contains("StaleBaseDb!1"),
        "WAL-overridden DB page must be skipped in DB pass"
    );

    let wal_sections = extract_sqlite_text_sections_with_companion(wal_path, &wal, Some(&base_db));
    assert_eq!(wal_sections.len(), 1);
    assert_eq!(wal_sections[0].0, "Sticky Notes(WAL)");
    assert!(
        wal_sections[0]
            .1
            .contains("98.10.200.232:67\nWAL-BASE-01\nWalOverflow!99")
    );
    assert!(
        wal_sections[0].1.contains(&pad),
        "cross-file WAL->base DB overflow must reassemble"
    );
}

#[test]
fn decodes_double_quoted_notes_value_document_content_text_without_rowid_and_freelist() {
    let page_size = 4096usize;
    let build_record_cols = |cols: &[&[u8]]| -> Vec<u8> {
        let mut hdr_types = Vec::new();
        let mut body = Vec::new();
        for data in cols {
            let stype = 13u64 + (data.len() as u64) * 2;
            hdr_types.extend_from_slice(&encode_varint(stype));
            body.extend_from_slice(data);
        }
        let mut hdr_len_bytes = encode_varint((hdr_types.len() + 1) as u64);
        let total_hdr = hdr_len_bytes.len() + hdr_types.len();
        hdr_len_bytes = encode_varint(total_hdr as u64);
        let mut rec = Vec::new();
        rec.extend_from_slice(&hdr_len_bytes);
        rec.extend_from_slice(&hdr_types);
        rec.extend_from_slice(&body);
        rec
    };

    // 1) JSON-string double-encoded `notes.value` (`"{\"document\":{\"content\":[{\"content\":{\"text\":...}}]}}"`)
    //    with two accounts sharing the exact same `id : shared_admin` line + .NET default `deletedAt`.
    let inner_json = r#"{
        "id": "note-live-01",
        "deletedAt": "0001-01-01T00:00:00Z",
        "document": {
            "type": "document",
            "content": [
                { "type": "paragraph", "content": { "text": "개발서버" } },
                { "type": "paragraph", "content": { "text": "id : shared_admin" } },
                { "type": "paragraph", "content": { "text": "pw : DevPass!2026" } },
                { "type": "paragraph", "content": { "text": "운영서버" } },
                { "type": "paragraph", "content": { "text": "id : shared_admin" } },
                { "type": "paragraph", "content": { "text": "pw : ProdPass!2026" } }
            ]
        }
    }"#;
    let double_encoded_value = serde_json::to_string(inner_json).unwrap();
    assert!(double_encoded_value.starts_with('"') && double_encoded_value.ends_with('"'));

    // 2) Doubled double-quote (`""`) escaped `notes.value` stored in a WITHOUT ROWID (`0x0A`) page
    let doubled_quote_value = r#""{""document"":{""content"":[{""content"":{""text"":""98.10.200.232:67""}},{""content"":{""text"":""DQ-USER-01""}},{""content"":{""text"":""DqPass_741!""}}]}}""#;

    // 3) Real deleted note on page 1 must be skipped
    let deleted_value = serde_json::to_string(
        r#"{"deletedAt":"2026-12-10T10:00:00Z","document":{"content":[{"content":{"text":"pw : MustSkipDeleted!1"}}]}}"#,
    )
    .unwrap();

    let rec1 = build_record_cols(&[b"notes/key_01", double_encoded_value.as_bytes()]);
    let rec_del = build_record_cols(&[b"notes/key_del", deleted_value.as_bytes()]);

    // Page 1 (`0x0D` Leaf Table) with freelist trunk pointing to page 3 (must be skipped!)
    let mut page1 = vec![0u8; page_size];
    page1[..16].copy_from_slice(SQLITE_HEADER_MAGIC);
    page1[16..18].copy_from_slice(&(page_size as u16).to_be_bytes());
    page1[32..36].copy_from_slice(&3u32.to_be_bytes()); // first freelist trunk = page 3
    page1[36..40].copy_from_slice(&2u32.to_be_bytes()); // 2 freelist pages (page 3 trunk + page 4 leaf)
    page1[56..60].copy_from_slice(&1u32.to_be_bytes()); // UTF-8
    page1[100] = LEAF_TABLE_PAGE_TYPE;
    page1[103..105].copy_from_slice(&2u16.to_be_bytes());

    let mut cursor = page_size;
    let mut ptrs = Vec::new();
    for (rowid, rec) in [(1u8, &rec1), (2u8, &rec_del)] {
        let mut cell = encode_varint(rec.len() as u64);
        cell.push(rowid);
        cell.extend_from_slice(rec);
        cursor -= cell.len();
        page1[cursor..cursor + cell.len()].copy_from_slice(&cell);
        ptrs.push(cursor as u16);
    }
    for (idx, ptr) in ptrs.iter().enumerate() {
        page1[108 + idx * 2..110 + idx * 2].copy_from_slice(&ptr.to_be_bytes());
    }

    // Page 2 (`0x0A` Leaf Index — WITHOUT ROWID table cell has NO rowid varint!)
    let rec2 = build_record_cols(&[b"notes/key_wr", doubled_quote_value.as_bytes()]);
    let mut page2 = vec![0u8; page_size];
    page2[0] = LEAF_INDEX_PAGE_TYPE;
    page2[3..5].copy_from_slice(&1u16.to_be_bytes());
    let mut idx_cell = encode_varint(rec2.len() as u64);
    idx_cell.extend_from_slice(&rec2);
    let idx_off = page_size - idx_cell.len();
    page2[idx_off..idx_off + idx_cell.len()].copy_from_slice(&idx_cell);
    page2[8..10].copy_from_slice(&(idx_off as u16).to_be_bytes());

    // Page 3 (Freelist trunk pointing to page 4 as a free leaf)
    let mut page3 = vec![0u8; page_size];
    page3[4..8].copy_from_slice(&1u32.to_be_bytes()); // 1 leaf page
    page3[8..12].copy_from_slice(&4u32.to_be_bytes()); // page 4 is free

    // Page 4 (Stale freed page still containing an old `0x0D` note — must NOT resurrect!)
    let page4 = build_single_leaf_page_with_text(page_size, 0, "pw : FreedPageGhost!99");

    let mut db = Vec::new();
    db.extend_from_slice(&page1);
    db.extend_from_slice(&page2);
    db.extend_from_slice(&page3);
    db.extend_from_slice(&page4);

    let db_path =
        Path::new(r"C:\Users\User\AppData\Local\Microsoft\OneNote\16.0\cache\notes.sdk_real.db");
    let sections = extract_sqlite_text_sections(db_path, &db);
    assert_eq!(
        sections.len(),
        2,
        "expected 2 live notes, got {sections:#?}"
    );

    let all = sections
        .iter()
        .map(|(_, t)| t.as_str())
        .collect::<Vec<_>>()
        .join("\n===\n");
    // Verify exact newline-joined document.content[*].content.text AND both repeated `id : shared_admin` lines!
    assert!(
        all.contains("개발서버\nid : shared_admin\npw : DevPass!2026\n운영서버\nid : shared_admin\npw : ProdPass!2026"),
        "double-encoded JSON note must preserve exact document.content[*].content.text order and repeated IDs: {all}"
    );
    assert!(
        !all.contains("notes/key_01"),
        "DB row key metadata must not pollute extracted structured note text: {all}"
    );
    // Verify WITHOUT ROWID (`0x0A`) + doubled-quote `""` decoding!
    assert!(
        all.contains("98.10.200.232:67\nDQ-USER-01\nDqPass_741!"),
        "WITHOUT ROWID doubled-quote note must decode cleanly: {all}"
    );
    assert!(
        !all.contains("MustSkipDeleted!1"),
        "real deletedAt note must be skipped"
    );
    assert!(
        !all.contains("FreedPageGhost!99"),
        "freelist page must not resurrect deleted rows"
    );
}

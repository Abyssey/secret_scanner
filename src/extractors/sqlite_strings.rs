//! Pure-Rust read-only SQLite3 DB & `-wal` B-tree text extractor.
//! Used to scan Windows Sticky Notes (`plum.sqlite`, `plum.sqlite-wal`), Joplin,
//! macOS Notes (`NoteStore.sqlite`), etc. without C `libsqlite3` FFI or disk writes.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use encoding_rs::{UTF_16BE, UTF_16LE};
use zeroize::Zeroizing;

const SQLITE_HEADER_MAGIC: &[u8; 16] = b"SQLite format 3\0";
const WAL_MAGIC_LE: u32 = 0x377F_0682;
const WAL_MAGIC_BE: u32 = 0x377F_0683;
const LEAF_TABLE_PAGE_TYPE: u8 = 0x0D;
const MAX_EXTRACTED_BYTES: usize = 2 * 1024 * 1024;
const MAX_RECORD_COLUMNS: usize = 64;
const MAX_OVERFLOW_HOPS: usize = 64;
const MAX_OVERFLOW_PAYLOAD_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SqliteTextEncoding {
    Utf8,
    Utf16Le,
    Utf16Be,
}

pub fn is_sqlite_header(bytes: &[u8]) -> bool {
    bytes.len() >= 100 && bytes.starts_with(SQLITE_HEADER_MAGIC)
}

pub fn is_wal_header(bytes: &[u8]) -> bool {
    if bytes.len() < 32 {
        return false;
    }
    let magic = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    magic == WAL_MAGIC_LE || magic == WAL_MAGIC_BE
}

pub fn extract_sqlite_text_sections(path_hint: &Path, bytes: &[u8]) -> Vec<(String, String)> {
    let blocks = extract_sqlite_bytes_only(bytes);
    if blocks.is_empty() {
        return Vec::new();
    }
    let path_lower = path_hint
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    let base_label =
        if path_lower.contains("microsoft.microsoftstickynotes_") || path_lower.contains("plum.sqlite") {
            if path_lower.ends_with("-wal") {
                "Sticky Notes(WAL)"
            } else {
                "Sticky Notes DB"
            }
        } else if path_lower.ends_with("-wal") {
            "SQLite 메모(WAL)"
        } else {
            "SQLite 메모 DB"
        };

    if blocks.len() == 1 {
        let only = blocks.into_iter().next().unwrap_or_default();
        return if only.trim().is_empty() {
            Vec::new()
        } else {
            vec![(base_label.to_string(), only)]
        };
    }

    blocks
        .into_iter()
        .enumerate()
        .filter(|(_, block)| !block.trim().is_empty())
        .map(|(idx, block)| (format!("{base_label} #{}", idx + 1), block))
        .collect()
}

pub fn extract_sqlite_bytes_only(bytes: &[u8]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut total_bytes = 0usize;

    if is_sqlite_header(bytes) {
        let raw_ps = u16::from_be_bytes([bytes[16], bytes[17]]) as usize;
        let page_size = if raw_ps == 1 { 65_536 } else { raw_ps };
        let reserved = bytes[20] as usize;
        let usable_size = page_size.saturating_sub(reserved);
        let enc = match u32::from_be_bytes([bytes[56], bytes[57], bytes[58], bytes[59]]) {
            2 => SqliteTextEncoding::Utf16Le,
            3 => SqliteTextEncoding::Utf16Be,
            _ => SqliteTextEncoding::Utf8,
        };
        if (512..=65_536).contains(&page_size)
            && page_size.is_power_of_two()
            && usable_size >= 480
        {
            let get_page = |pg: u32| -> Option<&[u8]> {
                let start = (pg as usize).checked_sub(1)?.checked_mul(page_size)?;
                let end = start.checked_add(page_size)?;
                bytes.get(start..end)
            };
            let page_count = bytes.len() / page_size;
            for page_idx in 0..page_count {
                if total_bytes >= MAX_EXTRACTED_BYTES {
                    break;
                }
                let start = page_idx * page_size;
                let page = &bytes[start..start + page_size];
                let hdr_off = if page_idx == 0 { 100 } else { 0 };
                parse_leaf_table_page(
                    &get_page,
                    page,
                    hdr_off,
                    usable_size,
                    enc,
                    &mut seen,
                    &mut out,
                    &mut total_bytes,
                );
            }
        }
    } else if is_wal_header(bytes) {
        let page_size = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
        if (512..=65_536).contains(&page_size) && page_size.is_power_of_two() {
            let header_salts = &bytes[16..24];
            let mut latest_pages: BTreeMap<u32, &[u8]> = BTreeMap::new();
            let mut off = 32usize;
            while off + 24 + page_size <= bytes.len() {
                let pg_no = u32::from_be_bytes([
                    bytes[off],
                    bytes[off + 1],
                    bytes[off + 2],
                    bytes[off + 3],
                ]);
                let frame_salts = &bytes[off + 8..off + 16];
                if frame_salts != header_salts {
                    break;
                }
                if pg_no > 0 {
                    latest_pages.insert(pg_no, &bytes[off + 24..off + 24 + page_size]);
                }
                off += 24 + page_size;
            }

            let mut wal_enc = SqliteTextEncoding::Utf8;
            let mut usable_size = page_size;
            if let Some(pg1) = latest_pages.get(&1)
                && pg1.starts_with(SQLITE_HEADER_MAGIC)
            {
                wal_enc = match u32::from_be_bytes([pg1[56], pg1[57], pg1[58], pg1[59]]) {
                    2 => SqliteTextEncoding::Utf16Le,
                    3 => SqliteTextEncoding::Utf16Be,
                    _ => SqliteTextEncoding::Utf8,
                };
                let reserved = pg1[20] as usize;
                let candidate_usable = page_size.saturating_sub(reserved);
                if candidate_usable >= 480 {
                    usable_size = candidate_usable;
                }
            }

            let get_page = |pg: u32| -> Option<&[u8]> { latest_pages.get(&pg).copied() };
            for (&pg_no, &page) in &latest_pages {
                if total_bytes >= MAX_EXTRACTED_BYTES {
                    break;
                }
                let hdr_off = if pg_no == 1 && page.starts_with(SQLITE_HEADER_MAGIC) {
                    100
                } else {
                    0
                };
                parse_leaf_table_page(
                    &get_page,
                    page,
                    hdr_off,
                    usable_size,
                    wal_enc,
                    &mut seen,
                    &mut out,
                    &mut total_bytes,
                );
            }
        }
    }

    out
}

#[allow(clippy::too_many_arguments)]
fn parse_leaf_table_page<'a>(
    get_page: &dyn Fn(u32) -> Option<&'a [u8]>,
    page: &[u8],
    hdr_off: usize,
    usable_size: usize,
    enc: SqliteTextEncoding,
    seen: &mut HashSet<String>,
    out: &mut Vec<String>,
    total_bytes: &mut usize,
) {
    if hdr_off + 8 > page.len() || page[hdr_off] != LEAF_TABLE_PAGE_TYPE {
        return;
    }
    let cell_count = u16::from_be_bytes([page[hdr_off + 3], page[hdr_off + 4]]) as usize;
    let ptr_arr = hdr_off + 8;
    let Some(ptr_end) = ptr_arr.checked_add(cell_count.saturating_mul(2)) else {
        return;
    };
    if ptr_end > page.len() {
        return;
    }

    for i in 0..cell_count {
        if *total_bytes >= MAX_EXTRACTED_BYTES {
            break;
        }
        let cell_off = u16::from_be_bytes([page[ptr_arr + i * 2], page[ptr_arr + i * 2 + 1]]) as usize;
        if cell_off < hdr_off + 8 || cell_off >= page.len() {
            continue;
        }
        extract_cell_text(
            get_page,
            &page[cell_off..],
            usable_size,
            enc,
            seen,
            out,
            total_bytes,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn extract_cell_text<'a>(
    get_page: &dyn Fn(u32) -> Option<&'a [u8]>,
    cell: &[u8],
    usable_size: usize,
    enc: SqliteTextEncoding,
    seen: &mut HashSet<String>,
    out: &mut Vec<String>,
    total_bytes: &mut usize,
) {
    let mut pos = 0usize;
    let Some((payload_len_u64, next)) = read_sqlite_varint(cell, pos) else {
        return;
    };
    pos = next;
    let Some((_rowid, rec_start)) = read_sqlite_varint(cell, pos) else {
        return;
    };
    if rec_start >= cell.len() {
        return;
    }

    let target_len = (payload_len_u64 as usize).min(MAX_OVERFLOW_PAYLOAD_BYTES);
    let x_max_local = usable_size.saturating_sub(35) as u64;
    let assembled_buf: Option<Zeroizing<Vec<u8>>> = if payload_len_u64 > x_max_local && usable_size > 35
    {
        let u_sub_4 = usable_size.saturating_sub(4).max(1) as u64;
        let m = (((usable_size.saturating_sub(12)) * 32 / 255).saturating_sub(23)) as u64;
        let k = m + ((payload_len_u64.saturating_sub(m)) % u_sub_4);
        let local_len = if k <= x_max_local { k as usize } else { m as usize };
        if rec_start + local_len + 4 <= cell.len() {
            let mut full = Zeroizing::new(Vec::with_capacity(target_len));
            full.extend_from_slice(&cell[rec_start..rec_start + local_len]);
            let mut next_pg = u32::from_be_bytes([
                cell[rec_start + local_len],
                cell[rec_start + local_len + 1],
                cell[rec_start + local_len + 2],
                cell[rec_start + local_len + 3],
            ]);
            let mut visited: HashSet<u32> = HashSet::new();
            let mut hops = 0usize;
            while next_pg > 0
                && hops < MAX_OVERFLOW_HOPS
                && full.len() < target_len
                && visited.insert(next_pg)
            {
                let Some(ov_page) = get_page(next_pg) else {
                    break;
                };
                let pg_end = usable_size.min(ov_page.len());
                if pg_end <= 4 {
                    break;
                }
                let next_chain =
                    u32::from_be_bytes([ov_page[0], ov_page[1], ov_page[2], ov_page[3]]);
                let rem = target_len - full.len();
                let chunk_end = (4 + rem).min(pg_end);
                full.extend_from_slice(&ov_page[4..chunk_end]);
                next_pg = next_chain;
                hops += 1;
            }
            Some(full)
        } else {
            None
        }
    } else {
        None
    };

    let record: &[u8] = match &assembled_buf {
        Some(buf) => buf.as_slice(),
        None => &cell[rec_start..],
    };

    let Some((hdr_size_u64, mut hdr_pos)) = read_sqlite_varint(record, 0) else {
        return;
    };
    let hdr_size = (hdr_size_u64 as usize).min(record.len());
    if hdr_size == 0 || hdr_pos > hdr_size {
        return;
    }

    let hdr_end = hdr_size;
    let mut cols: Vec<u64> = Vec::new();
    while hdr_pos < hdr_end && cols.len() < MAX_RECORD_COLUMNS {
        let Some((stype, next_pos)) = read_sqlite_varint(record, hdr_pos) else {
            break;
        };
        cols.push(stype);
        if next_pos <= hdr_pos {
            break;
        }
        hdr_pos = next_pos;
    }

    let mut decoded_cols: Vec<(u64, Option<String>)> = Vec::with_capacity(cols.len());
    let mut data_pos = hdr_end;
    for stype in cols {
        if data_pos >= record.len() {
            break;
        }
        let col_len = serial_type_len(stype);
        let is_text = stype >= 13 && (stype & 1) == 1;
        let end = data_pos.saturating_add(col_len).min(record.len());
        let decoded = if is_text && col_len >= 2 && data_pos < end {
            decode_sqlite_text_col(&record[data_pos..end], enc)
        } else {
            None
        };
        decoded_cols.push((stype, decoded));
        data_pos = data_pos.saturating_add(col_len);
    }

    if is_sqlite_schema_ddl_row(&decoded_cols) {
        return;
    }

    let has_sticky_markup = decoded_cols
        .iter()
        .any(|(_, txt)| txt.as_deref().is_some_and(|s| s.contains("\\id=")));
    if has_sticky_markup {
        // Windows Sticky Notes `Note` table: col 0 is `Text`, col 9 is JSON AST mirror, col 17 is `DeletedAt`
        if decoded_cols.len() >= 18
            && decoded_cols[0].1.as_deref().is_some_and(|s| s.contains("\\id="))
            && matches!(decoded_cols[17].0, 1..=6 | 9)
        {
            return;
        }
        let mut note_lines = Vec::new();
        for (_, txt_opt) in &decoded_cols {
            let Some(txt) = txt_opt.as_deref() else {
                continue;
            };
            if !txt.contains("\\id=") {
                continue;
            }
            push_cleaned_sqlite_lines(txt, &mut note_lines);
        }
        push_note_block(note_lines, seen, out, total_bytes);
        return;
    }

    let mut row_lines = Vec::new();
    for (_, txt_opt) in &decoded_cols {
        if let Some(txt) = txt_opt.as_deref() {
            push_cleaned_sqlite_lines(txt, &mut row_lines);
        }
    }
    push_note_block(row_lines, seen, out, total_bytes);
}

fn is_sqlite_schema_ddl_row(cols: &[(u64, Option<String>)]) -> bool {
    let Some(first_text) = cols.first().and_then(|(_, t)| t.as_deref()) else {
        return false;
    };
    let kind = first_text.trim();
    if !(kind.eq_ignore_ascii_case("table")
        || kind.eq_ignore_ascii_case("index")
        || kind.eq_ignore_ascii_case("trigger")
        || kind.eq_ignore_ascii_case("view"))
    {
        return false;
    }
    cols.iter().any(|(_, t)| {
        t.as_deref().is_some_and(|s| {
            let trimmed = s.trim_start();
            trimmed.len() >= 10
                && (trimmed[..10].eq_ignore_ascii_case("CREATE TAB")
                    || trimmed[..10].eq_ignore_ascii_case("CREATE IND")
                    || trimmed[..10].eq_ignore_ascii_case("CREATE TRI")
                    || trimmed[..10].eq_ignore_ascii_case("CREATE VIE"))
        })
    })
}

fn push_cleaned_sqlite_lines(raw: &str, lines_out: &mut Vec<String>) {
    let trimmed = raw.trim().trim_end_matches('\0');
    if trimmed.is_empty() || is_sqlite_note_noise_token(trimmed) {
        return;
    }
    let cleaned = strip_sticky_notes_markup(trimmed);
    for line in cleaned.lines() {
        let l = line.trim();
        if l.is_empty() || is_sqlite_note_noise_token(l) {
            continue;
        }
        lines_out.push(l.to_string());
    }
}

fn is_sqlite_note_noise_token(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "note" | "yellow" | "green" | "pink" | "purple" | "blue" | "gray" | "charcoal"
    ) || is_pure_uuid_like(s)
}

fn push_note_block(
    lines: Vec<String>,
    seen: &mut HashSet<String>,
    out: &mut Vec<String>,
    total_bytes: &mut usize,
) {
    if lines.is_empty() || *total_bytes >= MAX_EXTRACTED_BYTES {
        return;
    }
    let block = lines.join("\n");
    if seen.insert(block.clone()) {
        *total_bytes += block.len() + 1;
        out.push(block);
    }
}

fn decode_sqlite_text_col(slice: &[u8], enc: SqliteTextEncoding) -> Option<String> {
    if slice.len() >= 2 && slice.starts_with(&[0xFF, 0xFE]) {
        let (cow, _, _) = UTF_16LE.decode(&slice[2..]);
        return Some(cow.into_owned());
    }
    if slice.len() >= 2 && slice.starts_with(&[0xFE, 0xFF]) {
        let (cow, _, _) = UTF_16BE.decode(&slice[2..]);
        return Some(cow.into_owned());
    }
    match enc {
        SqliteTextEncoding::Utf16Le => {
            let (cow, _, _) = UTF_16LE.decode(slice);
            Some(cow.into_owned())
        }
        SqliteTextEncoding::Utf16Be => {
            let (cow, _, _) = UTF_16BE.decode(slice);
            Some(cow.into_owned())
        }
        SqliteTextEncoding::Utf8 => {
            let pairs = slice.as_chunks::<2>().0;
            let non_empty_pairs = pairs.iter().filter(|c| c[0] != 0 || c[1] != 0).count();
            let utf16le_pairs = pairs.iter().filter(|c| c[0] != 0 && c[1] == 0).count();
            let ascii_pair_start =
                slice.len() >= 2 && slice[0].is_ascii_graphic() && slice[1].is_ascii_graphic();
            if !ascii_pair_start
                && non_empty_pairs >= 4
                && utf16le_pairs * 4 >= non_empty_pairs * 3
            {
                let (cow, _, _) = UTF_16LE.decode(slice);
                return Some(cow.into_owned());
            }
            std::str::from_utf8(slice).ok().map(str::to_string)
        }
    }
}

#[cfg(test)]
fn push_cleaned_sqlite_text(
    raw: &str,
    seen: &mut HashSet<String>,
    out: &mut Vec<String>,
    total_bytes: &mut usize,
) {
    let mut lines = Vec::new();
    push_cleaned_sqlite_lines(raw, &mut lines);
    push_note_block(lines, seen, out, total_bytes);
}

fn strip_sticky_notes_markup(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for (idx, line) in s.lines().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let mut rest = line;
        while let Some(after) = rest.strip_prefix("\\id=") {
            if let Some(sp) = after.find(' ') {
                rest = &after[sp + 1..];
            } else {
                rest = "";
                break;
            }
        }
        out.push_str(rest);
    }
    out
}

fn is_pure_uuid_like(s: &str) -> bool {
    (s.len() == 36 || s.len() == 32)
        && s.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}

fn read_sqlite_varint(buf: &[u8], start: usize) -> Option<(u64, usize)> {
    let mut val: u64 = 0;
    for i in 0..9 {
        let b = *buf.get(start + i)?;
        if i == 8 {
            val = (val << 8) | (b as u64);
            return Some((val, start + 9));
        }
        val = (val << 7) | ((b & 0x7F) as u64);
        if (b & 0x80) == 0 {
            return Some((val, start + i + 1));
        }
    }
    None
}

fn serial_type_len(stype: u64) -> usize {
    match stype {
        0 | 8 | 9 => 0,
        1 => 1,
        2 => 2,
        3 => 3,
        4 => 4,
        5 => 6,
        6 | 7 => 8,
        10 | 11 => 0,
        s if s >= 12 && (s & 1) == 0 => ((s - 12) / 2) as usize,
        s => ((s - 13) / 2) as usize,
    }
}

#[cfg(test)]
mod tests {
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
            let ps_u16: u16 = if page_size == 65_536 { 1 } else { page_size as u16 };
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
            Path::new(r"C:\Users\User\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite"),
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
            Path::new(r"C:\Users\User\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite-wal"),
            &wal,
        );
        assert_eq!(wal_sections.len(), 1);
        assert_eq!(wal_sections[0].0, "Sticky Notes(WAL)");
        assert!(wal_sections[0].1.contains("비번 : walLive4829"));
    }

    #[test]
    fn filters_all_seven_sticky_colors_supports_utf16_and_stops_cyclic_overflow() {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        let mut total = 0usize;
        for color in ["Yellow", "Green", "Pink", "Purple", "Blue", "Gray", "Charcoal", "Note"] {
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
        cell.extend(std::iter::repeat_n(b'x', local_len.saturating_sub(rec_hdr_len)));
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
        let mut active_cols: Vec<(u64, &[u8])> = vec![(0, &[]) ; 19];
        active_cols[0] = (13 + (note1_text.len() as u64) * 2, note1_text.as_bytes());
        active_cols[9] = (13 + (json_mirror.len() as u64) * 2, json_mirror.as_bytes());
        active_cols[17] = (0, &[]); // DeletedAt IS NULL
        let active_rec = build_record_with_cols(&active_cols);

        // Soft-deleted row (DeletedAt = 638000000, serial type 6 -> 8-byte int)
        let deleted_note = "\\id=9999ffff 비밀번호 : DeletedNotePass!99";
        let ts_bytes = 638_000_000_i64.to_be_bytes();
        let mut deleted_cols: Vec<(u64, &[u8])> = vec![(0, &[]); 19];
        deleted_cols[0] = (13 + (deleted_note.len() as u64) * 2, deleted_note.as_bytes());
        deleted_cols[17] = (6, &ts_bytes);
        let deleted_rec = build_record_with_cols(&deleted_cols);

        // Stale frame for page 2 (later overwritten by latest frame 1)
        let stale_page2 = build_single_leaf_page_with_text(page_size, 0, "\\id=0000aaaa 비밀번호 : StaleWalPass!1");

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
            Path::new(r"C:\Users\User\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite-wal"),
            &wal,
        );
        assert_eq!(sections.len(), 2, "expected 2 active notes, got {sections:#?}");
        assert_eq!(sections[0].0, "Sticky Notes(WAL) #1");
        assert_eq!(sections[1].0, "Sticky Notes(WAL) #2");

        let combined = format!("{}\n---\n{}", sections[0].1, sections[1].1);
        assert!(combined.contains("ops_big01_999_pwd!"), "overflow tail missing");
        assert!(combined.contains(&padding_note), "full WAL overflow missing");
        assert!(combined.contains("SecondNote99!"));
        assert!(!combined.contains("dup_json"), "JSON AST duplicate column must be skipped");
        assert!(!combined.contains("DeletedNotePass!99"), "soft-deleted note must be skipped");
        assert!(!combined.contains("StaleWalPass!1"), "superseded frame must be replaced by latest");
        assert!(!combined.contains("WrongSaltSecret!"), "mismatched salt frame must stop WAL read");
    }
}

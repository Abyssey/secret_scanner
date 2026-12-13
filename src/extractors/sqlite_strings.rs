//! Pure-Rust read-only SQLite3 DB & `-wal` B-tree text extractor.
//! Used to scan Windows Sticky Notes (`plum.sqlite`, `plum.sqlite-wal`), Joplin,
//! macOS Notes (`NoteStore.sqlite`), etc. without C `libsqlite3` FFI or disk writes.

use std::collections::HashSet;
use std::path::Path;

const SQLITE_HEADER_MAGIC: &[u8; 16] = b"SQLite format 3\0";
const WAL_MAGIC_LE: u32 = 0x377F_0682;
const WAL_MAGIC_BE: u32 = 0x377F_0683;
const LEAF_TABLE_PAGE_TYPE: u8 = 0x0D;
const MAX_EXTRACTED_BYTES: usize = 2 * 1024 * 1024;
const MAX_RECORD_COLUMNS: usize = 64;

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
    let strings = extract_sqlite_bytes_only(bytes);
    if strings.is_empty() {
        return Vec::new();
    }
    let path_lower = path_hint
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    let label = if path_lower.contains("microsoft.microsoftstickynotes_") || path_lower.contains("plum.sqlite") {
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

    let joined = strings.join("\n");
    if joined.trim().is_empty() {
        Vec::new()
    } else {
        vec![(label.to_string(), joined)]
    }
}

pub fn extract_sqlite_bytes_only(bytes: &[u8]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut total_bytes = 0usize;

    if is_sqlite_header(bytes) {
        let raw_ps = u16::from_be_bytes([bytes[16], bytes[17]]) as usize;
        let page_size = if raw_ps == 1 { 65_536 } else { raw_ps };
        if (512..=65_536).contains(&page_size) && page_size.is_power_of_two() {
            let page_count = bytes.len() / page_size;
            for page_idx in 0..page_count {
                if total_bytes >= MAX_EXTRACTED_BYTES {
                    break;
                }
                let start = page_idx * page_size;
                let page = &bytes[start..start + page_size];
                let hdr_off = if page_idx == 0 { 100 } else { 0 };
                parse_leaf_table_page(page, hdr_off, &mut seen, &mut out, &mut total_bytes);
            }
        }
    } else if is_wal_header(bytes) {
        let page_size = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
        if (512..=65_536).contains(&page_size) && page_size.is_power_of_two() {
            let mut off = 32usize;
            while off + 24 + page_size <= bytes.len() && total_bytes < MAX_EXTRACTED_BYTES {
                let page = &bytes[off + 24..off + 24 + page_size];
                let hdr_off = if page.starts_with(SQLITE_HEADER_MAGIC) {
                    100
                } else {
                    0
                };
                parse_leaf_table_page(page, hdr_off, &mut seen, &mut out, &mut total_bytes);
                off += 24 + page_size;
            }
        }
    }

    out
}

fn parse_leaf_table_page(
    page: &[u8],
    hdr_off: usize,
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
        extract_cell_text(&page[cell_off..], seen, out, total_bytes);
    }
}

fn extract_cell_text(
    cell: &[u8],
    seen: &mut HashSet<String>,
    out: &mut Vec<String>,
    total_bytes: &mut usize,
) {
    let mut pos = 0usize;
    let Some((_payload_len, next)) = read_sqlite_varint(cell, pos) else {
        return;
    };
    pos = next;
    let Some((_rowid, rec_start)) = read_sqlite_varint(cell, pos) else {
        return;
    };
    if rec_start >= cell.len() {
        return;
    }

    let Some((hdr_size_u64, mut hdr_pos)) = read_sqlite_varint(cell, rec_start) else {
        return;
    };
    let hdr_size = (hdr_size_u64 as usize).min(cell.len().saturating_sub(rec_start));
    if hdr_size == 0 || hdr_pos > rec_start + hdr_size {
        return;
    }

    let hdr_end = rec_start + hdr_size;
    let mut cols: Vec<u64> = Vec::new();
    while hdr_pos < hdr_end && cols.len() < MAX_RECORD_COLUMNS {
        let Some((stype, next_pos)) = read_sqlite_varint(cell, hdr_pos) else {
            break;
        };
        cols.push(stype);
        if next_pos <= hdr_pos {
            break;
        }
        hdr_pos = next_pos;
    }

    let mut data_pos = hdr_end;
    for stype in cols {
        if data_pos >= cell.len() || *total_bytes >= MAX_EXTRACTED_BYTES {
            break;
        }
        let col_len = serial_type_len(stype);
        let is_text = stype >= 13 && (stype & 1) == 1;
        let end = data_pos.saturating_add(col_len).min(cell.len());
        if is_text
            && col_len >= 2
            && data_pos < end
            && let Ok(raw_text) = std::str::from_utf8(&cell[data_pos..end])
        {
            push_cleaned_sqlite_text(raw_text, seen, out, total_bytes);
        }
        data_pos = data_pos.saturating_add(col_len);
    }
}

fn push_cleaned_sqlite_text(
    raw: &str,
    seen: &mut HashSet<String>,
    out: &mut Vec<String>,
    total_bytes: &mut usize,
) {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("note")
        || trimmed.eq_ignore_ascii_case("yellow")
        || is_pure_uuid_like(trimmed)
    {
        return;
    }
    // Strip Windows Sticky Notes `\id=<uuid> ` inline formatting prefixes per line
    let cleaned = strip_sticky_notes_markup(trimmed);
    for line in cleaned.lines() {
        let l = line.trim();
        if l.is_empty() || l.chars().count() < 2 {
            continue;
        }
        if seen.insert(l.to_string()) {
            *total_bytes += l.len() + 1;
            out.push(l.to_string());
        }
    }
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
}

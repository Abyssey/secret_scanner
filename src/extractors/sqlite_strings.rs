//! Pure-Rust read-only SQLite3 DB & `-wal` B-tree text extractor.
//! Used to scan Windows Sticky Notes (`plum.sqlite`, `plum.sqlite-wal`,
//! OneNote/Notes SDK `notes.sdk_*.db`, `notes.sdk_*.db-wal`), Joplin,
//! macOS Notes (`NoteStore.sqlite`), etc. without C `libsqlite3` FFI or disk writes.

use std::collections::{BTreeMap, HashSet};
use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;

use aho_corasick::AhoCorasick;
use encoding_rs::{UTF_16BE, UTF_16LE};
use flate2::read::{GzDecoder, ZlibDecoder};
use serde_json::Value;
use zeroize::{Zeroize as _, Zeroizing};

use super::read_bounded_into_zeroizing;

fn fnv1a_64(s: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in s.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

const SQLITE_HEADER_MAGIC: &[u8; 16] = b"SQLite format 3\0";
const WAL_MAGIC_LE: u32 = 0x377F_0682;
const WAL_MAGIC_BE: u32 = 0x377F_0683;
const INTERIOR_INDEX_PAGE_TYPE: u8 = 0x02;
const LEAF_INDEX_PAGE_TYPE: u8 = 0x0A;
const LEAF_TABLE_PAGE_TYPE: u8 = 0x0D;
const MAX_EXTRACTED_BYTES: usize = 4 * 1024 * 1024;
const MAX_RECORD_COLUMNS: usize = 64;
const MAX_OVERFLOW_HOPS: usize = 512;
const MAX_OVERFLOW_PAYLOAD_BYTES: usize = 2 * 1024 * 1024;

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

pub fn is_sticky_notes_path_lower(path_lower: &str) -> bool {
    path_lower.contains("microsoft.microsoftstickynotes_")
        || path_lower.contains("microsoft.office.onenote_")
        || path_lower.contains("/microsoft/stickynotes/")
        || path_lower.contains("/microsoft/sticky notes/")
        || path_lower.contains("/microsoft/onenote/")
        || path_lower.contains("plum.sqlite")
        || path_lower
            .rsplit('/')
            .next()
            .is_some_and(|name| name.starts_with("notes.sdk"))
}

pub fn extract_sqlite_text_sections(path_hint: &Path, bytes: &[u8]) -> Vec<(String, String)> {
    extract_sqlite_text_sections_with_companion(path_hint, bytes, None)
}

pub fn extract_sqlite_text_sections_with_companion(
    path_hint: &Path,
    bytes: &[u8],
    companion_bytes: Option<&[u8]>,
) -> Vec<(String, String)> {
    let blocks = extract_sqlite_bytes_with_companion(bytes, companion_bytes);
    if blocks.is_empty() {
        return Vec::new();
    }
    let path_lower = path_hint
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    let base_label = if is_sticky_notes_path_lower(&path_lower) {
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
    extract_sqlite_bytes_with_companion(bytes, None)
}

fn parse_sqlite_header_params(bytes: &[u8]) -> Option<(usize, usize, SqliteTextEncoding)> {
    if !is_sqlite_header(bytes) {
        return None;
    }
    let raw_ps = u16::from_be_bytes([bytes[16], bytes[17]]) as usize;
    let page_size = if raw_ps == 1 { 65_536 } else { raw_ps };
    let reserved = bytes[20] as usize;
    let usable_size = page_size.saturating_sub(reserved);
    let enc = match u32::from_be_bytes([bytes[56], bytes[57], bytes[58], bytes[59]]) {
        2 => SqliteTextEncoding::Utf16Le,
        3 => SqliteTextEncoding::Utf16Be,
        _ => SqliteTextEncoding::Utf8,
    };
    if (512..=65_536).contains(&page_size) && page_size.is_power_of_two() && usable_size >= 480 {
        Some((page_size, usable_size, enc))
    } else {
        None
    }
}

fn collect_latest_wal_pages(wal_bytes: &[u8]) -> Option<(usize, BTreeMap<u32, &[u8]>)> {
    if !is_wal_header(wal_bytes) {
        return None;
    }
    let page_size = u32::from_be_bytes([wal_bytes[8], wal_bytes[9], wal_bytes[10], wal_bytes[11]])
        as usize;
    if !(512..=65_536).contains(&page_size) || !page_size.is_power_of_two() {
        return None;
    }
    let header_salts = &wal_bytes[16..24];
    let mut latest_pages: BTreeMap<u32, &[u8]> = BTreeMap::new();
    let mut off = 32usize;
    while off + 24 + page_size <= wal_bytes.len() {
        let pg_no = u32::from_be_bytes([
            wal_bytes[off],
            wal_bytes[off + 1],
            wal_bytes[off + 2],
            wal_bytes[off + 3],
        ]);
        let frame_salts = &wal_bytes[off + 8..off + 16];
        if frame_salts != header_salts {
            break;
        }
        if pg_no > 0 {
            latest_pages.insert(pg_no, &wal_bytes[off + 24..off + 24 + page_size]);
        }
        off += 24 + page_size;
    }
    Some((page_size, latest_pages))
}

fn collect_freelist_pages<'a>(
    get_page: &dyn Fn(u32) -> Option<&'a [u8]>,
    header_bytes: &[u8],
    max_pages: usize,
) -> HashSet<u32> {
    let mut free = HashSet::new();
    if header_bytes.len() < 40 {
        return free;
    }
    let mut trunk_pg = u32::from_be_bytes([
        header_bytes[32],
        header_bytes[33],
        header_bytes[34],
        header_bytes[35],
    ]);
    let expected_free = u32::from_be_bytes([
        header_bytes[36],
        header_bytes[37],
        header_bytes[38],
        header_bytes[39],
    ]) as usize;
    if trunk_pg == 0 || expected_free == 0 {
        return free;
    }
    let cap = expected_free.min(max_pages).min(65_536);
    let mut hops = 0usize;
    while trunk_pg > 0 && hops < 1024 && free.len() < cap && free.insert(trunk_pg) {
        let Some(page) = get_page(trunk_pg) else {
            break;
        };
        if page.len() < 8 {
            break;
        }
        let next_trunk = u32::from_be_bytes([page[0], page[1], page[2], page[3]]);
        let leaf_count = u32::from_be_bytes([page[4], page[5], page[6], page[7]]) as usize;
        let max_slots = (page.len() - 8) / 4;
        for i in 0..leaf_count.min(max_slots) {
            if free.len() >= cap {
                break;
            }
            let off = 8 + i * 4;
            let leaf_pg = u32::from_be_bytes([
                page[off],
                page[off + 1],
                page[off + 2],
                page[off + 3],
            ]);
            if leaf_pg > 0 {
                free.insert(leaf_pg);
            }
        }
        trunk_pg = next_trunk;
        hops += 1;
    }
    free
}

pub fn extract_sqlite_bytes_with_companion(
    bytes: &[u8],
    companion_bytes: Option<&[u8]>,
) -> Vec<String> {
    let mut seen: HashSet<u64> = HashSet::new();
    let mut out = Vec::new();
    let mut total_bytes = 0usize;

    if let Some((page_size, usable_size, enc)) = parse_sqlite_header_params(bytes) {
        // When a valid companion `-wal` exists alongside the main DB, pages rewritten in the
        // WAL are skipped here (they are scanned in their latest form via the WAL file) while
        // still serving WAL overflow lookups so non-overridden pages never resurrect deleted rows.
        let wal_overlay = companion_bytes
            .and_then(collect_latest_wal_pages)
            .filter(|(wal_ps, _)| *wal_ps == page_size)
            .map(|(_, pages)| pages);

        let get_page = |pg: u32| -> Option<&[u8]> {
            if let Some(ref wal_pages) = wal_overlay
                && let Some(p) = wal_pages.get(&pg).copied()
            {
                return Some(p);
            }
            let start = (pg as usize).checked_sub(1)?.checked_mul(page_size)?;
            let end = start.checked_add(page_size)?;
            bytes.get(start..end)
        };

        let page_count = bytes.len() / page_size;
        let freelist = collect_freelist_pages(&get_page, bytes, page_count);
        for page_idx in 0..page_count {
            if total_bytes >= MAX_EXTRACTED_BYTES {
                break;
            }
            let pg_no = (page_idx + 1) as u32;
            if freelist.contains(&pg_no)
                || wal_overlay
                    .as_ref()
                    .is_some_and(|wal_pages| wal_pages.contains_key(&pg_no))
            {
                continue;
            }
            let start = page_idx * page_size;
            let page = &bytes[start..start + page_size];
            let hdr_off = if page_idx == 0 { 100 } else { 0 };
            parse_btree_payload_page(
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
    } else if let Some((page_size, latest_pages)) = collect_latest_wal_pages(bytes) {
        let base_params = companion_bytes
            .and_then(parse_sqlite_header_params)
            .filter(|(base_ps, _, _)| *base_ps == page_size);
        let base_db = if base_params.is_some() {
            companion_bytes
        } else {
            None
        };

        let mut wal_enc = base_params.map(|(_, _, e)| e).unwrap_or(SqliteTextEncoding::Utf8);
        let mut usable_size = base_params.map(|(_, u, _)| u).unwrap_or(page_size);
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

        let get_page = |pg: u32| -> Option<&[u8]> {
            if let Some(p) = latest_pages.get(&pg).copied() {
                return Some(p);
            }
            let db = base_db?;
            let start = (pg as usize).checked_sub(1)?.checked_mul(page_size)?;
            let end = start.checked_add(page_size)?;
            db.get(start..end)
        };

        let freelist = if let Some(pg1) = latest_pages
            .get(&1)
            .copied()
            .filter(|p| p.starts_with(SQLITE_HEADER_MAGIC))
            .or(base_db)
        {
            let max_pgs = latest_pages.len() + base_db.map(|d| d.len() / page_size).unwrap_or(0);
            collect_freelist_pages(&get_page, pg1, max_pgs)
        } else {
            HashSet::new()
        };

        for (&pg_no, &page) in &latest_pages {
            if total_bytes >= MAX_EXTRACTED_BYTES {
                break;
            }
            if freelist.contains(&pg_no) {
                continue;
            }
            let hdr_off = if pg_no == 1 && page.starts_with(SQLITE_HEADER_MAGIC) {
                100
            } else {
                0
            };
            parse_btree_payload_page(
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

    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BtreePayloadKind {
    LeafTable,
    LeafIndex,
    InteriorIndex,
}

#[allow(clippy::too_many_arguments)]
fn parse_btree_payload_page<'a>(
    get_page: &dyn Fn(u32) -> Option<&'a [u8]>,
    page: &[u8],
    hdr_off: usize,
    usable_size: usize,
    enc: SqliteTextEncoding,
    seen: &mut HashSet<u64>,
    out: &mut Vec<String>,
    total_bytes: &mut usize,
) {
    if hdr_off + 8 > page.len() {
        return;
    }
    let (kind, page_hdr_len) = match page[hdr_off] {
        LEAF_TABLE_PAGE_TYPE => (BtreePayloadKind::LeafTable, 8usize),
        LEAF_INDEX_PAGE_TYPE => (BtreePayloadKind::LeafIndex, 8usize),
        INTERIOR_INDEX_PAGE_TYPE => (BtreePayloadKind::InteriorIndex, 12usize),
        _ => return,
    };
    if hdr_off + page_hdr_len > page.len() {
        return;
    }
    let cell_count = u16::from_be_bytes([page[hdr_off + 3], page[hdr_off + 4]]) as usize;
    let ptr_arr = hdr_off + page_hdr_len;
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
        if cell_off < ptr_arr || cell_off >= page.len() {
            continue;
        }
        extract_cell_text(
            get_page,
            kind,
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
    kind: BtreePayloadKind,
    cell: &[u8],
    usable_size: usize,
    enc: SqliteTextEncoding,
    seen: &mut HashSet<u64>,
    out: &mut Vec<String>,
    total_bytes: &mut usize,
) {
    let mut pos = match kind {
        BtreePayloadKind::InteriorIndex => {
            if cell.len() < 4 {
                return;
            }
            4usize
        }
        BtreePayloadKind::LeafTable | BtreePayloadKind::LeafIndex => 0usize,
    };
    let Some((payload_len_u64, next)) = read_sqlite_varint(cell, pos) else {
        return;
    };
    pos = next;
    let rec_start = match kind {
        BtreePayloadKind::LeafTable => {
            let Some((_rowid, next_after_rowid)) = read_sqlite_varint(cell, pos) else {
                return;
            };
            next_after_rowid
        }
        BtreePayloadKind::LeafIndex | BtreePayloadKind::InteriorIndex => pos,
    };
    if rec_start >= cell.len() {
        return;
    }

    let target_len = (payload_len_u64 as usize).min(MAX_OVERFLOW_PAYLOAD_BYTES);
    let x_max_local = match kind {
        BtreePayloadKind::LeafTable => usable_size.saturating_sub(35) as u64,
        BtreePayloadKind::LeafIndex | BtreePayloadKind::InteriorIndex => {
            (((usable_size.saturating_sub(12)) * 64 / 255).saturating_sub(23)) as u64
        }
    };
    let assembled_buf: Option<Zeroizing<Vec<u8>>> = if payload_len_u64 > x_max_local && usable_size > 35
    {
        let u_sub_4 = usable_size.saturating_sub(4).max(1) as u64;
        let m = (((usable_size.saturating_sub(12)) * 32 / 255).saturating_sub(23)) as u64;
        let k = m + ((payload_len_u64.saturating_sub(m)) % u_sub_4);
        let local_len = if k <= x_max_local { k as usize } else { m as usize };
        if rec_start + local_len + 4 <= cell.len() {
            let mut full = Zeroizing::new(Vec::with_capacity(local_len.max(4096).min(target_len)));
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
        None => {
            let rec_end = rec_start.saturating_add(target_len).min(cell.len());
            &cell[rec_start..rec_end]
        }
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
        let is_blob = stype >= 12 && (stype & 1) == 0;
        let end = data_pos.saturating_add(col_len).min(record.len());
        let decoded = if is_text && col_len >= 2 && data_pos < end {
            decode_sqlite_text_col(&record[data_pos..end], enc)
        } else if is_blob && col_len >= 4 && data_pos < end {
            decode_sqlite_blob_col(&record[data_pos..end])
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

    let mut extracted_blocks: Vec<String> = Vec::new();
    let mut raw_fallback_cols: Vec<&str> = Vec::new();
    for (_, txt_opt) in &decoded_cols {
        let Some(txt) = txt_opt.as_deref() else {
            continue;
        };
        match extract_structured_note_text(txt) {
            StructuredNoteOutcome::Deleted => return,
            StructuredNoteOutcome::Extracted(unwrapped) => {
                if !unwrapped.trim().is_empty() {
                    extracted_blocks.push(unwrapped);
                }
            }
            StructuredNoteOutcome::RawFallback => {
                raw_fallback_cols.push(txt);
            }
        }
    }
    if !extracted_blocks.is_empty() {
        for block in extracted_blocks {
            if *total_bytes >= MAX_EXTRACTED_BYTES {
                break;
            }
            if seen.insert(fnv1a_64(&block)) {
                *total_bytes += block.len() + 1;
                out.push(block);
            }
        }
        return;
    }

    let mut row_lines = Vec::new();
    let mut row_seen: HashSet<String> = HashSet::new();
    for txt in raw_fallback_cols {
        push_cleaned_sqlite_lines_dedup(txt, &mut row_seen, &mut row_lines);
    }
    push_note_block(row_lines, seen, out, total_bytes);
}

enum StructuredNoteOutcome {
    Deleted,
    Extracted(String),
    RawFallback,
}

fn extract_structured_note_text(raw: &str) -> StructuredNoteOutcome {
    let trimmed = raw.trim().trim_end_matches('\0');
    if trimmed.is_empty() || trimmed.len() > MAX_OVERFLOW_PAYLOAD_BYTES {
        return StructuredNoteOutcome::RawFallback;
    }
    if trimmed.starts_with('{') || trimmed.starts_with('[') || trimmed.starts_with('"') {
        let outcome = extract_note_text_from_json(trimmed, 0);
        if !matches!(outcome, StructuredNoteOutcome::RawFallback) {
            return outcome;
        }
        // If `notes.value` was a JSON-encoded string containing HTML or plain text (not JSON object),
        // unwrap the string quotes so HTML / multi-line notes still decode cleanly.
        if trimmed.starts_with('"')
            && trimmed.ends_with('"')
            && let Ok(unquoted) = serde_json::from_str::<String>(trimmed)
        {
            let inner = unquoted.trim();
            if looks_like_html(inner) {
                let plain = strip_html_to_lines(inner);
                if !plain.trim().is_empty() {
                    return StructuredNoteOutcome::Extracted(plain);
                }
            }
        }
    }
    if looks_like_html(trimmed) {
        let plain = strip_html_to_lines(trimmed);
        if !plain.trim().is_empty() {
            return StructuredNoteOutcome::Extracted(plain);
        }
    }
    StructuredNoteOutcome::RawFallback
}

fn unwrap_json_string_layers(mut val: Value, max_depth: u8) -> Option<Value> {
    for _ in 0..max_depth {
        match val {
            Value::Object(_) | Value::Array(_) => return Some(val),
            Value::String(inner) => {
                let t = inner.trim().trim_end_matches('\0');
                if t.is_empty() {
                    return None;
                }
                if let Ok(next) = serde_json::from_str::<Value>(t) {
                    val = next;
                } else if t.contains("\"\"") {
                    let stripped = if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
                        &t[1..t.len() - 1]
                    } else {
                        t
                    };
                    let unescaped = stripped.replace("\"\"", "\"");
                    val = serde_json::from_str::<Value>(unescaped.trim()).ok()?;
                } else {
                    return None;
                }
            }
            _ => return None,
        }
    }
    matches!(val, Value::Object(_) | Value::Array(_)).then_some(val)
}

fn parse_note_json_value(raw: &str) -> Option<Value> {
    let trimmed = raw.trim().trim_end_matches('\0');
    if trimmed.is_empty() || trimmed.len() > MAX_OVERFLOW_PAYLOAD_BYTES {
        return None;
    }

    // 1. Standard JSON object/array or JSON-string-encoded JSON (`"{\"document\":...}"`)
    if let Ok(val) = serde_json::from_str::<Value>(trimmed)
        && let Some(unwrapped) = unwrap_json_string_layers(val, 4)
    {
        return Some(unwrapped);
    }

    // 2. Doubled double-quote encoding (`"{""document"":...}"` or `{""document"":...}`)
    if trimmed.contains("\"\"") {
        let stripped = if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
            &trimmed[1..trimmed.len() - 1]
        } else {
            trimmed
        };
        let unescaped = stripped.replace("\"\"", "\"");
        if let Ok(val) = serde_json::from_str::<Value>(unescaped.trim())
            && let Some(unwrapped) = unwrap_json_string_layers(val, 4)
        {
            return Some(unwrapped);
        }
    }

    // 3. Backslash-escaped JSON without wrapping quotes (`{\"document\":...}`)
    if (trimmed.starts_with(r#"{\""#) && trimmed.ends_with('}'))
        || (trimmed.starts_with(r#"[\""#) && trimmed.ends_with(']'))
    {
        let mut quoted = String::with_capacity(trimmed.len() + 2);
        quoted.push('"');
        quoted.push_str(trimmed);
        quoted.push('"');
        if let Ok(unescaped) = serde_json::from_str::<String>(&quoted)
            && let Ok(val) = serde_json::from_str::<Value>(unescaped.trim())
            && let Some(unwrapped) = unwrap_json_string_layers(val, 4)
        {
            return Some(unwrapped);
        }
    }

    None
}

fn extract_note_text_from_json(trimmed: &str, depth: u8) -> StructuredNoteOutcome {
    if depth > 2 {
        return StructuredNoteOutcome::RawFallback;
    }
    let Some(val) = parse_note_json_value(trimmed) else {
        return StructuredNoteOutcome::RawFallback;
    };
    if is_json_note_deleted(&val) {
        return StructuredNoteOutcome::Deleted;
    }
    if let Some(sdk_lines) = extract_notes_sdk_document_lines(&val) {
        return StructuredNoteOutcome::Extracted(sdk_lines.join("\n"));
    }
    if !is_json_note_document_shape(&val) {
        return StructuredNoteOutcome::RawFallback;
    }
    let mut lines: Vec<String> = Vec::new();
    let mut seen_lines: HashSet<String> = HashSet::new();
    collect_json_note_lines(&val, depth, &mut seen_lines, &mut lines);
    if lines.is_empty() {
        StructuredNoteOutcome::RawFallback
    } else {
        StructuredNoteOutcome::Extracted(lines.join("\n"))
    }
}

fn find_json_field_ci<'a>(map: &'a serde_json::Map<String, Value>, target: &str) -> Option<&'a Value> {
    map.get(target)
        .or_else(|| map.iter().find(|(k, _)| k.eq_ignore_ascii_case(target)).map(|(_, v)| v))
}

fn push_raw_user_note_lines(text: &str, out: &mut Vec<String>) {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return;
    }
    let normalized = if looks_like_html(trimmed) {
        strip_html_to_lines(trimmed)
    } else {
        trimmed.replace("\r\n", "\n")
    };
    for line in normalized.lines() {
        let l = line.trim();
        if !l.is_empty() {
            out.push(l.to_string());
        }
    }
}

fn collect_notes_sdk_block_lines(block: &Value, depth: u8, out: &mut Vec<String>) {
    if depth > 8 {
        return;
    }
    match block {
        Value::String(s) => {
            if let Some(nested) = parse_note_json_value(s) {
                collect_notes_sdk_block_lines(&nested, depth + 1, out);
            } else {
                push_raw_user_note_lines(s, out);
            }
        }
        Value::Array(arr) => {
            if let Some(inline_joined) = try_join_inline_text_runs(arr) {
                push_raw_user_note_lines(&inline_joined, out);
            } else {
                for item in arr {
                    collect_notes_sdk_block_lines(item, depth + 1, out);
                }
            }
        }
        Value::Object(map) => {
            if let Some(content_val) = find_json_field_ci(map, "content") {
                match content_val {
                    Value::Object(content_map) => {
                        if let Some(Value::String(text)) = find_json_field_ci(content_map, "text") {
                            push_raw_user_note_lines(text, out);
                            return;
                        }
                        if let Some(Value::String(html)) = find_json_field_ci(content_map, "bodyHtml")
                            .or_else(|| find_json_field_ci(content_map, "html"))
                            .or_else(|| find_json_field_ci(content_map, "plainText"))
                        {
                            push_raw_user_note_lines(html, out);
                            return;
                        }
                        collect_notes_sdk_block_lines(content_val, depth + 1, out);
                        return;
                    }
                    Value::Array(arr) => {
                        if let Some(inline_joined) = try_join_inline_text_runs(arr) {
                            push_raw_user_note_lines(&inline_joined, out);
                        } else {
                            for item in arr {
                                collect_notes_sdk_block_lines(item, depth + 1, out);
                            }
                        }
                        return;
                    }
                    Value::String(s) => {
                        if let Some(nested) = parse_note_json_value(s) {
                            collect_notes_sdk_block_lines(&nested, depth + 1, out);
                        } else {
                            push_raw_user_note_lines(s, out);
                        }
                        return;
                    }
                    _ => {}
                }
            }
            if let Some(Value::String(text)) = find_json_field_ci(map, "text") {
                push_raw_user_note_lines(text, out);
                return;
            }
            for key in ["blocks", "paragraphs", "children", "items", "nodes", "runs", "inlines"] {
                if let Some(child) = find_json_field_ci(map, key) {
                    collect_notes_sdk_block_lines(child, depth + 1, out);
                }
            }
        }
        _ => {}
    }
}

/// Dedicated extractor for Microsoft Notes SDK (`notes.sdk_*.db`) `notes.value` JSON payloads:
/// extracts `document.content[*].content.text` (and compatible block/inline layouts) joined
/// with `\n` in exact document order, preserving repeated lines such as shared `id : ...` rows.
fn extract_notes_sdk_document_lines(root: &Value) -> Option<Vec<String>> {
    let Value::Object(map) = root else {
        return None;
    };

    // Unwrap nested `value` envelope if present (e.g. `{"value": "{\"document\":...}"}`)
    if let Some(val_field) = find_json_field_ci(map, "value") {
        match val_field {
            Value::Object(_) => {
                if let Some(lines) = extract_notes_sdk_document_lines(val_field) {
                    return Some(lines);
                }
            }
            Value::String(s) => {
                if let Some(parsed) = parse_note_json_value(s)
                    && let Some(lines) = extract_notes_sdk_document_lines(&parsed)
                {
                    return Some(lines);
                }
            }
            _ => {}
        }
    }

    let doc_holder: Option<Value> = match find_json_field_ci(map, "document") {
        Some(Value::String(s)) => parse_note_json_value(s),
        _ => None,
    };
    let doc_val: &Value = if let Some(ref parsed) = doc_holder {
        parsed
    } else if let Some(d @ Value::Object(_)) = find_json_field_ci(map, "document") {
        d
    } else if let Some(Value::Array(_)) = find_json_field_ci(map, "content") {
        root
    } else {
        return None;
    };

    let Value::Object(doc_map) = doc_val else {
        return None;
    };

    let mut lines: Vec<String> = Vec::new();
    if let Some(Value::String(title)) = find_json_field_ci(map, "title") {
        push_raw_user_note_lines(title, &mut lines);
    }

    let blocks_val = find_json_field_ci(doc_map, "content")
        .or_else(|| find_json_field_ci(doc_map, "blocks"))
        .or_else(|| find_json_field_ci(doc_map, "paragraphs"));
    if let Some(blocks) = blocks_val {
        let mut body_lines: Vec<String> = Vec::new();
        collect_notes_sdk_block_lines(blocks, 0, &mut body_lines);
        if !body_lines.is_empty() {
            if !lines.is_empty() && body_lines.first() == lines.first() {
                lines = body_lines;
            } else {
                lines.extend(body_lines);
            }
            return Some(lines);
        }
    }

    None
}

fn is_nonzero_deleted_timestamp(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_i64().is_none_or(|x| x > 0),
        Value::String(s) => {
            let t = s.trim();
            !(t.is_empty()
                || t == "0"
                || t == "-1"
                || t.eq_ignore_ascii_case("null")
                || t.eq_ignore_ascii_case("none")
                || t.eq_ignore_ascii_case("false")
                || t.starts_with("0001-01-01")
                || t.starts_with("1601-01-01")
                || t.starts_with("1970-01-01T00:00:00")
                || t.starts_with("1970-01-01 00:00:00"))
        }
        _ => false,
    }
}

fn is_json_note_deleted(val: &Value) -> bool {
    let Value::Object(map) = val else {
        return false;
    };
    for (k, v) in map {
        let kl = k.to_ascii_lowercase();
        if matches!(kl.as_str(), "isdeleted" | "is_deleted" | "deleted")
            && (matches!(v, Value::Bool(true)) || v.as_i64() == Some(1))
        {
            return true;
        }
        if matches!(kl.as_str(), "deletedat" | "deleted_at" | "deleteddatetime")
            && is_nonzero_deleted_timestamp(v)
        {
            return true;
        }
    }
    false
}

fn is_json_note_document_shape(val: &Value) -> bool {
    match val {
        Value::Object(map) => map.keys().any(|k| {
            let kl = k.to_ascii_lowercase();
            matches!(
                kl.as_str(),
                "document"
                    | "blocks"
                    | "paragraphs"
                    | "bodyhtml"
                    | "body_html"
                    | "contenthtml"
                    | "content_html"
                    | "plaintext"
                    | "plain_text"
                    | "notetext"
                    | "note_text"
                    | "previewtext"
                    | "preview_text"
                    | "ops"
                    | "body"
                    | "text"
                    | "html"
                    | "content"
                    | "children"
                    | "nodes"
                    | "runs"
                    | "inlines"
                    | "markdown"
            )
        }),
        Value::Array(arr) => arr.iter().take(8).any(is_json_note_document_shape),
        _ => false,
    }
}

fn is_json_metadata_key(kl: &str) -> bool {
    matches!(
        kl,
        "id" | "remoteid"
            | "remote_id"
            | "parentid"
            | "parent_id"
            | "localid"
            | "local_id"
            | "serverid"
            | "server_id"
            | "objectid"
            | "object_id"
            | "changekey"
            | "change_key"
            | "etag"
            | "theme"
            | "color"
            | "windowposition"
            | "window_position"
            | "createdat"
            | "created_at"
            | "updatedat"
            | "updated_at"
            | "modifiedat"
            | "modified_at"
            | "deletedat"
            | "deleted_at"
            | "type"
            | "kind"
            | "version"
            | "schemaversion"
            | "schema_version"
            | "fontfamily"
            | "font_family"
            | "fontsize"
            | "font_size"
            | "style"
            | "styles"
            | "attributes"
            | "marks"
            | "syncstate"
            | "sync_state"
            | "clientid"
            | "client_id"
            | "userid"
            | "user_id"
            | "accountid"
            | "account_id"
            | "source"
            | "sourceapp"
            | "mimetype"
            | "mime_type"
    )
}

fn is_json_text_leaf_key(kl: &str) -> bool {
    matches!(
        kl,
        "text"
            | "plaintext"
            | "plain_text"
            | "body"
            | "bodyhtml"
            | "body_html"
            | "html"
            | "contenthtml"
            | "content_html"
            | "title"
            | "content"
            | "value"
            | "insert"
            | "markdown"
            | "notetext"
            | "note_text"
            | "snippet"
            | "previewtext"
            | "preview_text"
            | "description"
            | "document"
    )
}

fn push_unwrapped_text_fragment(
    frag: &str,
    depth: u8,
    seen_lines: &mut HashSet<String>,
    lines: &mut Vec<String>,
) {
    let trimmed = frag.trim();
    if trimmed.is_empty() {
        return;
    }
    if depth < 2
        && ((trimmed.starts_with('{') && trimmed.ends_with('}'))
            || (trimmed.starts_with('[') && trimmed.ends_with(']')))
        && let StructuredNoteOutcome::Extracted(nested) =
            extract_note_text_from_json(trimmed, depth + 1)
    {
        push_cleaned_sqlite_lines_dedup(&nested, seen_lines, lines);
        return;
    }
    if looks_like_html(trimmed) {
        let plain = strip_html_to_lines(trimmed);
        push_cleaned_sqlite_lines_dedup(&plain, seen_lines, lines);
    } else {
        push_cleaned_sqlite_lines_dedup(trimmed, seen_lines, lines);
    }
}

fn try_join_inline_text_runs(arr: &[Value]) -> Option<String> {
    if arr.is_empty() {
        return None;
    }
    let mut joined = String::new();
    let mut saw_inline_leaf = false;
    for item in arr {
        let Value::Object(obj) = item else {
            return None;
        };
        // If an item itself contains nested blocks/children arrays, it's a block list, not inline runs.
        if obj.keys().any(|k| {
            let kl = k.to_ascii_lowercase();
            matches!(kl.as_str(), "blocks" | "children" | "paragraphs" | "nodes")
        }) {
            return None;
        }
        let mut found_text = None;
        for (k, v) in obj {
            let kl = k.to_ascii_lowercase();
            if matches!(kl.as_str(), "text" | "insert" | "value")
                && let Value::String(s) = v
            {
                found_text = Some(s.as_str());
                break;
            }
        }
        if let Some(s) = found_text {
            saw_inline_leaf = true;
            joined.push_str(s);
        } else if obj.get("type").and_then(Value::as_str).is_some_and(|t| {
            t.eq_ignore_ascii_case("hardBreak") || t.eq_ignore_ascii_case("lineBreak")
        }) {
            joined.push('\n');
        } else {
            return None;
        }
    }
    saw_inline_leaf.then_some(joined)
}

fn collect_json_note_lines(
    val: &Value,
    depth: u8,
    seen_lines: &mut HashSet<String>,
    lines: &mut Vec<String>,
) {
    match val {
        Value::Array(arr) => {
            if let Some(inline_joined) = try_join_inline_text_runs(arr) {
                push_unwrapped_text_fragment(&inline_joined, depth, seen_lines, lines);
                return;
            }
            for item in arr {
                collect_json_note_lines(item, depth, seen_lines, lines);
            }
        }
        Value::Object(map) => {
            // Process richer structured content fields before fallback preview fields so
            // deduplication keeps complete multi-line bodies over truncated previews.
            let mut entries: Vec<(u8, String, &Value)> = map
                .iter()
                .map(|(k, v)| {
                    let kl = k.to_ascii_lowercase();
                    let prio = if matches!(
                        kl.as_str(),
                        "title"
                            | "document"
                            | "blocks"
                            | "paragraphs"
                            | "bodyhtml"
                            | "body_html"
                            | "contenthtml"
                            | "content_html"
                            | "html"
                            | "body"
                            | "content"
                            | "ops"
                    ) {
                        0u8
                    } else if matches!(kl.as_str(), "previewtext" | "preview_text" | "snippet") {
                        2u8
                    } else {
                        1u8
                    };
                    (prio, kl, v)
                })
                .collect();
            entries.sort_by_key(|(prio, _, _)| *prio);
            for (_, kl, v) in entries {
                if is_json_metadata_key(&kl) {
                    continue;
                }
                if matches!(kl.as_str(), "previewtext" | "preview_text" | "snippet")
                    && !lines.is_empty()
                {
                    continue;
                }
                match v {
                    Value::String(s) if is_json_text_leaf_key(&kl) => {
                        push_unwrapped_text_fragment(s, depth, seen_lines, lines);
                    }
                    Value::Array(arr) => {
                        if let Some(inline_joined) = try_join_inline_text_runs(arr) {
                            push_unwrapped_text_fragment(&inline_joined, depth, seen_lines, lines);
                        } else {
                            for item in arr {
                                collect_json_note_lines(item, depth, seen_lines, lines);
                            }
                        }
                    }
                    Value::Object(_) => {
                        collect_json_note_lines(v, depth, seen_lines, lines);
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
}

fn looks_like_html(s: &str) -> bool {
    let probe = &s[..s.floor_char_boundary(4096.min(s.len()))];
    if !probe.contains('<') || !probe.contains('>') {
        return false;
    }
    static HTML_TAG_AC: OnceLock<AhoCorasick> = OnceLock::new();
    let ac = HTML_TAG_AC.get_or_init(|| {
        AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build([
                "<p>", "<p ", "</p>", "<div>", "<div ", "</div>", "<br>", "<br/>", "<br />",
                "<span", "</span>", "<li>", "<li ", "</li>", "<tr>", "</tr>", "<td", "</td>",
                "<html", "<body", "<!doctype", "<strong>", "<b>", "<em>", "<h1", "<h2", "<h3",
            ])
            .expect("valid html tag AhoCorasick")
    });
    ac.is_match(probe.as_bytes())
}

fn strip_html_to_lines(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let mut skip_until_close: Option<&'static str> = None;

    while i < bytes.len() {
        if let Some(close_tag) = skip_until_close {
            if bytes[i] == b'<'
                && raw[i..].len() >= close_tag.len()
                && raw[i..i + close_tag.len()].eq_ignore_ascii_case(close_tag)
            {
                i += close_tag.len();
                skip_until_close = None;
                continue;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'<'
            && let Some(rel_end) = raw[i..].find('>')
        {
            let tag_inner = raw[i + 1..i + rel_end].trim();
            let tag_lower = tag_inner
                .split(|c: char| c.is_ascii_whitespace() || c == '/')
                .find(|s| !s.is_empty())
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            let is_closing = tag_inner.starts_with('/');
            if !is_closing && tag_lower == "style" {
                skip_until_close = Some("</style>");
            } else if !is_closing && tag_lower == "script" {
                skip_until_close = Some("</script>");
            } else if matches!(
                tag_lower.as_str(),
                "br" | "p" | "div" | "li" | "tr" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6"
            ) {
                if !out.ends_with('\n') && !out.is_empty() {
                    out.push('\n');
                }
            } else if is_closing && matches!(tag_lower.as_str(), "td" | "th") {
                out.push('\t');
            }
            i += rel_end + 1;
            continue;
        }
        if bytes[i] == b'&'
            && let Some((decoded_char, consumed_len)) = decode_html_entity(&raw[i..])
        {
            out.push(decoded_char);
            i += consumed_len;
            continue;
        }
        if let Some(ch) = raw[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn decode_html_entity(s: &str) -> Option<(char, usize)> {
    let semi = s.get(..12).unwrap_or(s).find(';')?;
    let ent = &s[1..semi];
    let ch = match ent {
        "amp" => '&',
        "lt" => '<',
        "gt" => '>',
        "quot" => '"',
        "apos" => '\'',
        "nbsp" => ' ',
        _ if ent.starts_with("#x") || ent.starts_with("#X") => {
            u32::from_str_radix(&ent[2..], 16).ok().and_then(char::from_u32)?
        }
        _ if ent.starts_with('#') => ent[1..].parse::<u32>().ok().and_then(char::from_u32)?,
        _ => return None,
    };
    Some((ch, semi + 1))
}

fn decode_sqlite_blob_col(slice: &[u8]) -> Option<String> {
    if slice.len() < 4 || slice.len() > MAX_OVERFLOW_PAYLOAD_BYTES {
        return None;
    }
    // Reject media, archive, executable, and PDF binary blobs immediately.
    if slice.starts_with(&[0x89, b'P', b'N', b'G'])
        || slice.starts_with(&[0xFF, 0xD8, 0xFF])
        || slice.starts_with(b"GIF8")
        || slice.starts_with(b"RIFF")
        || slice.starts_with(b"BM")
        || slice.starts_with(b"%PDF")
        || slice.starts_with(b"PK\x03\x04")
        || slice.starts_with(b"OggS")
        || slice.starts_with(b"ID3")
        || slice.starts_with(SQLITE_HEADER_MAGIC)
    {
        return None;
    }

    let mut decompressed: Option<Zeroizing<Vec<u8>>> = None;
    if slice.starts_with(&[0x1F, 0x8B]) {
        let mut out = Zeroizing::new(Vec::new());
        let mut dec = GzDecoder::new(slice).take(MAX_OVERFLOW_PAYLOAD_BYTES as u64);
        if read_bounded_into_zeroizing(&mut dec, &mut out, MAX_OVERFLOW_PAYLOAD_BYTES).is_ok()
            && !out.is_empty()
        {
            decompressed = Some(out);
        }
    } else if slice[0] == 0x78 && matches!(slice[1], 0x01 | 0x5E | 0x9C | 0xDA) {
        let mut out = Zeroizing::new(Vec::new());
        let mut dec = ZlibDecoder::new(slice).take(MAX_OVERFLOW_PAYLOAD_BYTES as u64);
        if read_bounded_into_zeroizing(&mut dec, &mut out, MAX_OVERFLOW_PAYLOAD_BYTES).is_ok()
            && !out.is_empty()
        {
            decompressed = Some(out);
        }
    }

    let payload: &[u8] = decompressed.as_deref().map(Vec::as_slice).unwrap_or(slice);

    if let Some(txt) = decode_sqlite_text_col(payload, SqliteTextEncoding::Utf8) {
        let trimmed = txt.trim().trim_end_matches('\0');
        if is_plausible_note_blob_text(trimmed) {
            return Some(trimmed.to_string());
        }
    }

    // Fallback for compact binary/protobuf note blobs (e.g. Apple Notes gzipped protobuf
    // or Notes SDK binary envelopes): carve valid printable UTF-8 note text segments.
    carve_utf8_note_runs_from_blob(payload)
}

fn is_plausible_note_blob_text(s: &str) -> bool {
    let total = s.chars().count();
    if total < 4 {
        return false;
    }
    let printable = s
        .chars()
        .filter(|c| !c.is_control() || matches!(*c, '\n' | '\r' | '\t'))
        .count();
    if printable * 100 < total * 85 {
        return false;
    }
    s.contains('\n')
        || s.contains(' ')
        || s.contains(':')
        || s.contains('=')
        || s.contains('{')
        || s.contains('<')
        || s.chars().any(|c| ('\u{AC00}'..='\u{D7A3}').contains(&c))
}

fn carve_utf8_note_runs_from_blob(payload: &[u8]) -> Option<String> {
    let mut lines: Vec<String> = Vec::new();
    let mut seen: HashSet<u64> = HashSet::new();
    let mut cur = Zeroizing::new(String::new());
    let mut i = 0usize;

    let flush_run = |cur: &mut Zeroizing<String>, seen: &mut HashSet<u64>, lines: &mut Vec<String>| {
        for raw_line in cur.lines() {
            if lines.len() >= 256 {
                break;
            }
            let t = raw_line.trim();
            if t.chars().count() >= 4
                && !is_sqlite_note_noise_token(t)
                && (t.contains(' ')
                    || t.contains(':')
                    || t.contains('=')
                    || t.contains('.')
                    || t.contains('/')
                    || t.contains('{')
                    || t.contains('<')
                    || t.chars().any(|c| ('\u{AC00}'..='\u{D7A3}').contains(&c)))
                && seen.insert(fnv1a_64(t))
            {
                lines.push(t.to_string());
            }
        }
        cur.zeroize();
    };

    while i < payload.len() && lines.len() < 256 {
        let slice = &payload[i..];
        match std::str::from_utf8(slice) {
            Ok(valid) => {
                for ch in valid.chars() {
                    if lines.len() >= 256 {
                        break;
                    }
                    if (!ch.is_control() || matches!(ch, '\n' | '\r' | '\t')) && cur.len() < 4096 {
                        cur.push(ch);
                    } else {
                        flush_run(&mut cur, &mut seen, &mut lines);
                    }
                }
                break;
            }
            Err(err) => {
                let good = err.valid_up_to();
                if good > 0
                    && let Ok(valid) = std::str::from_utf8(&slice[..good])
                {
                    for ch in valid.chars() {
                        if lines.len() >= 256 {
                            break;
                        }
                        if (!ch.is_control() || matches!(ch, '\n' | '\r' | '\t')) && cur.len() < 4096 {
                            cur.push(ch);
                        } else {
                            flush_run(&mut cur, &mut seen, &mut lines);
                        }
                    }
                }
                flush_run(&mut cur, &mut seen, &mut lines);
                i += good + err.error_len().unwrap_or(1);
            }
        }
    }
    flush_run(&mut cur, &mut seen, &mut lines);

    let joined = lines.join("\n");
    for line in &mut lines {
        line.zeroize();
    }
    if is_plausible_note_blob_text(&joined) {
        Some(joined)
    } else {
        None
    }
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

fn push_cleaned_sqlite_lines_dedup(
    raw: &str,
    row_seen: &mut HashSet<String>,
    lines_out: &mut Vec<String>,
) {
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
        if row_seen.insert(l.to_string()) {
            lines_out.push(l.to_string());
        }
    }
}

fn is_sqlite_note_noise_token(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "note"
            | "stickynote"
            | "sticky_note"
            | "yellow"
            | "green"
            | "pink"
            | "purple"
            | "blue"
            | "gray"
            | "charcoal"
            | "white"
            | "active"
            | "deleted"
            | "synced"
            | "local"
            | "true"
            | "false"
            | "null"
    ) || is_pure_uuid_like(s)
        || is_iso_timestamp_like(s)
}

fn is_iso_timestamp_like(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 19
        && b.len() <= 35
        && b[4] == b'-'
        && b[7] == b'-'
        && matches!(b[10], b'T' | b't' | b' ')
        && b[13] == b':'
        && b[16] == b':'
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit)
        && b[11..13].iter().all(u8::is_ascii_digit)
        && b[14..16].iter().all(u8::is_ascii_digit)
        && b[17..19].iter().all(u8::is_ascii_digit)
}

fn push_note_block(
    lines: Vec<String>,
    seen: &mut HashSet<u64>,
    out: &mut Vec<String>,
    total_bytes: &mut usize,
) {
    if lines.is_empty() || *total_bytes >= MAX_EXTRACTED_BYTES {
        return;
    }
    let block = lines.join("\n");
    if seen.insert(fnv1a_64(&block)) {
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
            if slice.len().is_multiple_of(2) && slice.len() >= 8 && slice.contains(&0) {
                let pairs = slice.as_chunks::<2>().0;
                let non_empty_pairs = pairs.iter().filter(|c| c[0] != 0 || c[1] != 0).count();
                let utf16le_pairs = pairs.iter().filter(|c| c[0] != 0 && c[1] == 0).count();
                let ascii_pair_start = slice[0].is_ascii_graphic() && slice[1].is_ascii_graphic();
                if !ascii_pair_start
                    && non_empty_pairs >= 4
                    && utf16le_pairs * 2 >= non_empty_pairs
                {
                    let (cow, _, _) = UTF_16LE.decode(slice);
                    return Some(cow.into_owned());
                }
            }
            std::str::from_utf8(slice).ok().map(str::to_string)
        }
    }
}

#[cfg(test)]
fn push_cleaned_sqlite_text(
    raw: &str,
    seen: &mut HashSet<u64>,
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
        let mut seen: HashSet<u64> = HashSet::new();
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

        let db_path = Path::new(r"C:\Users\User\AppData\Local\Microsoft\OneNote\16.0\cache\notes.sdk_a1b2c3.db");
        let wal_path = Path::new(r"C:\Users\User\AppData\Local\Microsoft\OneNote\16.0\cache\notes.sdk_a1b2c3.db-wal");

        let db_sections = extract_sqlite_text_sections_with_companion(db_path, &base_db, Some(&wal));
        assert_eq!(db_sections.len(), 2, "expected 2 active notes in base DB, got {db_sections:#?}");
        assert!(db_sections[0].0.starts_with("Sticky Notes DB"));
        let db_all = db_sections.iter().map(|(_, t)| t.as_str()).collect::<Vec<_>>().join("\n---\n");
        assert!(db_all.contains("10.20.30.40:5432\nSDK-OPS-01\nSdkNote!789"));
        assert!(db_all.contains("id : html_ops\npw : Html&Pass!2026"));
        assert!(!db_all.contains("DeletedJson!99"), "soft-deleted JSON note must be skipped");
        assert!(!db_all.contains("StaleBaseDb!1"), "WAL-overridden DB page must be skipped in DB pass");

        let wal_sections = extract_sqlite_text_sections_with_companion(wal_path, &wal, Some(&base_db));
        assert_eq!(wal_sections.len(), 1);
        assert_eq!(wal_sections[0].0, "Sticky Notes(WAL)");
        assert!(wal_sections[0].1.contains("98.10.200.232:67\nWAL-BASE-01\nWalOverflow!99"));
        assert!(wal_sections[0].1.contains(&pad), "cross-file WAL->base DB overflow must reassemble");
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

        let db_path = Path::new(r"C:\Users\User\AppData\Local\Microsoft\OneNote\16.0\cache\notes.sdk_real.db");
        let sections = extract_sqlite_text_sections(db_path, &db);
        assert_eq!(sections.len(), 2, "expected 2 live notes, got {sections:#?}");

        let all = sections.iter().map(|(_, t)| t.as_str()).collect::<Vec<_>>().join("\n===\n");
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
        assert!(!all.contains("MustSkipDeleted!1"), "real deletedAt note must be skipped");
        assert!(!all.contains("FreedPageGhost!99"), "freelist page must not resurrect deleted rows");
    }
}

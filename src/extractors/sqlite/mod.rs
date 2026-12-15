//! Pure-Rust read-only SQLite3 DB & `-wal` B-tree text extractor.
//! Used to scan Windows Sticky Notes (`plum.sqlite`, `plum.sqlite-wal`,
//! OneNote/Notes SDK `notes.sdk_*.db`, `notes.sdk_*.db-wal`), Joplin,
//! macOS Notes (`NoteStore.sqlite`), etc. without C `libsqlite3` FFI or disk writes.

mod btree;
mod html;
mod notes_json;

use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use self::btree::{BtreeScanState, parse_btree_payload_page};

pub(super) const SQLITE_HEADER_MAGIC: &[u8; 16] = b"SQLite format 3\0";
pub(super) const WAL_MAGIC_LE: u32 = 0x377F_0682;
const WAL_MAGIC_BE: u32 = 0x377F_0683;
pub(super) const INTERIOR_INDEX_PAGE_TYPE: u8 = 0x02;
pub(super) const LEAF_INDEX_PAGE_TYPE: u8 = 0x0A;
pub(super) const LEAF_TABLE_PAGE_TYPE: u8 = 0x0D;
pub(super) const MAX_EXTRACTED_BYTES: usize = 4 * 1024 * 1024;
pub(super) const MAX_OVERFLOW_PAYLOAD_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SqliteTextEncoding {
    Utf8,
    Utf16Le,
    Utf16Be,
}

pub(super) fn fnv1a_64(s: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in s.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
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

pub fn extract_sqlite_bytes_with_companion(
    bytes: &[u8],
    companion_bytes: Option<&[u8]>,
) -> Vec<String> {
    let mut seen: HashSet<u64> = HashSet::new();
    let mut out = Vec::new();
    let mut total_bytes = 0usize;

    if let Some((page_size, usable_size, enc)) = parse_sqlite_header_params(bytes) {
        scan_sqlite_db_pages(
            bytes,
            companion_bytes,
            (page_size, usable_size, enc),
            &mut seen,
            &mut out,
            &mut total_bytes,
        );
    } else if let Some((page_size, latest_pages)) = collect_latest_wal_pages(bytes) {
        scan_wal_only_bytes(
            &latest_pages,
            companion_bytes,
            page_size,
            &mut seen,
            &mut out,
            &mut total_bytes,
        );
    }

    out
}

fn scan_sqlite_db_pages(
    bytes: &[u8],
    companion_bytes: Option<&[u8]>,
    (page_size, usable_size, enc): (usize, usize, SqliteTextEncoding),
    seen: &mut HashSet<u64>,
    out: &mut Vec<String>,
    total_bytes: &mut usize,
) {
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
    let mut state = BtreeScanState {
        get_page: &get_page,
        usable_size,
        enc,
        seen,
        out,
        total_bytes,
    };

    for page_idx in 0..page_count {
        if *state.total_bytes >= MAX_EXTRACTED_BYTES {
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
        parse_btree_payload_page(&mut state, page, hdr_off);
    }
}

fn scan_wal_only_bytes<'a>(
    latest_pages: &BTreeMap<u32, &'a [u8]>,
    companion_bytes: Option<&'a [u8]>,
    page_size: usize,
    seen: &mut HashSet<u64>,
    out: &mut Vec<String>,
    total_bytes: &mut usize,
) {
    let base_params = companion_bytes
        .and_then(parse_sqlite_header_params)
        .filter(|(base_ps, _, _)| *base_ps == page_size);
    let base_db = if base_params.is_some() {
        companion_bytes
    } else {
        None
    };

    let mut wal_enc = base_params
        .map(|(_, _, e)| e)
        .unwrap_or(SqliteTextEncoding::Utf8);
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

    let mut state = BtreeScanState {
        get_page: &get_page,
        usable_size,
        enc: wal_enc,
        seen,
        out,
        total_bytes,
    };

    for (&pg_no, &page) in latest_pages {
        if *state.total_bytes >= MAX_EXTRACTED_BYTES {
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
        parse_btree_payload_page(&mut state, page, hdr_off);
    }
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
    let page_size =
        u32::from_be_bytes([wal_bytes[8], wal_bytes[9], wal_bytes[10], wal_bytes[11]]) as usize;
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
            let leaf_pg =
                u32::from_be_bytes([page[off], page[off + 1], page[off + 2], page[off + 3]]);
            if leaf_pg > 0 {
                free.insert(leaf_pg);
            }
        }
        trunk_pg = next_trunk;
        hops += 1;
    }
    free
}

#[cfg(test)]
#[allow(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::wildcard_imports
)]
mod tests;

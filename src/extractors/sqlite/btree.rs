use std::collections::HashSet;
use std::io::Read;

use encoding_rs::{UTF_16BE, UTF_16LE};
use flate2::read::{GzDecoder, ZlibDecoder};
use zeroize::{Zeroize as _, Zeroizing};

use crate::extractors::read_bounded_into_zeroizing;

use super::notes_json::{StructuredNoteOutcome, extract_structured_note_text};
use super::{
    INTERIOR_INDEX_PAGE_TYPE, LEAF_INDEX_PAGE_TYPE, LEAF_TABLE_PAGE_TYPE, MAX_EXTRACTED_BYTES,
    MAX_OVERFLOW_PAYLOAD_BYTES, SQLITE_HEADER_MAGIC, SqliteTextEncoding, fnv1a_64,
};

const MAX_RECORD_COLUMNS: usize = 64;
const MAX_OVERFLOW_HOPS: usize = 512;

pub(super) struct BtreeScanState<'a, 'out> {
    pub(super) get_page: &'out dyn Fn(u32) -> Option<&'a [u8]>,
    pub(super) usable_size: usize,
    pub(super) enc: SqliteTextEncoding,
    pub(super) seen: &'out mut HashSet<u64>,
    pub(super) out: &'out mut Vec<String>,
    pub(super) total_bytes: &'out mut usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BtreePayloadKind {
    LeafTable,
    LeafIndex,
    InteriorIndex,
}

enum CellPayload<'b> {
    Borrowed(&'b [u8]),
    Owned(Zeroizing<Vec<u8>>),
}

impl CellPayload<'_> {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Borrowed(s) => s,
            Self::Owned(v) => v.as_slice(),
        }
    }
}

pub(super) fn parse_btree_payload_page(
    state: &mut BtreeScanState<'_, '_>,
    page: &[u8],
    hdr_off: usize,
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
        if *state.total_bytes >= MAX_EXTRACTED_BYTES {
            break;
        }
        let cell_off =
            u16::from_be_bytes([page[ptr_arr + i * 2], page[ptr_arr + i * 2 + 1]]) as usize;
        if cell_off < ptr_arr || cell_off >= page.len() {
            continue;
        }
        extract_cell_text(state, kind, &page[cell_off..]);
    }
}

fn extract_cell_text(state: &mut BtreeScanState<'_, '_>, kind: BtreePayloadKind, cell: &[u8]) {
    let Some(payload) = assemble_cell_payload(state, kind, cell) else {
        return;
    };
    let Some(decoded_cols) = decode_record_columns(payload.as_slice(), state.enc) else {
        return;
    };
    if is_sqlite_schema_ddl_row(&decoded_cols) {
        return;
    }
    emit_cell_note_blocks(state, &decoded_cols);
}

fn assemble_cell_payload<'b>(
    state: &BtreeScanState<'_, '_>,
    kind: BtreePayloadKind,
    cell: &'b [u8],
) -> Option<CellPayload<'b>> {
    let start_pos = match kind {
        BtreePayloadKind::InteriorIndex => {
            if cell.len() < 4 {
                return None;
            }
            4usize
        }
        BtreePayloadKind::LeafTable | BtreePayloadKind::LeafIndex => 0usize,
    };
    let (payload_len_u64, next) = read_sqlite_varint(cell, start_pos)?;
    let rec_start = match kind {
        BtreePayloadKind::LeafTable => read_sqlite_varint(cell, next)?.1,
        BtreePayloadKind::LeafIndex | BtreePayloadKind::InteriorIndex => next,
    };
    if rec_start >= cell.len() {
        return None;
    }

    let target_len = (payload_len_u64 as usize).min(MAX_OVERFLOW_PAYLOAD_BYTES);
    let x_max_local = match kind {
        BtreePayloadKind::LeafTable => state.usable_size.saturating_sub(35) as u64,
        BtreePayloadKind::LeafIndex | BtreePayloadKind::InteriorIndex => {
            (((state.usable_size.saturating_sub(12)) * 64 / 255).saturating_sub(23)) as u64
        }
    };
    if payload_len_u64 <= x_max_local || state.usable_size <= 35 {
        let rec_end = rec_start.saturating_add(target_len).min(cell.len());
        return Some(CellPayload::Borrowed(&cell[rec_start..rec_end]));
    }

    let u_sub_4 = state.usable_size.saturating_sub(4).max(1) as u64;
    let m = (((state.usable_size.saturating_sub(12)) * 32 / 255).saturating_sub(23)) as u64;
    let k = m + ((payload_len_u64.saturating_sub(m)) % u_sub_4);
    let local_len = if k <= x_max_local {
        k as usize
    } else {
        m as usize
    };
    if rec_start + local_len + 4 > cell.len() {
        let rec_end = rec_start.saturating_add(target_len).min(cell.len());
        return Some(CellPayload::Borrowed(&cell[rec_start..rec_end]));
    }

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
        let Some(ov_page) = (state.get_page)(next_pg) else {
            break;
        };
        let pg_end = state.usable_size.min(ov_page.len());
        if pg_end <= 4 {
            break;
        }
        let next_chain = u32::from_be_bytes([ov_page[0], ov_page[1], ov_page[2], ov_page[3]]);
        let rem = target_len - full.len();
        let chunk_end = (4 + rem).min(pg_end);
        full.extend_from_slice(&ov_page[4..chunk_end]);
        next_pg = next_chain;
        hops += 1;
    }
    Some(CellPayload::Owned(full))
}

fn decode_record_columns(
    record: &[u8],
    enc: SqliteTextEncoding,
) -> Option<Vec<(u64, Option<String>)>> {
    let (hdr_size_u64, mut hdr_pos) = read_sqlite_varint(record, 0)?;
    let hdr_size = (hdr_size_u64 as usize).min(record.len());
    if hdr_size == 0 || hdr_pos > hdr_size {
        return None;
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
    Some(decoded_cols)
}

fn emit_cell_note_blocks(
    state: &mut BtreeScanState<'_, '_>,
    decoded_cols: &[(u64, Option<String>)],
) {
    let has_sticky_markup = decoded_cols
        .iter()
        .any(|(_, txt)| txt.as_deref().is_some_and(|s| s.contains("\\id=")));
    if has_sticky_markup {
        // Windows Sticky Notes `Note` table: col 0 is `Text`, col 9 is JSON AST mirror, col 17 is `DeletedAt`
        if decoded_cols.len() >= 18
            && decoded_cols[0]
                .1
                .as_deref()
                .is_some_and(|s| s.contains("\\id="))
            && matches!(decoded_cols[17].0, 1..=6 | 9)
        {
            return;
        }
        let mut note_lines = Vec::new();
        for (_, txt_opt) in decoded_cols {
            let Some(txt) = txt_opt.as_deref() else {
                continue;
            };
            if txt.contains("\\id=") {
                push_cleaned_sqlite_lines(txt, &mut note_lines);
            }
        }
        push_note_block(note_lines, state.seen, state.out, state.total_bytes);
        return;
    }

    let mut extracted_blocks: Vec<String> = Vec::new();
    let mut raw_fallback_cols: Vec<&str> = Vec::new();
    for (_, txt_opt) in decoded_cols {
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
            StructuredNoteOutcome::RawFallback => raw_fallback_cols.push(txt),
        }
    }
    if !extracted_blocks.is_empty() {
        for block in extracted_blocks {
            if *state.total_bytes >= MAX_EXTRACTED_BYTES {
                break;
            }
            if state.seen.insert(fnv1a_64(&block)) {
                *state.total_bytes += block.len() + 1;
                state.out.push(block);
            }
        }
        return;
    }

    let mut row_lines = Vec::new();
    let mut row_seen: HashSet<String> = HashSet::new();
    for txt in raw_fallback_cols {
        push_cleaned_sqlite_lines_dedup(txt, &mut row_seen, &mut row_lines);
    }
    push_note_block(row_lines, state.seen, state.out, state.total_bytes);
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

fn flush_carved_note_run(
    cur: &mut Zeroizing<String>,
    seen: &mut HashSet<u64>,
    lines: &mut Vec<String>,
) {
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
}

fn push_valid_utf8_note_segment(
    valid: &str,
    cur: &mut Zeroizing<String>,
    seen: &mut HashSet<u64>,
    lines: &mut Vec<String>,
) {
    for ch in valid.chars() {
        if lines.len() >= 256 {
            break;
        }
        if (!ch.is_control() || matches!(ch, '\n' | '\r' | '\t')) && cur.len() < 4096 {
            cur.push(ch);
        } else {
            flush_carved_note_run(cur, seen, lines);
        }
    }
}

fn carve_utf8_note_runs_from_blob(payload: &[u8]) -> Option<String> {
    let mut lines: Vec<String> = Vec::new();
    let mut seen: HashSet<u64> = HashSet::new();
    let mut cur = Zeroizing::new(String::new());
    let mut i = 0usize;

    while i < payload.len() && lines.len() < 256 {
        let slice = &payload[i..];
        match std::str::from_utf8(slice) {
            Ok(valid) => {
                push_valid_utf8_note_segment(valid, &mut cur, &mut seen, &mut lines);
                break;
            }
            Err(err) => {
                let good = err.valid_up_to();
                if good > 0
                    && let Ok(valid) = std::str::from_utf8(&slice[..good])
                {
                    push_valid_utf8_note_segment(valid, &mut cur, &mut seen, &mut lines);
                }
                flush_carved_note_run(&mut cur, &mut seen, &mut lines);
                i += good + err.error_len().unwrap_or(1);
            }
        }
    }
    flush_carved_note_run(&mut cur, &mut seen, &mut lines);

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

pub(super) fn push_cleaned_sqlite_lines_dedup(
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

pub(super) fn decode_sqlite_text_col(slice: &[u8], enc: SqliteTextEncoding) -> Option<String> {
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
                if !ascii_pair_start && non_empty_pairs >= 4 && utf16le_pairs * 2 >= non_empty_pairs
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
pub(super) fn push_cleaned_sqlite_text(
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
    (s.len() == 36 || s.len() == 32) && s.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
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

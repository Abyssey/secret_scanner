use std::collections::HashSet;
use std::io::{Cursor, Read};

use zeroize::Zeroizing;

const MAX_OLE_STREAM_BYTES: u64 = 2 * 1024 * 1024;

/// Carves printable UTF-16LE and ASCII/UTF-8 text strings from unencrypted legacy Office
/// OLE2 containers (`.xls`, `.doc`, `.ppt`) purely in memory.
pub fn extract_ole_office_sections(bytes: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for_each_ole_office_section(bytes, |label, mut sec| {
        let plain = std::mem::take(&mut *sec);
        out.push((label, plain));
        true
    });
    out
}

pub fn for_each_ole_office_section(
    bytes: &[u8],
    mut on_section: impl FnMut(String, Zeroizing<String>) -> bool,
) {
    let Ok(mut comp) = cfb::CompoundFile::open(Cursor::new(bytes)) else {
        return;
    };

    let target_streams: Vec<std::path::PathBuf> = comp
        .walk()
        .filter(|e| e.is_stream())
        .filter(|e| {
            let n = e.name().to_ascii_lowercase();
            matches!(
                n.as_str(),
                "workbook" | "book" | "worddocument" | "powerpoint document" | "1table" | "0table"
            )
        })
        .map(|e| e.path().to_path_buf())
        .collect();

    for sp in target_streams {
        let label = sp
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("OLE")
            .to_string();
        if let Ok(stream) = comp.open_stream(&sp) {
            let mut raw = Zeroizing::new(Vec::new());
            if stream.take(MAX_OLE_STREAM_BYTES).read_to_end(&mut raw).is_ok() {
                let carved = Zeroizing::new(carve_printable_strings(&raw));
                if !carved.trim().is_empty()
                    && !on_section(format!("구형Office({label})"), carved)
                {
                    break;
                }
            }
        }
    }
}

fn push_utf16_candidate(run: &str, seen: &mut HashSet<String>, lines: &mut String) {
    let trimmed = run.trim();
    let count = trimmed.chars().count();
    let has_hangul = trimmed.chars().any(is_hangul_char);
    let all_hangul = count > 0 && trimmed.chars().all(is_hangul_char);
    let accept = count >= 5 || (has_hangul && count >= 3) || (all_hangul && count >= 2);
    if accept && seen.insert(trimmed.to_string()) {
        lines.push_str(trimmed);
        lines.push('\n');
    }
}

fn carve_printable_strings(data: &[u8]) -> String {
    let mut lines = String::new();
    let mut seen: HashSet<String> = HashSet::new();

    // 1. Carve UTF-16LE runs across both even (0) and odd (1) byte alignments, because
    //    Excel BIFF8 SST records prefix each string with a 3-byte header, shifting offsets to odd.
    for parity in [0usize, 1usize] {
        let mut utf16_run = String::new();
        let mut i = parity;
        while i + 1 < data.len() && lines.len() < 1024 * 1024 {
            let cu = u16::from_le_bytes([data[i], data[i + 1]]);
            if let Some(ch) = char::from_u32(u32::from(cu))
                && is_useful_doc_char(ch)
            {
                utf16_run.push(ch);
                i += 2;
                continue;
            }
            push_utf16_candidate(&utf16_run, &mut seen, &mut lines);
            utf16_run.clear();
            i += 2;
        }
        push_utf16_candidate(&utf16_run, &mut seen, &mut lines);
    }

    // 2. Carve ASCII printable runs (>= 6 chars)
    let mut ascii_start: Option<usize> = None;
    for (idx, &b) in data.iter().enumerate() {
        if (0x20..=0x7E).contains(&b) || b == b'\t' {
            if ascii_start.is_none() {
                ascii_start = Some(idx);
            }
        } else if let Some(st) = ascii_start.take()
            && idx - st >= 6
            && let Ok(s) = std::str::from_utf8(&data[st..idx])
        {
            let trimmed = s.trim();
            if trimmed.len() >= 6 && seen.insert(trimmed.to_string()) {
                lines.push_str(trimmed);
                lines.push('\n');
            }
        }
    }
    if let Some(st) = ascii_start
        && data.len() - st >= 6
        && let Ok(s) = std::str::from_utf8(&data[st..])
    {
        let trimmed = s.trim();
        if trimmed.len() >= 6 && seen.insert(trimmed.to_string()) {
            lines.push_str(trimmed);
            lines.push('\n');
        }
    }

    lines
}

/// Carves printable UTF-16LE and ASCII/UTF-8 text runs from Microsoft OneNote `.one`
/// binary section/backup files purely in memory.
pub fn extract_onenote_sections(bytes: &[u8]) -> Vec<(String, String)> {
    let slice = &bytes[..bytes.len().min(2 * 1024 * 1024)];
    let carved = carve_printable_strings(slice);
    if carved.trim().is_empty() {
        Vec::new()
    } else {
        vec![("OneNote 백업".to_string(), carved)]
    }
}

fn is_hangul_char(ch: char) -> bool {
    ('\u{AC00}'..='\u{D7A3}').contains(&ch) || ('\u{3131}'..='\u{318E}').contains(&ch)
}

fn is_useful_doc_char(ch: char) -> bool {
    ch.is_ascii_graphic() || ch == ' ' || ch == '\t' || is_hangul_char(ch)
}

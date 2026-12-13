use std::io::{Cursor, Read};

use zeroize::Zeroizing;

const MAX_OLE_STREAM_BYTES: u64 = 2 * 1024 * 1024;

/// Carves printable UTF-16LE and ASCII/UTF-8 text strings from unencrypted legacy Office
/// OLE2 containers (`.xls`, `.doc`, `.ppt`) purely in memory.
pub fn extract_ole_office_sections(bytes: &[u8]) -> Vec<(String, String)> {
    let Ok(mut comp) = cfb::CompoundFile::open(Cursor::new(bytes)) else {
        return Vec::new();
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

    let mut out = Vec::new();
    for sp in target_streams {
        let label = sp
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("OLE")
            .to_string();
        if let Ok(stream) = comp.open_stream(&sp) {
            let mut raw = Zeroizing::new(Vec::new());
            if stream.take(MAX_OLE_STREAM_BYTES).read_to_end(&mut raw).is_ok() {
                let carved = carve_printable_strings(&raw);
                if !carved.trim().is_empty() {
                    out.push((format!("구형Office({label})"), carved));
                }
            }
        }
    }
    out
}

fn carve_printable_strings(data: &[u8]) -> String {
    let mut lines = String::new();

    // 1. Carve UTF-16LE runs (common in Excel BIFF8 SST & Word Unicode runs)
    let mut utf16_run = String::new();
    let mut i = 0usize;
    while i + 1 < data.len() && lines.len() < 1024 * 1024 {
        let cu = u16::from_le_bytes([data[i], data[i + 1]]);
        if let Some(ch) = char::from_u32(u32::from(cu))
            && is_useful_doc_char(ch)
        {
            utf16_run.push(ch);
            i += 2;
            continue;
        }
        if utf16_run.chars().count() >= 5 {
            lines.push_str(utf16_run.trim());
            lines.push('\n');
        }
        utf16_run.clear();
        i += 2;
    }
    if utf16_run.chars().count() >= 5 {
        lines.push_str(utf16_run.trim());
        lines.push('\n');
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
            if trimmed.len() >= 6 {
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
        if trimmed.len() >= 6 {
            lines.push_str(trimmed);
            lines.push('\n');
        }
    }

    lines
}

fn is_useful_doc_char(ch: char) -> bool {
    ch.is_ascii_graphic()
        || ch == ' '
        || ch == '\t'
        || ('\u{AC00}'..='\u{D7A3}').contains(&ch)
        || ('\u{3131}'..='\u{318E}').contains(&ch)
}

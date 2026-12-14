use std::collections::HashSet;
use std::io::{Cursor, Read};

use zeroize::{Zeroize as _, Zeroizing};

use super::read_bounded_into_zeroizing;

const MAX_OLE_STREAM_BYTES: u64 = 2 * 1024 * 1024;
const MAX_OLE_CARVED_BYTES: usize = 1024 * 1024;

fn fnv1a_64(s: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in s.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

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
            let mut limited = stream.take(MAX_OLE_STREAM_BYTES);
            if read_bounded_into_zeroizing(&mut limited, &mut raw, MAX_OLE_STREAM_BYTES as usize).is_ok() {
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

fn push_utf16_candidate(run: &str, seen: &mut HashSet<u64>, lines: &mut String) {
    if lines.len() >= MAX_OLE_CARVED_BYTES {
        return;
    }
    let trimmed = run.trim();
    let count = trimmed.chars().count();
    let has_hangul = trimmed.chars().any(is_hangul_char);
    let all_hangul = count > 0 && trimmed.chars().all(is_hangul_char);
    let accept = count >= 5 || (has_hangul && count >= 3) || (all_hangul && count >= 2);
    if accept && seen.insert(fnv1a_64(trimmed)) {
        lines.push_str(trimmed);
        lines.push('\n');
    }
}

fn carve_printable_strings(data: &[u8]) -> String {
    let mut lines = String::new();
    let mut seen: HashSet<u64> = HashSet::new();

    // 1. Carve UTF-16LE runs across both even (0) and odd (1) byte alignments, because
    //    Excel BIFF8 SST records prefix each string with a 3-byte header, shifting offsets to odd.
    for parity in [0usize, 1usize] {
        let mut utf16_run = Zeroizing::new(String::new());
        let mut i = parity;
        while i + 1 < data.len() && lines.len() < MAX_OLE_CARVED_BYTES {
            let cu = u16::from_le_bytes([data[i], data[i + 1]]);
            if let Some(ch) = char::from_u32(u32::from(cu))
                && is_useful_doc_char(ch)
                && utf16_run.len() < 4096
            {
                utf16_run.push(ch);
                i += 2;
                continue;
            }
            push_utf16_candidate(&utf16_run, &mut seen, &mut lines);
            utf16_run.zeroize();
            i += 2;
        }
        push_utf16_candidate(&utf16_run, &mut seen, &mut lines);
    }

    // 2. Carve ASCII printable runs (>= 6 chars), bounded to MAX_OLE_CARVED_BYTES
    let mut ascii_start: Option<usize> = None;
    for (idx, &b) in data.iter().enumerate() {
        if lines.len() >= MAX_OLE_CARVED_BYTES {
            ascii_start = None;
            break;
        }
        if (0x20..=0x7E).contains(&b) || b == b'\t' {
            if ascii_start.is_none() {
                ascii_start = Some(idx);
            }
        } else if let Some(st) = ascii_start.take()
            && idx - st >= 6
            && let Ok(s) = std::str::from_utf8(&data[st..idx])
        {
            let trimmed = s.trim();
            if trimmed.len() >= 6 && seen.insert(fnv1a_64(trimmed)) {
                lines.push_str(trimmed);
                lines.push('\n');
            }
        }
    }
    if lines.len() < MAX_OLE_CARVED_BYTES
        && let Some(st) = ascii_start
        && data.len() - st >= 6
        && let Ok(s) = std::str::from_utf8(&data[st..])
    {
        let trimmed = s.trim();
        if trimmed.len() >= 6 && seen.insert(fnv1a_64(trimmed)) {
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

/// Extracts plaintext notes from legacy Windows Sticky Notes OLE2 compound files
/// (`StickyNotes.snt`, whose numbered streams hold RTF documents) purely in memory.
pub fn extract_legacy_sticky_notes_snt(bytes: &[u8]) -> Vec<(String, String)> {
    let Ok(mut comp) = cfb::CompoundFile::open(Cursor::new(bytes)) else {
        return Vec::new();
    };
    let stream_paths: Vec<std::path::PathBuf> = comp
        .walk()
        .filter(|e| e.is_stream())
        .map(|e| e.path().to_path_buf())
        .collect();

    let mut sections = Vec::new();
    for sp in stream_paths {
        if sections.len() >= 64 {
            break;
        }
        let Ok(stream) = comp.open_stream(&sp) else {
            continue;
        };
        let mut raw = Zeroizing::new(Vec::new());
        let mut limited = stream.take(512 * 1024);
        if read_bounded_into_zeroizing(&mut limited, &mut raw, 512 * 1024).is_err() {
            continue;
        }
        if raw.starts_with(b"{\\rtf") {
            let decoded = decode_rtf_to_text(&raw);
            let trimmed = decoded.trim();
            if !trimmed.is_empty() {
                sections.push((
                    format!("Sticky Notes(.snt) #{}", sections.len() + 1),
                    trimmed.to_string(),
                ));
            }
        }
    }
    sections
}

fn decode_rtf_to_text(raw: &[u8]) -> String {
    let mut out = String::new();
    let mut i = 0usize;
    let mut depth = 0i32;
    let mut skip_depth: Option<i32> = None;
    let mut hex_buf: Vec<u8> = Vec::new();

    let flush_hex = |hex_buf: &mut Vec<u8>, out: &mut String| {
        if hex_buf.is_empty() {
            return;
        }
        let (cow, _, _) = encoding_rs::EUC_KR.decode(hex_buf);
        out.push_str(&cow);
        hex_buf.clear();
    };

    while i < raw.len() {
        let b = raw[i];
        match b {
            b'{' => {
                flush_hex(&mut hex_buf, &mut out);
                depth += 1;
                if skip_depth.is_none()
                    && i + 2 < raw.len()
                    && raw[i + 1] == b'\\'
                    && (raw[i + 2] == b'*'
                        || raw[i + 1..].starts_with(b"\\fonttbl")
                        || raw[i + 1..].starts_with(b"\\colortbl")
                        || raw[i + 1..].starts_with(b"\\stylesheet")
                        || raw[i + 1..].starts_with(b"\\info")
                        || raw[i + 1..].starts_with(b"\\pict"))
                {
                    skip_depth = Some(depth);
                }
                i += 1;
            }
            b'}' => {
                flush_hex(&mut hex_buf, &mut out);
                if skip_depth == Some(depth) {
                    skip_depth = None;
                }
                depth = (depth - 1).max(0);
                i += 1;
            }
            b'\\' => {
                i += 1;
                if i >= raw.len() {
                    break;
                }
                if skip_depth.is_some() {
                    i += 1;
                    continue;
                }
                let next = raw[i];
                if next == b'\'' && i + 2 < raw.len() {
                    if let Ok(hex_str) = std::str::from_utf8(&raw[i + 1..i + 3])
                        && let Ok(val) = u8::from_str_radix(hex_str, 16)
                    {
                        hex_buf.push(val);
                    }
                    i += 3;
                    continue;
                }
                flush_hex(&mut hex_buf, &mut out);
                if matches!(next, b'\\' | b'{' | b'}') {
                    out.push(next as char);
                    i += 1;
                } else if next == b'~' {
                    out.push(' ');
                    i += 1;
                } else if next == b'\r' || next == b'\n' {
                    out.push('\n');
                    i += 1;
                } else if next.is_ascii_alphabetic() {
                    let word_start = i;
                    while i < raw.len() && raw[i].is_ascii_alphabetic() {
                        i += 1;
                    }
                    let word = &raw[word_start..i];
                    let num_start = i;
                    if i < raw.len() && (raw[i] == b'-' || raw[i].is_ascii_digit()) {
                        i += 1;
                        while i < raw.len() && raw[i].is_ascii_digit() {
                            i += 1;
                        }
                    }
                    let num_slice = &raw[num_start..i];
                    if i < raw.len() && raw[i] == b' ' {
                        i += 1;
                    }
                    match word {
                        b"par" | b"line" => out.push('\n'),
                        b"tab" => out.push('\t'),
                        b"u" => {
                            if let Ok(ns) = std::str::from_utf8(num_slice)
                                && let Ok(signed) = ns.parse::<i32>()
                            {
                                let code = if signed < 0 {
                                    (signed + 65536) as u32
                                } else {
                                    signed as u32
                                };
                                if let Some(ch) = char::from_u32(code) {
                                    out.push(ch);
                                }
                                // Skip ANSI replacement fallback char (often `?` or `\'hh`)
                                if i < raw.len() && raw[i] == b'?' {
                                    i += 1;
                                } else if i + 3 < raw.len() && raw[i] == b'\\' && raw[i + 1] == b'\'' {
                                    i += 4;
                                }
                            }
                        }
                        _ => {}
                    }
                } else {
                    i += 1;
                }
            }
            b'\r' | b'\n' => {
                i += 1;
            }
            other => {
                if skip_depth.is_none() {
                    flush_hex(&mut hex_buf, &mut out);
                    if other < 0x80 {
                        out.push(other as char);
                    }
                }
                i += 1;
            }
        }
    }
    flush_hex(&mut hex_buf, &mut out);
    out
}

fn is_hangul_char(ch: char) -> bool {
    ('\u{AC00}'..='\u{D7A3}').contains(&ch) || ('\u{3131}'..='\u{318E}').contains(&ch)
}

fn is_useful_doc_char(ch: char) -> bool {
    ch.is_ascii_graphic() || ch == ' ' || ch == '\t' || is_hangul_char(ch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    #[test]
    fn extracts_legacy_sticky_notes_snt_rtf_streams() {
        use cfb::CompoundFile as MemOle;
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut comp = MemOle::create(&mut cursor).unwrap();
            let mut stream = comp.create_stream("/0").unwrap();
            // `비밀번호` in RTF Unicode escapes (\u-11800 etc.) + plain password line
            let rtf = br#"{\rtf1\ansi{\fonttbl{\f0 Segoe UI;}}id : legacy_ops\par pw : LegacySnt!2026\par }"#;
            stream.write_all(rtf).unwrap();
        }
        let sections = extract_legacy_sticky_notes_snt(&cursor.into_inner());
        assert_eq!(sections.len(), 1);
        assert_eq!(sections[0].0, "Sticky Notes(.snt) #1");
        assert!(sections[0].1.contains("id : legacy_ops"));
        assert!(sections[0].1.contains("pw : LegacySnt!2026"));
        assert!(!sections[0].1.contains("Segoe UI"));
    }
}

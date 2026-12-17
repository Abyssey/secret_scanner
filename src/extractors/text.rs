use std::collections::HashSet;
use std::ops::Deref;

use zeroize::{Zeroize as _, Zeroizing};

use crate::ast_filter::AstContextMap;

fn fnv1a_64(s: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in s.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

pub enum DecodedText<'a> {
    Borrowed(&'a str),
    Owned(Zeroizing<String>),
}

impl Deref for DecodedText<'_> {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Borrowed(s) => s,
            Self::Owned(s) => s.as_str(),
        }
    }
}

/// Fast pre-check on initial 4 KB header before reading remaining megabytes of an extensionless
/// or non-container file: non-UTF16 binaries always contain NUL bytes early.
pub fn is_likely_binary_header(header: &[u8]) -> bool {
    !header.starts_with(&[0xFF, 0xFE])
        && !header.starts_with(&[0xFE, 0xFF])
        && memchr::memchr(0, header).is_some()
}

/// Decodes UTF-8, UTF-16LE/BE (with BOM), or Korean CP949/EUC-KR plain text bytes.
/// Returns `None` for binary files. UTF-8 borrows zero-copy from the caller's `Zeroizing<Vec<u8>>`;
/// transcoded UTF-16/CP949 strings remain wrapped in `Zeroizing<String>`.
pub fn decode_text_bytes(bytes: &[u8]) -> Option<DecodedText<'_>> {
    if bytes.is_empty() {
        return Some(DecodedText::Borrowed(""));
    }

    if bytes.starts_with(&[0xFF, 0xFE]) {
        let (cow, _, had_errors) = encoding_rs::UTF_16LE.decode(&bytes[2..]);
        if !had_errors {
            return Some(DecodedText::Owned(Zeroizing::new(cow.into_owned())));
        }
        return None;
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        let (cow, _, had_errors) = encoding_rs::UTF_16BE.decode(&bytes[2..]);
        if !had_errors {
            return Some(DecodedText::Owned(Zeroizing::new(cow.into_owned())));
        }
        return None;
    }

    let payload = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);

    // Reject binary blobs containing NUL bytes
    if memchr::memchr(0, payload).is_some() {
        return None;
    }

    if let Ok(utf8) = std::str::from_utf8(payload) {
        return Some(DecodedText::Borrowed(utf8));
    }

    // Fallback to Windows Korean CP949 (WHATWG EUC-KR superset in encoding_rs)
    let (cow, _, _) = encoding_rs::EUC_KR.decode(payload);
    let text = Zeroizing::new(cow.into_owned());
    let replacement_count = text.chars().filter(|&c| c == '\u{FFFD}').count();
    let char_count = text.chars().count().max(1);
    if payload.len() > 64 && replacement_count * 10 > char_count {
        return None;
    }
    Some(DecodedText::Owned(text))
}

/// Carves UTF-16LE unsaved text runs from Windows 11 Notepad `TabState/*.bin` cache files.
pub fn decode_notepad_tabstate_bytes(bytes: &[u8]) -> Option<Zeroizing<String>> {
    if bytes.len() < 8 {
        return None;
    }
    let mut out = Zeroizing::new(String::new());
    let mut seen: HashSet<u64> = HashSet::new();
    for parity in [0usize, 1usize] {
        let mut run = Zeroizing::new(String::new());
        let mut i = parity;
        while i + 1 < bytes.len() && out.len() < 256 * 1024 {
            let cu = u16::from_le_bytes([bytes[i], bytes[i + 1]]);
            if let Some(ch) = char::from_u32(u32::from(cu))
                && is_notepad_char(ch)
                && run.len() < 4096
            {
                run.push(ch);
                i += 2;
                continue;
            }
            push_notepad_run(&run, &mut seen, &mut out);
            run.zeroize();
            i += 2;
        }
        push_notepad_run(&run, &mut seen, &mut out);
    }
    if out.trim().is_empty() {
        None
    } else {
        Some(out)
    }
}

fn push_notepad_run(run: &str, seen: &mut HashSet<u64>, out: &mut String) {
    let trimmed = run.trim();
    let useful = trimmed.chars().filter(|c| !c.is_whitespace()).count();
    if useful >= 4 {
        let normalized = Zeroizing::new(trimmed.replace('\r', "\n"));
        if seen.insert(fnv1a_64(&normalized)) {
            out.push_str(&normalized);
            out.push('\n');
        }
    }
}

fn is_notepad_char(ch: char) -> bool {
    ch.is_ascii_graphic()
        || matches!(ch, ' ' | '\t' | '\n' | '\r')
        || ('\u{AC00}'..='\u{D7A3}').contains(&ch)
        || ('\u{3131}'..='\u{318E}').contains(&ch)
}

pub(super) fn blank_rust_test_ranges(text: &str) -> Option<Zeroizing<String>> {
    let map = AstContextMap::parse_if_supported("rs", text)?;
    let ranges = map.test_byte_ranges();
    if ranges.is_empty() {
        return None;
    }
    let mut buf = Zeroizing::new(text.as_bytes().to_vec());
    for &(s, e) in ranges {
        let mut start = (s as usize).min(buf.len());
        let mut end = (e as usize).min(buf.len());
        while start > 0 && !text.is_char_boundary(start) {
            start -= 1;
        }
        while end < buf.len() && !text.is_char_boundary(end) {
            end += 1;
        }
        for b in &mut buf[start..end] {
            if *b != b'\n' && *b != b'\r' {
                *b = b' ';
            }
        }
    }
    let raw = std::mem::take(&mut *buf);
    String::from_utf8(raw).ok().map(Zeroizing::new)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_utf8_utf16_cp949_and_notepad_tabstate() {
        assert_eq!(
            decode_text_bytes("비밀번호: 1234".as_bytes()).as_deref(),
            Some("비밀번호: 1234")
        );

        // CP949 bytes for "비밀번호: Test1234!"
        let (cp949_bytes, _, _) = encoding_rs::EUC_KR.encode("비밀번호: Test1234!");
        assert_eq!(
            decode_text_bytes(&cp949_bytes).as_deref(),
            Some("비밀번호: Test1234!")
        );

        // UTF-16LE BOM
        let mut utf16 = vec![0xFF, 0xFE];
        for cu in "PW=Secret99!".encode_utf16() {
            utf16.extend_from_slice(&cu.to_le_bytes());
        }
        assert_eq!(decode_text_bytes(&utf16).as_deref(), Some("PW=Secret99!"));

        // Binary NUL rejection
        assert!(decode_text_bytes(&[0x00, 0x01, 0x02, 0x03]).is_none());
        assert!(is_likely_binary_header(&[0x7F, b'E', b'L', b'F', 0x00]));
        assert!(!is_likely_binary_header(&[0xFF, 0xFE, b'P', 0x00]));

        // Windows 11 Notepad TabState binary carving (odd-aligned header prefix)
        let mut tab = b"NP\0\x01\x02\x00\x00".to_vec();
        for cu in "메모장 비번: NoteP@ss2026!\r\n".encode_utf16() {
            tab.extend_from_slice(&cu.to_le_bytes());
        }
        let carved = decode_notepad_tabstate_bytes(&tab).expect("tabstate");
        assert!(carved.contains("NoteP@ss2026!"));
    }
}

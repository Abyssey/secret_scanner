/// Decodes UTF-8, UTF-16LE/BE (with BOM), or Korean CP949/EUC-KR plain text bytes.
/// Returns `None` for binary files.
pub fn decode_text_bytes(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return Some(String::new());
    }

    if bytes.starts_with(&[0xFF, 0xFE]) {
        let (cow, _, had_errors) = encoding_rs::UTF_16LE.decode(&bytes[2..]);
        if !had_errors {
            return Some(cow.into_owned());
        }
        return None;
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        let (cow, _, had_errors) = encoding_rs::UTF_16BE.decode(&bytes[2..]);
        if !had_errors {
            return Some(cow.into_owned());
        }
        return None;
    }

    let payload = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);

    // Reject binary blobs containing NUL bytes
    if payload.contains(&0) {
        return None;
    }

    if let Ok(utf8) = std::str::from_utf8(payload) {
        return Some(utf8.to_string());
    }

    // Fallback to Windows Korean CP949 (WHATWG EUC-KR superset in encoding_rs)
    let (cow, _, _) = encoding_rs::EUC_KR.decode(payload);
    let text = cow.into_owned();
    let replacement_count = text.chars().filter(|&c| c == '\u{FFFD}').count();
    let char_count = text.chars().count().max(1);
    if payload.len() > 64 && replacement_count * 10 > char_count {
        return None;
    }
    Some(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_utf8_utf16_and_cp949() {
        assert_eq!(decode_text_bytes("비밀번호: 1234".as_bytes()).as_deref(), Some("비밀번호: 1234"));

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
    }
}

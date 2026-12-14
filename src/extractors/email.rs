//! Pure-Rust in-memory extractors for local email archives:
//! - `.eml` (RFC 2047 subject/header decoding, MIME multipart, Base64, Quoted-Printable, CP949/EUC-KR)
//! - Outlook `.msg` (OLE2 Compound File streams via `cfb` crate)

use std::borrow::Cow;
use std::io::{Cursor, Read};

use cfb::CompoundFile;
use encoding_rs::{EUC_KR, UTF_8};
use zeroize::Zeroizing;

const MAX_EMAIL_OUTPUT_BYTES: usize = 2 * 1024 * 1024;
const MAX_PART_DECODE_BYTES: usize = 512 * 1024;

pub fn extract_eml_sections(bytes: &[u8]) -> Vec<(String, String)> {
    let raw = decode_bytes_for_headers(bytes);
    let mut out = String::new();

    if let Some((hdr_block, body_block)) = split_header_and_body(&raw) {
        let headers = unfold_headers(hdr_block);
        let mut subject = None;
        let mut root_ct = "text/plain".to_string();
        let mut root_cte = String::new();
        let mut root_charset = "utf-8".to_string();
        let mut boundary = None;

        for line in headers {
            if let Some((name, val)) = line.split_once(':') {
                let n = name.trim().to_ascii_lowercase();
                let v = val.trim();
                match n.as_str() {
                    "subject" => subject = Some(decode_rfc2047(v)),
                    "content-type" => {
                        let (ct, cs, bnd) = parse_content_type(v);
                        root_ct = ct;
                        if let Some(c) = cs {
                            root_charset = c;
                        }
                        if bnd.is_some() {
                            boundary = bnd;
                        }
                    }
                    "content-transfer-encoding" => root_cte = v.to_ascii_lowercase(),
                    _ => {}
                }
            }
        }

        if let Some(subj) = subject
            && !subj.trim().is_empty()
        {
            out.push_str("제목: ");
            out.push_str(subj.trim());
            out.push('\n');
        }

        if let Some(bnd) = boundary {
            extract_multipart(body_block, &bnd, 0, &mut out);
        } else {
            append_decoded_part(
                body_block,
                &root_ct,
                &root_cte,
                &root_charset,
                &mut out,
            );
        }
    } else {
        let mut end = MAX_EMAIL_OUTPUT_BYTES.min(raw.len());
        while end > 0 && !raw.is_char_boundary(end) {
            end -= 1;
        }
        out.push_str(&raw[..end]);
    }

    let trimmed = out.trim().to_string();
    if trimmed.is_empty() {
        Vec::new()
    } else {
        vec![("이메일(.eml)".to_string(), trimmed)]
    }
}

pub fn extract_msg_sections(bytes: &[u8]) -> Vec<(String, String)> {
    let Ok(mut comp) = CompoundFile::open(Cursor::new(bytes)) else {
        return Vec::new();
    };
    let mut out = String::new();

    if let Some(subj) = read_msg_utf16_stream(&mut comp, "/__substg1.0_0037001F")
        .or_else(|| read_msg_ansi_stream(&mut comp, "/__substg1.0_0037001E"))
        && !subj.trim().is_empty()
    {
        out.push_str("제목: ");
        out.push_str(subj.trim());
        out.push('\n');
    }

    if let Some(body) = read_msg_utf16_stream(&mut comp, "/__substg1.0_1000001F")
        .or_else(|| read_msg_ansi_stream(&mut comp, "/__substg1.0_1000001E"))
    {
        out.push_str(&body);
        out.push('\n');
    } else if let Some(html_body) = read_msg_utf16_stream(&mut comp, "/__substg1.0_1013001F")
        .or_else(|| read_msg_ansi_stream(&mut comp, "/__substg1.0_1013001E"))
        .or_else(|| read_msg_binary_text_stream(&mut comp, "/__substg1.0_10130102"))
    {
        out.push_str(&strip_html_tags(&html_body));
        out.push('\n');
    }

    let trimmed = out.trim().to_string();
    if trimmed.is_empty() {
        Vec::new()
    } else {
        vec![("Outlook(.msg)".to_string(), trimmed)]
    }
}

fn read_msg_utf16_stream(comp: &mut CompoundFile<Cursor<&[u8]>>, path: &str) -> Option<String> {
    let stream = comp.open_stream(path).ok()?;
    let mut raw = Vec::new();
    stream.take(MAX_PART_DECODE_BYTES as u64).read_to_end(&mut raw).ok()?;
    let units: Vec<u16> = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&u| u != 0)
        .collect();
    if units.is_empty() {
        return None;
    }
    Some(String::from_utf16_lossy(&units))
}

fn read_msg_ansi_stream(comp: &mut CompoundFile<Cursor<&[u8]>>, path: &str) -> Option<String> {
    let stream = comp.open_stream(path).ok()?;
    let mut raw = Zeroizing::new(Vec::new());
    stream.take(MAX_PART_DECODE_BYTES as u64).read_to_end(&mut raw).ok()?;
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    if end == 0 {
        return None;
    }
    let slice = &raw[..end];
    if let Ok(utf8) = std::str::from_utf8(slice) {
        return Some(utf8.to_string());
    }
    let (cow, _, _) = EUC_KR.decode(slice);
    Some(cow.into_owned())
}

fn read_msg_binary_text_stream(comp: &mut CompoundFile<Cursor<&[u8]>>, path: &str) -> Option<String> {
    let stream = comp.open_stream(path).ok()?;
    let mut raw = Zeroizing::new(Vec::new());
    stream.take(MAX_PART_DECODE_BYTES as u64).read_to_end(&mut raw).ok()?;
    let end = raw.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
    if end == 0 {
        return None;
    }
    let trimmed = &raw[..end];
    if trimmed.starts_with(&[0xFF, 0xFE]) {
        let (cow, _, _) = encoding_rs::UTF_16LE.decode(&trimmed[2..]);
        return Some(cow.into_owned());
    }
    if trimmed.starts_with(&[0xFE, 0xFF]) {
        let (cow, _, _) = encoding_rs::UTF_16BE.decode(&trimmed[2..]);
        return Some(cow.into_owned());
    }
    Some(decode_bytes_for_headers(trimmed).into_owned())
}

fn extract_multipart(body: &str, boundary: &str, depth: usize, out: &mut String) {
    if depth >= 4 || out.len() >= MAX_EMAIL_OUTPUT_BYTES || boundary.is_empty() {
        return;
    }
    let delim = format!("--{boundary}");
    for part in body.split(&delim).skip(1) {
        if out.len() >= MAX_EMAIL_OUTPUT_BYTES {
            break;
        }
        let part = part.trim_start_matches(['\r', '\n']);
        if part.starts_with("--") {
            break;
        }
        if let Some((hdr_block, pbody)) = split_header_and_body(part) {
            let mut ct = "text/plain".to_string();
            let mut cte = String::new();
            let mut charset = "utf-8".to_string();
            let mut sub_boundary = None;
            for line in unfold_headers(hdr_block) {
                if let Some((k, v)) = line.split_once(':') {
                    match k.trim().to_ascii_lowercase().as_str() {
                        "content-type" => {
                            let (mct, mcs, mb) = parse_content_type(v.trim());
                            ct = mct;
                            if let Some(c) = mcs {
                                charset = c;
                            }
                            if mb.is_some() {
                                sub_boundary = mb;
                            }
                        }
                        "content-transfer-encoding" => cte = v.trim().to_ascii_lowercase(),
                        _ => {}
                    }
                }
            }
            if let Some(sb) = sub_boundary {
                extract_multipart(pbody, &sb, depth + 1, out);
            } else if ct.starts_with("text/") {
                append_decoded_part(pbody, &ct, &cte, &charset, out);
            }
        }
    }
}

fn append_decoded_part(body: &str, ct: &str, cte: &str, charset: &str, out: &mut String) {
    if out.len() >= MAX_EMAIL_OUTPUT_BYTES {
        return;
    }
    let trimmed_body = if body.len() > MAX_PART_DECODE_BYTES {
        let mut end = MAX_PART_DECODE_BYTES.min(body.len());
        while end > 0 && !body.is_char_boundary(end) {
            end -= 1;
        }
        &body[..end]
    } else {
        body
    };
    let decoded_bytes = Zeroizing::new(match cte {
        "base64" => decode_base64(trimmed_body.as_bytes()),
        "quoted-printable" => decode_quoted_printable(trimmed_body.as_bytes()),
        _ => trimmed_body.as_bytes().to_vec(),
    });
    let text = decode_with_charset(&decoded_bytes, charset);
    let normalized = if ct.contains("html") {
        strip_html_tags(&text)
    } else {
        text
    };
    if !normalized.trim().is_empty() {
        out.push_str(normalized.trim());
        out.push('\n');
    }
}

fn split_header_and_body(text: &str) -> Option<(&str, &str)> {
    if let Some(idx) = text.find("\r\n\r\n") {
        Some((&text[..idx], &text[idx + 4..]))
    } else if let Some(idx) = text.find("\n\n") {
        Some((&text[..idx], &text[idx + 2..]))
    } else {
        None
    }
}

fn unfold_headers(hdr_block: &str) -> Vec<String> {
    let mut headers: Vec<String> = Vec::new();
    for line in hdr_block.lines() {
        if (line.starts_with(' ') || line.starts_with('\t'))
            && let Some(last) = headers.last_mut()
        {
            last.push(' ');
            last.push_str(line.trim());
        } else {
            headers.push(line.to_string());
        }
    }
    headers
}

fn parse_content_type(val: &str) -> (String, Option<String>, Option<String>) {
    let mut parts = val.split(';');
    let mime = parts
        .next()
        .unwrap_or("text/plain")
        .trim()
        .to_ascii_lowercase();
    let mut charset = None;
    let mut boundary = None;
    for param in parts {
        if let Some((k, v)) = param.split_once('=') {
            let kl = k.trim().to_ascii_lowercase();
            let vv = v.trim().trim_matches(['"', '\'']);
            if kl == "charset" && !vv.is_empty() {
                charset = Some(vv.to_ascii_lowercase());
            } else if kl == "boundary" && !vv.is_empty() {
                boundary = Some(vv.to_string());
            }
        }
    }
    (mime, charset, boundary)
}

fn decode_rfc2047(input: &str) -> String {
    let mut out = String::new();
    let mut rest = input;
    while let Some(start) = rest.find("=?") {
        out.push_str(&rest[..start]);
        let after_prefix = &rest[start + 2..];
        if let Some(end) = after_prefix.find("?=") {
            let encoded = &after_prefix[..end];
            let mut segs = encoded.splitn(3, '?');
            if let (Some(cs), Some(enc), Some(payload)) = (segs.next(), segs.next(), segs.next()) {
                let raw = match enc.to_ascii_uppercase().as_str() {
                    "B" => decode_base64(payload.as_bytes()),
                    "Q" => {
                        let replaced = payload.replace('_', " ");
                        decode_quoted_printable(replaced.as_bytes())
                    }
                    _ => payload.as_bytes().to_vec(),
                };
                out.push_str(&decode_with_charset(&raw, &cs.to_ascii_lowercase()));
                rest = &after_prefix[end + 2..];
                continue;
            }
        }
        out.push_str("=?");
        rest = after_prefix;
    }
    out.push_str(rest);
    out
}

fn decode_bytes_for_headers(bytes: &[u8]) -> Cow<'_, str> {
    if let Ok(s) = std::str::from_utf8(bytes) {
        return Cow::Borrowed(s);
    }
    let (cow, _) = UTF_8.decode_with_bom_removal(bytes);
    if !cow.contains('\u{FFFD}') {
        return cow;
    }
    let (ko, _, _) = EUC_KR.decode(bytes);
    ko
}

fn decode_with_charset(bytes: &[u8], charset: &str) -> String {
    if charset.contains("euc-kr") || charset.contains("ks_c_5601") || charset.contains("cp949") {
        let (ko, _, _) = EUC_KR.decode(bytes);
        return ko.into_owned();
    }
    if let Ok(s) = std::str::from_utf8(bytes) {
        return s.to_string();
    }
    let (ko, _, _) = EUC_KR.decode(bytes);
    ko.into_owned()
}

fn decode_base64(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity((input.len() * 3) / 4);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for &b in input {
        let val = match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'a'..=b'z' => (b - b'a' + 26) as u32,
            b'0'..=b'9' => (b - b'0' + 52) as u32,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' | b' ' | b'\t' | b'\r' | b'\n' => continue,
            _ => continue,
        };
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    out
}

fn decode_quoted_printable(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0usize;
    while i < input.len() {
        if input[i] == b'=' {
            if i + 2 < input.len() && input[i + 1] == b'\r' && input[i + 2] == b'\n' {
                i += 3;
                continue;
            }
            if i + 1 < input.len() && input[i + 1] == b'\n' {
                i += 2;
                continue;
            }
            if i + 2 < input.len()
                && let (Some(h), Some(l)) = (hex_nibble(input[i + 1]), hex_nibble(input[i + 2]))
            {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(input[i]);
        i += 1;
    }
    out
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn strip_html_tags(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let bytes = html.as_bytes();
    let mut i = 0usize;
    let mut in_tag = false;
    while i < bytes.len() {
        match bytes[i] {
            b'<' => {
                in_tag = true;
                i += 1;
            }
            b'>' => {
                in_tag = false;
                out.push(' ');
                i += 1;
            }
            b'&' if !in_tag => {
                let tail = &html[i..];
                if let Some((ch, len)) = [
                    ("&nbsp;", ' '),
                    ("&amp;", '&'),
                    ("&lt;", '<'),
                    ("&gt;", '>'),
                    ("&quot;", '"'),
                ]
                .iter()
                .find_map(|&(ent, c)| tail.starts_with(ent).then_some((c, ent.len())))
                {
                    out.push(ch);
                    i += len;
                } else {
                    out.push('&');
                    i += 1;
                }
            }
            _ if !in_tag => {
                if let Some(ch) = html[i..].chars().next() {
                    out.push(ch);
                    i += ch.len_utf8();
                } else {
                    break;
                }
            }
            _ => {
                i += 1;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_eml_base64_and_cp949_quoted_printable() {
        // Base64 of `id : admin\npw : mailPass99!` -> `aWQgOiBhZG1pbgpwdyA6IG1haWxQYXNzOTkh`
        let eml = concat!(
            "From: it@corp.local\r\n",
            "Subject: =?UTF-8?B?W+qzteyngF0g6rOE7KCVIOyViOuCtA==?=\r\n",
            "Content-Type: multipart/mixed; boundary=\"B123\"\r\n\r\n",
            "--B123\r\n",
            "Content-Type: text/plain; charset=\"utf-8\"\r\n",
            "Content-Transfer-Encoding: base64\r\n\r\n",
            "aWQgOiBhZG1pbgpwdyA6IG1haWxQYXNzOTkh\r\n",
            "--B123--\r\n"
        );
        let secs = extract_eml_sections(eml.as_bytes());
        assert_eq!(secs.len(), 1);
        assert!(secs[0].1.contains("제목: [공지] 계정 안내"));
        assert!(secs[0].1.contains("pw : mailPass99!"));
    }

    #[test]
    fn large_korean_utf8_eml_slices_on_char_boundary_without_panic() {
        // Place a 3-byte UTF-8 Hangul char (`가`) straddling byte 512*1024 (`524288`)
        let mut payload = "A".repeat(MAX_PART_DECODE_BYTES - 1);
        payload.push_str(&"가".repeat(200));
        let eml = format!(
            "From: a@b.local\r\nSubject: test\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{payload}"
        );
        let secs = extract_eml_sections(eml.as_bytes());
        assert_eq!(secs.len(), 1);
        assert!(!secs[0].1.is_empty());
    }
}

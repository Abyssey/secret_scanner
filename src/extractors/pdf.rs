use std::io::Read;
use std::sync::OnceLock;

use aho_corasick::AhoCorasick;
use flate2::read::ZlibDecoder;
use memchr::memmem;
use zeroize::Zeroizing;

const MAX_PDF_STREAM_BYTES: u64 = 512 * 1024;
const MAX_PDF_COMPRESSED_STREAM_BYTES: usize = 256 * 1024;
const MAX_TOTAL_PDF_TEXT: usize = 512 * 1024;
const MAX_PDF_FALLBACK_BYTES: usize = 65_536;
const MAX_PDF_LITERAL_BYTES: usize = 64 * 1024;

pub fn extract_pdf_sections(bytes: &[u8]) -> Vec<(String, String)> {
    let mut collected = String::new();
    let stream_finder = memmem::Finder::new(b"stream");
    let endstream_finder = memmem::Finder::new(b"endstream");
    let flate_finder = memmem::Finder::new(b"/FlateDecode");
    let mut decompressed = Zeroizing::new(Vec::new());

    // Extract text from uncompressed / FlateDecode PDF streams while skipping images/fonts/xref
    let mut pos = 0usize;
    while pos < bytes.len() && collected.len() < MAX_TOTAL_PDF_TEXT {
        let Some(rel_start) = stream_finder.find(&bytes[pos..]) else {
            break;
        };
        let stream_kw = pos + rel_start;
        let window_start = stream_kw.saturating_sub(1024);
        let window = &bytes[window_start..stream_kw];
        let dict_rel = memmem::rfind(window, b"<<").unwrap_or(0);
        let dict_slice = &window[dict_rel..];

        let mut data_start = stream_kw + b"stream".len();
        if bytes.get(data_start) == Some(&b'\r') {
            data_start += 1;
        }
        if bytes.get(data_start) == Some(&b'\n') {
            data_start += 1;
        } else {
            pos = stream_kw + b"stream".len();
            continue;
        }

        let Some(rel_end) = endstream_finder.find(&bytes[data_start..]) else {
            break;
        };
        let data_end = data_start + rel_end;
        let stream_data = &bytes[data_start..data_end];

        if !is_non_text_pdf_stream(dict_slice) && stream_data.len() <= MAX_PDF_COMPRESSED_STREAM_BYTES
        {
            if flate_finder.find(dict_slice).is_some() {
                decompressed.clear();
                let mut dec = ZlibDecoder::new(stream_data).take(MAX_PDF_STREAM_BYTES);
                if (dec.read_to_end(&mut decompressed).is_ok() || !decompressed.is_empty())
                    && has_pdf_text_operator(&decompressed)
                {
                    extract_pdf_text_literals(&decompressed, &mut collected);
                }
            } else if has_pdf_text_operator(stream_data) {
                extract_pdf_text_literals(stream_data, &mut collected);
            }
        }

        pos = data_end + b"endstream".len();
    }

    // Bounded fallback for plain uncompressed PDF literal text outside streams
    if collected.trim().is_empty() {
        extract_pdf_text_literals(&bytes[..bytes.len().min(MAX_PDF_FALLBACK_BYTES)], &mut collected);
    }

    let trimmed = collected.trim().to_string();
    if trimmed.is_empty() {
        Vec::new()
    } else {
        vec![("PDF 본문".to_string(), trimmed)]
    }
}

#[inline]
fn has_pdf_text_operator(buf: &[u8]) -> bool {
    memmem::find(buf, b"Tj").is_some()
        || memmem::find(buf, b"TJ").is_some()
        || memmem::find(buf, b"BT").is_some()
}

fn is_non_text_pdf_stream(dict: &[u8]) -> bool {
    static SKIP_AC: OnceLock<AhoCorasick> = OnceLock::new();
    let ac = SKIP_AC.get_or_init(|| {
        AhoCorasick::new([
            b"/Subtype /Image".as_slice(),
            b"/Subtype/Image".as_slice(),
            b"/Width ".as_slice(),
            b"/Height ".as_slice(),
            b"/BitsPerComponent".as_slice(),
            b"/ColorSpace".as_slice(),
            b"/SMask".as_slice(),
            b"/ImageMask".as_slice(),
            b"/DecodeParms".as_slice(),
            b"/Length1".as_slice(),
            b"/Length2".as_slice(),
            b"/Length3".as_slice(),
            b"/Type1C".as_slice(),
            b"/CIDFontType0C".as_slice(),
            b"/OpenType".as_slice(),
            b"/FontFile".as_slice(),
            b"/Type /Metadata".as_slice(),
            b"/Type/Metadata".as_slice(),
            b"/Subtype /XML".as_slice(),
            b"/Subtype/XML".as_slice(),
            b"/Type /ObjStm".as_slice(),
            b"/Type/ObjStm".as_slice(),
            b"/Type /XRef".as_slice(),
            b"/Type/XRef".as_slice(),
            b"/DCTDecode".as_slice(),
            b"/JPXDecode".as_slice(),
            b"/JBIG2Decode".as_slice(),
            b"/CCITTFaxDecode".as_slice(),
            b"/ICCProfile".as_slice(),
        ])
        .expect("valid PDF non-text marker AhoCorasick")
    });
    ac.is_match(dict)
}

fn extract_pdf_text_literals(stream: &[u8], out: &mut String) {
    let mut i = 0usize;
    let mut in_tj_array = false;

    while i < stream.len() && out.len() < MAX_TOTAL_PDF_TEXT {
        let b = stream[i];
        if b == b'(' {
            let mut raw = Zeroizing::new(Vec::new());
            i += 1;
            let mut depth = 1usize;
            while i < stream.len() && depth > 0 && raw.len() < MAX_PDF_LITERAL_BYTES {
                let ch = stream[i];
                if ch == b'\\' && i + 1 < stream.len() {
                    let next = stream[i + 1];
                    match next {
                        b'n' => raw.push(b'\n'),
                        b'r' => raw.push(b'\r'),
                        b't' => raw.push(b'\t'),
                        b'(' | b')' | b'\\' => raw.push(next),
                        _ => raw.push(next),
                    }
                    i += 2;
                    continue;
                }
                if ch == b'(' {
                    depth += 1;
                    raw.push(ch);
                } else if ch == b')' {
                    depth -= 1;
                    if depth > 0 {
                        raw.push(ch);
                    }
                } else {
                    raw.push(ch);
                }
                i += 1;
            }
            if !raw.is_empty() {
                append_decoded_pdf_bytes(&raw, out, !in_tj_array);
            }
        } else if b == b'<' && stream.get(i + 1) != Some(&b'<') {
            if let Some((raw, next_i)) = decode_pdf_hex_string(stream, i + 1) {
                if !raw.is_empty() {
                    append_decoded_pdf_bytes(&raw, out, !in_tj_array);
                }
                i = next_i;
            } else {
                i += 1;
            }
        } else if b == b'[' {
            in_tj_array = true;
            i += 1;
        } else if b == b']' && in_tj_array {
            in_tj_array = false;
            if !out.ends_with([' ', '\n', '\t']) && !out.is_empty() {
                out.push(' ');
            }
            i += 1;
        } else if in_tj_array && b == b'-' {
            let start = i;
            i += 1;
            while i < stream.len() && (stream[i].is_ascii_digit() || stream[i] == b'.') {
                i += 1;
            }
            if let Ok(num_str) = std::str::from_utf8(&stream[start..i])
                && let Ok(adj) = num_str.parse::<f32>()
                && adj <= -180.0
                && !out.ends_with([' ', '\n', '\t'])
                && !out.is_empty()
            {
                out.push(' ');
            }
        } else {
            if i + 2 <= stream.len()
                && (&stream[i..i + 2] == b"T*"
                    || &stream[i..i + 2] == b"Td"
                    || &stream[i..i + 2] == b"TD")
                && (i == 0 || stream[i - 1].is_ascii_whitespace())
                && !out.is_empty()
            {
                let op = &stream[i..i + 2];
                if (op == b"Td" || op == b"TD") && is_zero_ty_operand(&stream[..i]) {
                    if !out.ends_with('\t') && !out.ends_with('\n') {
                        out.push('\t');
                    }
                } else if !out.ends_with('\n') {
                    out.push('\n');
                }
            }
            i += 1;
        }
    }
}

fn decode_pdf_hex_string(stream: &[u8], start: usize) -> Option<(Vec<u8>, usize)> {
    let mut i = start;
    let mut nibbles = Vec::new();
    while i < stream.len() && nibbles.len() <= 8192 {
        let b = stream[i];
        if b == b'>' {
            if nibbles.len() % 2 == 1 {
                nibbles.push(0);
            }
            let bytes: Vec<u8> = nibbles
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| (c[0] << 4) | c[1])
                .collect();
            return Some((bytes, i + 1));
        }
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        let val = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return None,
        };
        nibbles.push(val);
        i += 1;
    }
    None
}

fn is_zero_ty_operand(before: &[u8]) -> bool {
    let trimmed_end = before
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map_or(0, |p| p + 1);
    let prefix = &before[..trimmed_end];
    let tok_start = prefix
        .iter()
        .rposition(|b| b.is_ascii_whitespace())
        .map_or(0, |p| p + 1);
    matches!(&prefix[tok_start..], b"0" | b"0.0" | b"-0" | b"-0.0")
}

fn append_decoded_pdf_bytes(raw: &[u8], out: &mut String, trailing_space: bool) {
    if raw.starts_with(&[0xFE, 0xFF]) {
        let (cow, _, _) = encoding_rs::UTF_16BE.decode(&raw[2..]);
        let s = cow.trim();
        if !s.is_empty() {
            out.push_str(s);
            if trailing_space {
                out.push('\n');
            }
        }
        return;
    }

    if let Ok(s) = std::str::from_utf8(raw) {
        let printable = s
            .chars()
            .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
            .collect::<String>();
        let trimmed = printable.trim();
        if !trimmed.is_empty() {
            out.push_str(trimmed);
            if trailing_space {
                out.push(' ');
            }
        }
    }
}

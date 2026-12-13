use std::io::Read;

use flate2::read::ZlibDecoder;

const MAX_PDF_STREAM_BYTES: u64 = 2 * 1024 * 1024;
const MAX_TOTAL_PDF_TEXT: usize = 4 * 1024 * 1024;

pub fn extract_pdf_sections(bytes: &[u8]) -> Vec<(String, String)> {
    let mut collected = String::new();

    // Extract text from uncompressed / FlateDecode PDF streams
    let mut pos = 0usize;
    while pos < bytes.len() && collected.len() < MAX_TOTAL_PDF_TEXT {
        let Some(rel_start) = find_subslice(&bytes[pos..], b"stream") else {
            break;
        };
        let stream_kw = pos + rel_start;
        let dict_start = stream_kw.saturating_sub(256);
        let dict_slice = &bytes[dict_start..stream_kw];
        let is_flate = find_subslice(dict_slice, b"/FlateDecode").is_some();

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

        let Some(rel_end) = find_subslice(&bytes[data_start..], b"endstream") else {
            break;
        };
        let data_end = data_start + rel_end;
        let stream_data = &bytes[data_start..data_end];

        if is_flate {
            let mut dec = ZlibDecoder::new(stream_data).take(MAX_PDF_STREAM_BYTES);
            let mut decompressed = Vec::new();
            if dec.read_to_end(&mut decompressed).is_ok() || !decompressed.is_empty() {
                extract_pdf_text_literals(&decompressed, &mut collected);
            }
        } else {
            extract_pdf_text_literals(stream_data, &mut collected);
        }

        pos = data_end + b"endstream".len();
    }

    // Fallback for plain uncompressed PDF literal text outside streams
    if collected.trim().is_empty() {
        extract_pdf_text_literals(bytes, &mut collected);
    }

    let trimmed = collected.trim().to_string();
    if trimmed.is_empty() {
        Vec::new()
    } else {
        vec![("PDF 본문".to_string(), trimmed)]
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn extract_pdf_text_literals(stream: &[u8], out: &mut String) {
    let mut i = 0usize;
    while i < stream.len() && out.len() < MAX_TOTAL_PDF_TEXT {
        if stream[i] == b'(' {
            let mut raw = Vec::new();
            i += 1;
            let mut depth = 1usize;
            while i < stream.len() && depth > 0 {
                let b = stream[i];
                if b == b'\\' && i + 1 < stream.len() {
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
                if b == b'(' {
                    depth += 1;
                    raw.push(b);
                } else if b == b')' {
                    depth -= 1;
                    if depth > 0 {
                        raw.push(b);
                    }
                } else {
                    raw.push(b);
                }
                i += 1;
            }
            if !raw.is_empty() {
                append_decoded_pdf_bytes(&raw, out);
            }
        } else {
            // Check common PDF text positioning newline operators
            if i + 2 <= stream.len()
                && (&stream[i..i + 2] == b"T*" || &stream[i..i + 2] == b"Td" || &stream[i..i + 2] == b"TD")
                && !out.ends_with('\n')
                && !out.is_empty()
            {
                out.push('\n');
            }
            i += 1;
        }
    }
}

fn append_decoded_pdf_bytes(raw: &[u8], out: &mut String) {
    if raw.starts_with(&[0xFE, 0xFF]) {
        let (cow, _, _) = encoding_rs::UTF_16BE.decode(&raw[2..]);
        let s = cow.trim();
        if !s.is_empty() {
            out.push_str(s);
            out.push('\n');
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
            out.push(' ');
        }
    }
}

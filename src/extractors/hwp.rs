use std::io::{Cursor, Read};

use flate2::read::DeflateDecoder;
use zeroize::Zeroizing;

const MAX_HWP_SECTION_BYTES: u64 = 4 * 1024 * 1024;
const MAX_HWP_SECTION_TEXT_BYTES: usize = 512 * 1024;
const HWPTAG_PARA_TEXT: u16 = 67;

pub fn extract_hwp_sections(bytes: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for_each_hwp_section(bytes, |label, mut sec| {
        let plain = std::mem::take(&mut *sec);
        out.push((label, plain));
        true
    });
    out
}

pub fn for_each_hwp_section(
    bytes: &[u8],
    mut on_section: impl FnMut(String, Zeroizing<String>) -> bool,
) {
    let Ok(mut comp) = cfb::CompoundFile::open(Cursor::new(bytes)) else {
        return;
    };

    let mut compressed = true;
    if let Ok(mut fh) = comp.open_stream("/FileHeader") {
        let mut hdr = [0u8; 64];
        if let Ok(n) = fh.read(&mut hdr)
            && n >= 40
            && hdr.starts_with(b"HWP Document File")
        {
            let flags = u32::from_le_bytes([hdr[36], hdr[37], hdr[38], hdr[39]]);
            if (flags & 0x02) != 0 {
                // Encrypted HWP handled by encrypted detector
                return;
            }
            compressed = (flags & 0x01) != 0;
        }
    }

    if let Ok(prv) = comp.open_stream("/PrvText") {
        let mut raw = Zeroizing::new(Vec::new());
        let _ = prv.take(262_144).read_to_end(&mut raw);
        let (cow, _, _) = encoding_rs::UTF_16LE.decode(&raw);
        let normalized = Zeroizing::new(normalize_prvtext(cow.trim()));
        if !normalized.is_empty() && !on_section("HWP 미리보기".to_string(), normalized) {
            return;
        }
    }

    let mut sections: Vec<std::path::PathBuf> = comp
        .walk()
        .filter(|e| e.is_stream())
        .map(|e| e.path().to_path_buf())
        .filter(|p| {
            let s = p.to_string_lossy().replace('\\', "/");
            s.contains("BodyText/Section")
        })
        .collect();
    sections.sort_by(|a, b| {
        let sa = a.to_string_lossy();
        let sb = b.to_string_lossy();
        sa.len().cmp(&sb.len()).then_with(|| sa.cmp(&sb))
    });
    sections.truncate(32);

    for sec_path in sections {
        let label = sec_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("Section")
            .to_string();
        if let Ok(stream) = comp.open_stream(&sec_path) {
            let mut raw = Zeroizing::new(Vec::new());
            if compressed {
                let mut dec = DeflateDecoder::new(stream).take(MAX_HWP_SECTION_BYTES);
                if dec.read_to_end(&mut raw).is_err() && raw.is_empty() {
                    continue;
                }
            } else {
                let _ = stream.take(MAX_HWP_SECTION_BYTES).read_to_end(&mut raw);
            }
            let text = Zeroizing::new(parse_hwp_para_text(&raw));
            if !text.trim().is_empty() && !on_section(format!("HWP 본문({label})"), text) {
                break;
            }
        }
    }
}

fn normalize_prvtext(raw: &str) -> String {
    raw.lines()
        .map(|line| {
            let t = line.trim();
            if t.starts_with('<') && t.ends_with('>') && t.contains("><") {
                t.trim_start_matches('<')
                    .trim_end_matches('>')
                    .replace("><", "\t")
            } else {
                line.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn parse_hwp_para_text(data: &[u8]) -> String {
    let mut out = String::new();
    let mut pos = 0usize;

    while pos + 4 <= data.len() && out.len() < MAX_HWP_SECTION_TEXT_BYTES {
        let header = u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
        pos += 4;
        let tag_id = (header & 0x3FF) as u16;
        let mut size = ((header >> 20) & 0xFFF) as usize;
        if size == 0xFFF {
            if pos + 4 > data.len() {
                break;
            }
            size = u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]])
                as usize;
            pos += 4;
        }
        if pos + size > data.len() {
            break;
        }
        if tag_id == HWPTAG_PARA_TEXT {
            decode_hwp_utf16_record(&data[pos..pos + size], &mut out);
            if !out.ends_with('\n') {
                out.push('\n');
            }
        }
        pos += size;
    }

    out
}

fn decode_hwp_utf16_record(rec: &[u8], out: &mut String) {
    let mut i = 0usize;
    while i + 1 < rec.len() && out.len() < MAX_HWP_SECTION_TEXT_BYTES {
        let cu = u16::from_le_bytes([rec[i], rec[i + 1]]);
        i += 2;
        match cu {
            // Extended HWP control chars occupy 8 UTF-16 code units total (1 + 7 extra)
            1 | 2 | 3 | 11 | 12 | 14 | 15 | 16 | 17 | 18 | 21 | 22 | 23 => {
                i = i.saturating_add(14);
            }
            // Inline HWP controls (incl. Field End = 4, Reserved = 5..=8/19..=20, Tab = 9) also occupy
            // 8 WCHARs in HWP 5.0 streams ending with a sentinel equal to `cu`.
            9 => {
                out.push('\t');
                if i + 14 <= rec.len() && u16::from_le_bytes([rec[i + 12], rec[i + 13]]) == cu {
                    i += 14;
                }
            }
            4..=8 | 19 | 20 => {
                if i + 14 <= rec.len() && u16::from_le_bytes([rec[i + 12], rec[i + 13]]) == cu {
                    i += 14;
                }
            }
            10 | 13 => {
                if !out.ends_with('\n') {
                    out.push('\n');
                }
            }
            0..=31 => {}
            0xD800..=0xDBFF => {
                if i + 1 < rec.len() {
                    let low = u16::from_le_bytes([rec[i], rec[i + 1]]);
                    if (0xDC00..=0xDFFF).contains(&low) {
                        let cp = 0x10000
                            + ((u32::from(cu) - 0xD800) << 10)
                            + (u32::from(low) - 0xDC00);
                        if let Some(ch) = char::from_u32(cp) {
                            out.push(ch);
                        }
                        i += 2;
                    }
                }
            }
            _ => {
                if let Some(ch) = char::from_u32(u32::from(cu)) {
                    out.push(ch);
                }
            }
        }
    }
}

use std::collections::HashMap;

use memchr::memmem;

const MAX_CMAP_MAPPINGS: usize = 32_768;
const MAX_BFRANGE_SPAN: u32 = 4096;

#[derive(Default, Clone)]
pub(super) struct PdfCMap {
    pub(super) one_byte: HashMap<u8, String>,
    pub(super) two_byte: HashMap<u16, String>,
}

impl PdfCMap {
    pub(super) fn is_empty(&self) -> bool {
        self.one_byte.is_empty() && self.two_byte.is_empty()
    }

    fn total_len(&self) -> usize {
        self.one_byte.len() + self.two_byte.len()
    }

    fn insert(&mut self, byte_len: usize, code: u32, text: String) {
        if self.total_len() >= MAX_CMAP_MAPPINGS || text.is_empty() {
            return;
        }
        if byte_len == 1 {
            if let Ok(b) = u8::try_from(code) {
                self.one_byte.entry(b).or_insert(text);
            }
        } else if byte_len == 2
            && let Ok(u) = u16::try_from(code)
        {
            self.two_byte.entry(u).or_insert(text);
        }
    }

    pub(super) fn merge_from(&mut self, other: &PdfCMap) {
        for (&k, v) in &other.one_byte {
            if self.total_len() >= MAX_CMAP_MAPPINGS {
                return;
            }
            self.one_byte.entry(k).or_insert_with(|| v.clone());
        }
        for (&k, v) in &other.two_byte {
            if self.total_len() >= MAX_CMAP_MAPPINGS {
                return;
            }
            self.two_byte.entry(k).or_insert_with(|| v.clone());
        }
    }

    pub(super) fn decode_hex_bytes(&self, raw: &[u8]) -> Option<(String, usize, usize)> {
        if self.is_empty() || raw.is_empty() {
            return None;
        }
        if !self.two_byte.is_empty() && raw.len().is_multiple_of(2) {
            let mut out = String::new();
            let mut hits = 0usize;
            let mut total = 0usize;
            for &pair in raw.as_chunks::<2>().0 {
                total += 1;
                let code = u16::from_be_bytes([pair[0], pair[1]]);
                if let Some(mapped) = self.two_byte.get(&code) {
                    out.push_str(mapped);
                    hits += 1;
                }
            }
            if hits > 0 {
                return Some((out, hits, total));
            }
        }
        if !self.one_byte.is_empty() {
            let mut out = String::new();
            let mut hits = 0usize;
            let total = raw.len();
            for &b in raw {
                if let Some(mapped) = self.one_byte.get(&b) {
                    out.push_str(mapped);
                    hits += 1;
                }
            }
            if hits > 0 {
                return Some((out, hits, total));
            }
        }
        None
    }
}

#[derive(Default)]
pub(super) struct PdfCMapIndex {
    pub(super) by_font_alias: HashMap<String, PdfCMap>,
    pub(super) merged_fallback: PdfCMap,
}

impl PdfCMapIndex {
    pub(super) fn resolve_font(&self, alias: &str) -> Option<&PdfCMap> {
        self.by_font_alias.get(alias)
    }
}

pub(super) fn has_cmap_marker(buf: &[u8]) -> bool {
    memmem::find(buf, b"begincmap").is_some()
        || memmem::find(buf, b"beginbfchar").is_some()
        || memmem::find(buf, b"beginbfrange").is_some()
}

pub(super) fn parse_tounicode_cmap(raw: &[u8]) -> PdfCMap {
    let mut cmap = PdfCMap::default();
    parse_bf_blocks(raw, b"beginbfchar", b"endbfchar", false, &mut cmap);
    parse_bf_blocks(raw, b"beginbfrange", b"endbfrange", true, &mut cmap);
    cmap
}

fn parse_bf_blocks(
    raw: &[u8],
    begin_tag: &[u8],
    end_tag: &[u8],
    is_range: bool,
    cmap: &mut PdfCMap,
) {
    let begin_finder = memmem::Finder::new(begin_tag);
    let end_finder = memmem::Finder::new(end_tag);
    let mut pos = 0usize;
    while pos < raw.len() && cmap.total_len() < MAX_CMAP_MAPPINGS {
        let Some(rel_s) = begin_finder.find(&raw[pos..]) else {
            break;
        };
        let block_start = pos + rel_s + begin_tag.len();
        let Some(rel_e) = end_finder.find(&raw[block_start..]) else {
            break;
        };
        let block = &raw[block_start..block_start + rel_e];
        if is_range {
            parse_bfrange_section(block, cmap);
        } else {
            parse_bfchar_section(block, cmap);
        }
        pos = block_start + rel_e + end_tag.len();
    }
}

fn parse_bfchar_section(block: &[u8], cmap: &mut PdfCMap) {
    let mut i = 0usize;
    while i < block.len() && cmap.total_len() < MAX_CMAP_MAPPINGS {
        let Some((src_bytes, next_i)) = next_hex_token(block, i) else {
            break;
        };
        let Some((dst_bytes, after_dst)) = next_hex_token(block, next_i) else {
            break;
        };
        if let Some((byte_len, code)) = parse_code_bytes(&src_bytes)
            && let Some(text) = decode_utf16be_hex(&dst_bytes)
        {
            cmap.insert(byte_len, code, text);
        }
        i = after_dst;
    }
}

fn parse_bfrange_section(block: &[u8], cmap: &mut PdfCMap) {
    let mut i = 0usize;
    while i < block.len() && cmap.total_len() < MAX_CMAP_MAPPINGS {
        let Some((start_bytes, next_i)) = next_hex_token(block, i) else {
            break;
        };
        let Some((end_bytes, mut after_end)) = next_hex_token(block, next_i) else {
            break;
        };
        let Some((byte_len, start_code)) = parse_code_bytes(&start_bytes) else {
            i = after_end;
            continue;
        };
        let Some((end_len, end_code)) = parse_code_bytes(&end_bytes) else {
            i = after_end;
            continue;
        };
        while after_end < block.len() && block[after_end].is_ascii_whitespace() {
            after_end += 1;
        }
        if byte_len != end_len || end_code < start_code {
            i = after_end;
            continue;
        }
        if block.get(after_end) == Some(&b'[') {
            let mut arr_i = after_end + 1;
            let mut offset = 0u32;
            while arr_i < block.len() && offset <= end_code - start_code {
                while arr_i < block.len() && block[arr_i].is_ascii_whitespace() {
                    arr_i += 1;
                }
                if block.get(arr_i) == Some(&b']') {
                    arr_i += 1;
                    break;
                }
                let Some((dst_bytes, next_elem)) = next_hex_token(block, arr_i) else {
                    break;
                };
                if offset < MAX_BFRANGE_SPAN
                    && let Some(text) = decode_utf16be_hex(&dst_bytes)
                {
                    cmap.insert(byte_len, start_code + offset, text);
                }
                offset += 1;
                arr_i = next_elem;
            }
            i = arr_i;
        } else {
            let Some((dst_bytes, after_dst)) = next_hex_token(block, after_end) else {
                break;
            };
            let span = (end_code - start_code).min(MAX_BFRANGE_SPAN - 1);
            for offset in 0..=span {
                if cmap.total_len() >= MAX_CMAP_MAPPINGS {
                    break;
                }
                if let Some(text) = increment_utf16be_last(&dst_bytes, offset) {
                    cmap.insert(byte_len, start_code + offset, text);
                }
            }
            i = after_dst;
        }
    }
}

fn next_hex_token(buf: &[u8], from: usize) -> Option<(Vec<u8>, usize)> {
    let mut i = from;
    while i < buf.len() {
        if buf[i] == b'<' && buf.get(i + 1) != Some(&b'<') {
            let mut nibbles = Vec::new();
            i += 1;
            while i < buf.len() && nibbles.len() <= 256 {
                let b = buf[i];
                if b == b'>' {
                    if nibbles.len() % 2 == 1 {
                        nibbles.push(0);
                    }
                    let out = nibbles
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|c| (c[0] << 4) | c[1])
                        .collect();
                    return Some((out, i + 1));
                }
                if let Some(n) = hex_nibble(b) {
                    nibbles.push(n);
                } else if !b.is_ascii_whitespace() {
                    break;
                }
                i += 1;
            }
        }
        i += 1;
    }
    None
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

fn parse_code_bytes(bytes: &[u8]) -> Option<(usize, u32)> {
    match bytes.len() {
        1 => Some((1, u32::from(bytes[0]))),
        2 => Some((2, u32::from(u16::from_be_bytes([bytes[0], bytes[1]])))),
        _ => None,
    }
}

fn decode_utf16be_hex(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() || !bytes.len().is_multiple_of(2) {
        return None;
    }
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u16::from_be_bytes([p[0], p[1]]))
        .collect();
    if units == [0] {
        return None;
    }
    let decoded: String = char::decode_utf16(units)
        .filter_map(Result::ok)
        .filter(|&c| !c.is_control() || matches!(c, ' ' | '\t' | '\n'))
        .collect();
    (!decoded.is_empty()).then_some(decoded)
}

fn increment_utf16be_last(bytes: &[u8], offset: u32) -> Option<String> {
    if bytes.is_empty() || !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u16::from_be_bytes([p[0], p[1]]))
        .collect();
    let last = units.last_mut()?;
    *last = last.checked_add(u16::try_from(offset).ok()?)?;
    if units == [0] {
        return None;
    }
    let decoded: String = char::decode_utf16(units)
        .filter_map(Result::ok)
        .filter(|&c| !c.is_control() || matches!(c, ' ' | '\t' | '\n'))
        .collect();
    (!decoded.is_empty()).then_some(decoded)
}

pub(super) fn parse_preceding_obj_id(before_dict: &[u8]) -> Option<u32> {
    let window = &before_dict[before_dict.len().saturating_sub(64)..];
    let obj_pos = memmem::rfind(window, b"obj")?;
    let head = std::str::from_utf8(&window[..obj_pos]).ok()?.trim();
    let mut parts = head.split_whitespace().rev();
    let _gen: u32 = parts.next()?.parse().ok()?;
    parts.next()?.parse().ok()
}

pub(super) fn build_cmap_index(
    raw_pdf: &[u8],
    cmaps_by_obj: HashMap<u32, PdfCMap>,
    merged_fallback: PdfCMap,
) -> PdfCMapIndex {
    let mut index = PdfCMapIndex {
        by_font_alias: HashMap::new(),
        merged_fallback,
    };
    if cmaps_by_obj.is_empty() {
        return index;
    }
    // Map `font_obj_id -> cmap_obj_id` from dicts containing `/ToUnicode N G R`
    let mut font_obj_to_cmap: HashMap<u32, u32> = HashMap::new();
    let tounicode_finder = memmem::Finder::new(b"/ToUnicode");
    let mut pos = 0usize;
    while let Some(rel) = tounicode_finder.find(&raw_pdf[pos..]) {
        let hit = pos + rel;
        let dict_start = find_dict_start(raw_pdf, hit);
        if let Some(cmap_ref) = parse_indirect_ref_after(&raw_pdf[hit + b"/ToUnicode".len()..])
            && cmaps_by_obj.contains_key(&cmap_ref)
            && let Some(font_obj) = parse_preceding_obj_id(&raw_pdf[..dict_start])
        {
            font_obj_to_cmap.insert(font_obj, cmap_ref);
        }
        pos = hit + b"/ToUnicode".len();
    }
    // Map `/Font << /F1 5 0 R ... >>` aliases (or `/Name /F1` inside font dict)
    for (font_alias, target_ref) in scan_font_resource_refs(raw_pdf) {
        if let Some(&cmap_obj) = font_obj_to_cmap.get(&target_ref)
            && let Some(cmap) = cmaps_by_obj.get(&cmap_obj)
        {
            index.by_font_alias.insert(font_alias, cmap.clone());
        } else if let Some(cmap) = cmaps_by_obj.get(&target_ref) {
            index.by_font_alias.insert(font_alias, cmap.clone());
        }
    }
    index
}

fn find_dict_start(bytes: &[u8], inside_pos: usize) -> usize {
    let min_pos = inside_pos.saturating_sub(2048);
    let window = &bytes[min_pos..inside_pos];
    let mut depth = 0usize;
    let mut i = window.len();
    while i >= 2 {
        let pair = &window[i - 2..i];
        if pair == b">>" {
            depth += 1;
            i -= 2;
        } else if pair == b"<<" {
            if depth == 0 {
                return min_pos + i - 2;
            }
            depth -= 1;
            i -= 2;
        } else {
            i -= 1;
        }
    }
    min_pos
}

fn parse_indirect_ref_after(slice: &[u8]) -> Option<u32> {
    let head = &slice[..slice.len().min(32)];
    let s = std::str::from_utf8(head).ok()?;
    let mut tokens = s.split_whitespace();
    let obj_id: u32 = tokens.next()?.parse().ok()?;
    let _gen: u32 = tokens.next()?.parse().ok()?;
    (tokens.next()? == "R").then_some(obj_id)
}

fn scan_font_resource_refs(raw_pdf: &[u8]) -> Vec<(String, u32)> {
    let mut refs = Vec::new();
    let font_finder = memmem::Finder::new(b"/Font");
    let mut pos = 0usize;
    while let Some(rel) = font_finder.find(&raw_pdf[pos..]) {
        let hit = pos + rel + b"/Font".len();
        let tail = &raw_pdf[hit..raw_pdf.len().min(hit + 1024)];
        if let Some(sub_start) = memmem::find(tail, b"<<") {
            let block = &tail[sub_start + 2..];
            let end = memmem::find(block, b">>").unwrap_or(block.len());
            if let Ok(s) = std::str::from_utf8(&block[..end]) {
                let toks: Vec<&str> = s.split_whitespace().collect();
                let mut i = 0usize;
                while i + 3 < toks.len() {
                    if let Some(alias) = toks[i].strip_prefix('/')
                        && toks[i + 3] == "R"
                        && let Ok(obj_id) = toks[i + 1].parse::<u32>()
                        && toks[i + 2].parse::<u32>().is_ok()
                    {
                        refs.push((alias.to_string(), obj_id));
                        i += 4;
                        continue;
                    }
                    i += 1;
                }
            }
        }
        pos = hit;
    }
    refs
}

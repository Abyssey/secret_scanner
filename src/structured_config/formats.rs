use std::collections::BTreeMap;

use quick_xml::Reader;
use quick_xml::XmlVersion;
use quick_xml::escape::resolve_xml_entity;
use quick_xml::events::Event;
use zeroize::{Zeroize, Zeroizing};

use super::{LineIndex, MAX_STRUCTURED_PARSED_RAW, StructuredEntry, find_line_for_kv_lazy};

pub(super) fn parse_toml<'a, F: Fn(&str, &str) -> bool>(
    text: &'a str,
    keep_key: &F,
    line_index: &mut Option<LineIndex<'a>>,
) -> Vec<StructuredEntry> {
    let Ok(val) = toml::from_str::<toml::Value>(text) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut key_path = String::with_capacity(64);
    walk_toml(
        text,
        &mut key_path,
        "",
        &val,
        keep_key,
        line_index,
        &mut out,
    );
    out
}

fn walk_toml<'a, F: Fn(&str, &str) -> bool>(
    text: &'a str,
    key_path: &mut String,
    leaf_key: &str,
    val: &toml::Value,
    keep_key: &F,
    line_index: &mut Option<LineIndex<'a>>,
    out: &mut Vec<StructuredEntry>,
) {
    use std::fmt::Write as _;

    if out.len() >= MAX_STRUCTURED_PARSED_RAW {
        return;
    }
    match val {
        toml::Value::String(s) => {
            if !leaf_key.is_empty()
                && !s.is_empty()
                && s.len() <= 512
                && keep_key(leaf_key, key_path)
            {
                out.push(StructuredEntry {
                    key_path: key_path.clone(),
                    leaf_key: leaf_key.to_string(),
                    value: s.clone(),
                    line_no: find_line_for_kv_lazy(text, line_index, leaf_key, s),
                });
            }
        }
        toml::Value::Array(arr) => {
            let base_len = key_path.len();
            for (idx, item) in arr.iter().enumerate() {
                let _ = write!(key_path, "[{idx}]");
                walk_toml(text, key_path, leaf_key, item, keep_key, line_index, out);
                key_path.truncate(base_len);
                if out.len() >= MAX_STRUCTURED_PARSED_RAW {
                    break;
                }
            }
        }
        toml::Value::Table(map) => {
            let base_len = key_path.len();
            for (k, v) in map {
                if base_len > 0 {
                    key_path.push('.');
                }
                key_path.push_str(k);
                walk_toml(text, key_path, k, v, keep_key, line_index, out);
                key_path.truncate(base_len);
                if out.len() >= MAX_STRUCTURED_PARSED_RAW {
                    break;
                }
            }
        }
        _ => {}
    }
}

pub(super) fn parse_xml<'a, F: Fn(&str, &str) -> bool>(
    text: &'a str,
    keep_key: &F,
    line_index: &mut Option<LineIndex<'a>>,
) -> Vec<StructuredEntry> {
    let mut reader = Reader::from_str(text);
    reader.config_mut().trim_text(false);
    let mut tag_stack: Vec<String> = Vec::new();
    let mut current_text = Zeroizing::new(String::new());
    let mut out = Vec::new();

    loop {
        if out.len() >= MAX_STRUCTURED_PARSED_RAW {
            break;
        }
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let tag = e.name().as_ref().to_string();
                tag_stack.push(tag);
                current_text.zeroize();
                collect_xml_attrs(text, &e, &tag_stack, keep_key, line_index, &mut out);
            }
            Ok(Event::Empty(e)) => {
                let tag = e.name().as_ref().to_string();
                tag_stack.push(tag);
                current_text.zeroize();
                collect_xml_attrs(text, &e, &tag_stack, keep_key, line_index, &mut out);
                tag_stack.pop();
            }
            Ok(Event::End(_)) => {
                let txt = current_text.trim();
                if !txt.is_empty()
                    && txt.len() <= 512
                    && let Some(leaf) = tag_stack.last()
                    && !is_non_secret_xml_tag(leaf)
                {
                    let key_path = tag_stack.join(".");
                    if keep_key(leaf, &key_path) {
                        out.push(StructuredEntry {
                            key_path,
                            leaf_key: leaf.clone(),
                            line_no: find_line_for_kv_lazy(text, line_index, leaf, txt),
                            value: txt.to_string(),
                        });
                    }
                }
                current_text.zeroize();
                tag_stack.pop();
            }
            Ok(Event::Text(e)) => {
                if current_text.len() < 1024 {
                    current_text.push_str(e.as_ref());
                }
            }
            Ok(Event::CData(e)) => {
                if current_text.len() < 1024 {
                    current_text.push_str(e.as_ref());
                }
            }
            Ok(Event::GeneralRef(e)) => {
                if current_text.len() < 1024 {
                    if let Ok(Some(ch)) = e.resolve_char_ref() {
                        current_text.push(ch);
                    } else if let Some(ch) = resolve_xml_entity(&e) {
                        current_text.push_str(ch);
                    }
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
    }
    out
}

fn collect_xml_attrs<'a, F: Fn(&str, &str) -> bool>(
    text: &'a str,
    e: &quick_xml::events::BytesStart<'_>,
    tag_stack: &[String],
    keep_key: &F,
    line_index: &mut Option<LineIndex<'a>>,
    out: &mut Vec<StructuredEntry>,
) {
    let mut attrs = e.attributes().flatten();
    let Some(first) = attrs.next() else {
        return;
    };
    let mut kv: BTreeMap<String, Zeroizing<String>> = BTreeMap::new();
    for attr in std::iter::once(first).chain(attrs) {
        let k = attr.key.as_ref().to_string();
        if let Ok(v_cow) = attr.normalized_value(XmlVersion::Implicit1_0) {
            kv.insert(k, Zeroizing::new(v_cow.into_owned()));
        }
    }
    // Skip .NET GAC / assembly identity metadata such as `<map Token="..." PublicKey="..."/>`
    if kv.contains_key("PublicKey")
        || kv.contains_key("PublicKeyToken")
        || kv.contains_key("publicKeyToken")
    {
        return;
    }
    let path_prefix = tag_stack.join(".");
    let mut consumed_kv_pair = false;
    if let (Some(k), Some(v)) = (kv.get("key"), kv.get("value"))
        && !v.is_empty()
        && v.len() <= 512
    {
        let key_path = format!("{path_prefix}.{}", k.as_str());
        if keep_key(k.as_str(), &key_path) {
            out.push(StructuredEntry {
                key_path,
                leaf_key: k.as_str().to_owned(),
                line_no: find_line_for_kv_lazy(text, line_index, k.as_str(), v.as_str()),
                value: v.as_str().to_owned(),
            });
        }
        consumed_kv_pair = true;
    }
    for (k, mut v) in kv {
        if consumed_kv_pair && (k == "key" || k == "value") {
            continue;
        }
        if !v.is_empty() && v.len() <= 512 && !k.eq_ignore_ascii_case("xmlns") {
            let key_path = format!("{path_prefix}.{k}");
            if keep_key(&k, &key_path) {
                out.push(StructuredEntry {
                    key_path,
                    leaf_key: k.clone(),
                    line_no: find_line_for_kv_lazy(text, line_index, &k, &v),
                    value: std::mem::take(&mut *v),
                });
            }
        }
    }
}

fn is_non_secret_xml_tag(tag: &str) -> bool {
    matches!(
        tag.to_ascii_lowercase().as_str(),
        "host"
            | "port"
            | "user"
            | "username"
            | "database"
            | "driver"
            | "protocol"
            | "version"
            | "encoding"
    )
}

fn is_yaml_block_header(val: &str) -> bool {
    let mut bytes = val.bytes();
    matches!(bytes.next(), Some(b'|' | b'>'))
        && val.len() <= 4
        && bytes.all(|b| matches!(b, b'+' | b'-' | b'1'..=b'9'))
}

struct YamlBlockScalar {
    key_indent: usize,
    key_path: String,
    leaf_key: String,
    line_no: usize,
    fold_spaces: bool,
    keep: bool,
    buf: Zeroizing<String>,
}

impl YamlBlockScalar {
    fn push_line(&mut self, raw_line: &str) {
        if !self.keep {
            return;
        }
        let piece = raw_line.trim();
        if piece.is_empty() || self.buf.len() >= 512 {
            return;
        }
        if !self.buf.is_empty() {
            self.buf.push(if self.fold_spaces { ' ' } else { '\n' });
        }
        let take = 512 - self.buf.len();
        let mut end = piece.len().min(take);
        while end > 0 && !piece.is_char_boundary(end) {
            end -= 1;
        }
        self.buf.push_str(&piece[..end]);
    }

    fn finish(self, out: &mut Vec<StructuredEntry>) {
        if !self.keep || out.len() >= MAX_STRUCTURED_PARSED_RAW {
            return;
        }
        let val = self.buf.trim().to_string();
        if !val.is_empty() && val.len() <= 512 {
            out.push(StructuredEntry {
                key_path: self.key_path,
                leaf_key: self.leaf_key,
                value: val,
                line_no: self.line_no,
            });
        }
    }
}

fn split_yaml_list_item(trimmed: &str, indent: usize) -> (&str, usize) {
    if let Some(after_dash) = trimmed.strip_prefix("- ") {
        let trimmed_after = after_dash.trim_start();
        (
            trimmed_after,
            indent + 2 + (after_dash.len() - trimmed_after.len()),
        )
    } else {
        (trimmed, indent)
    }
}

fn join_yaml_path(stack: &[(usize, String)], leaf_key: &str) -> String {
    if stack.is_empty() {
        return leaf_key.to_string();
    }
    let mut joined = String::with_capacity(64);
    for (_, seg) in stack {
        joined.push_str(seg);
        joined.push('.');
    }
    joined.push_str(leaf_key);
    joined
}

pub(super) fn parse_yaml<F: Fn(&str, &str) -> bool>(
    text: &str,
    keep_key: &F,
) -> Vec<StructuredEntry> {
    let mut stack: Vec<(usize, String)> = Vec::new();
    let mut out = Vec::new();
    let mut block: Option<YamlBlockScalar> = None;

    for (idx, raw_line) in text.lines().enumerate() {
        if out.len() >= MAX_STRUCTURED_PARSED_RAW {
            break;
        }
        let indent = raw_line.len() - raw_line.trim_start().len();
        if let Some(ref mut blk) = block {
            if raw_line.trim().is_empty() || indent > blk.key_indent {
                blk.push_line(raw_line);
                continue;
            }
            if let Some(finished) = block.take() {
                finished.finish(&mut out);
            }
        }

        let no_comment = strip_inline_yaml_comment(raw_line);
        let trimmed = no_comment.trim();
        if trimmed.is_empty() || trimmed.starts_with("---") || trimmed.starts_with("...") {
            continue;
        }
        let (body, key_indent) = split_yaml_list_item(trimmed, indent);
        let Some((k_raw, v_raw)) = body.split_once(':') else {
            continue;
        };
        let key = k_raw.trim().trim_matches(['"', '\'']);
        if key.is_empty() {
            continue;
        }
        while stack.last().is_some_and(|&(ind, _)| ind >= key_indent) {
            stack.pop();
        }
        let val = v_raw.trim().trim_matches(['"', '\'']);
        let is_block = is_yaml_block_header(val);
        if val.is_empty() && !is_block {
            stack.push((key_indent, key.to_string()));
            continue;
        }
        let path = join_yaml_path(&stack, key);
        if is_block {
            let keep = keep_key(key, &path);
            block = Some(YamlBlockScalar {
                key_indent,
                key_path: path,
                leaf_key: key.to_string(),
                line_no: idx + 1,
                fold_spaces: val.starts_with('>'),
                keep,
                buf: Zeroizing::new(String::new()),
            });
        } else if val.len() <= 512 && keep_key(key, &path) {
            out.push(StructuredEntry {
                key_path: path,
                leaf_key: key.to_string(),
                value: val.to_string(),
                line_no: idx + 1,
            });
        }
    }
    if let Some(finished) = block {
        finished.finish(&mut out);
    }
    out
}

fn strip_inline_yaml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let bytes = line.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'#' if !in_single && !in_double && (i == 0 || bytes[i - 1].is_ascii_whitespace()) => {
                return &line[..i];
            }
            _ => {}
        }
    }
    line
}

fn strip_inline_ini_comment(val: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let bytes = val.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'#' | b';'
                if !in_single && !in_double && (i == 0 || bytes[i - 1].is_ascii_whitespace()) =>
            {
                return &val[..i];
            }
            _ => {}
        }
    }
    val
}

pub(super) fn parse_ini<F: Fn(&str, &str) -> bool>(
    text: &str,
    keep_key: &F,
) -> Vec<StructuredEntry> {
    let mut section = String::new();
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        if out.len() >= MAX_STRUCTURED_PARSED_RAW {
            break;
        }
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with(';') {
            continue;
        }
        if t.starts_with('[') && t.ends_with(']') {
            section = t[1..t.len() - 1].trim().to_string();
            continue;
        }
        if let Some((k_raw, v_raw)) = t.split_once('=').or_else(|| t.split_once(':')) {
            let key = k_raw.trim();
            let clean_v = strip_inline_ini_comment(v_raw.trim());
            let val = clean_v.trim().trim_matches(['"', '\'']);
            if !key.is_empty() && !val.is_empty() && val.len() <= 512 {
                let path = if section.is_empty() {
                    key.to_string()
                } else {
                    format!("{section}.{key}")
                };
                if keep_key(key, &path) {
                    out.push(StructuredEntry {
                        key_path: path,
                        leaf_key: key.to_string(),
                        value: val.to_string(),
                        line_no: idx + 1,
                    });
                }
            }
        }
    }
    out
}

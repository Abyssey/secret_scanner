//! Structured configuration key-path parsers (JSON, XML, TOML, YAML, INI).
//! Eliminates false positives like `.NET PublicKeyToken` XML attributes and
//! localization keys by inspecting exact hierarchical keys instead of regex hacks.
//!
//! Uses a prefiltered zero-DOM streaming JSON visitor and lazy `memchr`/`memmem`
//! line indexing so huge non-secret JSON catalogs (e.g. icon/font indexes) scan in
//! sub-millisecond time with near-zero heap allocations.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::sync::OnceLock;

use aho_corasick::AhoCorasick;
use memchr::{memchr_iter, memmem};
use quick_xml::Reader;
use quick_xml::XmlVersion;
use quick_xml::escape::resolve_xml_entity;
use quick_xml::events::Event;
use serde::de::{self, Deserialize, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use zeroize::{Zeroize, Zeroizing};

const MAX_STRUCTURED_FILE_BYTES: usize = 2 * 1024 * 1024;
const MAX_STRUCTURED_PARSED_RAW: usize = 4096;
const MAX_STRUCTURED_RETURNED: usize = 1024;
const MAX_JSON_DEPTH: usize = 128;

#[derive(Debug, Clone)]
pub struct StructuredEntry {
    pub key_path: String,
    pub leaf_key: String,
    pub value: String,
    pub line_no: usize,
}

impl Drop for StructuredEntry {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

pub fn is_structured_config_ext(ext: &str) -> bool {
    matches!(
        ext,
        "json" | "xml" | "config" | "resx" | "csproj" | "toml" | "yml" | "yaml" | "ini" | "conf" | "cfg"
    )
}

pub fn extract_structured_entries(ext: &str, text: &str) -> Vec<StructuredEntry> {
    extract_structured_entries_with_filter(ext, text, false, |_, _| true)
}

pub fn extract_structured_secret_entries<F>(
    ext: &str,
    text: &str,
    keep_key: F,
) -> Vec<StructuredEntry>
where
    F: Fn(&str, &str) -> bool,
{
    extract_structured_entries_with_filter(ext, text, true, keep_key)
}

fn has_structured_secret_stem(ext: &str, text: &str) -> bool {
    static STEM_AC: OnceLock<AhoCorasick> = OnceLock::new();
    let ac = STEM_AC.get_or_init(|| {
        AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build([
                "pass",
                "pwd",
                "pw",
                "secret",
                "apikey",
                "api_key",
                "accesskey",
                "access_key",
                "privatekey",
                "private_key",
                "masterkey",
                "master_key",
                "encryptionkey",
                "encryption_key",
                "signingkey",
                "signing_key",
                "authkey",
                "auth_key",
                "servicerolekey",
                "service_role_key",
                "token",
                "connstr",
                "connectionstring",
                "connection_string",
                "비밀번호",
                "패스워드",
                "비번",
                "암호",
                "인증키",
                "접속키",
                "시크릿",
            ])
            .expect("valid structured stem AhoCorasick")
    });
    let bytes = text.as_bytes();
    if ac.is_match(bytes) {
        return true;
    }
    match ext {
        "json" | "toml" | "yml" | "yaml" => memmem::find(bytes, b"\\u").is_some(),
        "xml" | "config" | "resx" | "csproj" => memmem::find(bytes, b"&#").is_some(),
        _ => false,
    }
}

fn extract_structured_entries_with_filter<F>(
    ext: &str,
    text: &str,
    use_stem_prefilter: bool,
    keep_key: F,
) -> Vec<StructuredEntry>
where
    F: Fn(&str, &str) -> bool,
{
    if text.len() > MAX_STRUCTURED_FILE_BYTES {
        return Vec::new();
    }
    if use_stem_prefilter && !has_structured_secret_stem(ext, text) {
        return Vec::new();
    }

    let mut line_index: Option<LineIndex<'_>> = None;
    let mut entries = match ext {
        "json" => parse_json(text, &keep_key, &mut line_index),
        "toml" => parse_toml(text, &keep_key, &mut line_index),
        "xml" | "config" | "resx" | "csproj" => parse_xml(text, &keep_key, &mut line_index),
        "yml" | "yaml" => parse_yaml(text, &keep_key),
        "ini" | "conf" | "cfg" => parse_ini(text, &keep_key),
        _ => Vec::new(),
    };
    if entries.len() > MAX_STRUCTURED_RETURNED {
        prioritize_structured_entries(&mut entries);
    }
    entries
}

struct LineIndex<'a> {
    text: &'a str,
    starts: Vec<usize>,
}

impl<'a> LineIndex<'a> {
    fn new(text: &'a str) -> Self {
        let mut starts = Vec::with_capacity(64);
        starts.push(0);
        for pos in memchr_iter(b'\n', text.as_bytes()) {
            if pos < text.len() {
                starts.push(pos + 1);
            }
        }
        Self { text, starts }
    }

    fn line_idx_for_byte(&self, byte_pos: usize) -> usize {
        self.starts.partition_point(|&s| s <= byte_pos).saturating_sub(1)
    }

    fn line_str(&self, line_idx: usize) -> &'a str {
        let start = self.starts[line_idx];
        let mut end = self
            .starts
            .get(line_idx + 1)
            .copied()
            .unwrap_or(self.text.len());
        let bytes = self.text.as_bytes();
        if end > start && bytes[end - 1] == b'\n' {
            end -= 1;
        }
        if end > start && bytes[end - 1] == b'\r' {
            end -= 1;
        }
        &self.text[start..end]
    }
}

fn find_line_for_kv_lazy<'a>(
    text: &'a str,
    line_index: &mut Option<LineIndex<'a>>,
    leaf_key: &str,
    val: &str,
) -> usize {
    if val.is_empty() || val.contains('\n') || val.contains('\r') {
        return 1;
    }
    let idx = line_index.get_or_insert_with(|| LineIndex::new(text));
    let finder = memmem::Finder::new(val.as_bytes());
    let mut first_line: Option<usize> = None;
    let mut last_checked_line: Option<usize> = None;
    let mut checked_lines = 0usize;

    for pos in finder.find_iter(text.as_bytes()) {
        let line_idx = idx.line_idx_for_byte(pos);
        if last_checked_line == Some(line_idx) {
            continue;
        }
        last_checked_line = Some(line_idx);
        if first_line.is_none() {
            first_line = Some(line_idx);
        }
        let line = idx.line_str(line_idx);
        if line.contains(val) && (leaf_key.is_empty() || line.contains(leaf_key)) {
            return line_idx + 1;
        }
        checked_lines += 1;
        if checked_lines >= 256 {
            break;
        }
    }
    first_line.map_or(1, |l| l + 1)
}

fn is_secret_hint_key(leaf_key: &str, key_path: &str) -> bool {
    let combined = format!("{leaf_key}.{key_path}").to_ascii_lowercase();
    [
        "pass", "pwd", "pw", "secret", "key", "token", "auth", "cred", "conn", "비번", "암호",
        "인증", "시크릿",
    ]
    .iter()
    .any(|h| combined.contains(h))
}

fn prioritize_structured_entries(entries: &mut Vec<StructuredEntry>) {
    let mut prioritized = Vec::with_capacity(MAX_STRUCTURED_RETURNED);
    let mut others = Vec::new();
    for entry in entries.drain(..) {
        if is_secret_hint_key(&entry.leaf_key, &entry.key_path) {
            if prioritized.len() < MAX_STRUCTURED_RETURNED {
                prioritized.push(entry);
            }
        } else if prioritized.len() + others.len() < MAX_STRUCTURED_RETURNED {
            others.push(entry);
        }
    }
    for entry in others {
        if prioritized.len() >= MAX_STRUCTURED_RETURNED {
            break;
        }
        prioritized.push(entry);
    }
    *entries = prioritized;
}

struct CowStr<'de>(Cow<'de, str>);

struct CowStrVisitor;

impl<'de> Visitor<'de> for CowStrVisitor {
    type Value = CowStr<'de>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON string")
    }

    fn visit_borrowed_str<E: de::Error>(self, v: &'de str) -> Result<Self::Value, E> {
        Ok(CowStr(Cow::Borrowed(v)))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        Ok(CowStr(Cow::Owned(v.to_owned())))
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
        Ok(CowStr(Cow::Owned(v)))
    }
}

impl<'de> Deserialize<'de> for CowStr<'de> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_string(CowStrVisitor)
    }
}

struct RawJsonEntry {
    key_path: String,
    leaf_key: String,
    value: Zeroizing<String>,
}

struct JsonWalkState<'a, F: Fn(&str, &str) -> bool> {
    keep_key: &'a F,
    key_path: String,
    out: Vec<RawJsonEntry>,
}

struct JsonValueSeed<'s, 'a, F: Fn(&str, &str) -> bool> {
    state: &'s mut JsonWalkState<'a, F>,
    leaf_key: &'s str,
    depth: usize,
}

impl<'de, 's, 'a, F: Fn(&str, &str) -> bool> DeserializeSeed<'de> for JsonValueSeed<'s, 'a, F> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        if self.state.out.len() >= MAX_STRUCTURED_PARSED_RAW || self.depth >= MAX_JSON_DEPTH {
            IgnoredAny::deserialize(deserializer)?;
            return Ok(());
        }
        deserializer.deserialize_any(self)
    }
}

impl<'de, 's, 'a, F: Fn(&str, &str) -> bool> Visitor<'de> for JsonValueSeed<'s, 'a, F> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any JSON value")
    }

    fn visit_bool<E: de::Error>(self, _v: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E: de::Error>(self, _v: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E: de::Error>(self, _v: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E: de::Error>(self, _v: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_unit<E: de::Error>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_none<E: de::Error>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_str<E: de::Error>(self, s: &str) -> Result<(), E> {
        if !self.leaf_key.is_empty()
            && !s.is_empty()
            && s.len() <= 512
            && self.state.out.len() < MAX_STRUCTURED_PARSED_RAW
            && (self.state.keep_key)(self.leaf_key, &self.state.key_path)
        {
            self.state.out.push(RawJsonEntry {
                key_path: self.state.key_path.clone(),
                leaf_key: self.leaf_key.to_owned(),
                value: Zeroizing::new(s.to_owned()),
            });
        }
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        use std::fmt::Write as _;

        let base_len = self.state.key_path.len();
        let mut idx = 0usize;
        loop {
            if self.state.out.len() >= MAX_STRUCTURED_PARSED_RAW {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                break;
            }
            let _ = write!(self.state.key_path, "[{idx}]");
            let has_elem = seq.next_element_seed(JsonValueSeed {
                state: self.state,
                leaf_key: self.leaf_key,
                depth: self.depth + 1,
            })?;
            self.state.key_path.truncate(base_len);
            if has_elem.is_none() {
                break;
            }
            idx += 1;
        }
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let base_len = self.state.key_path.len();
        while let Some(key) = map.next_key::<CowStr<'de>>()? {
            if self.state.out.len() >= MAX_STRUCTURED_PARSED_RAW {
                let _ = map.next_value::<IgnoredAny>()?;
                continue;
            }
            if base_len > 0 {
                self.state.key_path.push('.');
            }
            self.state.key_path.push_str(&key.0);
            map.next_value_seed(JsonValueSeed {
                state: self.state,
                leaf_key: &key.0,
                depth: self.depth + 1,
            })?;
            self.state.key_path.truncate(base_len);
        }
        Ok(())
    }
}

fn parse_json<'a, F: Fn(&str, &str) -> bool>(
    text: &'a str,
    keep_key: &F,
    line_index: &mut Option<LineIndex<'a>>,
) -> Vec<StructuredEntry> {
    let mut state = JsonWalkState {
        keep_key,
        key_path: String::with_capacity(64),
        out: Vec::new(),
    };
    let mut de = serde_json::Deserializer::from_str(text);
    let res = (JsonValueSeed {
        state: &mut state,
        leaf_key: "",
        depth: 0,
    })
    .deserialize(&mut de);
    if res.is_err() || de.end().is_err() {
        return Vec::new();
    }
    if state.out.is_empty() {
        return Vec::new();
    }
    state
        .out
        .into_iter()
        .map(|mut raw| StructuredEntry {
            line_no: find_line_for_kv_lazy(text, line_index, &raw.leaf_key, &raw.value),
            key_path: raw.key_path,
            leaf_key: raw.leaf_key,
            value: std::mem::take(&mut *raw.value),
        })
        .collect()
}

fn parse_toml<'a, F: Fn(&str, &str) -> bool>(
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

fn parse_xml<'a, F: Fn(&str, &str) -> bool>(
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
    if kv.contains_key("PublicKey") || kv.contains_key("PublicKeyToken") || kv.contains_key("publicKeyToken") {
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
        "host" | "port" | "user" | "username" | "database" | "driver" | "protocol" | "version" | "encoding"
    )
}

fn is_yaml_block_header(val: &str) -> bool {
    let mut bytes = val.bytes();
    matches!(bytes.next(), Some(b'|' | b'>'))
        && val.len() <= 4
        && bytes.all(|b| matches!(b, b'+' | b'-' | b'1'..=b'9'))
}

fn parse_yaml<F: Fn(&str, &str) -> bool>(text: &str, keep_key: &F) -> Vec<StructuredEntry> {
    struct BlockScalar {
        key_indent: usize,
        key_path: String,
        leaf_key: String,
        line_no: usize,
        fold_spaces: bool,
        keep: bool,
        buf: Zeroizing<String>,
    }

    let mut stack: Vec<(usize, String)> = Vec::new();
    let mut out = Vec::new();
    let mut block: Option<BlockScalar> = None;

    for (idx, raw_line) in text.lines().enumerate() {
        if out.len() >= MAX_STRUCTURED_PARSED_RAW {
            break;
        }
        let indent = raw_line.len() - raw_line.trim_start().len();
        if let Some(ref mut blk) = block {
            if raw_line.trim().is_empty() || indent > blk.key_indent {
                if blk.keep {
                    let piece = raw_line.trim();
                    if !piece.is_empty() && blk.buf.len() < 512 {
                        if !blk.buf.is_empty() {
                            blk.buf.push(if blk.fold_spaces { ' ' } else { '\n' });
                        }
                        let take = 512 - blk.buf.len();
                        let mut end = piece.len().min(take);
                        while end > 0 && !piece.is_char_boundary(end) {
                            end -= 1;
                        }
                        blk.buf.push_str(&piece[..end]);
                    }
                }
                continue;
            }
            let finished = block.take().unwrap();
            if finished.keep {
                let val = finished.buf.trim().to_string();
                if !val.is_empty() && val.len() <= 512 {
                    out.push(StructuredEntry {
                        key_path: finished.key_path,
                        leaf_key: finished.leaf_key,
                        value: val,
                        line_no: finished.line_no,
                    });
                }
            }
        }

        let no_comment = strip_inline_yaml_comment(raw_line);
        let trimmed = no_comment.trim();
        if trimmed.is_empty() || trimmed.starts_with("---") || trimmed.starts_with("...") {
            continue;
        }
        let (body, key_indent) = if let Some(after_dash) = trimmed.strip_prefix("- ") {
            let trimmed_after = after_dash.trim_start();
            (
                trimmed_after,
                indent + 2 + (after_dash.len() - trimmed_after.len()),
            )
        } else {
            (trimmed, indent)
        };
        if let Some((k_raw, v_raw)) = body.split_once(':') {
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
            let path = if stack.is_empty() {
                key.to_string()
            } else {
                let mut joined = String::with_capacity(64);
                for (_, seg) in &stack {
                    joined.push_str(seg);
                    joined.push('.');
                }
                joined.push_str(key);
                joined
            };
            if is_block {
                let keep = keep_key(key, &path);
                block = Some(BlockScalar {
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
    }
    if let Some(finished) = block
        && finished.keep
    {
        let val = finished.buf.trim().to_string();
        if !val.is_empty() && val.len() <= 512 && out.len() < MAX_STRUCTURED_PARSED_RAW {
            out.push(StructuredEntry {
                key_path: finished.key_path,
                leaf_key: finished.leaf_key,
                value: val,
                line_no: finished.line_no,
            });
        }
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
            b'#' | b';' if !in_single && !in_double && (i == 0 || bytes[i - 1].is_ascii_whitespace()) => {
                return &val[..i];
            }
            _ => {}
        }
    }
    val
}

fn parse_ini<F: Fn(&str, &str) -> bool>(text: &str, keep_key: &F) -> Vec<StructuredEntry> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_json_toml_xml_and_skips_dotnet_public_key_map() {
        let json = r#"{"mcpServers":{"db":{"env":{"POSTGRES_PASSWORD":"StructJsonPass!2026"}}}}"#;
        let je = extract_structured_entries("json", json);
        assert_eq!(je.len(), 1);
        assert_eq!(je[0].key_path, "mcpServers.db.env.POSTGRES_PASSWORD");
        assert_eq!(je[0].value, "StructJsonPass!2026");

        let xml = r#"
<configuration>
  <map Token="b03f5f7f11d50a3a" PublicKey="0024000004800000"/>
  <appSettings>
    <add key="AdminPassword" value="XmlCfgSecret#2026"/>
  </appSettings>
</configuration>"#;
        let xe = extract_structured_entries("config", xml);
        assert!(!xe.iter().any(|e| e.value == "b03f5f7f11d50a3a"));
        assert!(
            xe.iter()
                .any(|e| e.leaf_key == "AdminPassword" && e.value == "XmlCfgSecret#2026")
        );

        let toml_src = "[auth]\napi_token = \"TomlToken#2026!\"\n";
        let te = extract_structured_entries("toml", toml_src);
        assert_eq!(te.len(), 1);
        assert_eq!(te[0].key_path, "auth.api_token");

        let sibling_xml = r#"
<servers>
  <server name="prod" password="XmlSibling!2026"/>
  <apiSecret><![CDATA[CDataSecret&Val#99]]></apiSecret>
</servers>"#;
        let sxe = extract_structured_entries("xml", sibling_xml);
        assert!(sxe.iter().any(|e| e.leaf_key == "password" && e.value == "XmlSibling!2026"));
        assert!(sxe.iter().any(|e| e.leaf_key == "apiSecret" && e.value == "CDataSecret&Val#99"));

        let yaml_src = "auth:\n  token: >-\n    YamlBlockToken#2026!\n";
        let ye = extract_structured_entries("yaml", yaml_src);
        assert!(ye.iter().any(|e| e.leaf_key == "token" && e.value == "YamlBlockToken#2026!"));

        let ini_src = "[db]\npassword = IniPass!2026 # production db password\n";
        let ie = extract_structured_entries("ini", ini_src);
        assert!(ie.iter().any(|e| e.leaf_key == "password" && e.value == "IniPass!2026"));

        let mut big_json = String::from("{");
        for i in 0..1200 {
            big_json.push_str(&format!("\"item_{i}\":\"val_{i}\","));
        }
        big_json.push_str("\"db_password\":\"LatePrioritySecret!2026\"}");
        let bje = extract_structured_entries("json", &big_json);
        assert!(bje.len() <= MAX_STRUCTURED_RETURNED);
        assert!(bje.iter().any(|e| e.leaf_key == "db_password" && e.value == "LatePrioritySecret!2026"));
    }

    #[test]
    fn filtered_streaming_json_finds_late_secret_beyond_raw_cap_without_dom() {
        let mut huge_json = String::from("{\n");
        for i in 0..5000 {
            huge_json.push_str(&format!("  \"icon_{i}\": \"svg_glyph_path_{i}\",\n"));
        }
        huge_json.push_str("  \"nested\": [{\"service_password\": \"LateStreamSecret!2026\"}]\n}");

        let hits = extract_structured_secret_entries("json", &huge_json, |leaf, _| {
            leaf.eq_ignore_ascii_case("service_password")
        });
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].key_path, "nested[0].service_password");
        assert_eq!(hits[0].value, "LateStreamSecret!2026");
        assert_eq!(hits[0].line_no, 5002);

        let no_hits = extract_structured_secret_entries("json", r#"{"icon":"close","tags":["ui"]}"#, |leaf, _| {
            leaf.eq_ignore_ascii_case("password")
        });
        assert!(no_hits.is_empty());
    }

    #[test]
    fn yaml_ignored_block_scalar_skips_nested_prose_keys() {
        let yaml = "\
description: |2
  Example documentation only:
  db_password: DocsExampleNotASecret99!
jobs:
  - run: |
      echo hi
    env:
      API_KEY: YamlSeqSiblingSecret!2026
api_secret: RealYamlSecret#2026!
";
        let hits = extract_structured_secret_entries("yaml", yaml, |leaf, _| {
            let l = leaf.to_ascii_lowercase();
            l.contains("password") || l.contains("secret") || l.contains("api_key")
        });
        assert_eq!(hits.len(), 2);
        assert!(hits.iter().any(|h| h.leaf_key == "API_KEY" && h.value == "YamlSeqSiblingSecret!2026"));
        assert!(hits.iter().any(|h| h.key_path == "api_secret" && h.value == "RealYamlSecret#2026!"));
    }
}

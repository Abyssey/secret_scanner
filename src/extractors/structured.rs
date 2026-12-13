//! Structured configuration key-path parsers (JSON, XML, TOML, YAML, INI).
//! Eliminates false positives like `.NET PublicKeyToken` XML attributes and
//! localization keys by inspecting exact hierarchical keys instead of regex hacks.

use std::collections::BTreeMap;

use quick_xml::XmlVersion;
use quick_xml::Reader;
use quick_xml::escape::resolve_xml_entity;
use quick_xml::events::Event;

const MAX_STRUCTURED_FILE_BYTES: usize = 2 * 1024 * 1024;
const MAX_STRUCTURED_PARSED_RAW: usize = 4096;
const MAX_STRUCTURED_RETURNED: usize = 1024;

#[derive(Debug, Clone)]
pub struct StructuredEntry {
    pub key_path: String,
    pub leaf_key: String,
    pub value: String,
    pub line_no: usize,
}

pub fn is_structured_config_ext(ext: &str) -> bool {
    matches!(
        ext,
        "json" | "xml" | "config" | "resx" | "csproj" | "toml" | "yml" | "yaml" | "ini" | "conf" | "cfg"
    )
}

pub fn extract_structured_entries(ext: &str, text: &str) -> Vec<StructuredEntry> {
    if text.len() > MAX_STRUCTURED_FILE_BYTES {
        return Vec::new();
    }
    let lines: Vec<&str> = text.lines().collect();
    let mut entries = match ext {
        "json" => parse_json(text, &lines),
        "toml" => parse_toml(text, &lines),
        "xml" | "config" | "resx" | "csproj" => parse_xml(text, &lines),
        "yml" | "yaml" => parse_yaml(text, &lines),
        "ini" | "conf" | "cfg" => parse_ini(text, &lines),
        _ => Vec::new(),
    };
    if entries.len() > MAX_STRUCTURED_RETURNED {
        prioritize_structured_entries(&mut entries);
    }
    entries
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

fn find_line_for_kv(lines: &[&str], leaf_key: &str, val: &str) -> usize {
    if let Some(pos) = lines
        .iter()
        .position(|l| l.contains(val) && (leaf_key.is_empty() || l.contains(leaf_key)))
    {
        return pos + 1;
    }
    if let Some(pos) = lines.iter().position(|l| l.contains(val)) {
        return pos + 1;
    }
    1
}

fn parse_json(text: &str, lines: &[&str]) -> Vec<StructuredEntry> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(text) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    walk_json("", "", &val, lines, &mut out);
    out
}

fn walk_json(
    key_path: &str,
    leaf_key: &str,
    val: &serde_json::Value,
    lines: &[&str],
    out: &mut Vec<StructuredEntry>,
) {
    if out.len() >= MAX_STRUCTURED_PARSED_RAW {
        return;
    }
    match val {
        serde_json::Value::String(s) => {
            if !leaf_key.is_empty() && !s.is_empty() && s.len() <= 512 {
                out.push(StructuredEntry {
                    key_path: key_path.to_string(),
                    leaf_key: leaf_key.to_string(),
                    value: s.clone(),
                    line_no: find_line_for_kv(lines, leaf_key, s),
                });
            }
        }
        serde_json::Value::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                let next_path = format!("{key_path}[{idx}]");
                walk_json(&next_path, leaf_key, item, lines, out);
            }
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                let next_path = if key_path.is_empty() {
                    k.clone()
                } else {
                    format!("{key_path}.{k}")
                };
                walk_json(&next_path, k, v, lines, out);
            }
        }
        _ => {}
    }
}

fn parse_toml(text: &str, lines: &[&str]) -> Vec<StructuredEntry> {
    let Ok(val) = toml::from_str::<toml::Value>(text) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    walk_toml("", "", &val, lines, &mut out);
    out
}

fn walk_toml(
    key_path: &str,
    leaf_key: &str,
    val: &toml::Value,
    lines: &[&str],
    out: &mut Vec<StructuredEntry>,
) {
    if out.len() >= MAX_STRUCTURED_PARSED_RAW {
        return;
    }
    match val {
        toml::Value::String(s) => {
            if !leaf_key.is_empty() && !s.is_empty() && s.len() <= 512 {
                out.push(StructuredEntry {
                    key_path: key_path.to_string(),
                    leaf_key: leaf_key.to_string(),
                    value: s.clone(),
                    line_no: find_line_for_kv(lines, leaf_key, s),
                });
            }
        }
        toml::Value::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                let next_path = format!("{key_path}[{idx}]");
                walk_toml(&next_path, leaf_key, item, lines, out);
            }
        }
        toml::Value::Table(map) => {
            for (k, v) in map {
                let next_path = if key_path.is_empty() {
                    k.clone()
                } else {
                    format!("{key_path}.{k}")
                };
                walk_toml(&next_path, k, v, lines, out);
            }
        }
        _ => {}
    }
}

fn parse_xml(text: &str, lines: &[&str]) -> Vec<StructuredEntry> {
    let mut reader = Reader::from_str(text);
    reader.config_mut().trim_text(false);
    let mut tag_stack: Vec<String> = Vec::new();
    let mut current_text = String::new();
    let mut out = Vec::new();

    loop {
        if out.len() >= MAX_STRUCTURED_PARSED_RAW {
            break;
        }
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let tag = e.name().as_ref().to_string();
                tag_stack.push(tag);
                current_text.clear();
                collect_xml_attrs(&e, &tag_stack, lines, &mut out);
            }
            Ok(Event::Empty(e)) => {
                let tag = e.name().as_ref().to_string();
                tag_stack.push(tag);
                current_text.clear();
                collect_xml_attrs(&e, &tag_stack, lines, &mut out);
                tag_stack.pop();
            }
            Ok(Event::End(_)) => {
                let txt = current_text.trim();
                if !txt.is_empty()
                    && txt.len() <= 512
                    && let Some(leaf) = tag_stack.last()
                    && !is_non_secret_xml_tag(leaf)
                {
                    let owned = txt.to_string();
                    out.push(StructuredEntry {
                        key_path: tag_stack.join("."),
                        leaf_key: leaf.clone(),
                        line_no: find_line_for_kv(lines, leaf, &owned),
                        value: owned,
                    });
                }
                current_text.clear();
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

fn collect_xml_attrs(
    e: &quick_xml::events::BytesStart<'_>,
    tag_stack: &[String],
    lines: &[&str],
    out: &mut Vec<StructuredEntry>,
) {
    let mut kv: BTreeMap<String, String> = BTreeMap::new();
    for attr in e.attributes().flatten() {
        let k = attr.key.as_ref().to_string();
        if let Ok(v_cow) = attr.normalized_value(XmlVersion::Implicit1_0) {
            kv.insert(k, v_cow.into_owned());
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
        out.push(StructuredEntry {
            key_path: format!("{path_prefix}.{k}"),
            leaf_key: k.clone(),
            line_no: find_line_for_kv(lines, k, v),
            value: v.clone(),
        });
        consumed_kv_pair = true;
    }
    for (k, v) in kv {
        if consumed_kv_pair && (k == "key" || k == "value") {
            continue;
        }
        if !v.is_empty() && v.len() <= 512 && !k.eq_ignore_ascii_case("xmlns") {
            out.push(StructuredEntry {
                key_path: format!("{path_prefix}.{k}"),
                leaf_key: k.clone(),
                line_no: find_line_for_kv(lines, &k, &v),
                value: v,
            });
        }
    }
}

fn is_non_secret_xml_tag(tag: &str) -> bool {
    matches!(
        tag.to_ascii_lowercase().as_str(),
        "host" | "port" | "user" | "username" | "database" | "driver" | "protocol" | "version" | "encoding"
    )
}

fn parse_yaml(text: &str, lines: &[&str]) -> Vec<StructuredEntry> {
    struct BlockScalar {
        key_indent: usize,
        key_path: String,
        leaf_key: String,
        line_no: usize,
        fold_spaces: bool,
        buf: String,
    }

    let mut stack: Vec<(usize, String)> = Vec::new();
    let mut out = Vec::new();
    let mut block: Option<BlockScalar> = None;

    for (idx, raw_line) in lines.iter().enumerate() {
        if out.len() >= MAX_STRUCTURED_PARSED_RAW {
            break;
        }
        let indent = raw_line.len() - raw_line.trim_start().len();
        if let Some(ref mut blk) = block {
            if raw_line.trim().is_empty() || indent > blk.key_indent {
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
                continue;
            }
            let finished = block.take().unwrap();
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

        let no_comment = strip_inline_yaml_comment(raw_line);
        let trimmed = no_comment.trim();
        if trimmed.is_empty() || trimmed.starts_with("---") || trimmed.starts_with("...") {
            continue;
        }
        let body = trimmed.strip_prefix("- ").unwrap_or(trimmed).trim_start();
        if let Some((k_raw, v_raw)) = body.split_once(':') {
            let key = k_raw.trim().trim_matches(['"', '\'']).to_string();
            if key.is_empty() {
                continue;
            }
            while stack.last().is_some_and(|&(ind, _)| ind >= indent) {
                stack.pop();
            }
            let val = v_raw.trim().trim_matches(['"', '\'']).to_string();
            let path = if stack.is_empty() {
                key.clone()
            } else {
                let parents: Vec<&str> = stack.iter().map(|(_, s)| s.as_str()).collect();
                format!("{}.{}", parents.join("."), key)
            };
            if matches!(val.as_str(), "|" | "|-" | "|+" | ">" | ">-" | ">+") {
                block = Some(BlockScalar {
                    key_indent: indent,
                    key_path: path,
                    leaf_key: key,
                    line_no: idx + 1,
                    fold_spaces: val.starts_with('>'),
                    buf: String::new(),
                });
            } else if val.is_empty() {
                stack.push((indent, key));
            } else if val.len() <= 512 {
                out.push(StructuredEntry {
                    key_path: path,
                    leaf_key: key,
                    value: val,
                    line_no: idx + 1,
                });
            }
        }
    }
    if let Some(finished) = block {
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
    let _ = text;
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

fn parse_ini(_text: &str, lines: &[&str]) -> Vec<StructuredEntry> {
    let mut section = String::new();
    let mut out = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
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
            let key = k_raw.trim().to_string();
            let clean_v = strip_inline_ini_comment(v_raw.trim());
            let val = clean_v.trim().trim_matches(['"', '\'']).to_string();
            if !key.is_empty() && !val.is_empty() && val.len() <= 512 {
                let path = if section.is_empty() {
                    key.clone()
                } else {
                    format!("{section}.{key}")
                };
                out.push(StructuredEntry {
                    key_path: path,
                    leaf_key: key,
                    value: val,
                    line_no: idx + 1,
                });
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
}

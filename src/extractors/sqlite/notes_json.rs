use std::collections::HashSet;

use serde_json::Value;

use super::MAX_OVERFLOW_PAYLOAD_BYTES;
use super::btree::push_cleaned_sqlite_lines_dedup;
use super::html::{looks_like_html, strip_html_to_lines};

pub(super) enum StructuredNoteOutcome {
    Deleted,
    Extracted(String),
    RawFallback,
}

pub(super) fn extract_structured_note_text(raw: &str) -> StructuredNoteOutcome {
    let trimmed = raw.trim().trim_end_matches('\0');
    if trimmed.is_empty() || trimmed.len() > MAX_OVERFLOW_PAYLOAD_BYTES {
        return StructuredNoteOutcome::RawFallback;
    }
    if trimmed.starts_with('{') || trimmed.starts_with('[') || trimmed.starts_with('"') {
        let outcome = extract_note_text_from_json(trimmed, 0);
        if !matches!(outcome, StructuredNoteOutcome::RawFallback) {
            return outcome;
        }
        // If `notes.value` was a JSON-encoded string containing HTML or plain text (not JSON object),
        // unwrap the string quotes so HTML / multi-line notes still decode cleanly.
        if trimmed.starts_with('"')
            && trimmed.ends_with('"')
            && let Ok(unquoted) = serde_json::from_str::<String>(trimmed)
        {
            let inner = unquoted.trim();
            if looks_like_html(inner) {
                let plain = strip_html_to_lines(inner);
                if !plain.trim().is_empty() {
                    return StructuredNoteOutcome::Extracted(plain);
                }
            }
        }
    }
    if looks_like_html(trimmed) {
        let plain = strip_html_to_lines(trimmed);
        if !plain.trim().is_empty() {
            return StructuredNoteOutcome::Extracted(plain);
        }
    }
    StructuredNoteOutcome::RawFallback
}

fn unwrap_json_string_layers(mut val: Value, max_depth: u8) -> Option<Value> {
    for _ in 0..max_depth {
        match val {
            Value::Object(_) | Value::Array(_) => return Some(val),
            Value::String(inner) => {
                let t = inner.trim().trim_end_matches('\0');
                if t.is_empty() {
                    return None;
                }
                if let Ok(next) = serde_json::from_str::<Value>(t) {
                    val = next;
                } else if t.contains("\"\"") {
                    let stripped = if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
                        &t[1..t.len() - 1]
                    } else {
                        t
                    };
                    let unescaped = stripped.replace("\"\"", "\"");
                    val = serde_json::from_str::<Value>(unescaped.trim()).ok()?;
                } else {
                    return None;
                }
            }
            _ => return None,
        }
    }
    matches!(val, Value::Object(_) | Value::Array(_)).then_some(val)
}

fn parse_note_json_value(raw: &str) -> Option<Value> {
    let trimmed = raw.trim().trim_end_matches('\0');
    if trimmed.is_empty() || trimmed.len() > MAX_OVERFLOW_PAYLOAD_BYTES {
        return None;
    }

    // 1. Standard JSON object/array or JSON-string-encoded JSON (`"{\"document\":...}"`)
    if let Ok(val) = serde_json::from_str::<Value>(trimmed)
        && let Some(unwrapped) = unwrap_json_string_layers(val, 4)
    {
        return Some(unwrapped);
    }

    // 2. Doubled double-quote encoding (`"{""document"":...}"` or `{""document"":...}`)
    if trimmed.contains("\"\"") {
        let stripped = if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
            &trimmed[1..trimmed.len() - 1]
        } else {
            trimmed
        };
        let unescaped = stripped.replace("\"\"", "\"");
        if let Ok(val) = serde_json::from_str::<Value>(unescaped.trim())
            && let Some(unwrapped) = unwrap_json_string_layers(val, 4)
        {
            return Some(unwrapped);
        }
    }

    // 3. Backslash-escaped JSON without wrapping quotes (`{\"document\":...}`)
    if (trimmed.starts_with(r#"{\""#) && trimmed.ends_with('}'))
        || (trimmed.starts_with(r#"[\""#) && trimmed.ends_with(']'))
    {
        let mut quoted = String::with_capacity(trimmed.len() + 2);
        quoted.push('"');
        quoted.push_str(trimmed);
        quoted.push('"');
        if let Ok(unescaped) = serde_json::from_str::<String>(&quoted)
            && let Ok(val) = serde_json::from_str::<Value>(unescaped.trim())
            && let Some(unwrapped) = unwrap_json_string_layers(val, 4)
        {
            return Some(unwrapped);
        }
    }

    None
}

fn extract_note_text_from_json(trimmed: &str, depth: u8) -> StructuredNoteOutcome {
    if depth > 2 {
        return StructuredNoteOutcome::RawFallback;
    }
    let Some(val) = parse_note_json_value(trimmed) else {
        return StructuredNoteOutcome::RawFallback;
    };
    if is_json_note_deleted(&val) {
        return StructuredNoteOutcome::Deleted;
    }
    if let Some(sdk_lines) = extract_notes_sdk_document_lines(&val) {
        return StructuredNoteOutcome::Extracted(sdk_lines.join("\n"));
    }
    if !is_json_note_document_shape(&val) {
        return StructuredNoteOutcome::RawFallback;
    }
    let mut lines: Vec<String> = Vec::new();
    let mut seen_lines: HashSet<String> = HashSet::new();
    collect_json_note_lines(&val, depth, &mut seen_lines, &mut lines);
    if lines.is_empty() {
        StructuredNoteOutcome::RawFallback
    } else {
        StructuredNoteOutcome::Extracted(lines.join("\n"))
    }
}

fn find_json_field_ci<'a>(
    map: &'a serde_json::Map<String, Value>,
    target: &str,
) -> Option<&'a Value> {
    map.get(target).or_else(|| {
        map.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(target))
            .map(|(_, v)| v)
    })
}

fn push_raw_user_note_lines(text: &str, out: &mut Vec<String>) {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return;
    }
    let normalized = if looks_like_html(trimmed) {
        strip_html_to_lines(trimmed)
    } else {
        trimmed.replace("\r\n", "\n")
    };
    for line in normalized.lines() {
        let l = line.trim();
        if !l.is_empty() {
            out.push(l.to_string());
        }
    }
}

fn collect_notes_sdk_block_lines(block: &Value, depth: u8, out: &mut Vec<String>) {
    if depth > 8 {
        return;
    }
    match block {
        Value::String(s) => {
            if let Some(nested) = parse_note_json_value(s) {
                collect_notes_sdk_block_lines(&nested, depth + 1, out);
            } else {
                push_raw_user_note_lines(s, out);
            }
        }
        Value::Array(arr) => {
            if let Some(inline_joined) = try_join_inline_text_runs(arr) {
                push_raw_user_note_lines(&inline_joined, out);
            } else {
                for item in arr {
                    collect_notes_sdk_block_lines(item, depth + 1, out);
                }
            }
        }
        Value::Object(map) => {
            if let Some(content_val) = find_json_field_ci(map, "content") {
                match content_val {
                    Value::Object(content_map) => {
                        if let Some(Value::String(text)) = find_json_field_ci(content_map, "text") {
                            push_raw_user_note_lines(text, out);
                            return;
                        }
                        if let Some(Value::String(html)) =
                            find_json_field_ci(content_map, "bodyHtml")
                                .or_else(|| find_json_field_ci(content_map, "html"))
                                .or_else(|| find_json_field_ci(content_map, "plainText"))
                        {
                            push_raw_user_note_lines(html, out);
                            return;
                        }
                        collect_notes_sdk_block_lines(content_val, depth + 1, out);
                        return;
                    }
                    Value::Array(arr) => {
                        if let Some(inline_joined) = try_join_inline_text_runs(arr) {
                            push_raw_user_note_lines(&inline_joined, out);
                        } else {
                            for item in arr {
                                collect_notes_sdk_block_lines(item, depth + 1, out);
                            }
                        }
                        return;
                    }
                    Value::String(s) => {
                        if let Some(nested) = parse_note_json_value(s) {
                            collect_notes_sdk_block_lines(&nested, depth + 1, out);
                        } else {
                            push_raw_user_note_lines(s, out);
                        }
                        return;
                    }
                    _ => {}
                }
            }
            if let Some(Value::String(text)) = find_json_field_ci(map, "text") {
                push_raw_user_note_lines(text, out);
                return;
            }
            for key in [
                "blocks",
                "paragraphs",
                "children",
                "items",
                "nodes",
                "runs",
                "inlines",
            ] {
                if let Some(child) = find_json_field_ci(map, key) {
                    collect_notes_sdk_block_lines(child, depth + 1, out);
                }
            }
        }
        _ => {}
    }
}

/// Dedicated extractor for Microsoft Notes SDK (`notes.sdk_*.db`) `notes.value` JSON payloads:
/// extracts `document.content[*].content.text` (and compatible block/inline layouts) joined
/// with `\n` in exact document order, preserving repeated lines such as shared `id : ...` rows.
fn extract_notes_sdk_document_lines(root: &Value) -> Option<Vec<String>> {
    let Value::Object(map) = root else {
        return None;
    };

    // Unwrap nested `value` envelope if present (e.g. `{"value": "{\"document\":...}"}`)
    if let Some(val_field) = find_json_field_ci(map, "value") {
        match val_field {
            Value::Object(_) => {
                if let Some(lines) = extract_notes_sdk_document_lines(val_field) {
                    return Some(lines);
                }
            }
            Value::String(s) => {
                if let Some(parsed) = parse_note_json_value(s)
                    && let Some(lines) = extract_notes_sdk_document_lines(&parsed)
                {
                    return Some(lines);
                }
            }
            _ => {}
        }
    }

    let doc_holder: Option<Value> = match find_json_field_ci(map, "document") {
        Some(Value::String(s)) => parse_note_json_value(s),
        _ => None,
    };
    let doc_val: &Value = if let Some(ref parsed) = doc_holder {
        parsed
    } else if let Some(d @ Value::Object(_)) = find_json_field_ci(map, "document") {
        d
    } else if let Some(Value::Array(_)) = find_json_field_ci(map, "content") {
        root
    } else {
        return None;
    };

    let Value::Object(doc_map) = doc_val else {
        return None;
    };

    let mut lines: Vec<String> = Vec::new();
    if let Some(Value::String(title)) = find_json_field_ci(map, "title") {
        push_raw_user_note_lines(title, &mut lines);
    }

    let blocks_val = find_json_field_ci(doc_map, "content")
        .or_else(|| find_json_field_ci(doc_map, "blocks"))
        .or_else(|| find_json_field_ci(doc_map, "paragraphs"));
    if let Some(blocks) = blocks_val {
        let mut body_lines: Vec<String> = Vec::new();
        collect_notes_sdk_block_lines(blocks, 0, &mut body_lines);
        if !body_lines.is_empty() {
            if !lines.is_empty() && body_lines.first() == lines.first() {
                lines = body_lines;
            } else {
                lines.extend(body_lines);
            }
            return Some(lines);
        }
    }

    None
}

fn is_nonzero_deleted_timestamp(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_i64().is_none_or(|x| x > 0),
        Value::String(s) => {
            let t = s.trim();
            !(t.is_empty()
                || t == "0"
                || t == "-1"
                || t.eq_ignore_ascii_case("null")
                || t.eq_ignore_ascii_case("none")
                || t.eq_ignore_ascii_case("false")
                || t.starts_with("0001-01-01")
                || t.starts_with("1601-01-01")
                || t.starts_with("1970-01-01T00:00:00")
                || t.starts_with("1970-01-01 00:00:00"))
        }
        _ => false,
    }
}

fn is_json_note_deleted(val: &Value) -> bool {
    let Value::Object(map) = val else {
        return false;
    };
    for (k, v) in map {
        let kl = k.to_ascii_lowercase();
        if matches!(kl.as_str(), "isdeleted" | "is_deleted" | "deleted")
            && (matches!(v, Value::Bool(true)) || v.as_i64() == Some(1))
        {
            return true;
        }
        if matches!(kl.as_str(), "deletedat" | "deleted_at" | "deleteddatetime")
            && is_nonzero_deleted_timestamp(v)
        {
            return true;
        }
    }
    false
}

fn is_json_note_document_shape(val: &Value) -> bool {
    match val {
        Value::Object(map) => map.keys().any(|k| {
            let kl = k.to_ascii_lowercase();
            matches!(
                kl.as_str(),
                "document"
                    | "blocks"
                    | "paragraphs"
                    | "bodyhtml"
                    | "body_html"
                    | "contenthtml"
                    | "content_html"
                    | "plaintext"
                    | "plain_text"
                    | "notetext"
                    | "note_text"
                    | "previewtext"
                    | "preview_text"
                    | "ops"
                    | "body"
                    | "text"
                    | "html"
                    | "content"
                    | "children"
                    | "nodes"
                    | "runs"
                    | "inlines"
                    | "markdown"
            )
        }),
        Value::Array(arr) => arr.iter().take(8).any(is_json_note_document_shape),
        _ => false,
    }
}

fn is_json_metadata_key(kl: &str) -> bool {
    matches!(
        kl,
        "id" | "remoteid"
            | "remote_id"
            | "parentid"
            | "parent_id"
            | "localid"
            | "local_id"
            | "serverid"
            | "server_id"
            | "objectid"
            | "object_id"
            | "changekey"
            | "change_key"
            | "etag"
            | "theme"
            | "color"
            | "windowposition"
            | "window_position"
            | "createdat"
            | "created_at"
            | "updatedat"
            | "updated_at"
            | "modifiedat"
            | "modified_at"
            | "deletedat"
            | "deleted_at"
            | "type"
            | "kind"
            | "version"
            | "schemaversion"
            | "schema_version"
            | "fontfamily"
            | "font_family"
            | "fontsize"
            | "font_size"
            | "style"
            | "styles"
            | "attributes"
            | "marks"
            | "syncstate"
            | "sync_state"
            | "clientid"
            | "client_id"
            | "userid"
            | "user_id"
            | "accountid"
            | "account_id"
            | "source"
            | "sourceapp"
            | "mimetype"
            | "mime_type"
    )
}

fn is_json_text_leaf_key(kl: &str) -> bool {
    matches!(
        kl,
        "text"
            | "plaintext"
            | "plain_text"
            | "body"
            | "bodyhtml"
            | "body_html"
            | "html"
            | "contenthtml"
            | "content_html"
            | "title"
            | "content"
            | "value"
            | "insert"
            | "markdown"
            | "notetext"
            | "note_text"
            | "snippet"
            | "previewtext"
            | "preview_text"
            | "description"
            | "document"
    )
}

fn push_unwrapped_text_fragment(
    frag: &str,
    depth: u8,
    seen_lines: &mut HashSet<String>,
    lines: &mut Vec<String>,
) {
    let trimmed = frag.trim();
    if trimmed.is_empty() {
        return;
    }
    if depth < 2
        && ((trimmed.starts_with('{') && trimmed.ends_with('}'))
            || (trimmed.starts_with('[') && trimmed.ends_with(']')))
        && let StructuredNoteOutcome::Extracted(nested) =
            extract_note_text_from_json(trimmed, depth + 1)
    {
        push_cleaned_sqlite_lines_dedup(&nested, seen_lines, lines);
        return;
    }
    if looks_like_html(trimmed) {
        let plain = strip_html_to_lines(trimmed);
        push_cleaned_sqlite_lines_dedup(&plain, seen_lines, lines);
    } else {
        push_cleaned_sqlite_lines_dedup(trimmed, seen_lines, lines);
    }
}

fn try_join_inline_text_runs(arr: &[Value]) -> Option<String> {
    if arr.is_empty() {
        return None;
    }
    let mut joined = String::new();
    let mut saw_inline_leaf = false;
    for item in arr {
        let Value::Object(obj) = item else {
            return None;
        };
        // If an item itself contains nested blocks/children arrays, it's a block list, not inline runs.
        if obj.keys().any(|k| {
            let kl = k.to_ascii_lowercase();
            matches!(kl.as_str(), "blocks" | "children" | "paragraphs" | "nodes")
        }) {
            return None;
        }
        let mut found_text = None;
        for (k, v) in obj {
            let kl = k.to_ascii_lowercase();
            if matches!(kl.as_str(), "text" | "insert" | "value")
                && let Value::String(s) = v
            {
                found_text = Some(s.as_str());
                break;
            }
        }
        if let Some(s) = found_text {
            saw_inline_leaf = true;
            joined.push_str(s);
        } else if obj.get("type").and_then(Value::as_str).is_some_and(|t| {
            t.eq_ignore_ascii_case("hardBreak") || t.eq_ignore_ascii_case("lineBreak")
        }) {
            joined.push('\n');
        } else {
            return None;
        }
    }
    saw_inline_leaf.then_some(joined)
}

fn json_field_priority(kl: &str) -> u8 {
    if matches!(
        kl,
        "title"
            | "document"
            | "blocks"
            | "paragraphs"
            | "bodyhtml"
            | "body_html"
            | "contenthtml"
            | "content_html"
            | "html"
            | "body"
            | "content"
            | "ops"
    ) {
        0
    } else if matches!(kl, "previewtext" | "preview_text" | "snippet") {
        2
    } else {
        1
    }
}

fn collect_json_note_lines(
    val: &Value,
    depth: u8,
    seen_lines: &mut HashSet<String>,
    lines: &mut Vec<String>,
) {
    match val {
        Value::Array(arr) => {
            if let Some(inline_joined) = try_join_inline_text_runs(arr) {
                push_unwrapped_text_fragment(&inline_joined, depth, seen_lines, lines);
                return;
            }
            for item in arr {
                collect_json_note_lines(item, depth, seen_lines, lines);
            }
        }
        Value::Object(map) => {
            // Process richer structured content fields before fallback preview fields so
            // deduplication keeps complete multi-line bodies over truncated previews.
            let mut entries: Vec<(u8, String, &Value)> = map
                .iter()
                .map(|(k, v)| {
                    let kl = k.to_ascii_lowercase();
                    (json_field_priority(&kl), kl, v)
                })
                .collect();
            entries.sort_by_key(|(prio, _, _)| *prio);
            for (_, kl, v) in entries {
                if is_json_metadata_key(&kl) {
                    continue;
                }
                if matches!(kl.as_str(), "previewtext" | "preview_text" | "snippet")
                    && !lines.is_empty()
                {
                    continue;
                }
                match v {
                    Value::String(s) if is_json_text_leaf_key(&kl) => {
                        push_unwrapped_text_fragment(s, depth, seen_lines, lines);
                    }
                    Value::Array(arr) => {
                        if let Some(inline_joined) = try_join_inline_text_runs(arr) {
                            push_unwrapped_text_fragment(&inline_joined, depth, seen_lines, lines);
                        } else {
                            for item in arr {
                                collect_json_note_lines(item, depth, seen_lines, lines);
                            }
                        }
                    }
                    Value::Object(_) => {
                        collect_json_note_lines(v, depth, seen_lines, lines);
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
}

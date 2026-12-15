use std::sync::OnceLock;

use aho_corasick::AhoCorasick;

pub(super) fn looks_like_html(s: &str) -> bool {
    let probe = &s[..s.floor_char_boundary(4096.min(s.len()))];
    if !probe.contains('<') || !probe.contains('>') {
        return false;
    }
    static HTML_TAG_AC: OnceLock<AhoCorasick> = OnceLock::new();
    let ac = HTML_TAG_AC.get_or_init(|| {
        AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build([
                "<p>",
                "<p ",
                "</p>",
                "<div>",
                "<div ",
                "</div>",
                "<br>",
                "<br/>",
                "<br />",
                "<span",
                "</span>",
                "<li>",
                "<li ",
                "</li>",
                "<tr>",
                "</tr>",
                "<td",
                "</td>",
                "<html",
                "<body",
                "<!doctype",
                "<strong>",
                "<b>",
                "<em>",
                "<h1",
                "<h2",
                "<h3",
            ])
            .expect("valid html tag AhoCorasick")
    });
    ac.is_match(probe.as_bytes())
}

pub(super) fn strip_html_to_lines(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let mut skip_until_close: Option<&'static str> = None;

    while i < bytes.len() {
        if let Some(close_tag) = skip_until_close {
            if bytes[i] == b'<'
                && raw[i..].len() >= close_tag.len()
                && raw[i..i + close_tag.len()].eq_ignore_ascii_case(close_tag)
            {
                i += close_tag.len();
                skip_until_close = None;
                continue;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'<'
            && let Some(rel_end) = raw[i..].find('>')
        {
            let tag_inner = raw[i + 1..i + rel_end].trim();
            let tag_lower = tag_inner
                .split(|c: char| c.is_ascii_whitespace() || c == '/')
                .find(|s| !s.is_empty())
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            let is_closing = tag_inner.starts_with('/');
            if !is_closing && tag_lower == "style" {
                skip_until_close = Some("</style>");
            } else if !is_closing && tag_lower == "script" {
                skip_until_close = Some("</script>");
            } else if matches!(
                tag_lower.as_str(),
                "br" | "p" | "div" | "li" | "tr" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6"
            ) {
                if !out.ends_with('\n') && !out.is_empty() {
                    out.push('\n');
                }
            } else if is_closing && matches!(tag_lower.as_str(), "td" | "th") {
                out.push('\t');
            }
            i += rel_end + 1;
            continue;
        }
        if bytes[i] == b'&'
            && let Some((decoded_char, consumed_len)) = decode_html_entity(&raw[i..])
        {
            out.push(decoded_char);
            i += consumed_len;
            continue;
        }
        if let Some(ch) = raw[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn decode_html_entity(s: &str) -> Option<(char, usize)> {
    let semi = s.get(..12).unwrap_or(s).find(';')?;
    let ent = &s[1..semi];
    let ch = match ent {
        "amp" => '&',
        "lt" => '<',
        "gt" => '>',
        "quot" => '"',
        "apos" => '\'',
        "nbsp" => ' ',
        _ if ent.starts_with("#x") || ent.starts_with("#X") => u32::from_str_radix(&ent[2..], 16)
            .ok()
            .and_then(char::from_u32)?,
        _ if ent.starts_with('#') => ent[1..].parse::<u32>().ok().and_then(char::from_u32)?,
        _ => return None,
    };
    Some((ch, semi + 1))
}

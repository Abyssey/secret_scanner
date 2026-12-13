//! Pure-Rust single-pass syntax & test-scope context classifier (zero C FFI, zero unsafe).
//!
//! Replaces 6.55 MB of C parse tables across JS/TS/TSX, Python, Rust, Go, and Bash/Zsh while
//! classifying comments, string literals (excluding template/f-string/bash expansions),
//! non-literal identifiers/type annotations, and unit-test scopes in O(log N) lookup time.

use crate::context_filter::AstContext;

const MAX_AST_SOURCE_BYTES: usize = 512 * 1024;

pub fn release_thread_local_parser() {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lang {
    JsTs,
    Python,
    Rust,
    Go,
    Bash,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LexKind {
    Comment,
    StringLiteral,
    BashAssignValue,
}

#[derive(Debug, Clone, Copy)]
struct LexSpan {
    start: u32,
    end: u32,
    kind: LexKind,
}

pub struct AstContextMap {
    spans: Vec<LexSpan>,
    test_ranges: Vec<(u32, u32)>,
    source_len: usize,
    is_bash: bool,
}

impl AstContextMap {
    pub fn supports_ext(ext: &str) -> bool {
        lang_for_ext(ext).is_some()
    }

    pub fn parse_if_supported(ext: &str, source: &str) -> Option<Self> {
        if source.len() > MAX_AST_SOURCE_BYTES {
            return None;
        }
        let lang = lang_for_ext(ext)?;
        let bytes = source.as_bytes();
        let mut spans = Vec::with_capacity((bytes.len() / 64).min(4096));
        let mut test_ranges = Vec::new();
        match lang {
            Lang::JsTs => lex_js_ts(bytes, &mut spans, &mut test_ranges),
            Lang::Python => lex_python(bytes, &mut spans, &mut test_ranges),
            Lang::Rust => lex_rust(bytes, &mut spans, &mut test_ranges),
            Lang::Go => lex_go(bytes, &mut spans, &mut test_ranges),
            Lang::Bash => lex_bash(bytes, &mut spans, &mut test_ranges),
        }
        normalize_spans(&mut spans);
        normalize_ranges(&mut test_ranges);
        Some(Self {
            spans,
            test_ranges,
            source_len: source.len(),
            is_bash: lang == Lang::Bash,
        })
    }

    pub fn classify_span(
        &self,
        _source: &str,
        start_byte: usize,
        end_byte: usize,
        include_test_files: bool,
    ) -> AstContext {
        if start_byte >= self.source_len {
            return AstContext::PlainText;
        }
        let s = start_byte as u32;
        let e = (end_byte.max(start_byte + 1).min(self.source_len)) as u32;

        let idx = self.spans.partition_point(|sp| sp.end <= s);
        let mut inside_literal = false;
        for sp in &self.spans[idx..] {
            if sp.start >= e {
                break;
            }
            if sp.kind == LexKind::Comment {
                return AstContext::Comment;
            }
            if sp.start <= s && e <= sp.end {
                match sp.kind {
                    LexKind::StringLiteral => inside_literal = true,
                    LexKind::BashAssignValue if self.is_bash => inside_literal = true,
                    LexKind::BashAssignValue | LexKind::Comment => {}
                }
            }
        }

        if !inside_literal {
            return AstContext::NonLiteralCode;
        }

        if !include_test_files && self.is_in_test_range(s, e) {
            AstContext::TestScope
        } else {
            AstContext::StringLiteralAssignment
        }
    }

    fn is_in_test_range(&self, start: u32, end: u32) -> bool {
        let idx = self.test_ranges.partition_point(|&(_, r_end)| r_end <= start);
        self.test_ranges
            .get(idx)
            .is_some_and(|&(r_start, r_end)| r_start < end && start < r_end)
    }
}

fn lang_for_ext(ext: &str) -> Option<Lang> {
    if ext.eq_ignore_ascii_case("js")
        || ext.eq_ignore_ascii_case("jsx")
        || ext.eq_ignore_ascii_case("mjs")
        || ext.eq_ignore_ascii_case("cjs")
        || ext.eq_ignore_ascii_case("ts")
        || ext.eq_ignore_ascii_case("mts")
        || ext.eq_ignore_ascii_case("cts")
        || ext.eq_ignore_ascii_case("tsx")
    {
        Some(Lang::JsTs)
    } else if ext.eq_ignore_ascii_case("py") || ext.eq_ignore_ascii_case("pyi") {
        Some(Lang::Python)
    } else if ext.eq_ignore_ascii_case("rs") {
        Some(Lang::Rust)
    } else if ext.eq_ignore_ascii_case("go") {
        Some(Lang::Go)
    } else if ext.eq_ignore_ascii_case("sh")
        || ext.eq_ignore_ascii_case("bash")
        || ext.eq_ignore_ascii_case("zsh")
    {
        Some(Lang::Bash)
    } else {
        None
    }
}

fn push_span(spans: &mut Vec<LexSpan>, start: usize, end: usize, kind: LexKind) {
    if start < end {
        spans.push(LexSpan {
            start: start as u32,
            end: end as u32,
            kind,
        });
    }
}

fn normalize_spans(spans: &mut [LexSpan]) {
    if spans.windows(2).any(|w| w[0].end > w[1].start) {
        spans.sort_by_key(|s| (s.start, s.end));
    }
}

fn normalize_ranges(ranges: &mut Vec<(u32, u32)>) {
    if ranges.is_empty() {
        return;
    }
    ranges.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
    for &(s, e) in ranges.iter() {
        if s >= e {
            continue;
        }
        if let Some(last) = merged.last_mut()
            && s <= last.1
        {
            last.1 = last.1.max(e);
        } else {
            merged.push((s, e));
        }
    }
    *ranges = merged;
}

#[inline]
fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn scan_line_comment(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    while i < bytes.len() && bytes[i] != b'\n' {
        i += 1;
    }
    i
}

fn scan_c_block_comment(bytes: &[u8], start: usize, nested: bool) -> usize {
    let mut i = start + 2;
    let mut depth = 1usize;
    while i < bytes.len() {
        if nested && i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            depth += 1;
            i += 2;
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
            i += 2;
            depth -= 1;
            if depth == 0 {
                return i;
            }
            continue;
        }
        i += 1;
    }
    bytes.len()
}

fn scan_escaped_quote(bytes: &[u8], start_after_quote: usize, quote: u8) -> usize {
    let mut i = start_after_quote;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if b == quote {
            return i + 1;
        }
        i += 1;
    }
    bytes.len()
}

fn skip_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn lex_js_ts(bytes: &[u8], spans: &mut Vec<LexSpan>, test_ranges: &mut Vec<(u32, u32)>) {
    let len = bytes.len();
    let mut i = 0usize;
    let mut brace_depth = 0usize;
    let mut tpl_brace_depths: Vec<usize> = Vec::new();
    // Each entry: (start_byte, depth_kind, target_depth) where is_paren_scoped marks `describe(...)`
    // ending when paren_depth drops back, and brace-scoped marks `function test_...() { ... }`.
    let mut pending_test_fn = false;
    let mut paren_depth = 0usize;
    let mut active_brace_tests: Vec<(usize, u32)> = Vec::new();
    let mut active_paren_tests: Vec<(usize, u32)> = Vec::new();
    let mut can_start_regex = true;
    let mut prev_non_ws: Option<u8> = None;

    while i < len {
        let b = bytes[i];
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            let end = scan_line_comment(bytes, i + 2);
            push_span(spans, i, end, LexKind::Comment);
            i = end;
            continue;
        }
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            let end = scan_c_block_comment(bytes, i, false);
            push_span(spans, i, end, LexKind::Comment);
            i = end;
            continue;
        }
        if b == b'/' && can_start_regex {
            let end = scan_js_regex(bytes, i + 1);
            if let Some(regex_end) = end {
                can_start_regex = false;
                prev_non_ws = Some(b'/');
                i = regex_end;
                continue;
            }
        }
        if b == b'"' || b == b'\'' {
            let close = scan_escaped_quote(bytes, i + 1, b);
            let lit_end = if close > i + 1 && bytes[close - 1] == b {
                close - 1
            } else {
                close
            };
            push_span(spans, i + 1, lit_end, LexKind::StringLiteral);
            can_start_regex = false;
            prev_non_ws = Some(b);
            i = close;
            continue;
        }
        if b == b'`' {
            can_start_regex = false;
            prev_non_ws = Some(b'`');
            i = scan_js_template_segment(
                bytes,
                i + 1,
                spans,
                brace_depth,
                &mut tpl_brace_depths,
            );
            continue;
        }
        if b == b'{' {
            brace_depth += 1;
            if pending_test_fn {
                pending_test_fn = false;
                // Anchor test start around the opening `{` if recorded via `function test_...`
                if let Some(last) = active_brace_tests.last_mut()
                    && last.0 == usize::MAX
                {
                    last.0 = brace_depth;
                }
            }
            can_start_regex = true;
            prev_non_ws = Some(b);
            i += 1;
            continue;
        }
        if b == b'}' {
            if let Some(&tpl_depth) = tpl_brace_depths.last()
                && tpl_depth + 1 == brace_depth
            {
                tpl_brace_depths.pop();
                brace_depth -= 1;
                prev_non_ws = Some(b);
                can_start_regex = false;
                i = scan_js_template_segment(
                    bytes,
                    i + 1,
                    spans,
                    brace_depth,
                    &mut tpl_brace_depths,
                );
                continue;
            }
            while let Some(&(d, start)) = active_brace_tests.last() {
                if d == brace_depth {
                    active_brace_tests.pop();
                    test_ranges.push((start, (i + 1) as u32));
                } else {
                    break;
                }
            }
            brace_depth = brace_depth.saturating_sub(1);
            can_start_regex = true;
            prev_non_ws = Some(b);
            i += 1;
            continue;
        }
        if b == b'(' {
            paren_depth += 1;
            can_start_regex = true;
            prev_non_ws = Some(b);
            i += 1;
            continue;
        }
        if b == b')' {
            while let Some(&(d, start)) = active_paren_tests.last() {
                if d == paren_depth {
                    active_paren_tests.pop();
                    test_ranges.push((start, (i + 1) as u32));
                } else {
                    break;
                }
            }
            paren_depth = paren_depth.saturating_sub(1);
            can_start_regex = false;
            prev_non_ws = Some(b);
            i += 1;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' || b == b'$' {
            let ident_start = i;
            let mut j = i + 1;
            while j < len && (is_ident_byte(bytes[j]) || bytes[j] == b'$') {
                j += 1;
            }
            let ident = &bytes[ident_start..j];
            let after_ws = skip_ws(bytes, j);

            if ident == b"function" {
                let name_start = after_ws;
                if name_start < len && (bytes[name_start].is_ascii_alphabetic() || bytes[name_start] == b'_') {
                    let mut nj = name_start + 1;
                    while nj < len && is_ident_byte(bytes[nj]) {
                        nj += 1;
                    }
                    let fname = &bytes[name_start..nj];
                    if fname.starts_with(b"test_")
                        || fname.starts_with(b"Test")
                        || fname.starts_with(b"Benchmark")
                        || fname.starts_with(b"Fuzz")
                    {
                        pending_test_fn = true;
                        active_brace_tests.push((usize::MAX, ident_start as u32));
                    }
                }
                can_start_regex = false;
            } else if prev_non_ws != Some(b'.')
                && after_ws < len
                && bytes[after_ws] == b'('
                && matches!(
                    ident,
                    b"describe" | b"it" | b"test" | b"beforeEach"
                )
            {
                active_paren_tests.push((paren_depth + 1, ident_start as u32));
                can_start_regex = false;
            } else {
                can_start_regex = matches!(
                    ident,
                    b"return"
                        | b"throw"
                        | b"case"
                        | b"typeof"
                        | b"await"
                        | b"yield"
                        | b"delete"
                        | b"void"
                        | b"in"
                        | b"of"
                        | b"else"
                );
            }
            prev_non_ws = Some(bytes[j - 1]);
            i = j;
            continue;
        }
        if !b.is_ascii_whitespace() {
            if b == b';' && pending_test_fn {
                pending_test_fn = false;
                if active_brace_tests.last().is_some_and(|&(d, _)| d == usize::MAX) {
                    active_brace_tests.pop();
                }
            }
            can_start_regex = matches!(
                b,
                b'=' | b'(' | b'[' | b'{' | b',' | b';' | b':' | b'?' | b'!' | b'~' | b'+' | b'-'
                    | b'*' | b'%' | b'<' | b'>' | b'&' | b'|' | b'^'
            );
            prev_non_ws = Some(b);
        }
        i += 1;
    }
}

fn scan_js_regex(bytes: &[u8], start_after_slash: usize) -> Option<usize> {
    let mut i = start_after_slash;
    let mut in_class = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\n' || b == b'\r' {
            return None;
        }
        if b == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if b == b'[' {
            in_class = true;
        } else if b == b']' {
            in_class = false;
        } else if b == b'/' && !in_class {
            let mut end = i + 1;
            while end < bytes.len() && bytes[end].is_ascii_alphabetic() {
                end += 1;
            }
            return Some(end);
        }
        i += 1;
    }
    None
}

fn scan_js_template_segment(
    bytes: &[u8],
    seg_start: usize,
    spans: &mut Vec<LexSpan>,
    brace_depth: usize,
    tpl_brace_depths: &mut Vec<usize>,
) -> usize {
    let mut i = seg_start;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if b == b'`' {
            push_span(spans, seg_start, i, LexKind::StringLiteral);
            return i + 1;
        }
        if b == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            push_span(spans, seg_start, i, LexKind::StringLiteral);
            tpl_brace_depths.push(brace_depth);
            // Leave outer loop immediately after `${`: the main loop increments `brace_depth` when `{` is seen,
            // so emit `{` logic cleanly by positioning at `i + 1`!
            return i + 1;
        }
        i += 1;
    }
    push_span(spans, seg_start, bytes.len(), LexKind::StringLiteral);
    bytes.len()
}

fn lex_rust(bytes: &[u8], spans: &mut Vec<LexSpan>, test_ranges: &mut Vec<(u32, u32)>) {
    let len = bytes.len();
    let mut i = 0usize;
    let mut brace_depth = 0usize;
    let mut pending_test_attr = false;
    let mut pending_test_start: Option<u32> = None;
    let mut pending_item_depth = false;
    let mut active_test_braces: Vec<(usize, u32)> = Vec::new();

    while i < len {
        let b = bytes[i];
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            let end = scan_line_comment(bytes, i + 2);
            push_span(spans, i, end, LexKind::Comment);
            i = end;
            continue;
        }
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            let end = scan_c_block_comment(bytes, i, true);
            push_span(spans, i, end, LexKind::Comment);
            i = end;
            continue;
        }

        // Rust raw string: r"...", r#"..."#, br#"..."#, cr#"..."#
        if (b == b'r' || ((b == b'b' || b == b'c') && i + 1 < len && bytes[i + 1] == b'r'))
            && (i == 0 || !is_ident_byte(bytes[i - 1]))
            && let Some((lit_start, lit_end, close_end)) = try_scan_rust_raw_string(bytes, i)
        {
            push_span(spans, lit_start, lit_end, LexKind::StringLiteral);
            i = close_end;
            continue;
        }

        // Normal or byte/C string literal `"..."`, `b"..."`, `c"..."`
        if b == b'"'
            || ((b == b'b' || b == b'c')
                && i + 1 < len
                && bytes[i + 1] == b'"'
                && (i == 0 || !is_ident_byte(bytes[i - 1])))
        {
            let q_pos = if b == b'"' { i } else { i + 1 };
            let close = scan_escaped_quote(bytes, q_pos + 1, b'"');
            let lit_end = if close > q_pos + 1 && bytes[close - 1] == b'"' {
                close - 1
            } else {
                close
            };
            push_span(spans, q_pos + 1, lit_end, LexKind::StringLiteral);
            i = close;
            continue;
        }

        // Byte char literal b'x' or char literal vs lifetime `'a`
        if b == b'b' && i + 1 < len && bytes[i + 1] == b'\'' && (i == 0 || !is_ident_byte(bytes[i - 1])) {
            i = scan_rust_char_or_lifetime(bytes, i + 1);
            continue;
        }
        if b == b'\'' {
            i = scan_rust_char_or_lifetime(bytes, i);
            continue;
        }

        // Outer attributes like #[test], #[tokio::test], #[cfg(test)]
        if b == b'#' && i + 1 < len {
            let after_ws = skip_ws(bytes, i + 1);
            if after_ws < len && bytes[after_ws] == b'[' {
                let attr_end = scan_rust_attr(bytes, after_ws);
                if contains_ascii_substr(&bytes[after_ws..attr_end], b"test") {
                    pending_test_attr = true;
                    pending_test_start.get_or_insert(i as u32);
                }
                i = attr_end;
                continue;
            }
        }

        if b == b'{' {
            brace_depth += 1;
            if pending_item_depth {
                pending_item_depth = false;
                if let Some(start) = pending_test_start.take() {
                    active_test_braces.push((brace_depth, start));
                }
                pending_test_attr = false;
            }
            i += 1;
            continue;
        }
        if b == b'}' {
            while let Some(&(d, start)) = active_test_braces.last() {
                if d == brace_depth {
                    active_test_braces.pop();
                    test_ranges.push((start, (i + 1) as u32));
                } else {
                    break;
                }
            }
            brace_depth = brace_depth.saturating_sub(1);
            i += 1;
            continue;
        }
        if b == b';' {
            pending_test_attr = false;
            pending_test_start = None;
            pending_item_depth = false;
            i += 1;
            continue;
        }

        if b.is_ascii_alphabetic() || b == b'_' {
            let ident_start = i;
            let mut j = i + 1;
            while j < len && is_ident_byte(bytes[j]) {
                j += 1;
            }
            let ident = &bytes[ident_start..j];
            match ident {
                b"fn" => {
                    let name_pos = skip_ws(bytes, j);
                    let mut is_test_name = false;
                    if name_pos < len && (bytes[name_pos].is_ascii_alphabetic() || bytes[name_pos] == b'_') {
                        let mut nj = name_pos + 1;
                        while nj < len && is_ident_byte(bytes[nj]) {
                            nj += 1;
                        }
                        if bytes[name_pos..nj].starts_with(b"test_") {
                            is_test_name = true;
                        }
                    }
                    if pending_test_attr || is_test_name {
                        pending_item_depth = true;
                        pending_test_start.get_or_insert(ident_start as u32);
                    }
                }
                b"mod" => {
                    if pending_test_attr {
                        pending_item_depth = true;
                        pending_test_start.get_or_insert(ident_start as u32);
                    }
                }
                b"struct" | b"enum" | b"impl" | b"trait" | b"use" | b"type" | b"static" | b"let" => {
                    pending_test_attr = false;
                    pending_test_start = None;
                    pending_item_depth = false;
                }
                _ => {}
            }
            i = j;
            continue;
        }

        i += 1;
    }
}

fn try_scan_rust_raw_string(bytes: &[u8], start: usize) -> Option<(usize, usize, usize)> {
    let mut pos = start;
    if bytes[pos] == b'b' || bytes[pos] == b'c' {
        pos += 1;
    }
    if bytes.get(pos) != Some(&b'r') {
        return None;
    }
    pos += 1;
    let mut hashes = 0usize;
    while bytes.get(pos) == Some(&b'#') {
        hashes += 1;
        pos += 1;
    }
    if bytes.get(pos) != Some(&b'"') {
        return None;
    }
    let lit_start = pos + 1;
    let mut i = lit_start;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            let mut matched = 0usize;
            while matched < hashes && bytes.get(i + 1 + matched) == Some(&b'#') {
                matched += 1;
            }
            if matched == hashes {
                return Some((lit_start, i, i + 1 + hashes));
            }
        }
        i += 1;
    }
    Some((lit_start, bytes.len(), bytes.len()))
}

fn scan_rust_char_or_lifetime(bytes: &[u8], quote_pos: usize) -> usize {
    let after = quote_pos + 1;
    if after >= bytes.len() {
        return bytes.len();
    }
    if bytes[after] == b'\\' {
        return scan_escaped_quote(bytes, after, b'\'');
    }
    // Single ASCII byte char literal `'a'`
    if after + 1 < bytes.len() && bytes[after + 1] == b'\'' {
        return after + 2;
    }
    // Multi-byte UTF-8 single scalar char literal `'한'`
    if !bytes[after].is_ascii()
        && let Some(ch) = std::str::from_utf8(&bytes[after..bytes.len().min(after + 4)])
            .ok()
            .and_then(|s| s.chars().next())
    {
        let next = after + ch.len_utf8();
        if bytes.get(next) == Some(&b'\'') {
            return next + 1;
        }
    }
    // Rust lifetime ('a, 'static, '_): only consume the `'`.
    after
}

fn scan_rust_attr(bytes: &[u8], bracket_start: usize) -> usize {
    let mut i = bracket_start + 1;
    let mut depth = 1usize;
    while i < bytes.len() && depth > 0 {
        match bytes[i] {
            b'"' => {
                i = scan_escaped_quote(bytes, i + 1, b'"');
                continue;
            }
            b'[' => depth += 1,
            b']' => depth -= 1,
            _ => {}
        }
        i += 1;
    }
    i
}

fn lex_go(bytes: &[u8], spans: &mut Vec<LexSpan>, test_ranges: &mut Vec<(u32, u32)>) {
    let len = bytes.len();
    let mut i = 0usize;
    let mut brace_depth = 0usize;
    let mut pending_test_start: Option<u32> = None;
    let mut paren_depth = 0usize;
    let mut active_tests: Vec<(usize, u32)> = Vec::new();

    while i < len {
        let b = bytes[i];
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            let end = scan_line_comment(bytes, i + 2);
            push_span(spans, i, end, LexKind::Comment);
            i = end;
            continue;
        }
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            let end = scan_c_block_comment(bytes, i, false);
            push_span(spans, i, end, LexKind::Comment);
            i = end;
            continue;
        }
        if b == b'"' {
            let close = scan_escaped_quote(bytes, i + 1, b'"');
            let lit_end = if close > i + 1 && bytes[close - 1] == b'"' {
                close - 1
            } else {
                close
            };
            push_span(spans, i + 1, lit_end, LexKind::StringLiteral);
            i = close;
            continue;
        }
        if b == b'\'' {
            i = scan_escaped_quote(bytes, i + 1, b'\'');
            continue;
        }
        if b == b'`' {
            let mut end = i + 1;
            while end < len && bytes[end] != b'`' {
                end += 1;
            }
            push_span(spans, i + 1, end, LexKind::StringLiteral);
            i = (end + 1).min(len);
            continue;
        }
        if b == b'(' {
            paren_depth += 1;
            i += 1;
            continue;
        }
        if b == b')' {
            paren_depth = paren_depth.saturating_sub(1);
            i += 1;
            continue;
        }
        if b == b'{' {
            brace_depth += 1;
            if paren_depth == 0
                && let Some(start) = pending_test_start.take()
            {
                active_tests.push((brace_depth, start));
            }
            i += 1;
            continue;
        }
        if b == b'}' {
            while let Some(&(d, start)) = active_tests.last() {
                if d == brace_depth {
                    active_tests.pop();
                    test_ranges.push((start, (i + 1) as u32));
                } else {
                    break;
                }
            }
            brace_depth = brace_depth.saturating_sub(1);
            i += 1;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let ident_start = i;
            let mut j = i + 1;
            while j < len && is_ident_byte(bytes[j]) {
                j += 1;
            }
            if brace_depth == 0 && &bytes[ident_start..j] == b"func" {
                let name_pos = skip_ws(bytes, j);
                if name_pos < len && (bytes[name_pos].is_ascii_alphabetic() || bytes[name_pos] == b'_') {
                    let mut nj = name_pos + 1;
                    while nj < len && is_ident_byte(bytes[nj]) {
                        nj += 1;
                    }
                    let name = &bytes[name_pos..nj];
                    if name.starts_with(b"Test")
                        || name.starts_with(b"Benchmark")
                        || name.starts_with(b"Fuzz")
                        || name.starts_with(b"test_")
                    {
                        pending_test_start = Some(ident_start as u32);
                    }
                }
            }
            i = j;
            continue;
        }
        i += 1;
    }
}

fn lex_python(bytes: &[u8], spans: &mut Vec<LexSpan>, test_ranges: &mut Vec<(u32, u32)>) {
    let len = bytes.len();
    let mut i = 0usize;
    let mut at_line_start = true;
    let mut line_indent = 0usize;
    let mut line_start_offset = 0usize;
    let mut paren_depth = 0usize;
    let mut active_test: Option<(usize, u32)> = None;
    let mut last_non_blank_line_end = 0usize;

    while i < len {
        let b = bytes[i];
        if at_line_start {
            if b == b' ' {
                line_indent += 1;
                i += 1;
                continue;
            }
            if b == b'\t' {
                line_indent += 4;
                i += 1;
                continue;
            }
            if b == b'\r' {
                i += 1;
                continue;
            }
            if b == b'\n' {
                i += 1;
                line_start_offset = i;
                line_indent = 0;
                continue;
            }
            at_line_start = false;
            if b != b'#'
                && paren_depth == 0
                && let Some((test_indent, test_start)) = active_test
                && line_indent <= test_indent
            {
                test_ranges.push((test_start, last_non_blank_line_end as u32));
                active_test = None;
            }
        }

        if b == b'\n' {
            last_non_blank_line_end = i;
            i += 1;
            at_line_start = true;
            line_indent = 0;
            line_start_offset = i;
            continue;
        }
        if b == b'#' {
            let end = scan_line_comment(bytes, i + 1);
            push_span(spans, i, end, LexKind::Comment);
            i = end;
            continue;
        }

        // Python prefixed strings: f/r/b/u combinations before ' or "
        if let Some((q_pos, is_fstring, is_raw)) = try_python_string_prefix(bytes, i) {
            let quote = bytes[q_pos];
            let is_triple = q_pos + 2 < len && bytes[q_pos + 1] == quote && bytes[q_pos + 2] == quote;
            i = scan_python_string(bytes, q_pos, quote, is_triple, is_fstring, is_raw, spans);
            last_non_blank_line_end = i;
            continue;
        }

        if matches!(b, b'(' | b'[' | b'{') {
            paren_depth += 1;
            i += 1;
            continue;
        }
        if matches!(b, b')' | b']' | b'}') {
            paren_depth = paren_depth.saturating_sub(1);
            i += 1;
            continue;
        }

        if b.is_ascii_alphabetic() || b == b'_' {
            let ident_start = i;
            let mut j = i + 1;
            while j < len && is_ident_byte(bytes[j]) {
                j += 1;
            }
            let ident = &bytes[ident_start..j];
            if paren_depth == 0 && active_test.is_none() && (ident == b"def" || ident == b"async") {
                let mut fn_kw_end = j;
                let mut matched_def = ident == b"def";
                if ident == b"async" {
                    let after_async = skip_horizontal_ws(bytes, j);
                    if bytes.get(after_async..after_async + 3) == Some(b"def")
                        && bytes.get(after_async + 3).is_some_and(|c| c.is_ascii_whitespace())
                    {
                        matched_def = true;
                        fn_kw_end = after_async + 3;
                    }
                }
                if matched_def {
                    let name_pos = skip_horizontal_ws(bytes, fn_kw_end);
                    if name_pos < len && (bytes[name_pos].is_ascii_alphabetic() || bytes[name_pos] == b'_') {
                        let mut nj = name_pos + 1;
                        while nj < len && is_ident_byte(bytes[nj]) {
                            nj += 1;
                        }
                        if bytes[name_pos..nj].starts_with(b"test_") {
                            active_test = Some((line_indent, line_start_offset as u32));
                        }
                    }
                }
            }
            last_non_blank_line_end = j;
            i = j;
            continue;
        }

        if !b.is_ascii_whitespace() {
            last_non_blank_line_end = i + 1;
        }
        i += 1;
    }

    if let Some((_, test_start)) = active_test {
        test_ranges.push((test_start, len as u32));
    }
}

fn skip_horizontal_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
        i += 1;
    }
    i
}

fn try_python_string_prefix(bytes: &[u8], pos: usize) -> Option<(usize, bool, bool)> {
    let b = bytes[pos];
    if b == b'"' || b == b'\'' {
        return Some((pos, false, false));
    }
    if pos > 0 && is_ident_byte(bytes[pos - 1]) {
        return None;
    }
    let mut is_f = false;
    let mut is_r = false;
    let mut k = pos;
    while k < bytes.len() && k < pos + 2 {
        match bytes[k].to_ascii_lowercase() {
            b'f' => is_f = true,
            b'r' => is_r = true,
            b'b' | b'u' => {}
            b'"' | b'\'' => return Some((k, is_f, is_r)),
            _ => return None,
        }
        k += 1;
    }
    if k < bytes.len() && (bytes[k] == b'"' || bytes[k] == b'\'') {
        Some((k, is_f, is_r))
    } else {
        None
    }
}

fn scan_python_string(
    bytes: &[u8],
    quote_pos: usize,
    quote: u8,
    is_triple: bool,
    is_fstring: bool,
    is_raw: bool,
    spans: &mut Vec<LexSpan>,
) -> usize {
    let delim_len = if is_triple { 3 } else { 1 };
    let mut seg_start = quote_pos + delim_len;
    let mut i = seg_start;

    while i < bytes.len() {
        let b = bytes[i];
        if !is_triple && b == b'\n' {
            push_span(spans, seg_start, i, LexKind::StringLiteral);
            return i;
        }
        if b == b'\\' {
            if !is_triple && is_raw && i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                i += 1;
            } else {
                i = (i + 2).min(bytes.len());
            }
            continue;
        }
        if b == quote {
            if !is_triple {
                push_span(spans, seg_start, i, LexKind::StringLiteral);
                return i + 1;
            }
            if i + 2 < bytes.len() && bytes[i + 1] == quote && bytes[i + 2] == quote {
                push_span(spans, seg_start, i, LexKind::StringLiteral);
                return i + 3;
            }
        }
        if is_fstring && b == b'{' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                i += 2;
                continue;
            }
            push_span(spans, seg_start, i, LexKind::StringLiteral);
            i = scan_python_fstring_expr(bytes, i + 1, is_triple);
            seg_start = i;
            continue;
        }
        i += 1;
    }
    push_span(spans, seg_start, bytes.len(), LexKind::StringLiteral);
    bytes.len()
}

fn scan_python_fstring_expr(bytes: &[u8], start_after_brace: usize, multiline: bool) -> usize {
    let mut i = start_after_brace;
    let mut depth = 1usize;
    while i < bytes.len() && depth > 0 {
        let b = bytes[i];
        if !multiline && b == b'\n' {
            return i;
        }
        match b {
            b'\'' | b'"' => {
                i = scan_escaped_quote(bytes, i + 1, b);
                continue;
            }
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return i + 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    bytes.len()
}

fn lex_bash(bytes: &[u8], spans: &mut Vec<LexSpan>, test_ranges: &mut Vec<(u32, u32)>) {
    let len = bytes.len();
    let mut i = 0usize;
    let mut brace_depth = 0usize;
    let mut pending_test_start: Option<u32> = None;
    let mut active_tests: Vec<(usize, u32)> = Vec::new();
    let mut at_cmd_boundary = true;

    while i < len {
        let b = bytes[i];
        if b == b'\\' && i + 1 < len {
            at_cmd_boundary = false;
            i += 2;
            continue;
        }
        if b == b'\n' || b == b';' || b == b'&' || b == b'|' {
            at_cmd_boundary = true;
            i += 1;
            continue;
        }
        if matches!(b, b' ' | b'\t' | b'\r') {
            i += 1;
            continue;
        }
        if b == b'#'
            && (i == 0
                || matches!(
                    bytes[i - 1],
                    b' ' | b'\t' | b'\n' | b'\r' | b';' | b'&' | b'|' | b'(' | b')' | b'{'
                ))
        {
            let end = scan_line_comment(bytes, i + 1);
            push_span(spans, i, end, LexKind::Comment);
            i = end;
            at_cmd_boundary = true;
            continue;
        }
        if b == b'\'' {
            let mut end = i + 1;
            while end < len && bytes[end] != b'\'' {
                end += 1;
            }
            push_span(spans, i + 1, end, LexKind::StringLiteral);
            at_cmd_boundary = false;
            i = (end + 1).min(len);
            continue;
        }
        if b == b'"' {
            i = scan_bash_double_quoted(bytes, i + 1, spans);
            at_cmd_boundary = false;
            continue;
        }
        if b == b'`' {
            let mut end = i + 1;
            while end < len && bytes[end] != b'`' {
                if bytes[end] == b'\\' && end + 1 < len {
                    end += 2;
                    continue;
                }
                end += 1;
            }
            at_cmd_boundary = false;
            i = (end + 1).min(len);
            continue;
        }
        if b == b'$' {
            i = consume_bash_expansion(bytes, i);
            at_cmd_boundary = false;
            continue;
        }
        if b == b'{' {
            brace_depth += 1;
            if let Some(start) = pending_test_start.take() {
                active_tests.push((brace_depth, start));
            }
            at_cmd_boundary = true;
            i += 1;
            continue;
        }
        if b == b'}' {
            while let Some(&(d, start)) = active_tests.last() {
                if d == brace_depth {
                    active_tests.pop();
                    test_ranges.push((start, (i + 1) as u32));
                } else {
                    break;
                }
            }
            brace_depth = brace_depth.saturating_sub(1);
            at_cmd_boundary = true;
            i += 1;
            continue;
        }
        if b == b'(' {
            at_cmd_boundary = true;
            i += 1;
            continue;
        }

        if at_cmd_boundary && (b.is_ascii_alphabetic() || b == b'_') {
            let ident_start = i;
            let mut j = i + 1;
            while j < len && is_ident_byte(bytes[j]) {
                j += 1;
            }
            let ident = &bytes[ident_start..j];
            if j < len && bytes[j] == b'=' {
                at_cmd_boundary = false;
                i = scan_bash_assign_rhs(bytes, j + 1, spans);
                continue;
            }
            if matches!(
                ident,
                b"export" | b"local" | b"readonly" | b"declare" | b"typeset"
            ) {
                at_cmd_boundary = true;
                i = j;
                continue;
            }
            if ident == b"function" {
                let name_pos = skip_horizontal_ws(bytes, j);
                if name_pos < len && (bytes[name_pos].is_ascii_alphabetic() || bytes[name_pos] == b'_') {
                    let mut nj = name_pos + 1;
                    while nj < len && is_ident_byte(bytes[nj]) {
                        nj += 1;
                    }
                    if bytes[name_pos..nj].starts_with(b"test_") {
                        pending_test_start = Some(ident_start as u32);
                    }
                }
                i = j;
                continue;
            }
            if ident.starts_with(b"test_") {
                let after = skip_horizontal_ws(bytes, j);
                if bytes.get(after) == Some(&b'(') {
                    pending_test_start = Some(ident_start as u32);
                }
            }
            at_cmd_boundary = false;
            i = j;
            continue;
        }

        at_cmd_boundary = false;
        i += 1;
    }
}

fn scan_bash_double_quoted(bytes: &[u8], start_after_quote: usize, spans: &mut Vec<LexSpan>) -> usize {
    let mut seg_start = start_after_quote;
    let mut i = start_after_quote;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if b == b'"' {
            push_span(spans, seg_start, i, LexKind::StringLiteral);
            return i + 1;
        }
        if b == b'$' {
            push_span(spans, seg_start, i, LexKind::StringLiteral);
            i = consume_bash_expansion(bytes, i);
            seg_start = i;
            continue;
        }
        if b == b'`' {
            push_span(spans, seg_start, i, LexKind::StringLiteral);
            let mut end = i + 1;
            while end < bytes.len() && bytes[end] != b'`' {
                if bytes[end] == b'\\' && end + 1 < bytes.len() {
                    end += 2;
                    continue;
                }
                end += 1;
            }
            i = (end + 1).min(bytes.len());
            seg_start = i;
            continue;
        }
        i += 1;
    }
    push_span(spans, seg_start, bytes.len(), LexKind::StringLiteral);
    bytes.len()
}

fn scan_bash_assign_rhs(bytes: &[u8], rhs_start: usize, spans: &mut Vec<LexSpan>) -> usize {
    let len = bytes.len();
    let mut i = rhs_start;
    let mut unquoted_seg_start = rhs_start;
    let mut in_expansion = false;

    while i < len {
        let b = bytes[i];
        if b.is_ascii_whitespace() || matches!(b, b';' | b'&' | b'|' | b'(' | b')') {
            if !in_expansion {
                push_span(spans, unquoted_seg_start, i, LexKind::BashAssignValue);
            }
            return i;
        }
        if b == b'\\' && i + 1 < len {
            i += 2;
            continue;
        }
        if b == b'\'' {
            if !in_expansion {
                push_span(spans, unquoted_seg_start, i, LexKind::BashAssignValue);
            }
            let mut end = i + 1;
            while end < len && bytes[end] != b'\'' {
                end += 1;
            }
            push_span(spans, i + 1, end, LexKind::StringLiteral);
            i = (end + 1).min(len);
            unquoted_seg_start = i;
            in_expansion = false;
            continue;
        }
        if b == b'"' {
            if !in_expansion {
                push_span(spans, unquoted_seg_start, i, LexKind::BashAssignValue);
            }
            i = scan_bash_double_quoted(bytes, i + 1, spans);
            unquoted_seg_start = i;
            in_expansion = false;
            continue;
        }
        if b == b'$' {
            if !in_expansion {
                push_span(spans, unquoted_seg_start, i, LexKind::BashAssignValue);
            }
            i = consume_bash_expansion(bytes, i);
            unquoted_seg_start = i;
            in_expansion = false;
            continue;
        }
        if b == b'`' {
            if !in_expansion {
                push_span(spans, unquoted_seg_start, i, LexKind::BashAssignValue);
            }
            let mut end = i + 1;
            while end < len && bytes[end] != b'`' {
                if bytes[end] == b'\\' && end + 1 < len {
                    end += 2;
                    continue;
                }
                end += 1;
            }
            i = (end + 1).min(len);
            unquoted_seg_start = i;
            in_expansion = false;
            continue;
        }
        in_expansion = false;
        i += 1;
    }
    push_span(spans, unquoted_seg_start, len, LexKind::BashAssignValue);
    len
}

fn consume_bash_expansion(bytes: &[u8], dollar_pos: usize) -> usize {
    let len = bytes.len();
    if dollar_pos + 1 >= len {
        return len;
    }
    let next = bytes[dollar_pos + 1];
    if next == b'{' {
        let mut i = dollar_pos + 2;
        let mut depth = 1usize;
        while i < len && depth > 0 {
            match bytes[i] {
                b'\\' if i + 1 < len => {
                    i += 2;
                    continue;
                }
                b'{' => depth += 1,
                b'}' => depth -= 1,
                b'"' => {
                    i = scan_escaped_quote(bytes, i + 1, b'"');
                    continue;
                }
                b'\'' => {
                    i += 1;
                    while i < len && bytes[i] != b'\'' {
                        i += 1;
                    }
                    i = (i + 1).min(len);
                    continue;
                }
                _ => {}
            }
            i += 1;
        }
        return i;
    }
    if next == b'(' {
        let mut i = dollar_pos + 2;
        let mut depth = 1usize;
        while i < len && depth > 0 {
            match bytes[i] {
                b'\\' if i + 1 < len => {
                    i += 2;
                    continue;
                }
                b'(' => depth += 1,
                b')' => depth -= 1,
                b'"' => {
                    i = scan_escaped_quote(bytes, i + 1, b'"');
                    continue;
                }
                b'\'' => {
                    i += 1;
                    while i < len && bytes[i] != b'\'' {
                        i += 1;
                    }
                    i = (i + 1).min(len);
                    continue;
                }
                _ => {}
            }
            i += 1;
        }
        return i;
    }
    if next.is_ascii_alphanumeric() || next == b'_' {
        let mut i = dollar_pos + 2;
        while i < len && is_ident_byte(bytes[i]) {
            i += 1;
        }
        return i;
    }
    dollar_pos + 2
}

fn contains_ascii_substr(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_comments_non_literals_and_string_assignments_across_languages() {
        let ts = r#"
// const API_KEY = "CommentSecret12345!";
type Props = { password: MyPasswordType };
const realKey = "RealSecretValue#2026";
const envPass = process.env.DB_PASSWORD;
"#;
        let map = AstContextMap::parse_if_supported("ts", ts).unwrap();
        let c_start = ts.find("CommentSecret12345!").unwrap();
        assert_eq!(
            map.classify_span(ts, c_start, c_start + 19, true),
            AstContext::Comment
        );
        let t_start = ts.find("MyPasswordType").unwrap();
        assert_eq!(
            map.classify_span(ts, t_start, t_start + 14, true),
            AstContext::NonLiteralCode
        );
        let r_start = ts.find("RealSecretValue#2026").unwrap();
        assert_eq!(
            map.classify_span(ts, r_start, r_start + 20, true),
            AstContext::StringLiteralAssignment
        );
        let p_start = ts.find("process.env").unwrap();
        assert_eq!(
            map.classify_span(ts, p_start, p_start + 20, true),
            AstContext::NonLiteralCode
        );

        let py = "def login():\n    # pwd = \"SkipComment99!\"\n    pwd = \"RealPySecret!2026\"\n";
        let py_map = AstContextMap::parse_if_supported("py", py).unwrap();
        let py_c = py.find("SkipComment99!").unwrap();
        let py_r = py.find("RealPySecret!2026").unwrap();
        assert_eq!(py_map.classify_span(py, py_c, py_c + 14, true), AstContext::Comment);
        assert_eq!(
            py_map.classify_span(py, py_r, py_r + 17, true),
            AstContext::StringLiteralAssignment
        );

        let bash = "DB_PASS=UnquotedBash#2026\nQUOTED_VAR=\"$ENV_VAR\"\nAPI_TOKEN=$ENV_VAR\n";
        let sh_map = AstContextMap::parse_if_supported("sh", bash).unwrap();
        let sh_r = bash.find("UnquotedBash#2026").unwrap();
        let sh_q = bash.find("\"$ENV_VAR\"").unwrap() + 1;
        let sh_e = bash.rfind("$ENV_VAR").unwrap();
        assert_eq!(
            sh_map.classify_span(bash, sh_r, sh_r + 17, true),
            AstContext::StringLiteralAssignment
        );
        assert_eq!(
            sh_map.classify_span(bash, sh_q, sh_q + 8, true),
            AstContext::NonLiteralCode
        );
        assert_eq!(
            sh_map.classify_span(bash, sh_e, sh_e + 8, true),
            AstContext::NonLiteralCode
        );

        let ts_tpl = "const a = `interp_${env.PW}`;\nconst b = `LiteralSecret#2026`;\n";
        let tpl_map = AstContextMap::parse_if_supported("ts", ts_tpl).unwrap();
        let tpl_i = ts_tpl.find("env.PW").unwrap();
        let tpl_s = ts_tpl.find("LiteralSecret#2026").unwrap();
        assert_eq!(
            tpl_map.classify_span(ts_tpl, tpl_i, tpl_i + 6, true),
            AstContext::NonLiteralCode
        );
        assert_eq!(
            tpl_map.classify_span(ts_tpl, tpl_s, tpl_s + 18, true),
            AstContext::StringLiteralAssignment
        );

        let go_src = "package main\nfunc TestAuth() { pw := `GoTest#2026!` }\nfunc Run() { pw := `GoProd#2026!` }\n";
        let go_map = AstContextMap::parse_if_supported("go", go_src).unwrap();
        let go_t = go_src.find("GoTest#2026!").unwrap();
        let go_p = go_src.find("GoProd#2026!").unwrap();
        assert_eq!(go_map.classify_span(go_src, go_t, go_t + 12, false), AstContext::TestScope);
        assert_eq!(go_map.classify_span(go_src, go_p, go_p + 12, false), AstContext::StringLiteralAssignment);

        let rs_src = "fn prod() { let k = r#\"RustProd#2026!\"#; }\n#[test]\nfn my_helper() { let k = \"RustTest#2026!\"; }\n#[cfg(test)]\nmod t { fn f() { let k = \"ModTest#2026!\"; } }\n";
        let rs_map = AstContextMap::parse_if_supported("rs", rs_src).unwrap();
        let rs_p = rs_src.find("RustProd#2026!").unwrap();
        let rs_t = rs_src.find("RustTest#2026!").unwrap();
        let rs_m = rs_src.find("ModTest#2026!").unwrap();
        assert_eq!(rs_map.classify_span(rs_src, rs_p, rs_p + 14, false), AstContext::StringLiteralAssignment);
        assert_eq!(rs_map.classify_span(rs_src, rs_t, rs_t + 14, false), AstContext::TestScope);
        assert_eq!(rs_map.classify_span(rs_src, rs_m, rs_m + 13, false), AstContext::TestScope);
        release_thread_local_parser();
    }

    #[test]
    fn handles_tricky_syntax_edge_cases_across_all_six_languages() {
        // 1. JS/TS nested template interpolation, regex literal quotes, and RegExp .test() non-test call
        let js = r#"
const pat = /"api_key":/g;
const msg = `outer_${wrap(`inner_${env.SECRET}`, "NestedReal#2026")}_tail`;
function useValidator() { if (pat.test(raw)) { return { api_key: "ProdValidatorKey!2026" }; } }
"#;
        let js_map = AstContextMap::parse_if_supported("ts", js).unwrap();
        let env_s = js.find("env.SECRET").unwrap();
        let nested_s = js.find("NestedReal#2026").unwrap();
        let prod_s = js.find("ProdValidatorKey!2026").unwrap();
        assert_eq!(js_map.classify_span(js, env_s, env_s + 10, false), AstContext::NonLiteralCode);
        assert_eq!(js_map.classify_span(js, nested_s, nested_s + 15, false), AstContext::StringLiteralAssignment);
        assert_eq!(js_map.classify_span(js, prod_s, prod_s + 21, false), AstContext::StringLiteralAssignment);

        // 2. Rust nested block comments, lifetimes (`'a`), raw strings inside lifetimes, and `#[tokio::test]`
        let rs = r###"
/* outer /* inner let api_key = "NestedCmt#2026"; */ still_comment */
fn borrow<'a, 'b: 'a>(s: &'a str) -> &'a str { let raw = r##"RawRust#2026!"##; raw }
#[tokio::test]
pub async fn async_helper() { let k = "AsyncTestKey!2026"; }
"###;
        let rs_map = AstContextMap::parse_if_supported("rs", rs).unwrap();
        let nc = rs.find("NestedCmt#2026").unwrap();
        let rr = rs.find("RawRust#2026!").unwrap();
        let at = rs.find("AsyncTestKey!2026").unwrap();
        assert_eq!(rs_map.classify_span(rs, nc, nc + 14, true), AstContext::Comment);
        assert_eq!(rs_map.classify_span(rs, rr, rr + 13, false), AstContext::StringLiteralAssignment);
        assert_eq!(rs_map.classify_span(rs, at, at + 17, false), AstContext::TestScope);

        // 3. Python `.pyi` stub annotations, triple f-strings, and indent-scoped tests
        let pyi = "class Key:\n    signing_key: EllipticCurvePrivateKey\n    msg = f\"prefix_{os.environ['PW']}_suffix\"\n    real = f\"{{escaped}}_RealPySecret#2026\"\ndef test_login():\n    pw = \"InsidePyTest!99\"\ndef prod():\n    pw = \"OutsidePyProd!99\"\n";
        let py_map = AstContextMap::parse_if_supported("pyi", pyi).unwrap();
        let stub = pyi.find("EllipticCurvePrivateKey").unwrap();
        let f_env = pyi.find("os.environ['PW']").unwrap();
        let f_lit = pyi.find("RealPySecret#2026").unwrap();
        let t_pw = pyi.find("InsidePyTest!99").unwrap();
        let p_pw = pyi.find("OutsidePyProd!99").unwrap();
        assert_eq!(py_map.classify_span(pyi, stub, stub + 23, true), AstContext::NonLiteralCode);
        assert_eq!(py_map.classify_span(pyi, f_env, f_env + 16, true), AstContext::NonLiteralCode);
        assert_eq!(py_map.classify_span(pyi, f_lit, f_lit + 17, true), AstContext::StringLiteralAssignment);
        assert_eq!(py_map.classify_span(pyi, t_pw, t_pw + 15, false), AstContext::TestScope);
        assert_eq!(py_map.classify_span(pyi, p_pw, p_pw + 16, false), AstContext::StringLiteralAssignment);

        // 4. Bash single quotes, `${VAR}` expansion inside double quotes, inline `#`, and test function
        let sh = "export TOKEN='LiteralDollar$NotExpanded'\nEXPANDED=\"prefix_${SECRET_REF}_x\"\nPASS=abc#123\n# commented PASS=\"ShouldSkip#99\"\ntest_suite() {\n  API_KEY=\"BashTestKey#99\"\n}\n";
        let sh_map = AstContextMap::parse_if_supported("bash", sh).unwrap();
        let sq = sh.find("LiteralDollar$NotExpanded").unwrap();
        let exp = sh.find("${SECRET_REF}").unwrap();
        let hash_pw = sh.find("abc#123").unwrap();
        let cmt = sh.find("ShouldSkip#99").unwrap();
        let tb = sh.find("BashTestKey#99").unwrap();
        assert_eq!(sh_map.classify_span(sh, sq, sq + 25, true), AstContext::StringLiteralAssignment);
        assert_eq!(sh_map.classify_span(sh, exp, exp + 13, true), AstContext::NonLiteralCode);
        assert_eq!(sh_map.classify_span(sh, hash_pw, hash_pw + 7, true), AstContext::StringLiteralAssignment);
        assert_eq!(sh_map.classify_span(sh, cmt, cmt + 13, true), AstContext::Comment);
        assert_eq!(sh_map.classify_span(sh, tb, tb + 14, false), AstContext::TestScope);
    }
}

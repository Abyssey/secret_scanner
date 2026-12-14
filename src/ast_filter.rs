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
    JsTs { jsx: bool },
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
            Lang::JsTs { jsx } => lex_js_ts(bytes, jsx, &mut spans, &mut test_ranges),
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

    pub fn is_in_test_range(&self, start: u32, end: u32) -> bool {
        let idx = self.test_ranges.partition_point(|&(_, r_end)| r_end <= start);
        self.test_ranges
            .get(idx)
            .is_some_and(|&(r_start, r_end)| r_start < end && start < r_end)
    }

    pub fn test_byte_ranges(&self) -> &[(u32, u32)] {
        &self.test_ranges
    }
}

fn lang_for_ext(ext: &str) -> Option<Lang> {
    if ext.eq_ignore_ascii_case("js")
        || ext.eq_ignore_ascii_case("jsx")
        || ext.eq_ignore_ascii_case("mjs")
        || ext.eq_ignore_ascii_case("cjs")
        || ext.eq_ignore_ascii_case("tsx")
    {
        Some(Lang::JsTs { jsx: true })
    } else if ext.eq_ignore_ascii_case("ts")
        || ext.eq_ignore_ascii_case("mts")
        || ext.eq_ignore_ascii_case("cts")
    {
        Some(Lang::JsTs { jsx: false })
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

/// Single-line quoted string helper (JS/TS `'...'`/`"..."` and Go `"..."`) that stops at
/// unescaped newlines so an unclosed quote or apostrophe cannot invert polarity across lines.
fn scan_single_line_quote(bytes: &[u8], start_after_quote: usize, quote: u8) -> (usize, usize) {
    let mut i = start_after_quote;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\n' || b == b'\r' {
            return (i, i);
        }
        if b == b'\\' {
            if i + 2 < bytes.len() && bytes[i + 1] == b'\r' && bytes[i + 2] == b'\n' {
                i += 3;
            } else {
                i = (i + 2).min(bytes.len());
            }
            continue;
        }
        if b == quote {
            return (i, i + 1);
        }
        i += 1;
    }
    (bytes.len(), bytes.len())
}

fn skip_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JsxState {
    OpenTag {
        brace_base: usize,
        paren_base: usize,
        angle_depth: usize,
    },
    Children,
    Expr {
        brace_target: usize,
    },
}

#[inline]
fn is_jsx_tag_name_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$' | b'.' | b'-' | b':')
}

/// Checks `<...>(params) =>` generic arrow syntax so `.tsx` generic arrow functions
/// like `<T,>(x: T) => ...`, `<T extends (s: string) => number>(x: T) => ...`, or object/multiline
/// return types `<T,>(x: T): { val: T } => ...` are not treated as JSX tags.
fn is_tsx_generic_arrow(bytes: &[u8], lt_pos: usize) -> bool {
    let limit = (lt_pos + 1024).min(bytes.len());
    let mut i = lt_pos + 1;
    let mut angle = 1usize;
    let mut has_generic_hint = false;
    while i < limit {
        let b = bytes[i];
        if b == b'/' && i + 1 < limit && bytes[i + 1] == b'/' {
            i = scan_line_comment(bytes, i + 2);
            continue;
        }
        if b == b'/' && i + 1 < limit && bytes[i + 1] == b'*' {
            i = scan_c_block_comment(bytes, i, false);
            continue;
        }
        if b == b'"' || b == b'\'' {
            let (_, next) = scan_single_line_quote(bytes, i + 1, b);
            i = next;
            continue;
        }
        if b == b'/' && i + 1 < limit && bytes[i + 1] == b'>' && angle == 1 {
            return false;
        }
        if b == b'<' {
            angle += 1;
        } else if b == b'>' {
            if i > 0 && bytes[i - 1] == b'=' {
                i += 1;
                continue;
            }
            angle -= 1;
            if angle == 0 {
                let gt_pos = i;
                let after = skip_ws(bytes, gt_pos + 1);
                if bytes.get(after) != Some(&b'(') {
                    return false;
                }
                let mut p = after + 1;
                let mut pdepth = 1usize;
                let plimit = (after + 768).min(bytes.len());
                while p < plimit && pdepth > 0 {
                    let pb = bytes[p];
                    if pb == b'/' && p + 1 < plimit && bytes[p + 1] == b'/' {
                        p = scan_line_comment(bytes, p + 2);
                        continue;
                    }
                    if pb == b'/' && p + 1 < plimit && bytes[p + 1] == b'*' {
                        p = scan_c_block_comment(bytes, p, false);
                        continue;
                    }
                    match pb {
                        b'"' | b'\'' => {
                            let (_, next) = scan_single_line_quote(bytes, p + 1, pb);
                            p = next;
                            continue;
                        }
                        b'(' => pdepth += 1,
                        b')' => pdepth -= 1,
                        _ => {}
                    }
                    p += 1;
                }
                if pdepth != 0 {
                    return false;
                }
                let mut k = p;
                let arrow_limit = (p + 512).min(bytes.len());
                let mut r_brace = 0usize;
                let mut r_paren = 0usize;
                let mut r_bracket = 0usize;
                let mut r_angle = 0usize;
                while k < arrow_limit {
                    let kb = bytes[k];
                    if kb == b'/' && k + 1 < arrow_limit && bytes[k + 1] == b'/' {
                        k = scan_line_comment(bytes, k + 2);
                        continue;
                    }
                    if kb == b'/' && k + 1 < arrow_limit && bytes[k + 1] == b'*' {
                        k = scan_c_block_comment(bytes, k, false);
                        continue;
                    }
                    if kb == b'"' || kb == b'\'' {
                        let (_, next) = scan_single_line_quote(bytes, k + 1, kb);
                        k = next;
                        continue;
                    }
                    if r_brace == 0 && r_paren == 0 && r_bracket == 0 && r_angle == 0 {
                        if kb == b'=' && bytes.get(k + 1) == Some(&b'>') {
                            return has_generic_hint
                                || bytes[lt_pos + 1..gt_pos]
                                    .iter()
                                    .all(|c| !c.is_ascii_whitespace() || *c == b' ');
                        }
                        if kb == b';' {
                            return false;
                        }
                        if kb == b'='
                            && bytes.get(k + 1) != Some(&b'>')
                            && !matches!(
                                k.checked_sub(1).and_then(|idx| bytes.get(idx).copied()),
                                Some(b'=' | b'!' | b'<' | b'>')
                            )
                        {
                            return false;
                        }
                    }
                    match kb {
                        b'{' => r_brace += 1,
                        b'}' => {
                            if r_brace == 0 {
                                return false;
                            }
                            r_brace -= 1;
                        }
                        b'(' => r_paren += 1,
                        b')' => {
                            if r_paren == 0 {
                                return false;
                            }
                            r_paren -= 1;
                        }
                        b'[' => r_bracket += 1,
                        b']' => {
                            if r_bracket == 0 {
                                return false;
                            }
                            r_bracket -= 1;
                        }
                        b'<' => r_angle += 1,
                        b'>' if !(k > 0 && bytes[k - 1] == b'=') => {
                            r_angle = r_angle.saturating_sub(1);
                        }
                        _ => {}
                    }
                    k += 1;
                }
                return false;
            }
        } else if angle == 1 && (b == b',' || b == b'=') {
            has_generic_hint = true;
        } else if angle == 1 && b == b'e' && bytes.get(i..i + 7) == Some(b"extends") {
            let prev_ok = i == 0 || !is_ident_byte(bytes[i - 1]);
            let next_ok = bytes.get(i + 7).is_none_or(|c| !is_ident_byte(*c));
            if prev_ok && next_ok {
                has_generic_hint = true;
            }
        }
        i += 1;
    }
    false
}

fn scan_jsx_closing_tag_end(bytes: &[u8], lt_pos: usize) -> usize {
    let mut i = lt_pos + 2;
    while i < bytes.len() {
        if bytes[i] == b'>' {
            return i + 1;
        }
        if bytes[i] == b'\n' {
            return i;
        }
        i += 1;
    }
    bytes.len()
}

fn lex_js_ts(
    bytes: &[u8],
    jsx: bool,
    spans: &mut Vec<LexSpan>,
    test_ranges: &mut Vec<(u32, u32)>,
) {
    let len = bytes.len();
    let mut i = 0usize;
    let mut brace_depth = 0usize;
    let mut tpl_brace_depths: Vec<usize> = Vec::new();
    let mut jsx_stack: Vec<JsxState> = Vec::new();
    let mut ambient_brace_depths: Vec<usize> = Vec::new();
    let mut pending_test_fn = false;
    let mut saw_declare_kw = false;
    let mut next_paren_is_cond = false;
    let mut cond_paren_stack: Vec<bool> = Vec::new();
    let mut paren_depth = 0usize;
    let mut active_brace_tests: Vec<(usize, u32)> = Vec::new();
    let mut active_paren_tests: Vec<(usize, u32)> = Vec::new();
    let mut can_start_regex = true;
    let mut prev_non_ws: Option<u8> = None;

    let cancel_pending_test_fn = |pending: &mut bool, active: &mut Vec<(usize, u32)>| {
        if *pending {
            *pending = false;
            if active.last().is_some_and(|&(d, _)| d == usize::MAX) {
                active.pop();
            }
        }
    };

    while i < len {
        let b = bytes[i];

        if let Some(&top) = jsx_stack.last() {
            match top {
                JsxState::Children => {
                    if b == b'{' {
                        brace_depth += 1;
                        jsx_stack.push(JsxState::Expr {
                            brace_target: brace_depth,
                        });
                        can_start_regex = true;
                        next_paren_is_cond = false;
                        saw_declare_kw = false;
                        prev_non_ws = Some(b'{');
                        i += 1;
                        continue;
                    }
                    if b == b'<' {
                        if bytes.get(i + 1) == Some(&b'/')
                            && bytes.get(i + 2).is_some_and(|&c| {
                                c == b'>' || c.is_ascii_alphabetic() || c == b'_' || c == b'$'
                            })
                        {
                            jsx_stack.pop();
                            can_start_regex = false;
                            prev_non_ws = Some(b'>');
                            i = scan_jsx_closing_tag_end(bytes, i);
                            continue;
                        }
                        if bytes.get(i + 1) == Some(&b'>') {
                            jsx_stack.push(JsxState::Children);
                            i += 2;
                            continue;
                        }
                        if bytes
                            .get(i + 1)
                            .is_some_and(|&c| c.is_ascii_alphabetic() || c == b'_' || c == b'$')
                        {
                            let mut j = i + 2;
                            while j < len && is_jsx_tag_name_char(bytes[j]) {
                                j += 1;
                            }
                            jsx_stack.push(JsxState::OpenTag {
                                brace_base: brace_depth,
                                paren_base: paren_depth,
                                angle_depth: 0,
                            });
                            i = j;
                            continue;
                        }
                    }
                    i += 1;
                    continue;
                }
                JsxState::OpenTag {
                    brace_base,
                    paren_base,
                    mut angle_depth,
                } => {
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
                    if b == b'"' || b == b'\'' {
                        let close = scan_escaped_quote(bytes, i + 1, b);
                        let lit_end = if close > i + 1 && bytes[close - 1] == b {
                            close - 1
                        } else {
                            close
                        };
                        push_span(spans, i + 1, lit_end, LexKind::StringLiteral);
                        i = close;
                        continue;
                    }
                    if b == b'{' {
                        brace_depth += 1;
                        jsx_stack.push(JsxState::Expr {
                            brace_target: brace_depth,
                        });
                        can_start_regex = true;
                        next_paren_is_cond = false;
                        saw_declare_kw = false;
                        prev_non_ws = Some(b'{');
                        i += 1;
                        continue;
                    }
                    if b == b'<' && brace_depth == brace_base && paren_depth == paren_base {
                        angle_depth += 1;
                        if let Some(last) = jsx_stack.last_mut() {
                            *last = JsxState::OpenTag {
                                brace_base,
                                paren_base,
                                angle_depth,
                            };
                        }
                        i += 1;
                        continue;
                    }
                    if b == b'/'
                        && bytes.get(i + 1) == Some(&b'>')
                        && angle_depth == 0
                        && brace_depth == brace_base
                        && paren_depth == paren_base
                    {
                        jsx_stack.pop();
                        can_start_regex = false;
                        prev_non_ws = Some(b'>');
                        i += 2;
                        continue;
                    }
                    if b == b'>' && brace_depth == brace_base && paren_depth == paren_base {
                        if i > 0 && bytes[i - 1] == b'=' {
                            i += 1;
                            continue;
                        }
                        if angle_depth > 0 {
                            angle_depth -= 1;
                            if let Some(last) = jsx_stack.last_mut() {
                                *last = JsxState::OpenTag {
                                    brace_base,
                                    paren_base,
                                    angle_depth,
                                };
                            }
                        } else {
                            if let Some(last) = jsx_stack.last_mut() {
                                *last = JsxState::Children;
                            }
                            can_start_regex = false;
                            prev_non_ws = Some(b'>');
                        }
                        i += 1;
                        continue;
                    }
                    i += 1;
                    continue;
                }
                JsxState::Expr { .. } => {}
            }
        }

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
        if jsx && b == b'<' && bytes.get(i + 1) == Some(&b'/')
            && bytes.get(i + 2).is_some_and(|&c| c == b'>' || c.is_ascii_alphabetic() || c == b'_' || c == b'$')
        {
            // Malformed/unmatched closing JSX tag guard: never fall through into `scan_js_regex`.
            can_start_regex = false;
            next_paren_is_cond = false;
            prev_non_ws = Some(b'>');
            i = scan_jsx_closing_tag_end(bytes, i);
            continue;
        }
        if jsx && b == b'<' && can_start_regex {
            if bytes.get(i + 1) == Some(&b'>') {
                jsx_stack.push(JsxState::Children);
                can_start_regex = false;
                next_paren_is_cond = false;
                saw_declare_kw = false;
                prev_non_ws = Some(b'>');
                i += 2;
                continue;
            }
            if bytes
                .get(i + 1)
                .is_some_and(|&c| c.is_ascii_alphabetic() || c == b'_' || c == b'$')
                && !is_tsx_generic_arrow(bytes, i)
            {
                let mut j = i + 2;
                while j < len && is_jsx_tag_name_char(bytes[j]) {
                    j += 1;
                }
                jsx_stack.push(JsxState::OpenTag {
                    brace_base: brace_depth,
                    paren_base: paren_depth,
                    angle_depth: 0,
                });
                can_start_regex = false;
                next_paren_is_cond = false;
                saw_declare_kw = false;
                prev_non_ws = Some(b'<');
                i = j;
                continue;
            }
        }
        if b == b'/' && can_start_regex {
            let end = scan_js_regex(bytes, i + 1);
            if let Some(regex_end) = end {
                can_start_regex = false;
                next_paren_is_cond = false;
                prev_non_ws = Some(b'/');
                i = regex_end;
                continue;
            }
        }
        if b == b'"' || b == b'\'' {
            let (lit_end, close) = scan_single_line_quote(bytes, i + 1, b);
            push_span(spans, i + 1, lit_end, LexKind::StringLiteral);
            can_start_regex = false;
            next_paren_is_cond = false;
            saw_declare_kw = false;
            prev_non_ws = Some(b);
            i = close;
            continue;
        }
        if b == b'`' {
            can_start_regex = false;
            next_paren_is_cond = false;
            saw_declare_kw = false;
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
            if saw_declare_kw {
                ambient_brace_depths.push(brace_depth);
            }
            if pending_test_fn {
                pending_test_fn = false;
                if let Some(last) = active_brace_tests.last_mut()
                    && last.0 == usize::MAX
                {
                    last.0 = brace_depth;
                }
            }
            can_start_regex = true;
            next_paren_is_cond = false;
            saw_declare_kw = false;
            prev_non_ws = Some(b);
            i += 1;
            continue;
        }
        if b == b'}' {
            cancel_pending_test_fn(&mut pending_test_fn, &mut active_brace_tests);
            if ambient_brace_depths.last() == Some(&brace_depth) {
                ambient_brace_depths.pop();
            }
            if let Some(&tpl_depth) = tpl_brace_depths.last()
                && tpl_depth + 1 == brace_depth
            {
                tpl_brace_depths.pop();
                brace_depth -= 1;
                prev_non_ws = Some(b);
                can_start_regex = false;
                next_paren_is_cond = false;
                i = scan_js_template_segment(
                    bytes,
                    i + 1,
                    spans,
                    brace_depth,
                    &mut tpl_brace_depths,
                );
                continue;
            }
            if let Some(&JsxState::Expr { brace_target }) = jsx_stack.last()
                && brace_target == brace_depth
            {
                jsx_stack.pop();
                while let Some(&(d, start)) = active_brace_tests.last() {
                    if d == brace_depth {
                        active_brace_tests.pop();
                        test_ranges.push((start, (i + 1) as u32));
                    } else {
                        break;
                    }
                }
                brace_depth = brace_depth.saturating_sub(1);
                can_start_regex = false;
                next_paren_is_cond = false;
                prev_non_ws = Some(b);
                i += 1;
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
            next_paren_is_cond = false;
            saw_declare_kw = false;
            prev_non_ws = Some(b);
            i += 1;
            continue;
        }
        if b == b'(' {
            paren_depth += 1;
            cond_paren_stack.push(next_paren_is_cond);
            next_paren_is_cond = false;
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
            can_start_regex = cond_paren_stack.pop().unwrap_or(false);
            next_paren_is_cond = false;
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

            if ident == b"declare" {
                cancel_pending_test_fn(&mut pending_test_fn, &mut active_brace_tests);
                saw_declare_kw = true;
                next_paren_is_cond = false;
                can_start_regex = false;
            } else if ident == b"function" {
                cancel_pending_test_fn(&mut pending_test_fn, &mut active_brace_tests);
                if !saw_declare_kw && ambient_brace_depths.is_empty() {
                    let name_start = after_ws;
                    if name_start < len
                        && (bytes[name_start].is_ascii_alphabetic() || bytes[name_start] == b'_')
                    {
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
                }
                saw_declare_kw = false;
                next_paren_is_cond = false;
                can_start_regex = false;
            } else if prev_non_ws != Some(b'.')
                && after_ws < len
                && bytes[after_ws] == b'('
                && matches!(ident, b"describe" | b"it" | b"test" | b"beforeEach")
            {
                cancel_pending_test_fn(&mut pending_test_fn, &mut active_brace_tests);
                active_paren_tests.push((paren_depth + 1, ident_start as u32));
                saw_declare_kw = false;
                next_paren_is_cond = false;
                can_start_regex = false;
            } else {
                if matches!(
                    ident,
                    b"class"
                        | b"const"
                        | b"let"
                        | b"var"
                        | b"export"
                        | b"import"
                        | b"interface"
                        | b"type"
                        | b"enum"
                        | b"if"
                        | b"else"
                        | b"for"
                        | b"while"
                        | b"do"
                        | b"switch"
                        | b"try"
                        | b"catch"
                        | b"finally"
                        | b"with"
                        | b"return"
                        | b"throw"
                ) {
                    cancel_pending_test_fn(&mut pending_test_fn, &mut active_brace_tests);
                }
                if !matches!(
                    ident,
                    b"export" | b"abstract" | b"async" | b"namespace" | b"module" | b"global"
                ) && !(saw_declare_kw && ambient_brace_depths.is_empty())
                {
                    saw_declare_kw = false;
                }
                if matches!(ident, b"if" | b"while" | b"for" | b"with") {
                    next_paren_is_cond = true;
                } else if ident != b"await" {
                    next_paren_is_cond = false;
                }
                can_start_regex = matches!(
                    ident,
                    b"return"
                        | b"throw"
                        | b"case"
                        | b"default"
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
            if b == b';' {
                cancel_pending_test_fn(&mut pending_test_fn, &mut active_brace_tests);
                saw_declare_kw = false;
            }
            next_paren_is_cond = false;
            if (b == b'+' && bytes.get(i + 1) == Some(&b'+'))
                || (b == b'-' && bytes.get(i + 1) == Some(&b'-'))
            {
                can_start_regex = false;
                prev_non_ws = Some(b);
                i += 2;
                continue;
            }
            can_start_regex = matches!(
                b,
                b'=' | b'(' | b'[' | b'{' | b',' | b';' | b':' | b'?' | b'!' | b'~' | b'+' | b'-'
                    | b'*' | b'/' | b'%' | b'<' | b'>' | b'&' | b'|' | b'^'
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
                if after_ws + 1 < attr_end && is_rust_test_attr(&bytes[after_ws + 1..attr_end.saturating_sub(1)]) {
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
            } else {
                pending_test_attr = false;
                pending_test_start = None;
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
            pending_test_attr = false;
            pending_test_start = None;
            pending_item_depth = false;
            i += 1;
            continue;
        }
        if matches!(b, b';' | b',' | b'!') {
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
                b"pub" => {
                    let after_pub = skip_ws(bytes, j);
                    if bytes.get(after_pub) == Some(&b'(') {
                        j = skip_rust_balanced_parens(bytes, after_pub);
                    }
                }
                b"async" | b"unsafe" | b"const" | b"default" => {}
                b"extern" => {
                    let after_ext = skip_ws(bytes, j);
                    if bytes.get(after_ext) == Some(&b'"') {
                        let (_, close) = scan_single_line_quote(bytes, after_ext + 1, b'"');
                        j = close;
                    }
                }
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
                _ => {
                    if !pending_item_depth {
                        pending_test_attr = false;
                        pending_test_start = None;
                    }
                }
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

fn skip_rust_balanced_parens(bytes: &[u8], paren_start: usize) -> usize {
    let mut i = paren_start + 1;
    let mut depth = 1usize;
    while i < bytes.len() && depth > 0 {
        match bytes[i] {
            b'"' => {
                i = scan_escaped_quote(bytes, i + 1, b'"');
                continue;
            }
            b'(' => depth += 1,
            b')' => depth -= 1,
            _ => {}
        }
        i += 1;
    }
    i
}

fn scan_rust_attr(bytes: &[u8], bracket_start: usize) -> usize {
    let mut i = bracket_start + 1;
    let mut depth = 1usize;
    while i < bytes.len() && depth > 0 {
        let b = bytes[i];
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i = scan_line_comment(bytes, i + 2);
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i = scan_c_block_comment(bytes, i, true);
            continue;
        }
        if (b == b'r' || ((b == b'b' || b == b'c') && i + 1 < bytes.len() && bytes[i + 1] == b'r'))
            && (i == 0 || !is_ident_byte(bytes[i - 1]))
            && let Some((_, _, close_end)) = try_scan_rust_raw_string(bytes, i)
        {
            i = close_end;
            continue;
        }
        if b == b'"'
            || ((b == b'b' || b == b'c')
                && i + 1 < bytes.len()
                && bytes[i + 1] == b'"'
                && (i == 0 || !is_ident_byte(bytes[i - 1])))
        {
            let q_pos = if b == b'"' { i } else { i + 1 };
            i = scan_escaped_quote(bytes, q_pos + 1, b'"');
            continue;
        }
        if b == b'b' && i + 1 < bytes.len() && bytes[i + 1] == b'\'' && (i == 0 || !is_ident_byte(bytes[i - 1])) {
            i = scan_rust_char_or_lifetime(bytes, i + 1);
            continue;
        }
        if b == b'\'' {
            i = scan_rust_char_or_lifetime(bytes, i);
            continue;
        }
        match b {
            b'[' => depth += 1,
            b']' => depth -= 1,
            _ => {}
        }
        i += 1;
    }
    i
}

/// Tokenizes the inside of `#[...]` accurately so `#[serde(rename = "latest")]` or
/// `#[cfg(not(test))]` never leak as `TestScope`, while `#[test]`, `#[tokio::test]`,
/// `#[cfg(test)]`, `#[cfg(all(unix, test))]`, and `#[wasm_bindgen_test]` match.
fn is_rust_test_attr(attr_inner: &[u8]) -> bool {
    let mut i = 0usize;
    let len = attr_inner.len();

    let skip_ws_and_cmts = |bytes: &[u8], mut p: usize| -> usize {
        while p < bytes.len() {
            if bytes[p].is_ascii_whitespace() {
                p += 1;
            } else if bytes[p] == b'/' && p + 1 < bytes.len() && bytes[p + 1] == b'/' {
                p = scan_line_comment(bytes, p + 2);
            } else if bytes[p] == b'/' && p + 1 < bytes.len() && bytes[p + 1] == b'*' {
                p = scan_c_block_comment(bytes, p, true);
            } else {
                break;
            }
        }
        p
    };

    i = skip_ws_and_cmts(attr_inner, i);
    if i >= len || !(attr_inner[i].is_ascii_alphabetic() || attr_inner[i] == b'_') {
        return false;
    }

    let mut last_seg: &[u8];
    let mut seg_count = 0usize;
    loop {
        let s = i;
        while i < len && is_ident_byte(attr_inner[i]) {
            i += 1;
        }
        last_seg = &attr_inner[s..i];
        seg_count += 1;
        i = skip_ws_and_cmts(attr_inner, i);
        if i + 1 < len && attr_inner[i] == b':' && attr_inner[i + 1] == b':' {
            i = skip_ws_and_cmts(attr_inner, i + 2);
            if i < len && (attr_inner[i].is_ascii_alphabetic() || attr_inner[i] == b'_') {
                continue;
            }
        }
        break;
    }

    if seg_count == 1 && last_seg == b"cfg" {
        if attr_inner.get(i) != Some(&b'(') {
            return false;
        }
        i += 1;
        let mut paren_depth = 1usize;
        let mut not_paren_depths: Vec<usize> = Vec::new();
        let mut prev_sep_ok = true;
        while i < len && paren_depth > 0 {
            let b = attr_inner[i];
            if b.is_ascii_whitespace() {
                i += 1;
                continue;
            }
            if b == b'/' && i + 1 < len && attr_inner[i + 1] == b'/' {
                i = scan_line_comment(attr_inner, i + 2);
                continue;
            }
            if b == b'/' && i + 1 < len && attr_inner[i + 1] == b'*' {
                i = scan_c_block_comment(attr_inner, i, true);
                continue;
            }
            if (b == b'r' || ((b == b'b' || b == b'c') && i + 1 < len && attr_inner[i + 1] == b'r'))
                && (i == 0 || !is_ident_byte(attr_inner[i - 1]))
                && let Some((_, _, close_end)) = try_scan_rust_raw_string(attr_inner, i)
            {
                prev_sep_ok = false;
                i = close_end;
                continue;
            }
            if b == b'"' {
                prev_sep_ok = false;
                i = scan_escaped_quote(attr_inner, i + 1, b'"');
                continue;
            }
            if b == b'\'' {
                prev_sep_ok = false;
                i = scan_rust_char_or_lifetime(attr_inner, i);
                continue;
            }
            if b == b'(' {
                paren_depth += 1;
                prev_sep_ok = true;
                i += 1;
                continue;
            }
            if b == b')' {
                if not_paren_depths.last() == Some(&paren_depth) {
                    not_paren_depths.pop();
                }
                paren_depth -= 1;
                prev_sep_ok = false;
                i += 1;
                continue;
            }
            if b == b',' {
                prev_sep_ok = true;
                i += 1;
                continue;
            }
            if b.is_ascii_alphabetic() || b == b'_' {
                let s = i;
                while i < len && is_ident_byte(attr_inner[i]) {
                    i += 1;
                }
                let ident = &attr_inner[s..i];
                let after = skip_ws_and_cmts(attr_inner, i);
                if ident == b"not" && attr_inner.get(after) == Some(&b'(') {
                    paren_depth += 1;
                    not_paren_depths.push(paren_depth);
                    prev_sep_ok = true;
                    i = after + 1;
                    continue;
                }
                if ident == b"test"
                    && prev_sep_ok
                    && not_paren_depths.is_empty()
                    && !matches!(attr_inner.get(after), Some(&b'=') | Some(&b':'))
                {
                    return true;
                }
                prev_sep_ok = false;
                continue;
            }
            prev_sep_ok = false;
            i += 1;
        }
        return false;
    }

    last_seg == b"test"
        || last_seg == b"rstest"
        || last_seg == b"test_case"
        || last_seg.ends_with(b"_test")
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
        if b == b'\n' {
            if paren_depth == 0 {
                pending_test_start = None;
            }
            i += 1;
            continue;
        }
        if b == b';' {
            pending_test_start = None;
            i += 1;
            continue;
        }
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
            let (lit_end, close) = scan_single_line_quote(bytes, i + 1, b'"');
            push_span(spans, i + 1, lit_end, LexKind::StringLiteral);
            i = close;
            continue;
        }
        if b == b'\'' {
            let (_, close) = scan_single_line_quote(bytes, i + 1, b'\'');
            i = close;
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
            let ident = &bytes[ident_start..j];
            if brace_depth == 0 {
                match ident {
                    b"func" => {
                        pending_test_start = None;
                        let name_pos = skip_ws(bytes, j);
                        if name_pos < len
                            && (bytes[name_pos].is_ascii_alphabetic() || bytes[name_pos] == b'_')
                        {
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
                    b"type" | b"var" | b"const" => {
                        pending_test_start = None;
                    }
                    _ => {}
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
                line_indent = (line_indent / 8 + 1) * 8;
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
            i = scan_python_string(bytes, q_pos, quote, is_triple, is_fstring, is_raw, 0, spans);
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

const MAX_PYTHON_FSTRING_DEPTH: usize = 64;

#[allow(clippy::too_many_arguments)]
fn scan_python_string(
    bytes: &[u8],
    quote_pos: usize,
    quote: u8,
    is_triple: bool,
    is_fstring: bool,
    is_raw: bool,
    depth: usize,
    spans: &mut Vec<LexSpan>,
) -> usize {
    if depth >= MAX_PYTHON_FSTRING_DEPTH {
        return bytes.len();
    }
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
            if (is_fstring && bytes.get(i + 1) == Some(&b'{'))
                || (!is_triple && is_raw && i + 1 < bytes.len() && bytes[i + 1] == b'\n')
            {
                i += 1;
            } else if !is_triple
                && is_raw
                && i + 2 < bytes.len()
                && bytes[i + 1] == b'\r'
                && bytes[i + 2] == b'\n'
            {
                i += 2;
            } else if !is_raw && i + 2 < bytes.len() && bytes[i + 1] == b'\r' && bytes[i + 2] == b'\n' {
                i += 3;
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
            i = scan_python_fstring_expr(bytes, i + 1, is_triple, depth + 1, spans);
            seg_start = i;
            continue;
        }
        i += 1;
    }
    push_span(spans, seg_start, bytes.len(), LexKind::StringLiteral);
    bytes.len()
}

fn scan_python_fstring_expr(
    bytes: &[u8],
    start_after_brace: usize,
    multiline: bool,
    depth: usize,
    spans: &mut Vec<LexSpan>,
) -> usize {
    if depth >= MAX_PYTHON_FSTRING_DEPTH {
        return bytes.len();
    }
    let mut i = start_after_brace;
    let mut brace_depth = 1usize;
    let mut paren_bracket_depth = 0usize;
    let mut in_format_spec = false;

    while i < bytes.len() && brace_depth > 0 {
        let b = bytes[i];
        if !multiline && b == b'\n' {
            return i;
        }
        if in_format_spec {
            if b == b'{' {
                // Nested replacement field inside format spec, e.g. `f"{x:{w}}"`
                i = scan_python_fstring_expr(bytes, i + 1, multiline, depth + 1, spans);
                continue;
            }
            if b == b'}' {
                return i + 1;
            }
            i += 1;
            continue;
        }
        if b == b'#' {
            let end = scan_line_comment(bytes, i + 1);
            push_span(spans, i, end, LexKind::Comment);
            i = end;
            continue;
        }
        if let Some((q_pos, is_inner_f, is_inner_raw)) = try_python_string_prefix(bytes, i) {
            let quote = bytes[q_pos];
            let inner_triple =
                q_pos + 2 < bytes.len() && bytes[q_pos + 1] == quote && bytes[q_pos + 2] == quote;
            i = scan_python_string(
                bytes,
                q_pos,
                quote,
                inner_triple,
                is_inner_f,
                is_inner_raw,
                depth + 1,
                spans,
            );
            continue;
        }
        match b {
            b'(' | b'[' => paren_bracket_depth += 1,
            b')' | b']' => paren_bracket_depth = paren_bracket_depth.saturating_sub(1),
            b':' if brace_depth == 1
                && paren_bracket_depth == 0
                && bytes.get(i + 1) != Some(&b'=') =>
            {
                in_format_spec = true;
            }
            b'{' => brace_depth += 1,
            b'}' => {
                brace_depth -= 1;
                if brace_depth == 0 {
                    return i + 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    bytes.len()
}

struct PendingHeredoc {
    delim: Vec<u8>,
    strip_tabs: bool,
    quoted: bool,
}

#[inline]
fn is_bash_expansion_lead(next: u8) -> bool {
    next.is_ascii_alphanumeric()
        || matches!(
            next,
            b'{' | b'(' | b'_' | b'@' | b'*' | b'#' | b'?' | b'-' | b'$' | b'!'
        )
}

fn scan_bash_ansi_c_quote(
    bytes: &[u8],
    start_after_quote: usize,
    spans: &mut Vec<LexSpan>,
) -> usize {
    let mut i = start_after_quote;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if b == b'\'' {
            push_span(spans, start_after_quote, i, LexKind::StringLiteral);
            return i + 1;
        }
        i += 1;
    }
    push_span(spans, start_after_quote, bytes.len(), LexKind::StringLiteral);
    bytes.len()
}

fn parse_bash_heredoc_op(bytes: &[u8], op_pos: usize) -> Option<(PendingHeredoc, usize)> {
    let len = bytes.len();
    let mut i = op_pos + 2;
    let strip_tabs = bytes.get(i) == Some(&b'-');
    if strip_tabs {
        i += 1;
    }
    i = skip_horizontal_ws(bytes, i);
    if i >= len || matches!(bytes[i], b'\n' | b'\r' | b';' | b'&' | b'|' | b'<' | b'>') {
        return None;
    }
    let mut delim = Vec::new();
    let mut quoted = false;
    while i < len {
        let b = bytes[i];
        if b.is_ascii_whitespace() || matches!(b, b';' | b'&' | b'|' | b'<' | b'>' | b'(' | b')') {
            break;
        }
        if b == b'\'' {
            quoted = true;
            i += 1;
            while i < len && bytes[i] != b'\'' {
                delim.push(bytes[i]);
                i += 1;
            }
            if i < len {
                i += 1;
            }
            continue;
        }
        if b == b'"' {
            quoted = true;
            i += 1;
            while i < len && bytes[i] != b'"' {
                if bytes[i] == b'\\' && i + 1 < len {
                    i += 1;
                }
                delim.push(bytes[i]);
                i += 1;
            }
            if i < len {
                i += 1;
            }
            continue;
        }
        if b == b'\\' && i + 1 < len {
            quoted = true;
            delim.push(bytes[i + 1]);
            i += 2;
            continue;
        }
        delim.push(b);
        i += 1;
    }
    if delim.is_empty() {
        None
    } else {
        Some((
            PendingHeredoc {
                delim,
                strip_tabs,
                quoted,
            },
            i,
        ))
    }
}

fn emit_heredoc_unquoted_spans(
    bytes: &[u8],
    body_start: usize,
    body_end: usize,
    spans: &mut Vec<LexSpan>,
) {
    let mut seg_start = body_start;
    let mut i = body_start;
    let slice = &bytes[..body_end];
    while i < body_end {
        let b = slice[i];
        if b == b'\\' && i + 1 < body_end {
            i += 2;
            continue;
        }
        if b == b'$' && i + 1 < body_end && is_bash_expansion_lead(slice[i + 1]) {
            push_span(spans, seg_start, i, LexKind::StringLiteral);
            i = consume_bash_expansion(slice, i, true);
            seg_start = i;
            continue;
        }
        if b == b'`' {
            push_span(spans, seg_start, i, LexKind::StringLiteral);
            let mut end = i + 1;
            while end < body_end && slice[end] != b'`' {
                if slice[end] == b'\\' && end + 1 < body_end {
                    end += 2;
                    continue;
                }
                end += 1;
            }
            i = (end + 1).min(body_end);
            seg_start = i;
            continue;
        }
        i += 1;
    }
    push_span(spans, seg_start, body_end, LexKind::StringLiteral);
}

fn consume_bash_heredoc(
    bytes: &[u8],
    body_start: usize,
    hd: &PendingHeredoc,
    spans: &mut Vec<LexSpan>,
) -> usize {
    let len = bytes.len();
    let mut line_start = body_start;
    while line_start < len {
        let line_end = memchr::memchr(b'\n', &bytes[line_start..])
            .map_or(len, |rel| line_start + rel);
        let raw_line = &bytes[line_start..line_end];
        let trimmed_cr = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        let candidate = if hd.strip_tabs {
            let first_non_tab = trimmed_cr
                .iter()
                .position(|&b| b != b'\t')
                .unwrap_or(trimmed_cr.len());
            &trimmed_cr[first_non_tab..]
        } else {
            trimmed_cr
        };
        if candidate == hd.delim.as_slice() {
            if line_start > body_start {
                if hd.quoted {
                    push_span(spans, body_start, line_start, LexKind::StringLiteral);
                } else {
                    emit_heredoc_unquoted_spans(bytes, body_start, line_start, spans);
                }
            }
            return (line_end + 1).min(len);
        }
        line_start = (line_end + 1).min(len);
    }
    if len > body_start {
        if hd.quoted {
            push_span(spans, body_start, len, LexKind::StringLiteral);
        } else {
            emit_heredoc_unquoted_spans(bytes, body_start, len, spans);
        }
    }
    len
}

fn consume_bash_arith_cmd(bytes: &[u8], start: usize, spans: &mut Vec<LexSpan>) -> usize {
    let len = bytes.len();
    let mut i = start + 2;
    let mut depth = 2usize;
    while i < len && depth > 0 {
        let b = bytes[i];
        if b == b'\\' && i + 1 < len {
            i += 2;
            continue;
        }
        if b == b'"' {
            i = scan_bash_double_quoted(bytes, i + 1, spans);
            continue;
        }
        if b == b'\'' {
            let mut end = i + 1;
            while end < len && bytes[end] != b'\'' {
                end += 1;
            }
            push_span(spans, i + 1, end, LexKind::StringLiteral);
            i = (end + 1).min(len);
            continue;
        }
        if b == b'$' {
            if bytes.get(i + 1) == Some(&b'\'') {
                i = scan_bash_ansi_c_quote(bytes, i + 2, spans);
            } else if bytes.get(i + 1) == Some(&b'"') {
                i = scan_bash_double_quoted(bytes, i + 2, spans);
            } else {
                i = consume_bash_expansion(bytes, i, false);
            }
            continue;
        }
        if b == b'(' {
            depth += 1;
        } else if b == b')' {
            depth -= 1;
            if depth == 0 {
                return i + 1;
            }
        }
        i += 1;
    }
    i
}

fn scan_bash_flag_word(
    bytes: &[u8],
    start: usize,
    spans: &mut Vec<LexSpan>,
    in_env_cmd: bool,
    env_skip_next_arg: &mut bool,
) -> usize {
    let len = bytes.len();
    let mut i = start;
    while i < len
        && !bytes[i].is_ascii_whitespace()
        && !matches!(bytes[i], b';' | b'&' | b'|' | b'(' | b')' | b'<' | b'>')
    {
        let b = bytes[i];
        if b == b'\\' && i + 1 < len {
            i += 2;
            continue;
        }
        if b == b'"' {
            i = scan_bash_double_quoted(bytes, i + 1, spans);
            continue;
        }
        if b == b'\'' {
            let mut end = i + 1;
            while end < len && bytes[end] != b'\'' {
                end += 1;
            }
            push_span(spans, i + 1, end, LexKind::StringLiteral);
            i = (end + 1).min(len);
            continue;
        }
        if b == b'$' {
            if bytes.get(i + 1) == Some(&b'\'') {
                i = scan_bash_ansi_c_quote(bytes, i + 2, spans);
            } else if bytes.get(i + 1) == Some(&b'"') {
                i = scan_bash_double_quoted(bytes, i + 2, spans);
            } else {
                i = consume_bash_expansion(bytes, i, false);
            }
            continue;
        }
        i += 1;
    }
    if in_env_cmd {
        let word = &bytes[start..i];
        if matches!(word, b"-u" | b"--unset" | b"-C" | b"--chdir" | b"-S") {
            *env_skip_next_arg = true;
        }
    }
    i
}

fn lex_bash(bytes: &[u8], spans: &mut Vec<LexSpan>, test_ranges: &mut Vec<(u32, u32)>) {
    let len = bytes.len();
    let mut i = 0usize;
    let mut brace_depth = 0usize;
    let mut paren_depth = 0usize;
    let mut pending_test_start: Option<u32> = None;
    let mut active_tests: Vec<(usize, u32)> = Vec::new();
    let mut active_paren_tests: Vec<(usize, u32)> = Vec::new();
    let mut pending_heredocs: Vec<PendingHeredoc> = Vec::new();
    let mut in_cmd_prefix = true;
    let mut in_decl_builtin = false;
    let mut in_env_cmd = false;
    let mut env_skip_next_arg = false;

    while i < len {
        let b = bytes[i];
        if b == b'\n' {
            i += 1;
            if !pending_heredocs.is_empty() {
                for hd in pending_heredocs.drain(..) {
                    i = consume_bash_heredoc(bytes, i, &hd, spans);
                }
            }
            in_cmd_prefix = true;
            in_decl_builtin = false;
            in_env_cmd = false;
            env_skip_next_arg = false;
            continue;
        }
        if matches!(b, b';' | b'&' | b'|') {
            in_cmd_prefix = true;
            in_decl_builtin = false;
            in_env_cmd = false;
            env_skip_next_arg = false;
            pending_test_start = None;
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
            in_cmd_prefix = true;
            continue;
        }
        if b == b'{' {
            brace_depth += 1;
            if let Some(start) = pending_test_start.take() {
                active_tests.push((brace_depth, start));
            }
            in_cmd_prefix = true;
            in_decl_builtin = false;
            in_env_cmd = false;
            env_skip_next_arg = false;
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
            pending_test_start = None;
            in_cmd_prefix = true;
            in_decl_builtin = false;
            in_env_cmd = false;
            env_skip_next_arg = false;
            i += 1;
            continue;
        }
        if b == b'('
            && bytes.get(i + 1) == Some(&b'(')
            && pending_test_start.is_none()
        {
            i = consume_bash_arith_cmd(bytes, i, spans);
            in_cmd_prefix = false;
            in_decl_builtin = false;
            in_env_cmd = false;
            env_skip_next_arg = false;
            continue;
        }
        if b == b'(' {
            paren_depth += 1;
            if let Some(start) = pending_test_start.take() {
                active_paren_tests.push((paren_depth, start));
            }
            in_cmd_prefix = true;
            in_decl_builtin = false;
            in_env_cmd = false;
            env_skip_next_arg = false;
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
            pending_test_start = None;
            in_cmd_prefix = false;
            in_decl_builtin = false;
            in_env_cmd = false;
            env_skip_next_arg = false;
            i += 1;
            continue;
        }

        // Non-brace/paren token clears any dangling function header test expectation
        pending_test_start = None;

        if b == b'<' && i + 1 < len && bytes[i + 1] == b'<' {
            if bytes.get(i + 2) == Some(&b'<') {
                i += 3;
                in_cmd_prefix = false;
                in_env_cmd = false;
                env_skip_next_arg = false;
                continue;
            }
            if let Some((hd, next_i)) = parse_bash_heredoc_op(bytes, i) {
                pending_heredocs.push(hd);
                in_cmd_prefix = false;
                in_env_cmd = false;
                env_skip_next_arg = false;
                i = next_i;
                continue;
            }
        }
        if b == b'\\' && i + 1 < len {
            if bytes[i + 1] == b'\n' && pending_heredocs.is_empty() {
                i += 2;
                continue;
            }
            in_cmd_prefix = false;
            in_decl_builtin = false;
            in_env_cmd = false;
            env_skip_next_arg = false;
            i += 2;
            continue;
        }
        if b == b'\'' {
            let mut end = i + 1;
            while end < len && bytes[end] != b'\'' {
                end += 1;
            }
            push_span(spans, i + 1, end, LexKind::StringLiteral);
            in_cmd_prefix = false;
            in_decl_builtin = false;
            in_env_cmd = false;
            env_skip_next_arg = false;
            i = (end + 1).min(len);
            continue;
        }
        if b == b'"' {
            i = scan_bash_double_quoted(bytes, i + 1, spans);
            in_cmd_prefix = false;
            in_decl_builtin = false;
            in_env_cmd = false;
            env_skip_next_arg = false;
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
            in_cmd_prefix = false;
            in_decl_builtin = false;
            in_env_cmd = false;
            env_skip_next_arg = false;
            i = (end + 1).min(len);
            continue;
        }
        if b == b'$' {
            if bytes.get(i + 1) == Some(&b'\'') {
                i = scan_bash_ansi_c_quote(bytes, i + 2, spans);
            } else if bytes.get(i + 1) == Some(&b'"') {
                i = scan_bash_double_quoted(bytes, i + 2, spans);
            } else {
                i = consume_bash_expansion(bytes, i, false);
            }
            in_cmd_prefix = false;
            in_decl_builtin = false;
            in_env_cmd = false;
            env_skip_next_arg = false;
            continue;
        }

        if env_skip_next_arg {
            i = scan_bash_flag_word(bytes, i, spans, false, &mut false);
            env_skip_next_arg = false;
            in_cmd_prefix = true;
            continue;
        }

        if (b == b'-' || b == b'+') && (in_cmd_prefix || in_decl_builtin) {
            i = scan_bash_flag_word(bytes, i, spans, in_env_cmd, &mut env_skip_next_arg);
            continue;
        }

        if (in_cmd_prefix || in_decl_builtin) && (b.is_ascii_alphabetic() || b == b'_') {
            let ident_start = i;
            let mut j = i + 1;
            while j < len && is_ident_byte(bytes[j]) {
                j += 1;
            }
            let ident = &bytes[ident_start..j];
            if j < len && bytes[j] == b'=' {
                i = scan_bash_assign_rhs(bytes, j + 1, spans);
                continue;
            }
            if j + 1 < len && bytes[j] == b'+' && bytes[j + 1] == b'=' {
                i = scan_bash_assign_rhs(bytes, j + 2, spans);
                continue;
            }
            if !in_decl_builtin {
                if matches!(
                    ident,
                    b"export" | b"local" | b"readonly" | b"declare" | b"typeset"
                ) {
                    in_decl_builtin = true;
                    in_cmd_prefix = false;
                    in_env_cmd = false;
                    i = j;
                    continue;
                }
                if ident == b"env" {
                    in_cmd_prefix = true;
                    in_env_cmd = true;
                    i = j;
                    continue;
                }
                if matches!(
                    ident,
                    b"if" | b"then" | b"elif" | b"else" | b"do" | b"time" | b"!"
                ) {
                    in_cmd_prefix = true;
                    in_env_cmd = false;
                    i = j;
                    continue;
                }
                if ident == b"function" {
                    let name_pos = skip_horizontal_ws(bytes, j);
                    if name_pos < len
                        && (bytes[name_pos].is_ascii_alphabetic() || bytes[name_pos] == b'_')
                    {
                        let mut nj = name_pos + 1;
                        while nj < len && is_ident_byte(bytes[nj]) {
                            nj += 1;
                        }
                        if bytes[name_pos..nj].starts_with(b"test_") {
                            pending_test_start = Some(ident_start as u32);
                            let after_name = skip_horizontal_ws(bytes, nj);
                            if bytes.get(after_name) == Some(&b'(') {
                                let after_open = skip_horizontal_ws(bytes, after_name + 1);
                                if bytes.get(after_open) == Some(&b')') {
                                    i = after_open + 1;
                                    continue;
                                }
                            }
                            i = nj;
                            continue;
                        }
                    }
                    in_cmd_prefix = false;
                    in_env_cmd = false;
                    i = j;
                    continue;
                }
                if ident.starts_with(b"test_") {
                    let after_name = skip_horizontal_ws(bytes, j);
                    if bytes.get(after_name) == Some(&b'(') {
                        let after_open = skip_horizontal_ws(bytes, after_name + 1);
                        if bytes.get(after_open) == Some(&b')') {
                            pending_test_start = Some(ident_start as u32);
                            i = after_open + 1;
                            continue;
                        }
                    }
                }
                in_cmd_prefix = false;
                in_env_cmd = false;
                i = j;
                continue;
            }
            // Bare variable name under `export FOO BAR=secret` keeps `in_decl_builtin = true`
            i = j;
            continue;
        }

        in_cmd_prefix = false;
        in_decl_builtin = false;
        in_env_cmd = false;
        env_skip_next_arg = false;
        i += 1;
    }

    if !pending_heredocs.is_empty() && i < len {
        for hd in pending_heredocs.drain(..) {
            i = consume_bash_heredoc(bytes, i, &hd, spans);
        }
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
        if b == b'$' && i + 1 < bytes.len() && is_bash_expansion_lead(bytes[i + 1]) {
            push_span(spans, seg_start, i, LexKind::StringLiteral);
            i = consume_bash_expansion(bytes, i, true);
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
        if b.is_ascii_whitespace() || matches!(b, b';' | b'&' | b'|' | b'(' | b')' | b'<' | b'>') {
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
            if bytes.get(i + 1) == Some(&b'\'') {
                i = scan_bash_ansi_c_quote(bytes, i + 2, spans);
            } else if bytes.get(i + 1) == Some(&b'"') {
                i = scan_bash_double_quoted(bytes, i + 2, spans);
            } else {
                i = consume_bash_expansion(bytes, i, false);
            }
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

fn consume_bash_expansion(bytes: &[u8], dollar_pos: usize, in_double_quotes: bool) -> usize {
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
                b'$' if bytes.get(i + 1) == Some(&b'\'') => {
                    i += 2;
                    while i < len {
                        if bytes[i] == b'\\' {
                            i = (i + 2).min(len);
                            continue;
                        }
                        if bytes[i] == b'\'' {
                            i += 1;
                            break;
                        }
                        i += 1;
                    }
                    continue;
                }
                b'"' => {
                    i = scan_escaped_quote(bytes, i + 1, b'"');
                    continue;
                }
                b'\'' if !in_double_quotes => {
                    let mut end = i + 1;
                    while end < len && bytes[end] != b'\'' && bytes[end] != b'\n' {
                        end += 1;
                    }
                    if end < len && bytes[end] == b'\'' {
                        i = end + 1;
                        continue;
                    }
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
        let mut sub_hds: Vec<PendingHeredoc> = Vec::new();
        let mut dummy_spans = Vec::new();
        while i < len && depth > 0 {
            match bytes[i] {
                b'\n' => {
                    i += 1;
                    if !sub_hds.is_empty() {
                        for hd in sub_hds.drain(..) {
                            i = consume_bash_heredoc(bytes, i, &hd, &mut dummy_spans);
                        }
                    }
                    continue;
                }
                b'\\' if i + 1 < len => {
                    i += 2;
                    continue;
                }
                b'#' if i == dollar_pos + 2
                    || matches!(
                        bytes[i - 1],
                        b' ' | b'\t' | b'\n' | b'\r' | b';' | b'&' | b'|' | b'('
                    ) =>
                {
                    i = scan_line_comment(bytes, i + 1);
                    continue;
                }
                b'<' if i + 1 < len && bytes[i + 1] == b'<' => {
                    if bytes.get(i + 2) == Some(&b'<') {
                        i += 3;
                        continue;
                    }
                    if let Some((hd, next_i)) = parse_bash_heredoc_op(bytes, i) {
                        sub_hds.push(hd);
                        i = next_i;
                        continue;
                    }
                }
                b'(' if bytes.get(i + 1) == Some(&b'(') => {
                    i = consume_bash_arith_cmd(bytes, i, &mut dummy_spans);
                    continue;
                }
                b'(' => depth += 1,
                b')' => depth -= 1,
                b'$' if bytes.get(i + 1) == Some(&b'\'') => {
                    i += 2;
                    while i < len {
                        if bytes[i] == b'\\' {
                            i = (i + 2).min(len);
                            continue;
                        }
                        if bytes[i] == b'\'' {
                            i += 1;
                            break;
                        }
                        i += 1;
                    }
                    continue;
                }
                b'"' => {
                    i = scan_escaped_quote(bytes, i + 1, b'"');
                    continue;
                }
                b'\'' => {
                    let mut end = i + 1;
                    while end < len && bytes[end] != b'\'' {
                        end += 1;
                    }
                    if end < len && bytes[end] == b'\'' {
                        i = end + 1;
                        continue;
                    }
                }
                _ => {}
            }
            i += 1;
        }
        return i;
    }
    if is_ident_byte(next) {
        let mut i = dollar_pos + 2;
        while i < len && is_ident_byte(bytes[i]) {
            i += 1;
        }
        return i;
    }
    if is_bash_expansion_lead(next) {
        return dollar_pos + 2;
    }
    dollar_pos + 1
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

    #[test]
    fn red_team_v241_lexer_regressions() {
        // 1. TSX: </tag>, }/>, JSX Don't contraction, <Select<Opt> />, <T,>() =>, if (ok) /"/, count++ / 2, ASI declare
        let tsx = concat!(
            "export const Login = () => <div><span>Auth</span><Form api_key=\"TsxTagSecret!2026\" /></div>;\n",
            "export const BadgeRow = () => <><Badge count={n}/><Api api_key=\"TsxExprSecret!2026\" /></>;\n",
            "export function Warning() { return <p>Don't leak keys</p>; }\n",
            "export const after_jsx = 'TsxAfterApos!2026';\n",
            "const f = <T,>(x: T) => x;\n",
            "export const after_gen = \"TsxAfterGen!2026\";\n",
            "if (ok) /\"/.test(s);\n",
            "export const after_cond_regex = \"TsxAfterCond!2026\";\n",
            "const r = count++ / 2; const api_key = \"TsxPostfixDiv!2026\"; // ok\n",
            "declare function test_login(x: string): void\n",
            "export function prod_login() { const secret = \"TsxProdAfterDeclare!2026\"; }\n",
        );
        let tsx_map = AstContextMap::parse_if_supported("tsx", tsx).unwrap();
        for needle in [
            "TsxTagSecret!2026",
            "TsxExprSecret!2026",
            "TsxAfterApos!2026",
            "TsxAfterGen!2026",
            "TsxAfterCond!2026",
            "TsxPostfixDiv!2026",
            "TsxProdAfterDeclare!2026",
        ] {
            let pos = tsx.find(needle).unwrap();
            assert_eq!(
                tsx_map.classify_span(tsx, pos, pos + needle.len(), false),
                AstContext::StringLiteralAssignment,
                "TSX secret `{needle}` was dropped!"
            );
        }

        // 2. Bash: IFS=$'\n\t', trailing $", $() with # don't, declare -x, multi-export, env prefix, <<EOF, <<'EOF', test subshell
        let sh = concat!(
            "#!/usr/bin/env bash\n",
            "set -euo pipefail\n",
            "IFS=$'\\n\\t'\n",
            "echo 'starting deploy'\n",
            "export API_KEY='ShAfterIfs!2026'\n",
            "echo \"cost: 5$\"\n",
            "export DB_PASS=\"ShTrailingDollar!2026$\"\n",
            "OUT=$(\n  # don't fail\n  echo ok\n)\n",
            "export SUB_KEY='ShAfterCmdSub!2026'\n",
            "declare -x DECL_KEY=ShDeclareX!2026\n",
            "export ENV=prod MULTI_PW=ShMultiExport!2026\n",
            "ENV=prod INLINE_PW=ShInlineEnv!2026 ./start.sh\n",
            "env -i ENV_CMD_PW=ShEnvCmd!2026 ./start.sh\n",
            "cat <<EOF > /etc/app/cfg.yaml\n",
            "  Don't share credentials.\n",
            "  password: ShHeredocUnquoted!2026\n",
            "EOF\n",
            "export AFTER_EOF='ShAfterEof!2026'\n",
            "cat <<'EOF' > /app/.env\n",
            "API_KEY=\"ShHeredoc$Quoted!2026\"\n",
            "EOF\n",
            "test_env() ( echo \"ShSubshellTest!2026\" )\n",
            "prod_deploy() { export API_KEY=\"ShAfterSubshellTest!2026\"; }\n",
        );
        let sh_map = AstContextMap::parse_if_supported("sh", sh).unwrap();
        for needle in [
            "ShAfterIfs!2026",
            "ShTrailingDollar!2026$",
            "ShAfterCmdSub!2026",
            "ShDeclareX!2026",
            "ShMultiExport!2026",
            "ShInlineEnv!2026",
            "ShEnvCmd!2026",
            "ShHeredocUnquoted!2026",
            "ShAfterEof!2026",
            "ShHeredoc$Quoted!2026",
            "ShAfterSubshellTest!2026",
        ] {
            let pos = sh.find(needle).unwrap();
            assert_eq!(
                sh_map.classify_span(sh, pos, pos + needle.len(), false),
                AstContext::StringLiteralAssignment,
                "Bash secret `{needle}` was dropped!"
            );
        }
        let sub_t = sh.find("ShSubshellTest!2026").unwrap();
        assert_eq!(
            sh_map.classify_span(sh, sub_t, sub_t + "ShSubshellTest!2026".len(), false),
            AstContext::TestScope
        );

        // 3. Rust: #[doc = r#"C:\Users\"#], r#"See "foo]bar""#, #[serde(rename = "latest")], #[cfg(not(test))], #[cfg(test)] macro_rules!
        let rs = r###"
#[doc = r#"C:\Users\"#]
#[doc = r#"See "foo]bar" details"#]
struct Settings {
    #[serde(rename = "latest")]
    tag: String,
}
#[cfg(not(test))]
pub fn prod_cfg() { let k1 = "RsProdAfterAttrs!2026"; }
#[cfg(test)]
macro_rules! test_tag { () => { "RsMacroTest!2026" } }
pub fn prod_after_macro() { let k2 = "RsProdAfterMacro!2026"; }
"###;
        let rs_map = AstContextMap::parse_if_supported("rs", rs).unwrap();
        for needle in ["RsProdAfterAttrs!2026", "RsProdAfterMacro!2026"] {
            let pos = rs.find(needle).unwrap();
            assert_eq!(
                rs_map.classify_span(rs, pos, pos + needle.len(), false),
                AstContext::StringLiteralAssignment,
                "Rust secret `{needle}` was dropped!"
            );
        }

        // 4. Python: format-spec fill char `'`, PEP 701 comment inside f""", nested f-string literal, 8-col tab
        let py = concat!(
            "banner = f\"{title:'^20}\"\n",
            "api_key = \"PyAfterFmtFill!2026\"\n",
            "msg = f\"\"\"{\n    x  # don't break\n}\"\"\"\n",
            "after_pep701 = 'PyAfterPep701!2026'\n",
            "url = f\"https://api.example.com?{urlencode({'api_key': 'PyFstringInner!2026'})}\"\n",
        );
        let py_map = AstContextMap::parse_if_supported("py", py).unwrap();
        for needle in ["PyAfterFmtFill!2026", "PyAfterPep701!2026", "PyFstringInner!2026"] {
            let pos = py.find(needle).unwrap();
            assert_eq!(
                py_map.classify_span(py, pos, pos + needle.len(), false),
                AstContext::StringLiteralAssignment,
                "Python secret `{needle}` was dropped!"
            );
        }

        // 5. Go: bodyless forward decl `func TestVectorHash(...)` does not leak into `func ProdInit()`
        let go = concat!(
            "package main\n",
            "//go:noescape\n",
            "func TestVectorHash(b []byte) uint64\n",
            "func ProdInit() { api_key := \"GoProdAfterStub!2026\" }\n",
        );
        let go_map = AstContextMap::parse_if_supported("go", go).unwrap();
        let go_pos = go.find("GoProdAfterStub!2026").unwrap();
        assert_eq!(
            go_map.classify_span(go, go_pos, go_pos + "GoProdAfterStub!2026".len(), false),
            AstContext::StringLiteralAssignment
        );
    }

    #[test]
    fn red_team_v241_wave2_edge_cases() {
        // 1. TSX generic arrow prop, object/multiline return, arrow constraint, multiline JSX attr, `1 / /"/`, declare namespace
        let tsx2 = concat!(
            "export const Picker = () => <Select<(x: string) => void> onChange={() => {}} />;\n",
            "export const k1 = \"TsxWave2ArrowProp!2026\";\n",
            "const makeCfg = <T,>(x: T): { val: T } => ({ val: x });\n",
            "export const k2 = \"TsxWave2ObjRet!2026\";\n",
            "const fnC = <T extends (s: string) => number>(x: T): {\n  n: T\n} => ({ n: x });\n",
            "export const k3 = \"TsxWave2ArrowConst!2026\";\n",
            "export const Banner = () => (\n  <Tooltip\n    title=\"Don't\n    share\"\n    apiKey=\"TsxWave2MultiAttr!2026\"\n  />\n);\n",
            "const x = 1 / /\"/.source.length, k4 = \"TsxWave2DivRegex!2026\";\n",
            "declare namespace N {\n  function test_stub(): void\n}\n",
            "if (isProd) {\n  const k5 = \"TsxWave2AfterDeclareNs!2026\";\n}\n",
        );
        let tsx2_map = AstContextMap::parse_if_supported("tsx", tsx2).unwrap();
        for needle in [
            "TsxWave2ArrowProp!2026",
            "TsxWave2ObjRet!2026",
            "TsxWave2ArrowConst!2026",
            "TsxWave2MultiAttr!2026",
            "TsxWave2DivRegex!2026",
            "TsxWave2AfterDeclareNs!2026",
        ] {
            let pos = tsx2.find(needle).unwrap();
            assert_eq!(
                tsx2_map.classify_span(tsx2, pos, pos + needle.len(), false),
                AstContext::StringLiteralAssignment,
                "Wave2 TSX secret `{needle}` was dropped!"
            );
        }

        // 2. Bash arithmetic `(( 1 << 8 ))`, `MSG="${GREETING:-Don't worry}"`, `$(cat <<EOF\nDon't\nEOF)`, `+=`, `env --chdir`, `env -u`
        let sh2 = concat!(
            "(( mask = 1 << 8 ))\n",
            "export API_KEY='ShWave2$Arith2026'\n",
            "MSG=\"${GREETING:-Don't worry}\"\n",
            "export K_PARAM=\"ShWave2ParamApos!2026\"\n",
            "OUT=$(cat <<EOF\nDon't fail\nEOF\n)\n",
            "export K_SUB=\"ShWave2SubHd!2026\"\n",
            "export NOTE+=\"a b\"\n",
            "export K_PLUSEQ=\"ShWave2PlusEq!2026\"\n",
            "env --chdir=\"/tmp/my dir\" API_KEY=\"ShWave2EnvChdir!2026\"\n",
            "env -u VAR API_KEY=ShWave2EnvUnset2026 ./app\n",
        );
        let sh2_map = AstContextMap::parse_if_supported("sh", sh2).unwrap();
        for needle in [
            "ShWave2$Arith2026",
            "ShWave2ParamApos!2026",
            "ShWave2SubHd!2026",
            "ShWave2PlusEq!2026",
            "ShWave2EnvChdir!2026",
            "ShWave2EnvUnset2026",
        ] {
            let pos = sh2.find(needle).unwrap();
            assert_eq!(
                sh2_map.classify_span(sh2, pos, pos + needle.len(), false),
                AstContext::StringLiteralAssignment,
                "Wave2 Bash secret `{needle}` was dropped!"
            );
        }

        // 3. Python `\{` inside raw/normal f-strings
        let py2 = concat!(
            "x = rf\"\\{\"a\"}\"; api_key = \"PyWave2RfBrace!2026\"\n",
            "msg = rf\"\"\"\\{\"\"\"a\"\"\"}\"\"\"\n",
            "k2 = \"PyWave2TripleRf!2026\"\n",
        );
        let py2_map = AstContextMap::parse_if_supported("py", py2).unwrap();
        for needle in ["PyWave2RfBrace!2026", "PyWave2TripleRf!2026"] {
            let pos = py2.find(needle).unwrap();
            assert_eq!(
                py2_map.classify_span(py2, pos, pos + needle.len(), false),
                AstContext::StringLiteralAssignment,
                "Wave2 Python secret `{needle}` was dropped!"
            );
        }

        // 4. Deeply nested Python f-string format specs (500 levels) must never overflow stack
        let mut deep_fstring = String::from("s = f\"");
        for _ in 0..500 {
            deep_fstring.push_str("{x:");
        }
        for _ in 0..500 {
            deep_fstring.push('}');
        }
        deep_fstring.push_str("\"\n");
        let _ = AstContextMap::parse_if_supported("py", &deep_fstring);
    }
}

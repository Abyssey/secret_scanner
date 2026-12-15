//! Pure-Rust single-pass syntax & test-scope context classifier (zero C FFI, zero unsafe).
//!
//! Classifies comments, string literals (excluding template/f-string/bash expansions),
//! non-literal identifiers/type annotations, and unit-test scopes in O(log N) lookup time.

mod bash;
mod go_lang;
mod js_ts;
mod python;
mod rust_lang;

#[cfg(test)]
#[allow(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::wildcard_imports
)]
mod tests;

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
pub(super) enum LexKind {
    Comment,
    StringLiteral,
    BashAssignValue,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct LexSpan {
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
            Lang::JsTs { jsx } => js_ts::lex_js_ts(bytes, jsx, &mut spans, &mut test_ranges),
            Lang::Python => python::lex_python(bytes, &mut spans, &mut test_ranges),
            Lang::Rust => rust_lang::lex_rust(bytes, &mut spans, &mut test_ranges),
            Lang::Go => go_lang::lex_go(bytes, &mut spans, &mut test_ranges),
            Lang::Bash => bash::lex_bash(bytes, &mut spans, &mut test_ranges),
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
        let idx = self
            .test_ranges
            .partition_point(|&(_, r_end)| r_end <= start);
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

pub(super) fn push_span(spans: &mut Vec<LexSpan>, start: usize, end: usize, kind: LexKind) {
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
pub(super) fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

pub(super) fn scan_line_comment(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    while i < bytes.len() && bytes[i] != b'\n' {
        i += 1;
    }
    i
}

pub(super) fn scan_c_block_comment(bytes: &[u8], start: usize, nested: bool) -> usize {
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

pub(super) fn scan_escaped_quote(bytes: &[u8], start_after_quote: usize, quote: u8) -> usize {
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

pub(super) fn scan_single_line_quote(
    bytes: &[u8],
    start_after_quote: usize,
    quote: u8,
) -> (usize, usize) {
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

pub(super) fn skip_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

pub(super) fn skip_horizontal_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
        i += 1;
    }
    i
}

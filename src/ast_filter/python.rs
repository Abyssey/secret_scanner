use super::{LexKind, LexSpan, is_ident_byte, push_span, scan_line_comment, skip_horizontal_ws};

const MAX_PYTHON_FSTRING_DEPTH: usize = 64;

#[derive(Clone, Copy)]
struct PyStrOpts {
    quote: u8,
    is_triple: bool,
    is_fstring: bool,
    is_raw: bool,
    depth: usize,
}

struct PythonLexer<'a> {
    bytes: &'a [u8],
    i: usize,
    at_line_start: bool,
    line_indent: usize,
    line_start_offset: usize,
    paren_depth: usize,
    active_test: Option<(usize, u32)>,
    last_non_blank_line_end: usize,
}

impl<'a> PythonLexer<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            i: 0,
            at_line_start: true,
            line_indent: 0,
            line_start_offset: 0,
            paren_depth: 0,
            active_test: None,
            last_non_blank_line_end: 0,
        }
    }

    fn run(mut self, spans: &mut Vec<LexSpan>, test_ranges: &mut Vec<(u32, u32)>) {
        let len = self.bytes.len();
        while self.i < len {
            let b = self.bytes[self.i];
            if self.at_line_start && self.step_line_start(b, test_ranges) {
                continue;
            }
            if b == b'\n' {
                self.last_non_blank_line_end = self.i;
                self.i += 1;
                self.at_line_start = true;
                self.line_indent = 0;
                self.line_start_offset = self.i;
                continue;
            }
            if b == b'#' {
                let end = scan_line_comment(self.bytes, self.i + 1);
                push_span(spans, self.i, end, LexKind::Comment);
                self.i = end;
                continue;
            }
            if let Some((q_pos, is_fstring, is_raw)) = try_python_string_prefix(self.bytes, self.i)
            {
                let quote = self.bytes[q_pos];
                let is_triple = q_pos + 2 < len
                    && self.bytes[q_pos + 1] == quote
                    && self.bytes[q_pos + 2] == quote;
                self.i = scan_python_string(
                    self.bytes,
                    q_pos,
                    PyStrOpts {
                        quote,
                        is_triple,
                        is_fstring,
                        is_raw,
                        depth: 0,
                    },
                    spans,
                );
                self.last_non_blank_line_end = self.i;
                continue;
            }
            if matches!(b, b'(' | b'[' | b'{') {
                self.paren_depth += 1;
            } else if matches!(b, b')' | b']' | b'}') {
                self.paren_depth = self.paren_depth.saturating_sub(1);
            } else if b.is_ascii_alphabetic() || b == b'_' {
                self.step_ident();
                continue;
            } else if !b.is_ascii_whitespace() {
                self.last_non_blank_line_end = self.i + 1;
            }
            self.i += 1;
        }
        if let Some((_, test_start)) = self.active_test {
            test_ranges.push((test_start, len as u32));
        }
    }

    fn step_line_start(&mut self, b: u8, test_ranges: &mut Vec<(u32, u32)>) -> bool {
        match b {
            b' ' => {
                self.line_indent += 1;
                self.i += 1;
                true
            }
            b'\t' => {
                self.line_indent = (self.line_indent / 8 + 1) * 8;
                self.i += 1;
                true
            }
            b'\r' => {
                self.i += 1;
                true
            }
            b'\n' => {
                self.i += 1;
                self.line_start_offset = self.i;
                self.line_indent = 0;
                true
            }
            _ => {
                self.at_line_start = false;
                if b != b'#'
                    && self.paren_depth == 0
                    && let Some((test_indent, test_start)) = self.active_test
                    && self.line_indent <= test_indent
                {
                    test_ranges.push((test_start, self.last_non_blank_line_end as u32));
                    self.active_test = None;
                }
                false
            }
        }
    }

    fn step_ident(&mut self) {
        let len = self.bytes.len();
        let ident_start = self.i;
        let mut j = self.i + 1;
        while j < len && is_ident_byte(self.bytes[j]) {
            j += 1;
        }
        let ident = &self.bytes[ident_start..j];
        if self.paren_depth == 0
            && self.active_test.is_none()
            && (ident == b"def" || ident == b"async")
        {
            let mut fn_kw_end = j;
            let mut matched_def = ident == b"def";
            if ident == b"async" {
                let after_async = skip_horizontal_ws(self.bytes, j);
                if self.bytes.get(after_async..after_async + 3) == Some(b"def")
                    && self
                        .bytes
                        .get(after_async + 3)
                        .is_some_and(|c| c.is_ascii_whitespace())
                {
                    matched_def = true;
                    fn_kw_end = after_async + 3;
                }
            }
            if matched_def {
                let name_pos = skip_horizontal_ws(self.bytes, fn_kw_end);
                if name_pos < len
                    && (self.bytes[name_pos].is_ascii_alphabetic() || self.bytes[name_pos] == b'_')
                {
                    let mut nj = name_pos + 1;
                    while nj < len && is_ident_byte(self.bytes[nj]) {
                        nj += 1;
                    }
                    if self.bytes[name_pos..nj].starts_with(b"test_") {
                        self.active_test = Some((self.line_indent, self.line_start_offset as u32));
                    }
                }
            }
        }
        self.last_non_blank_line_end = j;
        self.i = j;
    }
}

pub(super) fn lex_python(
    bytes: &[u8],
    spans: &mut Vec<LexSpan>,
    test_ranges: &mut Vec<(u32, u32)>,
) {
    PythonLexer::new(bytes).run(spans, test_ranges);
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
    opts: PyStrOpts,
    spans: &mut Vec<LexSpan>,
) -> usize {
    if opts.depth >= MAX_PYTHON_FSTRING_DEPTH {
        return bytes.len();
    }
    let delim_len = if opts.is_triple { 3 } else { 1 };
    let mut seg_start = quote_pos + delim_len;
    let mut i = seg_start;

    while i < bytes.len() {
        let b = bytes[i];
        if !opts.is_triple && b == b'\n' {
            push_span(spans, seg_start, i, LexKind::StringLiteral);
            return i;
        }
        if b == b'\\' {
            i = advance_py_escape(bytes, i, opts.is_triple, opts.is_fstring, opts.is_raw);
            continue;
        }
        if b == opts.quote {
            if !opts.is_triple {
                push_span(spans, seg_start, i, LexKind::StringLiteral);
                return i + 1;
            }
            if i + 2 < bytes.len() && bytes[i + 1] == opts.quote && bytes[i + 2] == opts.quote {
                push_span(spans, seg_start, i, LexKind::StringLiteral);
                return i + 3;
            }
        }
        if opts.is_fstring && b == b'{' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                i += 2;
                continue;
            }
            push_span(spans, seg_start, i, LexKind::StringLiteral);
            i = scan_python_fstring_expr(bytes, i + 1, opts.is_triple, opts.depth + 1, spans);
            seg_start = i;
            continue;
        }
        i += 1;
    }
    push_span(spans, seg_start, bytes.len(), LexKind::StringLiteral);
    bytes.len()
}

fn advance_py_escape(
    bytes: &[u8],
    i: usize,
    is_triple: bool,
    is_fstring: bool,
    is_raw: bool,
) -> usize {
    if (is_fstring && bytes.get(i + 1) == Some(&b'{'))
        || (!is_triple && is_raw && i + 1 < bytes.len() && bytes[i + 1] == b'\n')
    {
        i + 1
    } else if !is_triple
        && is_raw
        && i + 2 < bytes.len()
        && bytes[i + 1] == b'\r'
        && bytes[i + 2] == b'\n'
    {
        i + 2
    } else if !is_raw && i + 2 < bytes.len() && bytes[i + 1] == b'\r' && bytes[i + 2] == b'\n' {
        i + 3
    } else {
        (i + 2).min(bytes.len())
    }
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
                PyStrOpts {
                    quote,
                    is_triple: inner_triple,
                    is_fstring: is_inner_f,
                    is_raw: is_inner_raw,
                    depth: depth + 1,
                },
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

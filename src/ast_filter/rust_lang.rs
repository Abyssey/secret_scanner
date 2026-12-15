use super::{
    LexKind, LexSpan, is_ident_byte, push_span, scan_c_block_comment, scan_escaped_quote,
    scan_line_comment, scan_single_line_quote, skip_ws,
};

struct RustLexer<'a> {
    bytes: &'a [u8],
    i: usize,
    brace_depth: usize,
    pending_test_attr: bool,
    pending_test_start: Option<u32>,
    pending_item_depth: bool,
    active_test_braces: Vec<(usize, u32)>,
}

impl<'a> RustLexer<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            i: 0,
            brace_depth: 0,
            pending_test_attr: false,
            pending_test_start: None,
            pending_item_depth: false,
            active_test_braces: Vec::new(),
        }
    }

    fn run(mut self, spans: &mut Vec<LexSpan>, test_ranges: &mut Vec<(u32, u32)>) {
        while self.i < self.bytes.len() {
            if self.try_step_comment_or_literal(spans) {
                continue;
            }
            let len = self.bytes.len();
            let b = self.bytes[self.i];
            if b == b'#' && self.i + 1 < len {
                let after_ws = skip_ws(self.bytes, self.i + 1);
                if after_ws < len && self.bytes[after_ws] == b'[' {
                    let attr_end = scan_rust_attr(self.bytes, after_ws);
                    if after_ws + 1 < attr_end
                        && is_rust_test_attr(&self.bytes[after_ws + 1..attr_end.saturating_sub(1)])
                    {
                        self.pending_test_attr = true;
                        self.pending_test_start.get_or_insert(self.i as u32);
                    }
                    self.i = attr_end;
                    continue;
                }
            }
            if b == b'{' {
                self.handle_brace_open();
            } else if b == b'}' {
                self.handle_brace_close(test_ranges);
            } else if matches!(b, b';' | b',' | b'!') {
                self.clear_pending();
                self.i += 1;
            } else if b.is_ascii_alphabetic() || b == b'_' {
                self.handle_ident();
            } else {
                self.i += 1;
            }
        }
    }

    fn try_step_comment_or_literal(&mut self, spans: &mut Vec<LexSpan>) -> bool {
        let len = self.bytes.len();
        let b = self.bytes[self.i];
        if b == b'/' && self.i + 1 < len && self.bytes[self.i + 1] == b'/' {
            let end = scan_line_comment(self.bytes, self.i + 2);
            push_span(spans, self.i, end, LexKind::Comment);
            self.i = end;
            return true;
        }
        if b == b'/' && self.i + 1 < len && self.bytes[self.i + 1] == b'*' {
            let end = scan_c_block_comment(self.bytes, self.i, true);
            push_span(spans, self.i, end, LexKind::Comment);
            self.i = end;
            return true;
        }
        if (b == b'r'
            || ((b == b'b' || b == b'c') && self.i + 1 < len && self.bytes[self.i + 1] == b'r'))
            && (self.i == 0 || !is_ident_byte(self.bytes[self.i - 1]))
            && let Some((lit_start, lit_end, close_end)) =
                try_scan_rust_raw_string(self.bytes, self.i)
        {
            push_span(spans, lit_start, lit_end, LexKind::StringLiteral);
            self.i = close_end;
            return true;
        }
        if b == b'"'
            || ((b == b'b' || b == b'c')
                && self.i + 1 < len
                && self.bytes[self.i + 1] == b'"'
                && (self.i == 0 || !is_ident_byte(self.bytes[self.i - 1])))
        {
            let q_pos = if b == b'"' { self.i } else { self.i + 1 };
            let close = scan_escaped_quote(self.bytes, q_pos + 1, b'"');
            let lit_end = if close > q_pos + 1 && self.bytes[close - 1] == b'"' {
                close - 1
            } else {
                close
            };
            push_span(spans, q_pos + 1, lit_end, LexKind::StringLiteral);
            self.i = close;
            return true;
        }
        if b == b'b'
            && self.i + 1 < len
            && self.bytes[self.i + 1] == b'\''
            && (self.i == 0 || !is_ident_byte(self.bytes[self.i - 1]))
        {
            self.i = scan_rust_char_or_lifetime(self.bytes, self.i + 1);
            return true;
        }
        if b == b'\'' {
            self.i = scan_rust_char_or_lifetime(self.bytes, self.i);
            return true;
        }
        false
    }

    fn clear_pending(&mut self) {
        self.pending_test_attr = false;
        self.pending_test_start = None;
        self.pending_item_depth = false;
    }

    fn handle_brace_open(&mut self) {
        self.brace_depth += 1;
        if self.pending_item_depth {
            self.pending_item_depth = false;
            if let Some(start) = self.pending_test_start.take() {
                self.active_test_braces.push((self.brace_depth, start));
            }
            self.pending_test_attr = false;
        } else {
            self.pending_test_attr = false;
            self.pending_test_start = None;
        }
        self.i += 1;
    }

    fn handle_brace_close(&mut self, test_ranges: &mut Vec<(u32, u32)>) {
        while let Some(&(d, start)) = self.active_test_braces.last() {
            if d == self.brace_depth {
                self.active_test_braces.pop();
                test_ranges.push((start, (self.i + 1) as u32));
            } else {
                break;
            }
        }
        self.brace_depth = self.brace_depth.saturating_sub(1);
        self.clear_pending();
        self.i += 1;
    }

    fn handle_ident(&mut self) {
        let len = self.bytes.len();
        let ident_start = self.i;
        let mut j = self.i + 1;
        while j < len && is_ident_byte(self.bytes[j]) {
            j += 1;
        }
        let ident = &self.bytes[ident_start..j];
        match ident {
            b"pub" => {
                let after_pub = skip_ws(self.bytes, j);
                if self.bytes.get(after_pub) == Some(&b'(') {
                    j = skip_rust_balanced_parens(self.bytes, after_pub);
                }
            }
            b"async" | b"unsafe" | b"const" | b"default" => {}
            b"extern" => {
                let after_ext = skip_ws(self.bytes, j);
                if self.bytes.get(after_ext) == Some(&b'"') {
                    let (_, close) = scan_single_line_quote(self.bytes, after_ext + 1, b'"');
                    j = close;
                }
            }
            b"fn" => {
                let name_pos = skip_ws(self.bytes, j);
                let mut is_test_name = false;
                if name_pos < len
                    && (self.bytes[name_pos].is_ascii_alphabetic() || self.bytes[name_pos] == b'_')
                {
                    let mut nj = name_pos + 1;
                    while nj < len && is_ident_byte(self.bytes[nj]) {
                        nj += 1;
                    }
                    is_test_name = self.bytes[name_pos..nj].starts_with(b"test_");
                }
                if self.pending_test_attr || is_test_name {
                    self.pending_item_depth = true;
                    self.pending_test_start.get_or_insert(ident_start as u32);
                }
            }
            b"mod" if self.pending_test_attr => {
                self.pending_item_depth = true;
                self.pending_test_start.get_or_insert(ident_start as u32);
            }
            _ => {
                if !self.pending_item_depth {
                    self.pending_test_attr = false;
                    self.pending_test_start = None;
                }
            }
        }
        self.i = j;
    }
}

pub(super) fn lex_rust(bytes: &[u8], spans: &mut Vec<LexSpan>, test_ranges: &mut Vec<(u32, u32)>) {
    RustLexer::new(bytes).run(spans, test_ranges);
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
    if after + 1 < bytes.len() && bytes[after + 1] == b'\'' {
        return after + 2;
    }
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
        if b == b'b'
            && i + 1 < bytes.len()
            && bytes[i + 1] == b'\''
            && (i == 0 || !is_ident_byte(bytes[i - 1]))
        {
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

fn skip_ws_and_rust_cmts(bytes: &[u8], mut p: usize) -> usize {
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
}

fn is_rust_test_attr(attr_inner: &[u8]) -> bool {
    let len = attr_inner.len();
    let mut i = skip_ws_and_rust_cmts(attr_inner, 0);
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
        i = skip_ws_and_rust_cmts(attr_inner, i);
        if i + 1 < len && attr_inner[i] == b':' && attr_inner[i + 1] == b':' {
            i = skip_ws_and_rust_cmts(attr_inner, i + 2);
            if i < len && (attr_inner[i].is_ascii_alphabetic() || attr_inner[i] == b'_') {
                continue;
            }
        }
        break;
    }
    if seg_count == 1 && last_seg == b"cfg" {
        return attr_inner.get(i) == Some(&b'(') && cfg_predicate_has_test(attr_inner, i + 1);
    }
    last_seg == b"test"
        || last_seg == b"rstest"
        || last_seg == b"test_case"
        || last_seg.ends_with(b"_test")
}

fn cfg_predicate_has_test(attr_inner: &[u8], mut i: usize) -> bool {
    let len = attr_inner.len();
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
        match b {
            b'(' => {
                paren_depth += 1;
                prev_sep_ok = true;
                i += 1;
            }
            b')' => {
                if not_paren_depths.last() == Some(&paren_depth) {
                    not_paren_depths.pop();
                }
                paren_depth -= 1;
                prev_sep_ok = false;
                i += 1;
            }
            b',' => {
                prev_sep_ok = true;
                i += 1;
            }
            _ if b.is_ascii_alphabetic() || b == b'_' => {
                let s = i;
                while i < len && is_ident_byte(attr_inner[i]) {
                    i += 1;
                }
                let ident = &attr_inner[s..i];
                let after = skip_ws_and_rust_cmts(attr_inner, i);
                if ident == b"not" && attr_inner.get(after) == Some(&b'(') {
                    paren_depth += 1;
                    not_paren_depths.push(paren_depth);
                    prev_sep_ok = true;
                    i = after + 1;
                } else if ident == b"test"
                    && prev_sep_ok
                    && not_paren_depths.is_empty()
                    && !matches!(attr_inner.get(after), Some(&b'=') | Some(&b':'))
                {
                    return true;
                } else {
                    prev_sep_ok = false;
                }
            }
            _ => {
                prev_sep_ok = false;
                i += 1;
            }
        }
    }
    false
}

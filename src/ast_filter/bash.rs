use super::{
    LexKind, LexSpan, is_ident_byte, push_span, scan_escaped_quote, scan_line_comment,
    skip_horizontal_ws,
};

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
    push_span(
        spans,
        start_after_quote,
        bytes.len(),
        LexKind::StringLiteral,
    );
    bytes.len()
}

fn scan_backtick(bytes: &[u8], start_after_tick: usize) -> usize {
    let mut end = start_after_tick;
    while end < bytes.len() && bytes[end] != b'`' {
        if bytes[end] == b'\\' && end + 1 < bytes.len() {
            end += 2;
            continue;
        }
        end += 1;
    }
    (end + 1).min(bytes.len())
}

fn scan_single_quote_span(
    bytes: &[u8],
    start_after_quote: usize,
    spans: &mut Vec<LexSpan>,
) -> usize {
    let mut end = start_after_quote;
    while end < bytes.len() && bytes[end] != b'\'' {
        end += 1;
    }
    push_span(spans, start_after_quote, end, LexKind::StringLiteral);
    (end + 1).min(bytes.len())
}

fn scan_dollar_expr(bytes: &[u8], dollar_pos: usize, spans: &mut Vec<LexSpan>) -> usize {
    if bytes.get(dollar_pos + 1) == Some(&b'\'') {
        scan_bash_ansi_c_quote(bytes, dollar_pos + 2, spans)
    } else if bytes.get(dollar_pos + 1) == Some(&b'"') {
        scan_bash_double_quoted(bytes, dollar_pos + 2, spans)
    } else {
        consume_bash_expansion(bytes, dollar_pos, false)
    }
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
            i = (i + 1).min(len);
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
            i = (i + 1).min(len);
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
    (!delim.is_empty()).then_some((
        PendingHeredoc {
            delim,
            strip_tabs,
            quoted,
        },
        i,
    ))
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
            i = scan_backtick(slice, i + 1);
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
        let line_end =
            memchr::memchr(b'\n', &bytes[line_start..]).map_or(len, |rel| line_start + rel);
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
            i = scan_single_quote_span(bytes, i + 1, spans);
            continue;
        }
        if b == b'$' {
            i = scan_dollar_expr(bytes, i, spans);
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
            i = scan_single_quote_span(bytes, i + 1, spans);
            continue;
        }
        if b == b'$' {
            i = scan_dollar_expr(bytes, i, spans);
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

struct BashLexer<'a> {
    bytes: &'a [u8],
    i: usize,
    brace_depth: usize,
    paren_depth: usize,
    pending_test_start: Option<u32>,
    active_tests: Vec<(usize, u32)>,
    active_paren_tests: Vec<(usize, u32)>,
    pending_heredocs: Vec<PendingHeredoc>,
    in_cmd_prefix: bool,
    in_decl_builtin: bool,
    in_env_cmd: bool,
    env_skip_next_arg: bool,
}

impl<'a> BashLexer<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            i: 0,
            brace_depth: 0,
            paren_depth: 0,
            pending_test_start: None,
            active_tests: Vec::new(),
            active_paren_tests: Vec::new(),
            pending_heredocs: Vec::new(),
            in_cmd_prefix: true,
            in_decl_builtin: false,
            in_env_cmd: false,
            env_skip_next_arg: false,
        }
    }

    fn reset_cmd_word(&mut self, in_cmd_prefix: bool) {
        self.in_cmd_prefix = in_cmd_prefix;
        self.in_decl_builtin = false;
        self.in_env_cmd = false;
        self.env_skip_next_arg = false;
    }

    fn run(mut self, spans: &mut Vec<LexSpan>, test_ranges: &mut Vec<(u32, u32)>) {
        let len = self.bytes.len();
        while self.i < len {
            let b = self.bytes[self.i];
            if self.try_step_control_or_comment(b, spans, test_ranges) {
                continue;
            }
            self.pending_test_start = None;
            if self.try_step_redirection_or_quote(b, spans) {
                continue;
            }
            if self.env_skip_next_arg {
                self.i = scan_bash_flag_word(self.bytes, self.i, spans, false, &mut false);
                self.env_skip_next_arg = false;
                self.in_cmd_prefix = true;
                continue;
            }
            if (b == b'-' || b == b'+') && (self.in_cmd_prefix || self.in_decl_builtin) {
                self.i = scan_bash_flag_word(
                    self.bytes,
                    self.i,
                    spans,
                    self.in_env_cmd,
                    &mut self.env_skip_next_arg,
                );
                continue;
            }
            if (self.in_cmd_prefix || self.in_decl_builtin)
                && (b.is_ascii_alphabetic() || b == b'_')
            {
                self.step_ident(spans);
                continue;
            }
            self.reset_cmd_word(false);
            self.i += 1;
        }
        if !self.pending_heredocs.is_empty() && self.i < len {
            for hd in self.pending_heredocs.drain(..) {
                self.i = consume_bash_heredoc(self.bytes, self.i, &hd, spans);
            }
        }
    }

    fn try_step_control_or_comment(
        &mut self,
        b: u8,
        spans: &mut Vec<LexSpan>,
        test_ranges: &mut Vec<(u32, u32)>,
    ) -> bool {
        if b == b'\n' {
            self.i += 1;
            if !self.pending_heredocs.is_empty() {
                for hd in self.pending_heredocs.drain(..) {
                    self.i = consume_bash_heredoc(self.bytes, self.i, &hd, spans);
                }
            }
            self.reset_cmd_word(true);
            return true;
        }
        if matches!(b, b';' | b'&' | b'|') {
            self.reset_cmd_word(true);
            self.pending_test_start = None;
            self.i += 1;
            return true;
        }
        if matches!(b, b' ' | b'\t' | b'\r') {
            self.i += 1;
            return true;
        }
        if b == b'#'
            && (self.i == 0
                || matches!(
                    self.bytes[self.i - 1],
                    b' ' | b'\t' | b'\n' | b'\r' | b';' | b'&' | b'|' | b'(' | b')' | b'{'
                ))
        {
            let end = scan_line_comment(self.bytes, self.i + 1);
            push_span(spans, self.i, end, LexKind::Comment);
            self.i = end;
            self.in_cmd_prefix = true;
            return true;
        }
        self.try_step_braces_or_parens(b, spans, test_ranges)
    }

    fn try_step_braces_or_parens(
        &mut self,
        b: u8,
        spans: &mut Vec<LexSpan>,
        test_ranges: &mut Vec<(u32, u32)>,
    ) -> bool {
        match b {
            b'{' => {
                self.brace_depth += 1;
                if let Some(start) = self.pending_test_start.take() {
                    self.active_tests.push((self.brace_depth, start));
                }
                self.reset_cmd_word(true);
                self.i += 1;
                true
            }
            b'}' => {
                while let Some(&(d, start)) = self.active_tests.last() {
                    if d == self.brace_depth {
                        self.active_tests.pop();
                        test_ranges.push((start, (self.i + 1) as u32));
                    } else {
                        break;
                    }
                }
                self.brace_depth = self.brace_depth.saturating_sub(1);
                self.pending_test_start = None;
                self.reset_cmd_word(true);
                self.i += 1;
                true
            }
            b'(' if self.bytes.get(self.i + 1) == Some(&b'(')
                && self.pending_test_start.is_none() =>
            {
                self.i = consume_bash_arith_cmd(self.bytes, self.i, spans);
                self.reset_cmd_word(false);
                true
            }
            b'(' => {
                self.paren_depth += 1;
                if let Some(start) = self.pending_test_start.take() {
                    self.active_paren_tests.push((self.paren_depth, start));
                }
                self.reset_cmd_word(true);
                self.i += 1;
                true
            }
            b')' => {
                while let Some(&(d, start)) = self.active_paren_tests.last() {
                    if d == self.paren_depth {
                        self.active_paren_tests.pop();
                        test_ranges.push((start, (self.i + 1) as u32));
                    } else {
                        break;
                    }
                }
                self.paren_depth = self.paren_depth.saturating_sub(1);
                self.pending_test_start = None;
                self.reset_cmd_word(false);
                self.i += 1;
                true
            }
            _ => false,
        }
    }

    fn try_step_redirection_or_quote(&mut self, b: u8, spans: &mut Vec<LexSpan>) -> bool {
        let len = self.bytes.len();
        if b == b'<' && self.i + 1 < len && self.bytes[self.i + 1] == b'<' {
            if self.bytes.get(self.i + 2) == Some(&b'<') {
                self.i += 3;
                self.in_cmd_prefix = false;
                self.in_env_cmd = false;
                self.env_skip_next_arg = false;
                return true;
            }
            if let Some((hd, next_i)) = parse_bash_heredoc_op(self.bytes, self.i) {
                self.pending_heredocs.push(hd);
                self.in_cmd_prefix = false;
                self.in_env_cmd = false;
                self.env_skip_next_arg = false;
                self.i = next_i;
                return true;
            }
        }
        if b == b'\\' && self.i + 1 < len {
            if self.bytes[self.i + 1] == b'\n' && self.pending_heredocs.is_empty() {
                self.i += 2;
                return true;
            }
            self.reset_cmd_word(false);
            self.i += 2;
            return true;
        }
        match b {
            b'\'' => self.i = scan_single_quote_span(self.bytes, self.i + 1, spans),
            b'"' => self.i = scan_bash_double_quoted(self.bytes, self.i + 1, spans),
            b'`' => self.i = scan_backtick(self.bytes, self.i + 1),
            b'$' => self.i = scan_dollar_expr(self.bytes, self.i, spans),
            _ => return false,
        }
        self.reset_cmd_word(false);
        true
    }

    fn step_ident(&mut self, spans: &mut Vec<LexSpan>) {
        let len = self.bytes.len();
        let ident_start = self.i;
        let mut j = self.i + 1;
        while j < len && is_ident_byte(self.bytes[j]) {
            j += 1;
        }
        let ident = &self.bytes[ident_start..j];
        if j < len && self.bytes[j] == b'=' {
            self.i = scan_bash_assign_rhs(self.bytes, j + 1, spans);
            return;
        }
        if j + 1 < len && self.bytes[j] == b'+' && self.bytes[j + 1] == b'=' {
            self.i = scan_bash_assign_rhs(self.bytes, j + 2, spans);
            return;
        }
        if self.in_decl_builtin {
            self.i = j;
            return;
        }
        if matches!(
            ident,
            b"export" | b"local" | b"readonly" | b"declare" | b"typeset"
        ) {
            self.in_decl_builtin = true;
            self.in_cmd_prefix = false;
            self.in_env_cmd = false;
            self.i = j;
            return;
        }
        if ident == b"env" {
            self.in_cmd_prefix = true;
            self.in_env_cmd = true;
            self.i = j;
            return;
        }
        if matches!(
            ident,
            b"if" | b"then" | b"elif" | b"else" | b"do" | b"time" | b"!"
        ) {
            self.in_cmd_prefix = true;
            self.in_env_cmd = false;
            self.i = j;
            return;
        }
        if let Some(next_i) = self.try_match_test_fn(ident, ident_start, j) {
            self.i = next_i;
            return;
        }
        self.in_cmd_prefix = false;
        self.in_env_cmd = false;
        self.i = j;
    }

    fn try_match_test_fn(&mut self, ident: &[u8], ident_start: usize, j: usize) -> Option<usize> {
        let len = self.bytes.len();
        if ident == b"function" {
            let name_pos = skip_horizontal_ws(self.bytes, j);
            if name_pos < len
                && (self.bytes[name_pos].is_ascii_alphabetic() || self.bytes[name_pos] == b'_')
            {
                let mut nj = name_pos + 1;
                while nj < len && is_ident_byte(self.bytes[nj]) {
                    nj += 1;
                }
                if self.bytes[name_pos..nj].starts_with(b"test_") {
                    self.pending_test_start = Some(ident_start as u32);
                    let after_name = skip_horizontal_ws(self.bytes, nj);
                    if self.bytes.get(after_name) == Some(&b'(') {
                        let after_open = skip_horizontal_ws(self.bytes, after_name + 1);
                        if self.bytes.get(after_open) == Some(&b')') {
                            return Some(after_open + 1);
                        }
                    }
                    return Some(nj);
                }
            }
            return None;
        }
        if ident.starts_with(b"test_") {
            let after_name = skip_horizontal_ws(self.bytes, j);
            if self.bytes.get(after_name) == Some(&b'(') {
                let after_open = skip_horizontal_ws(self.bytes, after_name + 1);
                if self.bytes.get(after_open) == Some(&b')') {
                    self.pending_test_start = Some(ident_start as u32);
                    return Some(after_open + 1);
                }
            }
        }
        None
    }
}

pub(super) fn lex_bash(bytes: &[u8], spans: &mut Vec<LexSpan>, test_ranges: &mut Vec<(u32, u32)>) {
    BashLexer::new(bytes).run(spans, test_ranges);
}

fn scan_bash_double_quoted(
    bytes: &[u8],
    start_after_quote: usize,
    spans: &mut Vec<LexSpan>,
) -> usize {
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
            i = scan_backtick(bytes, i + 1);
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
    while i < len {
        let b = bytes[i];
        if b.is_ascii_whitespace() || matches!(b, b';' | b'&' | b'|' | b'(' | b')' | b'<' | b'>') {
            push_span(spans, unquoted_seg_start, i, LexKind::BashAssignValue);
            return i;
        }
        if b == b'\\' && i + 1 < len {
            i += 2;
            continue;
        }
        match b {
            b'\'' => {
                push_span(spans, unquoted_seg_start, i, LexKind::BashAssignValue);
                i = scan_single_quote_span(bytes, i + 1, spans);
                unquoted_seg_start = i;
            }
            b'"' => {
                push_span(spans, unquoted_seg_start, i, LexKind::BashAssignValue);
                i = scan_bash_double_quoted(bytes, i + 1, spans);
                unquoted_seg_start = i;
            }
            b'$' => {
                push_span(spans, unquoted_seg_start, i, LexKind::BashAssignValue);
                i = scan_dollar_expr(bytes, i, spans);
                unquoted_seg_start = i;
            }
            b'`' => {
                push_span(spans, unquoted_seg_start, i, LexKind::BashAssignValue);
                i = scan_backtick(bytes, i + 1);
                unquoted_seg_start = i;
            }
            _ => i += 1,
        }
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
        return consume_bash_brace_expansion(bytes, dollar_pos + 2, in_double_quotes);
    }
    if next == b'(' {
        return consume_bash_cmd_subst(bytes, dollar_pos + 2);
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

fn consume_bash_brace_expansion(bytes: &[u8], mut i: usize, in_double_quotes: bool) -> usize {
    let len = bytes.len();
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
                i = skip_ansi_c_tail(bytes, i + 2);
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
    i
}

fn consume_bash_cmd_subst(bytes: &[u8], start_after_paren: usize) -> usize {
    let len = bytes.len();
    let mut i = start_after_paren;
    let mut depth = 1usize;
    let mut sub_hds: Vec<PendingHeredoc> = Vec::new();
    let mut dummy_spans = Vec::new();
    while i < len && depth > 0 {
        match bytes[i] {
            b'\n' => {
                i += 1;
                for hd in sub_hds.drain(..) {
                    i = consume_bash_heredoc(bytes, i, &hd, &mut dummy_spans);
                }
                continue;
            }
            b'\\' if i + 1 < len => {
                i += 2;
                continue;
            }
            b'#' if i == start_after_paren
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
                i = skip_ansi_c_tail(bytes, i + 2);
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
    i
}

fn skip_ansi_c_tail(bytes: &[u8], mut i: usize) -> usize {
    let len = bytes.len();
    while i < len {
        if bytes[i] == b'\\' {
            i = (i + 2).min(len);
            continue;
        }
        if bytes[i] == b'\'' {
            return i + 1;
        }
        i += 1;
    }
    i
}

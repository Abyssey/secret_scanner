use super::{
    LexKind, LexSpan, is_ident_byte, push_span, scan_c_block_comment, scan_escaped_quote,
    scan_line_comment, scan_single_line_quote, skip_ws,
};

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

fn is_tsx_generic_arrow(bytes: &[u8], lt_pos: usize) -> bool {
    let Some((gt_pos, has_generic_hint)) = find_tsx_generic_gt(bytes, lt_pos) else {
        return false;
    };
    let after = skip_ws(bytes, gt_pos + 1);
    if bytes.get(after) != Some(&b'(') {
        return false;
    }
    let Some(after_params) = skip_tsx_param_parens(bytes, after) else {
        return false;
    };
    scan_tsx_arrow_after_params(bytes, after_params, lt_pos, gt_pos, has_generic_hint)
}

fn find_tsx_generic_gt(bytes: &[u8], lt_pos: usize) -> Option<(usize, bool)> {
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
            return None;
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
                return Some((i, has_generic_hint));
            }
        } else if angle == 1 && is_tsx_generic_hint_at(bytes, i) {
            has_generic_hint = true;
        }
        i += 1;
    }
    None
}

fn is_tsx_generic_hint_at(bytes: &[u8], i: usize) -> bool {
    let b = bytes[i];
    if b == b',' || b == b'=' {
        return true;
    }
    if b == b'e' && bytes.get(i..i + 7) == Some(b"extends") {
        let prev_ok = i == 0 || !is_ident_byte(bytes[i - 1]);
        let next_ok = bytes.get(i + 7).is_none_or(|c| !is_ident_byte(*c));
        return prev_ok && next_ok;
    }
    false
}

fn skip_tsx_param_parens(bytes: &[u8], open_paren: usize) -> Option<usize> {
    let mut p = open_paren + 1;
    let mut pdepth = 1usize;
    let plimit = (open_paren + 768).min(bytes.len());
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
    (pdepth == 0).then_some(p)
}

fn scan_tsx_arrow_after_params(
    bytes: &[u8],
    params_end: usize,
    lt_pos: usize,
    gt_pos: usize,
    has_generic_hint: bool,
) -> bool {
    let mut k = params_end;
    let arrow_limit = (params_end + 512).min(bytes.len());
    let (mut r_brace, mut r_paren, mut r_bracket, mut r_angle) = (0usize, 0usize, 0usize, 0usize);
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
        let balanced = r_brace == 0 && r_paren == 0 && r_bracket == 0 && r_angle == 0;
        if balanced {
            if kb == b'=' && bytes.get(k + 1) == Some(&b'>') {
                return has_generic_hint
                    || bytes[lt_pos + 1..gt_pos]
                        .iter()
                        .all(|c| !c.is_ascii_whitespace() || *c == b' ');
            }
            if kb == b';'
                || (kb == b'='
                    && !matches!(
                        k.checked_sub(1).and_then(|idx| bytes.get(idx).copied()),
                        Some(b'=' | b'!' | b'<' | b'>')
                    ))
            {
                return false;
            }
        }
        match kb {
            b'{' => r_brace += 1,
            b'}' => match r_brace.checked_sub(1) {
                Some(v) => r_brace = v,
                None => return false,
            },
            b'(' => r_paren += 1,
            b')' => match r_paren.checked_sub(1) {
                Some(v) => r_paren = v,
                None => return false,
            },
            b'[' => r_bracket += 1,
            b']' => match r_bracket.checked_sub(1) {
                Some(v) => r_bracket = v,
                None => return false,
            },
            b'<' => r_angle += 1,
            b'>' if !(k > 0 && bytes[k - 1] == b'=') => r_angle = r_angle.saturating_sub(1),
            _ => {}
        }
        k += 1;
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

struct JsLexer<'a> {
    bytes: &'a [u8],
    jsx: bool,
    i: usize,
    brace_depth: usize,
    paren_depth: usize,
    tpl_brace_depths: Vec<usize>,
    jsx_stack: Vec<JsxState>,
    ambient_brace_depths: Vec<usize>,
    pending_test_fn: bool,
    saw_declare_kw: bool,
    next_paren_is_cond: bool,
    cond_paren_stack: Vec<bool>,
    active_brace_tests: Vec<(usize, u32)>,
    active_paren_tests: Vec<(usize, u32)>,
    can_start_regex: bool,
    prev_non_ws: Option<u8>,
}

impl<'a> JsLexer<'a> {
    fn new(bytes: &'a [u8], jsx: bool) -> Self {
        Self {
            bytes,
            jsx,
            i: 0,
            brace_depth: 0,
            paren_depth: 0,
            tpl_brace_depths: Vec::new(),
            jsx_stack: Vec::new(),
            ambient_brace_depths: Vec::new(),
            pending_test_fn: false,
            saw_declare_kw: false,
            next_paren_is_cond: false,
            cond_paren_stack: Vec::new(),
            active_brace_tests: Vec::new(),
            active_paren_tests: Vec::new(),
            can_start_regex: true,
            prev_non_ws: None,
        }
    }

    fn cancel_pending_test_fn(&mut self) {
        if self.pending_test_fn {
            self.pending_test_fn = false;
            if self
                .active_brace_tests
                .last()
                .is_some_and(|&(d, _)| d == usize::MAX)
            {
                self.active_brace_tests.pop();
            }
        }
    }

    fn pop_matching_brace_tests(&mut self, test_ranges: &mut Vec<(u32, u32)>) {
        while let Some(&(d, start)) = self.active_brace_tests.last() {
            if d == self.brace_depth {
                self.active_brace_tests.pop();
                test_ranges.push((start, (self.i + 1) as u32));
            } else {
                break;
            }
        }
    }

    fn run(mut self, spans: &mut Vec<LexSpan>, test_ranges: &mut Vec<(u32, u32)>) {
        while self.i < self.bytes.len() {
            if let Some(&top) = self.jsx_stack.last() {
                match top {
                    JsxState::Children => {
                        self.step_jsx_children();
                        continue;
                    }
                    JsxState::OpenTag {
                        brace_base,
                        paren_base,
                        angle_depth,
                    } => {
                        self.step_jsx_open_tag(brace_base, paren_base, angle_depth, spans);
                        continue;
                    }
                    JsxState::Expr { .. } => {}
                }
            }
            self.step_code(spans, test_ranges);
        }
    }

    fn step_jsx_children(&mut self) {
        let len = self.bytes.len();
        let b = self.bytes[self.i];
        if b == b'{' {
            self.brace_depth += 1;
            self.jsx_stack.push(JsxState::Expr {
                brace_target: self.brace_depth,
            });
            self.can_start_regex = true;
            self.next_paren_is_cond = false;
            self.saw_declare_kw = false;
            self.prev_non_ws = Some(b'{');
            self.i += 1;
            return;
        }
        if b == b'<' {
            if self.bytes.get(self.i + 1) == Some(&b'/')
                && self.bytes.get(self.i + 2).is_some_and(|&c| {
                    c == b'>' || c.is_ascii_alphabetic() || c == b'_' || c == b'$'
                })
            {
                self.jsx_stack.pop();
                self.can_start_regex = false;
                self.prev_non_ws = Some(b'>');
                self.i = scan_jsx_closing_tag_end(self.bytes, self.i);
                return;
            }
            if self.bytes.get(self.i + 1) == Some(&b'>') {
                self.jsx_stack.push(JsxState::Children);
                self.i += 2;
                return;
            }
            if self
                .bytes
                .get(self.i + 1)
                .is_some_and(|&c| c.is_ascii_alphabetic() || c == b'_' || c == b'$')
            {
                let mut j = self.i + 2;
                while j < len && is_jsx_tag_name_char(self.bytes[j]) {
                    j += 1;
                }
                self.jsx_stack.push(JsxState::OpenTag {
                    brace_base: self.brace_depth,
                    paren_base: self.paren_depth,
                    angle_depth: 0,
                });
                self.i = j;
                return;
            }
        }
        self.i += 1;
    }

    fn step_jsx_open_tag(
        &mut self,
        brace_base: usize,
        paren_base: usize,
        mut angle_depth: usize,
        spans: &mut Vec<LexSpan>,
    ) {
        let len = self.bytes.len();
        let b = self.bytes[self.i];
        if b == b'/' && self.i + 1 < len && self.bytes[self.i + 1] == b'/' {
            let end = scan_line_comment(self.bytes, self.i + 2);
            push_span(spans, self.i, end, LexKind::Comment);
            self.i = end;
            return;
        }
        if b == b'/' && self.i + 1 < len && self.bytes[self.i + 1] == b'*' {
            let end = scan_c_block_comment(self.bytes, self.i, false);
            push_span(spans, self.i, end, LexKind::Comment);
            self.i = end;
            return;
        }
        if b == b'"' || b == b'\'' {
            let close = scan_escaped_quote(self.bytes, self.i + 1, b);
            let lit_end = if close > self.i + 1 && self.bytes[close - 1] == b {
                close - 1
            } else {
                close
            };
            push_span(spans, self.i + 1, lit_end, LexKind::StringLiteral);
            self.i = close;
            return;
        }
        if b == b'{' {
            self.brace_depth += 1;
            self.jsx_stack.push(JsxState::Expr {
                brace_target: self.brace_depth,
            });
            self.can_start_regex = true;
            self.next_paren_is_cond = false;
            self.saw_declare_kw = false;
            self.prev_non_ws = Some(b'{');
            self.i += 1;
            return;
        }
        let at_tag_base = self.brace_depth == brace_base && self.paren_depth == paren_base;
        if b == b'<' && at_tag_base {
            angle_depth += 1;
            if let Some(last) = self.jsx_stack.last_mut() {
                *last = JsxState::OpenTag {
                    brace_base,
                    paren_base,
                    angle_depth,
                };
            }
            self.i += 1;
            return;
        }
        if b == b'/' && self.bytes.get(self.i + 1) == Some(&b'>') && angle_depth == 0 && at_tag_base
        {
            self.jsx_stack.pop();
            self.can_start_regex = false;
            self.prev_non_ws = Some(b'>');
            self.i += 2;
            return;
        }
        if b == b'>' && at_tag_base {
            if self.i > 0 && self.bytes[self.i - 1] == b'=' {
                self.i += 1;
                return;
            }
            if angle_depth > 0 {
                if let Some(last) = self.jsx_stack.last_mut() {
                    *last = JsxState::OpenTag {
                        brace_base,
                        paren_base,
                        angle_depth: angle_depth - 1,
                    };
                }
            } else {
                if let Some(last) = self.jsx_stack.last_mut() {
                    *last = JsxState::Children;
                }
                self.can_start_regex = false;
                self.prev_non_ws = Some(b'>');
            }
            self.i += 1;
            return;
        }
        self.i += 1;
    }

    fn step_code(&mut self, spans: &mut Vec<LexSpan>, test_ranges: &mut Vec<(u32, u32)>) {
        let len = self.bytes.len();
        let b = self.bytes[self.i];
        if b == b'/' && self.i + 1 < len && self.bytes[self.i + 1] == b'/' {
            let end = scan_line_comment(self.bytes, self.i + 2);
            push_span(spans, self.i, end, LexKind::Comment);
            self.i = end;
            return;
        }
        if b == b'/' && self.i + 1 < len && self.bytes[self.i + 1] == b'*' {
            let end = scan_c_block_comment(self.bytes, self.i, false);
            push_span(spans, self.i, end, LexKind::Comment);
            self.i = end;
            return;
        }
        if self.try_step_jsx_start() || self.try_step_literal_or_regex(spans) {
            return;
        }
        match b {
            b'{' => self.handle_brace_open(),
            b'}' => self.handle_brace_close(spans, test_ranges),
            b'(' => {
                self.paren_depth += 1;
                self.cond_paren_stack.push(self.next_paren_is_cond);
                self.next_paren_is_cond = false;
                self.can_start_regex = true;
                self.prev_non_ws = Some(b);
                self.i += 1;
            }
            b')' => self.handle_paren_close(test_ranges),
            _ if b.is_ascii_alphabetic() || b == b'_' || b == b'$' => self.handle_ident(),
            _ => self.handle_punct(b),
        }
    }

    fn try_step_jsx_start(&mut self) -> bool {
        if !self.jsx || self.bytes[self.i] != b'<' {
            return false;
        }
        if self.bytes.get(self.i + 1) == Some(&b'/')
            && self
                .bytes
                .get(self.i + 2)
                .is_some_and(|&c| c == b'>' || c.is_ascii_alphabetic() || c == b'_' || c == b'$')
        {
            self.can_start_regex = false;
            self.next_paren_is_cond = false;
            self.prev_non_ws = Some(b'>');
            self.i = scan_jsx_closing_tag_end(self.bytes, self.i);
            return true;
        }
        if !self.can_start_regex {
            return false;
        }
        if self.bytes.get(self.i + 1) == Some(&b'>') {
            self.jsx_stack.push(JsxState::Children);
            self.can_start_regex = false;
            self.next_paren_is_cond = false;
            self.saw_declare_kw = false;
            self.prev_non_ws = Some(b'>');
            self.i += 2;
            return true;
        }
        if self
            .bytes
            .get(self.i + 1)
            .is_some_and(|&c| c.is_ascii_alphabetic() || c == b'_' || c == b'$')
            && !is_tsx_generic_arrow(self.bytes, self.i)
        {
            let mut j = self.i + 2;
            while j < self.bytes.len() && is_jsx_tag_name_char(self.bytes[j]) {
                j += 1;
            }
            self.jsx_stack.push(JsxState::OpenTag {
                brace_base: self.brace_depth,
                paren_base: self.paren_depth,
                angle_depth: 0,
            });
            self.can_start_regex = false;
            self.next_paren_is_cond = false;
            self.saw_declare_kw = false;
            self.prev_non_ws = Some(b'<');
            self.i = j;
            return true;
        }
        false
    }

    fn try_step_literal_or_regex(&mut self, spans: &mut Vec<LexSpan>) -> bool {
        let b = self.bytes[self.i];
        if b == b'/'
            && self.can_start_regex
            && let Some(regex_end) = scan_js_regex(self.bytes, self.i + 1)
        {
            self.can_start_regex = false;
            self.next_paren_is_cond = false;
            self.prev_non_ws = Some(b'/');
            self.i = regex_end;
            return true;
        }
        if b == b'"' || b == b'\'' {
            let (lit_end, close) = scan_single_line_quote(self.bytes, self.i + 1, b);
            push_span(spans, self.i + 1, lit_end, LexKind::StringLiteral);
            self.can_start_regex = false;
            self.next_paren_is_cond = false;
            self.saw_declare_kw = false;
            self.prev_non_ws = Some(b);
            self.i = close;
            return true;
        }
        if b == b'`' {
            self.can_start_regex = false;
            self.next_paren_is_cond = false;
            self.saw_declare_kw = false;
            self.prev_non_ws = Some(b'`');
            self.i = scan_js_template_segment(
                self.bytes,
                self.i + 1,
                spans,
                self.brace_depth,
                &mut self.tpl_brace_depths,
            );
            return true;
        }
        false
    }

    fn handle_brace_open(&mut self) {
        self.brace_depth += 1;
        if self.saw_declare_kw {
            self.ambient_brace_depths.push(self.brace_depth);
        }
        if self.pending_test_fn {
            self.pending_test_fn = false;
            if let Some(last) = self.active_brace_tests.last_mut()
                && last.0 == usize::MAX
            {
                last.0 = self.brace_depth;
            }
        }
        self.can_start_regex = true;
        self.next_paren_is_cond = false;
        self.saw_declare_kw = false;
        self.prev_non_ws = Some(b'{');
        self.i += 1;
    }

    fn handle_brace_close(&mut self, spans: &mut Vec<LexSpan>, test_ranges: &mut Vec<(u32, u32)>) {
        self.cancel_pending_test_fn();
        if self.ambient_brace_depths.last() == Some(&self.brace_depth) {
            self.ambient_brace_depths.pop();
        }
        if let Some(&tpl_depth) = self.tpl_brace_depths.last()
            && tpl_depth + 1 == self.brace_depth
        {
            self.tpl_brace_depths.pop();
            self.brace_depth -= 1;
            self.prev_non_ws = Some(b'}');
            self.can_start_regex = false;
            self.next_paren_is_cond = false;
            self.i = scan_js_template_segment(
                self.bytes,
                self.i + 1,
                spans,
                self.brace_depth,
                &mut self.tpl_brace_depths,
            );
            return;
        }
        if let Some(&JsxState::Expr { brace_target }) = self.jsx_stack.last()
            && brace_target == self.brace_depth
        {
            self.jsx_stack.pop();
            self.pop_matching_brace_tests(test_ranges);
            self.brace_depth = self.brace_depth.saturating_sub(1);
            self.can_start_regex = false;
            self.next_paren_is_cond = false;
            self.prev_non_ws = Some(b'}');
            self.i += 1;
            return;
        }
        self.pop_matching_brace_tests(test_ranges);
        self.brace_depth = self.brace_depth.saturating_sub(1);
        self.can_start_regex = true;
        self.next_paren_is_cond = false;
        self.saw_declare_kw = false;
        self.prev_non_ws = Some(b'}');
        self.i += 1;
    }

    fn handle_paren_close(&mut self, test_ranges: &mut Vec<(u32, u32)>) {
        while let Some(&(d, start)) = self.active_paren_tests.last() {
            if d == self.paren_depth {
                self.active_paren_tests.pop();
                test_ranges.push((start, (self.i + 1) as u32));
            } else {
                break;
            }
        }
        self.paren_depth = self.paren_depth.saturating_sub(1);
        self.can_start_regex = self.cond_paren_stack.pop().unwrap_or(false);
        self.next_paren_is_cond = false;
        self.prev_non_ws = Some(b')');
        self.i += 1;
    }

    fn handle_ident(&mut self) {
        let len = self.bytes.len();
        let ident_start = self.i;
        let mut j = self.i + 1;
        while j < len && (is_ident_byte(self.bytes[j]) || self.bytes[j] == b'$') {
            j += 1;
        }
        let ident = &self.bytes[ident_start..j];
        let after_ws = skip_ws(self.bytes, j);

        if ident == b"declare" {
            self.cancel_pending_test_fn();
            self.saw_declare_kw = true;
            self.next_paren_is_cond = false;
            self.can_start_regex = false;
        } else if ident == b"function" {
            self.handle_function_keyword(ident_start, after_ws);
        } else if self.prev_non_ws != Some(b'.')
            && after_ws < len
            && self.bytes[after_ws] == b'('
            && matches!(ident, b"describe" | b"it" | b"test" | b"beforeEach")
        {
            self.cancel_pending_test_fn();
            self.active_paren_tests
                .push((self.paren_depth + 1, ident_start as u32));
            self.saw_declare_kw = false;
            self.next_paren_is_cond = false;
            self.can_start_regex = false;
        } else {
            self.update_general_ident_flags(ident);
        }
        self.prev_non_ws = Some(self.bytes[j - 1]);
        self.i = j;
    }

    fn handle_function_keyword(&mut self, ident_start: usize, name_start: usize) {
        self.cancel_pending_test_fn();
        let len = self.bytes.len();
        if !self.saw_declare_kw
            && self.ambient_brace_depths.is_empty()
            && name_start < len
            && (self.bytes[name_start].is_ascii_alphabetic() || self.bytes[name_start] == b'_')
        {
            let mut nj = name_start + 1;
            while nj < len && is_ident_byte(self.bytes[nj]) {
                nj += 1;
            }
            let fname = &self.bytes[name_start..nj];
            if fname.starts_with(b"test_")
                || fname.starts_with(b"Test")
                || fname.starts_with(b"Benchmark")
                || fname.starts_with(b"Fuzz")
            {
                self.pending_test_fn = true;
                self.active_brace_tests
                    .push((usize::MAX, ident_start as u32));
            }
        }
        self.saw_declare_kw = false;
        self.next_paren_is_cond = false;
        self.can_start_regex = false;
    }

    fn update_general_ident_flags(&mut self, ident: &[u8]) {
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
            self.cancel_pending_test_fn();
        }
        if !matches!(
            ident,
            b"export" | b"abstract" | b"async" | b"namespace" | b"module" | b"global"
        ) && !(self.saw_declare_kw && self.ambient_brace_depths.is_empty())
        {
            self.saw_declare_kw = false;
        }
        if matches!(ident, b"if" | b"while" | b"for" | b"with") {
            self.next_paren_is_cond = true;
        } else if ident != b"await" {
            self.next_paren_is_cond = false;
        }
        self.can_start_regex = matches!(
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

    fn handle_punct(&mut self, b: u8) {
        if !b.is_ascii_whitespace() {
            if b == b';' {
                self.cancel_pending_test_fn();
                self.saw_declare_kw = false;
            }
            self.next_paren_is_cond = false;
            if (b == b'+' && self.bytes.get(self.i + 1) == Some(&b'+'))
                || (b == b'-' && self.bytes.get(self.i + 1) == Some(&b'-'))
            {
                self.can_start_regex = false;
                self.prev_non_ws = Some(b);
                self.i += 2;
                return;
            }
            self.can_start_regex = matches!(
                b,
                b'=' | b'('
                    | b'['
                    | b'{'
                    | b','
                    | b';'
                    | b':'
                    | b'?'
                    | b'!'
                    | b'~'
                    | b'+'
                    | b'-'
                    | b'*'
                    | b'/'
                    | b'%'
                    | b'<'
                    | b'>'
                    | b'&'
                    | b'|'
                    | b'^'
            );
            self.prev_non_ws = Some(b);
        }
        self.i += 1;
    }
}

pub(super) fn lex_js_ts(
    bytes: &[u8],
    jsx: bool,
    spans: &mut Vec<LexSpan>,
    test_ranges: &mut Vec<(u32, u32)>,
) {
    JsLexer::new(bytes, jsx).run(spans, test_ranges);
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
            return i + 1;
        }
        i += 1;
    }
    push_span(spans, seg_start, bytes.len(), LexKind::StringLiteral);
    bytes.len()
}

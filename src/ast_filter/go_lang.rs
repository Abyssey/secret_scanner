use super::{
    LexKind, LexSpan, is_ident_byte, push_span, scan_c_block_comment, scan_line_comment,
    scan_single_line_quote, skip_ws,
};

pub(super) fn lex_go(bytes: &[u8], spans: &mut Vec<LexSpan>, test_ranges: &mut Vec<(u32, u32)>) {
    let len = bytes.len();
    let mut i = 0usize;
    let mut brace_depth = 0usize;
    let mut pending_test_start: Option<u32> = None;
    let mut paren_depth = 0usize;
    let mut active_tests: Vec<(usize, u32)> = Vec::new();

    while i < len {
        let b = bytes[i];
        if b == b'\n' || b == b';' {
            if b == b';' || paren_depth == 0 {
                pending_test_start = None;
            }
            i += 1;
            continue;
        }
        if let Some(next_i) = try_scan_go_comment_or_string(bytes, i, spans) {
            i = next_i;
            continue;
        }
        match b {
            b'(' => paren_depth += 1,
            b')' => paren_depth = paren_depth.saturating_sub(1),
            b'{' => {
                brace_depth += 1;
                if paren_depth == 0
                    && let Some(start) = pending_test_start.take()
                {
                    active_tests.push((brace_depth, start));
                }
            }
            b'}' => {
                while let Some(&(d, start)) = active_tests.last() {
                    if d == brace_depth {
                        active_tests.pop();
                        test_ranges.push((start, (i + 1) as u32));
                    } else {
                        break;
                    }
                }
                brace_depth = brace_depth.saturating_sub(1);
            }
            _ if b.is_ascii_alphabetic() || b == b'_' => {
                i = handle_go_ident(bytes, i, brace_depth, &mut pending_test_start);
                continue;
            }
            _ => {}
        }
        i += 1;
    }
}

fn try_scan_go_comment_or_string(
    bytes: &[u8],
    i: usize,
    spans: &mut Vec<LexSpan>,
) -> Option<usize> {
    let len = bytes.len();
    let b = bytes[i];
    if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
        let end = scan_line_comment(bytes, i + 2);
        push_span(spans, i, end, LexKind::Comment);
        return Some(end);
    }
    if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
        let end = scan_c_block_comment(bytes, i, false);
        push_span(spans, i, end, LexKind::Comment);
        return Some(end);
    }
    if b == b'"' {
        let (lit_end, close) = scan_single_line_quote(bytes, i + 1, b'"');
        push_span(spans, i + 1, lit_end, LexKind::StringLiteral);
        return Some(close);
    }
    if b == b'\'' {
        let (_, close) = scan_single_line_quote(bytes, i + 1, b'\'');
        return Some(close);
    }
    if b == b'`' {
        let mut end = i + 1;
        while end < len && bytes[end] != b'`' {
            end += 1;
        }
        push_span(spans, i + 1, end, LexKind::StringLiteral);
        return Some((end + 1).min(len));
    }
    None
}

fn handle_go_ident(
    bytes: &[u8],
    ident_start: usize,
    brace_depth: usize,
    pending_test_start: &mut Option<u32>,
) -> usize {
    let len = bytes.len();
    let mut j = ident_start + 1;
    while j < len && is_ident_byte(bytes[j]) {
        j += 1;
    }
    let ident = &bytes[ident_start..j];
    if brace_depth == 0 {
        match ident {
            b"func" => {
                *pending_test_start = None;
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
                        *pending_test_start = Some(ident_start as u32);
                    }
                }
            }
            b"type" | b"var" | b"const" => {
                *pending_test_start = None;
            }
            _ => {}
        }
    }
    j
}

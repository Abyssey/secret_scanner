use zeroize::Zeroizing;

/// Generates a 256-bit cryptographically secure random session token encoded as 64 hex chars.
pub fn generate_session_token() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| format!("CSPRNG failed: {e}"))?;
    let mut hex = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

/// Constant-time comparison for fixed-length session tokens.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Masks a secret string and zeroizes the temporary plaintext buffer on drop.
pub fn mask_secret(raw: &str) -> String {
    let secret = Zeroizing::new(raw.trim().to_string());
    let char_count = secret.chars().count();
    if char_count < 8 {
        return "****".to_string();
    }
    let (head_n, tail_n) = if char_count <= 16 { (2, 2) } else { (4, 4) };
    let head: String = secret.chars().take(head_n).collect();
    let tail_start = secret
        .char_indices()
        .nth(char_count - tail_n)
        .map(|(idx, _)| idx)
        .unwrap_or(secret.len());
    let tail = &secret[tail_start..];
    format!("{head}****{tail}")
}

fn snap_floor_char(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn snap_ceil_char(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

pub fn mask_context_line(line: &str, match_start: usize, match_end: usize) -> String {
    mask_context_line_with_spans(line, match_start, match_end, &[])
}

/// Builds a bounded, UTF-8-safe context snippet around a matched secret, replacing the secret span
/// AND any other secret spans within the context window so multi-secret lines never leak plaintext.
pub fn mask_context_line_with_spans(
    line: &str,
    match_start: usize,
    match_end: usize,
    all_spans: &[(usize, usize)],
) -> String {
    let start = snap_floor_char(line, match_start);
    let end = snap_ceil_char(line, match_end.max(start));
    let masked = mask_secret(&line[start..end]);

    let ctx_start = snap_ceil_char(line, start.saturating_sub(28));
    let ctx_end = snap_floor_char(line, end.saturating_add(14));

    let prefix_dots = if ctx_start > 0 { "..." } else { "" };
    let suffix_dots = if ctx_end < line.len() { "..." } else { "" };

    let before = render_masked_window(line, ctx_start, start, all_spans);
    let after = render_masked_window(line, end, ctx_end, all_spans);
    let combined = format!("{prefix_dots}{before}{masked}{after}{suffix_dots}");
    combined.trim().to_string()
}

fn render_masked_window(
    line: &str,
    win_start: usize,
    win_end: usize,
    all_spans: &[(usize, usize)],
) -> String {
    if win_start >= win_end {
        return String::new();
    }
    let mut clipped: Vec<(usize, usize, bool)> = all_spans
        .iter()
        .filter_map(|&(rs, re)| {
            let s = snap_floor_char(line, rs);
            let e = snap_ceil_char(line, re.max(s));
            if e <= win_start || s >= win_end || s >= e {
                return None;
            }
            let partial = s < win_start || e > win_end;
            Some((s.max(win_start), e.min(win_end), partial))
        })
        .collect();
    if clipped.is_empty() {
        return line[win_start..win_end].replace(['\r', '\n', '\t'], " ");
    }
    clipped.sort_by_key(|&(s, e, _)| (s, e));

    let mut out = String::new();
    let mut cursor = win_start;
    for (s, e, partial) in clipped {
        if e <= cursor {
            continue;
        }
        let seg_start = s.max(cursor);
        if seg_start > cursor {
            out.push_str(&line[cursor..seg_start].replace(['\r', '\n', '\t'], " "));
        }
        if partial {
            out.push_str("****");
        } else {
            out.push_str(&mask_secret(&line[seg_start..e]));
        }
        cursor = e;
    }
    if cursor < win_end {
        out.push_str(&line[cursor..win_end].replace(['\r', '\n', '\t'], " "));
    }
    out
}

/// Validates HTTP `Host` header strictly against loopback on the bound port (blocks DNS rebinding).
pub fn validate_host_header(host: &str, port: u16) -> bool {
    let trimmed = host.trim();
    let expected_ip = format!("127.0.0.1:{port}");
    let expected_localhost = format!("localhost:{port}");
    trimmed.eq_ignore_ascii_case(&expected_ip) || trimmed.eq_ignore_ascii_case(&expected_localhost)
}

/// Validates `Origin` and `Sec-Fetch-Site` on state-changing requests to prevent CSRF.
pub fn validate_same_origin(
    origin: Option<&str>,
    sec_fetch_site: Option<&str>,
    port: u16,
) -> bool {
    if let Some(site) = sec_fetch_site
        && !site.trim().eq_ignore_ascii_case("same-origin")
    {
        return false;
    }
    if let Some(orig) = origin {
        let trimmed = orig.trim().trim_end_matches('/');
        let expected_ip = format!("http://127.0.0.1:{port}");
        let expected_localhost = format!("http://localhost:{port}");
        if !trimmed.eq_ignore_ascii_case(&expected_ip)
            && !trimmed.eq_ignore_ascii_case(&expected_localhost)
        {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_secret_handles_lengths_and_unicode() {
        assert_eq!(mask_secret("abc"), "****");
        assert_eq!(mask_secret("1234567"), "****");
        assert_eq!(mask_secret("12345678"), "12****78");
        assert_eq!(mask_secret("AKIA1234567890XYZ9"), "AKIA****XYZ9");
        assert_eq!(mask_secret("한글비밀번호1234"), "한글****34");
    }

    #[test]
    fn mask_context_line_handles_multibyte_boundaries() {
        let line = "관리자계정 비밀번호: MySuperSecret!2026# 입니다";
        let secret = "MySuperSecret!2026#";
        let idx = line.find(secret).expect("found");
        let masked = mask_context_line(line, idx, idx + secret.len());
        assert!(!masked.contains(secret));
        assert!(masked.contains("MySu****026#"));
    }

    #[test]
    fn mask_context_line_with_spans_redacts_adjacent_secrets() {
        let s1 = "RealPass!99";
        let s2 = format!("{}{}", "AKIA", "9999TESTKEY12345");
        let line = format!("pw={s1} ak={s2}");
        let start1 = line.find(s1).unwrap();
        let end1 = start1 + s1.len();
        let start2 = line.find(&s2).unwrap();
        let end2 = start2 + s2.len();
        let spans = [(start1, end1), (start2, end2)];

        let m2 = mask_context_line_with_spans(&line, start2, end2, &spans);
        assert!(!m2.contains(s1), "adjacent secret leaked in context: {m2}");
        assert!(!m2.contains(&s2), "primary secret leaked in context: {m2}");
    }

    #[test]
    fn host_and_origin_validation() {
        assert!(validate_host_header("127.0.0.1:45123", 45123));
        assert!(validate_host_header("localhost:45123", 45123));
        assert!(!validate_host_header("evil.com:45123", 45123));
        assert!(!validate_host_header("127.0.0.1:9999", 45123));

        assert!(validate_same_origin(
            Some("http://127.0.0.1:45123"),
            Some("same-origin"),
            45123
        ));
        assert!(!validate_same_origin(
            Some("https://evil.com"),
            Some("cross-site"),
            45123
        ));
        assert!(!validate_same_origin(
            Some("http://127.0.0.1:45123"),
            Some("cross-site"),
            45123
        ));
        assert!(!validate_same_origin(
            Some("http://evil.com:45123"),
            None,
            45123
        ));
    }
}

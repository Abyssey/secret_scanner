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

/// Builds a bounded, UTF-8-safe context snippet around a matched secret, replacing the secret span
/// with its masked value and keeping context tight so adjacent credentials are not leaked.
pub fn mask_context_line(line: &str, match_start: usize, match_end: usize) -> String {
    let start = snap_floor_char(line, match_start);
    let end = snap_ceil_char(line, match_end.max(start));
    let masked = mask_secret(&line[start..end]);

    let ctx_start = snap_ceil_char(line, start.saturating_sub(28));
    let ctx_end = snap_floor_char(line, end.saturating_add(14));

    let prefix_dots = if ctx_start > 0 { "..." } else { "" };
    let suffix_dots = if ctx_end < line.len() { "..." } else { "" };

    let before = line[ctx_start..start].replace(['\r', '\n', '\t'], " ");
    let after = line[end..ctx_end].replace(['\r', '\n', '\t'], " ");
    let combined = format!("{prefix_dots}{before}{masked}{after}{suffix_dots}");
    combined.trim().to_string()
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

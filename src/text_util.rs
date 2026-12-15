use std::path::Path;

#[inline]
pub(crate) fn with_ascii_lower<R>(s: &str, f: impl FnOnce(&str) -> R) -> R {
    if s.is_ascii() {
        if !s.bytes().any(|b| b.is_ascii_uppercase()) {
            return f(s);
        }
        if s.len() <= 64 {
            let mut buf = [0u8; 64];
            for (dst, &src) in buf[..s.len()].iter_mut().zip(s.as_bytes()) {
                *dst = src.to_ascii_lowercase();
            }
            let lowered = std::str::from_utf8(&buf[..s.len()]).unwrap_or("");
            return f(lowered);
        }
    }
    let owned = s.to_ascii_lowercase();
    f(&owned)
}

#[inline]
pub(crate) fn path_bytes_contains_ci(path: &Path, needle_lower_ascii: &[u8]) -> bool {
    let hay = path.as_os_str().as_encoded_bytes();
    let n = needle_lower_ascii.len();
    if n == 0 || hay.len() < n {
        return false;
    }
    hay.windows(n)
        .any(|w| w.eq_ignore_ascii_case(needle_lower_ascii))
}

#[inline]
pub(crate) fn with_file_ext_lower<R>(path: &Path, f: impl FnOnce(&str) -> R) -> R {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return f("");
    };
    with_ascii_lower(ext, f)
}

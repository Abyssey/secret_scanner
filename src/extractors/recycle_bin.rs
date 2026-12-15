//! Read-only parser for Windows `$Recycle.Bin` `$I<id>` metadata files
//! to resolve the deleted file's original location without modifying or restoring anything.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

pub fn is_recycle_bin_path(path: &Path) -> bool {
    if !crate::text_util::path_bytes_contains_ci(path, b"recycle.bin") {
        return false;
    }
    let lower = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    lower.contains("/$recycle.bin/") || lower.starts_with("$recycle.bin/")
}

pub fn is_recycle_bin_index_file(path: &Path) -> bool {
    let Some(name_bytes) = path.file_name().map(|n| n.as_encoded_bytes()) else {
        return false;
    };
    if !matches!(name_bytes.first(), Some(b'$')) || !matches!(name_bytes.get(1), Some(b'i' | b'I'))
    {
        return false;
    }
    is_recycle_bin_path(path)
}

/// Resolves a `$Recycle.Bin` file's original path — handling both top-level deleted `$R<id>`
/// files and nested files inside deleted `$R<folder>/...` directories via their sibling `$I<id>` file.
pub fn resolve_recycle_bin_original_path(path: &Path) -> Option<String> {
    if !is_recycle_bin_path(path) {
        return None;
    }
    let norm = path.to_string_lossy().replace('\\', "/");
    let lower = norm.to_ascii_lowercase();
    let rb_idx = if let Some(idx) = lower.find("/$recycle.bin/") {
        idx + "/$recycle.bin/".len()
    } else if lower.starts_with("$recycle.bin/") {
        "$recycle.bin/".len()
    } else {
        return None;
    };

    let prefix = &norm[..rb_idx];
    let after = &norm[rb_idx..];
    let mut parts = after.split('/');
    let first = parts.next()?;
    let second = parts.next();

    // Expect `<SID>/$R...[/sub/path]` or direct `$R...[/sub/path]`
    let (r_dir_rel, r_seg, rest_subpath) =
        if (first.starts_with("$R") || first.starts_with("$r")) && first.len() >= 2 {
            ("", first, parts.collect::<Vec<_>>().join("/"))
        } else if let Some(sec) = second
            && (sec.starts_with("$R") || sec.starts_with("$r"))
        {
            (first, sec, parts.collect::<Vec<_>>().join("/"))
        } else {
            return None;
        };

    let code = r_seg
        .strip_prefix("$R")
        .or_else(|| r_seg.strip_prefix("$r"))?;
    let mut i_file_str = String::from(prefix);
    if !r_dir_rel.is_empty() {
        i_file_str.push_str(r_dir_rel);
        i_file_str.push('/');
    }
    i_file_str.push_str("$I");
    i_file_str.push_str(code);

    let mut f = File::open(Path::new(&i_file_str)).ok()?;
    let mut buf = Vec::new();
    f.by_ref().take(4096).read_to_end(&mut buf).ok()?;
    let base_orig = parse_recycle_bin_i_bytes(&buf)?;

    if rest_subpath.is_empty() {
        Some(base_orig)
    } else if base_orig.contains('\\') {
        let joined_sub = rest_subpath.replace('/', "\\");
        let base_trimmed = base_orig.trim_end_matches('\\');
        Some(format!("{base_trimmed}\\{joined_sub}"))
    } else {
        let base_trimmed = base_orig.trim_end_matches('/');
        Some(format!("{base_trimmed}/{rest_subpath}"))
    }
}

/// Converts a resolved original path (Windows backslash or POSIX) into a normalized `PathBuf`
/// so `.file_name()` and `.extension()` work consistently on Linux/WSL hosts too.
pub fn orig_path_for_matching(orig_path: &str) -> PathBuf {
    PathBuf::from(orig_path.replace('\\', "/"))
}

/// If `r_file_path` is a deleted payload (`$R...`) inside `$Recycle.Bin`, looks up its
/// sibling `$I...` metadata file (read-only) and decodes the original path.
pub fn parse_recycle_bin_orig_path(r_file_path: &Path) -> Option<String> {
    resolve_recycle_bin_original_path(r_file_path)
}

pub fn parse_recycle_bin_i_bytes(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 28 {
        return None;
    }
    let version = u64::from_le_bytes(bytes[0..8].try_into().ok()?);
    let path_slice = match version {
        1 => &bytes[24..bytes.len().min(24 + 520)],
        2 => {
            let char_len = u32::from_le_bytes(bytes[24..28].try_into().ok()?) as usize;
            let byte_len = char_len.min(1024).saturating_mul(2);
            let end = 28usize.saturating_add(byte_len).min(bytes.len());
            if 28 >= end {
                return None;
            }
            &bytes[28..end]
        }
        _ => return None,
    };

    let mut units = Vec::with_capacity(path_slice.len() / 2);
    for chunk in path_slice.as_chunks::<2>().0 {
        let u = u16::from_le_bytes([chunk[0], chunk[1]]);
        if u == 0 {
            break;
        }
        units.push(u);
    }
    if units.is_empty() {
        return None;
    }
    let decoded = String::from_utf16(&units).ok()?;
    let trimmed = decoded.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_windows_recycle_bin_i_metadata_v1_and_v2() {
        let orig = r"C:\Users\User\Desktop\비밀번호메모.txt";
        let utf16: Vec<u16> = orig.encode_utf16().chain(std::iter::once(0)).collect();

        // Version 2 (Windows 10/11)
        let mut v2 = vec![0u8; 28 + utf16.len() * 2];
        v2[0..8].copy_from_slice(&2u64.to_le_bytes());
        v2[24..28].copy_from_slice(&(utf16.len() as u32).to_le_bytes());
        for (idx, u) in utf16.iter().enumerate() {
            v2[28 + idx * 2..28 + idx * 2 + 2].copy_from_slice(&u.to_le_bytes());
        }
        assert_eq!(parse_recycle_bin_i_bytes(&v2).as_deref(), Some(orig));

        // Version 1 (Legacy)
        let mut v1 = vec![0u8; 24 + 520];
        v1[0..8].copy_from_slice(&1u64.to_le_bytes());
        for (idx, u) in utf16.iter().enumerate() {
            v1[24 + idx * 2..24 + idx * 2 + 2].copy_from_slice(&u.to_le_bytes());
        }
        assert_eq!(parse_recycle_bin_i_bytes(&v1).as_deref(), Some(orig));
    }
}

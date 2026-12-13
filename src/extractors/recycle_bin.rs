//! Read-only parser for Windows `$Recycle.Bin` `$I<id>` metadata files
//! to resolve the deleted file's original location without modifying or restoring anything.

use std::fs::File;
use std::io::Read;
use std::path::Path;

pub fn is_recycle_bin_path(path: &Path) -> bool {
    let lower = path.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    lower.contains("/$recycle.bin/") || lower.starts_with("$recycle.bin/")
}

pub fn is_recycle_bin_index_file(path: &Path) -> bool {
    if !is_recycle_bin_path(path) {
        return false;
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    name.starts_with("$i")
}

/// If `r_file_path` is a deleted payload (`$R...`) inside `$Recycle.Bin`, looks up its
/// sibling `$I...` metadata file (read-only) and decodes the original path.
pub fn parse_recycle_bin_orig_path(r_file_path: &Path) -> Option<String> {
    if !is_recycle_bin_path(r_file_path) {
        return None;
    }
    let name = r_file_path.file_name()?.to_str()?;
    let rest = name.strip_prefix("$R").or_else(|| name.strip_prefix("$r"))?;
    let i_path = r_file_path.with_file_name(format!("$I{rest}"));
    let mut f = File::open(i_path).ok()?;
    let mut buf = Vec::new();
    f.by_ref().take(4096).read_to_end(&mut buf).ok()?;
    parse_recycle_bin_i_bytes(&buf)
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

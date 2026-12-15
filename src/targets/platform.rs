use std::fs::Metadata;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

pub fn is_wsl() -> bool {
    static IS_WSL: OnceLock<bool> = OnceLock::new();
    *IS_WSL.get_or_init(|| {
        if std::env::var_os("WSL_INTEROP").is_some()
            || std::env::var_os("WSL_DISTRO_NAME").is_some()
        {
            return true;
        }
        #[cfg(target_os = "linux")]
        {
            if let Ok(ver) = std::fs::read_to_string("/proc/version") {
                let lower = ver.to_ascii_lowercase();
                return lower.contains("microsoft") || lower.contains("wsl");
            }
        }
        false
    })
}

/// Formats a path for user display and clipboard copy, stripping Windows `\\?\` verbatim prefixes
/// so paths paste cleanly into Windows Explorer and terminal prompts.
pub fn clean_display_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        raw.into_owned()
    }
}

/// Returns true on Windows when a file is a dehydrated OneDrive / Cloud Files placeholder.
/// Opening such files would cause Windows to download them from the cloud and stall local scans.
pub fn is_cloud_placeholder_file(meta: &Metadata) -> bool {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt as _;
        const FILE_ATTRIBUTE_OFFLINE: u32 = 0x0000_1000;
        const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x0004_0000;
        const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;
        let attrs = meta.file_attributes();
        (attrs
            & (FILE_ATTRIBUTE_OFFLINE
                | FILE_ATTRIBUTE_RECALL_ON_OPEN
                | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS))
            != 0
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = meta;
        false
    }
}

/// Enumerates all local fixed disk roots (`C:\`, `D:\`, ...) on Windows, or mounted
/// Windows local fixed drives (`/mnt/c`, `/mnt/d`, ...) under WSL2.
pub fn local_fixed_drive_roots() -> Vec<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::ffi::OsStrExt as _;
        const DRIVE_FIXED: u32 = 3;

        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetLogicalDrives() -> u32;
            fn GetDriveTypeW(lp_root_path_name: *const u16) -> u32;
        }

        let mut drives = Vec::new();
        let mask = unsafe { GetLogicalDrives() };
        for idx in 0..26u8 {
            if (mask & (1u32 << idx)) == 0 {
                continue;
            }
            let letter = (b'A' + idx) as char;
            let root = format!("{letter}:\\");
            let wide: Vec<u16> = std::ffi::OsStr::new(&root)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let dtype = unsafe { GetDriveTypeW(wide.as_ptr()) };
            if dtype == DRIVE_FIXED {
                drives.push(PathBuf::from(root));
            }
        }
        drives
    }

    #[cfg(not(target_os = "windows"))]
    {
        if !is_wsl() {
            return Vec::new();
        }
        let Ok(mounts) = std::fs::read_to_string("/proc/mounts") else {
            return Vec::new();
        };
        let mut drives = parse_wsl_local_drives_from_mounts(&mounts);
        drives.sort();
        drives.dedup();
        drives
    }
}

#[cfg_attr(target_os = "windows", allow(dead_code))]
pub(super) fn parse_wsl_local_drives_from_mounts(mounts: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for line in mounts.lines() {
        let mut cols = line.split_whitespace();
        let (Some(fs_spec), Some(mount_point), Some(fstype)) =
            (cols.next(), cols.next(), cols.next())
        else {
            continue;
        };
        let opts = cols.next().unwrap_or("");
        if !matches!(fstype, "drvfs" | "9p") {
            continue;
        }
        let mp_bytes = mount_point.as_bytes();
        let is_single_drive_mnt = mount_point.starts_with("/mnt/")
            && mp_bytes.len() == 6
            && mp_bytes[5].is_ascii_alphabetic();
        if !is_single_drive_mnt {
            continue;
        }
        let fs_bytes = fs_spec.as_bytes();
        let is_drive_spec =
            fs_bytes.len() >= 2 && fs_bytes[0].is_ascii_alphabetic() && fs_bytes[1] == b':';
        let is_unc = fs_spec.starts_with("\\\\")
            || fs_spec.starts_with("\\134\\134")
            || opts.contains("path=\\\\")
            || opts.contains("path=\\134\\134");
        if is_drive_spec && !is_unc && (fstype == "drvfs" || opts.contains("aname=drvfs")) {
            out.push(PathBuf::from(mount_point));
        }
    }
    out
}

pub fn parse_wsl_distro_list(raw: &[u8]) -> Vec<String> {
    let text = if raw.starts_with(&[0xFF, 0xFE]) || (raw.len() >= 2 && raw[1] == 0) {
        let slice = raw.strip_prefix(&[0xFF, 0xFE]).unwrap_or(raw);
        let (cow, _, _) = encoding_rs::UTF_16LE.decode(slice);
        cow.into_owned()
    } else {
        String::from_utf8_lossy(raw).into_owned()
    };

    let mut out = Vec::new();
    for line in text.lines() {
        let name = line.trim_matches(|c: char| c.is_whitespace() || c == '\u{FEFF}' || c == '\0');
        if name.is_empty() {
            continue;
        }
        let lower = name.to_ascii_lowercase();
        if lower == "docker-desktop"
            || lower == "docker-desktop-data"
            || lower.starts_with("docker-desktop")
        {
            continue;
        }
        if !out
            .iter()
            .any(|existing: &String| existing.eq_ignore_ascii_case(name))
        {
            out.push(name.to_string());
        }
    }
    out
}

#[cfg(target_os = "windows")]
pub(super) fn discover_windows_wsl_home_roots() -> Vec<PathBuf> {
    use std::os::windows::process::CommandExt as _;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let Ok(output) = std::process::Command::new("wsl.exe")
        .args(["-l", "-q"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }

    let mut roots = Vec::new();
    for distro in parse_wsl_distro_list(&output.stdout) {
        let primary = PathBuf::from(format!(r"\\wsl.localhost\{distro}\home"));
        if primary.is_dir() {
            roots.push(primary);
            continue;
        }
        let fallback = PathBuf::from(format!(r"\\wsl$\{distro}\home"));
        if fallback.is_dir() {
            roots.push(fallback);
        }
    }
    roots
}

pub(super) fn wsl_windows_user_dirs() -> Vec<PathBuf> {
    let base = Path::new("/mnt/c/Users");
    let Ok(entries) = std::fs::read_dir(base) else {
        return Vec::new();
    };
    let mut dirs_out = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if !p.is_dir() {
            continue;
        }
        let name = entry.file_name();
        let name_lower = name.to_string_lossy().to_ascii_lowercase();
        if matches!(
            name_lower.as_str(),
            "public" | "default" | "default user" | "all users"
        ) {
            continue;
        }
        dirs_out.push(p);
    }
    dirs_out
}

use std::collections::HashSet;
use std::fs::Metadata;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use aho_corasick::AhoCorasick;

use crate::model::{FindingCategory, ScanPreset};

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

pub fn is_wsl() -> bool {
    if std::env::var_os("WSL_INTEROP").is_some() || std::env::var_os("WSL_DISTRO_NAME").is_some() {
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
fn parse_wsl_local_drives_from_mounts(mounts: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for line in mounts.lines() {
        let mut cols = line.split_whitespace();
        let Some(fs_spec) = cols.next() else {
            continue;
        };
        let Some(mount_point) = cols.next() else {
            continue;
        };
        let Some(fstype) = cols.next() else {
            continue;
        };
        let opts = cols.next().unwrap_or("");
        if !matches!(fstype, "drvfs" | "9p") {
            continue;
        }
        let mp_bytes = mount_point.as_bytes();
        let is_single_drive_mnt =
            mount_point.starts_with("/mnt/") && mp_bytes.len() == 6 && mp_bytes[5].is_ascii_alphabetic();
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

pub fn resolve_targets(preset: ScanPreset, custom_paths: &[String]) -> Vec<PathBuf> {
    let mut raw: Vec<PathBuf> = Vec::new();
    match preset {
        ScanPreset::FullAudit => {
            #[cfg(target_os = "windows")]
            {
                raw.extend(local_fixed_drive_roots());
            }
            if let Some(home) = dirs::home_dir() {
                raw.push(home);
            }
            if let Some(desktop) = dirs::desktop_dir() {
                raw.push(desktop);
            }
            if let Some(docs) = dirs::document_dir() {
                raw.push(docs);
            }
            if let Some(downloads) = dirs::download_dir() {
                raw.push(downloads);
            }
            push_app_config_roots(&mut raw);
            if is_wsl() {
                let wsl_drives = local_fixed_drive_roots();
                if wsl_drives.is_empty() {
                    for user_dir in wsl_windows_user_dirs() {
                        push_quick_user_root(&user_dir, false, &mut raw);
                        push_windows_roaming_configs(&user_dir, &mut raw);
                    }
                } else {
                    raw.extend(wsl_drives);
                }
            }
        }
        ScanPreset::WslEnvironment => {
            #[cfg(target_os = "windows")]
            {
                raw.extend(discover_windows_wsl_home_roots());
            }
            #[cfg(not(target_os = "windows"))]
            {
                if is_wsl() {
                    if let Some(home) = dirs::home_dir() {
                        raw.push(home);
                    }
                    push_app_config_roots(&mut raw);
                } else {
                    if let Some(home) = dirs::home_dir() {
                        push_config_only_root(&home, &mut raw);
                    }
                    push_app_config_roots(&mut raw);
                }
            }
        }
        ScanPreset::QuickAttackerTargets => {
            if let Some(home) = dirs::home_dir() {
                push_quick_user_root(&home, true, &mut raw);
            }
            if let Some(desktop) = dirs::desktop_dir() {
                raw.push(desktop);
            }
            if let Some(docs) = dirs::document_dir() {
                raw.push(docs);
            }
            if let Some(downloads) = dirs::download_dir() {
                raw.push(downloads);
            }
            push_app_config_roots(&mut raw);
        }
        ScanPreset::FullHome => {
            if let Some(home) = dirs::home_dir() {
                raw.push(home);
            }
        }
        ScanPreset::WslWindowsUsers => {
            for user_dir in wsl_windows_user_dirs() {
                push_quick_user_root(&user_dir, false, &mut raw);
                push_windows_roaming_configs(&user_dir, &mut raw);
            }
        }
        ScanPreset::CustomPaths => {
            for p in custom_paths {
                let trimmed = p.trim();
                if !trimmed.is_empty() {
                    let pb = PathBuf::from(trimmed);
                    // When a user explicitly targets a single SQLite note DB file (e.g.
                    // `notes.sdk_*.db` or `plum.sqlite`), also include its active sibling
                    // `-wal` file so un-checkpointed notes are never missed.
                    if pb.is_file() {
                        let lower = trimmed.to_ascii_lowercase();
                        if lower.ends_with(".db")
                            || lower.ends_with(".sqlite")
                            || lower.ends_with(".sqlite3")
                        {
                            let mut wal_os = pb.as_os_str().to_os_string();
                            wal_os.push("-wal");
                            let wal_pb = PathBuf::from(wal_os);
                            if wal_pb.is_file() {
                                raw.push(wal_pb);
                            }
                        }
                    }
                    raw.push(pb);
                }
            }
        }
    }

    deduplicate_existing_roots(raw)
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
        let name = line
            .trim_matches(|c: char| c.is_whitespace() || c == '\u{FEFF}' || c == '\0');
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
        if !out.iter().any(|existing: &String| existing.eq_ignore_ascii_case(name)) {
            out.push(name.to_string());
        }
    }
    out
}

#[cfg(target_os = "windows")]
fn discover_windows_wsl_home_roots() -> Vec<PathBuf> {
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

fn push_app_config_roots(raw: &mut Vec<PathBuf>) {
    if let Some(roaming) = dirs::config_dir() {
        for sub in [
            "FileZilla",
            "filezilla",
            "DBeaverData",
            "HeidiSQL",
            "MobaXterm",
            "mRemoteNG",
            "Postman",
            "Insomnia",
            "Bruno",
            "Claude",
            "Cursor/User",
            "Cursor/Backups",
            "Code/User",
            "Code/Backups",
            "Windsurf/User",
            "Windsurf/Backups",
            "JetBrains",
            "Joplin",
            "gcloud",
            "gh",
            "GitHub CLI",
            "rclone",
            "op",
            "ngrok",
            "stripe",
            "vercel",
            "supabase",
            "fly",
            "doppler",
            "doctl",
            "postgresql",
            "Navicat",
            "TablePlus",
            "Termius",
            "OpenVPN Connect",
            "Notepad++/backup",
            "Microsoft/Windows/PowerShell/PSReadLine",
            "Microsoft/Sticky Notes",
            "Microsoft/StickyNotes",
            "Microsoft/OneNote",
            "WinSCP.ini",
        ] {
            raw.push(roaming.join(sub));
        }
    }
    if let Some(data_local) = dirs::data_local_dir() {
        raw.push(data_local.join("DBeaverData"));
        raw.push(data_local.join("Packages/Microsoft.WindowsTerminal_8wekyb3d8bbwe/LocalState"));
        raw.push(data_local.join("Packages/Microsoft.WindowsNotepad_8wekyb3d8bbwe/LocalState/TabState"));
        raw.push(data_local.join("Packages/Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe/LocalState"));
        raw.push(data_local.join("Packages/Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe/LocalCache"));
        raw.push(data_local.join("Packages/Microsoft.Office.OneNote_8wekyb3d8bbwe/LocalState"));
        raw.push(data_local.join("Packages/Microsoft.Office.OneNote_8wekyb3d8bbwe/LocalCache"));
        raw.push(data_local.join("Microsoft/OneNote"));
        raw.push(data_local.join("Microsoft/StickyNotes"));
        raw.push(data_local.join("Microsoft/Sticky Notes"));
        raw.push(data_local.join("Microsoft/Notes"));
        raw.push(data_local.join("Microsoft/Office/16.0/OneNote"));
        raw.push(data_local.join("Microsoft/Office/16.0/StickyNotes"));
        raw.push(data_local.join("Microsoft/Office/16.0/Notes"));
        raw.push(data_local.join("Microsoft/Office/StickyNotes"));
        raw.push(data_local.join("Microsoft/Office/Notes"));
        raw.push(data_local.join("SMemo"));
        raw.push(data_local.join("MemoIt"));
    }
    if let Some(data_dir) = dirs::data_dir() {
        raw.push(data_dir.join("DBeaverData"));
    }
}

fn push_windows_roaming_configs(user_dir: &Path, raw: &mut Vec<PathBuf>) {
    for sub in [
        "AppData/Roaming/FileZilla",
        "AppData/Roaming/DBeaverData",
        "AppData/Local/DBeaverData",
        "AppData/Roaming/HeidiSQL",
        "AppData/Roaming/MobaXterm",
        "AppData/Roaming/mRemoteNG",
        "AppData/Roaming/Postman",
        "AppData/Roaming/Insomnia",
        "AppData/Roaming/Bruno",
        "AppData/Roaming/Claude",
        "AppData/Roaming/Cursor/User",
        "AppData/Roaming/Cursor/Backups",
        "AppData/Roaming/Code/User",
        "AppData/Roaming/Code/Backups",
        "AppData/Roaming/Windsurf/User",
        "AppData/Roaming/Windsurf/Backups",
        "AppData/Roaming/JetBrains",
        "AppData/Roaming/Joplin",
        "AppData/Roaming/gcloud",
        "AppData/Roaming/GitHub CLI",
        "AppData/Roaming/rclone",
        "AppData/Roaming/postgresql",
        "AppData/Roaming/Navicat",
        "AppData/Roaming/TablePlus",
        "AppData/Roaming/Termius",
        "AppData/Roaming/OpenVPN Connect",
        "AppData/Roaming/Notepad++/backup",
        "AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine",
        "AppData/Roaming/Microsoft/Sticky Notes",
        "AppData/Roaming/Microsoft/StickyNotes",
        "AppData/Roaming/Microsoft/OneNote",
        "AppData/Roaming/WinSCP.ini",
        "AppData/Local/Packages/Microsoft.WindowsNotepad_8wekyb3d8bbwe/LocalState/TabState",
        "AppData/Local/Packages/Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe/LocalState",
        "AppData/Local/Packages/Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe/LocalCache",
        "AppData/Local/Packages/Microsoft.Office.OneNote_8wekyb3d8bbwe/LocalState",
        "AppData/Local/Packages/Microsoft.Office.OneNote_8wekyb3d8bbwe/LocalCache",
        "AppData/Local/Microsoft/OneNote",
        "AppData/Local/Microsoft/StickyNotes",
        "AppData/Local/Microsoft/Sticky Notes",
        "AppData/Local/Microsoft/Notes",
        "AppData/Local/Microsoft/Office/16.0/OneNote",
        "AppData/Local/Microsoft/Office/16.0/StickyNotes",
        "AppData/Local/Microsoft/Office/16.0/Notes",
        "AppData/Local/Microsoft/Office/StickyNotes",
        "AppData/Local/Microsoft/Office/Notes",
        "OpenVPN/config",
    ] {
        raw.push(user_dir.join(sub));
    }
}

fn push_config_only_root(user_root: &Path, out: &mut Vec<PathBuf>) {
    for rel in [
        // Cloud, SSH, Kubernetes, Docker, AI/MCP, VPN & CLI credentials (2026 infostealer targets)
        ".ssh",
        ".aws",
        ".azure",
        ".kube",
        ".docker",
        ".config/gcloud",
        ".config/gh",
        ".config/rclone",
        ".config/op",
        ".config/ngrok",
        ".config/stripe",
        ".config/vercel",
        ".config/supabase",
        ".config/fly",
        ".config/doppler",
        ".config/doctl",
        ".gnupg",
        ".claude",
        ".claude.json",
        ".cursor",
        ".gemini",
        ".codex",
        ".windsurf",
        ".codeium",
        ".continue",
        ".terraform.d",
        ".m2/settings.xml",
        ".m2/settings-security.xml",
        ".gradle/gradle.properties",
        ".cargo/credentials",
        ".cargo/credentials.toml",
        ".composer/auth.json",
        ".gem/credentials",
        ".pip/pip.conf",
        ".npmrc",
        ".yarnrc",
        ".yarnrc.yml",
        ".pypirc",
        ".netrc",
        "_netrc",
        ".pgpass",
        ".my.cnf",
        ".s3cfg",
        ".boto",
        ".dockercfg",
        ".vault-token",
        ".git-credentials",
        ".gitconfig",
        ".bash_history",
        ".zsh_history",
        ".bashrc",
        ".zshrc",
        ".profile",
        ".zprofile",
        ".env",
        ".env.local",
        "OpenVPN/config",
        ".local/share/DBeaverData",
        ".config/joplin-desktop",
        ".config/Code/Backups",
        ".config/Cursor/Backups",
        ".config/JetBrains",
        "Library/DBeaverData",
        "Library/Group Containers/group.com.apple.notes",
        "Library/Containers/com.apple.Stickies/Data/Library/Stickies",
    ] {
        out.push(user_root.join(rel));
    }
}

fn push_quick_user_root(user_root: &Path, include_onedrive: bool, out: &mut Vec<PathBuf>) {
    for rel in [
        // Employee end-user folders
        "Desktop",
        "Documents",
        "Downloads",
        "바탕 화면",
        "문서",
        "다운로드",
        "Documents/NetSarang Computer",
        // Common developer workspace roots (crucial on Linux/macOS/WSL2)
        "projects",
        "Projects",
        "workspace",
        "workspaces",
        "dev",
        "code",
        "repos",
        "git",
        "work",
        "source/repos",
        "IdeaProjects",
        "PycharmProjects",
    ] {
        out.push(user_root.join(rel));
    }
    push_config_only_root(user_root, out);
    // Catch files saved directly inside the user root (e.g. C:\Users\<user>\비밀번호.txt or .env.prod)
    if let Ok(entries) = std::fs::read_dir(user_root) {
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            let is_top_file = ft.is_file();
            let is_onedrive_dir = include_onedrive
                && ft.is_dir()
                && entry
                    .file_name()
                    .to_string_lossy()
                    .to_ascii_lowercase()
                    .starts_with("onedrive");
            if is_top_file || is_onedrive_dir {
                out.push(entry.path());
            }
        }
    }
}

fn wsl_windows_user_dirs() -> Vec<PathBuf> {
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

fn deduplicate_existing_roots(raw: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut existing: Vec<PathBuf> = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();
    for p in raw {
        if !p.exists() {
            continue;
        }
        let norm = std::fs::canonicalize(&p).unwrap_or(p);
        if seen.insert(norm.clone()) {
            existing.push(norm);
        }
    }

    existing.sort_by_key(|p| (p.components().count(), p.as_os_str().len()));

    let mut deduped: Vec<PathBuf> = Vec::new();
    for candidate in existing {
        let covered_by_ancestor = deduped
            .iter()
            .any(|ancestor| ancestor.is_dir() && candidate.starts_with(ancestor));
        if !covered_by_ancestor {
            deduped.push(candidate);
        }
    }
    deduped
}

pub fn should_skip_dir(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let mut name_has_skip_match = false;
    let mut is_cache_dir = false;
    let mut is_uwp_cache_name = false;
    let mut is_uwp_local_cache = false;
    let mut is_extensions_dir = false;
    let mut is_ide_server_runtime_subdir = false;
    with_ascii_lower(name, |lower| {
        if lower == "cache" || lower == "caches" {
            is_cache_dir = true;
            return;
        }
        name_has_skip_match = matches!(
            lower,
            "system volume information"
                | "windows"
                | "windows.old"
                | "recovery"
                | "perflogs"
                | "msocache"
                | "config.msi"
                | "$windows.~bt"
                | "$windows.~ws"
                | "$winreagent"
                | "$sysreset"
                | "onedrivetemp"
                | "boot"
                | "documents and settings"
                | "application data"
                | "local settings"
                | "my documents"
                | "nethood"
                | "printhood"
                | "sendto"
                | "templates"
                | "cookies"
                | "recent"
                | "start menu"
                | "시작 메뉴"
                | "program files"
                | "program files (x86)"
                | "windowsapps"
                | "cef"
                | "ebwebview"
                | "squirreltemp"
                | "crashdumps"
                | "crashreportclient"
                | "d3dscache"
                | "temporary internet files"
                | "package cache"
                | "softwaredistribution"
                | "usoshared"
                | "usoprivate"
                | "ahnlab"
                | "nprotect"
                | "wizvera"
                | "signkorea"
                | "node_modules"
                | "target"
                | ".venv"
                | "venv"
                | "virtualenv"
                | "__pycache__"
                | ".pytest_cache"
                | ".mypy_cache"
                | ".ruff_cache"
                | ".tox"
                | ".next"
                | ".nuxt"
                | ".turbo"
                | ".svelte-kit"
                | ".parcel-cache"
                | ".angular"
                | "dist"
                | "out"
                | ".cache"
                | "code cache"
                | "gpucache"
                | "dawnwebgpucache"
                | "dawngraphitecache"
                | "crashpad"
                | "workspacestorage"
                | "globalstorage"
                | "indexeddb"
                | "service worker"
                | "local storage"
                | "session storage"
                | "blob_storage"
                | "partitions"
                | "browser-profile"
                | "browser_profile"
                | ".system_generated"
                | "code_tracker"
                | "crashreports"
                | ".terraform"
                | ".svn"
                | ".hg"
                | ".zig-cache"
                | "zig-out"
                | "coverage"
                | "htmlcov"
                | ".rustup"
                | ".npm"
                | ".pnpm-store"
                | ".yarn"
                | ".nuget"
                | "pods"
                | "deriveddata"
                | ".vscode-server"
                | ".cursor-server"
                | ".windsurf-server"
                | ".pyenv"
                | ".nvm"
                | ".fnm"
                | ".asdf"
                | ".rbenv"
                | ".sdkman"
                | ".conda"
                | "miniconda3"
                | "anaconda3"
                | ".volta"
                | ".bun"
                | ".deno"
                | ".pub-cache"
                | ".dartserver"
                | ".mix"
                | ".hex"
                | ".ivy2"
                | ".sbt"
                | ".npm-cache"
                | "npm-cache"
                | "pnpm-store"
                | "ms-playwright"
                | "site-packages"
                | "dist-packages"
        ) || lower.ends_with(".egg-info")
            || lower.ends_with(".dist-info");
        if !name_has_skip_match {
            is_extensions_dir = lower == "extensions";
            is_ide_server_runtime_subdir =
                matches!(lower, "bin" | "extensions" | "cli" | "data");
            is_uwp_local_cache = lower == "localcache";
            is_uwp_cache_name = matches!(
                lower,
                "localcache"
                    | "tempstate"
                    | "roamingstate"
                    | "ac"
                    | "settings"
                    | "systemappdata"
                    | "diagoutputdir"
            );
        }
    });
    if is_cache_dir {
        // Keep OneNote / Sticky Notes offline note caches (e.g. `Microsoft/OneNote/16.0/cache`),
        // while pruning all unrelated browser/runtime `cache` folders immediately.
        let is_note_cache = path_bytes_contains_ci(path, b"onenote")
            || path_bytes_contains_ci(path, b"stickynotes")
            || path_bytes_contains_ci(path, b"sticky notes");
        if !is_note_cache {
            return true;
        }
    }
    if name_has_skip_match {
        return true;
    }
    // Prune heavy runtime subdirectories (`bin/`, `extensions/`, `cli/`, `data/`) inside home-level
    // remote IDE server dot-directories (e.g. `~/.antigravity-ide-server/{bin,extensions,data}`),
    // while keeping top-level `.env`/config files and infra server dot-dirs (`.mcp-server`, `.auth-server`, etc.) scanned.
    if is_ide_server_runtime_subdir
        && let Some(parent) = path.parent()
        && let Some(parent_name) = parent.file_name().and_then(|n| n.to_str())
        && parent_name.starts_with('.')
        && parent.parent().is_some_and(is_user_home_dir)
    {
        let parent_lower = parent_name.to_ascii_lowercase();
        if (parent_lower.ends_with("-server") || parent_lower.ends_with("-server-insiders"))
            && !matches!(
                parent_lower.as_str(),
                ".mcp-server"
                    | ".auth-server"
                    | ".oauth-server"
                    | ".vault-server"
                    | ".ssh-server"
                    | ".vpn-server"
                    | ".db-server"
                    | ".prod-server"
                    | ".api-server"
                    | ".proxy-server"
                    | ".mail-server"
                    | ".git-server"
            )
        {
            return true;
        }
    }
    if is_extensions_dir
        && let Some(parent) = path.parent()
        && let Some(parent_name) = parent.file_name().and_then(|n| n.to_str())
        && parent_name.starts_with('.')
        && parent.parent().is_some_and(is_user_home_dir)
        && !matches!(
            parent_name.to_ascii_lowercase().as_str(),
            ".config"
                | ".local"
                | ".ssh"
                | ".aws"
                | ".azure"
                | ".docker"
                | ".gcloud"
                | ".gnupg"
                | ".kube"
                | ".cargo"
                | ".github"
                | ".gitlab"
                | ".devcontainer"
                | ".vault"
        )
    {
        return true;
    }

    // Zero-allocation fast-reject before normalizing full path string.
    static DIR_PATH_AC: OnceLock<AhoCorasick> = OnceLock::new();
    let dir_ac = DIR_PATH_AC.get_or_init(|| {
        AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build([
                "appdata",
                ".gemini",
                ".claude",
                ".codex",
                ".cursor",
                ".windsurf",
                ".agents",
                ".git",
                ".cargo",
                ".m2",
                ".gradle",
                "windows",
                "history",
                "programdata",
                "users/all users",
                "users\\all users",
                "users/default",
                "users\\default",
                "library",
                ".vscode",
                ".local",
                "pkg",
                "/proc",
                "/sys",
                "/dev",
                "/run",
                "/usr",
                "/snap",
                "/tmp",
                "/var",
            ])
            .expect("valid dir path AhoCorasick")
    });
    if !dir_ac.is_match(path.as_os_str().as_encoded_bytes()) {
        return false;
    }

    let raw_norm = path.to_string_lossy().replace('\\', "/");
    let path_str = raw_norm.strip_prefix("//?/").unwrap_or(&raw_norm);
    let path_lower = path_str.to_ascii_lowercase();

    // AppData allowlists: keep only credential/editor-relevant targets while skipping 200k+
    // browser/updater/driver caches, and keep AppData/Local/Temp/<sub..> untouched when a test
    // explicitly sets its scan root inside %TEMP%.
    if let Some((_, after)) = path_lower.split_once("/appdata/local/") {
        let mut parts = after.split('/');
        let top = parts.next().unwrap_or("");
        if !top.is_empty()
            && top != "temp"
            && !matches!(
                top,
                "dbeaverdata"
                    | "aws"
                    | "awstoolkit"
                    | "gcloud"
                    | "github cli"
                    | "gh"
                    | "rclone"
                    | "op"
                    | "ngrok"
                    | "postman"
                    | "insomnia"
                    | "bruno"
                    | "heidisql"
                    | "mobaxterm"
                    | "mremoteng"
                    | "navicat"
                    | "tableplus"
                    | "termius"
                    | "openvpn"
                    | "openvpn connect"
                    | "notepad++"
                    | "winscp"
                    | "packages"
                    | "microsoft"
                    | "smemo"
                    | "memoit"
                    | "joplin"
            )
        {
            return true;
        }
        if top == "microsoft"
            && let Some(sub) = parts.next()
        {
            if matches!(
                sub,
                "onenote" | "stickynotes" | "sticky notes" | "notes" | "notessdk"
            ) {
                // Keep OneNote and Sticky Notes local stores (including `notes.sdk_*.db`).
            } else if sub == "office" {
                if let Some(sub2) = parts.next() {
                    if matches!(
                        sub2,
                        "onenote" | "stickynotes" | "sticky notes" | "notes" | "notessdk"
                    ) {
                        // Direct Office notes directory
                    } else if matches!(sub2, "16.0" | "15.0") {
                        if let Some(sub3) = parts.next()
                            && !matches!(
                                sub3,
                                "onenote"
                                    | "stickynotes"
                                    | "sticky notes"
                                    | "notes"
                                    | "notessdk"
                                    | "cache"
                            )
                        {
                            return true;
                        }
                    } else {
                        return true;
                    }
                }
            } else {
                return true;
            }
        }
    }

    if let Some((_, after)) = path_lower.split_once("/appdata/roaming/") {
        let mut parts = after.split('/');
        let top = parts.next().unwrap_or("");
        if !top.is_empty() {
            let allowed_roaming = matches!(
                top,
                "filezilla"
                    | "dbeaverdata"
                    | "heidisql"
                    | "mobaxterm"
                    | "mremoteng"
                    | "postman"
                    | "insomnia"
                    | "bruno"
                    | "claude"
                    | "cursor"
                    | "code"
                    | "windsurf"
                    | "gcloud"
                    | "gh"
                    | "github cli"
                    | "rclone"
                    | "op"
                    | "ngrok"
                    | "stripe"
                    | "vercel"
                    | "supabase"
                    | "fly"
                    | "doppler"
                    | "doctl"
                    | "postgresql"
                    | "navicat"
                    | "tableplus"
                    | "termius"
                    | "openvpn"
                    | "openvpn connect"
                    | "notepad++"
                    | "winscp"
                    | "aws"
                    | "azure"
                    | "microsoft"
                    | "jetbrains"
                    | "joplin"
            );
            if !allowed_roaming {
                return true;
            }
            if top == "microsoft"
                && let Some(sub) = parts.next()
            {
                if matches!(sub, "sticky notes" | "stickynotes" | "onenote") {
                    // Legacy StickyNotes.snt and Roaming OneNote stores
                } else if sub == "windows" {
                    if let Some(sub2) = parts.next() {
                        if sub2 != "powershell" {
                            return true;
                        }
                        if let Some(sub3) = parts.next()
                            && sub3 != "psreadline"
                        {
                            return true;
                        }
                    }
                } else {
                    return true;
                }
            }
            if matches!(top, "code" | "cursor" | "windsurf")
                && let Some(sub) = parts.next()
                && !matches!(sub, "user" | "backups")
            {
                return true;
            }
        }
    }

    // Inside AppData/Local/Packages, keep Windows 11 Notepad TabState, Windows Terminal,
    // Sticky Notes (`plum.sqlite`, `notes.sdk_*.db`), and OneNote (`Microsoft.Office.OneNote_*`),
    // skipping heavy UWP caches and all unrelated UWP apps.
    if let Some((_, after)) = path_lower.split_once("/appdata/local/packages/") {
        let mut segs = after.split('/');
        let pkg = segs.next().unwrap_or("");
        let is_notes_uwp = pkg.starts_with("microsoft.microsoftstickynotes_")
            || pkg.starts_with("microsoft.office.onenote_");
        let is_target_uwp = is_notes_uwp
            || pkg.starts_with("microsoft.windowsnotepad_")
            || pkg.starts_with("microsoft.windowsterminal_");
        if !is_target_uwp {
            return true;
        }
        let uwp_sub = segs.next().unwrap_or("");
        let sub_is_uwp_cache = matches!(
            uwp_sub,
            "localcache"
                | "tempstate"
                | "roamingstate"
                | "ac"
                | "settings"
                | "systemappdata"
                | "diagoutputdir"
        );
        if is_uwp_cache_name || sub_is_uwp_cache {
            let allow_notes_local_cache = is_notes_uwp
                && uwp_sub == "localcache"
                && (!is_uwp_cache_name || is_uwp_local_cache);
            if !allow_notes_local_cache {
                return true;
            }
        }
    }

    // Principled credential-subdir allowlist for AI CLI / agent dot-directories:
    // Top-level files inside `/.gemini/`, `/.claude/`, `/.codex/`, `/.cursor/`, `/.windsurf/`, `/.agents/`
    // stay 100% scanned, while subdirectories are pruned unless their first segment stores auth/config.
    let is_ai_cli_non_auth_subdir = [
        "/.gemini/",
        "/.claude/",
        "/.codex/",
        "/.cursor/",
        "/.windsurf/",
        "/.agents/",
    ]
    .iter()
    .any(|cli_root| {
        path_lower.split_once(cli_root).is_some_and(|(_, tail)| {
            let first = tail.split('/').next().unwrap_or("");
            !first.is_empty()
                && !matches!(first, "auth" | "credentials" | "mcp" | "keys" | "profiles")
        })
    });
    if is_ai_cli_non_auth_subdir {
        return true;
    }

    // Note: `.git` itself is NOT skipped so `.git/config` Basic Auth URLs are scanned,
    // while heavy `.git/objects`, `.git/logs`, `.git/hooks`, `.git/refs` ARE skipped.
    // Top-level AI configs (`.gemini`, `.claude`, `.cursor`) stay scanned, while verbose
    // conversation transcripts, extension bundles, and game custom map caches are skipped.
    if path_lower.ends_with("/.git/objects")
        || path_lower.ends_with("/.git/logs")
        || path_lower.ends_with("/.git/hooks")
        || path_lower.ends_with("/.git/refs")
        || path_lower.ends_with("/.git/info")
        || ((path_lower.contains("/.git/modules/") || path_lower.contains("/.git/worktrees/"))
            && (path_lower.ends_with("/objects")
                || path_lower.ends_with("/logs")
                || path_lower.ends_with("/hooks")
                || path_lower.ends_with("/refs")
                || path_lower.ends_with("/info")))
        || path_lower.ends_with("/.cargo/registry")
        || path_lower.ends_with("/.cargo/git")
        || path_lower.ends_with("/.cargo/bin")
        || path_lower.ends_with("/.m2/repository")
        || path_lower.ends_with("/.gradle/caches")
        || path_lower.ends_with("/.gradle/wrapper")
        || path_lower.ends_with("/.gradle/daemon")
        || path_lower.ends_with("/appdata/local/temp")
        || path_lower.ends_with("/windows/temp")
        || path_lower.ends_with("/code/user/history")
        || path_lower.ends_with("/cursor/user/history")
        || path_lower.ends_with("/windsurf/user/history")
        || path_lower.ends_with("/programdata/microsoft")
        || path_lower.ends_with("/programdata/package cache")
        || path_lower.ends_with("/programdata/docker")
        || path_lower.ends_with("/programdata/nvidia corporation")
        || path_lower.ends_with("/users/all users")
        || path_lower.ends_with("/users/default")
        || path_lower.ends_with("/users/default user")
        || path_lower.ends_with("/library/caches")
        || path_lower.ends_with("/.local/opt")
        || path_lower.ends_with("/.local/lib")
        || path_lower.ends_with("/.local/bin")
        || path_lower.ends_with("/.local/pipx")
        || path_lower.ends_with("/.local/state")
        || path_lower.ends_with("/.local/share/uv")
        || path_lower.ends_with("/.local/share/virtualenvs")
        || path_lower.ends_with("/.local/share/pnpm")
        || path_lower.ends_with("/.local/share/pip")
        || path_lower.ends_with("/.local/share/mise")
        || path_lower.ends_with("/.local/share/trash")
        || path_lower.ends_with("/go/pkg")
        || path_lower.ends_with("/appdata/local/programs")
        || path_lower.ends_with("/appdata/local/google")
        || path_lower.ends_with("/appdata/local/mozilla")
        || path_lower.ends_with("/appdata/local/bravesoftware")
        || path_lower.ends_with("/appdata/local/docker")
        || path_lower.ends_with("/appdata/local/pip")
        || path_lower.ends_with("/appdata/local/uv")
        || path_lower.ends_with("/appdata/local/npm-cache")
        || path_lower.ends_with("/appdata/local/pnpm")
        || path_lower.ends_with("/appdata/local/yarn")
        || path_lower.ends_with("/appdata/local/jetbrains")
        || path_lower.ends_with("/appdata/local/anthropicclaude")
        || path_lower.ends_with("/appdata/local/cursor")
        || path_lower.ends_with("/appdata/locallow")
        || path_lower.ends_with("/library/containers")
        || path_lower.ends_with("/library/developer")
    {
        return true;
    }

    matches!(
        path_str,
        "/proc" | "/sys" | "/dev" | "/run" | "/usr" | "/snap" | "/tmp" | "/var/tmp"
    )
}

fn is_root_anchored_home_container(gp: &Path) -> bool {
    let Some(anc) = gp.parent() else {
        return true;
    };
    let lower_raw = anc.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    let norm = lower_raw
        .strip_prefix("//?/unc/")
        .or_else(|| lower_raw.strip_prefix("//?/"))
        .unwrap_or(&lower_raw)
        .trim_end_matches('/');
    // Filesystem root `/`, Windows drive root `c:`, WSL mount `/mnt/c`, or UNC share `//wsl.localhost/<distro>`
    if norm.is_empty()
        || (norm.len() == 2 && norm.as_bytes()[0].is_ascii_alphabetic() && norm.as_bytes()[1] == b':')
    {
        return true;
    }
    if norm.starts_with("/mnt/") && norm.len() == 6 && norm.as_bytes()[5].is_ascii_alphabetic() {
        return true;
    }
    // `//wsl.localhost/<distro>` or `//wsl$/<distro>` or `wsl.localhost/<distro>` (stripped `//?/unc/`)
    let stripped = norm.trim_start_matches('/');
    let mut segs = stripped.split('/');
    matches!(segs.next(), Some("wsl.localhost" | "wsl$"))
        && segs.next().is_some_and(|d| !d.is_empty())
        && segs.next().is_none()
}

fn is_user_home_dir(dir: &Path) -> bool {
    let Some(name) = dir.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if name.eq_ignore_ascii_case("root") && is_root_anchored_home_container(dir) {
        return true;
    }
    dir.parent().is_some_and(|gp| {
        gp.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|g| g.eq_ignore_ascii_case("home") || g.eq_ignore_ascii_case("users"))
            && is_root_anchored_home_container(gp)
    })
}

pub fn is_manual_memo_priority_dir(path: &Path) -> bool {
    static PRIORITY_DIR_AC: OnceLock<AhoCorasick> = OnceLock::new();
    let ac = PRIORITY_DIR_AC.get_or_init(|| {
        AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build([
                "desktop",
                "documents",
                "downloads",
                "onedrive",
                "tabstate",
                "notepad++",
                "stickynotes",
                "sticky notes",
                "onenote",
                "notes.sdk",
                "backups",
                "scratches",
                "바탕 화면",
                "문서",
                "다운로드",
            ])
            .expect("valid priority dir AhoCorasick")
    });
    if !ac.is_match(path.as_os_str().as_encoded_bytes()) {
        return false;
    }
    let lower = path.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    lower.contains("/desktop/")
        || lower.contains("/documents/")
        || lower.contains("/downloads/")
        || lower.contains("/onedrive/")
        || lower.contains("/onedrive - ")
        || lower.contains("/tabstate/")
        || lower.contains("/notepad++/backup/")
        || lower.contains("/microsoft.microsoftstickynotes_")
        || lower.contains("/microsoft.office.onenote_")
        || lower.contains("/microsoft/onenote/")
        || lower.contains("/microsoft/stickynotes/")
        || lower.contains("/microsoft/sticky notes/")
        || lower.contains("/microsoft/notes/")
        || lower.contains("/notes.sdk")
        || lower.contains("/backups/")
        || lower.contains("/scratches/")
        || lower.contains("/바탕 화면/")
        || lower.contains("/문서/")
        || lower.contains("/다운로드/")
}

/// Returns true only for automated unit/integration test *source code* files (never documents,
/// `.txt`, `.md`, `.env`, archives, or config files), so developer test suites can be excluded
/// by default without hiding plain-text memos or credential files placed inside test trees.
pub fn is_test_source_file(path: &Path) -> bool {
    let is_code_ext = with_file_ext_lower(path, |ext| {
        matches!(
            ext,
            "py" | "rs"
                | "js"
                | "ts"
                | "tsx"
                | "jsx"
                | "mjs"
                | "cjs"
                | "java"
                | "go"
                | "kt"
                | "cs"
                | "rb"
                | "php"
                | "c"
                | "cpp"
                | "h"
                | "hpp"
                | "swift"
                | "scala"
        )
    });
    if !is_code_ext {
        return false;
    }

    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        let name_hit = with_ascii_lower(name, |lower| {
            lower.starts_with("test_")
                || lower == "conftest.py"
                || lower.contains("_test.")
                || lower.contains(".test.")
                || lower.contains(".spec.")
        });
        if name_hit {
            return true;
        }
    }

    static TEST_SEG_AC: OnceLock<AhoCorasick> = OnceLock::new();
    let seg_ac = TEST_SEG_AC.get_or_init(|| {
        AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build([
                "tests",
                "test",
                "__tests__",
                "spec",
                "specs",
                "fixtures",
                "testdata",
                "e2e",
            ])
            .expect("valid test dir AhoCorasick")
    });
    if !seg_ac.is_match(path.as_os_str().as_encoded_bytes()) {
        return false;
    }

    let norm_path = path.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    [
        "/tests/",
        "/test/",
        "/__tests__/",
        "/spec/",
        "/specs/",
        "/fixtures/",
        "/testdata/",
        "/e2e/",
    ]
    .iter()
    .any(|seg| norm_path.contains(seg))
}

/// 6-tier priority for result triage ordering:
/// - `5`: Paired ID + Password inside user documents, memos, spreadsheets, or Sticky Notes
/// - `4`: Paired ID + Password inside `.env`, config files, or database URIs
/// - `3`: Unpaired user documents, memos, spreadsheets, PDFs, HWP, Sticky Notes, OneNote, encrypted archives
/// - `2`: Standard config credential stores, `.env` files, archives, remote tools, SSH keys
/// - `1`: Unified AI CLI local login session tokens (`secret.ai_cli_session_token`)
/// - `0`: Source code, HTML dumps, and hidden AI CLI local caches
pub fn finding_priority_tier(
    path: &Path,
    category: FindingCategory,
    rule_id: &str,
    has_paired_id: bool,
) -> u8 {
    let is_paired = has_paired_id
        || matches!(
            rule_id,
            "doc.explicit_id_pw_pair" | "doc.tabular_password_header" | "memo.delimited_id_password"
        );
    let doc_tier = document_priority_tier(path, category);
    if is_paired {
        return if doc_tier == 2 { 5 } else { 4 };
    }
    if rule_id == "secret.ai_cli_session_token" {
        return 1;
    }

    match doc_tier {
        2 => 3,
        1 => 2,
        _ => 0,
    }
}

/// Priority tier for result triage ordering:
/// - `2`: User documents, memos, spreadsheets, PDFs, HWP, and password-protected files
/// - `1`: Config credential stores, `.env` files, archives, remote tools, SSH keys
/// - `0`: Source code, HTML dumps, and hidden AI CLI local caches
pub fn document_priority_tier(path: &Path, category: FindingCategory) -> u8 {
    let norm = path.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    let is_ai_cache = [
        "/.codex/",
        "/.gemini/",
        "/.claude/",
        "/.cursor/",
        "/.windsurf/",
    ]
    .iter()
    .any(|seg| norm.contains(seg));

    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();

    if matches!(
        category,
        FindingCategory::PasswordDocument
            | FindingCategory::EncryptedFile
            | FindingCategory::ManualReviewMemo
    ) || matches!(
        ext.as_str(),
        "txt"
            | "md"
            | "xlsx"
            | "xls"
            | "docx"
            | "doc"
            | "pptx"
            | "ppt"
            | "hwp"
            | "hwpx"
            | "pdf"
            | "csv"
            | "tsv"
            | "rtf"
            | "odt"
            | "ods"
            | "eml"
            | "msg"
            | "one"
            | "snt"
    ) || norm.contains("/microsoft.microsoftstickynotes_")
        || norm.contains("/microsoft.office.onenote_")
        || norm.contains("/microsoft/onenote/")
        || norm.contains("/microsoft/stickynotes/")
        || norm.contains("/microsoft/sticky notes/")
        || norm.contains("/notes.sdk")
        || norm.contains("/backups/") {
        return 2;
    }

    if is_ai_cache {
        return 0;
    }

    let file_name_lower = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| n.to_ascii_lowercase())
        .unwrap_or_default();
    if matches!(
        category,
        FindingCategory::RemoteDbTool | FindingCategory::PrivateKeyCert
    ) || file_name_lower == ".env"
        || file_name_lower == ".envrc"
        || file_name_lower.starts_with(".env.")
        || file_name_lower.starts_with(".env_")
        || file_name_lower.starts_with(".env-")
        || ext == "env"
        || matches!(
            file_name_lower.as_str(),
            "mcp.json" | ".mcp.json" | "rclone.conf" | "hosts.yml" | "credentials.tfrc.json"
        )
        || matches!(
            ext.as_str(),
            "zip"
                | "7z"
                | "rar"
                | "kdbx"
                | "pem"
                | "key"
                | "ppk"
                | "p12"
                | "pfx"
                | "xsh"
                | "xfp"
                | "rdg"
                | "ovpn"
                | "tfvars"
                | "yaml"
                | "yml"
                | "ini"
                | "conf"
        )
    {
        return 1;
    }

    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skips_system_and_build_caches_but_keeps_git_config() {
        assert!(should_skip_dir(Path::new("/home/user/proj/node_modules")));
        assert!(should_skip_dir(Path::new("/mnt/c/Windows")));
        assert!(should_skip_dir(Path::new("/home/user/repo/.git/objects")));
        assert!(should_skip_dir(Path::new("/home/user/.m2/repository")));
        assert!(should_skip_dir(Path::new("/home/user/pkg/foo.egg-info")));
        assert!(should_skip_dir(Path::new("/home/user/.gemini/logs")));
        assert!(should_skip_dir(Path::new("/home/user/.gemini/tmp")));
        assert!(should_skip_dir(Path::new("/home/user/.gemini/config/skills")));
        assert!(should_skip_dir(Path::new("/home/user/.gemini/brain")));
        assert!(!should_skip_dir(Path::new("/home/user/.gemini/auth")));
        assert!(should_skip_dir(Path::new("/home/user/.claude/projects")));
        assert!(should_skip_dir(Path::new("/home/user/.codex/sessions")));
        assert!(should_skip_dir(Path::new("/home/user/.cursor/extensions")));
        assert!(should_skip_dir(Path::new("/home/user/.vscode/extensions")));
        assert!(!should_skip_dir(Path::new("/home/user/repo/.git")));
        assert!(!should_skip_dir(Path::new("/home/user/.gemini")));
        assert!(!should_skip_dir(Path::new("/home/user/.claude")));
        assert!(!should_skip_dir(Path::new("/home/user/.codex")));
        assert!(!should_skip_dir(Path::new("/home/user/.cursor")));
        assert!(!should_skip_dir(Path::new("/home/user/.ssh")));
        assert!(!should_skip_dir(Path::new("/home/user/Desktop")));
        assert!(!should_skip_dir(Path::new("/home/user/.config/gh")));
        assert!(!should_skip_dir(Path::new("/home/user/.config/rclone")));
        assert!(!should_skip_dir(Path::new("/home/user/task")));
        assert!(should_skip_dir(Path::new("/home/user/.vscode-server")));
        assert!(should_skip_dir(Path::new("/home/user/.local/opt")));
        assert!(should_skip_dir(Path::new("/home/user/.local/share/uv")));
        assert!(should_skip_dir(Path::new("/mnt/c/Users/User/AppData/Local/Programs")));
        assert!(should_skip_dir(Path::new("/home/user/.cargo/registry")));
        assert!(should_skip_dir(Path::new("/home/user/.config/Code/User/workspaceStorage")));
        assert!(should_skip_dir(Path::new("/tmp")));
        assert!(!should_skip_dir(Path::new("/home/user/Desktop/temp")));
        assert!(!should_skip_dir(Path::new("/home/user/Downloads/tmp")));
        assert!(!should_skip_dir(Path::new("/home/user/.cargo")));

        // Full-drive OS/recovery vs user directories, StickyNotes, Backups, OneNote & Recycle Bin
        assert!(should_skip_dir(Path::new("/mnt/c/Recovery")));
        assert!(!should_skip_dir(Path::new("/mnt/d/$Recycle.Bin")));
        assert!(should_skip_dir(Path::new("/mnt/d/System Volume Information")));
        assert!(should_skip_dir(Path::new("/mnt/c/Windows.old")));
        assert!(should_skip_dir(Path::new(
            "/mnt/c/Users/User/AppData/Local/Packages/SpotifyAB.SpotifyMusic_zpdnekdrzrea0"
        )));
        assert!(!should_skip_dir(Path::new(
            "/mnt/c/Users/User/AppData/Local/Packages"
        )));
        assert!(!should_skip_dir(Path::new(
            "/mnt/c/Users/User/AppData/Local/Packages/Microsoft.WindowsNotepad_8wekyb3d8bbwe"
        )));
        assert!(!should_skip_dir(Path::new(
            "/mnt/c/Users/User/AppData/Local/Packages/Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe/LocalState"
        )));
        assert!(!should_skip_dir(Path::new(
            "/mnt/c/Users/User/AppData/Roaming/Code/Backups"
        )));
        assert!(!should_skip_dir(Path::new(
            "/mnt/c/Users/User/AppData/Local/Microsoft/OneNote/16.0/Backup"
        )));
        assert!(should_skip_dir(Path::new(
            "/mnt/c/Users/User/AppData/Local/Microsoft/Edge"
        )));
        assert!(!should_skip_dir(Path::new(
            "/mnt/c/Users/User/AppData/Local/Packages/Microsoft.WindowsNotepad_8wekyb3d8bbwe/LocalState/TabState"
        )));
        assert!(should_skip_dir(Path::new(
            "/mnt/c/Users/User/AppData/Local/Packages/Microsoft.WindowsNotepad_8wekyb3d8bbwe/LocalCache"
        )));
        assert!(!should_skip_dir(Path::new("/mnt/d/업무")));
        assert!(!should_skip_dir(Path::new("/mnt/d/Projects")));
        assert!(!should_skip_dir(Path::new("/mnt/c/work")));

        // NTFS junctions, noisy AppData caches, and game folders vs legitimate AppData credential targets
        assert!(should_skip_dir(Path::new("/mnt/c/Users/User/AppData/Local/Application Data")));
        assert!(should_skip_dir(Path::new("/mnt/c/Users/User/Local Settings")));
        assert!(should_skip_dir(Path::new("/mnt/c/Users/User/AppData/Local/Google")));
        assert!(should_skip_dir(Path::new("/mnt/c/Users/User/AppData/Roaming/Microsoft/Teams")));
        assert!(should_skip_dir(Path::new("/mnt/c/Users/User/AppData/Roaming/Code/CachedExtensionVSIXs")));
        assert!(should_skip_dir(Path::new("/mnt/c/Users/User/AppData/Local/Docker")));
        assert!(!should_skip_dir(Path::new(
            "/mnt/c/Users/User/AppData/Local/Temp/lsa_test/Desktop"
        )));
        assert!(!should_skip_dir(Path::new(
            "/mnt/c/Users/User/AppData/Roaming/FileZilla"
        )));
        assert!(!should_skip_dir(Path::new(
            "/mnt/c/Users/User/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine"
        )));
        assert!(!should_skip_dir(Path::new(
            "/mnt/c/Users/User/AppData/Roaming/Code/User"
        )));

        // Home-level dot-IDE extensions/ and remote IDE `.*-server/{bin,extensions,cli,data}` pruning,
        // while preserving top-level `.env`, infra dot-servers, project dot-dirs, cloud dot-dirs, and ProgramData logs
        assert!(should_skip_dir(Path::new("/home/user/.antigravity/extensions")));
        assert!(should_skip_dir(Path::new("/mnt/c/Users/User/.antigravity-ide/extensions")));
        assert!(should_skip_dir(Path::new("/home/user/.zed/extensions")));
        assert!(should_skip_dir(Path::new("/home/user/.antigravity-ide-server/bin")));
        assert!(should_skip_dir(Path::new("/home/user/.antigravity-ide-server/extensions")));
        assert!(should_skip_dir(Path::new("/home/user/.antigravity-ide-server/data")));
        assert!(!should_skip_dir(Path::new("/home/user/.antigravity-ide-server")));
        assert!(!should_skip_dir(Path::new("/home/user/.mcp-server")));
        assert!(!should_skip_dir(Path::new("/home/user/.mcp-server/data")));
        assert!(!should_skip_dir(Path::new("/home/user/.auth-server/bin")));
        assert!(!should_skip_dir(Path::new("/home/user/.vault-server/data")));
        assert!(!should_skip_dir(Path::new("/home/user/repo/users/alice/.custom/extensions")));
        assert!(should_skip_dir(Path::new("//wsl.localhost/Ubuntu/home/abyss/.antigravity-ide-server/bin")));
        assert!(should_skip_dir(Path::new("//wsl.localhost/Ubuntu/root/.antigravity-ide-server/extensions")));
        #[cfg(windows)]
        {
            assert!(should_skip_dir(Path::new(r"\\wsl.localhost\Ubuntu\home\abyss\.antigravity-ide-server\bin")));
            assert!(should_skip_dir(Path::new(r"\\wsl.localhost\Ubuntu\root\.antigravity-ide-server\extensions")));
        }
        assert!(should_skip_dir(Path::new("/home/user/.agents/skills")));
        assert!(!should_skip_dir(Path::new("/home/user/.agents")));
        assert!(!should_skip_dir(Path::new("/home/user/.agents/auth")));
        assert!(!should_skip_dir(Path::new("/home/user/Desktop/extensions")));
        assert!(!should_skip_dir(Path::new("/home/user/.config/extensions")));
        assert!(!should_skip_dir(Path::new("/home/user/.azure/extensions")));
        assert!(!should_skip_dir(Path::new("/home/user/.docker/extensions")));
        assert!(!should_skip_dir(Path::new("/home/user/projects/myapp/.github/extensions")));
        assert!(!should_skip_dir(Path::new("/home/user/projects/app/extensions")));
        assert!(!should_skip_dir(Path::new("/mnt/c/ProgramData/PostgreSQL/16/data/log")));
        assert!(!should_skip_dir(Path::new("/mnt/c/ProgramData/Jenkins/logs")));
        assert!(!should_skip_dir(Path::new("/mnt/c/ProgramData/SomeVendor/config")));

        let sample_mounts = "\
C:\\134 /mnt/c 9p rw,noatime,aname=drvfs;path=C:\\;uid=1000 0 0\n\
D:\\134 /mnt/d 9p rw,noatime,aname=drvfs;path=D:\\;uid=1000 0 0\n\
\\\\server\\share /mnt/z 9p rw,noatime,aname=drvfs;path=\\\\server\\share;uid=1000 0 0\n\
drivers /usr/lib/wsl/drivers 9p ro,nosuid 0 0\n";
        let parsed = parse_wsl_local_drives_from_mounts(sample_mounts);
        assert_eq!(parsed, vec![PathBuf::from("/mnt/c"), PathBuf::from("/mnt/d")]);
    }

    #[test]
    fn identifies_test_source_files_without_skipping_docs_or_envs() {
        assert!(is_test_source_file(Path::new(
            "/mnt/c/Users/User/Desktop/Dev/project/tests/test_internal_git.py"
        )));
        assert!(is_test_source_file(Path::new(
            "/home/user/app/src/auth.spec.ts"
        )));
        assert!(is_test_source_file(Path::new(
            "/home/user/app/conftest.py"
        )));

        assert!(!is_test_source_file(Path::new(
            "/home/user/app/tests/비밀번호.txt"
        )));
        assert!(!is_test_source_file(Path::new("/home/user/app/tests/.env")));
        assert!(!is_test_source_file(Path::new(
            "/home/user/Desktop/새 텍스트 문서.txt"
        )));
        assert!(!is_test_source_file(Path::new("/home/user/app/src/main.rs")));

        assert_eq!(
            document_priority_tier(
                Path::new("/home/user/Desktop/새 텍스트 문서.txt"),
                FindingCategory::PasswordDocument
            ),
            2
        );
        assert_eq!(
            document_priority_tier(
                Path::new("/repo/.env.local"),
                FindingCategory::CredentialFile
            ),
            1
        );
        assert_eq!(
            document_priority_tier(
                Path::new("/home/user/.codex/auth.json"),
                FindingCategory::CredentialFile
            ),
            0
        );
        assert_eq!(
            document_priority_tier(
                Path::new("/repo/src/components/Button.tsx"),
                FindingCategory::SecretPattern
            ),
            0
        );

        assert_eq!(
            finding_priority_tier(
                Path::new("/home/user/Desktop/memo.txt"),
                FindingCategory::PasswordDocument,
                "doc.explicit_id_pw_pair",
                true
            ),
            5
        );
        assert_eq!(
            finding_priority_tier(
                Path::new("/repo/.env"),
                FindingCategory::CredentialFile,
                "secret.db_connection_uri",
                true
            ),
            4
        );
        assert_eq!(
            finding_priority_tier(
                Path::new("/home/user/Desktop/memo.txt"),
                FindingCategory::PasswordDocument,
                "secret.generic_ko_password",
                false
            ),
            3
        );
        assert_eq!(
            finding_priority_tier(
                Path::new("/repo/.env.local"),
                FindingCategory::CredentialFile,
                "file.env",
                false
            ),
            2
        );
        assert_eq!(
            finding_priority_tier(
                Path::new("/home/user/.claude/.credentials.json"),
                FindingCategory::CredentialFile,
                "secret.ai_cli_session_token",
                false
            ),
            1
        );
        assert_eq!(
            finding_priority_tier(
                Path::new("/repo/src/components/Button.tsx"),
                FindingCategory::SecretPattern,
                "secret.generic_en_secret",
                false
            ),
            0
        );
    }

    #[test]
    fn parses_wsl_distro_lists_and_cleans_unc_verbatim_paths() {
        let mut utf16_bom: Vec<u8> = vec![0xFF, 0xFE];
        for cu in "Ubuntu\r\ndocker-desktop\r\ndocker-desktop-data\r\nDebian\r\nUbuntu\r\n"
            .encode_utf16()
        {
            utf16_bom.extend_from_slice(&cu.to_le_bytes());
        }
        assert_eq!(
            parse_wsl_distro_list(&utf16_bom),
            vec!["Ubuntu".to_string(), "Debian".to_string()]
        );

        let mut utf16_no_bom = Vec::new();
        for cu in "Ubuntu-24.04\r\n\0docker-desktop\r\n".encode_utf16() {
            utf16_no_bom.extend_from_slice(&cu.to_le_bytes());
        }
        assert_eq!(
            parse_wsl_distro_list(&utf16_no_bom),
            vec!["Ubuntu-24.04".to_string()]
        );

        let utf8 = b"docker-desktop-data\nKali\nubuntu\n";
        assert_eq!(
            parse_wsl_distro_list(utf8),
            vec!["Kali".to_string(), "ubuntu".to_string()]
        );

        assert_eq!(
            clean_display_path(Path::new(r"\\?\UNC\wsl.localhost\Ubuntu\home\abyss\.env")),
            r"\\wsl.localhost\Ubuntu\home\abyss\.env"
        );
    }

    #[test]
    fn allows_new_sticky_notes_and_onenote_paths_while_pruning_office_caches() {
        for root in ["/mnt/c/Users/User", r"C:\Users\User"] {
            let sep = if root.contains('\\') { "\\" } else { "/" };
            let p = |rel: &str| format!("{root}{sep}{}", rel.replace('/', sep));

            assert!(!should_skip_dir(Path::new(&p(
                "AppData/Local/Microsoft/OneNote/16.0/cache"
            ))));
            assert!(!should_skip_dir(Path::new(&p(
                "AppData/Local/Microsoft/Office/16.0/OneNote"
            ))));
            assert!(!should_skip_dir(Path::new(&p(
                "AppData/Local/Microsoft/Office/16.0/StickyNotes"
            ))));
            assert!(!should_skip_dir(Path::new(&p(
                "AppData/Local/Microsoft/StickyNotes"
            ))));
            assert!(!should_skip_dir(Path::new(&p(
                "AppData/Local/Packages/Microsoft.Office.OneNote_8wekyb3d8bbwe/LocalState"
            ))));
            assert!(!should_skip_dir(Path::new(&p(
                "AppData/Local/Packages/Microsoft.Office.OneNote_8wekyb3d8bbwe/LocalCache"
            ))));
            assert!(!should_skip_dir(Path::new(&p(
                "AppData/Roaming/Microsoft/Sticky Notes"
            ))));

            // Heavy Office / browser caches must still be pruned!
            assert!(should_skip_dir(Path::new(&p(
                "AppData/Local/Microsoft/Office/OTele"
            ))));
            assert!(should_skip_dir(Path::new(&p(
                "AppData/Local/Microsoft/Office/16.0/OfficeFileCache"
            ))));
            assert!(should_skip_dir(Path::new(&p(
                "AppData/Local/Microsoft/Office/16.0/WebServiceCache"
            ))));
            assert!(should_skip_dir(Path::new(&p(
                "AppData/Local/Microsoft/Office/16.0/Wef"
            ))));
            assert!(should_skip_dir(Path::new(&p(
                "AppData/Local/Microsoft/Edge/User Data/Default/cache"
            ))));
            assert!(should_skip_dir(Path::new(&p(
                "AppData/Local/Packages/Microsoft.Office.OneNote_8wekyb3d8bbwe/TempState"
            ))));
            assert!(should_skip_dir(Path::new(&p(
                "AppData/Local/Packages/Microsoft.WindowsNotepad_8wekyb3d8bbwe/LocalCache"
            ))));
        }
    }
}

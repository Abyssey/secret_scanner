mod catalog;
mod platform;
mod pruning;

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use crate::model::ScanPreset;

use self::catalog::{
    POSIX_CONFIG_REL_PATHS, QUICK_USER_SUBDIRS, WINDOWS_LOCAL_TARGET_SUBPATHS,
    WINDOWS_ROAMING_TARGET_SUBPATHS,
};
use self::platform::wsl_windows_user_dirs;

pub use self::platform::{
    clean_display_path, is_cloud_placeholder_file, is_wsl, local_fixed_drive_roots,
    parse_wsl_distro_list,
};
pub use self::pruning::{is_manual_memo_priority_dir, is_test_source_file, should_skip_dir};

pub fn resolve_targets(preset: ScanPreset, custom_paths: &[String]) -> Vec<PathBuf> {
    let mut raw: Vec<PathBuf> = Vec::new();
    match preset {
        ScanPreset::FullAudit => push_full_audit_roots(&mut raw),
        ScanPreset::WslEnvironment => push_wsl_env_roots(&mut raw),
        ScanPreset::QuickAttackerTargets => push_quick_targets(&mut raw),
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
        ScanPreset::CustomPaths => push_custom_targets(custom_paths, &mut raw),
    }

    deduplicate_existing_roots(raw)
}

fn push_full_audit_roots(raw: &mut Vec<PathBuf>) {
    #[cfg(target_os = "windows")]
    {
        raw.extend(local_fixed_drive_roots());
    }
    push_standard_user_dirs(raw);
    push_app_config_roots(raw);
    if is_wsl() {
        let wsl_drives = local_fixed_drive_roots();
        if wsl_drives.is_empty() {
            for user_dir in wsl_windows_user_dirs() {
                push_quick_user_root(&user_dir, false, raw);
                push_windows_roaming_configs(&user_dir, raw);
            }
        } else {
            raw.extend(wsl_drives);
        }
    }
}

fn push_wsl_env_roots(raw: &mut Vec<PathBuf>) {
    #[cfg(target_os = "windows")]
    {
        raw.extend(platform::discover_windows_wsl_home_roots());
    }
    #[cfg(not(target_os = "windows"))]
    {
        if is_wsl() {
            if let Some(home) = dirs::home_dir() {
                raw.push(home);
            }
            push_app_config_roots(raw);
        } else {
            if let Some(home) = dirs::home_dir() {
                push_config_only_root(&home, raw);
            }
            push_app_config_roots(raw);
        }
    }
}

fn push_quick_targets(raw: &mut Vec<PathBuf>) {
    if let Some(home) = dirs::home_dir() {
        push_quick_user_root(&home, true, raw);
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
    push_app_config_roots(raw);
}

fn push_standard_user_dirs(raw: &mut Vec<PathBuf>) {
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
}

fn push_custom_targets(custom_paths: &[String], raw: &mut Vec<PathBuf>) {
    for p in custom_paths {
        let trimmed = p.trim();
        if trimmed.is_empty() {
            continue;
        }
        let pb = PathBuf::from(trimmed);
        // When a user explicitly targets a single SQLite note DB file (e.g.
        // `notes.sdk_*.db` or `plum.sqlite`), also include its active sibling
        // `-wal` file so un-checkpointed notes are never missed.
        if pb.is_file() {
            let lower = trimmed.to_ascii_lowercase();
            if lower.ends_with(".db") || lower.ends_with(".sqlite") || lower.ends_with(".sqlite3") {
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

fn push_app_config_roots(raw: &mut Vec<PathBuf>) {
    if let Some(roaming) = dirs::config_dir() {
        for sub in WINDOWS_ROAMING_TARGET_SUBPATHS {
            raw.push(roaming.join(sub));
        }
    }
    if let Some(data_local) = dirs::data_local_dir() {
        for sub in WINDOWS_LOCAL_TARGET_SUBPATHS {
            raw.push(data_local.join(sub));
        }
    }
    if let Some(data_dir) = dirs::data_dir() {
        raw.push(data_dir.join("DBeaverData"));
    }
}

fn push_windows_roaming_configs(user_dir: &Path, raw: &mut Vec<PathBuf>) {
    let roaming_base = user_dir.join("AppData/Roaming");
    for sub in WINDOWS_ROAMING_TARGET_SUBPATHS {
        raw.push(roaming_base.join(sub));
    }
    let local_base = user_dir.join("AppData/Local");
    for sub in WINDOWS_LOCAL_TARGET_SUBPATHS {
        raw.push(local_base.join(sub));
    }
    raw.push(user_dir.join("OpenVPN/config"));
}

#[cfg_attr(target_os = "windows", allow(dead_code))]
fn push_config_only_root(user_root: &Path, out: &mut Vec<PathBuf>) {
    for rel in POSIX_CONFIG_REL_PATHS {
        out.push(user_root.join(rel));
    }
}

fn push_quick_user_root(user_root: &Path, include_onedrive: bool, out: &mut Vec<PathBuf>) {
    for rel in QUICK_USER_SUBDIRS {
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

#[cfg(test)]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
mod tests;

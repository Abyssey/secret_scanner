use std::collections::HashSet;
use std::fs::Metadata;
use std::path::{Path, PathBuf};

use crate::model::ScanPreset;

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

pub fn resolve_targets(preset: ScanPreset, custom_paths: &[String]) -> Vec<PathBuf> {
    let mut raw: Vec<PathBuf> = Vec::new();
    match preset {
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
                    "Code/User",
                    "gcloud",
                    "postgresql",
                    "Notepad++/backup",
                    "Microsoft/Windows/PowerShell/PSReadLine",
                ] {
                    raw.push(roaming.join(sub));
                }
            }
            if let Some(data_local) = dirs::data_local_dir() {
                raw.push(data_local.join("DBeaverData"));
            }
            if let Some(data_dir) = dirs::data_dir() {
                raw.push(data_dir.join("DBeaverData"));
            }
        }
        ScanPreset::FullHome => {
            if let Some(home) = dirs::home_dir() {
                raw.push(home);
            }
        }
        ScanPreset::WslWindowsUsers => {
            for user_dir in wsl_windows_user_dirs() {
                push_quick_user_root(&user_dir, false, &mut raw);
                for sub in [
                    "AppData/Roaming/FileZilla",
                    "AppData/Roaming/DBeaverData",
                    "AppData/Roaming/HeidiSQL",
                    "AppData/Roaming/MobaXterm",
                    "AppData/Roaming/mRemoteNG",
                    "AppData/Roaming/Postman",
                    "AppData/Roaming/Insomnia",
                    "AppData/Roaming/Bruno",
                    "AppData/Roaming/Claude",
                    "AppData/Roaming/Cursor/User",
                    "AppData/Roaming/Code/User",
                    "AppData/Roaming/postgresql",
                    "AppData/Roaming/Notepad++/backup",
                    "AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine",
                ] {
                    raw.push(user_dir.join(sub));
                }
            }
        }
        ScanPreset::CustomPaths => {
            for p in custom_paths {
                let trimmed = p.trim();
                if !trimmed.is_empty() {
                    raw.push(PathBuf::from(trimmed));
                }
            }
        }
    }

    deduplicate_existing_roots(raw)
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
        // Cloud, SSH, Kubernetes, Docker, AI/MCP & CLI credentials
        ".ssh",
        ".aws",
        ".azure",
        ".kube",
        ".docker",
        ".config/gcloud",
        ".gnupg",
        ".claude",
        ".cursor",
        ".gemini",
        ".codex",
        ".continue",
        ".m2/settings.xml",
        ".m2/settings-security.xml",
        ".gradle/gradle.properties",
        ".npmrc",
        ".pypirc",
        ".netrc",
        "_netrc",
        ".pgpass",
        ".my.cnf",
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
        ".local/share/DBeaverData",
        "Library/DBeaverData",
    ] {
        out.push(user_root.join(rel));
    }
    if include_onedrive {
        out.push(user_root.join("OneDrive"));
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
    let lower = name.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "$recycle.bin"
            | "system volume information"
            | "windows"
            | "program files"
            | "program files (x86)"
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
            | "cache"
            | "caches"
            | "code cache"
            | "gpucache"
            | "dawnwebgpucache"
            | "dawngraphitecache"
            | "crashpad"
            | "temp"
            | "tmp"
            | ".cargo"
            | ".rustup"
            | ".npm"
            | ".pnpm-store"
            | ".yarn"
            | ".nuget"
            | "pods"
            | "deriveddata"
    ) || lower.ends_with(".egg-info")
        || lower.ends_with(".dist-info")
    {
        return true;
    }

    let path_str = path.to_string_lossy().replace('\\', "/");
    let path_lower = path_str.to_ascii_lowercase();
    // Note: `.git` itself is NOT skipped so `.git/config` Basic Auth URLs are scanned,
    // while heavy `.git/objects`, `.git/logs`, `.git/hooks`, `.git/refs` ARE skipped.
    // Top-level AI configs (`.gemini`, `.claude`, `.cursor`) stay scanned, while verbose
    // conversation transcripts, extension bundles, and game custom map caches are skipped.
    if path_lower.ends_with("/.git/objects")
        || path_lower.ends_with("/.git/logs")
        || path_lower.ends_with("/.git/hooks")
        || path_lower.ends_with("/.git/refs")
        || path_lower.ends_with("/.git/info")
        || path_lower.ends_with("/.m2/repository")
        || path_lower.ends_with("/.gradle/caches")
        || path_lower.ends_with("/.gradle/wrapper")
        || path_lower.ends_with("/.gradle/daemon")
        || path_lower.ends_with("/appdata/local/temp")
        || path_lower.ends_with("/programdata/microsoft")
        || path_lower.ends_with("/library/caches")
        || path_lower.ends_with("/.gemini/antigravity")
        || path_lower.ends_with("/.gemini/antigravity-browser-profile")
        || path_lower.ends_with("/.gemini/antigravity-backup")
        || path_lower.ends_with("/.gemini/antigravity-cli")
        || path_lower.ends_with("/.gemini/antigravity-ide")
        || path_lower.ends_with("/.gemini/logs")
        || path_lower.ends_with("/.gemini/bin")
        || path_lower.ends_with("/.gemini/config/skills")
        || path_lower.ends_with("/.gemini/config/plugins")
        || path_lower.ends_with("/.gemini/config/projects")
        || path_lower.ends_with("/.gemini/config/sidecars")
        || path_lower.ends_with("/.gemini/tmp")
        || path_lower.ends_with("/.claude/projects")
        || path_lower.ends_with("/.claude/debug")
        || path_lower.ends_with("/.claude/file-history")
        || path_lower.ends_with("/.claude/todos")
        || path_lower.ends_with("/.claude/plugins")
        || path_lower.ends_with("/.codex/sessions")
        || path_lower.ends_with("/.codex/archived_sessions")
        || path_lower.ends_with("/.codex/skills")
        || path_lower.ends_with("/.codex/plugins")
        || path_lower.ends_with("/.codex/vendor_imports")
        || path_lower.ends_with("/.codex/sqlite")
        || path_lower.ends_with("/.codex/browser")
        || path_lower.ends_with("/.codex/.sandbox")
        || path_lower.ends_with("/.codex/.sandbox-bin")
        || path_lower.ends_with("/.codex/node_repl")
        || path_lower.ends_with("/.codex/code-review-plugin")
        || path_lower.ends_with("/.codex/visualizations")
        || path_lower.ends_with("/.codex/.tmp")
        || path_lower.ends_with("/.codex/tmp")
        || path_lower.ends_with("/.codex/computer-use")
        || path_lower.ends_with("/.codex/pets")
        || path_lower.ends_with("/.codex/thread-writer-locks")
        || path_lower.ends_with("/.cursor/extensions")
        || path_lower.ends_with("/.vscode/extensions")
        || path_lower.ends_with("/.agents/skills")
        || path_lower.ends_with("/warcraft iii/custommapdata")
    {
        return true;
    }

    matches!(
        path_str.as_str(),
        "/proc" | "/sys" | "/dev" | "/run" | "/usr" | "/snap"
    )
}

pub fn is_manual_memo_priority_dir(path: &Path) -> bool {
    let lower = path.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    lower.contains("/desktop/")
        || lower.contains("/documents/")
        || lower.contains("/downloads/")
        || lower.contains("/onedrive/")
        || lower.contains("/notepad++/backup/")
        || lower.contains("/바탕 화면/")
        || lower.contains("/문서/")
        || lower.contains("/다운로드/")
}

/// Returns true only for automated unit/integration test *source code* files (never documents,
/// `.txt`, `.md`, `.env`, archives, or config files), so developer test suites can be excluded
/// by default without hiding plain-text memos or credential files placed inside test trees.
pub fn is_test_source_file(path: &Path) -> bool {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();
    let is_code_ext = matches!(
        ext.as_str(),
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
    );
    if !is_code_ext {
        return false;
    }

    let norm_path = path.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    let file_name_lower = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| n.to_ascii_lowercase())
        .unwrap_or_default();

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
        || file_name_lower.starts_with("test_")
        || file_name_lower == "conftest.py"
        || file_name_lower.contains("_test.")
        || file_name_lower.contains(".test.")
        || file_name_lower.contains(".spec.")
}

/// Returns true for user documents, memos, Desktop/Documents/Downloads files, and credential stores
/// that an attacker prioritizes before generic code repositories.
pub fn is_user_document_priority(path: &Path) -> bool {
    if is_manual_memo_priority_dir(path) {
        return true;
    }
    let file_name_lower = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| n.to_ascii_lowercase())
        .unwrap_or_default();
    if file_name_lower == ".env" || file_name_lower.starts_with(".env.") {
        return true;
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();
    matches!(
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
            | "zip"
            | "7z"
            | "rar"
            | "kdbx"
            | "pem"
            | "key"
            | "ppk"
            | "p12"
            | "pfx"
            | "xsh"
            | "rdg"
            | "env"
    )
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
        assert!(should_skip_dir(Path::new("/home/user/.gemini/antigravity")));
        assert!(should_skip_dir(Path::new(
            "/mnt/c/Users/User/.gemini/antigravity-browser-profile"
        )));
        assert!(should_skip_dir(Path::new("/home/user/.gemini/config/skills")));
        assert!(should_skip_dir(Path::new("/home/user/.claude/projects")));
        assert!(should_skip_dir(Path::new("/home/user/.codex/sessions")));
        assert!(should_skip_dir(Path::new("/home/user/.cursor/extensions")));
        assert!(should_skip_dir(Path::new("/home/user/.agents/skills")));
        assert!(should_skip_dir(Path::new(
            "/mnt/c/Users/User/Documents/Warcraft III/CustomMapData"
        )));
        assert!(!should_skip_dir(Path::new("/home/user/repo/.git")));
        assert!(!should_skip_dir(Path::new("/home/user/.gemini")));
        assert!(!should_skip_dir(Path::new("/home/user/.claude")));
        assert!(!should_skip_dir(Path::new("/home/user/.codex")));
        assert!(!should_skip_dir(Path::new("/home/user/.cursor")));
        assert!(!should_skip_dir(Path::new("/home/user/.ssh")));
        assert!(!should_skip_dir(Path::new("/home/user/Desktop")));
    }

    #[test]
    fn identifies_test_source_files_without_skipping_docs_or_envs() {
        assert!(is_test_source_file(Path::new(
            "/mnt/c/Users/User/Desktop/Dev/abyss/tests/test_internal_git.py"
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

        assert!(is_user_document_priority(Path::new(
            "/home/user/Desktop/새 텍스트 문서.txt"
        )));
        assert!(is_user_document_priority(Path::new("/repo/.env.local")));
        assert!(!is_user_document_priority(Path::new(
            "/repo/src/components/Button.tsx"
        )));
    }
}

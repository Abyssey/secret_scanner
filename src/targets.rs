use std::collections::HashSet;
use std::fs::Metadata;
use std::path::{Path, PathBuf};

use crate::model::{FindingCategory, ScanPreset};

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
        ScanPreset::FullAudit => {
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
                for user_dir in wsl_windows_user_dirs() {
                    push_quick_user_root(&user_dir, false, &mut raw);
                    push_windows_roaming_configs(&user_dir, &mut raw);
                }
            }
        }
        ScanPreset::WslEnvironment => {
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
                    raw.push(PathBuf::from(trimmed));
                }
            }
        }
    }

    deduplicate_existing_roots(raw)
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
            "Code/User",
            "Windsurf/User",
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
            "WinSCP.ini",
        ] {
            raw.push(roaming.join(sub));
        }
    }
    if let Some(data_local) = dirs::data_local_dir() {
        raw.push(data_local.join("DBeaverData"));
        raw.push(data_local.join("Packages/Microsoft.WindowsTerminal_8wekyb3d8bbwe/LocalState"));
        raw.push(data_local.join("Packages/Microsoft.WindowsNotepad_8wekyb3d8bbwe/LocalState/TabState"));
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
        "AppData/Roaming/Code/User",
        "AppData/Roaming/Windsurf/User",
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
        "AppData/Roaming/WinSCP.ini",
        "AppData/Local/Packages/Microsoft.WindowsNotepad_8wekyb3d8bbwe/LocalState/TabState",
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
        "Library/DBeaverData",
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
            | "workspacestorage"
            | "globalstorage"
            | "indexeddb"
            | "service worker"
            | "local storage"
            | "session storage"
            | "blob_storage"
            | "partitions"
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
            | ".antigravity-ide-server"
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
            | "playwright-libs"
            | ".playwright-libs"
            | "ms-playwright"
            | "site-packages"
            | "dist-packages"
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
        || path_lower.ends_with("/.abyss/session-handoff")
        || path_lower.ends_with("/warcraft iii/custommapdata")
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
        || path_lower.ends_with("/appdata/local/packages")
        || path_lower.ends_with("/appdata/local/google")
        || path_lower.ends_with("/appdata/local/microsoft")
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
        path_str.as_str(),
        "/proc" | "/sys" | "/dev" | "/run" | "/usr" | "/snap" | "/tmp" | "/var/tmp"
    )
}

pub fn is_manual_memo_priority_dir(path: &Path) -> bool {
    let lower = path.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    lower.contains("/desktop/")
        || lower.contains("/documents/")
        || lower.contains("/downloads/")
        || lower.contains("/onedrive/")
        || lower.contains("/onedrive - ")
        || lower.contains("/tabstate/")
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
        "/.config/antigravity/",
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
    ) {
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
        assert!(!should_skip_dir(Path::new("/home/user/.config/gh")));
        assert!(!should_skip_dir(Path::new("/home/user/.config/rclone")));
        assert!(!should_skip_dir(Path::new("/home/user/task")));
        assert!(should_skip_dir(Path::new("/home/user/.antigravity-ide-server")));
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
    }
}

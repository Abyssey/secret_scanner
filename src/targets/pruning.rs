use std::path::Path;
use std::sync::OnceLock;

use aho_corasick::AhoCorasick;

use crate::text_util::{path_bytes_contains_ci, with_ascii_lower, with_file_ext_lower};

use super::catalog::{WINDOWS_LOCAL_TOP_ALLOWLIST, WINDOWS_ROAMING_TOP_ALLOWLIST};

const GLOBAL_SKIP_DIR_NAMES: &[&str] = &[
    "system volume information",
    "windows",
    "windows.old",
    "recovery",
    "perflogs",
    "msocache",
    "config.msi",
    "$windows.~bt",
    "$windows.~ws",
    "$winreagent",
    "$sysreset",
    "onedrivetemp",
    "boot",
    "program files",
    "program files (x86)",
    "windowsapps",
    "cef",
    "ebwebview",
    "squirreltemp",
    "crashdumps",
    "crashreportclient",
    "d3dscache",
    "temporary internet files",
    "package cache",
    "softwaredistribution",
    "usoshared",
    "usoprivate",
    "node_modules",
    "target",
    ".venv",
    "venv",
    "virtualenv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".tox",
    ".next",
    ".nuxt",
    ".turbo",
    ".svelte-kit",
    ".parcel-cache",
    ".angular",
    "dist",
    "out",
    ".cache",
    "code cache",
    "gpucache",
    "dawnwebgpucache",
    "dawngraphitecache",
    "crashpad",
    "workspacestorage",
    "globalstorage",
    "indexeddb",
    "service worker",
    "local storage",
    "session storage",
    "blob_storage",
    "partitions",
    "browser-profile",
    "browser_profile",
    ".system_generated",
    "code_tracker",
    "crashreports",
    ".terraform",
    ".svn",
    ".hg",
    ".zig-cache",
    "zig-out",
    "coverage",
    "htmlcov",
    ".rustup",
    ".npm",
    ".pnpm-store",
    ".yarn",
    ".nuget",
    "pods",
    "deriveddata",
    ".vscode-server",
    ".cursor-server",
    ".windsurf-server",
    ".pyenv",
    ".nvm",
    ".fnm",
    ".asdf",
    ".rbenv",
    ".sdkman",
    ".conda",
    "miniconda3",
    "anaconda3",
    ".volta",
    ".bun",
    ".deno",
    ".pub-cache",
    ".dartserver",
    ".mix",
    ".hex",
    ".ivy2",
    ".sbt",
    ".npm-cache",
    "npm-cache",
    "pnpm-store",
    "ms-playwright",
    "site-packages",
    "dist-packages",
];

const HOME_SHELL_JUNCTION_NAMES: &[&str] = &[
    "documents and settings",
    "application data",
    "local settings",
    "my documents",
    "nethood",
    "printhood",
    "sendto",
    "templates",
    "cookies",
    "recent",
    "start menu",
    "시작 메뉴",
];

const UWP_CACHE_NAMES: &[&str] = &[
    "localcache",
    "tempstate",
    "roamingstate",
    "ac",
    "settings",
    "systemappdata",
    "diagoutputdir",
];

const KNOWN_SKIP_SUBPATH_SUFFIXES: &[&str] = &[
    "/.git/objects",
    "/.git/logs",
    "/.git/hooks",
    "/.git/refs",
    "/.git/info",
    "/.cargo/registry",
    "/.cargo/git",
    "/.cargo/bin",
    "/.m2/repository",
    "/.gradle/caches",
    "/.gradle/wrapper",
    "/.gradle/daemon",
    "/appdata/local/temp",
    "/windows/temp",
    "/code/user/history",
    "/cursor/user/history",
    "/windsurf/user/history",
    "/programdata/microsoft",
    "/programdata/package cache",
    "/programdata/docker",
    "/programdata/nvidia corporation",
    "/users/all users",
    "/users/default",
    "/users/default user",
    "/.local/opt",
    "/.local/lib",
    "/.local/bin",
    "/.local/pipx",
    "/.local/state",
    "/.local/share/uv",
    "/.local/share/virtualenvs",
    "/.local/share/pnpm",
    "/.local/share/pip",
    "/.local/share/mise",
    "/.local/share/trash",
    "/go/pkg",
];

fn dir_path_prefilter() -> &'static AhoCorasick {
    static DIR_PATH_AC: OnceLock<AhoCorasick> = OnceLock::new();
    DIR_PATH_AC.get_or_init(|| {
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
    })
}

fn is_global_skip_dir_name(lower: &str) -> bool {
    GLOBAL_SKIP_DIR_NAMES.contains(&lower)
        || lower.ends_with(".egg-info")
        || lower.ends_with(".dist-info")
}

fn is_appdata_container_dir(dir: &Path) -> bool {
    let Some(name) = dir.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if name.eq_ignore_ascii_case("appdata") {
        return dir.parent().is_some_and(is_user_home_dir);
    }
    if name.eq_ignore_ascii_case("local") || name.eq_ignore_ascii_case("roaming") {
        return dir.parent().is_some_and(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("appdata"))
                && p.parent().is_some_and(is_user_home_dir)
        });
    }
    false
}

fn is_home_shell_junction(lower: &str, path: &Path) -> bool {
    HOME_SHELL_JUNCTION_NAMES.contains(&lower)
        && path
            .parent()
            .is_some_and(|p| is_user_home_dir(p) || is_appdata_container_dir(p))
}

fn is_ide_server_runtime_subdir(path: &Path) -> bool {
    let Some(parent) = path.parent() else {
        return false;
    };
    let Some(parent_name) = parent.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if !parent_name.starts_with('.') || !parent.parent().is_some_and(is_user_home_dir) {
        return false;
    }
    let parent_lower = parent_name.to_ascii_lowercase();
    (parent_lower.ends_with("-server") || parent_lower.ends_with("-server-insiders"))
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
}

fn is_dot_ide_extensions_dir(path: &Path) -> bool {
    let Some(parent) = path.parent() else {
        return false;
    };
    let Some(parent_name) = parent.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    parent_name.starts_with('.')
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
}

fn should_skip_appdata_local(path_lower: &str) -> bool {
    let Some((_, after)) = path_lower.split_once("/appdata/local/") else {
        return false;
    };
    let mut parts = after.split('/');
    let top = parts.next().unwrap_or("");
    if top.is_empty() || top == "temp" {
        return false;
    }
    if !WINDOWS_LOCAL_TOP_ALLOWLIST.contains(&top) {
        return true;
    }
    if top != "microsoft" {
        return false;
    }
    let Some(sub) = parts.next() else {
        return false;
    };
    if matches!(
        sub,
        "onenote" | "stickynotes" | "sticky notes" | "notes" | "notessdk"
    ) {
        return false;
    }
    if sub != "office" {
        return true;
    }
    let Some(sub2) = parts.next() else {
        return false;
    };
    if matches!(
        sub2,
        "onenote" | "stickynotes" | "sticky notes" | "notes" | "notessdk"
    ) {
        return false;
    }
    if matches!(sub2, "16.0" | "15.0") {
        return parts.next().is_some_and(|sub3| {
            !matches!(
                sub3,
                "onenote" | "stickynotes" | "sticky notes" | "notes" | "notessdk" | "cache"
            )
        });
    }
    true
}

fn should_skip_appdata_roaming(path_lower: &str) -> bool {
    let Some((_, after)) = path_lower.split_once("/appdata/roaming/") else {
        return false;
    };
    let mut parts = after.split('/');
    let top = parts.next().unwrap_or("");
    if top.is_empty() {
        return false;
    }
    if !WINDOWS_ROAMING_TOP_ALLOWLIST.contains(&top) {
        return true;
    }
    if top == "microsoft"
        && let Some(sub) = parts.next()
    {
        if matches!(sub, "sticky notes" | "stickynotes" | "onenote") {
            return false;
        }
        if sub == "windows" {
            if let Some(sub2) = parts.next() {
                if sub2 != "powershell" {
                    return true;
                }
                return parts.next().is_some_and(|sub3| sub3 != "psreadline");
            }
            return false;
        }
        return true;
    }
    matches!(top, "code" | "cursor" | "windsurf")
        && parts
            .next()
            .is_some_and(|sub| !matches!(sub, "user" | "backups"))
}

fn should_skip_uwp_packages(
    path_lower: &str,
    is_uwp_cache_name: bool,
    is_uwp_local_cache: bool,
) -> bool {
    let Some((_, after)) = path_lower.split_once("/appdata/local/packages/") else {
        return false;
    };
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
    let sub_is_uwp_cache = UWP_CACHE_NAMES.contains(&uwp_sub);
    if is_uwp_cache_name || sub_is_uwp_cache {
        let allow_notes_local_cache =
            is_notes_uwp && uwp_sub == "localcache" && (!is_uwp_cache_name || is_uwp_local_cache);
        return !allow_notes_local_cache;
    }
    false
}

fn should_skip_ai_cli_subdir(path_lower: &str) -> bool {
    const AI_CLI_ROOTS: &[&str] = &[
        "/.gemini/",
        "/.claude/",
        "/.codex/",
        "/.cursor/",
        "/.windsurf/",
        "/.agents/",
    ];
    AI_CLI_ROOTS.iter().any(|cli_root| {
        path_lower.split_once(cli_root).is_some_and(|(_, tail)| {
            let first = tail.split('/').next().unwrap_or("");
            !first.is_empty()
                && !matches!(first, "auth" | "credentials" | "mcp" | "keys" | "profiles")
        })
    })
}

fn should_skip_macos_library(path_lower: &str) -> bool {
    if path_lower.ends_with("/library/caches") || path_lower.ends_with("/library/developer") {
        return true;
    }
    if let Some((_, after)) = path_lower.split_once("/library/containers/") {
        let container_id = after.split('/').next().unwrap_or("");
        return !container_id.is_empty() && !container_id.starts_with("com.apple.stickies");
    }
    false
}

fn should_skip_known_subpath(path_lower: &str) -> bool {
    if KNOWN_SKIP_SUBPATH_SUFFIXES
        .iter()
        .any(|suf| path_lower.ends_with(suf))
    {
        return true;
    }
    if (path_lower.contains("/.git/modules/") || path_lower.contains("/.git/worktrees/"))
        && (path_lower.ends_with("/objects")
            || path_lower.ends_with("/logs")
            || path_lower.ends_with("/hooks")
            || path_lower.ends_with("/refs")
            || path_lower.ends_with("/info"))
    {
        return true;
    }
    false
}

pub fn should_skip_dir(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let mut name_has_skip = false;
    let mut is_home_junction = false;
    let mut is_cache_dir = false;
    let mut is_uwp_cache_name = false;
    let mut is_uwp_local_cache = false;
    let mut is_extensions_dir = false;
    let mut is_ide_runtime = false;

    with_ascii_lower(name, |lower| {
        if lower == "cache" || lower == "caches" {
            is_cache_dir = true;
            return;
        }
        name_has_skip = is_global_skip_dir_name(lower);
        if name_has_skip {
            return;
        }
        is_home_junction = is_home_shell_junction(lower, path);
        is_extensions_dir = lower == "extensions";
        is_ide_runtime = matches!(lower, "bin" | "extensions" | "cli" | "data");
        is_uwp_local_cache = lower == "localcache";
        is_uwp_cache_name = UWP_CACHE_NAMES.contains(&lower);
    });

    if is_cache_dir {
        let is_note_or_cloud_cache = path_bytes_contains_ci(path, b"onenote")
            || path_bytes_contains_ci(path, b"stickynotes")
            || path_bytes_contains_ci(path, b"sticky notes")
            || (path_bytes_contains_ci(path, b".aws")
                && (path_bytes_contains_ci(path, b"sso") || path_bytes_contains_ci(path, b"cli")));
        return !is_note_or_cloud_cache;
    }
    if name_has_skip || is_home_junction {
        return true;
    }
    if (is_ide_runtime && is_ide_server_runtime_subdir(path))
        || (is_extensions_dir && is_dot_ide_extensions_dir(path))
    {
        return true;
    }
    if !dir_path_prefilter().is_match(path.as_os_str().as_encoded_bytes()) {
        return false;
    }

    crate::text_util::with_path_norm_lower(path, |norm_lower| {
        let path_lower = norm_lower.strip_prefix("//?/").unwrap_or(norm_lower);
        should_skip_appdata_local(path_lower)
            || should_skip_appdata_roaming(path_lower)
            || should_skip_uwp_packages(path_lower, is_uwp_cache_name, is_uwp_local_cache)
            || should_skip_ai_cli_subdir(path_lower)
            || should_skip_macos_library(path_lower)
            || should_skip_known_subpath(path_lower)
            || (matches!(
                path_lower,
                "/proc" | "/sys" | "/dev" | "/run" | "/usr" | "/snap" | "/tmp" | "/var/tmp"
            ) && !path
                .as_os_str()
                .as_encoded_bytes()
                .iter()
                .any(u8::is_ascii_uppercase))
    })
}

pub(super) fn is_root_anchored_home_container(gp: &Path) -> bool {
    let Some(anc) = gp.parent() else {
        return true;
    };
    let lower_raw = anc
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    let norm = lower_raw
        .strip_prefix("//?/unc/")
        .or_else(|| lower_raw.strip_prefix("//?/"))
        .unwrap_or(&lower_raw)
        .trim_end_matches('/');
    if norm.is_empty()
        || (norm.len() == 2
            && norm.as_bytes()[0].is_ascii_alphabetic()
            && norm.as_bytes()[1] == b':')
    {
        return true;
    }
    if norm.starts_with("/mnt/") && norm.len() == 6 && norm.as_bytes()[5].is_ascii_alphabetic() {
        return true;
    }
    let stripped = norm.trim_start_matches('/');
    let mut segs = stripped.split('/');
    matches!(segs.next(), Some("wsl.localhost" | "wsl$"))
        && segs.next().is_some_and(|d| !d.is_empty())
        && segs.next().is_none()
}

pub(super) fn is_user_home_dir(dir: &Path) -> bool {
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
    crate::text_util::with_path_norm_lower(path, |lower| {
        const MARKERS: &[&str] = &[
            "/desktop/",
            "/documents/",
            "/downloads/",
            "/onedrive/",
            "/onedrive - ",
            "/tabstate/",
            "/notepad++/backup/",
            "/microsoft.microsoftstickynotes_",
            "/microsoft.office.onenote_",
            "/microsoft/onenote/",
            "/microsoft/stickynotes/",
            "/microsoft/sticky notes/",
            "/microsoft/notes/",
            "/notes.sdk",
            "/backups/",
            "/scratches/",
            "/바탕 화면/",
            "/문서/",
            "/다운로드/",
        ];
        MARKERS.iter().any(|m| lower.contains(m))
    })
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

    crate::text_util::with_path_norm_lower(path, |norm_path| {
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
    })
}

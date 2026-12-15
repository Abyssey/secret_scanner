#[cfg(target_os = "windows")]
mod win_shell;

use std::path::{Path, PathBuf};
use std::process::Command;

/// Windows Shell (`ILCreateFromPathW`, `SHParseDisplayName`, `explorer.exe`) enforces `MAX_PATH`
/// (260 UTF-16 units including NUL terminator). Paths at or beyond 259 UTF-16 units cannot be
/// selected directly in Explorer and fall back to opening the deepest reachable ancestor folder.
const WIN32_SHELL_MAX_UTF16: usize = 259;

/// Normalizes a Windows path for Shell APIs (`ILCreateFromPathW`, `SHParseDisplayName`,
/// `ShellExecuteW`, `explorer.exe`): strips `\\?\UNC\` / `\\?\` verbatim prefixes, converts
/// forward slashes `/` to `\`, collapses redundant interior backslashes (preserving leading `\\`
/// for UNC paths like `\\wsl.localhost\Ubuntu\...`), and removes trailing backslashes except on
/// drive roots (`C:\`).
pub fn normalize_windows_shell_path(path: &Path) -> String {
    normalize_windows_shell_path_str(&crate::targets::clean_display_path(path))
}

fn normalize_windows_shell_path_str(raw: &str) -> String {
    let cleaned = if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(unc) = raw.strip_prefix(r"\\?\unc\") {
        format!(r"\\{unc}")
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        raw.to_string()
    };

    let backslashed = cleaned.replace('/', "\\");
    let is_unc = backslashed.starts_with(r"\\");
    let rest = if is_unc {
        backslashed.trim_start_matches('\\')
    } else {
        backslashed.as_str()
    };

    let mut out = String::with_capacity(backslashed.len());
    if is_unc {
        out.push_str(r"\\");
    }
    let mut prev_sep = false;
    for ch in rest.chars() {
        if ch == '\\' {
            if !prev_sep {
                out.push('\\');
                prev_sep = true;
            }
        } else {
            out.push(ch);
            prev_sep = false;
        }
    }

    while out.ends_with('\\') {
        let is_drive_root = out.len() == 3 && out.as_bytes()[1] == b':';
        if is_drive_root || out == r"\\" {
            break;
        }
        out.pop();
    }
    out
}

/// Converts a normalized Windows path into an extended-length verbatim path (`\\?\...` or
/// `\\?\UNC\...`) when its UTF-16 length approaches `MAX_PATH`, allowing Win32 filesystem calls
/// (`exists`, `is_dir`, `canonicalize`) to succeed on deep WSL/UNC trees.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) fn to_win32_extended_path(normalized: &str) -> String {
    if normalized.starts_with(r"\\?\") || normalized.starts_with(r"\\.\") {
        return normalized.to_string();
    }
    if normalized.encode_utf16().count() < 248 {
        return normalized.to_string();
    }
    if let Some(unc_tail) = normalized.strip_prefix(r"\\") {
        format!(r"\\?\UNC\{unc_tail}")
    } else if normalized.len() >= 3
        && normalized.as_bytes()[0].is_ascii_alphabetic()
        && normalized.as_bytes()[1] == b':'
        && normalized.as_bytes()[2] == b'\\'
    {
        format!(r"\\?\{normalized}")
    } else {
        normalized.to_string()
    }
}

#[inline]
pub(super) fn is_win32_shell_path_safe_len(path: &str) -> bool {
    !path.is_empty() && path.encode_utf16().count() < WIN32_SHELL_MAX_UTF16
}

/// Computes the parent directory of a normalized Windows drive or UNC path without producing
/// broken UNC prefixes (`\\` or bare `\\server`).
pub(crate) fn win_parent_dir(normalized: &str) -> Option<String> {
    if normalized.is_empty() {
        return None;
    }
    // Drive root (`C:\`) has no parent.
    if normalized.len() == 3
        && normalized.as_bytes()[0].is_ascii_alphabetic()
        && normalized.as_bytes()[1] == b':'
        && normalized.as_bytes()[2] == b'\\'
    {
        return None;
    }

    if let Some(unc_rest) = normalized.strip_prefix(r"\\") {
        let idx = unc_rest.rfind('\\')?;
        let candidate = &unc_rest[..idx];
        // Require at least `server\share` (contains at least one `\`) so we never emit `\\wsl.localhost`.
        if !candidate.contains('\\') {
            return None;
        }
        return Some(format!(r"\\{candidate}"));
    }

    let idx = normalized.rfind('\\')?;
    if idx == 2 && normalized.as_bytes()[1] == b':' {
        return Some(normalized[..3].to_string());
    }
    if idx == 0 {
        return None;
    }
    Some(normalized[..idx].to_string())
}

/// Walks upward from a normalized Windows path to find the deepest directory whose UTF-16 length
/// fits within Windows Shell's `MAX_PATH` limit (`< 259`).
pub(crate) fn deepest_shell_reachable_dir(normalized: &str, target_is_dir: bool) -> Option<String> {
    let mut cur = if target_is_dir {
        normalized.to_string()
    } else {
        win_parent_dir(normalized)?
    };
    loop {
        if is_win32_shell_path_safe_len(&cur) {
            return Some(cur);
        }
        cur = win_parent_dir(&cur)?;
    }
}

/// Returns `true` if passing `win_path` as an unquoted `explorer.exe` argument from WSL interop
/// could be split or misparsed by Explorer's legacy switch parser (causing Explorer to default to
/// Documents / This PC).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn needs_quoted_explorer_arg(win_path: &str) -> bool {
    win_path
        .bytes()
        .any(|b| matches!(b, b',' | b'#' | b'%' | b'&' | b'=' | b';' | b'!' | b'^'))
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) fn format_explorer_select_raw_arg(clean: &str) -> Option<String> {
    if clean.is_empty() || clean.chars().any(|c| matches!(c, '"' | '\r' | '\n' | '\0')) {
        return None;
    }
    Some(format!("/select,\"{clean}\""))
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) fn format_explorer_dir_raw_arg(clean_dir: &str) -> Option<String> {
    if clean_dir.is_empty()
        || clean_dir
            .chars()
            .any(|c| matches!(c, '"' | '\r' | '\n' | '\0'))
    {
        return None;
    }
    Some(format!("\"{clean_dir}\""))
}

#[cfg(target_os = "windows")]
fn win_fs_path(path: &Path) -> PathBuf {
    let norm = normalize_windows_shell_path(path);
    PathBuf::from(to_win32_extended_path(&norm))
}

#[cfg(not(target_os = "windows"))]
fn win_fs_path(path: &Path) -> PathBuf {
    path.to_path_buf()
}

/// Converts a WSL Linux path into a Windows Explorer path in pure Rust without spawning `wslpath`.
pub fn wsl_to_windows_path(path_str: &str) -> Option<String> {
    if let Some(rest) = path_str.strip_prefix("/mnt/") {
        let mut chars = rest.chars();
        if let Some(drive) = chars.next()
            && drive.is_ascii_alphabetic()
        {
            let tail = chars.as_str();
            if tail.is_empty() {
                return Some(format!("{}:\\", drive.to_ascii_uppercase()));
            }
            if let Some(sub) = tail.strip_prefix('/') {
                let win_tail = sub.replace('/', "\\");
                return Some(format!("{}:\\{}", drive.to_ascii_uppercase(), win_tail));
            }
        }
    }

    if path_str.starts_with('/')
        && let Ok(distro) = std::env::var("WSL_DISTRO_NAME")
        && !distro.is_empty()
    {
        let trimmed = path_str.trim_start_matches('/');
        let win_tail = trimmed.replace('/', "\\");
        return Some(format!("\\\\wsl.localhost\\{distro}\\{win_tail}"));
    }

    None
}

#[cfg(target_os = "linux")]
fn wsl_to_windows_path_with_fallback(path_str: &str) -> Option<String> {
    if let Some(fast) = wsl_to_windows_path(path_str) {
        return Some(fast);
    }
    let out = Command::new("wslpath")
        .args(["-w", path_str])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let converted = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if converted.is_empty() {
        None
    } else {
        Some(converted)
    }
}

#[cfg(target_os = "linux")]
fn spawn_wsl_explorer_quoted(target: &str, select_item: bool) {
    // Pass the target strictly through an environment variable (`WSLENV=...:SS_REVEAL_TARGET/w`)
    // so arbitrary paths containing commas, `#`, `%`, `&`, `=`, spaces, or Korean characters are
    // never interpolated into shell text and never fall back to Windows Documents.
    if target.is_empty()
        || target
            .chars()
            .any(|c| matches!(c, '"' | '\r' | '\n' | '\0'))
    {
        return;
    }
    let script = if select_item {
        r#"Start-Process -FilePath explorer.exe -ArgumentList ('/select,"' + $env:SS_REVEAL_TARGET + '"')"#
    } else {
        r#"Start-Process -FilePath explorer.exe -ArgumentList ('"' + $env:SS_REVEAL_TARGET + '"')"#
    };
    let prev_wslenv = std::env::var("WSLENV").unwrap_or_default();
    let wslenv = if prev_wslenv.is_empty() {
        "SS_REVEAL_TARGET/w".to_string()
    } else {
        format!("{prev_wslenv}:SS_REVEAL_TARGET/w")
    };
    if let Ok(mut child) = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            script,
        ])
        .env("SS_REVEAL_TARGET", target)
        .env("WSLENV", wslenv)
        .spawn()
    {
        let _ = child.wait();
    }
}

/// Opens the OS file manager highlighting/selecting the given file without executing or modifying it.
pub fn reveal_in_file_manager(path: &Path) -> Result<(), String> {
    let fs_path = win_fs_path(path);
    if !fs_path.exists() {
        return Err("해당 파일이 이미 삭제되었거나 존재하지 않습니다.".to_string());
    }
    let is_dir = fs_path.is_dir();
    let canonical = std::fs::canonicalize(&fs_path).unwrap_or(fs_path);

    #[cfg(target_os = "windows")]
    {
        return win_shell::dispatch_reveal(canonical, is_dir);
    }

    #[cfg(target_os = "macos")]
    {
        let child = Command::new("open")
            .arg("-R")
            .arg(&canonical)
            .spawn()
            .map_err(|e| format!("macOS Finder 실행 실패: {e}"))?;
        reap_child_in_background(child);
        return Ok(());
    }

    #[cfg(target_os = "linux")]
    {
        let path_str = canonical.to_string_lossy().into_owned();
        if crate::targets::is_wsl()
            && let Some(raw_win_path) = wsl_to_windows_path_with_fallback(&path_str)
        {
            let win_path = normalize_windows_shell_path_str(&raw_win_path);
            std::thread::spawn(move || {
                if !is_dir && is_win32_shell_path_safe_len(&win_path) {
                    if needs_quoted_explorer_arg(&win_path) {
                        spawn_wsl_explorer_quoted(&win_path, true);
                    } else if let Ok(mut child) = Command::new("explorer.exe")
                        .args(["/select,", &win_path])
                        .spawn()
                    {
                        let _ = child.wait();
                    }
                    return;
                }
                if let Some(dir) = deepest_shell_reachable_dir(&win_path, is_dir) {
                    if needs_quoted_explorer_arg(&dir) {
                        spawn_wsl_explorer_quoted(&dir, false);
                    } else if let Ok(mut child) = Command::new("explorer.exe").arg(&dir).spawn() {
                        let _ = child.wait();
                    }
                }
            });
            return Ok(());
        }

        let target_dir = if is_dir {
            canonical.as_path()
        } else {
            canonical.parent().unwrap_or(canonical.as_path())
        };
        let child = Command::new("xdg-open")
            .arg(target_dir)
            .spawn()
            .map_err(|e| format!("파일 관리자(xdg-open) 실행 실패: {e}"))?;
        reap_child_in_background(child);
        return Ok(());
    }

    #[allow(unreachable_code)]
    Err("현재 OS에서는 파일 탐색기 자동 열기를 지원하지 않습니다.".to_string())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileOpenAction {
    TextEditor,
    DefaultViewer,
    RevealOnly,
}

/// Routes every discovered file safely when the user clicks "파일 열기":
/// - Executables, binaries, shortcuts, and opaque key vaults never execute (`RevealOnly`).
/// - Rich documents (`.xlsx`, `.docx`, `.hwp`, `.hwpx`, `.pdf`, `.zip`, etc.) open in their OS viewer.
/// - Scripts (`.bat`, `.ps1`, `.vbs`, `.js`), `.env*`, configs, and text notes open directly in a
///   plain-text editor (`notepad.exe` on Windows/WSL) to prevent accidental execution or "Open with" prompts.
pub fn classify_open_action(path: &Path) -> FileOpenAction {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();

    if matches!(
        ext.as_str(),
        "exe"
            | "dll"
            | "sys"
            | "msi"
            | "msp"
            | "scr"
            | "com"
            | "pif"
            | "cpl"
            | "msc"
            | "jar"
            | "lnk"
            | "url"
            | "scf"
            | "desktop"
            | "bin"
            | "db"
            | "sqlite"
            | "sqlite3"
            | "sqlite3-wal"
            | "sqlite3-shm"
            | "sqlite-wal"
            | "sqlite-shm"
            | "db-wal"
            | "db-shm"
            | "db3"
            | "wal"
            | "shm"
            | "one"
            | "snt"
            | "kdbx"
            | "p12"
            | "pfx"
            | "jks"
            | "keystore"
            | "gpg"
            | "pgp"
            | "age"
            | "dmg"
            | "iso"
            | "img"
    ) {
        return FileOpenAction::RevealOnly;
    }

    if matches!(
        ext.as_str(),
        "xlsx"
            | "xls"
            | "xlsm"
            | "xlsb"
            | "docx"
            | "doc"
            | "pptx"
            | "ppt"
            | "hwp"
            | "hwpx"
            | "pdf"
            | "rtf"
            | "odt"
            | "ods"
            | "odp"
            | "zip"
            | "7z"
            | "rar"
    ) {
        return FileOpenAction::DefaultViewer;
    }

    FileOpenAction::TextEditor
}

fn is_note_database_file(path: &Path) -> bool {
    let lower_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| n.to_ascii_lowercase())
        .unwrap_or_default();
    let lower_path = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    lower_name.starts_with("plum.sqlite")
        || lower_name.starts_with("notes.sdk")
        || lower_name.starts_with("notestore.sqlite")
        || lower_name.ends_with(".one")
        || lower_name.ends_with(".snt")
        || lower_path.contains("microsoft.microsoftstickynotes_")
        || lower_path.contains("microsoft.office.onenote_")
        || lower_path.contains("/microsoft/onenote/")
        || lower_path.contains("/microsoft/stickynotes/")
        || lower_path.contains("/microsoft/sticky notes/")
        || lower_path.contains("group.com.apple.notes")
}

/// Safely opens the finding target file (or falls back to revealing its folder for binaries).
pub fn open_file_safely(path: &Path) -> Result<String, String> {
    let fs_path = win_fs_path(path);
    if !fs_path.exists() {
        return Err("해당 파일이 이미 삭제되었거나 존재하지 않습니다.".to_string());
    }
    if fs_path.is_dir() {
        reveal_in_file_manager(path)?;
        return Ok("폴더 위치를 탐색기에서 열었습니다.".to_string());
    }

    let action = classify_open_action(path);
    if action == FileOpenAction::RevealOnly {
        reveal_in_file_manager(path)?;
        return Ok(if is_note_database_file(path) {
            "앱 전용 메모 데이터베이스는 안전을 위해 저장 폴더 위치만 열었습니다. 해당 메모 앱에서 직접 삭제하세요."
        } else {
            "실행·바이너리 파일은 안전을 위해 폴더 위치만 열었습니다."
        }
        .to_string());
    }

    let canonical = std::fs::canonicalize(&fs_path).unwrap_or(fs_path);

    #[cfg(target_os = "windows")]
    {
        return open_file_windows(&canonical, action);
    }

    #[cfg(target_os = "macos")]
    {
        return open_file_macos(&canonical, action);
    }

    #[cfg(target_os = "linux")]
    {
        return open_file_linux(&canonical, action);
    }

    #[allow(unreachable_code)]
    Err("현재 OS에서는 파일 직접 열기를 지원하지 않습니다.".to_string())
}

#[cfg(target_os = "windows")]
fn open_file_windows(canonical: &Path, action: FileOpenAction) -> Result<String, String> {
    let clean = normalize_windows_shell_path(canonical);
    let editor_arg = if is_win32_shell_path_safe_len(&clean) {
        clean.clone()
    } else {
        to_win32_extended_path(&clean)
    };
    match action {
        FileOpenAction::TextEditor => {
            Command::new("notepad.exe")
                .arg(&editor_arg)
                .spawn()
                .map_err(|e| format!("메모장 실행 실패: {e}"))?;
            Ok("메모장에서 파일을 열었습니다.".to_string())
        }
        FileOpenAction::DefaultViewer => {
            use std::os::windows::process::CommandExt as _;
            let mut cmd = Command::new("explorer.exe");
            if let Some(raw) = format_explorer_dir_raw_arg(&clean) {
                cmd.raw_arg(raw);
            } else {
                cmd.arg(&clean);
            }
            cmd.spawn()
                .map_err(|e| format!("기본 프로그램 실행 실패: {e}"))?;
            Ok("기본 연결 프로그램으로 파일을 열었습니다.".to_string())
        }
        FileOpenAction::RevealOnly => unreachable!(),
    }
}

#[cfg(target_os = "macos")]
fn open_file_macos(canonical: &Path, action: FileOpenAction) -> Result<String, String> {
    match action {
        FileOpenAction::TextEditor => {
            let child = Command::new("open")
                .arg("-t")
                .arg(canonical)
                .spawn()
                .map_err(|e| format!("텍스트 편집기 실행 실패: {e}"))?;
            reap_child_in_background(child);
            Ok("텍스트 편집기에서 파일을 열었습니다.".to_string())
        }
        FileOpenAction::DefaultViewer => {
            let child = Command::new("open")
                .arg(canonical)
                .spawn()
                .map_err(|e| format!("기본 프로그램 실행 실패: {e}"))?;
            reap_child_in_background(child);
            Ok("기본 연결 프로그램으로 파일을 열었습니다.".to_string())
        }
        FileOpenAction::RevealOnly => unreachable!(),
    }
}

#[cfg(target_os = "linux")]
fn open_file_linux(canonical: &Path, action: FileOpenAction) -> Result<String, String> {
    let path_str = canonical.to_string_lossy().into_owned();
    if crate::targets::is_wsl()
        && let Some(raw_win_path) = wsl_to_windows_path_with_fallback(&path_str)
    {
        let win_path = normalize_windows_shell_path_str(&raw_win_path);
        match action {
            FileOpenAction::TextEditor => {
                std::thread::spawn(move || {
                    if let Ok(mut child) = Command::new("notepad.exe").arg(&win_path).spawn() {
                        let _ = child.wait();
                    }
                });
                return Ok("메모장에서 파일을 열었습니다.".to_string());
            }
            FileOpenAction::DefaultViewer => {
                std::thread::spawn(move || {
                    if let Ok(mut child) = Command::new("explorer.exe").arg(&win_path).spawn() {
                        let _ = child.wait();
                    }
                });
                return Ok("기본 연결 프로그램으로 파일을 열었습니다.".to_string());
            }
            FileOpenAction::RevealOnly => unreachable!(),
        }
    }

    let child = Command::new("xdg-open")
        .arg(canonical)
        .spawn()
        .map_err(|e| format!("파일 열기(xdg-open) 실패: {e}"))?;
    reap_child_in_background(child);
    Ok("기본 프로그램으로 파일을 열었습니다.".to_string())
}

pub(crate) fn validate_loopback_browser_url(url: &str) -> Result<(), String> {
    if url.starts_with("http://127.0.0.1:") {
        Ok(())
    } else {
        Err("로컬 루프백(127.0.0.1) 주소만 브라우저로 열 수 있습니다.".to_string())
    }
}

/// Opens the verified local loopback dashboard URL in the user's default browser window/tab.
pub fn open_url_in_browser(url: &str) -> Result<(), String> {
    validate_loopback_browser_url(url)?;

    #[cfg(target_os = "windows")]
    {
        if win_shell::open_url_via_shell_execute(url) {
            return Ok(());
        }
        Command::new("rundll32")
            .args(["url.dll,FileProtocolHandler", url])
            .spawn()
            .map_err(|e| format!("브라우저 실행 실패: {e}"))?;
        return Ok(());
    }

    #[cfg(target_os = "macos")]
    {
        let child = Command::new("open")
            .arg(url)
            .spawn()
            .map_err(|e| format!("브라우저 실행 실패: {e}"))?;
        reap_child_in_background(child);
        return Ok(());
    }

    #[cfg(target_os = "linux")]
    {
        if crate::targets::is_wsl()
            && let Ok(child) = Command::new("explorer.exe").arg(url).spawn()
        {
            reap_child_in_background(child);
            return Ok(());
        }
        let child = Command::new("xdg-open")
            .arg(url)
            .spawn()
            .map_err(|e| format!("브라우저 실행 실패: {e}"))?;
        reap_child_in_background(child);
        return Ok(());
    }

    #[allow(unreachable_code)]
    Err("브라우저 자동 열기를 지원하지 않습니다.".to_string())
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn reap_child_in_background(mut child: std::process::Child) {
    let _ = std::thread::Builder::new()
        .name("ss-child-reap".to_string())
        .spawn(move || {
            let _ = child.wait();
        });
}

#[cfg(test)]
#[allow(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::wildcard_imports
)]
mod tests;

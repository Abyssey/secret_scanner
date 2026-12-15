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
fn is_win32_shell_path_safe_len(path: &str) -> bool {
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

#[cfg(target_os = "windows")]
mod win_shell {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt as _;
    use std::os::windows::process::CommandExt as _;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::{OnceLock, mpsc};

    use super::{
        deepest_shell_reachable_dir, format_explorer_dir_raw_arg, format_explorer_select_raw_arg,
        is_win32_shell_path_safe_len, normalize_windows_shell_path, to_win32_extended_path,
        win_parent_dir,
    };

    const COINIT_APARTMENTTHREADED: u32 = 0x2;
    const COINIT_DISABLE_OLE1DDE: u32 = 0x4;
    const SW_SHOWNORMAL: i32 = 1;

    #[link(name = "ole32")]
    unsafe extern "system" {
        fn CoInitializeEx(pv_reserved: *mut c_void, dw_coinit: u32) -> i32;
        fn CoUninitialize();
    }

    struct ComGuard(bool);
    impl Drop for ComGuard {
        fn drop(&mut self) {
            if self.0 {
                // SAFETY: Paired only when CoInitializeEx succeeded with S_OK (0) or S_FALSE (1).
                unsafe {
                    CoUninitialize();
                }
            }
        }
    }

    #[link(name = "shell32")]
    unsafe extern "system" {
        fn ILCreateFromPathW(psz_path: *const u16) -> *mut c_void;
        fn SHParseDisplayName(
            psz_name: *const u16,
            pbc: *mut c_void,
            ppidl: *mut *mut c_void,
            sfgao_in: u32,
            psfgao_out: *mut u32,
        ) -> i32;
        fn ILFindLastID(pidl: *const c_void) -> *const c_void;
        fn SHOpenFolderAndSelectItems(
            pidl_folder: *const c_void,
            cidl: u32,
            apidl: *const *const c_void,
            dw_flags: u32,
        ) -> i32;
        fn ILFree(pidl: *mut c_void);
        fn ShellExecuteW(
            hwnd: *mut c_void,
            lp_operation: *const u16,
            lp_file: *const u16,
            lp_parameters: *const u16,
            lp_directory: *const u16,
            n_show_cmd: i32,
        ) -> isize;
    }

    struct RevealJob {
        path: PathBuf,
        is_dir: bool,
    }

    static REVEAL_TX: OnceLock<mpsc::SyncSender<RevealJob>> = OnceLock::new();

    pub fn dispatch_reveal(path: PathBuf, is_dir: bool) -> Result<(), String> {
        let tx = REVEAL_TX.get_or_init(|| {
            let (tx, rx) = mpsc::sync_channel::<RevealJob>(16);
            std::thread::Builder::new()
                .name("lsa-win-shell".to_string())
                .spawn(move || {
                    let hr = unsafe {
                        CoInitializeEx(
                            std::ptr::null_mut(),
                            COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE,
                        )
                    };
                    let _com_guard = ComGuard(hr == 0 || hr == 1);
                    while let Ok(job) = rx.recv() {
                        if !reveal_via_com(&job.path, job.is_dir) {
                            fallback_explorer(&job.path, job.is_dir);
                        }
                    }
                })
                .expect("spawn win shell thread");
            tx
        });
        tx.try_send(RevealJob { path, is_dir }).map_err(|e| match e {
            mpsc::TrySendError::Full(_) => {
                "탐색기 요청 대기열이 가득 찼습니다. 잠시 후 다시 시도해 주세요.".to_string()
            }
            mpsc::TrySendError::Disconnected(_) => {
                "Windows 탐색기 워커 스레드에 요청을 전달하지 못했습니다.".to_string()
            }
        })
    }

    fn encode_wide_nul(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    /// Creates an absolute PIDL via `ILCreateFromPathW`, falling back to `SHParseDisplayName`
    /// for virtual/network namespaces such as `\\wsl.localhost\...`.
    unsafe fn create_pidl(path_str: &str) -> *mut c_void {
        if !is_win32_shell_path_safe_len(path_str) {
            return std::ptr::null_mut();
        }
        let wide = encode_wide_nul(path_str);
        // SAFETY: `wide` is NUL-terminated UTF-16 and lives for the duration of the call.
        let pidl = unsafe { ILCreateFromPathW(wide.as_ptr()) };
        if !pidl.is_null() {
            return pidl;
        }
        let mut parsed: *mut c_void = std::ptr::null_mut();
        let mut sfgao_out: u32 = 0;
        let hr = unsafe {
            SHParseDisplayName(
                wide.as_ptr(),
                std::ptr::null_mut(),
                &mut parsed,
                0,
                &mut sfgao_out,
            )
        };
        if hr >= 0 && !parsed.is_null() {
            parsed
        } else {
            if !parsed.is_null() {
                unsafe { ILFree(parsed) };
            }
            std::ptr::null_mut()
        }
    }

    fn open_dir_via_shell_execute(dir_str: &str) -> bool {
        if !is_win32_shell_path_safe_len(dir_str) {
            return false;
        }
        let verb = encode_wide_nul("open");
        let target = encode_wide_nul(dir_str);
        // SAFETY: Both `verb` and `target` are NUL-terminated UTF-16 buffers.
        let hinst = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                verb.as_ptr(),
                target.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        };
        hinst > 32
    }

    fn open_deepest_existing_dir(clean: &str, target_is_dir: bool) -> bool {
        let mut candidate = deepest_shell_reachable_dir(clean, target_is_dir);
        while let Some(dir) = candidate {
            let fs_dir = PathBuf::from(to_win32_extended_path(&dir));
            if fs_dir.is_dir() && open_dir_via_shell_execute(&dir) {
                return true;
            }
            candidate = win_parent_dir(&dir);
        }
        false
    }

    fn reveal_via_com(path: &Path, is_dir: bool) -> bool {
        let clean = normalize_windows_shell_path(path);
        if clean.is_empty() {
            return false;
        }

        if is_dir {
            return open_deepest_existing_dir(&clean, true);
        }

        if is_win32_shell_path_safe_len(&clean) {
            // 1. Canonical Win32 Shell pattern: bind parent folder PIDL + relative child PIDL
            //    (`cidl = 1`), which reliably highlights files inside `\\wsl.localhost\...` UNC
            //    namespaces as well as paths containing commas, `#`, `%`, `&`, spaces, or dotfiles.
            if let Some(parent_str) = win_parent_dir(&clean) {
                unsafe {
                    let parent_pidl = create_pidl(&parent_str);
                    let file_pidl = create_pidl(&clean);
                    if !parent_pidl.is_null() && !file_pidl.is_null() {
                        let child = ILFindLastID(file_pidl);
                        let hr = if !child.is_null() {
                            SHOpenFolderAndSelectItems(parent_pidl, 1, &child, 0)
                        } else {
                            -1
                        };
                        ILFree(parent_pidl);
                        ILFree(file_pidl);
                        if hr >= 0 {
                            return true;
                        }
                    } else {
                        if !parent_pidl.is_null() {
                            ILFree(parent_pidl);
                        }
                        if !file_pidl.is_null() {
                            ILFree(file_pidl);
                        }
                    }
                }
            }

            // 2. Fallback to single-item absolute PIDL (`cidl = 0`).
            unsafe {
                let file_pidl = create_pidl(&clean);
                if !file_pidl.is_null() {
                    let hr = SHOpenFolderAndSelectItems(file_pidl, 0, std::ptr::null(), 0);
                    ILFree(file_pidl);
                    if hr >= 0 {
                        return true;
                    }
                }
            }
        }

        // 3. When the file path exceeds Shell MAX_PATH (>= 259 UTF-16 units) or selecting the
        //    individual item fails on a virtual/UNC namespace, open the deepest reachable parent
        //    directory directly instead of letting `explorer.exe /select,` default to Documents.
        open_deepest_existing_dir(&clean, false)
    }

    fn fallback_explorer(path: &Path, is_dir: bool) {
        let clean = normalize_windows_shell_path(path);
        if !is_dir
            && is_win32_shell_path_safe_len(&clean)
            && let Some(raw) = format_explorer_select_raw_arg(&clean)
            && Command::new("explorer.exe").raw_arg(raw).spawn().is_ok()
        {
            return;
        }
        if let Some(dir) = deepest_shell_reachable_dir(&clean, is_dir)
            && let Some(raw_dir) = format_explorer_dir_raw_arg(&dir)
        {
            let _ = Command::new("explorer.exe").raw_arg(raw_dir).spawn();
        }
    }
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
    let out = Command::new("wslpath").args(["-w", path_str]).output().ok()?;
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
    // Pass the target strictly through an environment variable (`WSLENV=...:LSA_REVEAL_TARGET/w`)
    // so arbitrary paths containing commas, `#`, `%`, `&`, `=`, spaces, or Korean characters are
    // never interpolated into shell text and never fall back to Windows Documents.
    if target.is_empty() || target.chars().any(|c| matches!(c, '"' | '\r' | '\n' | '\0')) {
        return;
    }
    let script = if select_item {
        r#"Start-Process -FilePath explorer.exe -ArgumentList ('/select,"' + $env:LSA_REVEAL_TARGET + '"')"#
    } else {
        r#"Start-Process -FilePath explorer.exe -ArgumentList ('"' + $env:LSA_REVEAL_TARGET + '"')"#
    };
    let prev_wslenv = std::env::var("WSLENV").unwrap_or_default();
    let wslenv = if prev_wslenv.is_empty() {
        "LSA_REVEAL_TARGET/w".to_string()
    } else {
        format!("{prev_wslenv}:LSA_REVEAL_TARGET/w")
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
        .env("LSA_REVEAL_TARGET", target)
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
        let lower_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| n.to_ascii_lowercase())
            .unwrap_or_default();
        let lower_path = path.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
        let is_note_db = lower_name.starts_with("plum.sqlite")
            || lower_name.starts_with("notes.sdk")
            || lower_name.starts_with("notestore.sqlite")
            || lower_name.ends_with(".one")
            || lower_name.ends_with(".snt")
            || lower_path.contains("microsoft.microsoftstickynotes_")
            || lower_path.contains("microsoft.office.onenote_")
            || lower_path.contains("/microsoft/onenote/")
            || lower_path.contains("/microsoft/stickynotes/")
            || lower_path.contains("/microsoft/sticky notes/")
            || lower_path.contains("group.com.apple.notes");
        return Ok(if is_note_db {
            "앱 전용 메모 데이터베이스는 안전을 위해 저장 폴더 위치만 열었습니다. 해당 메모 앱에서 직접 삭제하세요."
        } else {
            "실행·바이너리 파일은 안전을 위해 폴더 위치만 열었습니다."
        }
        .to_string());
    }

    let canonical = std::fs::canonicalize(&fs_path).unwrap_or(fs_path);

    #[cfg(target_os = "windows")]
    {
        let clean = normalize_windows_shell_path(&canonical);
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
                return Ok("메모장에서 파일을 열었습니다.".to_string());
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
                return Ok("기본 연결 프로그램으로 파일을 열었습니다.".to_string());
            }
            FileOpenAction::RevealOnly => unreachable!(),
        }
    }

    #[cfg(target_os = "macos")]
    {
        match action {
            FileOpenAction::TextEditor => {
                let child = Command::new("open")
                    .arg("-t")
                    .arg(&canonical)
                    .spawn()
                    .map_err(|e| format!("텍스트 편집기 실행 실패: {e}"))?;
                reap_child_in_background(child);
                return Ok("텍스트 편집기에서 파일을 열었습니다.".to_string());
            }
            FileOpenAction::DefaultViewer => {
                let child = Command::new("open")
                    .arg(&canonical)
                    .spawn()
                    .map_err(|e| format!("기본 프로그램 실행 실패: {e}"))?;
                reap_child_in_background(child);
                return Ok("기본 연결 프로그램으로 파일을 열었습니다.".to_string());
            }
            FileOpenAction::RevealOnly => unreachable!(),
        }
    }

    #[cfg(target_os = "linux")]
    {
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
            .arg(&canonical)
            .spawn()
            .map_err(|e| format!("파일 열기(xdg-open) 실패: {e}"))?;
        reap_child_in_background(child);
        return Ok("기본 프로그램으로 파일을 열었습니다.".to_string());
    }

    #[allow(unreachable_code)]
    Err("현재 OS에서는 파일 직접 열기를 지원하지 않습니다.".to_string())
}

const DEFAULT_WINDOW_WIDTH: u32 = 1440;
const DEFAULT_WINDOW_HEIGHT: u32 = 900;

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) fn compute_centered_window_rect(
    work_left: i32,
    work_top: i32,
    work_w: i32,
    work_h: i32,
) -> (u32, u32, i32, i32) {
    let clamp_axis = |target: u32, avail: i32, min_pref: i32| -> u32 {
        if avail <= 0 {
            return target;
        }
        let target_i = target as i32;
        if avail >= target_i {
            target
        } else {
            let shrunk = avail.saturating_sub(32).max(min_pref).min(avail);
            shrunk.max(320) as u32
        }
    };
    let w = clamp_axis(DEFAULT_WINDOW_WIDTH, work_w, 960);
    let h = clamp_axis(DEFAULT_WINDOW_HEIGHT, work_h, 640);
    let x = work_left + ((work_w - w as i32).max(0) / 2);
    let y = work_top + ((work_h - h as i32).max(0) / 2);
    (w, h, x, y)
}

pub(crate) fn build_app_window_args_for_rect(
    url: &str,
    rect: Option<(u32, u32, i32, i32)>,
) -> Vec<String> {
    let mut args = vec![format!("--app={url}")];
    if let Some((w, h, x, y)) = rect {
        args.push(format!("--window-size={w},{h}"));
        args.push(format!("--window-position={x},{y}"));
    } else {
        args.push(format!(
            "--window-size={DEFAULT_WINDOW_WIDTH},{DEFAULT_WINDOW_HEIGHT}"
        ));
    }
    args
}

#[cfg(target_os = "windows")]
fn primary_work_area() -> Option<(i32, i32, i32, i32)> {
    const SPI_GETWORKAREA: u32 = 0x0030;
    const SM_CXSCREEN: i32 = 0;
    const SM_CYSCREEN: i32 = 1;

    #[repr(C)]
    #[derive(Default)]
    struct Rect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn SystemParametersInfoW(
            ui_action: u32,
            ui_param: u32,
            pv_param: *mut Rect,
            f_win_ini: u32,
        ) -> i32;
        fn GetSystemMetrics(n_index: i32) -> i32;
    }

    let mut rect = Rect::default();
    // SAFETY: `rect` is a valid aligned `Rect` out-pointer for `SPI_GETWORKAREA`.
    let ok = unsafe { SystemParametersInfoW(SPI_GETWORKAREA, 0, &mut rect, 0) };
    if ok != 0 {
        let w = rect.right - rect.left;
        let h = rect.bottom - rect.top;
        if w > 0 && h > 0 {
            return Some((rect.left, rect.top, w, h));
        }
    }
    // SAFETY: `GetSystemMetrics` takes scalar screen metric IDs with no pointer arguments.
    let screen_w = unsafe { GetSystemMetrics(SM_CXSCREEN) };
    let screen_h = unsafe { GetSystemMetrics(SM_CYSCREEN) };
    if screen_w > 0 && screen_h > 0 {
        Some((0, 0, screen_w, screen_h))
    } else {
        None
    }
}

/// Opens the local loopback dashboard URL in a centered standalone 1440×900 browser app window
/// when Edge/Chrome/Chromium is available, falling back cleanly to the OS default browser.
pub fn open_url_in_browser(url: &str) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    let args = build_app_window_args_for_rect(
        url,
        primary_work_area().map(|(l, t, w, h)| compute_centered_window_rect(l, t, w, h)),
    );
    #[cfg(not(target_os = "windows"))]
    let args = build_app_window_args_for_rect(url, None);

    #[cfg(target_os = "windows")]
    {
        let mut candidates: Vec<PathBuf> = Vec::new();
        for env_key in ["ProgramFiles(x86)", "ProgramFiles"] {
            if let Some(base) = std::env::var_os(env_key) {
                let p = PathBuf::from(base);
                candidates.push(p.join(r"Microsoft\Edge\Application\msedge.exe"));
                candidates.push(p.join(r"Google\Chrome\Application\chrome.exe"));
            }
        }
        if let Some(local_app) = std::env::var_os("LocalAppData") {
            candidates.push(PathBuf::from(local_app).join(r"Google\Chrome\Application\chrome.exe"));
        }
        for bin in candidates {
            if bin.is_file() && Command::new(&bin).args(&args[..]).spawn().is_ok() {
                return Ok(());
            }
        }
        Command::new("rundll32")
            .args(["url.dll,FileProtocolHandler", url])
            .spawn()
            .map_err(|e| format!("브라우저 실행 실패: {e}"))?;
        return Ok(());
    }

    #[cfg(target_os = "macos")]
    {
        for bin in [
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        ] {
            if Path::new(bin).is_file()
                && let Ok(child) = Command::new(bin).args(&args[..]).spawn()
            {
                reap_child_in_background(child);
                return Ok(());
            }
        }
        let child = Command::new("open")
            .arg(url)
            .spawn()
            .map_err(|e| format!("브라우저 실행 실패: {e}"))?;
        reap_child_in_background(child);
        return Ok(());
    }

    #[cfg(target_os = "linux")]
    {
        if crate::targets::is_wsl() {
            for bin in [
                "/mnt/c/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
                "/mnt/c/Program Files/Microsoft/Edge/Application/msedge.exe",
                "/mnt/c/Program Files/Google/Chrome/Application/chrome.exe",
                "/mnt/c/Program Files (x86)/Google/Chrome/Application/chrome.exe",
            ] {
                if Path::new(bin).is_file()
                    && let Ok(child) = Command::new(bin).args(&args[..]).spawn()
                {
                    reap_child_in_background(child);
                    return Ok(());
                }
            }
            if let Ok(child) = Command::new("explorer.exe").arg(url).spawn() {
                reap_child_in_background(child);
                return Ok(());
            }
        } else {
            for bin in [
                "google-chrome",
                "chromium",
                "chromium-browser",
                "microsoft-edge",
            ] {
                if let Ok(child) = Command::new(bin).args(&args[..]).spawn() {
                    reap_child_in_background(child);
                    return Ok(());
                }
            }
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
        .name("lsa-child-reap".to_string())
        .spawn(move || {
            let _ = child.wait();
        });
}

#[cfg(test)]
mod tests {
    use super::{
        FileOpenAction, build_app_window_args_for_rect, classify_open_action,
        compute_centered_window_rect, deepest_shell_reachable_dir, format_explorer_dir_raw_arg,
        format_explorer_select_raw_arg, needs_quoted_explorer_arg, normalize_windows_shell_path,
        to_win32_extended_path, win_parent_dir, wsl_to_windows_path,
    };
    use std::path::Path;

    #[test]
    fn classifies_open_actions_safely() {
        for txt in [
            ".env",
            ".env.local",
            "/home/u/.ssh/config",
            "deploy.bat",
            "setup.ps1",
            "helper.vbs",
            "app.js",
            "memo.txt",
            "mcp.json",
        ] {
            assert_eq!(
                classify_open_action(Path::new(txt)),
                FileOpenAction::TextEditor,
                "expected TextEditor for {txt}"
            );
        }
        for doc in ["accounts.xlsx", "report.hwp", "secret.pdf", "backup.zip"] {
            assert_eq!(
                classify_open_action(Path::new(doc)),
                FileOpenAction::DefaultViewer,
                "expected DefaultViewer for {doc}"
            );
        }
        for bin in [
            "tool.exe",
            "shortcut.lnk",
            "vault.kdbx",
            "draft.bin",
            "cert.p12",
            "plum.sqlite",
            "plum.sqlite-wal",
            "plum.sqlite-shm",
            "notes.one",
        ] {
            assert_eq!(
                classify_open_action(Path::new(bin)),
                FileOpenAction::RevealOnly,
                "expected RevealOnly for {bin}"
            );
        }
    }

    #[test]
    fn converts_wsl_mnt_paths_without_subprocess() {
        assert_eq!(
            wsl_to_windows_path("/mnt/c/Users/User/Desktop/a b.txt").as_deref(),
            Some(r"C:\Users\User\Desktop\a b.txt")
        );
        assert_eq!(
            wsl_to_windows_path("/mnt/d/work").as_deref(),
            Some(r"D:\work")
        );
        assert_eq!(wsl_to_windows_path("/mnt/c").as_deref(), Some(r"C:\"));
        assert!(!wsl_to_windows_path("/mnt/longname/foo").is_some_and(|p| p.contains(r":\")));
        assert!(wsl_to_windows_path("relative/path.txt").is_none());
    }

    #[test]
    fn normalizes_windows_shell_paths_for_unc_verbatim_and_mixed_slashes() {
        assert_eq!(
            normalize_windows_shell_path(Path::new(
                r"\\?\UNC\wsl.localhost\Ubuntu\home\abyss\.config\antigravity\plugin-secrets.json"
            )),
            r"\\wsl.localhost\Ubuntu\home\abyss\.config\antigravity\plugin-secrets.json"
        );
        assert_eq!(
            normalize_windows_shell_path(Path::new(
                r"\\wsl.localhost\Ubuntu\home\abyss/projects//coding_agent/.env"
            )),
            r"\\wsl.localhost\Ubuntu\home\abyss\projects\coding_agent\.env"
        );
        assert_eq!(
            normalize_windows_shell_path(Path::new(
                r"\\?\C:\Users\User\AppData\Local\Packages/Microsoft.StickyNotes/LocalState\"
            )),
            r"C:\Users\User\AppData\Local\Packages\Microsoft.StickyNotes\LocalState"
        );
        assert_eq!(normalize_windows_shell_path(Path::new(r"C:\")), r"C:\");
    }

    #[test]
    fn computes_win_parents_and_deepest_shell_reachable_ancestor() {
        assert_eq!(
            win_parent_dir(r"\\wsl.localhost\Ubuntu\home\abyss\.env").as_deref(),
            Some(r"\\wsl.localhost\Ubuntu\home\abyss")
        );
        assert_eq!(
            win_parent_dir(r"\\wsl.localhost\Ubuntu\home").as_deref(),
            Some(r"\\wsl.localhost\Ubuntu")
        );
        assert_eq!(win_parent_dir(r"\\wsl.localhost\Ubuntu"), None);
        assert_eq!(win_parent_dir(r"C:\secret.txt").as_deref(), Some(r"C:\"));
        assert_eq!(win_parent_dir(r"C:\"), None);

        let long_path = format!(
            r"\\wsl.localhost\Ubuntu\home\abyss\{}\deep.env",
            vec!["d".repeat(45); 6].join(r"\")
        );
        assert!(long_path.encode_utf16().count() >= 259);
        let reachable = deepest_shell_reachable_dir(&long_path, false)
            .expect("deepest reachable ancestor expected");
        assert!(reachable.encode_utf16().count() < 259);
        assert!(reachable.starts_with(r"\\wsl.localhost\Ubuntu\home\abyss\"));
    }

    #[test]
    fn formats_extended_and_quoted_explorer_args_safely() {
        let long_unc = format!(r"\\wsl.localhost\Ubuntu\home\abyss\{}", "a".repeat(250));
        assert!(to_win32_extended_path(&long_unc).starts_with(r"\\?\UNC\wsl.localhost\"));
        assert_eq!(
            to_win32_extended_path(r"\\wsl.localhost\Ubuntu\home\abyss\.env"),
            r"\\wsl.localhost\Ubuntu\home\abyss\.env"
        );

        assert!(needs_quoted_explorer_arg(
            r"\\wsl.localhost\Ubuntu\tmp\comma,dir\file.env"
        ));
        assert!(needs_quoted_explorer_arg(
            r"\\wsl.localhost\Ubuntu\tmp\hash#dir\a%20b&c=1.env"
        ));
        assert!(!needs_quoted_explorer_arg(
            r"\\wsl.localhost\Ubuntu\home\abyss\.config\antigravity\plugin-secrets.json"
        ));

        assert_eq!(
            format_explorer_select_raw_arg(r"\\wsl.localhost\Ubuntu\tmp\comma,dir\file.env")
                .as_deref(),
            Some(r#"/select,"\\wsl.localhost\Ubuntu\tmp\comma,dir\file.env""#)
        );
        assert_eq!(
            format_explorer_dir_raw_arg(r"\\wsl.localhost\Ubuntu\tmp\comma,dir").as_deref(),
            Some(r#""\\wsl.localhost\Ubuntu\tmp\comma,dir""#)
        );
        assert!(format_explorer_select_raw_arg("bad\"quote").is_none());
    }

    #[test]
    fn builds_default_1440_app_window_args() {
        assert_eq!(
            build_app_window_args_for_rect("http://127.0.0.1:8080/?token=abc", None),
            vec![
                "--app=http://127.0.0.1:8080/?token=abc".to_string(),
                "--window-size=1440,900".to_string(),
            ]
        );
        assert_eq!(
            compute_centered_window_rect(0, 0, 1920, 1040),
            (1440, 900, 240, 70)
        );
        assert_eq!(
            compute_centered_window_rect(100, 20, 2560, 1400),
            (1440, 900, 660, 270)
        );
        assert_eq!(
            compute_centered_window_rect(0, 0, 1366, 728),
            (1334, 696, 16, 16)
        );
        assert_eq!(
            build_app_window_args_for_rect(
                "http://127.0.0.1:8080/?token=abc",
                Some((1440, 900, 240, 70))
            ),
            vec![
                "--app=http://127.0.0.1:8080/?token=abc".to_string(),
                "--window-size=1440,900".to_string(),
                "--window-position=240,70".to_string(),
            ]
        );
    }
}

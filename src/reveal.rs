use std::path::Path;
use std::process::Command;

#[cfg(target_os = "windows")]
mod win_shell {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt as _;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::{OnceLock, mpsc};

    const COINIT_APARTMENTTHREADED: u32 = 0x2;
    const COINIT_DISABLE_OLE1DDE: u32 = 0x4;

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
        fn SHOpenFolderAndSelectItems(
            pidl_folder: *const c_void,
            cidl: u32,
            apidl: *const *const c_void,
            dw_flags: u32,
        ) -> i32;
        fn ILFree(pidl: *mut c_void);
    }

    static REVEAL_TX: OnceLock<mpsc::Sender<PathBuf>> = OnceLock::new();

    pub fn dispatch_reveal(path: PathBuf) -> Result<(), String> {
        let tx = REVEAL_TX.get_or_init(|| {
            let (tx, rx) = mpsc::channel::<PathBuf>();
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
                    while let Ok(p) = rx.recv() {
                        if !reveal_via_com(&p) {
                            fallback_explorer(&p);
                        }
                    }
                })
                .expect("spawn win shell thread");
            tx
        });
        tx.send(path)
            .map_err(|_| "Windows 탐색기 워커 스레드에 요청을 전달하지 못했습니다.".to_string())
    }

    fn reveal_via_com(path: &Path) -> bool {
        let raw = path.to_string_lossy();
        let clean = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
        let wide: Vec<u16> = std::ffi::OsStr::new(clean)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        unsafe {
            let pidl = ILCreateFromPathW(wide.as_ptr());
            if pidl.is_null() {
                return false;
            }
            let hr = SHOpenFolderAndSelectItems(pidl, 0, std::ptr::null(), 0);
            ILFree(pidl);
            hr >= 0
        }
    }

    fn fallback_explorer(path: &Path) {
        let raw = path.to_string_lossy();
        let clean = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
        let _ = Command::new("explorer.exe").args(["/select,", clean]).spawn();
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

/// Opens the OS file manager highlighting/selecting the given file without executing or modifying it.
pub fn reveal_in_file_manager(path: &Path) -> Result<(), String> {
    if !path.exists() {
        return Err("해당 파일이 이미 삭제되었거나 존재하지 않습니다.".to_string());
    }
    let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());

    #[cfg(target_os = "windows")]
    {
        return win_shell::dispatch_reveal(canonical);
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
            && let Some(win_path) = wsl_to_windows_path(&path_str)
        {
            std::thread::spawn(move || {
                if let Ok(mut child) = Command::new("explorer.exe")
                    .args(["/select,", &win_path])
                    .spawn()
                {
                    let _ = child.wait();
                }
            });
            return Ok(());
        }

        let target_dir = if canonical.is_dir() {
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

#[cfg_attr(not(any(target_os = "windows", target_os = "linux")), allow(dead_code))]
fn strip_win_verbatim(path: &Path) -> String {
    let raw = path.to_string_lossy();
    raw.strip_prefix(r"\\?\").unwrap_or(&raw).to_string()
}

/// Safely opens the finding target file (or falls back to revealing its folder for binaries).
pub fn open_file_safely(path: &Path) -> Result<String, String> {
    if !path.exists() {
        return Err("해당 파일이 이미 삭제되었거나 존재하지 않습니다.".to_string());
    }
    if path.is_dir() {
        reveal_in_file_manager(path)?;
        return Ok("폴더 위치를 탐색기에서 열었습니다.".to_string());
    }

    let action = classify_open_action(path);
    if action == FileOpenAction::RevealOnly {
        reveal_in_file_manager(path)?;
        return Ok("실행·바이너리 파일은 안전을 위해 폴더 위치만 열었습니다.".to_string());
    }

    let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());

    #[cfg(target_os = "windows")]
    {
        let clean = strip_win_verbatim(&canonical);
        match action {
            FileOpenAction::TextEditor => {
                Command::new("notepad.exe")
                    .arg(&clean)
                    .spawn()
                    .map_err(|e| format!("메모장 실행 실패: {e}"))?;
                return Ok("메모장에서 파일을 열었습니다.".to_string());
            }
            FileOpenAction::DefaultViewer => {
                Command::new("explorer.exe")
                    .arg(&clean)
                    .spawn()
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
            && let Some(win_path) = wsl_to_windows_path(&path_str)
        {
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

        let _ = strip_win_verbatim(&canonical);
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

/// Opens the local loopback dashboard URL in the user's default browser.
pub fn open_url_in_browser(url: &str) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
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
        .name("lsa-child-reap".to_string())
        .spawn(move || {
            let _ = child.wait();
        });
}

#[cfg(test)]
mod tests {
    use super::{FileOpenAction, classify_open_action, wsl_to_windows_path};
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
        for bin in ["tool.exe", "shortcut.lnk", "vault.kdbx", "draft.bin", "cert.p12"] {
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
}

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
                    unsafe {
                        let _ = CoInitializeEx(
                            std::ptr::null_mut(),
                            COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE,
                        );
                    }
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
        Command::new("open")
            .arg("-R")
            .arg(&canonical)
            .spawn()
            .map_err(|e| format!("macOS Finder 실행 실패: {e}"))?;
        return Ok(());
    }

    #[cfg(target_os = "linux")]
    {
        let path_str = canonical.to_string_lossy().into_owned();
        if crate::targets::is_wsl()
            && let Some(win_path) = wsl_to_windows_path(&path_str)
        {
            std::thread::spawn(move || {
                let _ = Command::new("explorer.exe")
                    .args(["/select,", &win_path])
                    .spawn();
            });
            return Ok(());
        }

        let target_dir = if canonical.is_dir() {
            canonical.as_path()
        } else {
            canonical.parent().unwrap_or(canonical.as_path())
        };
        Command::new("xdg-open")
            .arg(target_dir)
            .spawn()
            .map_err(|e| format!("파일 관리자(xdg-open) 실행 실패: {e}"))?;
        return Ok(());
    }

    #[allow(unreachable_code)]
    Err("현재 OS에서는 파일 탐색기 자동 열기를 지원하지 않습니다.".to_string())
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
        Command::new("open")
            .arg(url)
            .spawn()
            .map_err(|e| format!("브라우저 실행 실패: {e}"))?;
        return Ok(());
    }

    #[cfg(target_os = "linux")]
    {
        if crate::targets::is_wsl()
            && Command::new("explorer.exe").arg(url).spawn().is_ok()
        {
            return Ok(());
        }
        Command::new("xdg-open")
            .arg(url)
            .spawn()
            .map_err(|e| format!("브라우저 실행 실패: {e}"))?;
        return Ok(());
    }

    #[allow(unreachable_code)]
    Err("브라우저 자동 열기를 지원하지 않습니다.".to_string())
}

#[cfg(test)]
mod tests {
    use super::wsl_to_windows_path;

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

use std::path::Path;
use std::process::Command;

/// Opens the OS file manager highlighting/selecting the given file without executing or modifying it.
pub fn reveal_in_file_manager(path: &Path) -> Result<(), String> {
    if !path.exists() {
        return Err("해당 파일이 이미 삭제되었거나 존재하지 않습니다.".to_string());
    }
    let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());

    #[cfg(target_os = "windows")]
    {
        let raw = canonical.to_string_lossy();
        let clean = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
        Command::new("explorer.exe")
            .args(["/select,", clean])
            .spawn()
            .map_err(|e| format!("Windows 탐색기 실행 실패: {e}"))?;
        return Ok(());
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
        let path_str = canonical.to_string_lossy();
        if crate::targets::is_wsl()
            && path_str.starts_with("/mnt/")
            && let Ok(out) = Command::new("wslpath").args(["-w", &path_str]).output()
            && out.status.success()
        {
            let win_path = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !win_path.is_empty() {
                Command::new("explorer.exe")
                    .args(["/select,", &win_path])
                    .spawn()
                    .map_err(|e| format!("WSL Windows 탐색기 실행 실패: {e}"))?;
                return Ok(());
            }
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

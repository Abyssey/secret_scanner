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
            .name("ss-win-shell".to_string())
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
    tx.try_send(RevealJob { path, is_dir })
        .map_err(|e| match e {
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

pub fn open_url_via_shell_execute(url: &str) -> bool {
    let verb = encode_wide_nul("open");
    let target = encode_wide_nul(url);
    // SAFETY: Both `verb` and `target` are NUL-terminated UTF-16 buffers valid for the call.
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

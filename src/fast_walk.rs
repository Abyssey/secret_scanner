//! High-speed parallel directory walker using direct Win32 `FindFirstFileExW`
//! (`FindExInfoBasic | FIND_FIRST_EX_LARGE_FETCH`) with inline metadata on Windows,
//! eliminating per-file `stat` syscalls and channel synchronization overhead.

use std::path::{Path, PathBuf};

use crate::targets::should_skip_dir;

const FILE_CHUNK_SIZE: usize = 64;
const UNC_FILE_CHUNK_SIZE: usize = 4;
const UNC_IO_THREADS: usize = 32;

#[cfg_attr(not(windows), allow(dead_code))]
fn is_windows_unc_path(path: &Path) -> bool {
    let bytes = path.as_os_str().as_encoded_bytes();
    if bytes.len() >= 8
        && (bytes[..8].eq_ignore_ascii_case(br"\\?\UNC\")
            || bytes[..8].eq_ignore_ascii_case(b"//?/UNC/"))
    {
        return true;
    }
    if bytes.starts_with(br"\\?\")
        || bytes.starts_with(br"\\.\")
        || bytes.starts_with(b"//?/")
        || bytes.starts_with(b"//./")
    {
        return false;
    }
    bytes.starts_with(br"\\") || bytes.starts_with(b"//")
}

#[inline]
fn is_unc_root_for_runtime(path: &Path) -> bool {
    #[cfg(windows)]
    {
        is_windows_unc_path(path)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        false
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct FastFileMeta {
    pub size_bytes: u64,
    pub modified_epoch: Option<u64>,
    pub modified_nanos: Option<u128>,
    pub is_cloud_placeholder: bool,
}

pub fn walk_roots_parallel<F>(
    roots: &[PathBuf],
    cancel_check: &(dyn Fn() -> bool + Sync),
    on_file: &F,
) where
    F: Fn(&Path, FastFileMeta) + Sync,
{
    walk_roots_parallel_with_cleanup(roots, cancel_check, on_file, &|| {});
}

pub(crate) fn walk_roots_parallel_with_cleanup<F, C>(
    roots: &[PathBuf],
    cancel_check: &(dyn Fn() -> bool + Sync),
    on_file: &F,
    on_thread_exit: &C,
) where
    F: Fn(&Path, FastFileMeta) + Sync,
    C: Fn() + Sync,
{
    if roots.is_empty() {
        return;
    }
    let has_unc_root = roots.iter().any(|r| is_unc_root_for_runtime(r));
    let run_walk = || {
        rayon::scope(|s| {
            for root in roots {
                let root_clone = root.clone();
                let root_chunk_size = if is_unc_root_for_runtime(&root_clone) {
                    UNC_FILE_CHUNK_SIZE
                } else {
                    FILE_CHUNK_SIZE
                };
                s.spawn(move |scope| {
                    if cancel_check() {
                        return;
                    }
                    if root_clone.is_file() {
                        if let Ok(meta) = std::fs::symlink_metadata(&root_clone) {
                            on_file(&root_clone, meta_from_std(&meta));
                        }
                        return;
                    }
                    if root_clone.is_dir() {
                        walk_dir_task(
                            &root_clone,
                            0,
                            root_chunk_size,
                            scope,
                            cancel_check,
                            on_file,
                        );
                    }
                });
            }
        });
    };

    let mut join_handles: Vec<std::thread::JoinHandle<()>> = Vec::new();
    let desired_threads = has_unc_root.then_some(UNC_IO_THREADS);
    let pool_res = build_scoped_scan_pool(desired_threads, &mut join_handles).or_else(|_| {
        for handle in join_handles.drain(..) {
            let _ = handle.join();
        }
        build_scoped_scan_pool(Some(1), &mut join_handles)
    });

    if let Ok(pool) = pool_res {
        pool.install(run_walk);
        // Synchronously release & zeroize TLS scratch/parser buffers on all worker threads
        // before dropping the pool and joining every OS thread handle (`pthread_join`).
        pool.broadcast(|_| on_thread_exit());
        drop(pool);
        for handle in join_handles {
            let _ = handle.join();
        }
    } else {
        for handle in join_handles {
            let _ = handle.join();
        }
        run_walk();
        rayon::broadcast(|_| on_thread_exit());
    }
}

fn build_scoped_scan_pool(
    threads: Option<usize>,
    handles: &mut Vec<std::thread::JoinHandle<()>>,
) -> Result<rayon::ThreadPool, rayon::ThreadPoolBuildError> {
    let mut builder = rayon::ThreadPoolBuilder::new().thread_name(|idx| format!("ss-scan-{idx}"));
    if let Some(n) = threads {
        builder = builder.num_threads(n);
    }
    builder
        .spawn_handler(|thread| {
            let mut b = std::thread::Builder::new();
            if let Some(name) = thread.name() {
                b = b.name(name.to_owned());
            }
            if let Some(stack_size) = thread.stack_size() {
                b = b.stack_size(stack_size);
            }
            let handle = b.spawn(move || thread.run())?;
            handles.push(handle);
            Ok(())
        })
        .build()
}

fn meta_from_std(meta: &std::fs::Metadata) -> FastFileMeta {
    use std::time::UNIX_EPOCH;
    let modified_dur = meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok());
    let modified_epoch = modified_dur.map(|d| d.as_secs());
    let modified_nanos = modified_dur.map(|d| d.as_nanos());

    #[cfg(windows)]
    let is_cloud_placeholder = {
        use std::os::windows::fs::MetadataExt;
        (meta.file_attributes() & (0x0040_0000 | 0x0004_0000 | 0x0000_1000)) != 0
    };
    #[cfg(not(windows))]
    let is_cloud_placeholder = false;

    FastFileMeta {
        size_bytes: meta.len(),
        modified_epoch,
        modified_nanos,
        is_cloud_placeholder,
    }
}

fn dispatch_dir_work<'scope, F>(
    subdirs: Vec<PathBuf>,
    files: Vec<(PathBuf, FastFileMeta)>,
    next_depth: usize,
    chunk_size: usize,
    scope: &rayon::Scope<'scope>,
    cancel_check: &'scope (dyn Fn() -> bool + Sync),
    on_file: &'scope F,
) where
    F: Fn(&Path, FastFileMeta) + Sync,
{
    let is_unc_mode = chunk_size < FILE_CHUNK_SIZE;
    if !is_unc_mode && subdirs.len() <= 1 && files.len() < 8 {
        for sub in subdirs {
            walk_dir_task(&sub, next_depth, chunk_size, scope, cancel_check, on_file);
        }
    } else {
        for sub in subdirs {
            scope.spawn(move |s| {
                walk_dir_task(&sub, next_depth, chunk_size, s, cancel_check, on_file);
            });
        }
    }

    if files.len() > chunk_size {
        let mut iter = files.into_iter();
        let mut pending: Vec<(PathBuf, FastFileMeta)> = Vec::with_capacity(chunk_size);
        while pending.len() < chunk_size {
            if let Some(item) = iter.next() {
                pending.push(item);
            } else {
                break;
            }
        }
        let mut remainder: Vec<(PathBuf, FastFileMeta)> = iter.collect();
        // Split from the back (`O(N)` total) rather than `drain(..chunk_size)` (`O(N^2 / chunk_size)`).
        while remainder.len() > chunk_size {
            let split = remainder.len() - chunk_size;
            let chunk = remainder.split_off(split);
            scope.spawn(move |_| {
                for (path, meta) in chunk {
                    if cancel_check() {
                        break;
                    }
                    on_file(&path, meta);
                }
            });
        }
        if !remainder.is_empty() {
            scope.spawn(move |_| {
                for (path, meta) in remainder {
                    if cancel_check() {
                        break;
                    }
                    on_file(&path, meta);
                }
            });
        }
        for (path, meta) in pending {
            if cancel_check() {
                return;
            }
            on_file(&path, meta);
        }
    } else {
        for (path, meta) in files {
            if cancel_check() {
                return;
            }
            on_file(&path, meta);
        }
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
pub(super) fn encode_win32_search_pattern_units(units: &[u16]) -> Vec<u16> {
    let mut end = units.len();
    while end > 0 && (units[end - 1] == b'\\' as u16 || units[end - 1] == b'/' as u16) {
        end -= 1;
    }
    let trimmed = &units[..end];
    let is_drive_root = trimmed.len() == 2 && trimmed[1] == b':' as u16;
    let is_verbatim = trimmed.len() >= 4
        && trimmed[0] == b'\\' as u16
        && trimmed[1] == b'\\' as u16
        && (trimmed[2] == b'?' as u16 || trimmed[2] == b'.' as u16)
        && trimmed[3] == b'\\' as u16;
    let is_unc = !is_verbatim
        && trimmed.len() >= 2
        && trimmed[0] == b'\\' as u16
        && trimmed[1] == b'\\' as u16;

    let mut out = Vec::with_capacity(trimmed.len() + 9);
    if trimmed.len() >= 220 {
        if is_unc {
            out.extend_from_slice(&[
                b'\\' as u16,
                b'\\' as u16,
                b'?' as u16,
                b'\\' as u16,
                b'U' as u16,
                b'N' as u16,
                b'C' as u16,
                b'\\' as u16,
            ]);
            out.extend_from_slice(&trimmed[2..]);
        } else if !is_verbatim && !is_drive_root {
            out.extend_from_slice(&[b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16]);
            out.extend_from_slice(trimmed);
        } else {
            out.extend_from_slice(trimmed);
        }
    } else {
        out.extend_from_slice(trimmed);
    }
    out.push(b'\\' as u16);
    out.push(b'*' as u16);
    out.push(0);
    out
}

#[cfg(not(windows))]
fn walk_dir_task<'scope, F>(
    dir: &Path,
    depth: usize,
    chunk_size: usize,
    scope: &rayon::Scope<'scope>,
    cancel_check: &'scope (dyn Fn() -> bool + Sync),
    on_file: &'scope F,
) where
    F: Fn(&Path, FastFileMeta) + Sync,
{
    if depth >= 64 || cancel_check() {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut subdirs: Vec<PathBuf> = Vec::new();
    let mut files: Vec<(PathBuf, FastFileMeta)> = Vec::new();
    for entry in entries.flatten() {
        if cancel_check() {
            return;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            if !should_skip_dir(&path) {
                subdirs.push(path);
            }
        } else if ft.is_file()
            && let Ok(meta) = entry.metadata()
        {
            files.push((path, meta_from_std(&meta)));
        }
    }

    dispatch_dir_work(
        subdirs,
        files,
        depth + 1,
        chunk_size,
        scope,
        cancel_check,
        on_file,
    );
}

#[cfg(windows)]
fn walk_dir_task<'scope, F>(
    dir: &Path,
    depth: usize,
    chunk_size: usize,
    scope: &rayon::Scope<'scope>,
    cancel_check: &'scope (dyn Fn() -> bool + Sync),
    on_file: &'scope F,
) where
    F: Fn(&Path, FastFileMeta) + Sync,
{
    if depth >= 64 || cancel_check() {
        return;
    }
    let mut subdirs: Vec<PathBuf> = Vec::new();
    let mut files: Vec<(PathBuf, FastFileMeta)> = Vec::new();
    if let Err(()) = enum_win32_dir(dir, cancel_check, &mut subdirs, &mut files) {
        return;
    }

    dispatch_dir_work(
        subdirs,
        files,
        depth + 1,
        chunk_size,
        scope,
        cancel_check,
        on_file,
    );
}

#[cfg(windows)]
mod win32_walk {
    use std::ffi::{OsString, c_void};
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::path::{Path, PathBuf};

    use super::{FastFileMeta, should_skip_dir};

    const FIND_EX_INFO_BASIC: u32 = 1;
    const FIND_EX_SEARCH_NAME_MATCH: u32 = 0;
    const FIND_FIRST_EX_LARGE_FETCH: u32 = 2;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    const CLOUD_PLACEHOLDER_MASK: u32 = 0x0040_0000 | 0x0004_0000 | 0x0000_1000;
    const WINDOWS_TO_UNIX_EPOCH_100NS: u64 = 116_444_736_000_000_000;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct FileTime {
        dw_low_date_time: u32,
        dw_high_date_time: u32,
    }

    #[repr(C)]
    struct Win32FindDataW {
        dw_file_attributes: u32,
        ft_creation_time: FileTime,
        ft_last_access_time: FileTime,
        ft_last_write_time: FileTime,
        n_file_size_high: u32,
        n_file_size_low: u32,
        dw_reserved0: u32,
        dw_reserved1: u32,
        c_file_name: [u16; 260],
        c_alternate_file_name: [u16; 14],
    }

    unsafe extern "system" {
        fn FindFirstFileExW(
            lp_file_name: *const u16,
            f_info_level_id: u32,
            lp_find_file_data: *mut c_void,
            f_search_op: u32,
            lp_search_filter: *const c_void,
            dw_additional_flags: u32,
        ) -> isize;
        fn FindNextFileW(h_find_file: isize, lp_find_file_data: *mut c_void) -> i32;
        fn FindClose(h_find_file: isize) -> i32;
    }

    struct FindHandle(isize);
    impl Drop for FindHandle {
        fn drop(&mut self) {
            if self.0 != -1 && self.0 != 0 {
                // SAFETY: `self.0` was validated non-invalid when returned by FindFirstFileExW.
                unsafe {
                    FindClose(self.0);
                }
            }
        }
    }

    fn filetime_to_unix_nanos(ft: FileTime) -> Option<u128> {
        let intervals = ((ft.dw_high_date_time as u64) << 32) | (ft.dw_low_date_time as u64);
        intervals
            .checked_sub(WINDOWS_TO_UNIX_EPOCH_100NS)
            .map(|d| (d as u128) * 100)
    }

    pub(super) fn encode_win32_search_pattern(dir: &Path) -> Vec<u16> {
        let units: Vec<u16> = dir.as_os_str().encode_wide().collect();
        super::encode_win32_search_pattern_units(&units)
    }

    pub(super) fn enum_win32_dir(
        dir: &Path,
        cancel_check: &(dyn Fn() -> bool + Sync),
        subdirs: &mut Vec<PathBuf>,
        files: &mut Vec<(PathBuf, FastFileMeta)>,
    ) -> Result<(), ()> {
        let pattern = encode_win32_search_pattern(dir);
        let mut wfd = std::mem::MaybeUninit::<Win32FindDataW>::zeroed();
        // SAFETY: `pattern` is NUL-terminated UTF-16 and `wfd` points to valid writable Win32FindDataW storage.
        let handle = unsafe {
            FindFirstFileExW(
                pattern.as_ptr(),
                FIND_EX_INFO_BASIC,
                wfd.as_mut_ptr() as *mut c_void,
                FIND_EX_SEARCH_NAME_MATCH,
                std::ptr::null(),
                FIND_FIRST_EX_LARGE_FETCH,
            )
        };
        if handle == -1 || handle == 0 {
            return Err(());
        }
        let _guard = FindHandle(handle);

        loop {
            if cancel_check() {
                return Err(());
            }
            // SAFETY: `FindFirstFileExW`/`FindNextFileW` populated `wfd` before returning non-error.
            let data = unsafe { &*wfd.as_ptr() };
            let name_len = data
                .c_file_name
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(data.c_file_name.len());

            let skip_dot = (name_len == 1 && data.c_file_name[0] == b'.' as u16)
                || (name_len == 2
                    && data.c_file_name[0] == b'.' as u16
                    && data.c_file_name[1] == b'.' as u16);

            if name_len > 0 && !skip_dot {
                let is_reparse = (data.dw_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
                if !is_reparse {
                    let name_os = OsString::from_wide(&data.c_file_name[..name_len]);
                    let child_path = dir.join(name_os);
                    let is_dir = (data.dw_file_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
                    if is_dir {
                        if !should_skip_dir(&child_path) {
                            subdirs.push(child_path);
                        }
                    } else {
                        let size_bytes =
                            ((data.n_file_size_high as u64) << 32) | (data.n_file_size_low as u64);
                        let modified_nanos = filetime_to_unix_nanos(data.ft_last_write_time);
                        let meta = FastFileMeta {
                            size_bytes,
                            modified_epoch: modified_nanos.map(|ns| (ns / 1_000_000_000) as u64),
                            modified_nanos,
                            is_cloud_placeholder: (data.dw_file_attributes
                                & CLOUD_PLACEHOLDER_MASK)
                                != 0,
                        };
                        files.push((child_path, meta));
                    }
                }
            }

            // SAFETY: `handle` is valid and `wfd` is valid writable Win32FindDataW storage.
            let ok = unsafe { FindNextFileW(handle, wfd.as_mut_ptr() as *mut c_void) };
            if ok == 0 {
                break;
            }
        }
        Ok(())
    }
}

#[cfg(windows)]
use win32_walk::enum_win32_dir;

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn empty_roots_returns_zero_without_touching_filesystem() {
        let count = AtomicUsize::new(0);
        walk_roots_parallel(&[], &|| false, &|_, _| {
            count.fetch_add(1, Ordering::Relaxed);
        });
        assert_eq!(count.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn cancelled_flag_halts_before_walking() {
        let count = AtomicUsize::new(0);
        walk_roots_parallel(&[PathBuf::from(".")], &|| true, &|_, _| {
            count.fetch_add(1, Ordering::Relaxed);
        });
        assert_eq!(count.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn encodes_win32_search_patterns_by_utf16_unit_length() {
        let drive: Vec<u16> = r"C:\".encode_utf16().collect();
        let drive_out = encode_win32_search_pattern_units(&drive);
        assert_eq!(
            String::from_utf16_lossy(&drive_out[..drive_out.len() - 1]),
            r"C:\*"
        );

        let short_unc: Vec<u16> = r"\\wsl.localhost\Ubuntu\home".encode_utf16().collect();
        let short_unc_out = encode_win32_search_pattern_units(&short_unc);
        assert_eq!(
            String::from_utf16_lossy(&short_unc_out[..short_unc_out.len() - 1]),
            r"\\wsl.localhost\Ubuntu\home\*"
        );

        let long_unc: Vec<u16> = format!(r"\\wsl.localhost\Ubuntu\home\{}", "가".repeat(220))
            .encode_utf16()
            .collect();
        let long_unc_out = encode_win32_search_pattern_units(&long_unc);
        let long_unc_str = String::from_utf16_lossy(&long_unc_out[..long_unc_out.len() - 1]);
        assert!(long_unc_str.starts_with(r"\\?\UNC\wsl.localhost\Ubuntu\home\"));
        assert!(long_unc_str.ends_with(r"\*"));

        let verbatim_unc: Vec<u16> =
            format!(r"\\?\UNC\wsl.localhost\Ubuntu\home\{}", "a".repeat(220))
                .encode_utf16()
                .collect();
        let verbatim_out = encode_win32_search_pattern_units(&verbatim_unc);
        let verbatim_str = String::from_utf16_lossy(&verbatim_out[..verbatim_out.len() - 1]);
        assert!(verbatim_str.starts_with(r"\\?\UNC\wsl.localhost\"));
        assert!(!verbatim_str.starts_with(r"\\?\UNC\\\"));

        let long_dir: Vec<u16> = format!(r"C:\Users\한글\{}", "폴더\\".repeat(85))
            .encode_utf16()
            .collect();
        let long_out = encode_win32_search_pattern_units(&long_dir);
        let long_str = String::from_utf16_lossy(&long_out[..long_out.len() - 1]);
        assert!(long_str.starts_with(r"\\?\C:\Users\"));
        assert!(long_str.ends_with(r"\*"));

        assert!(is_windows_unc_path(Path::new(
            r"\\wsl.localhost\Ubuntu\home"
        )));
        assert!(is_windows_unc_path(Path::new(
            r"\\?\UNC\wsl.localhost\Ubuntu\home"
        )));
        assert!(is_windows_unc_path(Path::new(
            r"\\?\unc\wsl.localhost\Ubuntu\home"
        )));
        assert!(!is_windows_unc_path(Path::new(r"\\?\C:\Users\User")));
        assert!(!is_windows_unc_path(Path::new(r"C:\Users\User")));
        assert!(!is_windows_unc_path(Path::new("/home/user")));
    }
}

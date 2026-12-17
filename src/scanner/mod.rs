mod cache;
mod recheck;

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use zeroize::{Zeroize, Zeroizing};

use crate::extractors::{FileScanOptions, ScanFileOutcome, scan_discovered_file};
use crate::fast_walk::{FastFileMeta, walk_roots_parallel_with_cleanup};
use crate::model::{Finding, ScanPreset, ScanRequest, ScanSnapshot, ScanStatus, Severity};
use crate::rules::RuleEngine;
use crate::targets::{clean_display_path, resolve_targets};

pub use self::cache::CachedSnapshot;
use self::cache::sort_finding_pairs;
use self::recheck::{FileStamp, stamp_from_meta};

#[cfg(all(target_os = "linux", target_env = "gnu"))]
unsafe extern "C" {
    fn malloc_trim(pad: usize) -> i32;
    fn mallopt(param: i32, value: i32) -> i32;
}

/// Tunes the process allocator once at startup so repeated multi-threaded scans mmap/unmap
/// large temporary buffers cleanly and cap glibc per-thread arena proliferation.
pub fn configure_process_allocator() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        static INIT: std::sync::Once = std::sync::Once::new();
        INIT.call_once(|| {
            const M_TRIM_THRESHOLD: i32 = -1;
            const M_MMAP_THRESHOLD: i32 = -3;
            const M_ARENA_MAX: i32 = -8;
            // SAFETY: Standard glibc mallopt parameters set process-wide heap thresholds.
            unsafe {
                let _ = mallopt(M_TRIM_THRESHOLD, 128 * 1024);
                let _ = mallopt(M_MMAP_THRESHOLD, 128 * 1024);
                let _ = mallopt(M_ARENA_MAX, 4);
            }
        });
    }
}

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> *mut core::ffi::c_void;
    fn GetProcessHeap() -> *mut core::ffi::c_void;
    fn GetProcessHeaps(num_heaps: u32, process_heaps: *mut *mut core::ffi::c_void) -> u32;
    fn HeapCompact(heap: *mut core::ffi::c_void, flags: u32) -> usize;
    fn SetProcessWorkingSetSizeEx(
        h_process: *mut core::ffi::c_void,
        dw_minimum_working_set_size: usize,
        dw_maximum_working_set_size: usize,
        flags: u32,
    ) -> i32;
}

/// Returns freed heap arenas/pages to the OS immediately after scan completion or cleanup so idle
/// RSS drops back near baseline instead of remaining pinned in allocator free lists.
pub fn trim_process_heap() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        let _ = malloc_trim(0);
    }
    #[cfg(windows)]
    unsafe {
        let mut heaps = [core::ptr::null_mut(); 64];
        let count = GetProcessHeaps(heaps.len() as u32, heaps.as_mut_ptr());
        if count > 0 {
            for &heap in heaps.iter().take((count as usize).min(heaps.len())) {
                if !heap.is_null() {
                    let _ = HeapCompact(heap, 0);
                }
            }
        } else {
            let heap = GetProcessHeap();
            if !heap.is_null() {
                let _ = HeapCompact(heap, 0);
            }
        }
        let proc_handle = GetCurrentProcess();
        if !proc_handle.is_null() {
            let _ = SetProcessWorkingSetSizeEx(proc_handle, usize::MAX, usize::MAX, 0);
        }
    }
}

pub const MAX_TOTAL_FINDINGS: usize = 10_000;

#[derive(Clone)]
pub(super) struct LastScanOptions {
    pub(super) include_encrypted: bool,
    pub(super) include_pii: bool,
    pub(super) custom_keywords: Zeroizing<Vec<String>>,
    pub(super) include_test_files: bool,
    pub(super) include_wide_memo: bool,
}

impl Drop for LastScanOptions {
    fn drop(&mut self) {
        for kw in &mut *self.custom_keywords {
            kw.zeroize();
        }
    }
}

struct SaltZeroizeGuard<'a>(&'a RuleEngine);

impl Drop for SaltZeroizeGuard<'_> {
    fn drop(&mut self) {
        self.0.zeroize_ephemeral_salt();
    }
}

pub struct ScannerEngine {
    rules: Arc<RuleEngine>,
    state: Arc<RwLock<Arc<CachedSnapshot>>>,
    last_options: Arc<Mutex<Option<LastScanOptions>>>,
    file_stamps: Arc<Mutex<Arc<HashMap<PathBuf, FileStamp>>>>,
    active_run: Arc<AtomicBool>,
    active_cancel: Arc<Mutex<Option<Arc<AtomicBool>>>>,
    worker_handle: Mutex<Option<std::thread::JoinHandle<()>>>,
    run_seq: Arc<AtomicU64>,
}

struct ActiveRunGuard {
    active_run: Arc<AtomicBool>,
    active_cancel: Arc<Mutex<Option<Arc<AtomicBool>>>>,
    my_cancel: Arc<AtomicBool>,
}

impl Drop for ActiveRunGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.active_cancel.lock()
            && guard
                .as_ref()
                .is_some_and(|c| Arc::ptr_eq(c, &self.my_cancel))
        {
            *guard = None;
        }
        self.active_run.store(false, Ordering::SeqCst);
    }
}

impl Default for ScannerEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for ScannerEngine {
    fn drop(&mut self) {
        self.shutdown_and_join();
    }
}

impl ScannerEngine {
    pub fn new() -> Self {
        Self::with_rules(RuleEngine::new())
    }

    pub fn with_rules(rules: RuleEngine) -> Self {
        configure_process_allocator();
        rules.zeroize_ephemeral_salt();
        Self {
            rules: Arc::new(rules),
            state: Arc::new(RwLock::new(CachedSnapshot::idle())),
            last_options: Arc::new(Mutex::new(None)),
            file_stamps: Arc::new(Mutex::new(Arc::new(HashMap::new()))),
            active_run: Arc::new(AtomicBool::new(false)),
            active_cancel: Arc::new(Mutex::new(None)),
            worker_handle: Mutex::new(None),
            run_seq: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn is_ephemeral_salt_zeroed(&self) -> bool {
        self.rules.is_ephemeral_salt_zeroed()
    }

    pub fn snapshot_cached(&self) -> Arc<CachedSnapshot> {
        Arc::clone(&self.state.read().expect("state lock"))
    }

    pub fn snapshot_arc(&self) -> Arc<ScanSnapshot> {
        Arc::clone(self.state.read().expect("state lock").snapshot())
    }

    pub fn snapshot(&self) -> ScanSnapshot {
        (*self.snapshot_arc()).clone()
    }

    pub fn cancel(&self) {
        if let Ok(guard) = self.active_cancel.lock()
            && let Some(flag) = guard.as_ref()
        {
            flag.store(true, Ordering::SeqCst);
        }
    }

    pub fn clear_secrets(&self) {
        let swapped = if let Ok(mut guard) = self.state.write() {
            let prev_snap = std::mem::replace(&mut *guard, CachedSnapshot::idle());
            let prev_opts = self.last_options.lock().ok().and_then(|mut og| og.take());
            let prev_stamps = if let Ok(mut sg) = self.file_stamps.lock() {
                std::mem::replace(&mut *sg, Arc::new(HashMap::new()))
            } else {
                Arc::new(HashMap::new())
            };
            Some((prev_snap, prev_opts, prev_stamps))
        } else {
            None
        };
        drop(swapped);
        self.rules.zeroize_ephemeral_salt();
        trim_process_heap();
    }

    pub fn shutdown_and_join(&self) {
        self.cancel();
        if let Ok(mut wh) = self.worker_handle.lock()
            && let Some(h) = wh.take()
        {
            let _ = h.join();
        }
        self.clear_secrets();
    }

    pub fn lookup_finding_path(&self, finding_id: &str) -> Option<PathBuf> {
        self.snapshot_cached().lookup_path(finding_id)
    }

    pub fn start_scan(&self, req: ScanRequest) -> Result<(), String> {
        if self
            .active_run
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err("이미 점검이 진행 중입니다. 중지 후 다시 시도하세요.".to_string());
        }

        if let Ok(mut wh) = self.worker_handle.lock()
            && let Some(prev) = wh.take()
        {
            let _ = prev.join();
        }

        let cancel_flag = Arc::new(AtomicBool::new(false));
        if let Ok(mut cg) = self.active_cancel.lock() {
            *cg = Some(Arc::clone(&cancel_flag));
        }
        let run_guard = ActiveRunGuard {
            active_run: Arc::clone(&self.active_run),
            active_cancel: Arc::clone(&self.active_cancel),
            my_cancel: Arc::clone(&cancel_flag),
        };

        let roots = resolve_targets(req.preset, &req.custom_paths);
        if roots.is_empty() {
            self.set_empty_roots_error(req.preset);
            return Ok(());
        }

        let keywords = Zeroizing::new(normalize_custom_keywords(&req.custom_keywords));
        let scan_opts = LastScanOptions {
            include_encrypted: req.include_encrypted,
            include_pii: req.include_pii,
            custom_keywords: keywords.clone(),
            include_test_files: req.include_test_files,
            include_wide_memo: req.include_wide_memo,
        };
        let seq = self.run_seq.fetch_add(1, Ordering::SeqCst) + 1;
        let target_roots: Vec<String> = roots.iter().map(|p| clean_display_path(p)).collect();
        self.prepare_running_snapshot(&target_roots, Some(scan_opts));

        let rules = Arc::clone(&self.rules);
        let state = Arc::clone(&self.state);
        let file_stamps = Arc::clone(&self.file_stamps);
        let run_seq = Arc::clone(&self.run_seq);

        let handle = std::thread::spawn(move || {
            let _active_guard = run_guard;
            let (snapshot, stamps) = execute_scan(&ScanExecCtx {
                roots: &roots,
                target_roots: &target_roots,
                include_encrypted: req.include_encrypted,
                include_pii: req.include_pii,
                custom_keywords: &keywords,
                include_test_files: req.include_test_files,
                include_wide_memo: req.include_wide_memo,
                rules: &rules,
                cancel_flag: &cancel_flag,
                live_state: Some(&state),
                seq_guard: Some((&run_seq, seq)),
            });

            if run_seq.load(Ordering::SeqCst) != seq {
                drop((snapshot, stamps));
                trim_process_heap();
                return;
            }
            commit_scan_state(&state, &file_stamps, snapshot, stamps);
        });
        if let Ok(mut wh) = self.worker_handle.lock() {
            *wh = Some(handle);
        }

        Ok(())
    }

    pub fn run_blocking_scan(&self, req: ScanRequest) -> ScanSnapshot {
        if self
            .active_run
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            let mut snap = ScanSnapshot::idle();
            snap.status = ScanStatus::Error;
            snap.error_message = Some("이미 점검이 진행 중입니다.".to_string());
            return snap;
        }
        let cancel_flag = Arc::new(AtomicBool::new(false));
        if let Ok(mut cg) = self.active_cancel.lock() {
            *cg = Some(Arc::clone(&cancel_flag));
        }
        let _run_guard = ActiveRunGuard {
            active_run: Arc::clone(&self.active_run),
            active_cancel: Arc::clone(&self.active_cancel),
            my_cancel: Arc::clone(&cancel_flag),
        };

        let roots = resolve_targets(req.preset, &req.custom_paths);
        if roots.is_empty() {
            let mut snap = ScanSnapshot::idle();
            snap.status = ScanStatus::Error;
            snap.error_message = Some("유효한 점검 경로가 없습니다.".to_string());
            return snap;
        }
        let keywords = Zeroizing::new(normalize_custom_keywords(&req.custom_keywords));
        let scan_opts = LastScanOptions {
            include_encrypted: req.include_encrypted,
            include_pii: req.include_pii,
            custom_keywords: keywords.clone(),
            include_test_files: req.include_test_files,
            include_wide_memo: req.include_wide_memo,
        };
        let target_roots: Vec<String> = roots.iter().map(|p| clean_display_path(p)).collect();
        self.clear_state_before_blocking_scan();
        let (snap, stamps) = execute_scan(&ScanExecCtx {
            roots: &roots,
            target_roots: &target_roots,
            include_encrypted: req.include_encrypted,
            include_pii: req.include_pii,
            custom_keywords: &keywords,
            include_test_files: req.include_test_files,
            include_wide_memo: req.include_wide_memo,
            rules: &self.rules,
            cancel_flag: &cancel_flag,
            live_state: None,
            seq_guard: None,
        });
        commit_scan_state_with_opts(
            &self.state,
            &self.last_options,
            &self.file_stamps,
            snap.clone(),
            scan_opts,
            stamps,
        );
        snap
    }

    fn set_empty_roots_error(&self, preset: ScanPreset) {
        let prev = {
            let mut guard = self.state.write().expect("state lock");
            let mut next = ScanSnapshot::idle();
            next.status = ScanStatus::Error;
            next.error_message = Some(
                if preset == ScanPreset::WslEnvironment {
                    "WSL 환경 경로를 찾지 못했습니다. WSL 배포판이 설치·실행되어 있는지 확인하거나 특정 경로를 직접 지정하세요."
                } else {
                    "점검할 유효한 폴더 또는 파일 경로를 찾지 못했습니다. 특정 경로를 입력하거나 다른 검사 범위를 선택하세요."
                }
                .to_string(),
            );
            let old_snap = std::mem::replace(&mut *guard, CachedSnapshot::new(next));
            let old_opts = self.last_options.lock().ok().and_then(|mut og| og.take());
            let old_stamps = self
                .file_stamps
                .lock()
                .ok()
                .map(|mut sg| std::mem::replace(&mut *sg, Arc::new(HashMap::new())))
                .unwrap_or_else(|| Arc::new(HashMap::new()));
            (old_snap, old_opts, old_stamps)
        };
        drop(prev);
        trim_process_heap();
    }

    fn prepare_running_snapshot(
        &self,
        target_roots: &[String],
        scan_opts: Option<LastScanOptions>,
    ) {
        let prev = {
            let mut guard = self.state.write().expect("state lock");
            let old_snap = std::mem::replace(
                &mut *guard,
                CachedSnapshot::new(ScanSnapshot {
                    status: ScanStatus::Running,
                    scanned_files: 0,
                    skipped_files: 0,
                    elapsed_ms: 0,
                    current_path: String::new(),
                    target_roots: target_roots.to_vec(),
                    findings: Vec::new(),
                    error_message: None,
                    read_only_mode: true,
                    offline_only: true,
                }),
            );
            let old_opts = self
                .last_options
                .lock()
                .ok()
                .and_then(|mut og| std::mem::replace(&mut *og, scan_opts));
            let old_stamps = self
                .file_stamps
                .lock()
                .ok()
                .map(|mut sg| std::mem::replace(&mut *sg, Arc::new(HashMap::new())))
                .unwrap_or_else(|| Arc::new(HashMap::new()));
            (old_snap, old_opts, old_stamps)
        };
        drop(prev);
        trim_process_heap();
    }

    fn clear_state_before_blocking_scan(&self) {
        let prev = if let Ok(mut guard) = self.state.write() {
            let old_snap = std::mem::replace(&mut *guard, CachedSnapshot::idle());
            let old_opts = self.last_options.lock().ok().and_then(|mut og| og.take());
            let old_stamps = self
                .file_stamps
                .lock()
                .ok()
                .map(|mut sg| std::mem::replace(&mut *sg, Arc::new(HashMap::new())))
                .unwrap_or_else(|| Arc::new(HashMap::new()));
            Some((old_snap, old_opts, old_stamps))
        } else {
            None
        };
        drop(prev);
        trim_process_heap();
    }
}

fn commit_scan_state(
    state: &RwLock<Arc<CachedSnapshot>>,
    file_stamps: &Mutex<Arc<HashMap<PathBuf, FileStamp>>>,
    snapshot: ScanSnapshot,
    stamps: HashMap<PathBuf, FileStamp>,
) {
    let next_cached = CachedSnapshot::new(snapshot);
    let next_stamps = Arc::new(stamps);
    let prev = if let Ok(mut guard) = state.write() {
        let old_snap = std::mem::replace(&mut *guard, next_cached);
        let old_stamps = file_stamps
            .lock()
            .ok()
            .map(|mut sg| std::mem::replace(&mut *sg, next_stamps))
            .unwrap_or_else(|| Arc::new(HashMap::new()));
        Some((old_snap, old_stamps))
    } else {
        None
    };
    drop(prev);
    trim_process_heap();
}

fn commit_scan_state_with_opts(
    state: &RwLock<Arc<CachedSnapshot>>,
    last_options: &Mutex<Option<LastScanOptions>>,
    file_stamps: &Mutex<Arc<HashMap<PathBuf, FileStamp>>>,
    snapshot: ScanSnapshot,
    scan_opts: LastScanOptions,
    stamps: HashMap<PathBuf, FileStamp>,
) {
    let next_cached = CachedSnapshot::new(snapshot);
    let next_stamps = Arc::new(stamps);
    let prev = if let Ok(mut guard) = state.write() {
        let old_snap = std::mem::replace(&mut *guard, next_cached);
        let old_opts = last_options
            .lock()
            .ok()
            .and_then(|mut og| og.replace(scan_opts));
        let old_stamps = file_stamps
            .lock()
            .ok()
            .map(|mut sg| std::mem::replace(&mut *sg, next_stamps))
            .unwrap_or_else(|| Arc::new(HashMap::new()));
        Some((old_snap, old_opts, old_stamps))
    } else {
        None
    };
    drop(prev);
    trim_process_heap();
}

pub fn preset_label_ko(preset: ScanPreset) -> &'static str {
    match preset {
        ScanPreset::FullAudit => "전체 검사",
        ScanPreset::WslEnvironment => "WSL / 개발 환경 검사",
        ScanPreset::QuickAttackerTargets => "빠른 긴급 점검 (공격자 우선 타겟)",
        ScanPreset::FullHome => "전체 홈 폴더 점검",
        ScanPreset::CustomPaths => "특정 경로",
        ScanPreset::WslWindowsUsers => "Windows 사용자 폴더 (WSL2)",
    }
}

fn normalize_custom_keywords(raw: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for item in raw {
        let trimmed = item.trim().to_lowercase();
        if trimmed.chars().count() >= 2 && !out.contains(&trimmed) {
            out.push(trimmed);
            if out.len() >= 32 {
                break;
            }
        }
    }
    out
}

pub(super) fn release_worker_tls() {
    crate::extractors::release_thread_local_scratch();
    crate::ast_filter::release_thread_local_parser();
}

struct ScanExecCtx<'a> {
    roots: &'a [PathBuf],
    target_roots: &'a [String],
    include_encrypted: bool,
    include_pii: bool,
    custom_keywords: &'a [String],
    include_test_files: bool,
    include_wide_memo: bool,
    rules: &'a RuleEngine,
    cancel_flag: &'a AtomicBool,
    live_state: Option<&'a Arc<RwLock<Arc<CachedSnapshot>>>>,
    seq_guard: Option<(&'a Arc<AtomicU64>, u64)>,
}

struct ProgressPublishCtx<'a> {
    live_state: Option<&'a Arc<RwLock<Arc<CachedSnapshot>>>>,
    seq_guard: Option<(&'a Arc<AtomicU64>, u64)>,
    target_roots: &'a [String],
    started: Instant,
    scanned_files: AtomicUsize,
    skipped_files: AtomicUsize,
    current_path_holder: Mutex<String>,
    publish_gate: Mutex<Instant>,
}

struct ScanAccumulator {
    pairs: Vec<(Finding, Option<u64>)>,
    stamps: HashMap<PathBuf, FileStamp>,
}

fn execute_scan(ctx: &ScanExecCtx<'_>) -> (ScanSnapshot, HashMap<PathBuf, FileStamp>) {
    let started = Instant::now();
    let progress = ProgressPublishCtx {
        live_state: ctx.live_state,
        seq_guard: ctx.seq_guard,
        target_roots: ctx.target_roots,
        started,
        scanned_files: AtomicUsize::new(0),
        skipped_files: AtomicUsize::new(0),
        current_path_holder: Mutex::new(String::new()),
        publish_gate: Mutex::new(started),
    };
    let next_id = AtomicUsize::new(1);
    let findings_capped = AtomicBool::new(false);
    let acc = Mutex::new(ScanAccumulator {
        pairs: Vec::new(),
        stamps: HashMap::new(),
    });

    if !ctx.roots.is_empty() && !ctx.cancel_flag.load(Ordering::Relaxed) {
        let scan_rules = ctx.rules.fresh_scan_instance();
        scan_rules.rotate_ephemeral_salt();
        let _salt_guard = SaltZeroizeGuard(&scan_rules);
        let file_opts = FileScanOptions {
            include_encrypted: ctx.include_encrypted,
            include_pii: ctx.include_pii,
            custom_keywords: ctx.custom_keywords,
            include_test_files: ctx.include_test_files,
            include_wide_memo: ctx.include_wide_memo,
        };
        let worker_state = WalkWorkerState {
            scan_rules: &scan_rules,
            file_opts: &file_opts,
            progress: &progress,
            next_id: &next_id,
            findings_capped: &findings_capped,
            acc: &acc,
        };

        walk_roots_parallel_with_cleanup(
            ctx.roots,
            &|| ctx.cancel_flag.load(Ordering::Relaxed) || findings_capped.load(Ordering::Relaxed),
            &|path: &Path, meta: FastFileMeta| {
                handle_discovered_file(ctx, &worker_state, path, meta);
            },
            &release_worker_tls,
        );
    }

    release_worker_tls();
    finalize_scan_snapshot(acc, ctx.cancel_flag, &progress, ctx.target_roots)
}

struct WalkWorkerState<'a> {
    scan_rules: &'a RuleEngine,
    file_opts: &'a FileScanOptions<'a>,
    progress: &'a ProgressPublishCtx<'a>,
    next_id: &'a AtomicUsize,
    findings_capped: &'a AtomicBool,
    acc: &'a Mutex<ScanAccumulator>,
}

fn handle_discovered_file(
    ctx: &ScanExecCtx<'_>,
    worker: &WalkWorkerState<'_>,
    path: &Path,
    meta: FastFileMeta,
) {
    if ctx.cancel_flag.load(Ordering::Relaxed) || worker.findings_capped.load(Ordering::Relaxed) {
        return;
    }
    let raw_hits = match scan_discovered_file(path, meta, worker.scan_rules, worker.file_opts) {
        ScanFileOutcome::SkippedTest => {
            worker
                .progress
                .skipped_files
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        ScanFileOutcome::Hits(hits) => hits,
    };

    let count = worker
        .progress
        .scanned_files
        .fetch_add(1, Ordering::Relaxed)
        + 1;
    let progress_stride = if raw_hits.is_empty() { 0x7F } else { 0x1F };
    if (count & progress_stride) == 0 && worker.progress.live_state.is_some() {
        if let Ok(mut cur) = worker.progress.current_path_holder.try_lock() {
            *cur = clean_display_path(path);
        }
        maybe_publish_progress(worker.progress);
    }

    if raw_hits.is_empty() {
        return;
    }

    let path_str = clean_display_path(path);
    let stamp = stamp_from_meta(path, meta);
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path_str.clone());
    let new_findings: Vec<(Finding, Option<u64>)> = raw_hits
        .into_iter()
        .map(|raw| {
            let id_num = worker.next_id.fetch_add(1, Ordering::Relaxed);
            let fp = raw.secret_fp;
            let finding = raw.into_finding(
                format!("f-{id_num}"),
                path_str.clone(),
                file_name.clone(),
                meta.size_bytes,
                meta.modified_epoch,
            );
            (finding, fp)
        })
        .collect();

    if let Ok(mut acc) = worker.acc.lock() {
        let mut added_any = false;
        let mut non_info_full = acc.pairs.len() >= MAX_TOTAL_FINDINGS
            && acc.pairs.iter().all(|(f, _)| f.severity != Severity::Info);
        for (finding, fp) in new_findings {
            if acc.pairs.len() < MAX_TOTAL_FINDINGS {
                acc.pairs.push((finding, fp));
                added_any = true;
            } else if finding.severity != Severity::Info
                && let Some(info_pos) = acc
                    .pairs
                    .iter()
                    .rposition(|(existing, _)| existing.severity == Severity::Info)
            {
                acc.pairs[info_pos] = (finding, fp);
                added_any = true;
            } else if finding.severity != Severity::Info {
                non_info_full = true;
                break;
            }
        }
        if added_any && let Some(st) = stamp {
            acc.stamps.entry(PathBuf::from(&path_str)).or_insert(st);
        }
        if non_info_full {
            worker.findings_capped.store(true, Ordering::Relaxed);
        }
    }
}

fn finalize_scan_snapshot(
    acc_mutex: Mutex<ScanAccumulator>,
    cancel_flag: &AtomicBool,
    progress: &ProgressPublishCtx<'_>,
    target_roots: &[String],
) -> (ScanSnapshot, HashMap<PathBuf, FileStamp>) {
    let mut acc = acc_mutex.into_inner().unwrap_or(ScanAccumulator {
        pairs: Vec::new(),
        stamps: HashMap::new(),
    });
    sort_finding_pairs(&mut acc.pairs);
    for (idx, (f, _)) in acc.pairs.iter_mut().enumerate() {
        f.id = format!("f-{}", idx + 1);
    }
    assign_reuse_groups(&mut acc.pairs);
    let mut final_findings: Vec<Finding> = acc.pairs.into_iter().map(|(f, _)| f).collect();
    final_findings.shrink_to_fit();
    acc.stamps.shrink_to_fit();
    trim_process_heap();

    let status = if cancel_flag.load(Ordering::Relaxed) {
        ScanStatus::Cancelled
    } else {
        ScanStatus::Completed
    };

    (
        ScanSnapshot {
            status,
            scanned_files: progress.scanned_files.load(Ordering::Relaxed),
            skipped_files: progress.skipped_files.load(Ordering::Relaxed),
            elapsed_ms: progress.started.elapsed().as_millis() as u64,
            current_path: String::new(),
            target_roots: target_roots.to_vec(),
            findings: final_findings,
            error_message: None,
            read_only_mode: true,
            offline_only: true,
        },
        acc.stamps,
    )
}

fn maybe_publish_progress(progress: &ProgressPublishCtx<'_>) {
    let Some(state) = progress.live_state else {
        return;
    };
    if let Some((seq_atomic, my_seq)) = progress.seq_guard
        && seq_atomic.load(Ordering::SeqCst) != my_seq
    {
        return;
    }

    let Ok(mut last_publish) = progress.publish_gate.try_lock() else {
        return;
    };
    if last_publish.elapsed() < Duration::from_millis(120) {
        return;
    }
    *last_publish = Instant::now();

    let cur_path = progress
        .current_path_holder
        .try_lock()
        .map(|g| g.clone())
        .unwrap_or_default();

    if let Some((seq_atomic, my_seq)) = progress.seq_guard
        && seq_atomic.load(Ordering::SeqCst) != my_seq
    {
        return;
    }

    let Ok(mut guard) = state.write() else {
        return;
    };
    let fallback_path = if cur_path.is_empty() {
        guard.snapshot().current_path.clone()
    } else {
        cur_path
    };
    *guard = CachedSnapshot::new(ScanSnapshot {
        status: ScanStatus::Running,
        scanned_files: progress.scanned_files.load(Ordering::Relaxed),
        skipped_files: progress.skipped_files.load(Ordering::Relaxed),
        elapsed_ms: progress.started.elapsed().as_millis() as u64,
        current_path: fallback_path,
        target_roots: progress.target_roots.to_vec(),
        findings: Vec::new(),
        error_message: None,
        read_only_mode: true,
        offline_only: true,
    });
}

fn assign_reuse_groups(pairs: &mut [(Finding, Option<u64>)]) {
    let mut distinct_counts: HashMap<u64, usize> = HashMap::new();
    {
        let mut fp_paths: HashMap<u64, HashSet<&str>> = HashMap::new();
        for (f, fp_opt) in pairs.iter() {
            if let Some(fp) = fp_opt {
                fp_paths.entry(*fp).or_default().insert(f.path.as_str());
            }
        }
        for (fp, paths) in fp_paths {
            if paths.len() >= 2 {
                distinct_counts.insert(fp, paths.len());
            }
        }
    }

    if distinct_counts.is_empty() {
        return;
    }

    let mut labels: HashMap<u64, String> = HashMap::with_capacity(distinct_counts.len());
    let mut next_group = 1usize;
    for (f, fp_opt) in pairs.iter_mut() {
        let Some(fp) = fp_opt else {
            continue;
        };
        let Some(&distinct_files) = distinct_counts.get(fp) else {
            continue;
        };
        let label = labels.entry(*fp).or_insert_with(|| {
            let id = format!("dup-{next_group}");
            next_group += 1;
            id
        });
        f.reuse_group = Some(label.clone());
        f.reuse_file_count = distinct_files;
    }
}

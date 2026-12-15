use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, UNIX_EPOCH};

use zeroize::{Zeroize, Zeroizing};

use crate::extractors::{ScanFileOutcome, companion_sqlite_path, is_target_note_sqlite, scan_discovered_file};
use crate::fast_walk::{FastFileMeta, walk_roots_parallel};
use crate::model::{Finding, ScanPreset, ScanRequest, ScanSnapshot, ScanStatus, Severity};
use crate::rules::RuleEngine;
use crate::targets::{clean_display_path, finding_priority_tier, resolve_targets};

#[cfg(all(target_os = "linux", target_env = "gnu"))]
unsafe extern "C" {
    fn malloc_trim(pad: usize) -> i32;
}

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetProcessHeap() -> *mut core::ffi::c_void;
    fn HeapCompact(heap: *mut core::ffi::c_void, flags: u32) -> usize;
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
        let heap = GetProcessHeap();
        if !heap.is_null() {
            let _ = HeapCompact(heap, 0);
        }
    }
}

pub const MAX_TOTAL_FINDINGS: usize = 10_000;

#[derive(Clone)]
struct LastScanOptions {
    include_encrypted: bool,
    custom_keywords: Zeroizing<Vec<String>>,
    include_test_files: bool,
    include_wide_memo: bool,
}

impl Drop for LastScanOptions {
    fn drop(&mut self) {
        for kw in &mut *self.custom_keywords {
            kw.zeroize();
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct SingleStamp {
    size_bytes: u64,
    modified_nanos: Option<u128>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    primary: SingleStamp,
    companion: Option<SingleStamp>,
}

struct SaltZeroizeGuard<'a>(&'a RuleEngine);

impl Drop for SaltZeroizeGuard<'_> {
    fn drop(&mut self) {
        self.0.zeroize_ephemeral_salt();
    }
}

pub struct ScannerEngine {
    rules: Arc<RuleEngine>,
    state: Arc<RwLock<Arc<ScanSnapshot>>>,
    last_options: Arc<Mutex<Option<LastScanOptions>>>,
    file_stamps: Arc<Mutex<HashMap<PathBuf, FileStamp>>>,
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
            && guard.as_ref().is_some_and(|c| Arc::ptr_eq(c, &self.my_cancel))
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
        rules.zeroize_ephemeral_salt();
        Self {
            rules: Arc::new(rules),
            state: Arc::new(RwLock::new(Arc::new(ScanSnapshot::idle()))),
            last_options: Arc::new(Mutex::new(None)),
            file_stamps: Arc::new(Mutex::new(HashMap::new())),
            active_run: Arc::new(AtomicBool::new(false)),
            active_cancel: Arc::new(Mutex::new(None)),
            worker_handle: Mutex::new(None),
            run_seq: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn is_ephemeral_salt_zeroed(&self) -> bool {
        self.rules.is_ephemeral_salt_zeroed()
    }

    pub fn snapshot_arc(&self) -> Arc<ScanSnapshot> {
        Arc::clone(&self.state.read().expect("state lock"))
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
        if let Ok(mut guard) = self.state.write() {
            // Replace with a fresh empty snapshot so the prior `Vec<Finding>` heap capacity is
            // freed and every `Finding`'s `Drop` zeroizes its fields immediately.
            *guard = Arc::new(ScanSnapshot::idle());
            if let Ok(mut og) = self.last_options.lock() {
                *og = None;
            }
            if let Ok(mut sg) = self.file_stamps.lock() {
                sg.clear();
                sg.shrink_to_fit();
            }
        }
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
        let snap = self.snapshot_arc();
        snap.findings
            .iter()
            .find(|f| f.id == finding_id)
            .map(|f| PathBuf::from(&f.path))
    }

    pub fn recheck_removed(&self) -> ScanSnapshot {
        (*self.recheck_removed_arc()).clone()
    }

    pub fn recheck_removed_arc(&self) -> Arc<ScanSnapshot> {
        enum PathRecheck {
            Unchanged,
            Deleted,
            Rescanned {
                present_counts: HashMap<(String, String), usize>,
                new_stamp: FileStamp,
                size_bytes: u64,
                modified_epoch: Option<u64>,
            },
        }

        let seq_before = self.run_seq.load(Ordering::SeqCst);
        let current = self.snapshot_arc();
        if current.status == ScanStatus::Running || current.findings.is_empty() {
            return current;
        }

        let opts = self.last_options.lock().ok().and_then(|g| g.clone());
        let cached_stamps = self
            .file_stamps
            .lock()
            .ok()
            .map(|g| g.clone())
            .unwrap_or_default();

        let mut unique_paths: Vec<String> = Vec::new();
        let mut seen_paths: HashSet<&str> = HashSet::new();
        let mut was_all_removed: HashMap<&str, bool> = HashMap::new();
        for f in &current.findings {
            let entry = was_all_removed.entry(f.path.as_str()).or_insert(true);
            *entry = *entry && f.removed;
            if seen_paths.insert(f.path.as_str()) {
                unique_paths.push(f.path.clone());
            }
        }

        let mut outcomes: HashMap<String, PathRecheck> = HashMap::with_capacity(unique_paths.len());
        let mut any_rescanned = false;
        let mut any_effective_change = false;
        let mut recheck_rules: Option<RuleEngine> = None;

        for path_str in unique_paths {
            let p = Path::new(&path_str);
            if !p.exists() {
                if !was_all_removed.get(path_str.as_str()).copied().unwrap_or(false) {
                    any_effective_change = true;
                }
                outcomes.insert(path_str, PathRecheck::Deleted);
                continue;
            }

            let new_stamp = read_file_stamp(p);
            if let Some(st) = new_stamp
                && cached_stamps.get(p) == Some(&st)
            {
                outcomes.insert(path_str, PathRecheck::Unchanged);
                continue;
            }

            if let (Some(st), Some(meta), Some(o)) =
                (new_stamp, fast_meta_for_recheck(p), opts.as_ref())
            {
                any_rescanned = true;
                any_effective_change = true;
                let rules_ref = recheck_rules.get_or_insert_with(|| self.rules.fresh_scan_instance());
                let mut present_counts: HashMap<(String, String), usize> = HashMap::new();
                if let ScanFileOutcome::Hits(raw_hits) = scan_discovered_file(
                    p,
                    meta,
                    rules_ref,
                    o.include_encrypted,
                    &o.custom_keywords,
                    o.include_test_files,
                    o.include_wide_memo,
                ) {
                    for hit in raw_hits {
                        *present_counts
                            .entry((hit.rule_id.clone(), hit.masked_match.clone()))
                            .or_insert(0) += 1;
                    }
                }
                outcomes.insert(
                    path_str,
                    PathRecheck::Rescanned {
                        present_counts,
                        new_stamp: st,
                        size_bytes: meta.size_bytes,
                        modified_epoch: meta.modified_epoch,
                    },
                );
            } else {
                outcomes.insert(path_str, PathRecheck::Unchanged);
            }
        }

        drop(recheck_rules);
        if any_rescanned {
            crate::extractors::release_thread_local_scratch();
            crate::ast_filter::release_thread_local_parser();
            trim_process_heap();
        }

        if !any_effective_change {
            return current;
        }

        let mut guard = self.state.write().expect("state lock");
        // Guard against TOCTOU if a new scan replaced the snapshot while we statted/rescanned paths.
        if self.run_seq.load(Ordering::SeqCst) != seq_before
            || !Arc::ptr_eq(&guard, &current)
        {
            return Arc::clone(&guard);
        }

        let mut updated = (**guard).clone();
        for f in &mut updated.findings {
            match outcomes.get_mut(&f.path) {
                Some(PathRecheck::Deleted) => {
                    f.removed = true;
                }
                Some(PathRecheck::Rescanned {
                    present_counts,
                    size_bytes,
                    modified_epoch,
                    ..
                }) => {
                    f.size_bytes = *size_bytes;
                    f.modified_epoch = *modified_epoch;
                    let key = (f.rule_id.clone(), f.masked_match.clone());
                    if let Some(rem) = present_counts.get_mut(&key)
                        && *rem > 0
                    {
                        *rem -= 1;
                        f.removed = false;
                    } else {
                        f.removed = true;
                    }
                }
                Some(PathRecheck::Unchanged) | None => {}
            }
        }

        // Recompute active reuse file counts per reuse_group after deletion/redaction.
        let mut active_group_paths: HashMap<String, HashSet<String>> = HashMap::new();
        for f in &updated.findings {
            if !f.removed
                && let Some(ref rg) = f.reuse_group
            {
                active_group_paths
                    .entry(rg.clone())
                    .or_default()
                    .insert(f.path.clone());
            }
        }
        for f in &mut updated.findings {
            if let Some(ref rg) = f.reuse_group {
                f.reuse_file_count = active_group_paths.get(rg).map_or(0, HashSet::len);
            }
        }

        if let Ok(mut stamp_guard) = self.file_stamps.lock() {
            for (path_str, outcome) in outcomes {
                let p = PathBuf::from(path_str);
                match outcome {
                    PathRecheck::Deleted => {
                        stamp_guard.remove(&p);
                    }
                    PathRecheck::Rescanned { new_stamp, .. } => {
                        stamp_guard.insert(p, new_stamp);
                    }
                    PathRecheck::Unchanged => {}
                }
            }
            if stamp_guard.is_empty()
                || stamp_guard.capacity() > stamp_guard.len().saturating_mul(4).max(32)
            {
                stamp_guard.shrink_to_fit();
            }
        }

        let arc_snap = Arc::new(updated);
        *guard = Arc::clone(&arc_snap);
        arc_snap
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
            {
                let mut guard = self.state.write().expect("state lock");
                let mut next = ScanSnapshot::idle();
                next.status = ScanStatus::Error;
                next.error_message = Some(
                    if req.preset == ScanPreset::WslEnvironment {
                        "WSL 환경 경로를 찾지 못했습니다. WSL 배포판이 설치·실행되어 있는지 확인하거나 특정 경로를 직접 지정하세요."
                    } else {
                        "점검할 유효한 폴더 또는 파일 경로를 찾지 못했습니다. 특정 경로를 입력하거나 다른 검사 범위를 선택하세요."
                    }
                    .to_string(),
                );
                *guard = Arc::new(next);
                if let Ok(mut og) = self.last_options.lock() {
                    *og = None;
                }
                if let Ok(mut sg) = self.file_stamps.lock() {
                    sg.clear();
                    sg.shrink_to_fit();
                }
            }
            trim_process_heap();
            return Ok(());
        }

        let keywords = Zeroizing::new(normalize_custom_keywords(&req.custom_keywords));
        let scan_opts = LastScanOptions {
            include_encrypted: req.include_encrypted,
            custom_keywords: keywords.clone(),
            include_test_files: req.include_test_files,
            include_wide_memo: req.include_wide_memo,
        };
        let seq = self.run_seq.fetch_add(1, Ordering::SeqCst) + 1;
        let target_roots: Vec<String> = roots.iter().map(|p| clean_display_path(p)).collect();

        {
            let mut guard = self.state.write().expect("state lock");
            *guard = Arc::new(ScanSnapshot {
                status: ScanStatus::Running,
                scanned_files: 0,
                skipped_files: 0,
                elapsed_ms: 0,
                current_path: String::new(),
                target_roots: target_roots.clone(),
                findings: Vec::new(),
                error_message: None,
                read_only_mode: true,
                offline_only: true,
            });
            if let Ok(mut og) = self.last_options.lock() {
                *og = Some(scan_opts);
            }
            if let Ok(mut sg) = self.file_stamps.lock() {
                sg.clear();
                sg.shrink_to_fit();
            }
        }
        trim_process_heap();

        let rules = Arc::clone(&self.rules);
        let state = Arc::clone(&self.state);
        let file_stamps = Arc::clone(&self.file_stamps);
        let run_seq = Arc::clone(&self.run_seq);

        let handle = std::thread::spawn(move || {
            let _active_guard = run_guard;
            let (snapshot, stamps) = execute_scan(
                &roots,
                &target_roots,
                req.include_encrypted,
                &keywords,
                req.include_test_files,
                req.include_wide_memo,
                &rules,
                &cancel_flag,
                Some(&state),
                Some((&run_seq, seq)),
            );
            if run_seq.load(Ordering::SeqCst) == seq
                && let Ok(mut guard) = state.write()
            {
                *guard = Arc::new(snapshot);
                if let Ok(mut sg) = file_stamps.lock() {
                    *sg = stamps;
                }
            }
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
            custom_keywords: keywords.clone(),
            include_test_files: req.include_test_files,
            include_wide_memo: req.include_wide_memo,
        };
        let target_roots: Vec<String> = roots.iter().map(|p| clean_display_path(p)).collect();
        if let Ok(mut guard) = self.state.write() {
            *guard = Arc::new(ScanSnapshot::idle());
            if let Ok(mut og) = self.last_options.lock() {
                *og = None;
            }
            if let Ok(mut sg) = self.file_stamps.lock() {
                sg.clear();
                sg.shrink_to_fit();
            }
        }
        trim_process_heap();
        let (snap, stamps) = execute_scan(
            &roots,
            &target_roots,
            req.include_encrypted,
            &keywords,
            req.include_test_files,
            req.include_wide_memo,
            &self.rules,
            &cancel_flag,
            None,
            None,
        );
        if let Ok(mut guard) = self.state.write() {
            *guard = Arc::new(snap.clone());
            if let Ok(mut og) = self.last_options.lock() {
                *og = Some(scan_opts);
            }
            if let Ok(mut sg) = self.file_stamps.lock() {
                *sg = stamps;
            }
        }
        snap
    }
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

#[allow(clippy::too_many_arguments)]
fn execute_scan(
    roots: &[PathBuf],
    target_roots: &[String],
    include_encrypted: bool,
    custom_keywords: &[String],
    include_test_files: bool,
    include_wide_memo: bool,
    rules: &RuleEngine,
    cancel_flag: &AtomicBool,
    live_state: Option<&Arc<RwLock<Arc<ScanSnapshot>>>>,
    seq_guard: Option<(&Arc<AtomicU64>, u64)>,
) -> (ScanSnapshot, HashMap<PathBuf, FileStamp>) {
    let started = Instant::now();
    let scanned_files = AtomicUsize::new(0);
    let skipped_files = AtomicUsize::new(0);
    let next_id = AtomicUsize::new(1);
    let findings_capped = AtomicBool::new(false);
    let findings_acc: Mutex<Vec<(Finding, Option<u64>)>> = Mutex::new(Vec::new());
    let current_path_holder: Mutex<String> = Mutex::new(String::new());
    let publish_gate: Mutex<Instant> = Mutex::new(started);

    if !roots.is_empty() && !cancel_flag.load(Ordering::Relaxed) {
        let scan_rules = rules.fresh_scan_instance();
        scan_rules.rotate_ephemeral_salt();
        let _salt_guard = SaltZeroizeGuard(&scan_rules);

        walk_roots_parallel(
            roots,
            &|| cancel_flag.load(Ordering::Relaxed) || findings_capped.load(Ordering::Relaxed),
            &|path: &Path, meta: FastFileMeta| {
                if cancel_flag.load(Ordering::Relaxed) || findings_capped.load(Ordering::Relaxed) {
                    return;
                }
                let raw_hits = match scan_discovered_file(
                    path,
                    meta,
                    &scan_rules,
                    include_encrypted,
                    custom_keywords,
                    include_test_files,
                    include_wide_memo,
                ) {
                    ScanFileOutcome::SkippedTest => {
                        skipped_files.fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                    ScanFileOutcome::Hits(hits) => hits,
                };

                let count = scanned_files.fetch_add(1, Ordering::Relaxed) + 1;
                let progress_stride = if raw_hits.is_empty() { 0x7F } else { 0x1F };
                if (count & progress_stride) == 0 && live_state.is_some() {
                    if let Ok(mut cur) = current_path_holder.try_lock() {
                        *cur = clean_display_path(path);
                    }
                    maybe_publish_progress(
                        live_state,
                        seq_guard,
                        target_roots,
                        &started,
                        &scanned_files,
                        &skipped_files,
                        &current_path_holder,
                        &publish_gate,
                    );
                }

                if raw_hits.is_empty() {
                    return;
                }

                let path_str = clean_display_path(path);
                let file_name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| path_str.clone());
                let size_bytes = meta.size_bytes;

                let new_findings: Vec<(Finding, Option<u64>)> = raw_hits
                    .into_iter()
                    .map(|raw| {
                        let id_num = next_id.fetch_add(1, Ordering::Relaxed);
                        let fp = raw.secret_fp;
                        let finding = raw.into_finding(
                            format!("f-{id_num}"),
                            path_str.clone(),
                            file_name.clone(),
                            size_bytes,
                            meta.modified_epoch,
                        );
                        (finding, fp)
                    })
                    .collect();

                if let Ok(mut acc) = findings_acc.lock() {
                    if acc.len() < MAX_TOTAL_FINDINGS {
                        let rem = MAX_TOTAL_FINDINGS - acc.len();
                        acc.extend(new_findings.into_iter().take(rem));
                    }
                    if acc.len() >= MAX_TOTAL_FINDINGS {
                        findings_capped.store(true, Ordering::Relaxed);
                    }
                }
            },
        );
    }

    crate::extractors::release_thread_local_scratch();
    crate::ast_filter::release_thread_local_parser();

    let mut pairs = findings_acc.into_inner().unwrap_or_default();
    sort_finding_pairs(&mut pairs);
    assign_reuse_groups(&mut pairs);
    let mut final_findings: Vec<Finding> = pairs.into_iter().map(|(f, _)| f).collect();
    final_findings.shrink_to_fit();

    let mut stamps: HashMap<PathBuf, FileStamp> = HashMap::new();
    for f in &final_findings {
        let pb = PathBuf::from(&f.path);
        if !stamps.contains_key(&pb)
            && let Some(st) = read_file_stamp(&pb)
        {
            stamps.insert(pb, st);
        }
    }
    stamps.shrink_to_fit();
    trim_process_heap();

    let status = if cancel_flag.load(Ordering::Relaxed) {
        ScanStatus::Cancelled
    } else {
        ScanStatus::Completed
    };

    (
        ScanSnapshot {
            status,
            scanned_files: scanned_files.load(Ordering::Relaxed),
            skipped_files: skipped_files.load(Ordering::Relaxed),
            elapsed_ms: started.elapsed().as_millis() as u64,
            current_path: String::new(),
            target_roots: target_roots.to_vec(),
            findings: final_findings,
            error_message: None,
            read_only_mode: true,
            offline_only: true,
        },
        stamps,
    )
}

#[allow(clippy::too_many_arguments)]
fn maybe_publish_progress(
    live_state: Option<&Arc<RwLock<Arc<ScanSnapshot>>>>,
    seq_guard: Option<(&Arc<AtomicU64>, u64)>,
    target_roots: &[String],
    started: &Instant,
    scanned_files: &AtomicUsize,
    skipped_files: &AtomicUsize,
    current_path_holder: &Mutex<String>,
    publish_gate: &Mutex<Instant>,
) {
    let Some(state) = live_state else {
        return;
    };
    if let Some((seq_atomic, my_seq)) = seq_guard
        && seq_atomic.load(Ordering::SeqCst) != my_seq
    {
        return;
    }
    let Ok(mut last_publish) = publish_gate.try_lock() else {
        return;
    };
    if last_publish.elapsed() < Duration::from_millis(120) {
        return;
    }
    *last_publish = Instant::now();

    let cur_path = current_path_holder
        .try_lock()
        .map(|g| g.clone())
        .unwrap_or_default();

    if let Some((seq_atomic, my_seq)) = seq_guard
        && seq_atomic.load(Ordering::SeqCst) != my_seq
    {
        return;
    }

    let Ok(mut guard) = state.write() else {
        return;
    };
    // Publish lightweight progress metadata only while running (zero findings cloning/sorting
    // or multi-MB JSON serialization every 150ms; full sorted findings publish on completion).
    *guard = Arc::new(ScanSnapshot {
        status: ScanStatus::Running,
        scanned_files: scanned_files.load(Ordering::Relaxed),
        skipped_files: skipped_files.load(Ordering::Relaxed),
        elapsed_ms: started.elapsed().as_millis() as u64,
        current_path: if cur_path.is_empty() {
            guard.current_path.clone()
        } else {
            cur_path
        },
        target_roots: target_roots.to_vec(),
        findings: Vec::new(),
        error_message: None,
        read_only_mode: true,
        offline_only: true,
    });
}

fn assign_reuse_groups(pairs: &mut [(Finding, Option<u64>)]) {
    let mut fp_paths: HashMap<u64, HashSet<String>> = HashMap::new();
    for (f, fp_opt) in pairs.iter() {
        if let Some(fp) = fp_opt {
            fp_paths.entry(*fp).or_default().insert(f.path.clone());
        }
    }

    let mut labels: HashMap<u64, String> = HashMap::new();
    let mut next_group = 1usize;
    for (f, fp_opt) in pairs.iter_mut() {
        let Some(fp) = fp_opt else {
            continue;
        };
        let distinct_files = fp_paths.get(fp).map_or(0, HashSet::len);
        if distinct_files < 2 {
            continue;
        }
        let label = labels.entry(*fp).or_insert_with(|| {
            let id = format!("dup-{next_group}");
            next_group += 1;
            id
        });
        f.reuse_group = Some(label.clone());
        f.reuse_file_count = distinct_files;
    }
}

fn read_single_stamp(path: &Path) -> Option<SingleStamp> {
    let meta = std::fs::metadata(path).ok()?;
    let modified_nanos = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos());
    Some(SingleStamp {
        size_bytes: meta.len(),
        modified_nanos,
    })
}

fn read_file_stamp(path: &Path) -> Option<FileStamp> {
    let primary = read_single_stamp(path)?;
    let companion = is_target_note_sqlite(path)
        .then(|| companion_sqlite_path(path).and_then(|cp| read_single_stamp(&cp)))
        .flatten();
    Some(FileStamp { primary, companion })
}

fn fast_meta_for_recheck(path: &Path) -> Option<FastFileMeta> {
    let meta = std::fs::metadata(path).ok()?;
    let modified_epoch = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs());
    Some(FastFileMeta {
        size_bytes: meta.len(),
        modified_epoch,
        is_cloud_placeholder: false,
    })
}

fn sort_finding_pairs(pairs: &mut [(Finding, Option<u64>)]) {
    pairs.sort_by_cached_key(|(f, _)| {
        let is_info = f.severity == Severity::Info;
        let tier = if is_info {
            0u8
        } else {
            finding_priority_tier(
                Path::new(&f.path),
                f.category,
                &f.rule_id,
                f.paired_id.is_some(),
            )
        };
        let sev = if is_info { 0u8 } else { f.severity.rank() };
        (
            is_info,
            std::cmp::Reverse(sev),
            std::cmp::Reverse(tier),
            std::cmp::Reverse(f.modified_epoch),
            f.path.clone(),
            f.id.clone(),
        )
    });
}

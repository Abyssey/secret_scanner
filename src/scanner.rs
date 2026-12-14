use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::extractors::{ScanFileOutcome, scan_discovered_file};
use crate::fast_walk::{FastFileMeta, walk_roots_parallel};
use crate::model::{Finding, ScanPreset, ScanRequest, ScanSnapshot, ScanStatus, Severity};
use crate::rules::RuleEngine;
use crate::targets::{clean_display_path, finding_priority_tier, resolve_targets};

pub const MAX_TOTAL_FINDINGS: usize = 10_000;

pub struct ScannerEngine {
    rules: Arc<RuleEngine>,
    state: Arc<RwLock<Arc<ScanSnapshot>>>,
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
        Self {
            rules: Arc::new(rules),
            state: Arc::new(RwLock::new(Arc::new(ScanSnapshot::idle()))),
            active_run: Arc::new(AtomicBool::new(false)),
            active_cancel: Arc::new(Mutex::new(None)),
            worker_handle: Mutex::new(None),
            run_seq: Arc::new(AtomicU64::new(0)),
        }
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
        }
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
        let seq_before = self.run_seq.load(Ordering::SeqCst);
        let current = self.snapshot_arc();
        if current.status == ScanStatus::Running || current.findings.is_empty() {
            return current;
        }
        let removed_flags: Vec<bool> = current
            .findings
            .iter()
            .map(|f| !Path::new(&f.path).exists())
            .collect();
        let mut guard = self.state.write().expect("state lock");
        // Guard against TOCTOU if a new scan replaced the snapshot while we statted paths.
        if self.run_seq.load(Ordering::SeqCst) != seq_before
            || !Arc::ptr_eq(&guard, &current)
        {
            return Arc::clone(&guard);
        }
        let mut updated = (**guard).clone();
        for (f, is_removed) in updated.findings.iter_mut().zip(removed_flags) {
            f.removed = is_removed;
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
            return Ok(());
        }

        let keywords = Zeroizing::new(normalize_custom_keywords(&req.custom_keywords));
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
        }

        let rules = Arc::clone(&self.rules);
        let state = Arc::clone(&self.state);
        let run_seq = Arc::clone(&self.run_seq);

        let handle = std::thread::spawn(move || {
            let _active_guard = run_guard;
            let snapshot = execute_scan(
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
        let target_roots: Vec<String> = roots.iter().map(|p| clean_display_path(p)).collect();
        let snap = execute_scan(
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
) -> ScanSnapshot {
    let started = Instant::now();
    let scanned_files = AtomicUsize::new(0);
    let skipped_files = AtomicUsize::new(0);
    let next_id = AtomicUsize::new(1);
    let findings_capped = AtomicBool::new(false);
    let findings_acc: Mutex<Vec<Finding>> = Mutex::new(Vec::new());
    let current_path_holder: Mutex<String> = Mutex::new(String::new());
    let publish_gate: Mutex<Instant> = Mutex::new(started);

    if !roots.is_empty() && !cancel_flag.load(Ordering::Relaxed) {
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
                    rules,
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

                let new_findings: Vec<Finding> = raw_hits
                    .into_iter()
                    .map(|raw| {
                        let id_num = next_id.fetch_add(1, Ordering::Relaxed);
                        raw.into_finding(
                            format!("f-{id_num}"),
                            path_str.clone(),
                            file_name.clone(),
                            size_bytes,
                            meta.modified_epoch,
                        )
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

    rayon::broadcast(|_| {
        crate::extractors::release_thread_local_scratch();
        crate::ast_filter::release_thread_local_parser();
    });
    crate::extractors::release_thread_local_scratch();
    crate::ast_filter::release_thread_local_parser();

    let mut final_findings = findings_acc.into_inner().unwrap_or_default();
    sort_findings(&mut final_findings);
    final_findings.shrink_to_fit();

    let status = if cancel_flag.load(Ordering::Relaxed) {
        ScanStatus::Cancelled
    } else {
        ScanStatus::Completed
    };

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
    }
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

fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by_cached_key(|f| {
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

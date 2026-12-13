use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock, mpsc};
use std::time::{Duration, Instant, UNIX_EPOCH};

use ignore::{ParallelVisitor, ParallelVisitorBuilder, WalkBuilder, WalkState};
use rayon::prelude::*;
use zeroize::Zeroizing;

use crate::extractors::{extract_and_scan_file, file_ext_lower, should_skip_content_open};
use crate::model::{Finding, ScanPreset, ScanRequest, ScanSnapshot, ScanStatus, Severity};
use crate::rules::RuleEngine;
use crate::targets::{
    clean_display_path, document_priority_tier, is_test_source_file, resolve_targets,
    should_skip_dir,
};

pub struct ScannerEngine {
    rules: Arc<RuleEngine>,
    state: Arc<RwLock<ScanSnapshot>>,
    cancel_flag: Arc<AtomicBool>,
    run_seq: Arc<AtomicU64>,
}

impl Default for ScannerEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl ScannerEngine {
    pub fn new() -> Self {
        Self {
            rules: Arc::new(RuleEngine::new()),
            state: Arc::new(RwLock::new(ScanSnapshot::idle())),
            cancel_flag: Arc::new(AtomicBool::new(false)),
            run_seq: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn snapshot(&self) -> ScanSnapshot {
        self.state.read().expect("state lock").clone()
    }

    pub fn cancel(&self) {
        self.cancel_flag.store(true, Ordering::SeqCst);
    }

    pub fn clear_secrets(&self) {
        if let Ok(mut guard) = self.state.write() {
            guard.findings.clear();
            guard.current_path.clear();
        }
    }

    pub fn lookup_finding_path(&self, finding_id: &str) -> Option<PathBuf> {
        let guard = self.state.read().ok()?;
        guard
            .findings
            .iter()
            .find(|f| f.id == finding_id)
            .map(|f| PathBuf::from(&f.path))
    }

    pub fn recheck_removed(&self) -> ScanSnapshot {
        let mut guard = self.state.write().expect("state lock");
        for f in &mut guard.findings {
            f.removed = !Path::new(&f.path).exists();
        }
        guard.clone()
    }

    pub fn start_scan(&self, req: ScanRequest) -> Result<(), String> {
        {
            let guard = self.state.read().expect("state lock");
            if guard.status == ScanStatus::Running {
                return Err("이미 점검이 진행 중입니다. 중지 후 다시 시도하세요.".to_string());
            }
        }

        let roots = resolve_targets(req.preset, &req.custom_paths);
        if roots.is_empty() {
            let mut guard = self.state.write().expect("state lock");
            guard.status = ScanStatus::Error;
            guard.error_message = Some(
                if req.preset == ScanPreset::WslEnvironment {
                    "WSL 환경 경로를 찾지 못했습니다. WSL 배포판이 설치·실행되어 있는지 확인하거나 특정 경로를 직접 지정하세요."
                } else {
                    "점검할 유효한 폴더 또는 파일 경로를 찾지 못했습니다. 특정 경로를 입력하거나 다른 검사 범위를 선택하세요."
                }
                .to_string(),
            );
            return Ok(());
        }

        let keywords = Zeroizing::new(normalize_custom_keywords(&req.custom_keywords));
        let seq = self.run_seq.fetch_add(1, Ordering::SeqCst) + 1;
        self.cancel_flag.store(false, Ordering::SeqCst);

        {
            let mut guard = self.state.write().expect("state lock");
            *guard = ScanSnapshot {
                status: ScanStatus::Running,
                scanned_files: 0,
                skipped_files: 0,
                elapsed_ms: 0,
                current_path: String::new(),
                target_roots: roots.iter().map(|p| clean_display_path(p)).collect(),
                findings: Vec::new(),
                error_message: None,
                read_only_mode: true,
                offline_only: true,
            };
        }

        let rules = Arc::clone(&self.rules);
        let state = Arc::clone(&self.state);
        let cancel_flag = Arc::clone(&self.cancel_flag);
        let run_seq = Arc::clone(&self.run_seq);

        std::thread::spawn(move || {
            let snapshot = execute_scan(
                &roots,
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
                *guard = snapshot;
            }
        });

        Ok(())
    }

    pub fn run_blocking_scan(&self, req: ScanRequest) -> ScanSnapshot {
        let roots = resolve_targets(req.preset, &req.custom_paths);
        if roots.is_empty() {
            let mut snap = ScanSnapshot::idle();
            snap.status = ScanStatus::Error;
            snap.error_message = Some("유효한 점검 경로가 없습니다.".to_string());
            return snap;
        }
        let keywords = Zeroizing::new(normalize_custom_keywords(&req.custom_keywords));
        self.cancel_flag.store(false, Ordering::SeqCst);
        let snap = execute_scan(
            &roots,
            req.include_encrypted,
            &keywords,
            req.include_test_files,
            req.include_wide_memo,
            &self.rules,
            &self.cancel_flag,
            None,
            None,
        );
        if let Ok(mut guard) = self.state.write() {
            *guard = snap.clone();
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

struct ScanWalkBuilder<'a> {
    tx: mpsc::SyncSender<Vec<PathBuf>>,
    rules: &'a RuleEngine,
    include_encrypted: bool,
    include_test_files: bool,
    cancel_flag: &'a AtomicBool,
    scanned_files: &'a AtomicUsize,
    skipped_files: &'a AtomicUsize,
    current_path_holder: &'a Mutex<String>,
    live_state: Option<&'a Arc<RwLock<ScanSnapshot>>>,
    seq_guard: Option<(&'a Arc<AtomicU64>, u64)>,
    started: &'a Instant,
    findings_acc: &'a Mutex<Vec<Finding>>,
    publish_gate: &'a Mutex<(Instant, usize)>,
}

impl<'s> ParallelVisitorBuilder<'s> for ScanWalkBuilder<'s> {
    fn build(&mut self) -> Box<dyn ParallelVisitor + 's> {
        Box::new(ScanWalkVisitor {
            tx: self.tx.clone(),
            batch: Vec::with_capacity(32),
            fast_tick: 0,
            rules: self.rules,
            include_encrypted: self.include_encrypted,
            include_test_files: self.include_test_files,
            cancel_flag: self.cancel_flag,
            scanned_files: self.scanned_files,
            skipped_files: self.skipped_files,
            current_path_holder: self.current_path_holder,
            live_state: self.live_state,
            seq_guard: self.seq_guard,
            started: self.started,
            findings_acc: self.findings_acc,
            publish_gate: self.publish_gate,
        })
    }
}

struct ScanWalkVisitor<'a> {
    tx: mpsc::SyncSender<Vec<PathBuf>>,
    batch: Vec<PathBuf>,
    fast_tick: usize,
    rules: &'a RuleEngine,
    include_encrypted: bool,
    include_test_files: bool,
    cancel_flag: &'a AtomicBool,
    scanned_files: &'a AtomicUsize,
    skipped_files: &'a AtomicUsize,
    current_path_holder: &'a Mutex<String>,
    live_state: Option<&'a Arc<RwLock<ScanSnapshot>>>,
    seq_guard: Option<(&'a Arc<AtomicU64>, u64)>,
    started: &'a Instant,
    findings_acc: &'a Mutex<Vec<Finding>>,
    publish_gate: &'a Mutex<(Instant, usize)>,
}

impl ParallelVisitor for ScanWalkVisitor<'_> {
    fn visit(&mut self, entry: Result<ignore::DirEntry, ignore::Error>) -> WalkState {
        if self.cancel_flag.load(Ordering::Relaxed) {
            return WalkState::Quit;
        }
        let Ok(ent) = entry else {
            self.skipped_files.fetch_add(1, Ordering::Relaxed);
            return WalkState::Continue;
        };
        if ent.file_type().is_some_and(|ft| ft.is_file()) {
            let path = ent.path();
            if !self.include_test_files && is_test_source_file(path) {
                self.skipped_files.fetch_add(1, Ordering::Relaxed);
                return WalkState::Continue;
            }
            let ext = file_ext_lower(path);
            if should_skip_content_open(path, &ext, self.include_encrypted)
                && self.rules.scan_filename(path).is_none()
            {
                self.scanned_files.fetch_add(1, Ordering::Relaxed);
                self.fast_tick += 1;
                if self.fast_tick >= 128 {
                    self.fast_tick = 0;
                    if let Ok(mut cur) = self.current_path_holder.try_lock() {
                        *cur = clean_display_path(path);
                    }
                    maybe_publish_progress(
                        self.live_state,
                        self.seq_guard,
                        self.started,
                        self.scanned_files,
                        self.skipped_files,
                        self.current_path_holder,
                        self.findings_acc,
                        self.publish_gate,
                    );
                }
                return WalkState::Continue;
            }
            self.batch.push(ent.into_path());
            if self.batch.len() >= 32 {
                let send_batch = std::mem::replace(&mut self.batch, Vec::with_capacity(32));
                if self.tx.send(send_batch).is_err() {
                    return WalkState::Quit;
                }
            }
        }
        WalkState::Continue
    }
}

impl Drop for ScanWalkVisitor<'_> {
    fn drop(&mut self) {
        if !self.batch.is_empty() && !self.cancel_flag.load(Ordering::Relaxed) {
            let leftover = std::mem::take(&mut self.batch);
            let _ = self.tx.send(leftover);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_scan(
    roots: &[PathBuf],
    include_encrypted: bool,
    custom_keywords: &[String],
    include_test_files: bool,
    include_wide_memo: bool,
    rules: &RuleEngine,
    cancel_flag: &AtomicBool,
    live_state: Option<&Arc<RwLock<ScanSnapshot>>>,
    seq_guard: Option<(&Arc<AtomicU64>, u64)>,
) -> ScanSnapshot {
    let started = Instant::now();
    let scanned_files = AtomicUsize::new(0);
    let skipped_files = AtomicUsize::new(0);
    let next_id = AtomicUsize::new(1);
    let findings_acc: Mutex<Vec<Finding>> = Mutex::new(Vec::new());
    let current_path_holder: Mutex<String> = Mutex::new(String::new());
    let publish_gate: Mutex<(Instant, usize)> = Mutex::new((started, 0));

    if !roots.is_empty() && !cancel_flag.load(Ordering::Relaxed) {
        let walk_threads = std::thread::available_parallelism().map_or(4, |n| n.get().clamp(2, 6));
        let mut builder = WalkBuilder::new(&roots[0]);
        for root in &roots[1..] {
            builder.add(root);
        }
        builder
            .hidden(false)
            .git_ignore(false)
            .git_global(false)
            .git_exclude(false)
            .ignore(false)
            .parents(false)
            .follow_links(false)
            .threads(walk_threads)
            .filter_entry(|entry| {
                if entry.depth() > 0 && entry.file_type().is_some_and(|ft| ft.is_dir()) {
                    return !should_skip_dir(entry.path());
                }
                true
            });

        std::thread::scope(|s| {
            let (tx, rx) = mpsc::sync_channel::<Vec<PathBuf>>(64);
            let scanned_ref = &scanned_files;
            let skipped_ref = &skipped_files;
            let next_id_ref = &next_id;
            let findings_ref = &findings_acc;
            let path_ref = &current_path_holder;
            let gate_ref = &publish_gate;
            let started_ref = &started;

            s.spawn(move || {
                rx.into_iter().par_bridge().for_each(|batch| {
                    if cancel_flag.load(Ordering::Relaxed) {
                        return;
                    }
                    process_batch(
                        &batch,
                        rules,
                        include_encrypted,
                        custom_keywords,
                        include_test_files,
                        include_wide_memo,
                        cancel_flag,
                        scanned_ref,
                        skipped_ref,
                        next_id_ref,
                        findings_ref,
                        path_ref,
                    );
                    maybe_publish_progress(
                        live_state,
                        seq_guard,
                        started_ref,
                        scanned_ref,
                        skipped_ref,
                        path_ref,
                        findings_ref,
                        gate_ref,
                    );
                });
            });

            let mut visit_builder = ScanWalkBuilder {
                tx,
                rules,
                include_encrypted,
                include_test_files,
                cancel_flag,
                scanned_files: &scanned_files,
                skipped_files: &skipped_files,
                current_path_holder: &current_path_holder,
                live_state,
                seq_guard,
                started: &started,
                findings_acc: &findings_acc,
                publish_gate: &publish_gate,
            };
            builder.build_parallel().visit(&mut visit_builder);
        });
    }

    let mut final_findings = findings_acc.into_inner().unwrap_or_default();
    sort_findings(&mut final_findings);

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
        target_roots: roots.iter().map(|p| clean_display_path(p)).collect(),
        findings: final_findings,
        error_message: None,
        read_only_mode: true,
        offline_only: true,
    }
}

#[allow(clippy::too_many_arguments)]
fn process_batch(
    batch: &[PathBuf],
    rules: &RuleEngine,
    include_encrypted: bool,
    custom_keywords: &[String],
    include_test_files: bool,
    include_wide_memo: bool,
    cancel_flag: &AtomicBool,
    scanned_files: &AtomicUsize,
    skipped_files: &AtomicUsize,
    next_id: &AtomicUsize,
    findings_acc: &Mutex<Vec<Finding>>,
    current_path_holder: &Mutex<String>,
) {
    if let Some(last) = batch.last()
        && let Ok(mut cur) = current_path_holder.try_lock()
    {
        *cur = clean_display_path(last);
    }

    let batch_findings: Vec<Finding> = batch
        .par_iter()
        .flat_map(|path| {
            if cancel_flag.load(Ordering::Relaxed) {
                return Vec::new();
            }
            let Ok(meta) = std::fs::symlink_metadata(path) else {
                skipped_files.fetch_add(1, Ordering::Relaxed);
                return Vec::new();
            };
            if !meta.is_file() {
                return Vec::new();
            }
            scanned_files.fetch_add(1, Ordering::Relaxed);

            let modified_epoch = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs());

            let raw_hits = extract_and_scan_file(
                path,
                &meta,
                modified_epoch,
                rules,
                include_encrypted,
                custom_keywords,
                include_test_files,
                include_wide_memo,
            );
            if raw_hits.is_empty() {
                return Vec::new();
            }

            let path_str = clean_display_path(path);
            let file_name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| path_str.clone());
            let size_bytes = meta.len();

            raw_hits
                .into_iter()
                .map(|raw| {
                    let id_num = next_id.fetch_add(1, Ordering::Relaxed);
                    Finding {
                        id: format!("f-{id_num}"),
                        path: path_str.clone(),
                        file_name: file_name.clone(),
                        size_bytes,
                        modified_epoch,
                        severity: raw.severity,
                        category: raw.category,
                        rule_id: raw.rule_id.to_string(),
                        rule_name: raw.rule_name.to_string(),
                        location: raw.location,
                        masked_match: raw.masked_match,
                        remediation_hint: raw.remediation_hint,
                        removed: false,
                    }
                })
                .collect::<Vec<_>>()
        })
        .collect();

    if !batch_findings.is_empty()
        && let Ok(mut acc) = findings_acc.lock()
    {
        acc.extend(batch_findings);
    }
}

#[allow(clippy::too_many_arguments)]
fn maybe_publish_progress(
    live_state: Option<&Arc<RwLock<ScanSnapshot>>>,
    seq_guard: Option<(&Arc<AtomicU64>, u64)>,
    started: &Instant,
    scanned_files: &AtomicUsize,
    skipped_files: &AtomicUsize,
    current_path_holder: &Mutex<String>,
    findings_acc: &Mutex<Vec<Finding>>,
    publish_gate: &Mutex<(Instant, usize)>,
) {
    let Some(state) = live_state else {
        return;
    };
    if let Some((seq_atomic, my_seq)) = seq_guard
        && seq_atomic.load(Ordering::SeqCst) != my_seq
    {
        return;
    }
    let Ok(mut gate) = publish_gate.try_lock() else {
        return;
    };
    if gate.0.elapsed() < Duration::from_millis(120) {
        return;
    }
    gate.0 = Instant::now();

    let Ok(mut guard) = state.write() else {
        return;
    };
    guard.scanned_files = scanned_files.load(Ordering::Relaxed);
    guard.skipped_files = skipped_files.load(Ordering::Relaxed);
    guard.elapsed_ms = started.elapsed().as_millis() as u64;
    if let Ok(cur) = current_path_holder.try_lock() {
        guard.current_path = cur.clone();
    }
    if let Ok(acc) = findings_acc.lock()
        && acc.len() != gate.1
    {
        gate.1 = acc.len();
        let mut partial = acc.clone();
        sort_findings(&mut partial);
        guard.findings = partial;
    }
}

fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by_cached_key(|f| {
        let is_info = f.severity == Severity::Info;
        let tier = if is_info {
            0u8
        } else {
            document_priority_tier(Path::new(&f.path), f.category)
        };
        let sev = if is_info { 0u8 } else { f.severity.rank() };
        (
            is_info,
            std::cmp::Reverse(tier),
            std::cmp::Reverse(sev),
            std::cmp::Reverse(f.modified_epoch),
            f.path.clone(),
            f.id.clone(),
        )
    });
}

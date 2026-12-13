use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Instant, UNIX_EPOCH};

use ignore::WalkBuilder;
use rayon::prelude::*;
use zeroize::Zeroizing;

use crate::extractors::extract_and_scan_file;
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

#[allow(clippy::too_many_arguments)]
fn execute_scan(
    roots: &[PathBuf],
    include_encrypted: bool,
    custom_keywords: &[String],
    include_test_files: bool,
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

    let mut batch: Vec<PathBuf> = Vec::with_capacity(256);

    for root in roots {
        if cancel_flag.load(Ordering::Relaxed) {
            break;
        }
        let walker = WalkBuilder::new(root)
            .hidden(false)
            .git_ignore(false)
            .git_global(false)
            .git_exclude(false)
            .ignore(false)
            .parents(false)
            .follow_links(false)
            .filter_entry(|entry| {
                if entry.depth() > 0 && entry.file_type().is_some_and(|ft| ft.is_dir()) {
                    return !should_skip_dir(entry.path());
                }
                true
            })
            .build();

        for dent in walker {
            if cancel_flag.load(Ordering::Relaxed) {
                break;
            }
            let Ok(entry) = dent else {
                skipped_files.fetch_add(1, Ordering::Relaxed);
                continue;
            };
            if entry.file_type().is_some_and(|ft| ft.is_file()) {
                batch.push(entry.into_path());
                if batch.len() >= 256 {
                    process_batch(
                        &batch,
                        rules,
                        include_encrypted,
                        custom_keywords,
                        include_test_files,
                        cancel_flag,
                        &scanned_files,
                        &skipped_files,
                        &next_id,
                        &findings_acc,
                        &current_path_holder,
                    );
                    batch.clear();
                    publish_progress(
                        live_state,
                        seq_guard,
                        &started,
                        &scanned_files,
                        &skipped_files,
                        &current_path_holder,
                        &findings_acc,
                    );
                }
            }
        }
    }

    if !batch.is_empty() && !cancel_flag.load(Ordering::Relaxed) {
        process_batch(
            &batch,
            rules,
            include_encrypted,
            custom_keywords,
            include_test_files,
            cancel_flag,
            &scanned_files,
            &skipped_files,
            &next_id,
            &findings_acc,
            &current_path_holder,
        );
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
    cancel_flag: &AtomicBool,
    scanned_files: &AtomicUsize,
    skipped_files: &AtomicUsize,
    next_id: &AtomicUsize,
    findings_acc: &Mutex<Vec<Finding>>,
    current_path_holder: &Mutex<String>,
) {
    if let Some(last) = batch.last()
        && let Ok(mut cur) = current_path_holder.lock()
    {
        *cur = clean_display_path(last);
    }

    let batch_findings: Vec<Finding> = batch
        .par_iter()
        .flat_map(|path| {
            if cancel_flag.load(Ordering::Relaxed) {
                return Vec::new();
            }
            if !include_test_files && is_test_source_file(path) {
                skipped_files.fetch_add(1, Ordering::Relaxed);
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

fn publish_progress(
    live_state: Option<&Arc<RwLock<ScanSnapshot>>>,
    seq_guard: Option<(&Arc<AtomicU64>, u64)>,
    started: &Instant,
    scanned_files: &AtomicUsize,
    skipped_files: &AtomicUsize,
    current_path_holder: &Mutex<String>,
    findings_acc: &Mutex<Vec<Finding>>,
) {
    let Some(state) = live_state else {
        return;
    };
    if let Some((seq_atomic, my_seq)) = seq_guard
        && seq_atomic.load(Ordering::SeqCst) != my_seq
    {
        return;
    }
    let Ok(mut guard) = state.write() else {
        return;
    };
    guard.scanned_files = scanned_files.load(Ordering::Relaxed);
    guard.skipped_files = skipped_files.load(Ordering::Relaxed);
    guard.elapsed_ms = started.elapsed().as_millis() as u64;
    if let Ok(cur) = current_path_holder.lock() {
        guard.current_path = cur.clone();
    }
    if let Ok(acc) = findings_acc.lock() {
        let mut partial = acc.clone();
        sort_findings(&mut partial);
        guard.findings = partial;
    }
}

fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        let a_info = a.severity == Severity::Info;
        let b_info = b.severity == Severity::Info;
        a_info
            .cmp(&b_info)
            .then_with(|| {
                if a_info && b_info {
                    b.modified_epoch.cmp(&a.modified_epoch)
                } else {
                    document_priority_tier(Path::new(&b.path), b.category)
                        .cmp(&document_priority_tier(Path::new(&a.path), a.category))
                        .then_with(|| b.severity.rank().cmp(&a.severity.rank()))
                        .then_with(|| b.modified_epoch.cmp(&a.modified_epoch))
                }
            })
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.id.cmp(&b.id))
    });
}

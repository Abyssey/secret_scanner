use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::UNIX_EPOCH;

use crate::extractors::{
    FileScanOptions, ScanFileOutcome, companion_sqlite_path, is_target_note_sqlite,
    scan_discovered_file,
};
use crate::fast_walk::FastFileMeta;
use crate::model::{Finding, ScanSnapshot, ScanStatus};
use crate::rules::RuleEngine;

use super::{LastScanOptions, ScannerEngine, release_worker_tls, trim_process_heap};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct SingleStamp {
    size_bytes: u64,
    modified_nanos: Option<u128>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct FileStamp {
    primary: SingleStamp,
    companion: Option<SingleStamp>,
}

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

struct RecheckBatch {
    outcomes: HashMap<String, PathRecheck>,
    any_rescanned: bool,
    any_effective_change: bool,
}

impl ScannerEngine {
    pub fn recheck_removed(&self) -> ScanSnapshot {
        (*self.recheck_removed_arc()).clone()
    }

    pub fn recheck_removed_arc(&self) -> Arc<ScanSnapshot> {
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

        let (unique_paths, was_all_removed) = collect_unique_finding_paths(&current.findings);
        let mut batch = evaluate_recheck_paths(
            &self.rules,
            unique_paths,
            &was_all_removed,
            opts.as_ref(),
            &cached_stamps,
        );

        if batch.any_rescanned {
            release_worker_tls();
            trim_process_heap();
        }
        if !batch.any_effective_change {
            return current;
        }

        let mut guard = self.state.write().expect("state lock");
        // Guard against TOCTOU if a new scan replaced the snapshot while we statted/rescanned paths.
        if self.run_seq.load(Ordering::SeqCst) != seq_before || !Arc::ptr_eq(&guard, &current) {
            return Arc::clone(&guard);
        }

        let mut updated = (**guard).clone();
        apply_recheck_outcomes(&mut updated.findings, &mut batch.outcomes);
        recompute_active_reuse_counts(&mut updated.findings);
        update_cached_file_stamps(&self.file_stamps, batch.outcomes);

        let arc_snap = Arc::new(updated);
        *guard = Arc::clone(&arc_snap);
        arc_snap
    }
}

fn collect_unique_finding_paths(findings: &[Finding]) -> (Vec<String>, HashMap<&str, bool>) {
    let mut unique_paths: Vec<String> = Vec::new();
    let mut seen_paths: HashSet<&str> = HashSet::new();
    let mut was_all_removed: HashMap<&str, bool> = HashMap::new();
    for f in findings {
        let entry = was_all_removed.entry(f.path.as_str()).or_insert(true);
        *entry = *entry && f.removed;
        if seen_paths.insert(f.path.as_str()) {
            unique_paths.push(f.path.clone());
        }
    }
    (unique_paths, was_all_removed)
}

fn evaluate_recheck_paths(
    rules: &RuleEngine,
    unique_paths: Vec<String>,
    was_all_removed: &HashMap<&str, bool>,
    opts: Option<&LastScanOptions>,
    cached_stamps: &HashMap<PathBuf, FileStamp>,
) -> RecheckBatch {
    let mut outcomes: HashMap<String, PathRecheck> = HashMap::with_capacity(unique_paths.len());
    let mut any_rescanned = false;
    let mut any_effective_change = false;
    let mut recheck_rules: Option<RuleEngine> = None;

    for path_str in unique_paths {
        let p = Path::new(&path_str);
        if !p.exists() {
            if !was_all_removed
                .get(path_str.as_str())
                .copied()
                .unwrap_or(false)
            {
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

        if let (Some(st), Some(meta), Some(o)) = (new_stamp, fast_meta_for_recheck(p), opts) {
            any_rescanned = true;
            any_effective_change = true;
            let rules_ref = recheck_rules.get_or_insert_with(|| rules.fresh_scan_instance());
            let outcome = rescan_modified_file(p, st, meta, rules_ref, o);
            outcomes.insert(path_str, outcome);
        } else {
            outcomes.insert(path_str, PathRecheck::Unchanged);
        }
    }

    RecheckBatch {
        outcomes,
        any_rescanned,
        any_effective_change,
    }
}

fn rescan_modified_file(
    path: &Path,
    new_stamp: FileStamp,
    meta: FastFileMeta,
    rules_ref: &RuleEngine,
    opts: &LastScanOptions,
) -> PathRecheck {
    let mut present_counts: HashMap<(String, String), usize> = HashMap::new();
    let scan_opts = FileScanOptions {
        include_encrypted: opts.include_encrypted,
        include_pii: opts.include_pii,
        custom_keywords: &opts.custom_keywords,
        include_test_files: opts.include_test_files,
        include_wide_memo: opts.include_wide_memo,
    };
    if let ScanFileOutcome::Hits(raw_hits) = scan_discovered_file(path, meta, rules_ref, &scan_opts)
    {
        for hit in raw_hits {
            *present_counts
                .entry((hit.rule_id.clone(), hit.masked_match.clone()))
                .or_insert(0) += 1;
        }
    }
    PathRecheck::Rescanned {
        present_counts,
        new_stamp,
        size_bytes: meta.size_bytes,
        modified_epoch: meta.modified_epoch,
    }
}

fn apply_recheck_outcomes(findings: &mut [Finding], outcomes: &mut HashMap<String, PathRecheck>) {
    for f in findings {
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
}

fn recompute_active_reuse_counts(findings: &mut [Finding]) {
    let mut active_group_paths: HashMap<String, HashSet<String>> = HashMap::new();
    for f in findings.iter() {
        if !f.removed
            && let Some(ref rg) = f.reuse_group
        {
            active_group_paths
                .entry(rg.clone())
                .or_default()
                .insert(f.path.clone());
        }
    }
    for f in findings {
        if let Some(ref rg) = f.reuse_group {
            f.reuse_file_count = active_group_paths.get(rg).map_or(0, HashSet::len);
        }
    }
}

fn update_cached_file_stamps(
    file_stamps: &Mutex<HashMap<PathBuf, FileStamp>>,
    outcomes: HashMap<String, PathRecheck>,
) {
    if let Ok(mut stamp_guard) = file_stamps.lock() {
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

pub(super) fn read_file_stamp(path: &Path) -> Option<FileStamp> {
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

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

use super::{
    CachedSnapshot, LastScanOptions, ScannerEngine, release_worker_tls, trim_process_heap,
};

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
        Arc::clone(self.recheck_removed_cached().snapshot())
    }

    pub fn recheck_removed_cached(&self) -> Arc<CachedSnapshot> {
        let seq_before = self.run_seq.load(Ordering::SeqCst);
        let current_cached = self.snapshot_cached();
        let current = current_cached.snapshot();
        if current.status == ScanStatus::Running || current.findings.is_empty() {
            return current_cached;
        }

        let opts = self.last_options.lock().ok().and_then(|g| g.clone());
        let cached_stamps = self
            .file_stamps
            .lock()
            .ok()
            .map(|g| Arc::clone(&*g))
            .unwrap_or_else(|| Arc::new(HashMap::new()));

        let unique_paths = collect_unique_finding_paths(&current.findings);
        let mut batch = evaluate_recheck_paths(
            &self.rules,
            &unique_paths,
            opts.as_ref(),
            &cached_stamps,
        );

        if batch.any_rescanned {
            release_worker_tls();
        }
        if !batch.any_effective_change {
            return current_cached;
        }

        let updated_next = {
            let mut guard = self.state.write().expect("state lock");
            if self.run_seq.load(Ordering::SeqCst) != seq_before
                || !Arc::ptr_eq(&guard, &current_cached)
            {
                return Arc::clone(&guard);
            }

            let mut updated = (**current).clone();
            apply_recheck_outcomes(&mut updated.findings, &mut batch.outcomes);
            recompute_active_reuse_counts(&mut updated.findings);
            update_cached_file_stamps(&self.file_stamps, batch.outcomes);

            let next_cached = CachedSnapshot::new(updated);
            let prev = std::mem::replace(&mut *guard, Arc::clone(&next_cached));
            (next_cached, prev)
        };
        drop(current_cached);
        drop(updated_next.1);
        trim_process_heap();
        updated_next.0
    }
}

fn collect_unique_finding_paths(findings: &[Finding]) -> Vec<(&str, bool)> {
    let mut unique_paths: Vec<(&str, bool)> = Vec::new();
    let mut path_slot: HashMap<&str, usize> = HashMap::new();
    for f in findings {
        if let Some(&slot) = path_slot.get(f.path.as_str()) {
            unique_paths[slot].1 = unique_paths[slot].1 && f.removed;
        } else {
            let slot = unique_paths.len();
            path_slot.insert(f.path.as_str(), slot);
            unique_paths.push((f.path.as_str(), f.removed));
        }
    }
    unique_paths
}

fn probe_single_recheck_path(
    rules: &RuleEngine,
    recheck_rules: &mut Option<RuleEngine>,
    path_str: &str,
    was_all_removed: bool,
    opts: Option<&LastScanOptions>,
    cached_stamps: &HashMap<PathBuf, FileStamp>,
) -> Option<(String, PathRecheck, bool, bool)> {
    let p = Path::new(path_str);
    let Ok(meta) = std::fs::metadata(p) else {
        if is_target_note_sqlite(p)
            && let Some(comp) = companion_sqlite_path(p)
            && let Ok(comp_meta) = std::fs::metadata(&comp)
        {
            let comp_stamp = single_stamp_from_meta(&comp_meta);
            let new_stamp = FileStamp {
                primary: SingleStamp {
                    size_bytes: 0,
                    modified_nanos: None,
                },
                companion: Some(comp_stamp),
            };
            if cached_stamps.get(p) == Some(&new_stamp) {
                return None;
            }
            let o = opts?;
            let rules_ref = recheck_rules.get_or_insert_with(|| rules.fresh_scan_instance());
            let mut present_counts: HashMap<(String, String), usize> = HashMap::new();
            collect_path_hit_counts(&comp, fast_meta_from_fs(&comp_meta), rules_ref, o, &mut present_counts);
            let eff = was_all_removed != present_counts.is_empty() || !present_counts.is_empty();
            return Some((
                path_str.to_string(),
                PathRecheck::Rescanned {
                    present_counts,
                    new_stamp,
                    size_bytes: 0,
                    modified_epoch: comp_meta
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                        .map(|d| d.as_secs()),
                },
                true,
                eff || !was_all_removed,
            ));
        }
        return Some((path_str.to_string(), PathRecheck::Deleted, false, !was_all_removed));
    };

    let modified_dur = meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok());
    let modified_epoch = modified_dur.map(|d| d.as_secs());
    let modified_nanos = modified_dur.map(|d| d.as_nanos());
    let primary = SingleStamp {
        size_bytes: meta.len(),
        modified_nanos,
    };
    let companion = is_target_note_sqlite(p)
        .then(|| companion_sqlite_path(p).and_then(|cp| read_single_stamp(&cp)))
        .flatten();
    let new_stamp = FileStamp { primary, companion };

    if cached_stamps.get(p) == Some(&new_stamp) {
        return None;
    }

    let o = opts?;
    let fast_meta = FastFileMeta {
        size_bytes: meta.len(),
        modified_epoch,
        modified_nanos,
        is_cloud_placeholder: false,
    };
    let rules_ref = recheck_rules.get_or_insert_with(|| rules.fresh_scan_instance());
    let outcome = rescan_modified_file(p, new_stamp, fast_meta, rules_ref, o);
    Some((path_str.to_string(), outcome, true, true))
}

fn evaluate_recheck_paths(
    rules: &RuleEngine,
    unique_paths: &[(&str, bool)],
    opts: Option<&LastScanOptions>,
    cached_stamps: &HashMap<PathBuf, FileStamp>,
) -> RecheckBatch {
    let mut outcomes: HashMap<String, PathRecheck> = HashMap::new();
    let mut any_rescanned = false;
    let mut any_effective_change = false;

    if unique_paths.len() < 32 {
        let mut recheck_rules: Option<RuleEngine> = None;
        for &(path_str, was_all_removed) in unique_paths {
            if let Some((k, outcome, rescanned, eff)) = probe_single_recheck_path(
                rules,
                &mut recheck_rules,
                path_str,
                was_all_removed,
                opts,
                cached_stamps,
            ) {
                any_rescanned |= rescanned;
                any_effective_change |= eff;
                outcomes.insert(k, outcome);
            }
        }
        return RecheckBatch {
            outcomes,
            any_rescanned,
            any_effective_change,
        };
    }

    let workers = std::thread::available_parallelism()
        .map_or(4, |n| n.get().clamp(2, 8))
        .min(unique_paths.len());
    let chunk_size = unique_paths.len().div_ceil(workers);
    let results: Mutex<Vec<(String, PathRecheck, bool, bool)>> = Mutex::new(Vec::new());

    std::thread::scope(|s| {
        for chunk in unique_paths.chunks(chunk_size) {
            let results_ref = &results;
            s.spawn(move || {
                let mut recheck_rules: Option<RuleEngine> = None;
                let mut local = Vec::new();
                for &(path_str, was_all_removed) in chunk {
                    if let Some(hit) = probe_single_recheck_path(
                        rules,
                        &mut recheck_rules,
                        path_str,
                        was_all_removed,
                        opts,
                        cached_stamps,
                    ) {
                        local.push(hit);
                    }
                }
                if recheck_rules.is_some() {
                    release_worker_tls();
                }
                if !local.is_empty()
                    && let Ok(mut guard) = results_ref.lock()
                {
                    guard.extend(local);
                }
            });
        }
    });

    if let Ok(items) = results.into_inner() {
        for (k, outcome, rescanned, eff) in items {
            any_rescanned |= rescanned;
            any_effective_change |= eff;
            outcomes.insert(k, outcome);
        }
    }

    RecheckBatch {
        outcomes,
        any_rescanned,
        any_effective_change,
    }
}

fn single_stamp_from_meta(meta: &std::fs::Metadata) -> SingleStamp {
    let modified_nanos = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos());
    SingleStamp {
        size_bytes: meta.len(),
        modified_nanos,
    }
}

fn fast_meta_from_fs(meta: &std::fs::Metadata) -> FastFileMeta {
    let modified_dur = meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok());
    FastFileMeta {
        size_bytes: meta.len(),
        modified_epoch: modified_dur.map(|d| d.as_secs()),
        modified_nanos: modified_dur.map(|d| d.as_nanos()),
        is_cloud_placeholder: false,
    }
}

fn collect_path_hit_counts(
    path: &Path,
    meta: FastFileMeta,
    rules_ref: &RuleEngine,
    opts: &LastScanOptions,
    present_counts: &mut HashMap<(String, String), usize>,
) {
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
}

fn rescan_modified_file(
    path: &Path,
    new_stamp: FileStamp,
    meta: FastFileMeta,
    rules_ref: &RuleEngine,
    opts: &LastScanOptions,
) -> PathRecheck {
    let mut present_counts: HashMap<(String, String), usize> = HashMap::new();
    collect_path_hit_counts(path, meta, rules_ref, opts, &mut present_counts);
    if is_target_note_sqlite(path)
        && let Some(comp) = companion_sqlite_path(path)
        && let Ok(comp_meta) = std::fs::metadata(&comp)
        && comp_meta.len() > 0
    {
        collect_path_hit_counts(
            &comp,
            fast_meta_from_fs(&comp_meta),
            rules_ref,
            opts,
            &mut present_counts,
        );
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
            None => {}
        }
    }
}

fn recompute_active_reuse_counts(findings: &mut [Finding]) {
    let mut counts: HashMap<String, usize> = HashMap::new();
    {
        let mut active_group_paths: HashMap<&str, HashSet<&str>> = HashMap::new();
        for f in findings.iter() {
            if !f.removed
                && let Some(ref rg) = f.reuse_group
            {
                active_group_paths
                    .entry(rg.as_str())
                    .or_default()
                    .insert(f.path.as_str());
            }
        }
        for (rg, set) in active_group_paths {
            counts.insert(rg.to_string(), set.len());
        }
    }
    for f in findings {
        if let Some(ref rg) = f.reuse_group {
            f.reuse_file_count = counts.get(rg).copied().unwrap_or(0);
        }
    }
}

fn update_cached_file_stamps(
    file_stamps: &Mutex<Arc<HashMap<PathBuf, FileStamp>>>,
    outcomes: HashMap<String, PathRecheck>,
) {
    if outcomes.is_empty() {
        return;
    }
    if let Ok(mut stamp_guard) = file_stamps.lock() {
        let next_map = Arc::make_mut(&mut *stamp_guard);
        for (path_str, outcome) in outcomes {
            let p = PathBuf::from(path_str);
            match outcome {
                PathRecheck::Deleted => {
                    next_map.remove(&p);
                }
                PathRecheck::Rescanned { new_stamp, .. } => {
                    next_map.insert(p, new_stamp);
                }
            }
        }
        if next_map.is_empty()
            || next_map.capacity() > next_map.len().saturating_mul(4).max(32)
        {
            next_map.shrink_to_fit();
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

pub(super) fn stamp_from_meta(path: &Path, meta: FastFileMeta) -> Option<FileStamp> {
    if meta.modified_nanos.is_none() && meta.size_bytes == 0 {
        return read_file_stamp(path);
    }
    let primary = SingleStamp {
        size_bytes: meta.size_bytes,
        modified_nanos: meta.modified_nanos,
    };
    let companion = is_target_note_sqlite(path)
        .then(|| companion_sqlite_path(path).and_then(|cp| read_single_stamp(&cp)))
        .flatten();
    Some(FileStamp { primary, companion })
}

pub(super) fn read_file_stamp(path: &Path) -> Option<FileStamp> {
    let primary = read_single_stamp(path)?;
    let companion = is_target_note_sqlite(path)
        .then(|| companion_sqlite_path(path).and_then(|cp| read_single_stamp(&cp)))
        .flatten();
    Some(FileStamp { primary, companion })
}

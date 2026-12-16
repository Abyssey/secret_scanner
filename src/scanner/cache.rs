use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use flate2::Compression;
use flate2::write::GzEncoder;

use crate::model::{Finding, ScanSnapshot, Severity};
use crate::triage::finding_priority_tier;

const MAX_DENSE_ID_SLOTS: usize = 65_536;

enum IdLookupIndex {
    Dense {
        slots: Box<[u32]>,
        overflow: Box<[(String, u32)]>,
    },
    Sorted {
        entries: Box<[(u64, u32)]>,
        overflow: Box<[(String, u32)]>,
    },
}

impl IdLookupIndex {
    fn build(snapshot: &ScanSnapshot) -> Self {
        let mut numeric: Vec<(u64, u32)> = Vec::with_capacity(snapshot.findings.len());
        let mut overflow: Vec<(String, u32)> = Vec::new();
        let mut max_num = 0u64;
        let mut can_dense = !snapshot.findings.is_empty();

        for (idx, f) in snapshot.findings.iter().enumerate() {
            let idx_u32 = idx as u32;
            if let Some(num) = f.id.strip_prefix("f-").and_then(|s| s.parse::<u64>().ok()) {
                numeric.push((num, idx_u32));
                if num > max_num {
                    max_num = num;
                }
                if num as usize > MAX_DENSE_ID_SLOTS {
                    can_dense = false;
                }
            } else {
                overflow.push((f.id.clone(), idx_u32));
            }
        }

        if can_dense {
            let mut slots = vec![u32::MAX; (max_num as usize) + 1];
            for (num, idx_u32) in numeric {
                slots[num as usize] = idx_u32;
            }
            Self::Dense {
                slots: slots.into_boxed_slice(),
                overflow: overflow.into_boxed_slice(),
            }
        } else {
            numeric.sort_unstable_by_key(|&(id, _)| id);
            Self::Sorted {
                entries: numeric.into_boxed_slice(),
                overflow: overflow.into_boxed_slice(),
            }
        }
    }

    fn find_index(&self, finding_id: &str) -> Option<usize> {
        match self {
            Self::Dense { slots, overflow } => {
                if let Some(num) = finding_id
                    .strip_prefix("f-")
                    .and_then(|s| s.parse::<usize>().ok())
                {
                    if let Some(&slot) = slots.get(num)
                        && slot != u32::MAX
                    {
                        return Some(slot as usize);
                    }
                    return None;
                }
                overflow
                    .iter()
                    .find(|(id, _)| id == finding_id)
                    .map(|&(_, idx)| idx as usize)
            }
            Self::Sorted { entries, overflow } => {
                if let Some(num) = finding_id
                    .strip_prefix("f-")
                    .and_then(|s| s.parse::<u64>().ok())
                {
                    return entries
                        .binary_search_by_key(&num, |&(id, _)| id)
                        .ok()
                        .map(|pos| entries[pos].1 as usize);
                }
                overflow
                    .iter()
                    .find(|(id, _)| id == finding_id)
                    .map(|&(_, idx)| idx as usize)
            }
        }
    }
}

pub struct CachedSnapshot {
    snapshot: Arc<ScanSnapshot>,
    json_bytes: OnceLock<Arc<[u8]>>,
    json_gzip_bytes: OnceLock<Arc<[u8]>>,
    id_index: OnceLock<IdLookupIndex>,
}

impl CachedSnapshot {
    pub fn new(snapshot: ScanSnapshot) -> Arc<Self> {
        Arc::new(Self {
            snapshot: Arc::new(snapshot),
            json_bytes: OnceLock::new(),
            json_gzip_bytes: OnceLock::new(),
            id_index: OnceLock::new(),
        })
    }

    pub fn idle() -> Arc<Self> {
        Self::new(ScanSnapshot::idle())
    }

    pub fn snapshot(&self) -> &Arc<ScanSnapshot> {
        &self.snapshot
    }

    pub fn json_bytes(&self) -> Arc<[u8]> {
        Arc::clone(self.json_bytes.get_or_init(|| {
            Arc::from(serde_json::to_vec(&*self.snapshot).unwrap_or_else(|_| b"{}".to_vec()))
        }))
    }

    pub fn json_gzip_bytes(&self) -> Arc<[u8]> {
        Arc::clone(self.json_gzip_bytes.get_or_init(|| {
            let raw = self.json_bytes();
            let mut enc =
                GzEncoder::new(Vec::with_capacity(raw.len() / 4 + 64), Compression::fast());
            if enc.write_all(&raw).is_ok()
                && let Ok(gz) = enc.finish()
            {
                return Arc::from(gz);
            }
            Arc::from(Vec::new())
        }))
    }

    pub fn lookup_path(&self, finding_id: &str) -> Option<PathBuf> {
        let index = self
            .id_index
            .get_or_init(|| IdLookupIndex::build(&self.snapshot));
        let idx = index.find_index(finding_id)?;
        self.snapshot
            .findings
            .get(idx)
            .map(|f| PathBuf::from(&f.path))
    }
}

pub(super) fn sort_finding_pairs(pairs: &mut [(Finding, Option<u64>)]) {
    if pairs.len() <= 1 {
        return;
    }
    #[derive(Clone, Copy)]
    struct SortKey {
        idx: usize,
        is_info: bool,
        rev_sev: u8,
        rev_tier: u8,
        modified_epoch: Option<u64>,
    }

    let mut keys: Vec<SortKey> = pairs
        .iter()
        .enumerate()
        .map(|(idx, (f, _))| {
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
            SortKey {
                idx,
                is_info,
                rev_sev: u8::MAX - sev,
                rev_tier: u8::MAX - tier,
                modified_epoch: f.modified_epoch,
            }
        })
        .collect();

    keys.sort_by(|a, b| {
        a.is_info
            .cmp(&b.is_info)
            .then_with(|| a.rev_sev.cmp(&b.rev_sev))
            .then_with(|| a.rev_tier.cmp(&b.rev_tier))
            .then_with(|| b.modified_epoch.cmp(&a.modified_epoch))
            .then_with(|| pairs[a.idx].0.path.cmp(&pairs[b.idx].0.path))
            .then_with(|| pairs[a.idx].0.id.cmp(&pairs[b.idx].0.id))
    });

    let mut perm: Vec<usize> = keys.into_iter().map(|k| k.idx).collect();
    for i in 0..perm.len() {
        let mut cur = i;
        while perm[cur] != i {
            let next = perm[cur];
            pairs.swap(cur, next);
            perm[cur] = cur;
            cur = next;
        }
        perm[cur] = cur;
    }
}

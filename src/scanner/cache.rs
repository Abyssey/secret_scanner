use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use flate2::Compression;
use flate2::write::GzEncoder;
use zeroize::Zeroize as _;

use crate::model::{Finding, ScanSnapshot, Severity};
use crate::triage::finding_priority_tier;

struct ZeroizedBytes(Vec<u8>);

impl Drop for ZeroizedBytes {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

pub struct CachedSnapshot {
    snapshot: Arc<ScanSnapshot>,
    json_bytes: OnceLock<ZeroizedBytes>,
    json_gzip_bytes: OnceLock<ZeroizedBytes>,
}

impl CachedSnapshot {
    pub fn new(snapshot: ScanSnapshot) -> Arc<Self> {
        Arc::new(Self {
            snapshot: Arc::new(snapshot),
            json_bytes: OnceLock::new(),
            json_gzip_bytes: OnceLock::new(),
        })
    }

    pub fn idle() -> Arc<Self> {
        Self::new(ScanSnapshot::idle())
    }

    pub fn snapshot(&self) -> &Arc<ScanSnapshot> {
        &self.snapshot
    }

    pub fn has_cached_plain_json(&self) -> bool {
        self.json_bytes.get().is_some()
    }

    pub fn json_bytes(&self) -> &[u8] {
        self.json_bytes
            .get_or_init(|| {
                let mut v = serde_json::to_vec(&*self.snapshot).unwrap_or_else(|_| b"{}".to_vec());
                v.shrink_to_fit();
                ZeroizedBytes(v)
            })
            .0
            .as_slice()
    }

    pub fn json_gzip_bytes(&self) -> &[u8] {
        self.json_gzip_bytes
            .get_or_init(|| {
                let est = self.json_bytes.get().map_or_else(
                    || self.snapshot.findings.len() * 128 + 256,
                    |raw| raw.0.len() / 4 + 64,
                );
                let mut enc = GzEncoder::new(Vec::with_capacity(est), Compression::fast());
                let write_ok = if let Some(raw) = self.json_bytes.get() {
                    enc.write_all(&raw.0).is_ok()
                } else {
                    serde_json::to_writer(&mut enc, &*self.snapshot).is_ok()
                };
                if write_ok && let Ok(mut gz) = enc.finish() {
                    gz.shrink_to_fit();
                    return ZeroizedBytes(gz);
                }
                ZeroizedBytes(Vec::new())
            })
            .0
            .as_slice()
    }

    pub fn lookup_path(&self, finding_id: &str) -> Option<PathBuf> {
        if let Some(idx) = finding_id
            .strip_prefix("f-")
            .and_then(|s| s.parse::<usize>().ok())
            .and_then(|n| n.checked_sub(1))
            && let Some(f) = self.snapshot.findings.get(idx)
            && f.id == finding_id
        {
            return Some(PathBuf::from(&f.path));
        }
        self.snapshot
            .findings
            .iter()
            .find(|f| f.id == finding_id)
            .map(|f| PathBuf::from(&f.path))
    }
}

fn parse_location_line_hint(loc: &str) -> usize {
    for tok in loc.split_whitespace() {
        if let Some(num) = tok
            .strip_suffix('행')
            .and_then(|n| n.parse::<usize>().ok())
        {
            return num;
        }
    }
    usize::MAX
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
        line_hint: usize,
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
                line_hint: parse_location_line_hint(&f.location),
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
            .then_with(|| a.line_hint.cmp(&b.line_hint))
            .then_with(|| pairs[a.idx].0.location.cmp(&pairs[b.idx].0.location))
            .then_with(|| pairs[a.idx].0.rule_id.cmp(&pairs[b.idx].0.rule_id))
            .then_with(|| pairs[a.idx].0.masked_match.cmp(&pairs[b.idx].0.masked_match))
            .then_with(|| pairs[a.idx].0.paired_id.cmp(&pairs[b.idx].0.paired_id))
            .then_with(|| (pairs[a.idx].0.category as u8).cmp(&(pairs[b.idx].0.category as u8)))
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

// =============================================================================
// File: crates/nxdb/src/tiers.rs
// Purpose: NXDB-56 — Use-based tiering (hot / warm / archive), wear-budgeted
//          promotion & demotion, sealed archives with chained manifests, and
//          detach / verified re-attach.
// Inputs:  tier store root, partition ids & paths, hit counts, wear budget.
// Outputs: TierPlan / MoveReport, SealRecord chain, verified re-attach.
// Security:
//   - CWE-22: partition ids are strictly validated (`[A-Za-z0-9._-]`, no `..`).
//   - NIST SI-7 / CWE-345: every partition move, seal, and re-attach verifies
//     the partition manifest, Merkle root, and full-file SHA-256; a single
//     changed byte in a detached archive is refused on re-attach.
// =============================================================================

use crate::partition::{hex, PartitionReader};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TierKind {
    Hot,
    Warm,
    Archive,
}

impl TierKind {
    fn dir_name(self) -> &'static str {
        match self {
            TierKind::Hot => "hot",
            TierKind::Warm => "warm",
            TierKind::Archive => "archive",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierEntry {
    pub id: String,
    pub tier: TierKind,
    pub root_sha256: String,
    pub file_sha256: String,
    pub bytes: u64,
    pub hits: u64,
    pub last_touch_ms: u64,
    pub attached: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealRecord {
    pub seq: u64,
    pub partition_id: String,
    pub partition_root: String,
    pub file_sha256: String,
    pub bytes: u64,
    pub prev_seal_hash: String,
    pub seal_hash: String,
    pub sealed_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct TierState {
    entries: BTreeMap<String, TierEntry>,
    seals: Vec<SealRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RebalanceReport {
    pub promoted: usize,
    pub demoted: usize,
    pub skipped_budget: usize,
    pub bytes_moved: u64,
}

pub struct TierStore {
    root: PathBuf,
    state: TierState,
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        && id != "."
        && id != ".."
}

fn file_sha_and_len(path: &Path) -> Result<(String, u64), String> {
    let bytes = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    Ok((hex(&Sha256::digest(&bytes)), bytes.len() as u64))
}

fn verify_partition_file(path: &Path) -> Result<(String, String, u64), String> {
    let mut r = PartitionReader::open(path).map_err(|e| e.to_string())?;
    r.verify_all().map_err(|e| e.to_string())?;
    let root = r.manifest().root.clone();
    let (sha, len) = file_sha_and_len(path)?;
    Ok((root, sha, len))
}

fn compute_seal_hash(
    seq: u64,
    partition_id: &str,
    partition_root: &str,
    file_sha256: &str,
    prev_seal_hash: &str,
) -> String {
    let mut h = Sha256::new();
    h.update(b"NXDB_SEAL_V1:");
    h.update(seq.to_le_bytes());
    h.update(partition_id.as_bytes());
    h.update(b"\0");
    h.update(partition_root.as_bytes());
    h.update(b"\0");
    h.update(file_sha256.as_bytes());
    h.update(b"\0");
    h.update(prev_seal_hash.as_bytes());
    hex(&h.finalize())
}

impl TierStore {
    /// Opens or initializes a tiered partition store at `root`.
    pub fn open(root: &Path) -> Result<Self, String> {
        for d in ["hot", "warm", "archive"] {
            fs::create_dir_all(root.join(d)).map_err(|e| format!("create tier dir {d}: {e}"))?;
        }
        Ok(Self::open_existing(root)?.unwrap_or(Self {
            root: root.to_path_buf(),
            state: TierState::default(),
        }))
    }

    /// Opens the tiered partition store at `root`; `None` when there is none. Makes nothing.
    pub fn open_existing(root: &Path) -> Result<Option<Self>, String> {
        let sp = root.join("tiers.json");
        if !sp.is_file() {
            return Ok(None);
        }
        let raw = fs::read(&sp).map_err(|e| format!("read tiers.json: {e}"))?;
        let state = serde_json::from_slice(&raw).map_err(|e| format!("parse tiers.json: {e}"))?;
        Ok(Some(Self {
            root: root.to_path_buf(),
            state,
        }))
    }

    fn path_for(&self, id: &str, tier: TierKind) -> PathBuf {
        self.root.join(tier.dir_name()).join(format!("{id}.nxdbp"))
    }

    fn save(&self) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(&self.state).map_err(|e| format!("encode tiers.json: {e}"))?;
        let tmp = self.root.join(format!("tiers.json.tmp.{}", std::process::id()));
        fs::write(&tmp, &bytes).map_err(|e| format!("write tiers tmp: {e}"))?;
        fs::rename(&tmp, self.root.join("tiers.json")).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("rename tiers.json: {e}")
        })?;
        Ok(())
    }

    /// Adopts a verified `.nxdbp` partition file into `tier` (copying it into the tier dir).
    pub fn register(&mut self, id: &str, src: &Path, tier: TierKind, now_ms: u64) -> Result<TierEntry, String> {
        if !valid_id(id) {
            return Err("invalid partition id".into());
        }
        if self.state.entries.contains_key(id) {
            return Err("partition id already registered".into());
        }
        let (root_sha256, file_sha256, bytes) = verify_partition_file(src)?;
        let dst = self.path_for(id, tier);
        fs::copy(src, &dst).map_err(|e| format!("copy partition into tier: {e}"))?;
        let entry = TierEntry {
            id: id.to_string(),
            tier,
            root_sha256,
            file_sha256,
            bytes,
            hits: 0,
            last_touch_ms: now_ms,
            attached: true,
        };
        self.state.entries.insert(id.to_string(), entry.clone());
        self.save()?;
        Ok(entry)
    }

    /// Records a read hit on `id`.
    pub fn record_hit(&mut self, id: &str, now_ms: u64) -> Result<(), String> {
        let e = self.state.entries.get_mut(id).ok_or("unknown partition id")?;
        e.hits = e.hits.saturating_add(1);
        e.last_touch_ms = now_ms;
        self.save()
    }

    /// Moves a partition between tiers if its bytes fit within `remaining_budget`.
    fn move_tier(&mut self, id: &str, to: TierKind, remaining_budget: &mut u64) -> Result<bool, String> {
        let entry = self.state.entries.get(id).ok_or("unknown partition id")?.clone();
        if !entry.attached || entry.tier == to {
            return Ok(false);
        }
        if entry.bytes > *remaining_budget {
            return Ok(false);
        }
        let src = self.path_for(id, entry.tier);
        let dst = self.path_for(id, to);
        let (root, sha, len) = verify_partition_file(&src)?;
        if root != entry.root_sha256 || sha != entry.file_sha256 || len != entry.bytes {
            return Err("partition integrity mismatch before tier move".into());
        }
        let tmp = self
            .root
            .join(to.dir_name())
            .join(format!("{id}.nxdbp.tmp.{}", std::process::id()));
        fs::copy(&src, &tmp).map_err(|e| format!("copy to target tier: {e}"))?;
        fs::rename(&tmp, &dst).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("publish target tier: {e}")
        })?;
        let _ = fs::remove_file(&src);
        *remaining_budget -= entry.bytes;
        if let Some(e) = self.state.entries.get_mut(id) {
            e.tier = to;
        }
        Ok(true)
    }

    /// Promotes warm partitions with `hits >= promote_hits` to hot, and demotes idle hot/warm
    /// partitions (`now_ms - last_touch_ms >= archive_idle_ms`) toward archive, bounded by `wear_budget_bytes`.
    pub fn rebalance(
        &mut self,
        promote_hits: u64,
        archive_idle_ms: u64,
        now_ms: u64,
        wear_budget_bytes: u64,
    ) -> Result<RebalanceReport, String> {
        let mut budget = wear_budget_bytes;
        let mut rep = RebalanceReport {
            promoted: 0,
            demoted: 0,
            skipped_budget: 0,
            bytes_moved: 0,
        };
        let ids: Vec<String> = self.state.entries.keys().cloned().collect();
        for id in ids {
            let e = self.state.entries[&id].clone();
            if !e.attached {
                continue;
            }
            let target = if e.tier == TierKind::Warm && e.hits >= promote_hits {
                Some((TierKind::Hot, true))
            } else if e.tier != TierKind::Archive && now_ms.saturating_sub(e.last_touch_ms) >= archive_idle_ms {
                let next = if e.tier == TierKind::Hot {
                    TierKind::Warm
                } else {
                    TierKind::Archive
                };
                Some((next, false))
            } else {
                None
            };
            if let Some((to, is_promo)) = target {
                if self.move_tier(&id, to, &mut budget)? {
                    rep.bytes_moved += e.bytes;
                    if is_promo {
                        rep.promoted += 1;
                    } else {
                        rep.demoted += 1;
                    }
                } else if e.bytes > budget {
                    rep.skipped_budget += 1;
                }
            }
        }
        self.save()?;
        Ok(rep)
    }

    /// Seals an attached archive partition into the hash-chained seal log.
    pub fn seal_archive(&mut self, id: &str, now_ms: u64) -> Result<SealRecord, String> {
        let e = self.state.entries.get(id).ok_or("unknown partition id")?.clone();
        if !e.attached || e.tier != TierKind::Archive {
            return Err("only attached archive partitions can be sealed".into());
        }
        let p = self.path_for(id, TierKind::Archive);
        let (root, sha, len) = verify_partition_file(&p)?;
        if root != e.root_sha256 || sha != e.file_sha256 || len != e.bytes {
            return Err("archive partition failed verification before seal".into());
        }
        let seq = self.state.seals.len() as u64;
        let prev = self
            .state
            .seals
            .last()
            .map(|s| s.seal_hash.clone())
            .unwrap_or_else(|| "0".repeat(64));
        let seal_hash = compute_seal_hash(seq, id, &root, &sha, &prev);
        let rec = SealRecord {
            seq,
            partition_id: id.to_string(),
            partition_root: root,
            file_sha256: sha,
            bytes: len,
            prev_seal_hash: prev,
            seal_hash,
            sealed_at_ms: now_ms,
        };
        self.state.seals.push(rec.clone());
        self.save()?;
        Ok(rec)
    }

    /// Verifies the entire archive seal chain from genesis (`seq == 0`).
    pub fn verify_seal_chain(&self) -> Result<usize, String> {
        let mut expected_prev = "0".repeat(64);
        for (i, rec) in self.state.seals.iter().enumerate() {
            if rec.seq != i as u64 || rec.prev_seal_hash != expected_prev {
                return Err(format!("seal chain broken at seq {}", rec.seq));
            }
            let want = compute_seal_hash(
                rec.seq,
                &rec.partition_id,
                &rec.partition_root,
                &rec.file_sha256,
                &rec.prev_seal_hash,
            );
            if rec.seal_hash != want {
                return Err(format!("seal hash mismatch at seq {}", rec.seq));
            }
            expected_prev = rec.seal_hash.clone();
        }
        Ok(self.state.seals.len())
    }

    /// Detaches an attached archive partition to `dest_file` (no-clobber), keeping its verified digests.
    pub fn detach(&mut self, id: &str, dest_file: &Path) -> Result<(), String> {
        if dest_file.exists() {
            return Err("detach destination already exists".into());
        }
        let e = self.state.entries.get(id).ok_or("unknown partition id")?.clone();
        if !e.attached || e.tier != TierKind::Archive {
            return Err("only attached archive partitions can be detached".into());
        }
        let src = self.path_for(id, TierKind::Archive);
        let (root, sha, len) = verify_partition_file(&src)?;
        if root != e.root_sha256 || sha != e.file_sha256 || len != e.bytes {
            return Err("archive failed verification before detach".into());
        }
        fs::copy(&src, dest_file).map_err(|err| format!("copy detached archive: {err}"))?;
        let _ = fs::remove_file(&src);
        if let Some(ent) = self.state.entries.get_mut(id) {
            ent.attached = false;
        }
        self.save()
    }

    /// Re-attaches a detached archive from `src_file`, refusing if even a single byte changed.
    pub fn reattach(&mut self, id: &str, src_file: &Path) -> Result<(), String> {
        let e = self.state.entries.get(id).ok_or("unknown partition id")?.clone();
        if e.attached {
            return Err("partition is already attached".into());
        }
        let (root, sha, len) = verify_partition_file(src_file)?;
        if root != e.root_sha256 || sha != e.file_sha256 || len != e.bytes {
            return Err("detached archive failed integrity verification; refusing re-attach".into());
        }
        let dst = self.path_for(id, TierKind::Archive);
        fs::copy(src_file, &dst).map_err(|err| format!("copy re-attached archive: {err}"))?;
        if let Some(ent) = self.state.entries.get_mut(id) {
            ent.attached = true;
        }
        self.save()
    }

    pub fn entry(&self, id: &str) -> Option<&TierEntry> {
        self.state.entries.get(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::partition::{PartitionWriter, SegmentKind, MAX_MANIFEST_BYTES};
    use std::io::Cursor;

    fn tmp(n: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nxdb-tiers-{n}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn make_part(path: &Path, payload: &[u8]) {
        let mut w = PartitionWriter::create(path, 1 << 20, 65_536u64.min(MAX_MANIFEST_BYTES)).unwrap();
        let mut cur = Cursor::new(payload);
        w.add_segment(
            "data",
            SegmentKind::Extent,
            BTreeMap::new(),
            &mut cur,
            payload.len() as u64,
        )
        .unwrap();
        w.finish().unwrap();
    }

    #[test]
    fn wear_budgeted_tiering_seal_chain_and_verified_reattach() {
        let d = tmp("all");
        let p1 = d.join("p1.nxdbp");
        let p2 = d.join("p2.nxdbp");
        make_part(&p1, &[1u8; 4096]);
        make_part(&p2, &[2u8; 4096]);

        let mut store = TierStore::open(&d.join("store")).unwrap();
        let e1 = store.register("part-1", &p1, TierKind::Warm, 100).unwrap();
        let _e2 = store.register("part-2", &p2, TierKind::Warm, 100).unwrap();

        // Hit part-1 5 times -> eligible for Hot promotion; leave part-2 idle -> eligible for Archive.
        for _ in 0..5 {
            store.record_hit("part-1", 1000).unwrap();
        }
        // Budget enough for only 1 partition move.
        let r1 = store.rebalance(5, 500, 1000, e1.bytes).unwrap();
        assert_eq!(r1.promoted + r1.demoted, 1);
        assert_eq!(r1.skipped_budget, 1);

        // Finish remaining move with enough budget.
        let r2 = store.rebalance(5, 500, 1000, e1.bytes * 2).unwrap();
        assert_eq!(r2.promoted + r2.demoted, 1);
        assert_eq!(store.entry("part-1").unwrap().tier, TierKind::Hot);
        assert_eq!(store.entry("part-2").unwrap().tier, TierKind::Archive);

        // Seal archive and verify chain.
        store.seal_archive("part-2", 2000).unwrap();
        assert_eq!(store.verify_seal_chain().unwrap(), 1);

        // Detach, tamper a copy -> refused; intact copy -> re-attaches cleanly.
        let detached = d.join("detached.nxdbp");
        store.detach("part-2", &detached).unwrap();
        assert!(!store.entry("part-2").unwrap().attached);

        let tampered = d.join("tampered.nxdbp");
        let mut bad = fs::read(&detached).unwrap();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        fs::write(&tampered, &bad).unwrap();
        assert!(store.reattach("part-2", &tampered).is_err());

        store.reattach("part-2", &detached).unwrap();
        assert!(store.entry("part-2").unwrap().attached);

        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn nxdb22_23_24_sparse_ffn_memory_lookup_and_learned_cdf() {
        // NXDB-22: activation-sparse FFN row selector
        let acts = [0.01f32, 0.85, 0.02, 0.92, 0.005, 0.44];
        let sel = SparseFfnSelector::select(&acts, 0.25, 4);
        assert_eq!(sel.active_rows, vec![3, 1, 5]);
        assert!(sel.bytes_fraction < 0.6);

        // NXDB-23: memory-layer lookup partition
        let mut mem = MemoryLookupPartition::new();
        mem.put(42, b"memory-row-42".to_vec());
        assert_eq!(mem.get(42).unwrap(), b"memory-row-42");
        assert!(mem.get(99).is_none());

        // NXDB-24: learned piecewise-linear CDF index
        let keys: Vec<u64> = (0..1000).map(|i| i * 17 + 3).collect();
        let idx = LearnedCdfIndex::build(&keys);
        for (pos, &k) in keys.iter().enumerate() {
            let (lo, hi) = idx.search_window(k);
            assert!(lo <= pos && pos < hi, "key {k} at {pos} outside [{lo}, {hi})");
        }
        assert_eq!(idx.exact_pos(keys[555]), Some(555));
        assert_eq!(idx.exact_pos(999_999), None);
    }
}

/// NXDB-22: Activation-sparse FFN row-bundle selector for dense models.
#[derive(Debug, Clone, PartialEq)]
pub struct SparseFfnSelection {
    pub active_rows: Vec<usize>,
    pub bytes_fraction: f64,
}

pub struct SparseFfnSelector;

impl SparseFfnSelector {
    /// Selects up to `max_rows` FFN rows whose `|activation| >= threshold`, ordered by magnitude.
    pub fn select(activations: &[f32], threshold: f32, max_rows: usize) -> SparseFfnSelection {
        if activations.is_empty() || max_rows == 0 {
            return SparseFfnSelection {
                active_rows: Vec::new(),
                bytes_fraction: 0.0,
            };
        }
        let mut hits: Vec<(usize, f32)> = activations
            .iter()
            .enumerate()
            .filter_map(|(i, &v)| {
                let a = v.abs();
                (a >= threshold).then_some((i, a))
            })
            .collect();
        hits.sort_by(|a, b| b.1.total_cmp(&a.1));
        hits.truncate(max_rows);
        let active_rows: Vec<usize> = hits.into_iter().map(|(i, _)| i).collect();
        let bytes_fraction = active_rows.len() as f64 / activations.len() as f64;
        SparseFfnSelection {
            active_rows,
            bytes_fraction,
        }
    }
}

/// NXDB-23: Memory-layer partition storing looked-up weights by key instead of matrix multiply.
#[derive(Debug, Default)]
pub struct MemoryLookupPartition {
    rows: BTreeMap<u64, Vec<u8>>,
}

impl MemoryLookupPartition {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn put(&mut self, key: u64, value: Vec<u8>) {
        self.rows.insert(key, value);
    }
    pub fn get(&self, key: u64) -> Option<&[u8]> {
        self.rows.get(&key).map(Vec::as_slice)
    }
}

/// NXDB-24: Linear-model learned CDF index over sorted `u64` keys with bounded error window.
#[derive(Debug, Clone)]
pub struct LearnedCdfIndex {
    keys: Vec<u64>,
    slope: f64,
    intercept: f64,
    max_err: usize,
}

impl LearnedCdfIndex {
    /// Builds a learned index over sorted `keys`, measuring exact worst-case prediction error.
    pub fn build(sorted_keys: &[u64]) -> Self {
        let keys = sorted_keys.to_vec();
        if keys.len() <= 1 {
            return Self {
                keys,
                slope: 0.0,
                intercept: 0.0,
                max_err: 1,
            };
        }
        let k0 = keys[0] as f64;
        let kn = keys[keys.len() - 1] as f64;
        let span = (kn - k0).max(1.0);
        let slope = (keys.len() - 1) as f64 / span;
        let intercept = -k0 * slope;
        let mut max_err = 0usize;
        for (i, &k) in keys.iter().enumerate() {
            let pred = ((k as f64 * slope + intercept).round() as isize).clamp(0, (keys.len() - 1) as isize) as usize;
            max_err = max_err.max(pred.abs_diff(i));
        }
        Self {
            keys,
            slope,
            intercept,
            max_err,
        }
    }

    /// Returns `[lo, hi)` bounds guaranteed to contain `key` if present.
    pub fn search_window(&self, key: u64) -> (usize, usize) {
        if self.keys.is_empty() {
            return (0, 0);
        }
        let n = self.keys.len();
        let pred = ((key as f64 * self.slope + self.intercept).round() as isize).clamp(0, (n - 1) as isize) as usize;
        let lo = pred.saturating_sub(self.max_err);
        let hi = (pred + self.max_err + 1).min(n);
        (lo, hi)
    }

    /// Binary-searches only inside the learned error window.
    pub fn exact_pos(&self, key: u64) -> Option<usize> {
        let (lo, hi) = self.search_window(key);
        self.keys[lo..hi].binary_search(&key).ok().map(|off| lo + off)
    }
}

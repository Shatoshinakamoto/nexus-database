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
        let sp = root.join("tiers.json");
        let state = if sp.is_file() {
            let raw = fs::read(&sp).map_err(|e| format!("read tiers.json: {e}"))?;
            serde_json::from_slice(&raw).map_err(|e| format!("parse tiers.json: {e}"))?
        } else {
            TierState::default()
        };
        Ok(Self { root: root.to_path_buf(), state })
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
        let tmp = self.root.join(to.dir_name()).join(format!("{id}.nxdbp.tmp.{}", std::process::id()));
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
                let next = if e.tier == TierKind::Hot { TierKind::Warm } else { TierKind::Archive };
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
        w.add_segment("data", SegmentKind::Extent, BTreeMap::new(), &mut cur, payload.len() as u64).unwrap();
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
}

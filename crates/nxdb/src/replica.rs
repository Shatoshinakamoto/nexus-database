// =============================================================================
// File: crates/nxdb/src/replica.rs
// Purpose: NXDB-63 (concurrent multi-file partition reader) & NXDB-65
//          (root-verified replica sync with atomic catalog switching).
// Inputs:  primary/replica store directories, parallel segment read requests.
// Outputs: parallel verified byte vectors, SyncReport, tamper refusal.
// Security:
//   - CWE-22: partition names are strictly `[A-Za-z0-9._-]` (no `..`, no `/`).
//   - NIST SI-7 / CWE-345: every replicated partition is verified (`verify_all`
//     + Merkle root match against primary catalog) before catalog switch.
// =============================================================================

use crate::partition::{PartitionReader, MAX_MANIFEST_BYTES};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ReplicaCatalog {
    /// `partition_name -> expected Merkle root hex`
    pub partitions: BTreeMap<String, String>,
    pub generation: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncReport {
    pub generation: u64,
    pub copied_partitions: usize,
    pub reused_partitions: usize,
    pub removed_partitions: usize,
    pub bytes_copied: u64,
}

pub struct ReadReq<'a> {
    pub partition_path: &'a Path,
    pub segment: &'a str,
    pub offset: u64,
    pub len: u64,
    pub max_len: u64,
}

fn valid_part_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        && name != "."
        && name != ".."
}

/// NXDB-63: Reads and verifies multiple partition segments concurrently across files/drives.
pub fn read_parallel(reqs: &[ReadReq<'_>]) -> Vec<Result<Vec<u8>, String>> {
    std::thread::scope(|s| {
        let handles: Vec<_> = reqs
            .iter()
            .map(|req| {
                s.spawn(move || {
                    let mut r = PartitionReader::open(req.partition_path).map_err(|e| e.to_string())?;
                    r.read_range(req.segment, req.offset, req.len, req.max_len)
                        .map_err(|e| e.to_string())
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_else(|_| Err("reader thread panicked".into())))
            .collect()
    })
}

/// Builds a `ReplicaCatalog` from all `.nxdbp` files in `primary_dir`, verifying each root.
pub fn build_primary_catalog(primary_dir: &Path, generation: u64) -> Result<ReplicaCatalog, String> {
    let mut partitions = BTreeMap::new();
    let entries = fs::read_dir(primary_dir).map_err(|e| format!("read primary dir: {e}"))?;
    for e in entries {
        let e = e.map_err(|err| err.to_string())?;
        let p = e.path();
        if p.extension().and_then(|x| x.to_str()) != Some("nxdbp") {
            continue;
        }
        let stem = p
            .file_stem()
            .and_then(|x| x.to_str())
            .ok_or("invalid partition filename")?;
        if !valid_part_name(stem) {
            return Err(format!("unsafe partition name: {stem}"));
        }
        let mut r = PartitionReader::open(&p).map_err(|err| err.to_string())?;
        r.verify_all().map_err(|err| err.to_string())?;
        partitions.insert(stem.to_string(), r.manifest().root.clone());
    }
    let cat = ReplicaCatalog { partitions, generation };
    let bytes = serde_json::to_vec_pretty(&cat).map_err(|e| e.to_string())?;
    let tmp = primary_dir.join(format!("catalog.json.tmp.{}", std::process::id()));
    fs::write(&tmp, &bytes).map_err(|e| e.to_string())?;
    fs::rename(&tmp, primary_dir.join("catalog.json")).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        e.to_string()
    })?;
    Ok(cat)
}

/// NXDB-65: Syncs `replica_dir` from `primary_dir`: copies only missing/changed partitions,
/// verifies every partition's Merkle root + chunks before switching `catalog.json`.
pub fn sync_replica(primary_dir: &Path, replica_dir: &Path) -> Result<SyncReport, String> {
    fs::create_dir_all(replica_dir).map_err(|e| format!("create replica dir: {e}"))?;
    let cat_bytes = fs::read(primary_dir.join("catalog.json"))
        .map_err(|e| format!("read primary catalog.json: {e}"))?;
    if cat_bytes.len() as u64 > MAX_MANIFEST_BYTES {
        return Err("primary catalog exceeds size cap".into());
    }
    let primary_cat: ReplicaCatalog =
        serde_json::from_slice(&cat_bytes).map_err(|e| format!("parse primary catalog: {e}"))?;

    let local_cat: ReplicaCatalog = {
        let lp = replica_dir.join("catalog.json");
        if lp.is_file() {
            let raw = fs::read(&lp).map_err(|e| e.to_string())?;
            serde_json::from_slice(&raw).map_err(|e| e.to_string())?
        } else {
            ReplicaCatalog::default()
        }
    };

    let mut copied = 0usize;
    let mut reused = 0usize;
    let mut bytes_copied = 0u64;

    for (name, want_root) in &primary_cat.partitions {
        if !valid_part_name(name) {
            return Err(format!("unsafe partition name in catalog: {name}"));
        }
        let dst = replica_dir.join(format!("{name}.nxdbp"));
        let already_ok = local_cat.partitions.get(name) == Some(want_root) && dst.is_file() && {
            PartitionReader::open(&dst)
                .ok()
                .is_some_and(|r| &r.manifest().root == want_root)
        };
        if already_ok {
            reused += 1;
            continue;
        }
        let src = primary_dir.join(format!("{name}.nxdbp"));
        let tmp = replica_dir.join(format!("{name}.nxdbp.tmp.{}", std::process::id()));
        fs::copy(&src, &tmp).map_err(|e| format!("copy partition {name}: {e}"))?;
        let mut r = PartitionReader::open(&tmp).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("verify copied {name}: {e}")
        })?;
        r.verify_all().map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("verify chunks {name}: {e}")
        })?;
        if &r.manifest().root != want_root {
            let _ = fs::remove_file(&tmp);
            return Err(format!("replica root mismatch for {name}: expected {want_root}"));
        }
        bytes_copied += fs::metadata(&tmp).map(|m| m.len()).unwrap_or(0);
        fs::rename(&tmp, &dst).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            e.to_string()
        })?;
        copied += 1;
    }

    let mut removed = 0usize;
    for old in local_cat.partitions.keys() {
        if !primary_cat.partitions.contains_key(old) && valid_part_name(old) {
            let _ = fs::remove_file(replica_dir.join(format!("{old}.nxdbp")));
            removed += 1;
        }
    }

    let tmp_cat = replica_dir.join(format!("catalog.json.tmp.{}", std::process::id()));
    fs::write(&tmp_cat, &cat_bytes).map_err(|e| e.to_string())?;
    fs::rename(&tmp_cat, replica_dir.join("catalog.json")).map_err(|e| {
        let _ = fs::remove_file(&tmp_cat);
        e.to_string()
    })?;

    Ok(SyncReport {
        generation: primary_cat.generation,
        copied_partitions: copied,
        reused_partitions: reused,
        removed_partitions: removed,
        bytes_copied,
    })
}

/// Lists partitions in a synced replica catalog.
pub fn replica_partitions(replica_dir: &Path) -> Result<Vec<(String, PathBuf, String)>, String> {
    let raw = fs::read(replica_dir.join("catalog.json")).map_err(|e| e.to_string())?;
    let cat: ReplicaCatalog = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
    let mut out = Vec::with_capacity(cat.partitions.len());
    for (name, root) in cat.partitions {
        if !valid_part_name(&name) {
            return Err("unsafe partition name".into());
        }
        out.push((name.clone(), replica_dir.join(format!("{name}.nxdbp")), root));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::partition::{PartitionWriter, SegmentKind, MAX_MANIFEST_BYTES};
    use std::io::Cursor;

    fn tmp(n: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nxdb-rep-{n}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn make_part(path: &Path, payload: &[u8]) {
        let mut w = PartitionWriter::create(path, 1 << 20, 65_536u64.min(MAX_MANIFEST_BYTES)).unwrap();
        let mut cur = Cursor::new(payload);
        w.add_segment("seg", SegmentKind::Extent, BTreeMap::new(), &mut cur, payload.len() as u64).unwrap();
        w.finish().unwrap();
    }

    #[test]
    fn parallel_read_and_verified_replica_sync() {
        let d = tmp("sync");
        let pri = d.join("primary");
        let rep = d.join("replica");
        fs::create_dir_all(&pri).unwrap();
        make_part(&pri.join("p1.nxdbp"), b"alpha-bytes");
        make_part(&pri.join("p2.nxdbp"), b"beta-bytes");
        build_primary_catalog(&pri, 1).unwrap();

        let s1 = sync_replica(&pri, &rep).unwrap();
        assert_eq!((s1.generation, s1.copied_partitions, s1.reused_partitions), (1, 2, 0));

        // Second sync with no changes reuses both partitions.
        let s2 = sync_replica(&pri, &rep).unwrap();
        assert_eq!((s2.copied_partitions, s2.reused_partitions), (0, 2));

        // Concurrent multi-file read across both replica partitions.
        let p1 = rep.join("p1.nxdbp");
        let p2 = rep.join("p2.nxdbp");
        let got = read_parallel(&[
            ReadReq { partition_path: &p1, segment: "seg", offset: 0, len: 11, max_len: 1024 },
            ReadReq { partition_path: &p2, segment: "seg", offset: 0, len: 10, max_len: 1024 },
        ]);
        assert_eq!(got[0].as_ref().unwrap(), b"alpha-bytes");
        assert_eq!(got[1].as_ref().unwrap(), b"beta-bytes");

        // Tampering a primary partition after catalog build is refused on sync.
        let mut bad = fs::read(pri.join("p2.nxdbp")).unwrap();
        let last = bad.len() - 1;
        bad[last] ^= 0xff;
        fs::write(pri.join("p2.nxdbp"), &bad).unwrap();
        fs::remove_file(rep.join("p2.nxdbp")).unwrap();
        assert!(sync_replica(&pri, &rep).is_err());

        let _ = fs::remove_dir_all(&d);
    }
}

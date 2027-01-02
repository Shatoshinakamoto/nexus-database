// =============================================================================
// File: crates/nxdb/src/replica.rs
// Purpose: NXDB-63 (concurrent multi-file partition reader) & NXDB-65
//          (root-verified replica sync with atomic catalog switching).
// Inputs:  primary/replica store directories, parallel segment read requests.
// Outputs: parallel verified byte vectors, SyncReport, tamper refusal.
// Security:
//   - CWE-22: partition names are strictly `[A-Za-z0-9._-]` (no `..`, no `/`).
//   - NIST SI-7 / CWE-345: every replicated partition is verified (`verify_all`
//     + Merkle root match against primary catalog) before catalog switch, a
//     file that is already there included.
//   - A store folder is refused on both sides: a flat copy of it would hold no
//     text, and a sync into it could delete its router (`refuse_store`).
// =============================================================================

use crate::partition::{PartitionReader, MAX_MANIFEST_BYTES};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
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
    /// The replica's own list was damaged, so every partition was checked against the primary as if it were new.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub damaged_catalog_replaced: bool,
    /// Partition files in the replica folder that the primary does not list and that this sync did not put there as far
    /// as it knows. They are left alone; the person decides.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_listed: Vec<String>,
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

/// Refuses a store folder (`router.nxdbp` beside `parts/`). This copy takes only the partition files directly in a
/// folder: from a store it would leave out every text and every edit and still report success, and into a store it
/// could remove the router and the id index that an earlier catalog listed (NIST SI-7).
fn refuse_store(dir: &Path) -> Result<(), String> {
    if dir.join("router.nxdbp").is_file() && dir.join("parts").is_dir() {
        return Err(format!(
            "{} is an nxdb store, and replica copies only a flat folder of partition files: the copy would hold no \
             texts. To copy a store: `nxdb store compact STORE`, `nxdb snapshot create STORE NEW-SNAPSHOT`, then \
             `nxdb snapshot pull NEW-SNAPSHOT NEW-FOLDER --pin-root ROOT` (create prints the root)",
            dir.display()
        ));
    }
    Ok(())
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

/// Builds a `ReplicaCatalog` from all `.nxdbp` files in `primary_dir`, verifying each root. A store folder is refused
/// ([`refuse_store`]).
pub fn build_primary_catalog(primary_dir: &Path, generation: u64) -> Result<ReplicaCatalog, String> {
    refuse_store(primary_dir)?;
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
    write_catalog(primary_dir, &bytes)?;
    Ok(cat)
}

/// Writes `catalog.json` of `dir` whole: a temporary file beside it, synced, then renamed over the old one. Without the
/// sync a power loss could leave an empty list under the final name (CWE-662).
fn write_catalog(dir: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp = dir.join(format!("catalog.json.tmp.{}", std::process::id()));
    let done = fs::File::create(&tmp)
        .and_then(|mut f| f.write_all(bytes).and_then(|()| f.sync_all()))
        .and_then(|()| fs::rename(&tmp, dir.join("catalog.json")));
    done.map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("write {}: {e}", dir.join("catalog.json").display())
    })
}

/// NXDB-65: Syncs `replica_dir` from `primary_dir`: copies only missing/changed partitions,
/// verifies every partition's Merkle root + chunks before switching `catalog.json`. A store folder is refused on both
/// sides before anything is written ([`refuse_store`]).
///
/// Every call reads all files of the replica, because damage that keeps the size shows in no other way. A damaged
/// `catalog.json` of the replica stops nothing: it only says what is there already, so every partition is checked and
/// copied again. Partitions that the primary dropped meanwhile are then unknown to it; they stay and are named
/// ([`SyncReport::not_listed`]).
pub fn sync_replica(primary_dir: &Path, replica_dir: &Path) -> Result<SyncReport, String> {
    refuse_store(primary_dir)?;
    refuse_store(replica_dir)?;
    fs::create_dir_all(replica_dir).map_err(|e| format!("create replica dir: {e}"))?;
    let cat_bytes =
        fs::read(primary_dir.join("catalog.json")).map_err(|e| format!("read primary catalog.json: {e}"))?;
    if cat_bytes.len() as u64 > MAX_MANIFEST_BYTES {
        return Err("primary catalog exceeds size cap".into());
    }
    let primary_cat: ReplicaCatalog =
        serde_json::from_slice(&cat_bytes).map_err(|e| format!("parse primary catalog: {e}"))?;

    let lp = replica_dir.join("catalog.json");
    let mut damaged_catalog_replaced = false;
    let local_cat = if lp.is_file() {
        let raw = fs::read(&lp).map_err(|e| format!("read {}: {e}", lp.display()))?;
        serde_json::from_slice(&raw).unwrap_or_else(|_| {
            damaged_catalog_replaced = true;
            ReplicaCatalog::default()
        })
    } else {
        ReplicaCatalog::default()
    };

    let mut copied = 0usize;
    let mut reused = 0usize;
    let mut bytes_copied = 0u64;

    for (name, want_root) in &primary_cat.partitions {
        if !valid_part_name(name) {
            return Err(format!("unsafe partition name in catalog: {name}"));
        }
        let dst = replica_dir.join(format!("{name}.nxdbp"));
        // SECURITY: kept only when every chunk still matches its hash. The root alone comes from the file's own manifest
        // and says nothing about its data; a damaged file is copied again (NIST SI-7, CWE-354).
        let already_ok = local_cat.partitions.get(name) == Some(want_root) && dst.is_file() && {
            PartitionReader::open(&dst)
                .ok()
                .is_some_and(|mut r| &r.manifest().root == want_root && r.verify_all().is_ok())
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

    write_catalog(replica_dir, &cat_bytes)?;
    let mut not_listed: Vec<String> = fs::read_dir(replica_dir)
        .map_err(|e| format!("read replica dir: {e}"))?
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| {
            n.strip_suffix(".nxdbp")
                .is_some_and(|p| !primary_cat.partitions.contains_key(p))
        })
        .collect();
    not_listed.sort();

    Ok(SyncReport {
        generation: primary_cat.generation,
        copied_partitions: copied,
        reused_partitions: reused,
        removed_partitions: removed,
        bytes_copied,
        damaged_catalog_replaced,
        not_listed,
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
        w.add_segment(
            "seg",
            SegmentKind::Extent,
            BTreeMap::new(),
            &mut cur,
            payload.len() as u64,
        )
        .unwrap();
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
            ReadReq {
                partition_path: &p1,
                segment: "seg",
                offset: 0,
                len: 11,
                max_len: 1024,
            },
            ReadReq {
                partition_path: &p2,
                segment: "seg",
                offset: 0,
                len: 10,
                max_len: 1024,
            },
        ]);
        assert_eq!(got[0].as_ref().unwrap(), b"alpha-bytes");
        assert_eq!(got[1].as_ref().unwrap(), b"beta-bytes");

        // A byte that flipped inside the data of the replica (same size, same manifest) is found and repaired.
        let good = fs::read(&p1).unwrap();
        let mut hurt = good.clone();
        let at = hurt.windows(11).position(|w| w == b"alpha-bytes").unwrap();
        hurt[at] ^= 0x20;
        fs::write(&p1, &hurt).unwrap();
        let s3 = sync_replica(&pri, &rep).unwrap();
        assert_eq!((s3.copied_partitions, s3.reused_partitions), (1, 1));
        assert_eq!(fs::read(&p1).unwrap(), good);

        // A damaged list of the replica (a power loss) is no dead end: all is checked again, and a file that the primary
        // does not list stays and is named.
        make_part(&rep.join("mine.nxdbp"), b"my own");
        for bad in ["", "{\n"] {
            fs::write(rep.join("catalog.json"), bad).unwrap();
            let s = sync_replica(&pri, &rep).unwrap();
            assert!(s.damaged_catalog_replaced && s.copied_partitions == 2, "{s:?}");
            assert_eq!(s.not_listed, ["mine.nxdbp"]);
        }
        let s = sync_replica(&pri, &rep).unwrap();
        assert_eq!((s.damaged_catalog_replaced, s.reused_partitions), (false, 2));
        assert!(rep.join("mine.nxdbp").is_file());

        // Tampering a primary partition after catalog build is refused on sync.
        let mut bad = fs::read(pri.join("p2.nxdbp")).unwrap();
        let last = bad.len() - 1;
        bad[last] ^= 0xff;
        fs::write(pri.join("p2.nxdbp"), &bad).unwrap();
        fs::remove_file(rep.join("p2.nxdbp")).unwrap();
        assert!(sync_replica(&pri, &rep).is_err());

        let _ = fs::remove_dir_all(&d);
    }

    /// C3 of the findings of 2026-12-22: a sync into a store removed its router and its id index.
    #[test]
    fn a_store_is_refused_on_both_sides_and_keeps_its_files() {
        let d = tmp("store");
        let (pri, store) = (d.join("primary"), d.join("store"));
        fs::create_dir_all(&pri).unwrap();
        make_part(&pri.join("p1.nxdbp"), b"alpha-bytes");
        build_primary_catalog(&pri, 1).unwrap();
        let line = |id: u32, l3: &str, text: &str| {
            let shard = format!("A/X/{l3}/s000");
            serde_json::json!({"id": id, "l1": "A", "l2": "X", "l3": l3, "shard": shard, "text": text}).to_string()
        };
        let corpus = format!("{}\n{}\n", line(0, "x1", "red apple"), line(1, "x2", "blue cloud"));
        fs::write(d.join("c.jsonl"), corpus).unwrap();
        crate::store::build(&d.join("c.jsonl"), &store, 4).unwrap();
        assert!(build_primary_catalog(&store, 1)
            .unwrap_err()
            .contains("snapshot create"));
        assert!(!store.join("catalog.json").exists());
        // The catalog an older nxdb wrote into a store named exactly these two files.
        let old = r#"{"partitions":{"ids":"00","router":"00"},"generation":1}"#;
        fs::write(store.join("catalog.json"), old).unwrap();
        assert!(sync_replica(&pri, &store).unwrap_err().contains("nxdb store"));
        assert!(sync_replica(&store, &d.join("rep")).is_err() && !d.join("rep").exists());
        crate::store::Store::open(&store, 64).unwrap();
        let _ = fs::remove_dir_all(&d);
    }
}

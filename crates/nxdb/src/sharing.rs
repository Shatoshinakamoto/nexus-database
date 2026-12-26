// =============================================================================
// File: crates/nxdb/src/sharing.rs
// Purpose: NXDB-62 — Content-addressed sharing across models. Identical tensors
//          or weights (shared vision towers, tokenizers, base weights + adapters)
//          are stored once by SHA-256 in a verified `.nxdbp` blob store with
//          per-model reference counts. Removing one model leaves all other
//          models bit-identical and only unreferenced blobs are garbage-collected.
// Inputs:  store directory, model_id, named byte slices.
// Outputs: ShareReport, GcReport, verified byte reads.
// Security:
//   - CWE-22: model_id and item names are bounded; blob paths are strictly
//     64-char lowercase hex SHA-256 digests under `blobs/`.
//   - NIST SI-7 / CWE-345: every blob is stored in a verified NXDB partition
//     and re-hashed on read.
// =============================================================================

use crate::partition::{hex, manifest_room, PartitionReader, PartitionWriter, SegmentKind, DEFAULT_CHUNK};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct ShareIndex {
    /// `sha256 -> set of model_ids referencing this blob`
    blobs: BTreeMap<String, BTreeSet<String>>,
    /// `model_id -> list of (item_name, sha256, byte_len)`
    models: BTreeMap<String, Vec<ModelItemRef>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelItemRef {
    pub name: String,
    pub sha256: String,
    pub bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareReport {
    pub model_id: String,
    pub total_bytes: u64,
    pub stored_new_bytes: u64,
    pub deduplicated_bytes: u64,
    pub unique_blobs: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcReport {
    pub removed_blobs: usize,
    pub reclaimed_bytes: u64,
    pub remaining_blobs: usize,
}

pub struct SharedStore {
    root: PathBuf,
    index: ShareIndex,
}

fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 200
        && !s.contains("..")
        && !s.starts_with('/')
        && !s.contains('\\')
        && !s.chars().any(char::is_control)
}

fn valid_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl SharedStore {
    /// Opens or initializes a content-addressed shared store at `root`.
    pub fn open(root: &Path) -> Result<Self, String> {
        fs::create_dir_all(root.join("blobs")).map_err(|e| format!("create shared store: {e}"))?;
        let idx_path = root.join("index.json");
        let index = if idx_path.is_file() {
            let raw = fs::read(&idx_path).map_err(|e| format!("read index.json: {e}"))?;
            serde_json::from_slice(&raw).map_err(|e| format!("parse index.json: {e}"))?
        } else {
            ShareIndex::default()
        };
        Ok(Self { root: root.to_path_buf(), index })
    }

    fn blob_path(&self, sha: &str) -> Result<PathBuf, String> {
        if !valid_hex64(sha) {
            return Err("invalid blob sha256".into());
        }
        Ok(self.root.join("blobs").join(format!("{sha}.nxdbp")))
    }

    fn save_index(&self) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(&self.index).map_err(|e| format!("encode index: {e}"))?;
        let tmp = self.root.join(format!("index.json.tmp.{}", std::process::id()));
        fs::write(&tmp, &bytes).map_err(|e| format!("write index tmp: {e}"))?;
        fs::rename(&tmp, self.root.join("index.json")).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("rename index: {e}")
        })?;
        Ok(())
    }

    /// Registers `model_id` with its named byte items, storing each unique SHA-256 blob once.
    pub fn register_model(&mut self, model_id: &str, items: &[(&str, &[u8])]) -> Result<ShareReport, String> {
        if !valid_id(model_id) {
            return Err("invalid model_id".into());
        }
        let mut refs = Vec::with_capacity(items.len());
        let mut total_bytes = 0u64;
        let mut stored_new_bytes = 0u64;
        let mut deduplicated_bytes = 0u64;

        for &(name, data) in items {
            if !valid_id(name) {
                return Err(format!("invalid item name: {name}"));
            }
            let sha = hex(&Sha256::digest(data));
            let len = data.len() as u64;
            total_bytes = total_bytes.checked_add(len).ok_or("size overflow")?;
            let bp = self.blob_path(&sha)?;
            if bp.is_file() {
                deduplicated_bytes = deduplicated_bytes.checked_add(len).ok_or("size overflow")?;
            } else {
                // The usual chunks, and room for the hash of each: one chunk "as large as the data" is refused for most sizes.
                let room = manifest_room(65_536, len, DEFAULT_CHUNK);
                let mut w = PartitionWriter::create(&bp, DEFAULT_CHUNK, room).map_err(|e| e.to_string())?;
                w.set_attr("blob_sha256", &sha);
                let mut cur = Cursor::new(data);
                w.add_segment("blob/data", SegmentKind::Extent, BTreeMap::new(), &mut cur, len)
                    .map_err(|e| e.to_string())?;
                w.finish().map_err(|e| e.to_string())?;
                stored_new_bytes = stored_new_bytes.checked_add(len).ok_or("size overflow")?;
            }
            self.index
                .blobs
                .entry(sha.clone())
                .or_default()
                .insert(model_id.to_string());
            refs.push(ModelItemRef {
                name: name.to_string(),
                sha256: sha,
                bytes: len,
            });
        }
        self.index.models.insert(model_id.to_string(), refs);
        self.save_index()?;
        Ok(ShareReport {
            model_id: model_id.to_string(),
            total_bytes,
            stored_new_bytes,
            deduplicated_bytes,
            unique_blobs: self.index.blobs.len(),
        })
    }

    /// Reads and verifies one item belonging to `model_id` by name.
    pub fn read_item(&self, model_id: &str, name: &str, max_len: u64) -> Result<Vec<u8>, String> {
        let items = self.index.models.get(model_id).ok_or("unknown model_id")?;
        let item = items.iter().find(|i| i.name == name).ok_or("unknown item")?;
        let bp = self.blob_path(&item.sha256)?;
        let mut r = PartitionReader::open(&bp).map_err(|e| e.to_string())?;
        let seg_len = r.segment("blob/data").ok_or("missing blob/data")?.length;
        let bytes = r.read_range("blob/data", 0, seg_len, max_len).map_err(|e| e.to_string())?;
        let got_sha = hex(&Sha256::digest(&bytes));
        if got_sha != item.sha256 {
            return Err("blob sha256 mismatch".into());
        }
        Ok(bytes)
    }

    /// Removes `model_id` and garbage-collects only blobs no longer referenced by any remaining model.
    pub fn remove_model(&mut self, model_id: &str) -> Result<GcReport, String> {
        if self.index.models.remove(model_id).is_none() {
            return Err("unknown model_id".into());
        }
        let mut to_remove = Vec::new();
        for (sha, owners) in &mut self.index.blobs {
            owners.remove(model_id);
            if owners.is_empty() {
                to_remove.push(sha.clone());
            }
        }
        let mut reclaimed_bytes = 0u64;
        for sha in &to_remove {
            self.index.blobs.remove(sha);
            if let Ok(bp) = self.blob_path(sha) {
                if let Ok(meta) = fs::metadata(&bp) {
                    reclaimed_bytes += meta.len();
                }
                let _ = fs::remove_file(&bp);
            }
        }
        self.save_index()?;
        Ok(GcReport {
            removed_blobs: to_remove.len(),
            reclaimed_bytes,
            remaining_blobs: self.index.blobs.len(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(n: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nxdb-share-{n}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn shared_blobs_deduplicate_and_gc_only_unreferenced() {
        let d = tmp("dedup");
        let base_w: Vec<u8> = (0..8192u32).map(|i| (i % 251) as u8).collect();
        let lora_a = vec![1u8; 512];
        let lora_b = vec![2u8; 512];

        let mut store = SharedStore::open(&d).unwrap();
        let r1 = store.register_model("model-a", &[("base.weight", &base_w), ("lora.weight", &lora_a)]).unwrap();
        assert_eq!(r1.stored_new_bytes, 8704);
        assert_eq!(r1.deduplicated_bytes, 0);
        assert_eq!(r1.unique_blobs, 2);

        let r2 = store.register_model("model-b", &[("base.weight", &base_w), ("lora.weight", &lora_b)]).unwrap();
        assert_eq!(r2.stored_new_bytes, 512);
        assert_eq!(r2.deduplicated_bytes, 8192);
        assert_eq!(r2.unique_blobs, 3);

        // Removing model-a only removes lora_a; base_w stays intact for model-b.
        let gc1 = store.remove_model("model-a").unwrap();
        assert_eq!(gc1.removed_blobs, 1);
        assert_eq!(gc1.remaining_blobs, 2);
        assert_eq!(store.read_item("model-b", "base.weight", 1 << 20).unwrap(), base_w);
        assert_eq!(store.read_item("model-b", "lora.weight", 1 << 20).unwrap(), lora_b);

        // Removing model-b collects the remaining 2 blobs.
        let gc2 = store.remove_model("model-b").unwrap();
        assert_eq!(gc2.removed_blobs, 2);
        assert_eq!(gc2.remaining_blobs, 0);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn tampered_blob_is_refused_on_read() {
        let d = tmp("tamper");
        let w = vec![42u8; 256];
        let mut store = SharedStore::open(&d).unwrap();
        store.register_model("m", &[("w", &w)]).unwrap();
        let sha = store.index.models["m"][0].sha256.clone();
        let bp = store.blob_path(&sha).unwrap();
        let mut raw = fs::read(&bp).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0xff;
        fs::write(&bp, &raw).unwrap();
        assert!(store.read_item("m", "w", 1 << 20).is_err());
        let _ = fs::remove_dir_all(&d);
    }
}

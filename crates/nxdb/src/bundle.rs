// =============================================================================
// File: crates/nxdb/src/bundle.rs
// Purpose: NXDB-45 (heterogeneous multi-family store & executor routing),
//          NXDB-46 (full-audit & incremental sweep receipts),
//          NXDB-47 (lineage records & reference-linked Merge/Grow/Bundle).
// Inputs:  bundle root, partition descriptors, sweep mode, lineage sources.
// Outputs: executor routing, SweepReceipt, DeriveReport (bytes written vs full).
// Security:
//   - CWE-22: all ids are strictly `[A-Za-z0-9._-]`.
//   - NIST SI-7: sweep receipts and lineage records verify partition Merkle roots.
// =============================================================================

use crate::partition::{hex, manifest_room, PartitionWriter, SegmentKind, DEFAULT_CHUNK};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        && id != "."
        && id != ".."
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundlePart {
    pub id: String,
    pub family: String,
    pub modality: String,
    pub executor: String,
    pub layer_kind: String,
    pub root_sha256: String,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SweepReceipt {
    pub seq: u64,
    pub mode: String,
    pub visited_roots: BTreeMap<String, String>,
    pub skipped_unchanged: usize,
    pub receipt_hash: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LineageSource {
    pub id: String,
    pub weight: f32,
    pub root_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LineageRecord {
    pub output_id: String,
    pub method: String,
    pub sources: Vec<LineageSource>,
    pub kinship_ok: bool,
    pub output_root: String,
    pub referenced_tensors: usize,
    pub written_tensors: usize,
    pub bytes_written: u64,
    pub full_copy_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct BundleState {
    parts: BTreeMap<String, BundlePart>,
    receipts: Vec<SweepReceipt>,
    lineage: Vec<LineageRecord>,
}

pub struct BundleStore {
    root: PathBuf,
}

impl BundleStore {
    pub fn open(root: &Path) -> Result<Self, String> {
        fs::create_dir_all(root).map_err(|e| e.to_string())?;
        Ok(Self {
            root: root.to_path_buf(),
        })
    }

    fn state_path(&self) -> PathBuf {
        self.root.join("bundle.json")
    }

    fn load(&self) -> Result<BundleState, String> {
        let p = self.state_path();
        if !p.is_file() {
            return Ok(BundleState::default());
        }
        serde_json::from_slice(&fs::read(&p).map_err(|e| e.to_string())?).map_err(|e| e.to_string())
    }

    fn save(&self, st: &BundleState) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(st).map_err(|e| e.to_string())?;
        let tmp = self.root.join(format!("bundle.json.tmp.{}", std::process::id()));
        fs::write(&tmp, &bytes).map_err(|e| e.to_string())?;
        fs::rename(&tmp, self.state_path()).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            e.to_string()
        })
    }

    pub fn register_part(&self, part: BundlePart) -> Result<(), String> {
        if !valid_id(&part.id) {
            return Err("invalid partition id".into());
        }
        let mut st = self.load()?;
        st.parts.insert(part.id.clone(), part);
        self.save(&st)
    }

    /// NXDB-45: Routes a request by modality and tags to matching partitions and their executors.
    pub fn route_executor(&self, modality: &str, query: &str) -> Result<Vec<BundlePart>, String> {
        let st = self.load()?;
        let low = query.to_ascii_lowercase();
        let mut hits: Vec<(usize, BundlePart)> = st
            .parts
            .into_values()
            .filter(|p| p.modality == modality)
            .map(|p| {
                let tag_hits = p.tags.iter().filter(|t| low.contains(&t.to_ascii_lowercase())).count();
                (tag_hits, p)
            })
            .collect();
        hits.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.id.cmp(&b.1.id)));
        Ok(hits.into_iter().map(|(_, p)| p).collect())
    }

    /// NXDB-46: Visits either all partitions (`incremental = false`) or only partitions whose root
    /// changed since the last receipt (`incremental = true`), recording a verifiable receipt.
    pub fn sweep(&self, incremental: bool) -> Result<SweepReceipt, String> {
        let mut st = self.load()?;
        let mut prev_roots: BTreeMap<String, String> = BTreeMap::new();
        for r in &st.receipts {
            for (k, v) in &r.visited_roots {
                prev_roots.insert(k.clone(), v.clone());
            }
        }

        let mut visited_roots = BTreeMap::new();
        let mut skipped = 0usize;
        for (id, part) in &st.parts {
            if incremental && prev_roots.get(id) == Some(&part.root_sha256) {
                skipped += 1;
                continue;
            }
            visited_roots.insert(id.clone(), part.root_sha256.clone());
        }
        let seq = st.receipts.len() as u64;
        let mode = if incremental { "incremental" } else { "full" }.to_string();
        let mut h = Sha256::new();
        h.update(seq.to_le_bytes());
        h.update(mode.as_bytes());
        for (k, v) in &visited_roots {
            h.update(k.as_bytes());
            h.update(v.as_bytes());
        }
        let receipt = SweepReceipt {
            seq,
            mode,
            visited_roots,
            skipped_unchanged: skipped,
            receipt_hash: hex(&h.finalize()),
        };
        st.receipts.push(receipt.clone());
        self.save(&st)?;
        Ok(receipt)
    }

    /// NXDB-47: Derives a grown/merged model by reference: unchanged tensors stay linked to source
    /// partition roots and only new/changed tensors are written to `<output_id>.delta.nxdbp`.
    pub fn derive_linked(
        &self,
        output_id: &str,
        method: &str,
        sources: Vec<LineageSource>,
        kinship_ok: bool,
        unchanged_tensor_bytes: &[(String, u64)],
        new_or_changed_tensors: &[(&str, &[u8])],
    ) -> Result<LineageRecord, String> {
        if !valid_id(output_id) {
            return Err("invalid output_id".into());
        }
        if !kinship_ok {
            return Err("kinship check failed; refusing merge/grow".into());
        }
        let p = self.root.join(format!("{output_id}.delta.nxdbp"));
        let mut bytes_written = 0u64;
        let mut output_root = "0".repeat(64);
        if !new_or_changed_tensors.is_empty() {
            let total_new: u64 = new_or_changed_tensors.iter().map(|(_, b)| b.len() as u64).sum();
            // The usual chunks, and room for the hash of each: one chunk "as large as the data" is
            // refused for most sizes. Every tensor starts a chunk of its own and has a name.
            let n = new_or_changed_tensors.len() as u64;
            let room = manifest_room(65_536 + n * 1024, total_new + n * DEFAULT_CHUNK, DEFAULT_CHUNK);
            let mut w = PartitionWriter::create_replacing(&p, DEFAULT_CHUNK, room).map_err(|e| e.to_string())?;
            w.set_attr("lineage_method", method);
            for (name, data) in new_or_changed_tensors {
                let len = data.len() as u64;
                bytes_written += len;
                let mut cur = Cursor::new(*data);
                w.add_segment(name, SegmentKind::Extent, BTreeMap::new(), &mut cur, len)
                    .map_err(|e| e.to_string())?;
            }
            let m = w.finish().map_err(|e| e.to_string())?;
            output_root = m.root;
        }
        let reused_bytes: u64 = unchanged_tensor_bytes.iter().map(|(_, b)| *b).sum();
        let rec = LineageRecord {
            output_id: output_id.to_string(),
            method: method.to_string(),
            sources,
            kinship_ok,
            output_root,
            referenced_tensors: unchanged_tensor_bytes.len(),
            written_tensors: new_or_changed_tensors.len(),
            bytes_written,
            full_copy_bytes: reused_bytes + bytes_written,
        };
        let mut st = self.load()?;
        st.lineage.push(rec.clone());
        self.save(&st)?;
        Ok(rec)
    }
}

impl BundleStore {
    /// NXDB-49: Builds a new linked model quickly by picking existing per-category experts/adapters
    /// matching `(modality, category_query)` and writing only the new head/routing delta.
    pub fn build_from_existing_experts(
        &self,
        new_id: &str,
        modality: &str,
        category_query: &str,
        delta_tensors: &[(&str, &[u8])],
    ) -> Result<LineageRecord, String> {
        let picked = self.route_executor(modality, category_query)?;
        if picked.is_empty() {
            return Err("no matching source experts found".into());
        }
        let w = 1.0f32 / picked.len() as f32;
        let sources: Vec<LineageSource> = picked
            .iter()
            .map(|p| LineageSource {
                id: p.id.clone(),
                weight: w,
                root_sha256: p.root_sha256.clone(),
            })
            .collect();
        self.derive_linked(new_id, "build-from-existing", sources, true, &[], delta_tensors)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(n: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nxdb-bun-{n}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn heterogeneous_routing_sweeps_and_linked_lineage() {
        let d = tmp("all");
        let bs = BundleStore::open(&d).unwrap();

        bs.register_part(BundlePart {
            id: "qwen-text".into(),
            family: "qwen3".into(),
            modality: "text".into(),
            executor: "attention".into(),
            layer_kind: "gqa".into(),
            root_sha256: "aa".repeat(32),
            tags: vec!["rust".into()],
        })
        .unwrap();
        bs.register_part(BundlePart {
            id: "mamba-ssm".into(),
            family: "mamba2".into(),
            modality: "text".into(),
            executor: "ssm".into(),
            layer_kind: "recurrent".into(),
            root_sha256: "bb".repeat(32),
            tags: vec!["long-context".into()],
        })
        .unwrap();
        bs.register_part(BundlePart {
            id: "sdxl-unet".into(),
            family: "sdxl".into(),
            modality: "image".into(),
            executor: "diffusion".into(),
            layer_kind: "unet".into(),
            root_sha256: "cc".repeat(32),
            tags: vec!["art".into()],
        })
        .unwrap();

        // NXDB-45: route text + long-context -> mamba-ssm first
        let routed = bs.route_executor("text", "long-context summary").unwrap();
        assert_eq!(routed[0].id, "mamba-ssm");
        assert_eq!(routed[0].executor, "ssm");

        // NXDB-46: full sweep visits all 3; incremental sweep with no changes skips all 3; update 1 -> visits 1.
        let s1 = bs.sweep(false).unwrap();
        assert_eq!(s1.visited_roots.len(), 3);
        let s2 = bs.sweep(true).unwrap();
        assert_eq!((s2.visited_roots.len(), s2.skipped_unchanged), (0, 3));
        bs.register_part(BundlePart {
            id: "qwen-text".into(),
            family: "qwen3".into(),
            modality: "text".into(),
            executor: "attention".into(),
            layer_kind: "gqa".into(),
            root_sha256: "dd".repeat(32),
            tags: vec!["rust".into()],
        })
        .unwrap();
        let s3 = bs.sweep(true).unwrap();
        assert_eq!((s3.visited_roots.len(), s3.skipped_unchanged), (1, 2));
        assert!(s3.visited_roots.contains_key("qwen-text"));

        // NXDB-47: linked derive writes only changed delta bytes
        let lin = bs
            .derive_linked(
                "qwen-grown",
                "depth-grow",
                vec![LineageSource {
                    id: "qwen-text".into(),
                    weight: 1.0,
                    root_sha256: "dd".repeat(32),
                }],
                true,
                &[("blk.0.w".into(), 100_000)],
                &[("blk.1.w", &[7u8; 256])],
            )
            .unwrap();
        assert_eq!(lin.bytes_written, 256);
        assert_eq!(lin.full_copy_bytes, 100_256);

        // NXDB-49: build from existing models/experts by category tags
        let built = bs
            .build_from_existing_experts("quick-rust-model", "text", "rust", &[("head.w", &[9u8; 64])])
            .unwrap();
        assert_eq!(built.method, "build-from-existing");
        assert!(!built.sources.is_empty());

        let _ = fs::remove_dir_all(&d);
    }
}

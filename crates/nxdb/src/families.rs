// =============================================================================
// File: crates/nxdb/src/families.rs
// Purpose: Family-specific verified NXDB stores:
//          - NXDB-12 / NXDB-28: Mamba / SSM recurrent state snapshots
//          - NXDB-13: Ternary 2-bit packed weight encoding & verified storage
//          - NXDB-41: Diffusion LoRA/style adapter routing & latent cache
//          - NXDB-42: Vision/audio encoder output cache keyed by input SHA-256
// Inputs:  store dir, session/model/encoder ids, state/weight/latent/input bytes.
// Outputs: verified reads, adapter picks, cache hits.
// Security:
//   - CWE-22: all ids are validated (`[A-Za-z0-9._-]`, no `..`); cache keys
//     use lowercase hex SHA-256 digests.
//   - NIST SI-7: all persisted payloads live in verified `.nxdbp` partitions.
// =============================================================================

use crate::partition::{hex, manifest_room, PartitionReader, PartitionWriter, SegmentKind, DEFAULT_CHUNK, MIN_CHUNK};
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

/// Writes `data` as the only segment `seg` of a new partition at `path`, with one attribute of the partition; an older
/// file of that name is replaced at the end, whole or not at all.
///
/// The chunks have the usual 1 MiB, whatever the size of `data`: a chunk may only be a power of two of at most 64 MiB, so
/// one chunk "as large as the data" was refused for almost every size over 1 MiB (found 2026-12-26).
///
/// # Errors
/// What the file system or the partition writer reports. Nothing is left at `path` then that was not there before.
pub(crate) fn write_single_seg(
    path: &Path,
    seg: &str,
    kind: SegmentKind,
    attr_k: &str,
    attr_v: &str,
    data: &[u8],
) -> Result<(), String> {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p).map_err(|e| e.to_string())?;
    }
    let len = data.len() as u64;
    let room = manifest_room(65_536, len, DEFAULT_CHUNK);
    let mut w = PartitionWriter::create_replacing(path, DEFAULT_CHUNK, room).map_err(|e| e.to_string())?;
    w.set_attr(attr_k, attr_v);
    let mut cur = Cursor::new(data);
    w.add_segment(seg, kind, BTreeMap::new(), &mut cur, len)
        .map_err(|e| e.to_string())?;
    w.finish().map_err(|e| e.to_string())?;
    Ok(())
}

/// Reads the segment `seg` of the partition at `path`; one longer than `max_len` is refused (CWE-400).
pub(crate) fn read_single_seg(path: &Path, seg: &str, max_len: u64) -> Result<Vec<u8>, String> {
    let mut r = PartitionReader::open(path).map_err(|e| e.to_string())?;
    let len = r.segment(seg).ok_or("missing segment")?.length;
    r.read_range(seg, 0, len, max_len).map_err(|e| e.to_string())
}

// -----------------------------------------------------------------------------
// NXDB-12 / NXDB-28: Mamba / SSM recurrent state snapshots
// -----------------------------------------------------------------------------

pub struct SsmStateStore {
    root: PathBuf,
}

impl SsmStateStore {
    pub fn open(root: &Path) -> Result<Self, String> {
        fs::create_dir_all(root.join("ssm")).map_err(|e| e.to_string())?;
        Ok(Self {
            root: root.to_path_buf(),
        })
    }

    pub fn save_snapshot(&self, session_id: &str, step: u64, state: &[u8]) -> Result<PathBuf, String> {
        if !valid_id(session_id) {
            return Err("invalid session_id".into());
        }
        let p = self.root.join("ssm").join(format!("{session_id}_s{step}.nxdbp"));
        write_single_seg(
            &p,
            "ssm/state",
            SegmentKind::Cache,
            "ssm_step",
            &step.to_string(),
            state,
        )?;
        Ok(p)
    }

    pub fn load_snapshot(&self, session_id: &str, step: u64, max_len: u64) -> Result<Vec<u8>, String> {
        if !valid_id(session_id) {
            return Err("invalid session_id".into());
        }
        let p = self.root.join("ssm").join(format!("{session_id}_s{step}.nxdbp"));
        read_single_seg(&p, "ssm/state", max_len)
    }
}

// -----------------------------------------------------------------------------
// NXDB-13: Ternary 2-bit packed weights
// -----------------------------------------------------------------------------

/// Packs `{-1, 0, 1}` trits into 2 bits per trit (4 trits per byte: -1=>0, 0=>1, +1=>2).
pub fn pack_ternary(trits: &[i8]) -> Result<Vec<u8>, String> {
    let mut out = vec![0u8; trits.len().div_ceil(4)];
    for (i, &t) in trits.iter().enumerate() {
        let code: u8 = match t {
            -1 => 0,
            0 => 1,
            1 => 2,
            _ => return Err(format!("invalid trit value {t}")),
        };
        out[i / 4] |= code << ((i % 4) * 2);
    }
    Ok(out)
}

/// Unpacks `count` trits from 2-bit packed bytes.
pub fn unpack_ternary(packed: &[u8], count: usize) -> Result<Vec<i8>, String> {
    if packed.len() < count.div_ceil(4) {
        return Err("packed ternary buffer too short".into());
    }
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let code = (packed[i / 4] >> ((i % 4) * 2)) & 0b11;
        let t = match code {
            0 => -1,
            1 => 0,
            2 => 1,
            _ => return Err("reserved 2-bit ternary code 0b11".into()),
        };
        out.push(t);
    }
    Ok(out)
}

pub fn save_ternary_tensor(path: &Path, trits: &[i8]) -> Result<(), String> {
    let packed = pack_ternary(trits)?;
    write_single_seg(
        path,
        "ternary/2bit",
        SegmentKind::Extent,
        "trit_count",
        &trits.len().to_string(),
        &packed,
    )
}

pub fn load_ternary_tensor(path: &Path, max_bytes: u64) -> Result<Vec<i8>, String> {
    let mut r = PartitionReader::open(path).map_err(|e| e.to_string())?;
    let count: usize = r
        .manifest()
        .attrs
        .get("trit_count")
        .and_then(|s| s.parse().ok())
        .ok_or("missing trit_count")?;
    let len = r.segment("ternary/2bit").ok_or("missing ternary/2bit")?.length;
    let bytes = r
        .read_range("ternary/2bit", 0, len, max_bytes)
        .map_err(|e| e.to_string())?;
    unpack_ternary(&bytes, count)
}

// -----------------------------------------------------------------------------
// NXDB-41: Diffusion LoRA/style adapter routing & latent cache
// -----------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterMeta {
    pub id: String,
    pub tags: Vec<String>,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct AdapterCatalog {
    adapters: BTreeMap<String, AdapterMeta>,
}

pub struct DiffusionStore {
    root: PathBuf,
}

impl DiffusionStore {
    pub fn open(root: &Path) -> Result<Self, String> {
        fs::create_dir_all(root.join("adapters")).map_err(|e| e.to_string())?;
        fs::create_dir_all(root.join("latents")).map_err(|e| e.to_string())?;
        Ok(Self {
            root: root.to_path_buf(),
        })
    }

    fn catalog_path(&self) -> PathBuf {
        self.root.join("adapters").join("catalog.json")
    }

    fn load_cat(&self) -> Result<AdapterCatalog, String> {
        let p = self.catalog_path();
        if !p.is_file() {
            return Ok(AdapterCatalog::default());
        }
        serde_json::from_slice(&fs::read(&p).map_err(|e| e.to_string())?).map_err(|e| e.to_string())
    }

    pub fn register_adapter(&self, id: &str, tags: Vec<String>, weights: &[u8]) -> Result<AdapterMeta, String> {
        if !valid_id(id) {
            return Err("invalid adapter id".into());
        }
        let sha256 = hex(&Sha256::digest(weights));
        let p = self.root.join("adapters").join(format!("{id}.nxdbp"));
        write_single_seg(&p, "adapter/weights", SegmentKind::Extent, "adapter_id", id, weights)?;
        let mut cat = self.load_cat()?;
        let meta = AdapterMeta {
            id: id.to_string(),
            tags,
            sha256,
        };
        cat.adapters.insert(id.to_string(), meta.clone());
        fs::write(
            self.catalog_path(),
            serde_json::to_vec(&cat).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        Ok(meta)
    }

    /// Picks adapters matching `prompt` tags, ranked by tag overlap.
    pub fn pick_adapters(&self, prompt: &str, limit: usize) -> Result<Vec<AdapterMeta>, String> {
        let cat = self.load_cat()?;
        let low = prompt.to_ascii_lowercase();
        let mut scored: Vec<(usize, AdapterMeta)> = cat
            .adapters
            .into_values()
            .filter_map(|m| {
                let hits = m.tags.iter().filter(|t| low.contains(&t.to_ascii_lowercase())).count();
                (hits > 0).then_some((hits, m))
            })
            .collect();
        scored.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.id.cmp(&b.1.id)));
        Ok(scored.into_iter().take(limit.clamp(1, 16)).map(|(_, m)| m).collect())
    }

    fn latent_key(model: &str, prompt: &str, seed: u64, step: u32) -> String {
        let mut h = Sha256::new();
        h.update(model.as_bytes());
        h.update(b"\0");
        h.update(prompt.as_bytes());
        h.update(b"\0");
        h.update(seed.to_le_bytes());
        h.update(step.to_le_bytes());
        hex(&h.finalize())
    }

    pub fn put_latent(&self, model: &str, prompt: &str, seed: u64, step: u32, latent: &[u8]) -> Result<String, String> {
        let key = Self::latent_key(model, prompt, seed, step);
        let p = self.root.join("latents").join(format!("{key}.nxdbp"));
        write_single_seg(&p, "diffusion/latent", SegmentKind::Cache, "latent_key", &key, latent)?;
        Ok(key)
    }

    pub fn get_latent(
        &self,
        model: &str,
        prompt: &str,
        seed: u64,
        step: u32,
        max_len: u64,
    ) -> Result<Option<Vec<u8>>, String> {
        let key = Self::latent_key(model, prompt, seed, step);
        let p = self.root.join("latents").join(format!("{key}.nxdbp"));
        if !p.is_file() {
            return Ok(None);
        }
        read_single_seg(&p, "diffusion/latent", max_len).map(Some)
    }
}

// -----------------------------------------------------------------------------
// NXDB-42: Vision & audio encoder output cache
// -----------------------------------------------------------------------------

pub struct VisionCache {
    root: PathBuf,
}

impl VisionCache {
    pub fn open(root: &Path) -> Result<Self, String> {
        fs::create_dir_all(root.join("vision_cache")).map_err(|e| e.to_string())?;
        Ok(Self {
            root: root.to_path_buf(),
        })
    }

    fn cache_key(encoder_id: &str, input_bytes: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(encoder_id.as_bytes());
        h.update(b"\0");
        h.update(input_bytes);
        hex(&h.finalize())
    }

    pub fn put(&self, encoder_id: &str, input_bytes: &[u8], encoded_tokens: &[u8]) -> Result<String, String> {
        if !valid_id(encoder_id) {
            return Err("invalid encoder_id".into());
        }
        let key = Self::cache_key(encoder_id, input_bytes);
        let p = self.root.join("vision_cache").join(format!("{key}.nxdbp"));
        write_single_seg(
            &p,
            "vision/tokens",
            SegmentKind::Cache,
            "encoder_id",
            encoder_id,
            encoded_tokens,
        )?;
        Ok(key)
    }

    pub fn get(&self, encoder_id: &str, input_bytes: &[u8], max_len: u64) -> Result<Option<Vec<u8>>, String> {
        if !valid_id(encoder_id) {
            return Err("invalid encoder_id".into());
        }
        let key = Self::cache_key(encoder_id, input_bytes);
        let p = self.root.join("vision_cache").join(format!("{key}.nxdbp"));
        if !p.is_file() {
            return Ok(None);
        }
        read_single_seg(&p, "vision/tokens", max_len).map(Some)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(n: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nxdb-fam-{n}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn ssm_ternary_diffusion_and_vision_stores_round_trip() {
        let d = tmp("all");

        // 1. SSM snapshot
        let ssm = SsmStateStore::open(&d).unwrap();
        ssm.save_snapshot("sess-1", 42, b"mamba-hidden-state-v1").unwrap();
        assert_eq!(ssm.load_snapshot("sess-1", 42, 4096).unwrap(), b"mamba-hidden-state-v1");

        // 2. Ternary 2-bit packed
        let trits = vec![-1i8, 0, 1, -1, 1, 0, 0, 1, -1];
        let tp = d.join("ternary.nxdbp");
        save_ternary_tensor(&tp, &trits).unwrap();
        assert_eq!(load_ternary_tensor(&tp, 4096).unwrap(), trits);

        // 3. Diffusion adapter router + latent cache
        let diff = DiffusionStore::open(&d).unwrap();
        diff.register_adapter("anime-lora", vec!["anime".into(), "cel-shaded".into()], b"lora-1")
            .unwrap();
        diff.register_adapter(
            "photo-lora",
            vec!["photorealistic".into(), "portrait".into()],
            b"lora-2",
        )
        .unwrap();
        let picks = diff.pick_adapters("draw an anime castle", 2).unwrap();
        assert_eq!(picks.len(), 1);
        assert_eq!(picks[0].id, "anime-lora");

        diff.put_latent("sdxl", "anime castle", 7, 15, b"latent-bytes").unwrap();
        assert_eq!(
            diff.get_latent("sdxl", "anime castle", 7, 15, 4096).unwrap().as_deref(),
            Some(&b"latent-bytes"[..])
        );
        assert!(diff.get_latent("sdxl", "anime castle", 8, 15, 4096).unwrap().is_none());

        // 4. Vision encoder cache
        let vc = VisionCache::open(&d).unwrap();
        assert!(vc.get("qwen2vl", b"png-bytes", 4096).unwrap().is_none());
        vc.put("qwen2vl", b"png-bytes", b"soft-tokens").unwrap();
        assert_eq!(
            vc.get("qwen2vl", b"png-bytes", 4096).unwrap().as_deref(),
            Some(&b"soft-tokens"[..])
        );

        let _ = fs::remove_dir_all(&d);
    }

    /// Every store takes data of any size over one chunk and gives it back (found 2026-12-26: only exact powers of two
    /// were taken, and the parts of an ONNX graph or of audio ended at about 3 MB).
    #[test]
    fn stores_take_data_of_any_size() {
        let d = tmp("sizes");
        let ssm = SsmStateStore::open(&d).unwrap();
        let onnx = OnnxGraphExecutor::open(&d).unwrap();
        let audio = AudioExecutor::open(&d).unwrap();
        for (i, len) in [0usize, 1, 1 << 20, (1 << 20) + 1, 3_000_001, (9 << 20) + 7]
            .into_iter()
            .enumerate()
        {
            let data: Vec<u8> = (0..len).map(|b| (b % 251) as u8).collect();
            ssm.save_snapshot("s", i as u64, &data).unwrap();
            assert!(ssm.load_snapshot("s", i as u64, 16 << 20).unwrap() == data, "{len}");
            onnx.put_initializer(&format!("w{i}"), &data).unwrap();
            assert!(
                onnx.get_initializer(&format!("w{i}"), 16 << 20).unwrap() == data,
                "{len}"
            );
            audio.put_frame("c", i as u64, &data).unwrap();
            assert!(
                audio.get_frame("c", i as u64, 16 << 20).unwrap().unwrap() == data,
                "{len}"
            );
        }
        // 5,000,001 values take 1.25 MB packed.
        let trits: Vec<i8> = (0..5_000_001).map(|i| (i % 3) as i8 - 1).collect();
        save_ternary_tensor(&d.join("t.nxdbp"), &trits).unwrap();
        assert!(load_ternary_tensor(&d.join("t.nxdbp"), 16 << 20).unwrap() == trits);
        let _ = fs::remove_dir_all(&d);
    }

    /// The other stores that keep a whole block of data in one segment had the same limit, or a fixed space for the hashes.
    #[test]
    fn the_sister_stores_take_data_of_any_size_too() {
        let d = tmp("sisters");
        let data: Vec<u8> = (0..3_000_001u32).map(|b| (b % 251) as u8).collect();
        let mut shared = crate::sharing::SharedStore::open(&d.join("shared")).unwrap();
        shared.register_model("m", &[("w", &data)]).unwrap();
        assert!(shared.read_item("m", "w", 16 << 20).unwrap() == data);
        let many: Vec<(String, &[u8])> = (0..1500).map(|i| (format!("t{i}"), &data[i..i + 9])).collect();
        let mut tensors: Vec<(&str, &[u8])> = many.iter().map(|(n, b)| (n.as_str(), *b)).collect();
        tensors.push(("big", &data));
        let b = crate::bundle::BundleStore::open(&d.join("bundle")).unwrap();
        let r = b
            .derive_linked("out", "merge", Vec::new(), true, &[], &tensors)
            .unwrap();
        assert_eq!(r.written_tensors, 1501);
        let caps = crate::self_train::GrowthCaps {
            max_param_growth: 1,
            max_storage_bytes: 16 << 20,
            wear_budget_bytes: 16 << 20,
        };
        let st = crate::self_train::SelfTrainStore::open(&d.join("train")).unwrap();
        assert_eq!(
            st.commit_generation("a", "c", 1, &data, true, caps).unwrap().bytes,
            3_000_001
        );
        let text = "word ".repeat(300_000);
        let nb = crate::notebook::NotebookStore::open(&d.join("nb")).unwrap();
        nb.add_source("s", "title", "origin", &text).unwrap();
        let le = crate::lessons::LessonStore::open(&d.join("lessons")).unwrap();
        le.record_raw_error("e", "cargo", "sig", "raw", 1).unwrap();
        le.distill_lesson("e", "l", "topic", &text, "fix", 2).unwrap();
        // An image and a cached entry as large as the caps of their stores allow.
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        png.resize(9 << 20, 7);
        let im = crate::vision::ImageStore::open(&d.join("img"), 32 << 20, 4).unwrap();
        let id = im.put(&png, "camera").unwrap();
        assert!(im.get(&id).unwrap() == png);
        let limits = crate::imagegen::CacheLimits {
            max_total_bytes: 256 << 20,
            max_entry_bytes: 128 << 20,
        };
        let mut c = crate::imagegen::KeyedCache::open(&d.join("cache"), limits).unwrap();
        let key = "a".repeat(64);
        for len in [(4 << 20) - 1, 120 << 20] {
            c.put(&key, &vec![5; len], BTreeMap::new()).unwrap();
            assert_eq!(c.get(&key).unwrap().0.len(), len);
        }
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn nxdb14_to_17_onnx_graph_audio_and_jepa_executors() {
        let d = tmp("exec14_17");
        // NXDB-14: ONNX graph initializer store
        let onnx = OnnxGraphExecutor::open(&d).unwrap();
        onnx.put_initializer("conv1.weight", &[1, 2, 3, 4]).unwrap();
        assert_eq!(onnx.get_initializer("conv1.weight", 4096).unwrap(), vec![1, 2, 3, 4]);

        // NXDB-15: Graph/spatial CSR reachability
        let mut g = GraphSpatialExecutor::default();
        g.add_edge(0, 1);
        g.add_edge(1, 2);
        assert_eq!(g.two_hop(0), vec![2]);

        // NXDB-16: Audio codec frame store
        let audio = AudioExecutor::open(&d).unwrap();
        audio.put_frame("dac-16k", 0, b"audio-tokens-0").unwrap();
        assert_eq!(
            audio.get_frame("dac-16k", 0, 4096).unwrap().as_deref(),
            Some(&b"audio-tokens-0"[..])
        );

        // NXDB-17: JEPA latent prediction study
        let mse_latent = JepaLatentStudy::mse(&[0.5, 0.5], &[0.52, 0.48]);
        let mse_pixel = JepaLatentStudy::mse(&[0.5, 0.5], &[0.9, 0.1]);
        assert!(mse_latent < mse_pixel);

        let _ = fs::remove_dir_all(&d);
    }
}

/// NXDB-14: ONNX graph initializer partition store.
pub struct OnnxGraphExecutor {
    root: PathBuf,
}

impl OnnxGraphExecutor {
    pub fn open(dir: &Path) -> Result<Self, String> {
        let root = dir.join("onnx");
        fs::create_dir_all(&root).map_err(|e| format!("create onnx dir: {e}"))?;
        Ok(Self { root })
    }
    pub fn put_initializer(&self, name: &str, bytes: &[u8]) -> Result<(), String> {
        let key = hex(&Sha256::digest(name.as_bytes()));
        let p = self.root.join(format!("{key}.nxdbp"));
        let room = manifest_room(4096, bytes.len() as u64, MIN_CHUNK);
        let mut w = PartitionWriter::create(&p, MIN_CHUNK, room).map_err(|e| e.to_string())?;
        w.add_segment(
            "onnx/init",
            SegmentKind::Extent,
            BTreeMap::new(),
            &mut &bytes[..],
            bytes.len() as u64,
        )
        .map_err(|e| e.to_string())?;
        w.finish().map_err(|e| e.to_string())?;
        Ok(())
    }
    pub fn get_initializer(&self, name: &str, max_bytes: u64) -> Result<Vec<u8>, String> {
        let key = hex(&Sha256::digest(name.as_bytes()));
        let p = self.root.join(format!("{key}.nxdbp"));
        let mut r = PartitionReader::open(&p).map_err(|e| e.to_string())?;
        r.verify_all().map_err(|e| e.to_string())?;
        let len = r
            .manifest()
            .segments
            .iter()
            .find(|s| s.name == "onnx/init")
            .map(|s| s.length)
            .ok_or("missing onnx/init")?;
        r.read_range("onnx/init", 0, len, max_bytes).map_err(|e| e.to_string())
    }
}

/// NXDB-15: Graph & spatial CSR adjacency executor.
#[derive(Debug, Default)]
pub struct GraphSpatialExecutor {
    adj: BTreeMap<usize, Vec<usize>>,
}

impl GraphSpatialExecutor {
    pub fn add_edge(&mut self, src: usize, dst: usize) {
        self.adj.entry(src).or_default().push(dst);
    }
    pub fn two_hop(&self, src: usize) -> Vec<usize> {
        let mut out = Vec::new();
        if let Some(n1) = self.adj.get(&src) {
            for u in n1 {
                if let Some(n2) = self.adj.get(u) {
                    out.extend_from_slice(n2);
                }
            }
        }
        out.sort_unstable();
        out.dedup();
        out
    }
}

/// NXDB-16: Audio codec/token frame partition store.
pub struct AudioExecutor {
    root: PathBuf,
}

impl AudioExecutor {
    pub fn open(dir: &Path) -> Result<Self, String> {
        let root = dir.join("audio");
        fs::create_dir_all(&root).map_err(|e| format!("create audio dir: {e}"))?;
        Ok(Self { root })
    }
    pub fn put_frame(&self, codec: &str, frame_idx: u64, bytes: &[u8]) -> Result<(), String> {
        let key = hex(&Sha256::digest(format!("{codec}:{frame_idx}").as_bytes()));
        let p = self.root.join(format!("{key}.nxdbp"));
        let room = manifest_room(4096, bytes.len() as u64, MIN_CHUNK);
        let mut w = PartitionWriter::create(&p, MIN_CHUNK, room).map_err(|e| e.to_string())?;
        w.add_segment(
            "audio/frame",
            SegmentKind::Extent,
            BTreeMap::new(),
            &mut &bytes[..],
            bytes.len() as u64,
        )
        .map_err(|e| e.to_string())?;
        w.finish().map_err(|e| e.to_string())?;
        Ok(())
    }
    pub fn get_frame(&self, codec: &str, frame_idx: u64, max_bytes: u64) -> Result<Option<Vec<u8>>, String> {
        let key = hex(&Sha256::digest(format!("{codec}:{frame_idx}").as_bytes()));
        let p = self.root.join(format!("{key}.nxdbp"));
        if !p.exists() {
            return Ok(None);
        }
        let mut r = PartitionReader::open(&p).map_err(|e| e.to_string())?;
        r.verify_all().map_err(|e| e.to_string())?;
        let len = r
            .manifest()
            .segments
            .iter()
            .find(|s| s.name == "audio/frame")
            .map(|s| s.length)
            .ok_or("missing audio/frame")?;
        r.read_range("audio/frame", 0, len, max_bytes)
            .map(Some)
            .map_err(|e| e.to_string())
    }
}

/// NXDB-17: JEPA latent-space prediction error study helper.
pub struct JepaLatentStudy;

impl JepaLatentStudy {
    pub fn mse(pred: &[f32], target: &[f32]) -> f64 {
        if pred.is_empty() || pred.len() != target.len() {
            return f64::INFINITY;
        }
        pred.iter()
            .zip(target.iter())
            .map(|(&a, &b)| {
                let d = (a - b) as f64;
                d * d
            })
            .sum::<f64>()
            / pred.len() as f64
    }
}

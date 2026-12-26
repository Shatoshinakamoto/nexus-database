// =============================================================================
// File: crates/nxdb/src/vision.rs
// Purpose: NXDB-42, vision inputs (plan section 2.10). Three parts on partitions:
//            1. `ImageStore`     images and video frames as content-hash-addressed one-segment partitions
//                                (`<root>/<2 hex>/<sha256>.nxdbp`); the same bytes are stored once;
//            2. `EncoderCache`   vision-encoder output keyed by SHA-256 of (encoder id, image hash), built on
//                                imagegen::KeyedCache (byte caps, oldest-first eviction, chunk-verified reads);
//            3. `EmbeddingIndex` image-embedding lookup: cosine top-k over unit vectors, f32 or int8 (switchable
//                                accuracy / bytes choice), saved as a partition.
// Inputs:  image bytes (UNTRUSTED uploads, downloads, frames), encoder ids, vectors from the runtime (opaque).
// Outputs: new files only; ids are hex hashes.
// Trust boundary: this crate NEVER decodes an image (no image parser, no EXIF, no ICC: CWE-502, CWE-787, CWE-1284).
//          It reads at most 16 bytes to name the format by magic number and refuses anything else, so a text or
//          executable file cannot enter the store under an image id.
// Security controls: per-image and total byte caps (CWE-400, NIST SC-5); id = SHA-256 of the content, checked as
//          64 lowercase hex before any path use (CWE-22); chunk-verified reads plus a content re-hash on `get`
//          (NIST SI-7); atomic write (partition writer temp + rename); embedding dimension, count and NaN / infinity
//          checks; encoder ids restricted to `[A-Za-z0-9._:+/-]{1,128}`.
// Dependencies: partition.rs, imagegen.rs (KeyedCache); sha2 (pinned). No new dependency.
// =============================================================================

use crate::imagegen::{CacheLimits, KeyedCache};
use crate::partition::{hex, manifest_room, PartitionReader, PartitionWriter, SegmentKind, MIN_CHUNK};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

fn err(m: &str) -> String {
    format!("vision: {m}")
}

/// Image container kinds recognised by magic number only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageKind {
    Png,
    Jpeg,
    Gif,
    Webp,
    Bmp,
}

impl ImageKind {
    /// Lower-case format name.
    pub fn name(self) -> &'static str {
        match self {
            ImageKind::Png => "png",
            ImageKind::Jpeg => "jpeg",
            ImageKind::Gif => "gif",
            ImageKind::Webp => "webp",
            ImageKind::Bmp => "bmp",
        }
    }
}

/// Names the container by its first bytes; `None` when it is not one of the five. No decoding.
/// SECURITY: looks at 12 bytes at most; a match proves nothing about the rest of the file, which is stored opaque.
pub fn sniff(b: &[u8]) -> Option<ImageKind> {
    if b.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some(ImageKind::Png)
    } else if b.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some(ImageKind::Jpeg)
    } else if b.starts_with(b"GIF87a") || b.starts_with(b"GIF89a") {
        Some(ImageKind::Gif)
    } else if b.len() >= 12 && &b[..4] == b"RIFF" && &b[8..12] == b"WEBP" {
        Some(ImageKind::Webp)
    } else if b.starts_with(b"BM") && b.len() >= 14 {
        Some(ImageKind::Bmp)
    } else {
        None
    }
}

fn valid_id(k: &str) -> bool {
    k.len() == 64 && k.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// SHA-256 of `bytes` as 64 hex characters (the image id).
pub fn image_id(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

// ---------------------------------------------------------------------------------------------------------------
// 1. ImageStore
// ---------------------------------------------------------------------------------------------------------------

/// Content-addressed image / frame store.
pub struct ImageStore {
    root: PathBuf,
    /// Largest image accepted (bytes).
    pub max_image_bytes: u64,
    /// Most images accepted in the store.
    pub max_images: usize,
}

impl ImageStore {
    /// Opens (creating) the store folder.
    pub fn open(root: &Path, max_image_bytes: u64, max_images: usize) -> Result<ImageStore, String> {
        std::fs::create_dir_all(root).map_err(|_| err("cannot create the store folder"))?;
        Ok(ImageStore {
            root: root.to_path_buf(),
            max_image_bytes,
            max_images,
        })
    }

    fn path(&self, id: &str) -> PathBuf {
        self.root.join(&id[..2]).join(format!("{id}.nxdbp"))
    }

    /// Number of stored images (counted from disk).
    pub fn count(&self) -> usize {
        let mut n = 0;
        if let Ok(rd) = std::fs::read_dir(&self.root) {
            for sub in rd.flatten() {
                if sub.file_type().map(|t| t.is_dir()).unwrap_or(false) && sub.file_name().len() == 2 {
                    n += std::fs::read_dir(sub.path())
                        .map(|r| {
                            r.flatten()
                                .filter(|f| f.file_name().to_string_lossy().ends_with(".nxdbp"))
                                .count()
                        })
                        .unwrap_or(0);
                }
            }
        }
        n
    }

    /// True when the id is stored.
    pub fn contains(&self, id: &str) -> bool {
        valid_id(id) && self.path(id).is_file()
    }

    /// Stores an image (or frame) and returns its id; storing the same bytes again is a no-op that returns the same id.
    ///
    /// # Errors
    /// Empty or oversized input, a format that magic bytes do not name, or a full store.
    /// SECURITY: size and magic are checked before any write; the id is derived from the content, never supplied.
    pub fn put(&self, bytes: &[u8], source: &str) -> Result<String, String> {
        if bytes.is_empty() || bytes.len() as u64 > self.max_image_bytes {
            return Err(err("image empty or larger than the cap"));
        }
        let kind = sniff(bytes).ok_or_else(|| err("not a recognised image container"))?;
        let id = image_id(bytes);
        let path = self.path(&id);
        if path.is_file() {
            return Ok(id);
        }
        if self.count() >= self.max_images {
            return Err(err("image store is full"));
        }
        std::fs::create_dir_all(path.parent().expect("has parent")).map_err(|_| err("cannot create folder"))?;
        // Room for the hash of every chunk: a fixed 4 KiB held an image of about 3 MB, whatever the cap allows.
        let room = manifest_room(4096, bytes.len() as u64, MIN_CHUNK);
        let mut w = PartitionWriter::create_replacing(&path, MIN_CHUNK, room).map_err(|e| e.to_string())?;
        w.set_attr("image_store", "nxdb-image-v1");
        let mut a = BTreeMap::new();
        a.insert("format".to_string(), kind.name().to_string());
        a.insert("sha256".to_string(), id.clone());
        // SECURITY: the source label is bounded and restricted so it cannot smuggle control characters (CWE-117).
        let src: String = source
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || "._:+/- ".contains(*c))
            .take(128)
            .collect();
        a.insert("source".to_string(), src);
        w.add_segment("image", SegmentKind::Extent, a, &mut &bytes[..], bytes.len() as u64)
            .map_err(|e| e.to_string())?;
        w.finish().map_err(|e| e.to_string())?;
        Ok(id)
    }

    /// Reads an image back: chunk-verified by the partition and re-hashed against its id.
    pub fn get(&self, id: &str) -> Result<Vec<u8>, String> {
        if !valid_id(id) {
            return Err(err("bad image id"));
        }
        let mut r = PartitionReader::open(&self.path(id)).map_err(|e| e.to_string())?;
        let seg = r.segment("image").ok_or_else(|| err("no image segment"))?;
        if seg.length > self.max_image_bytes {
            return Err(err("stored image larger than the cap"));
        }
        let mut out = Vec::with_capacity(seg.length as usize);
        r.copy_segment("image", &mut out).map_err(|e| e.to_string())?;
        if image_id(&out) != id {
            return Err(err("content hash differs from the id"));
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// 2. EncoderCache
// ---------------------------------------------------------------------------------------------------------------

/// Cache of vision-encoder outputs (patch embeddings, projected tokens) keyed by (encoder id, image id).
pub struct EncoderCache {
    cache: KeyedCache,
}

impl EncoderCache {
    /// Opens (creating) the cache folder.
    pub fn open(dir: &Path, limits: CacheLimits) -> Result<EncoderCache, String> {
        Ok(EncoderCache {
            cache: KeyedCache::open(dir, limits)?,
        })
    }

    /// Key for (encoder, image id). SECURITY: length-prefixed fields; the encoder id charset is checked.
    pub fn key(encoder: &str, image: &str) -> Result<String, String> {
        if encoder.is_empty()
            || encoder.len() > 128
            || !encoder
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._:+/-".contains(&c))
        {
            return Err(err("encoder id not allowed"));
        }
        if !valid_id(image) {
            return Err(err("bad image id"));
        }
        let mut h = Sha256::new();
        h.update(b"nxdb-enc-cache-v1");
        for f in [encoder.as_bytes(), image.as_bytes()] {
            h.update((f.len() as u64).to_le_bytes());
            h.update(f);
        }
        Ok(hex(&h.finalize()))
    }

    /// Stores an encoder output.
    pub fn put(&mut self, encoder: &str, image: &str, output: &[u8]) -> Result<(), String> {
        let mut a = BTreeMap::new();
        a.insert("encoder".to_string(), encoder.to_string());
        a.insert("image".to_string(), image.to_string());
        self.cache.put(&Self::key(encoder, image)?, output, a).map(|_| ())
    }

    /// Looks an output up; `None` on a miss or a corrupt entry.
    pub fn get(&mut self, encoder: &str, image: &str) -> Option<Vec<u8>> {
        self.cache.get(&Self::key(encoder, image).ok()?).map(|(b, _)| b)
    }

    /// Returns the cached output or computes, stores and returns it. The bool is true on a hit.
    pub fn get_or_compute<F: FnOnce() -> Vec<u8>>(
        &mut self,
        encoder: &str,
        image: &str,
        f: F,
    ) -> Result<(Vec<u8>, bool), String> {
        if let Some(b) = self.get(encoder, image) {
            return Ok((b, true));
        }
        let out = f();
        self.put(encoder, image, &out)?;
        Ok((out, false))
    }

    /// Counters of the underlying cache.
    pub fn counters(&self) -> crate::imagegen::CacheCounters {
        self.cache.counters
    }
}

// ---------------------------------------------------------------------------------------------------------------
// 3. EmbeddingIndex
// ---------------------------------------------------------------------------------------------------------------

/// Storage of the vectors: exact f32 or int8 (4x smaller, small cosine error). A switchable accuracy / bytes choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Precision {
    F32,
    Int8,
}

/// Most vectors and most dimensions accepted.
pub const MAX_VECTORS: usize = 4_000_000;
pub const MAX_DIM: usize = 8192;

/// Cosine top-k over unit vectors (exact scan).
pub struct EmbeddingIndex {
    dim: usize,
    precision: Precision,
    ids: Vec<String>,
    f: Vec<f32>,
    q: Vec<i8>,
}

impl EmbeddingIndex {
    /// New empty index.
    pub fn new(dim: usize, precision: Precision) -> Result<EmbeddingIndex, String> {
        if dim == 0 || dim > MAX_DIM {
            return Err(err("dimension out of range"));
        }
        Ok(EmbeddingIndex {
            dim,
            precision,
            ids: Vec::new(),
            f: Vec::new(),
            q: Vec::new(),
        })
    }

    /// Number of vectors.
    pub fn len(&self) -> usize {
        self.ids.len()
    }

    /// True when empty.
    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }

    /// Bytes held by the vectors.
    pub fn vector_bytes(&self) -> usize {
        self.f.len() * 4 + self.q.len()
    }

    fn unit(&self, v: &[f32]) -> Result<Vec<f32>, String> {
        if v.len() != self.dim || v.iter().any(|x| !x.is_finite()) {
            return Err(err("vector has the wrong length or a non-finite value"));
        }
        let n = v.iter().map(|x| x * x).sum::<f32>().sqrt();
        if n < 1e-12 {
            return Err(err("zero vector"));
        }
        Ok(v.iter().map(|x| x / n).collect())
    }

    /// Adds a vector under an image id (normalised on the way in).
    pub fn add(&mut self, id: &str, v: &[f32]) -> Result<(), String> {
        if !valid_id(id) {
            return Err(err("bad image id"));
        }
        if self.ids.len() >= MAX_VECTORS {
            return Err(err("index is full"));
        }
        let u = self.unit(v)?;
        match self.precision {
            Precision::F32 => self.f.extend_from_slice(&u),
            // unit components are in [-1, 1]; scale 127
            Precision::Int8 => self
                .q
                .extend(u.iter().map(|x| (x * 127.0).round().clamp(-127.0, 127.0) as i8)),
        }
        self.ids.push(id.to_string());
        Ok(())
    }

    /// The k most similar ids with cosine scores, best first. `k` is capped at 1000.
    pub fn top_k(&self, query: &[f32], k: usize) -> Result<Vec<(String, f32)>, String> {
        let q = self.unit(query)?;
        let k = k.clamp(1, 1000).min(self.ids.len().max(1));
        let mut scored: Vec<(f32, usize)> = (0..self.ids.len())
            .map(|i| {
                let s = match self.precision {
                    Precision::F32 => self.f[i * self.dim..(i + 1) * self.dim]
                        .iter()
                        .zip(&q)
                        .map(|(a, b)| a * b)
                        .sum(),
                    Precision::Int8 => {
                        self.q[i * self.dim..(i + 1) * self.dim]
                            .iter()
                            .zip(&q)
                            .map(|(&a, b)| a as f32 * b)
                            .sum::<f32>()
                            / 127.0
                    }
                };
                (s, i)
            })
            .collect();
        scored.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
        Ok(scored
            .into_iter()
            .take(k)
            .map(|(s, i)| (self.ids[i].clone(), s))
            .collect())
    }

    /// Saves the index as one partition (`meta` attrs, `ids`, `vectors`). Refuses to overwrite.
    pub fn save(&self, dest: &Path) -> Result<(), String> {
        let ids = self.ids.concat();
        let vb: Vec<u8> = match self.precision {
            Precision::F32 => self.f.iter().flat_map(|x| x.to_le_bytes()).collect(),
            Precision::Int8 => self.q.iter().map(|&x| x as u8).collect(),
        };
        let room = crate::partition::manifest_room(4096, (ids.len() + vb.len()) as u64 + (2 << 20), 1 << 20);
        let mut w = PartitionWriter::create(dest, 1 << 20, room).map_err(|e| e.to_string())?;
        w.set_attr("index_format", "nxdb-imgindex-v1");
        w.set_attr("dim", &self.dim.to_string());
        w.set_attr(
            "precision",
            if self.precision == Precision::F32 {
                "f32"
            } else {
                "int8"
            },
        );
        w.add_segment(
            "ids",
            SegmentKind::Meta,
            BTreeMap::new(),
            &mut ids.as_bytes(),
            ids.len() as u64,
        )
        .map_err(|e| e.to_string())?;
        w.add_segment(
            "vectors",
            SegmentKind::Extent,
            BTreeMap::new(),
            &mut &vb[..],
            vb.len() as u64,
        )
        .map_err(|e| e.to_string())?;
        w.finish().map(|_| ()).map_err(|e| e.to_string())
    }

    /// Loads a saved index (chunk-verified; sizes cross-checked before use).
    pub fn load(path: &Path) -> Result<EmbeddingIndex, String> {
        let mut r = PartitionReader::open(path).map_err(|e| e.to_string())?;
        let attr = |k: &str| r.manifest().attrs.get(k).cloned();
        if attr("index_format").as_deref() != Some("nxdb-imgindex-v1") {
            return Err(err("not an image index"));
        }
        let dim: usize = attr("dim").and_then(|d| d.parse().ok()).ok_or_else(|| err("bad dim"))?;
        let precision = match attr("precision").as_deref() {
            Some("f32") => Precision::F32,
            Some("int8") => Precision::Int8,
            _ => return Err(err("bad precision")),
        };
        let mut ix = EmbeddingIndex::new(dim, precision)?;
        let ids_len = r.segment("ids").ok_or_else(|| err("no ids"))?.length;
        let vec_len = r.segment("vectors").ok_or_else(|| err("no vectors"))?.length;
        let n = (ids_len / 64) as usize;
        let per = dim as u64 * if precision == Precision::F32 { 4 } else { 1 };
        // SECURITY: counts are cross-checked before any allocation sized from them (CWE-190, CWE-400).
        if ids_len % 64 != 0 || n > MAX_VECTORS || vec_len != n as u64 * per {
            return Err(err("index sizes disagree"));
        }
        let mut ib = Vec::new();
        r.copy_segment("ids", &mut ib).map_err(|e| e.to_string())?;
        let mut vb = Vec::new();
        r.copy_segment("vectors", &mut vb).map_err(|e| e.to_string())?;
        for c in ib.chunks_exact(64) {
            let s = std::str::from_utf8(c).map_err(|_| err("bad id"))?;
            if !valid_id(s) {
                return Err(err("bad id"));
            }
            ix.ids.push(s.to_string());
        }
        match precision {
            Precision::F32 => {
                ix.f = vb
                    .chunks_exact(4)
                    .map(|b| f32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                    .collect();
                if ix.f.iter().any(|x| !x.is_finite()) {
                    return Err(err("non-finite vector value"));
                }
            }
            Precision::Int8 => ix.q = vb.iter().map(|&x| x as i8).collect(),
        }
        Ok(ix)
    }
}

/// Deterministic xorshift for fixtures (not for secrets).
fn xs(s: &mut u64) -> u64 {
    *s ^= *s << 13;
    *s ^= *s >> 7;
    *s ^= *s << 17;
    *s
}

fn gauss(s: &mut u64) -> f32 {
    // sum of 12 uniforms minus 6: close enough to normal for a fixture
    (0..12).map(|_| (xs(s) >> 11) as f32 / (1u64 << 53) as f32).sum::<f32>() - 6.0
}

/// Synthetic clustered recall measurement: `clusters` centres in `dim` dimensions, `per` images each with noise
/// `sigma`; each probe is a fresh noisy draw from a random cluster. Recall@k = share of the k results that belong to
/// the probe's cluster (the ideal is min(k, per) / k). Returns (recall, queries). Fixture, not product data.
pub fn synthetic_recall(
    precision: Precision,
    dim: usize,
    clusters: usize,
    per: usize,
    sigma: f32,
    k: usize,
    probes: usize,
) -> Result<(f64, usize), String> {
    let mut s = 0x9E37_79B9_7F4A_7C15u64;
    let centres: Vec<Vec<f32>> = (0..clusters)
        .map(|_| (0..dim).map(|_| gauss(&mut s)).collect())
        .collect();
    let mut ix = EmbeddingIndex::new(dim, precision)?;
    let mut owner: BTreeMap<String, usize> = BTreeMap::new();
    for (c, ctr) in centres.iter().enumerate() {
        for j in 0..per {
            let v: Vec<f32> = ctr.iter().map(|x| x + sigma * gauss(&mut s)).collect();
            let id = image_id(format!("img-{c}-{j}").as_bytes());
            ix.add(&id, &v)?;
            owner.insert(id, c);
        }
    }
    let mut hit = 0usize;
    let mut want = 0usize;
    for _ in 0..probes {
        let c = (xs(&mut s) % clusters as u64) as usize;
        let q: Vec<f32> = centres[c].iter().map(|x| x + sigma * gauss(&mut s)).collect();
        let res = ix.top_k(&q, k)?;
        hit += res.iter().filter(|(id, _)| owner[id] == c).count();
        want += k.min(per);
    }
    Ok((hit as f64 / want as f64, probes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "nxdb-vis-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn png(n: u8) -> Vec<u8> {
        let mut v = b"\x89PNG\r\n\x1a\n".to_vec();
        v.extend((0..200).map(|i| (i as u8).wrapping_mul(n)));
        v
    }

    #[test]
    fn sniff_names_formats_and_refuses_others() {
        assert_eq!(sniff(&png(1)), Some(ImageKind::Png));
        assert_eq!(sniff(&[0xFF, 0xD8, 0xFF, 0xE0]), Some(ImageKind::Jpeg));
        assert_eq!(sniff(b"GIF89a.."), Some(ImageKind::Gif));
        assert_eq!(sniff(b"RIFF\0\0\0\0WEBPVP8 "), Some(ImageKind::Webp));
        assert_eq!(sniff(b"MZ\x90\0"), None);
        assert_eq!(sniff(b"<svg onload=x>"), None);
        assert_eq!(sniff(b""), None);
    }

    #[test]
    fn store_dedups_verifies_and_caps() {
        let d = tmp("store");
        let s = ImageStore::open(&d.join("s"), 1000, 2).unwrap();
        let a = s.put(&png(1), "test").unwrap();
        assert_eq!(s.put(&png(1), "other").unwrap(), a);
        assert_eq!(s.count(), 1);
        assert_eq!(s.get(&a).unwrap(), png(1));
        assert!(s.put(b"not an image at all", "x").is_err());
        assert!(s.put(&vec![0x89; 2000], "x").is_err());
        s.put(&png(2), "t").unwrap();
        assert!(s.put(&png(3), "t").is_err(), "full");
        assert!(s.get("../../etc/passwd").is_err());
        // corrupt a stored file: get must fail, never return wrong bytes
        let p = s.path(&a);
        let mut raw = std::fs::read(&p).unwrap();
        raw[100] ^= 0xFF;
        std::fs::write(&p, raw).unwrap();
        assert!(s.get(&a).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn encoder_cache_hits_and_isolates_encoders() {
        let d = tmp("enc");
        let mut c = EncoderCache::open(
            &d.join("c"),
            CacheLimits {
                max_entry_bytes: 1 << 20,
                max_total_bytes: 1 << 22,
            },
        )
        .unwrap();
        let img = image_id(b"a");
        let (o1, hit1) = c.get_or_compute("clip-b", &img, || vec![1, 2, 3]).unwrap();
        let (o2, hit2) = c.get_or_compute("clip-b", &img, || vec![9]).unwrap();
        assert!(!hit1 && hit2 && o1 == o2);
        assert!(c.get("siglip", &img).is_none());
        assert!(EncoderCache::key("bad id!", &img).is_err());
        assert!(EncoderCache::key("clip", "xyz").is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn index_topk_save_load_and_hostile_input() {
        let d = tmp("idx");
        let mut ix = EmbeddingIndex::new(4, Precision::F32).unwrap();
        let (a, b) = (image_id(b"a"), image_id(b"b"));
        ix.add(&a, &[1.0, 0.0, 0.0, 0.0]).unwrap();
        ix.add(&b, &[0.0, 1.0, 0.0, 0.0]).unwrap();
        assert_eq!(ix.top_k(&[0.9, 0.1, 0.0, 0.0], 1).unwrap()[0].0, a);
        assert!(ix.add(&a, &[f32::NAN, 0.0, 0.0, 0.0]).is_err());
        assert!(ix.add(&a, &[0.0; 4]).is_err());
        assert!(ix.add(&a, &[1.0; 3]).is_err());
        assert!(ix.add("zz", &[1.0; 4]).is_err());
        for p in [Precision::F32, Precision::Int8] {
            let mut x = EmbeddingIndex::new(4, p).unwrap();
            x.add(&a, &[1.0, 0.0, 0.0, 0.0]).unwrap();
            x.add(&b, &[0.0, 1.0, 0.0, 0.0]).unwrap();
            let f = d.join(format!("{p:?}.nxdbp"));
            x.save(&f).unwrap();
            let y = EmbeddingIndex::load(&f).unwrap();
            assert_eq!(y.len(), 2);
            assert_eq!(y.top_k(&[0.0, 1.0, 0.0, 0.0], 1).unwrap()[0].0, b);
            assert!(x.save(&f).is_err(), "no clobber");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn synthetic_recall_is_high_and_int8_close() {
        let (r32, _) = synthetic_recall(Precision::F32, 64, 20, 50, 0.35, 10, 200).unwrap();
        let (r8, _) = synthetic_recall(Precision::Int8, 64, 20, 50, 0.35, 10, 200).unwrap();
        assert!(r32 > 0.95, "f32 recall {r32}");
        assert!(r8 > r32 - 0.02, "int8 recall {r8} vs {r32}");
    }
}

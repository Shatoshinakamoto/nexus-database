// =============================================================================
// File: crates/nxdb/src/imagegen.rs
// Purpose: NXDB-41, the image and video generation stores (plan section 2.10). Four parts, all on partitions:
//            1. `KeyedCache`   a byte-capped, evicting cache of one-segment `cache` partitions keyed by a SHA-256
//                              (also used by vision.rs for encoder outputs);
//            2. latent and frame caches over it, keyed by hash of (model, prompt, seed, step | frame), with
//                              provenance attributes (the prompt is stored as its hash only);
//            3. adapters: LoRA / style / image-edit adapters (kohya or PEFT safetensors) imported as partitions and
//                              picked from a prompt by keyword (`AdapterTable::pick`), in the spirit of router.rs;
//            4. diffusers folders (unet / vae / text_encoder ... subfolders) imported as ONE model folder with one
//                              partition per weight file, exported back byte-identical.
// Inputs:  prompts, model ids, seeds (untrusted text), tensor / frame bytes from the runtime (opaque), safetensors
//          files and folders (UNTRUSTED downloads), destination paths (operator).
// Outputs: new files and folders only; JSON reports (names, sizes, hashes; never weights).
// Trust boundary: keys are hex hashes, so no user text becomes a path (CWE-22); folder import reads only an
//          allow-list of component folders and file names, never follows links, never imports pickle formats
//          (.bin .ckpt .pt: CWE-502); every weight file goes through the hardened safetensors parser; cached bytes
//          are chunk-verified on read and a corrupt entry is dropped (NIST SI-7).
// Security controls: per-entry and total byte caps with oldest-first eviction (CWE-400, NIST SC-5); atomic
//          partition writes; no decoding of frames (only magic sniffing, vision.rs); bounded prompt / id lengths;
//          adapter ids restricted to `[a-z0-9._-]`; index file size cap and strict JSON (deny_unknown_fields).
// Dependencies: safetensors.rs, partition.rs, vision.rs (magic sniff); serde, serde_json, sha2 (pinned).
// =============================================================================

use crate::partition::{hex, manifest_room, valid_name, PartitionReader, PartitionWriter, SegmentKind};
use crate::safetensors::{self, Header, Limits, StPartition};
use crate::vision;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

fn err(m: &str) -> String {
    format!("imagegen: {m}")
}

// ---------------------------------------------------------------------------------------------------------------
// 1. KeyedCache
// ---------------------------------------------------------------------------------------------------------------

/// Caps of a [`KeyedCache`].
#[derive(Debug, Clone, Copy)]
pub struct CacheLimits {
    /// Largest payload of one entry.
    pub max_entry_bytes: u64,
    /// Most bytes of files on disk; the oldest entries are evicted past it.
    pub max_total_bytes: u64,
}

/// Counters of a [`KeyedCache`].
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct CacheCounters {
    pub hits: u64,
    pub misses: u64,
    pub puts: u64,
    pub evictions: u64,
    /// Entries whose chunk check failed on read; they are deleted.
    pub corrupt: u64,
}

/// Segment name of the payload.
const DATA_SEG: &str = "data";

/// A directory of one-segment `cache` partitions, named by a 64-hex key, with byte caps and oldest-first eviction.
///
/// Recency is the order of writes and reads in this process; after a restart it is the files' write times.
/// SECURITY: a key is checked as 64 lowercase hex characters before it touches a path (CWE-22); foreign files in the
/// directory are ignored; links are never followed (CWE-59).
pub struct KeyedCache {
    dir: PathBuf,
    limits: CacheLimits,
    entries: HashMap<String, (u64, u64)>,
    total: u64,
    tick: u64,
    pub counters: CacheCounters,
}

fn valid_key(k: &str) -> bool {
    k.len() == 64 && k.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

impl KeyedCache {
    /// Opens (creating) `dir` and indexes the entries already there (file names and sizes only).
    pub fn open(dir: &Path, limits: CacheLimits) -> Result<KeyedCache, String> {
        std::fs::create_dir_all(dir).map_err(|_| err("cannot create the cache folder"))?;
        let mut found: Vec<(SystemTime, String, u64)> = Vec::new();
        for sub in std::fs::read_dir(dir)
            .map_err(|_| err("cannot read the cache folder"))?
            .flatten()
        {
            let Ok(ft) = sub.file_type() else { continue };
            if !ft.is_dir() || sub.file_name().len() != 2 {
                continue;
            }
            for f in std::fs::read_dir(sub.path())
                .map_err(|_| err("cannot read the cache folder"))?
                .flatten()
            {
                let name = f.file_name().to_string_lossy().to_string();
                let Some(key) = name.strip_suffix(".nxdbp") else {
                    continue;
                };
                let Ok(md) = f.metadata() else { continue };
                if valid_key(key) && f.file_type().map(|t| t.is_file()).unwrap_or(false) {
                    found.push((md.modified().unwrap_or(UNIX_EPOCH), key.to_string(), md.len()));
                }
            }
        }
        found.sort();
        let mut c = KeyedCache {
            dir: dir.to_path_buf(),
            limits,
            entries: HashMap::new(),
            total: 0,
            tick: 0,
            counters: CacheCounters::default(),
        };
        for (_, k, len) in found {
            c.tick += 1;
            c.total += len;
            c.entries.insert(k, (len, c.tick));
        }
        Ok(c)
    }

    fn path(&self, key: &str) -> PathBuf {
        self.dir.join(&key[..2]).join(format!("{key}.nxdbp"))
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when there are no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Bytes of files on disk.
    pub fn total_bytes(&self) -> u64 {
        self.total
    }

    /// True when `key` is cached (index only; no disk read, so it does not prove the bytes are intact).
    pub fn contains(&self, key: &str) -> bool {
        self.entries.contains_key(key)
    }

    /// Stores `payload` under `key` (replacing an entry), then evicts the oldest other entries until the total is
    /// within the cap. Returns the number evicted. An entry above `max_entry_bytes`, or one that alone exceeds
    /// `max_total_bytes`, is refused.
    ///
    /// SECURITY: payload size is checked BEFORE the write; the write is the partition writer's atomic temp +
    /// rename. The total may exceed the cap by at most one entry while the write is in flight.
    pub fn put(&mut self, key: &str, payload: &[u8], attrs: BTreeMap<String, String>) -> Result<usize, String> {
        if !valid_key(key) {
            return Err(err("bad cache key"));
        }
        if payload.len() as u64 > self.limits.max_entry_bytes {
            return Err(err("entry larger than the per-entry cap"));
        }
        let path = self.path(key);
        std::fs::create_dir_all(path.parent().expect("has parent"))
            .map_err(|_| err("cannot create the cache folder"))?;
        let chunk = if payload.len() >= 4 << 20 { 1 << 20 } else { 64 << 10 };
        // Room for the hash of every chunk, so an entry of any size up to the cap fits.
        let room = manifest_room(4096, payload.len() as u64, chunk);
        let mut w = PartitionWriter::create_replacing(&path, chunk, room).map_err(|e| e.to_string())?;
        w.set_attr("cache_format", "nxdb-keyed-cache-v1");
        w.add_segment(
            DATA_SEG,
            SegmentKind::Cache,
            attrs,
            &mut &payload[..],
            payload.len() as u64,
        )
        .map_err(|e| e.to_string())?;
        w.finish().map_err(|e| e.to_string())?;
        let size = std::fs::metadata(&path)
            .map(|m| m.len())
            .map_err(|_| err("cannot stat the entry"))?;
        if size > self.limits.max_total_bytes {
            let _ = std::fs::remove_file(&path);
            if let Some((old, _)) = self.entries.remove(key) {
                self.total -= old;
            }
            return Err(err("entry larger than the total cap"));
        }
        self.tick += 1;
        if let Some((old, _)) = self.entries.insert(key.to_string(), (size, self.tick)) {
            self.total -= old;
        }
        self.total += size;
        self.counters.puts += 1;
        let mut evicted = 0;
        while self.total > self.limits.max_total_bytes {
            let oldest = self
                .entries
                .iter()
                .filter(|(k, _)| k.as_str() != key)
                .min_by_key(|(_, v)| v.1)
                .map(|(k, _)| k.clone());
            let Some(k) = oldest else { break };
            self.remove(&k);
            self.counters.evictions += 1;
            evicted += 1;
        }
        Ok(evicted)
    }

    /// Reads the payload and attributes of `key`; `None` on a miss. A failed chunk check deletes the entry and counts
    /// as a miss, so a corrupt cache costs a recompute and never a wrong result.
    pub fn get(&mut self, key: &str) -> Option<(Vec<u8>, BTreeMap<String, String>)> {
        if !valid_key(key) || !self.entries.contains_key(key) {
            self.counters.misses += 1;
            return None;
        }
        let res = (|| -> Option<(Vec<u8>, BTreeMap<String, String>)> {
            let mut r = PartitionReader::open(&self.path(key)).ok()?;
            let seg = r.segment(DATA_SEG)?;
            if seg.length > self.limits.max_entry_bytes {
                return None;
            }
            let attrs = seg.attrs.clone();
            let mut out = Vec::with_capacity(seg.length as usize);
            r.copy_segment(DATA_SEG, &mut out).ok()?;
            Some((out, attrs))
        })();
        match res {
            Some(v) => {
                self.tick += 1;
                if let Some(e) = self.entries.get_mut(key) {
                    e.1 = self.tick;
                }
                self.counters.hits += 1;
                Some(v)
            }
            None => {
                self.counters.corrupt += 1;
                self.counters.misses += 1;
                self.remove(key);
                None
            }
        }
    }

    /// Removes `key` (file and index entry).
    pub fn remove(&mut self, key: &str) {
        if let Some((len, _)) = self.entries.remove(key) {
            self.total -= len;
            let _ = std::fs::remove_file(self.path(key));
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// 2. Latent and frame caches
// ---------------------------------------------------------------------------------------------------------------

const MAX_PROMPT_BYTES: usize = 64 << 10;

fn valid_model_id(m: &str) -> bool {
    !m.is_empty() && m.len() <= 128 && m.bytes().all(|c| c.is_ascii_alphanumeric() || b"._:+/-".contains(&c))
}

/// Key of one generated object: SHA-256 over length-prefixed fields, so no two different tuples share an encoding.
/// `kind` is `latent` or `frame`; `index` is the step (latent) or the frame number (frame).
///
/// # Errors
/// An unknown kind, a model id outside `[A-Za-z0-9._:+/-]{1,128}`, or a prompt over 64 KiB.
pub fn derive_key(kind: &str, model: &str, prompt: &str, seed: u64, index: u32) -> Result<String, String> {
    if kind != "latent" && kind != "frame" {
        return Err(err("unknown cache kind"));
    }
    if !valid_model_id(model) {
        return Err(err("model id not allowed"));
    }
    if prompt.len() > MAX_PROMPT_BYTES {
        return Err(err("prompt too long"));
    }
    let mut h = Sha256::new();
    h.update(b"nxdb-gen-cache-v1");
    for f in [kind.as_bytes(), model.as_bytes(), prompt.as_bytes()] {
        h.update((f.len() as u64).to_le_bytes());
        h.update(f);
    }
    h.update(seed.to_le_bytes());
    h.update(index.to_le_bytes());
    Ok(hex(&h.finalize()))
}

/// Provenance returned with a cached object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Provenance {
    pub kind: String,
    pub model: String,
    pub prompt_sha256: String,
    pub seed: u64,
    pub index: u32,
    pub dtype: String,
    pub shape: String,
    pub format: String,
    pub created_unix: u64,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Latent and frame caches of a generation runtime.
pub struct GenCache {
    pub cache: KeyedCache,
}

impl GenCache {
    /// Opens the cache in `dir` with `limits` (suggested: 256 MiB per entry, a few GiB in total).
    pub fn open(dir: &Path, limits: CacheLimits) -> Result<GenCache, String> {
        Ok(GenCache {
            cache: KeyedCache::open(dir, limits)?,
        })
    }

    #[allow(clippy::too_many_arguments)] // internal: one record per cache object
    fn put_obj(
        &mut self,
        kind: &str,
        model: &str,
        prompt: &str,
        seed: u64,
        index: u32,
        dtype: &str,
        shape: &[u64],
        format: &str,
        bytes: &[u8],
    ) -> Result<String, String> {
        let key = derive_key(kind, model, prompt, seed, index)?;
        // The attribute values below are bounded and control-free by construction (model id checked, rest numeric
        // or from fixed lists), which the partition writer re-checks (CWE-117).
        let mut a = BTreeMap::new();
        a.insert("kind".into(), kind.to_string());
        a.insert("model".into(), model.to_string());
        a.insert("prompt_sha256".into(), hex(&Sha256::digest(prompt.as_bytes())));
        a.insert("seed".into(), seed.to_string());
        a.insert("index".into(), index.to_string());
        a.insert("dtype".into(), dtype.to_string());
        a.insert(
            "shape".into(),
            shape.iter().map(u64::to_string).collect::<Vec<_>>().join("x"),
        );
        a.insert("format".into(), format.to_string());
        a.insert("created_unix".into(), now_unix().to_string());
        self.cache.put(&key, bytes, a)?;
        Ok(key)
    }

    /// Stores a latent tensor (opaque bytes; the runtime owns their meaning) for (model, prompt, seed, step).
    #[allow(clippy::too_many_arguments)] // mirrors the key tuple plus dtype, shape and payload
    pub fn put_latent(
        &mut self,
        model: &str,
        prompt: &str,
        seed: u64,
        step: u32,
        dtype: &str,
        shape: &[u64],
        bytes: &[u8],
    ) -> Result<String, String> {
        if !["F32", "F16", "BF16"].contains(&dtype) {
            return Err(err("latent dtype must be F32, F16 or BF16"));
        }
        let elems = shape
            .iter()
            .try_fold(1u64, |a, &d| a.checked_mul(d))
            .ok_or_else(|| err("shape overflows"))?;
        let want = elems
            .checked_mul(if dtype == "F32" { 4 } else { 2 })
            .ok_or_else(|| err("shape overflows"))?;
        if want != bytes.len() as u64 || shape.len() > 8 {
            return Err(err("latent size does not match dtype and shape"));
        }
        self.put_obj("latent", model, prompt, seed, step, dtype, shape, "raw", bytes)
    }

    /// Stores a generated frame (encoded bytes as the runtime produced them; never decoded here). The format name
    /// comes from the magic bytes (`png`, `jpeg`, `gif`, `webp`, `bmp`) or is `raw`.
    pub fn put_frame(
        &mut self,
        model: &str,
        prompt: &str,
        seed: u64,
        frame: u32,
        bytes: &[u8],
    ) -> Result<String, String> {
        let fmt = vision::sniff(bytes).map(|k| k.name()).unwrap_or("raw");
        self.put_obj("frame", model, prompt, seed, frame, "U8", &[], fmt, bytes)
    }

    fn get_obj(&mut self, key: Result<String, String>) -> Option<(Vec<u8>, Provenance)> {
        let (bytes, a) = self.cache.get(&key.ok()?)?;
        let g = |k: &str| a.get(k).cloned().unwrap_or_default();
        Some((
            bytes,
            Provenance {
                kind: g("kind"),
                model: g("model"),
                prompt_sha256: g("prompt_sha256"),
                seed: g("seed").parse().unwrap_or(0),
                index: g("index").parse().unwrap_or(0),
                dtype: g("dtype"),
                shape: g("shape"),
                format: g("format"),
                created_unix: g("created_unix").parse().unwrap_or(0),
            },
        ))
    }

    /// The cached latent for (model, prompt, seed, step), if any.
    pub fn get_latent(&mut self, model: &str, prompt: &str, seed: u64, step: u32) -> Option<(Vec<u8>, Provenance)> {
        self.get_obj(derive_key("latent", model, prompt, seed, step))
    }

    /// The cached frame for (model, prompt, seed, frame number), if any.
    pub fn get_frame(&mut self, model: &str, prompt: &str, seed: u64, frame: u32) -> Option<(Vec<u8>, Provenance)> {
        self.get_obj(derive_key("frame", model, prompt, seed, frame))
    }

    /// The highest step at or below `max_step` with a cached latent: where a run can resume. Index lookups only.
    pub fn latest_step(&self, model: &str, prompt: &str, seed: u64, max_step: u32) -> Option<u32> {
        (0..=max_step).rev().find(|&s| {
            derive_key("latent", model, prompt, seed, s)
                .map(|k| self.cache.contains(&k))
                .unwrap_or(false)
        })
    }
}

// ---------------------------------------------------------------------------------------------------------------
// 3. Adapters
// ---------------------------------------------------------------------------------------------------------------

/// Which LoRA tensor naming a file uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdapterFormat {
    /// kohya-ss: `lora_unet_...lora_down.weight`, `.lora_up.weight`, `.alpha`.
    Kohya,
    /// PEFT / diffusers: `...lora_A.weight`, `...lora_B.weight`.
    Peft,
}

/// What a file is used for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdapterKind {
    Lora,
    Style,
    Edit,
}

/// What [`classify_adapter`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct AdapterInfo {
    pub format: AdapterFormat,
    /// Rank (first dim of a down / A matrix), when a 2-D or higher down / A matrix exists.
    pub rank: Option<u64>,
    /// Number of down / up (A / B) pairs seen as down (A) matrices.
    pub pairs: usize,
}

/// Decides whether a parsed header is a kohya or PEFT LoRA by its tensor names. Mixed naming or no down / up pair is
/// `None` (the file is then not registered as an adapter).
pub fn classify_adapter(h: &Header) -> Option<AdapterInfo> {
    let (mut k_down, mut k_up, mut p_a, mut p_b) = (0, 0, 0, 0);
    let mut rank = None;
    for t in &h.tensors {
        let n = t.name.as_str();
        if n.ends_with(".lora_down.weight") {
            k_down += 1;
            rank = rank.or(t.shape.first().copied());
        } else if n.ends_with(".lora_up.weight") {
            k_up += 1;
        } else if n.ends_with(".lora_A.weight") || n.contains(".lora_A.") {
            p_a += 1;
            rank = rank.or(t.shape.first().copied());
        } else if n.ends_with(".lora_B.weight") || n.contains(".lora_B.") {
            p_b += 1;
        }
    }
    match (k_down > 0 && k_up > 0, p_a > 0 && p_b > 0) {
        (true, false) => Some(AdapterInfo {
            format: AdapterFormat::Kohya,
            rank,
            pairs: k_down,
        }),
        (false, true) => Some(AdapterInfo {
            format: AdapterFormat::Peft,
            rank,
            pairs: p_a,
        }),
        _ => None,
    }
}

/// One registered adapter.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdapterEntry {
    pub id: String,
    pub kind: AdapterKind,
    /// Words that point at this adapter (lower case; phrases are split into words).
    pub keywords: Vec<String>,
    pub format: AdapterFormat,
    pub rank: Option<u64>,
    /// Partition file name inside the adapter folder.
    pub file: String,
    pub bytes: u64,
    pub sha256: String,
}

/// A prompt word: lower case ASCII letters and digits, a trailing plural `s` dropped from words over three letters.
fn norm_words(s: &str, max_words: usize) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for w in s.split(|c: char| !c.is_ascii_alphanumeric()) {
        if w.len() < 2 {
            continue;
        }
        let mut w = w.to_ascii_lowercase();
        if w.len() > 3 && w.ends_with('s') && !w.ends_with("ss") {
            w.pop();
        }
        if !out.contains(&w) {
            out.push(w);
        }
        if out.len() >= max_words {
            break;
        }
    }
    out
}

/// The adapter a prompt points at.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Pick {
    pub id: String,
    pub score: f64,
    /// Best other score (0 when none matched).
    pub runner_up: f64,
}

/// Most adapters one table holds; most keywords per adapter.
pub const MAX_ADAPTERS: usize = 1024;
const MAX_KEYWORDS: usize = 256;
const MAX_PROMPT_WORDS: usize = 512;

/// The adapter-picking table: keyword to adapter, scored like the router scores words (rarer words weigh more).
#[derive(Debug, Clone, Default)]
pub struct AdapterTable {
    pub entries: Vec<AdapterEntry>,
    df: HashMap<String, u32>,
}

fn valid_adapter_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-".contains(&c))
        && !id.starts_with('.')
}

impl AdapterTable {
    /// Builds a table from entries (ids unique and well formed, keyword lists bounded).
    pub fn new(entries: Vec<AdapterEntry>) -> Result<AdapterTable, String> {
        if entries.len() > MAX_ADAPTERS {
            return Err(err("too many adapters"));
        }
        let mut seen = std::collections::BTreeSet::new();
        let mut df: HashMap<String, u32> = HashMap::new();
        let mut entries = entries;
        for e in &mut entries {
            if !valid_adapter_id(&e.id) || !seen.insert(e.id.clone()) {
                return Err(err("adapter id not allowed or duplicated"));
            }
            if e.keywords.len() > MAX_KEYWORDS || e.keywords.iter().any(|k| k.len() > 64) {
                return Err(err("too many or too long keywords"));
            }
            let mut words: Vec<String> = e.keywords.iter().flat_map(|k| norm_words(k, 8)).collect();
            words.sort();
            words.dedup();
            for w in &words {
                *df.entry(w.clone()).or_insert(0) += 1;
            }
            e.keywords = words;
        }
        Ok(AdapterTable { entries, df })
    }

    /// Scores every adapter against `prompt` and returns the best, when its score reaches `min_score` and beats the
    /// runner-up (a tie is no pick: the runtime then uses no adapter). Score = sum of ln(1 + N / df) over distinct
    /// matched words, N the number of adapters and df the adapters that list the word.
    ///
    /// SECURITY: prompt length and word count are capped (CWE-400); matching is exact word equality.
    pub fn pick(&self, prompt: &str, min_score: f64) -> Option<Pick> {
        let words = norm_words(&prompt[..prompt.len().min(MAX_PROMPT_BYTES)], MAX_PROMPT_WORDS);
        let n = self.entries.len() as f64;
        let mut best: Option<(usize, f64)> = None;
        let mut second = 0.0f64;
        for (i, e) in self.entries.iter().enumerate() {
            let s: f64 = words
                .iter()
                .filter(|w| e.keywords.binary_search(w).is_ok())
                .map(|w| (1.0 + n / f64::from(self.df.get(w).copied().unwrap_or(1))).ln())
                .sum();
            if s <= 0.0 {
                continue;
            }
            match best {
                Some((_, b)) if s > b => {
                    second = b;
                    best = Some((i, s));
                }
                Some((_, b)) => {
                    second = second.max(s);
                    let _ = b;
                }
                None => best = Some((i, s)),
            }
        }
        let (i, s) = best?;
        (s >= min_score && s > second + 1e-9).then(|| Pick {
            id: self.entries[i].id.clone(),
            score: s,
            runner_up: second,
        })
    }
}

/// Score ratio over the runner-up that [`AdapterTable::pick_confident`] asks for by default. Measured on 240 real
/// labelled prompts of 40 safe-for-work Civitai LoRAs (NXDB-41, 2026-12-22, `tests/nxdb41_adapter_routing_real.rs`):
/// a plain [`AdapterTable::pick`] picked the wrong LoRA for over half of them and picked one for 42 of 48 base-model
/// prompts; at 1.5x the runner-up, 83 % of picks were right and 1 of 48 base prompts got an adapter.
pub const CONFIDENT_RATIO: f64 = 1.5;

impl AdapterTable {
    /// [`Self::pick`] that also asks the best score to be at least `ratio` times the runner-up's (no pick otherwise).
    /// Use it when an adapter is applied WITHOUT the person choosing it: on real prompts a narrow win is usually a
    /// wrong adapter. `ratio` below 1 is treated as 1 (CWE-20: NaN is treated as 1 too).
    pub fn pick_confident(&self, prompt: &str, min_score: f64, ratio: f64) -> Option<Pick> {
        let ratio = if ratio.is_finite() && ratio > 1.0 { ratio } else { 1.0 };
        self.pick(prompt, min_score).filter(|p| p.score >= ratio * p.runner_up)
    }
}

/// Adapters on disk: `<root>/adapters/<id>.nxdbp` plus `<root>/adapters/index.json`.
pub struct AdapterStore {
    dir: PathBuf,
    pub table: AdapterTable,
}

const MAX_INDEX_BYTES: u64 = 4 << 20;

impl AdapterStore {
    /// Opens (creating) the store under `root` and loads the index.
    ///
    /// SECURITY: the index is size-capped and strict JSON; every file name in it must equal `<id>.nxdbp`, so a
    /// hostile index cannot point outside the folder (CWE-22).
    pub fn open(root: &Path) -> Result<AdapterStore, String> {
        let dir = root.join("adapters");
        std::fs::create_dir_all(&dir).map_err(|_| err("cannot create the adapter folder"))?;
        let idx = dir.join("index.json");
        let entries: Vec<AdapterEntry> = match File::open(&idx) {
            Ok(f) => {
                let mut b = Vec::new();
                f.take(MAX_INDEX_BYTES + 1)
                    .read_to_end(&mut b)
                    .map_err(|_| err("cannot read the index"))?;
                if b.len() as u64 > MAX_INDEX_BYTES {
                    return Err(err("index larger than the cap"));
                }
                serde_json::from_slice(&b).map_err(|_| err("index is not valid"))?
            }
            Err(_) => Vec::new(),
        };
        if entries.iter().any(|e| e.file != format!("{}.nxdbp", e.id)) {
            return Err(err("index names a file that is not <id>.nxdbp"));
        }
        Ok(AdapterStore {
            dir,
            table: AdapterTable::new(entries)?,
        })
    }

    /// Imports `src` (kohya or PEFT safetensors) as adapter `id` and records it with its `keywords`.
    ///
    /// # Errors
    /// A bad id or an existing one, a header outside the safetensors caps, a file that is not a LoRA.
    pub fn register(
        &mut self,
        id: &str,
        kind: AdapterKind,
        keywords: &[&str],
        src: &Path,
    ) -> Result<AdapterEntry, String> {
        if !valid_adapter_id(id) || self.table.entries.iter().any(|e| e.id == id) {
            return Err(err("adapter id not allowed or already registered"));
        }
        let limits = Limits::default();
        let info = classify_adapter(&safetensors::parse_header(src, &limits)?)
            .ok_or_else(|| err("not a kohya or PEFT LoRA"))?;
        let file = format!("{id}.nxdbp");
        let rep = safetensors::import(src, &self.dir.join(&file), &limits)?;
        let entry = AdapterEntry {
            id: id.to_string(),
            kind,
            keywords: keywords.iter().map(|s| s.to_string()).collect(),
            format: info.format,
            rank: info.rank,
            file,
            bytes: rep.bytes,
            sha256: rep.sha256,
        };
        let mut all = self.table.entries.clone();
        all.push(entry);
        let table = AdapterTable::new(all)?;
        let json = serde_json::to_vec_pretty(&table.entries).map_err(|_| err("cannot encode the index"))?;
        let tmp = self.dir.join(format!(".index.json.tmp-{}", std::process::id()));
        std::fs::write(&tmp, json).map_err(|_| err("cannot write the index"))?;
        std::fs::rename(&tmp, self.dir.join("index.json")).map_err(|_| err("cannot write the index"))?;
        let e = table.entries.last().expect("just pushed").clone();
        self.table = table;
        Ok(e)
    }

    /// Opens a registered adapter's partition for tensor reads (every read chunk-verified).
    pub fn open_adapter(&self, id: &str) -> Result<StPartition, String> {
        let e = self
            .table
            .entries
            .iter()
            .find(|e| e.id == id)
            .ok_or_else(|| err("no such adapter"))?;
        StPartition::open(&self.dir.join(&e.file), &Limits::default())
    }
}

/// A labelled synthetic adapter-routing set: (table, prompts with the expected adapter id or `None`). Deterministic.
/// Fixture for measurement and tests, not product data: ten styles with six keywords each (some words shared by two
/// styles, some prompts use a synonym the table does not list, and 20 prompts name no style at all).
pub fn synthetic_adapter_eval() -> (AdapterTable, Vec<(String, Option<String>)>) {
    let styles: [(&str, [&str; 6]); 10] = [
        ("anime", ["anime", "manga", "cel", "shounen", "chibi", "waifu"]),
        (
            "watercolor",
            ["watercolor", "wash", "aquarelle", "bleed", "pigment", "paper"],
        ),
        ("pixelart", ["pixel", "pixelart", "sprite", "8bit", "retro", "dither"]),
        (
            "photoreal",
            ["photo", "photograph", "dslr", "bokeh", "realistic", "lens"],
        ),
        (
            "oilpaint",
            ["oil", "impasto", "canvas", "brushstroke", "baroque", "varnish"],
        ),
        (
            "cyberpunk",
            ["cyberpunk", "neon", "dystopian", "hacker", "megacity", "retro"],
        ),
        (
            "sketch",
            ["sketch", "pencil", "graphite", "hatching", "charcoal", "paper"],
        ),
        (
            "lowpoly",
            ["lowpoly", "polygon", "faceted", "isometric", "mesh", "voxel"],
        ),
        (
            "ghibli",
            ["ghibli", "pastoral", "whimsical", "spirited", "meadow", "cel"],
        ),
        (
            "noir",
            ["noir", "monochrome", "chiaroscuro", "detective", "fedora", "rain"],
        ),
    ];
    let entries: Vec<AdapterEntry> = styles
        .iter()
        .map(|(id, kw)| AdapterEntry {
            id: id.to_string(),
            kind: AdapterKind::Style,
            keywords: kw.iter().map(|s| s.to_string()).collect(),
            format: AdapterFormat::Kohya,
            rank: Some(16),
            file: format!("{id}.nxdbp"),
            bytes: 0,
            sha256: String::new(),
        })
        .collect();
    let subjects = [
        "a fox in a forest",
        "portrait of an old sailor",
        "a city street at dusk",
        "two cats on a sofa",
        "a mountain lake",
        "a robot reading a book",
        "a market full of fruit",
        "a lighthouse in a storm",
        "a girl with a red umbrella",
        "an empty train station",
    ];
    let synonyms = [
        "comic", "graphic", "tilt", "gloomy", "cozy", "vintage", "dreamy", "gritty", "soft", "bold",
    ];
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = move |m: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % m as u64) as usize
    };
    let mut prompts = Vec::new();
    for i in 0..100 {
        let (id, kw) = &styles[i % styles.len()];
        let subj = subjects[next(subjects.len())];
        // 85% of prompts carry 1-3 listed keywords of the style; 15% carry only an unlisted synonym.
        if next(100) < 85 {
            let n = 1 + next(3);
            let mut cues: Vec<&str> = Vec::new();
            for _ in 0..n {
                let c = kw[next(kw.len())];
                if !cues.contains(&c) {
                    cues.push(c);
                }
            }
            prompts.push((format!("{subj}, {}", cues.join(" ")), Some(id.to_string())));
        } else {
            prompts.push((
                format!("{subj}, {} look", synonyms[next(synonyms.len())]),
                Some(id.to_string()),
            ));
        }
    }
    for i in 0..20 {
        prompts.push((
            format!(
                "{}, {} light",
                subjects[i % subjects.len()],
                ["morning", "evening", "soft", "harsh"][next(4)]
            ),
            None,
        ));
    }
    (AdapterTable::new(entries).expect("fixture is valid"), prompts)
}

// ---------------------------------------------------------------------------------------------------------------
// 4. Diffusers folders
// ---------------------------------------------------------------------------------------------------------------

/// Format of the diffusers index segment.
pub const DIFFUSERS_FORMAT: &str = "nxdb-diffusers-v1";
/// Index partition inside an imported model folder.
pub const DIFFUSERS_FILE: &str = "diffusers.nxdbp";
const INDEX_SEG: &str = "index/json";
/// Folders read from a diffusers layout; everything else is skipped (and reported).
const COMPONENTS: [&str; 17] = [
    "unet",
    "transformer",
    "vae",
    "text_encoder",
    "text_encoder_2",
    "text_encoder_3",
    "image_encoder",
    "controlnet",
    "prior",
    "decoder",
    "vqgan",
    "scheduler",
    "tokenizer",
    "tokenizer_2",
    "tokenizer_3",
    "feature_extractor",
    "movq",
];
const MAX_FILES_PER_COMPONENT: usize = 512;
const MAX_AUX_BYTES: u64 = 16 << 20;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WeightFile {
    file: String,
    sha256: String,
    bytes: u64,
    tensors: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuxFile {
    /// Folder name (empty for the model root).
    component: String,
    file: String,
    sha256: String,
    bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DiffusersIndex {
    format: String,
    weights: BTreeMap<String, Vec<WeightFile>>,
    aux: Vec<AuxFile>,
}

/// What a diffusers import did.
#[derive(Debug, Clone, Serialize)]
pub struct DiffusersReport {
    /// Weight files imported per component folder.
    pub components: BTreeMap<String, usize>,
    pub weight_files: usize,
    pub tensors: usize,
    pub aux_files: usize,
    pub bytes: u64,
    /// Entries not imported, with the reason (at most 64 listed).
    pub skipped: Vec<String>,
    pub seconds: f64,
}

/// File names that may become names inside the model folder: `[A-Za-z0-9._-]{1,128}`, no leading dot.
fn safe_file_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 128
        && !n.starts_with('.')
        && n.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

fn aux_ext_ok(n: &str) -> bool {
    n.ends_with(".json") || n.ends_with(".txt")
}

fn read_small(path: &Path) -> Result<Vec<u8>, String> {
    let mut b = Vec::new();
    File::open(path)
        .map_err(|_| err("cannot open a file"))?
        .take(MAX_AUX_BYTES + 1)
        .read_to_end(&mut b)
        .map_err(|_| err("cannot read a file"))?;
    if b.len() as u64 > MAX_AUX_BYTES {
        return Err(err("config file larger than the cap"));
    }
    Ok(b)
}

fn aux_segment(component: &str, file: &str) -> String {
    format!("aux/{}/{file}", if component.is_empty() { "_root" } else { component })
}

/// Imports a diffusers model folder `src` into the new folder `dest`:
/// `dest/diffusers.nxdbp` (index and every small config / tokenizer file) and `dest/<component>/<file>.nxdbp` (one
/// safetensors partition per weight file; sharded weights stay sharded).
///
/// # Errors
/// An existing `dest`, a weight file outside the safetensors caps, a config over 16 MiB, too many files. On error the
/// folder this call created is removed.
///
/// # Security
/// Only allow-listed component folders and `[A-Za-z0-9._-]` file names are read; links, sub-folders and
/// special files are skipped, never followed (CWE-59, CWE-22); pickle weights (`.bin`, `.ckpt`, `.pt`, `.pth`) are
/// never imported (CWE-502); each weight goes through [`safetensors::import`].
pub fn import_diffusers(src: &Path, dest: &Path, limits: &Limits) -> Result<DiffusersReport, String> {
    let t0 = Instant::now();
    let md = std::fs::symlink_metadata(src).map_err(|_| err("cannot read the source folder"))?;
    if !md.is_dir() {
        return Err(err("the source is not a folder"));
    }
    std::fs::create_dir(dest).map_err(|_| err("cannot create the destination (it must not exist)"))?;
    let res = import_diffusers_inner(src, dest, limits, t0);
    if res.is_err() {
        let _ = std::fs::remove_dir_all(dest);
    }
    res
}

fn list_files(dir: &Path, skipped: &mut Vec<String>, label: &str) -> Result<Vec<(String, PathBuf)>, String> {
    let mut v = Vec::new();
    for e in std::fs::read_dir(dir)
        .map_err(|_| err("cannot read a folder"))?
        .flatten()
    {
        let name = e.file_name().to_string_lossy().to_string();
        let Ok(ft) = e.file_type() else { continue };
        if !ft.is_file() || !safe_file_name(&name) {
            if skipped.len() < 64 {
                skipped.push(format!(
                    "{label}/{}: not a plain file or unsafe name",
                    name.escape_default()
                ));
            }
            continue;
        }
        v.push((name, e.path()));
    }
    v.sort();
    if v.len() > MAX_FILES_PER_COMPONENT {
        return Err(err("too many files in one folder"));
    }
    Ok(v)
}

fn import_diffusers_inner(src: &Path, dest: &Path, limits: &Limits, t0: Instant) -> Result<DiffusersReport, String> {
    let mut skipped = Vec::new();
    let mut index = DiffusersIndex {
        format: DIFFUSERS_FORMAT.into(),
        weights: BTreeMap::new(),
        aux: Vec::new(),
    };
    let mut aux_data: Vec<(String, Vec<u8>)> = Vec::new();
    let mut total = 0u64;
    let mut tensors = 0usize;
    let mut take_aux =
        |component: &str, name: &str, path: &Path, index: &mut DiffusersIndex, total: &mut u64| -> Result<(), String> {
            let b = read_small(path)?;
            index.aux.push(AuxFile {
                component: component.into(),
                file: name.into(),
                sha256: hex(&Sha256::digest(&b)),
                bytes: b.len() as u64,
            });
            *total += b.len() as u64;
            aux_data.push((aux_segment(component, name), b));
            Ok(())
        };
    // Root: model_index.json only.
    let root_idx = src.join("model_index.json");
    if std::fs::symlink_metadata(&root_idx)
        .map(|m| m.is_file())
        .unwrap_or(false)
    {
        take_aux("", "model_index.json", &root_idx, &mut index, &mut total)?;
    }
    let mut dirs: Vec<String> = Vec::new();
    for e in std::fs::read_dir(src)
        .map_err(|_| err("cannot read the source folder"))?
        .flatten()
    {
        let name = e.file_name().to_string_lossy().to_string();
        let is_dir = e.file_type().map(|t| t.is_dir()).unwrap_or(false);
        if is_dir && COMPONENTS.contains(&name.as_str()) {
            dirs.push(name);
        } else if name != "model_index.json" && skipped.len() < 64 {
            skipped.push(format!(
                "{}: not an allow-listed component folder",
                name.escape_default()
            ));
        }
    }
    dirs.sort();
    for comp in dirs {
        let cdir = src.join(&comp);
        let files = list_files(&cdir, &mut skipped, &comp)?;
        let mut weights = Vec::new();
        for (name, path) in files {
            if name.ends_with(".safetensors") {
                std::fs::create_dir_all(dest.join(&comp)).map_err(|_| err("cannot create a component folder"))?;
                let part = dest.join(&comp).join(format!("{name}.nxdbp"));
                let rep = safetensors::import(&path, &part, limits)?;
                total += rep.bytes;
                tensors += rep.tensors;
                weights.push(WeightFile {
                    file: name,
                    sha256: rep.sha256,
                    bytes: rep.bytes,
                    tensors: rep.tensors,
                });
            } else if aux_ext_ok(&name) && !name.ends_with(".safetensors.index.json")
                || name.ends_with(".safetensors.index.json")
            {
                take_aux(&comp, &name, &path, &mut index, &mut total)?;
            } else if skipped.len() < 64 {
                let why = if [".bin", ".ckpt", ".pt", ".pth", ".pkl"]
                    .iter()
                    .any(|x| name.ends_with(x))
                {
                    "pickle weights are never imported"
                } else {
                    "not a weight or config file"
                };
                skipped.push(format!("{comp}/{name}: {why}"));
            }
        }
        if !weights.is_empty() {
            index.weights.insert(comp, weights);
        }
    }
    let idx_json = serde_json::to_vec(&index).map_err(|_| err("cannot encode the index"))?;
    let reserve = 65_536
        + (aux_data.len() as u64 + 2) * 1024
        + (aux_data.iter().map(|a| a.1.len() as u64).sum::<u64>() / (64 << 10)) * 72;
    let mut w = PartitionWriter::create(&dest.join(DIFFUSERS_FILE), 64 << 10, reserve).map_err(|e| e.to_string())?;
    w.set_attr("diffusers_format", DIFFUSERS_FORMAT);
    w.add_segment(
        INDEX_SEG,
        SegmentKind::Meta,
        BTreeMap::new(),
        &mut idx_json.as_slice(),
        idx_json.len() as u64,
    )
    .map_err(|e| e.to_string())?;
    for (name, b) in &aux_data {
        w.add_segment(
            name,
            SegmentKind::Meta,
            BTreeMap::new(),
            &mut b.as_slice(),
            b.len() as u64,
        )
        .map_err(|e| e.to_string())?;
    }
    w.finish().map_err(|e| e.to_string())?;
    Ok(DiffusersReport {
        components: index.weights.iter().map(|(k, v)| (k.clone(), v.len())).collect(),
        weight_files: index.weights.values().map(Vec::len).sum(),
        tensors,
        aux_files: index.aux.len(),
        bytes: total,
        skipped,
        seconds: t0.elapsed().as_secs_f64(),
    })
}

/// An imported diffusers model folder.
pub struct DiffusersModel {
    dir: PathBuf,
    index: DiffusersIndex,
}

impl DiffusersModel {
    /// Opens `dir`, reads the index partition (chunk-verified) and checks every name in it against the allow-lists.
    pub fn open(dir: &Path) -> Result<DiffusersModel, String> {
        let mut r = PartitionReader::open(&dir.join(DIFFUSERS_FILE)).map_err(|e| e.to_string())?;
        let seg = r.segment(INDEX_SEG).ok_or_else(|| err("missing index"))?;
        if seg.length > MAX_AUX_BYTES {
            return Err(err("index larger than the cap"));
        }
        let mut b = Vec::new();
        r.copy_segment(INDEX_SEG, &mut b).map_err(|e| e.to_string())?;
        let index: DiffusersIndex = serde_json::from_slice(&b).map_err(|_| err("index is not valid"))?;
        if index.format != DIFFUSERS_FORMAT {
            return Err(err("not a diffusers model folder"));
        }
        for (c, ws) in &index.weights {
            if !COMPONENTS.contains(&c.as_str())
                || ws.len() > MAX_FILES_PER_COMPONENT
                || ws
                    .iter()
                    .any(|w| !safe_file_name(&w.file) || !w.file.ends_with(".safetensors"))
            {
                return Err(err("index names a component or file that is not allowed"));
            }
        }
        for a in &index.aux {
            let comp_ok = a.component.is_empty() || COMPONENTS.contains(&a.component.as_str());
            if !comp_ok || !safe_file_name(&a.file) || !valid_name(&aux_segment(&a.component, &a.file)) {
                return Err(err("index names a file that is not allowed"));
            }
        }
        Ok(DiffusersModel {
            dir: dir.to_path_buf(),
            index,
        })
    }

    /// Component folders that hold weights.
    pub fn components(&self) -> Vec<&str> {
        self.index.weights.keys().map(String::as_str).collect()
    }

    /// Weight file names of a component, in name order.
    pub fn weight_files(&self, component: &str) -> Vec<&str> {
        self.index
            .weights
            .get(component)
            .map(|v| v.iter().map(|w| w.file.as_str()).collect())
            .unwrap_or_default()
    }

    /// Opens one weight file's partition for per-tensor reads.
    pub fn open_weights(&self, component: &str, file: &str, limits: &Limits) -> Result<StPartition, String> {
        let w = self
            .index
            .weights
            .get(component)
            .and_then(|v| v.iter().find(|w| w.file == file))
            .ok_or_else(|| err("no such weight file"))?;
        let p = StPartition::open(&self.dir.join(component).join(format!("{}.nxdbp", w.file)), limits)?;
        if p.source_sha256() != w.sha256 {
            return Err(err("partition does not match the index"));
        }
        Ok(p)
    }

    /// Rebuilds the folder at `out` (must not exist), every file byte-identical to the source: weights through
    /// [`StPartition::export`] (SHA-256 proved), config files checked against the hash in the index.
    pub fn export(&self, out: &Path, limits: &Limits) -> Result<DiffusersReport, String> {
        let t0 = Instant::now();
        std::fs::create_dir(out).map_err(|_| err("cannot create the output (it must not exist)"))?;
        let res = (|| -> Result<DiffusersReport, String> {
            let mut total = 0;
            let mut tensors = 0;
            for (c, ws) in &self.index.weights {
                std::fs::create_dir_all(out.join(c)).map_err(|_| err("cannot create a folder"))?;
                for w in ws {
                    let mut p = self.open_weights(c, &w.file, limits)?;
                    let rep = p.export(&out.join(c).join(&w.file))?;
                    total += rep.bytes;
                    tensors += w.tensors;
                }
            }
            let mut r = PartitionReader::open(&self.dir.join(DIFFUSERS_FILE)).map_err(|e| e.to_string())?;
            for a in &self.index.aux {
                let mut b = Vec::new();
                r.copy_segment(&aux_segment(&a.component, &a.file), &mut b)
                    .map_err(|e| e.to_string())?;
                if hex(&Sha256::digest(&b)) != a.sha256 {
                    return Err(err("config file differs from the recorded hash"));
                }
                let d = if a.component.is_empty() {
                    out.to_path_buf()
                } else {
                    out.join(&a.component)
                };
                std::fs::create_dir_all(&d).map_err(|_| err("cannot create a folder"))?;
                std::fs::write(d.join(&a.file), &b).map_err(|_| err("cannot write a file"))?;
                total += a.bytes;
            }
            Ok(DiffusersReport {
                components: self.index.weights.iter().map(|(k, v)| (k.clone(), v.len())).collect(),
                weight_files: self.index.weights.values().map(Vec::len).sum(),
                tensors,
                aux_files: self.index.aux.len(),
                bytes: total,
                skipped: Vec::new(),
                seconds: t0.elapsed().as_secs_f64(),
            })
        })();
        if res.is_err() {
            let _ = std::fs::remove_dir_all(out);
        }
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::safetensors::{build_bytes, Dtype};

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "nxdb-ig-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn lora_kohya() -> Vec<u8> {
        build_bytes(
            &[
                (
                    "lora_unet_down_blocks_0.lora_down.weight",
                    Dtype::F16,
                    &[4, 8],
                    vec![1; 64],
                ),
                (
                    "lora_unet_down_blocks_0.lora_up.weight",
                    Dtype::F16,
                    &[8, 4],
                    vec![2; 64],
                ),
                ("lora_unet_down_blocks_0.alpha", Dtype::F32, &[], vec![0, 0, 128, 63]),
            ],
            &[],
        )
    }

    fn lora_peft() -> Vec<u8> {
        build_bytes(
            &[
                ("base_model.model.x.lora_A.weight", Dtype::F32, &[2, 4], vec![1; 32]),
                ("base_model.model.x.lora_B.weight", Dtype::F32, &[4, 2], vec![2; 32]),
            ],
            &[],
        )
    }

    #[test]
    fn classify_kohya_peft_and_other() {
        let d = tmp("cls");
        let l = Limits::default();
        for (name, bytes, want) in [
            ("k", lora_kohya(), Some(AdapterFormat::Kohya)),
            ("p", lora_peft(), Some(AdapterFormat::Peft)),
            ("o", sample_plain(), None),
        ] {
            let p = d.join(name);
            std::fs::write(&p, bytes).unwrap();
            let h = safetensors::parse_header(&p, &l).unwrap();
            assert_eq!(classify_adapter(&h).map(|i| i.format), want, "{name}");
        }
        assert_eq!(
            classify_adapter(&safetensors::parse_header(&d.join("k"), &l).unwrap())
                .unwrap()
                .rank,
            Some(4)
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    fn sample_plain() -> Vec<u8> {
        build_bytes(&[("w", Dtype::F32, &[2], vec![0; 8])], &[])
    }

    #[test]
    fn adapter_store_registers_routes_and_reads() {
        let d = tmp("ad");
        let k = d.join("k.safetensors");
        std::fs::write(&k, lora_kohya()).unwrap();
        let mut st = AdapterStore::open(&d).unwrap();
        let e = st
            .register("pixel-style", AdapterKind::Style, &["pixel art", "sprites", "8bit"], &k)
            .unwrap();
        assert_eq!(e.format, AdapterFormat::Kohya);
        assert!(
            st.register("pixel-style", AdapterKind::Style, &[], &k).is_err(),
            "duplicate id"
        );
        assert!(st.register("../x", AdapterKind::Lora, &[], &k).is_err(), "path-like id");
        let plain = d.join("plain.safetensors");
        std::fs::write(&plain, sample_plain()).unwrap();
        assert!(
            st.register("plain", AdapterKind::Lora, &["x"], &plain).is_err(),
            "not a lora"
        );
        // reopen: index survives
        let st2 = AdapterStore::open(&d).unwrap();
        assert_eq!(st2.table.pick("a knight, pixel sprite", 0.5).unwrap().id, "pixel-style");
        assert!(st2.table.pick("a knight at dawn", 0.5).is_none());
        // A narrow win is no confident pick; a clear one is.
        assert_eq!(
            st2.table
                .pick_confident("a knight, pixel sprite", 0.5, CONFIDENT_RATIO)
                .unwrap()
                .id,
            "pixel-style"
        );
        assert!(st2.table.pick_confident("a knight at dawn", 0.5, f64::NAN).is_none());
        let mut ad = st2.open_adapter("pixel-style").unwrap();
        assert_eq!(
            ad.read_tensor("lora_unet_down_blocks_0.lora_up.weight", 1024).unwrap(),
            vec![2; 64]
        );
        // hostile index
        std::fs::write(d.join("adapters/index.json"), br#"[{"id":"a","kind":"lora","keywords":[],"format":"kohya","rank":null,"file":"../../etc/x","bytes":0,"sha256":""}]"#).unwrap();
        assert!(AdapterStore::open(&d).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn adapter_routing_accuracy_on_labelled_set() {
        let (table, prompts) = synthetic_adapter_eval();
        assert!(prompts.len() >= 60);
        let (mut right, mut wrong, mut missed, mut false_pos) = (0, 0, 0, 0);
        for (p, want) in &prompts {
            match (table.pick(p, 0.5).map(|x| x.id), want) {
                (Some(a), Some(b)) if &a == b => right += 1,
                (Some(_), Some(_)) => wrong += 1,
                (None, Some(_)) => missed += 1,
                (Some(_), None) => false_pos += 1,
                (None, None) => right += 1,
            }
        }
        let acc = right as f64 / prompts.len() as f64;
        eprintln!("adapter routing: {} prompts, right {right}, wrong {wrong}, no pick {missed}, false pick {false_pos}, accuracy {acc:.3}", prompts.len());
        assert!(acc >= 0.8, "accuracy {acc}");
        assert_eq!(false_pos, 0, "a prompt without a style must not pick an adapter");
    }

    #[test]
    fn keyed_cache_caps_evicts_and_survives_corruption() {
        let d = tmp("kc");
        let lim = CacheLimits {
            max_entry_bytes: 40_000,
            max_total_bytes: 60_000,
        };
        let mut c = KeyedCache::open(&d, lim).unwrap();
        let k = |i: u8| hex(&Sha256::digest([i]));
        assert!(
            c.put(&k(0), &vec![0; 50_000], BTreeMap::new()).is_err(),
            "per-entry cap"
        );
        assert!(c.put("../x", b"a", BTreeMap::new()).is_err(), "key is hex only");
        for i in 0..5u8 {
            c.put(&k(i), &vec![i; 9_000], BTreeMap::new()).unwrap();
            assert!(c.total_bytes() <= lim.max_total_bytes);
        }
        assert!(c.counters.evictions >= 1 && !c.contains(&k(0)), "oldest evicted first");
        assert!(c.contains(&k(4)));
        assert_eq!(c.get(&k(4)).unwrap().0, vec![4; 9_000]);
        // corrupt the file: dropped, counted, miss
        let p = d.join(&k(4)[..2]).join(format!("{}.nxdbp", k(4)));
        let mut raw = std::fs::read(&p).unwrap();
        let n = raw.len();
        raw[n - 1] ^= 1;
        std::fs::write(&p, raw).unwrap();
        assert!(c.get(&k(4)).is_none());
        assert_eq!(c.counters.corrupt, 1);
        assert!(!c.contains(&k(4)));
        // reopen sees the surviving entries
        let c2 = KeyedCache::open(&d, lim).unwrap();
        assert_eq!(c2.len(), c.len());
        assert_eq!(c2.total_bytes(), c.total_bytes());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn latent_and_frame_cache_keys_and_provenance() {
        let d = tmp("gc");
        let mut g = GenCache::open(
            &d,
            CacheLimits {
                max_entry_bytes: 1 << 20,
                max_total_bytes: 8 << 20,
            },
        )
        .unwrap();
        let lat: Vec<u8> = (0..64u8).collect();
        g.put_latent("sd21", "a fox", 7, 10, "F16", &[2, 4, 4], &lat).unwrap();
        assert!(
            g.put_latent("sd21", "a fox", 7, 11, "F16", &[2, 4, 5], &lat).is_err(),
            "size must match shape"
        );
        assert!(g.put_latent("bad id", "p", 1, 1, "F16", &[1], &[0, 0]).is_err());
        let (b, p) = g.get_latent("sd21", "a fox", 7, 10).unwrap();
        assert_eq!(b, lat);
        assert_eq!(
            (p.seed, p.index, p.shape.as_str(), p.dtype.as_str()),
            (7, 10, "2x4x4", "F16")
        );
        assert!(
            !p.prompt_sha256.contains("fox") && p.prompt_sha256.len() == 64,
            "prompt kept as a hash only"
        );
        for (m, pr, s, st) in [
            ("sd22", "a fox", 7, 10),
            ("sd21", "a fox!", 7, 10),
            ("sd21", "a fox", 8, 10),
            ("sd21", "a fox", 7, 9),
        ] {
            assert!(g.get_latent(m, pr, s, st).is_none());
        }
        g.put_latent("sd21", "a fox", 7, 20, "F16", &[2, 4, 4], &lat).unwrap();
        assert_eq!(g.latest_step("sd21", "a fox", 7, 30), Some(20));
        assert_eq!(g.latest_step("sd21", "a fox", 7, 15), Some(10));
        assert_eq!(g.latest_step("sd21", "a fox", 8, 30), None);
        let png = [&b"\x89PNG\r\n\x1a\n"[..], &[0u8; 20]].concat();
        g.put_frame("wan21", "wave", 1, 3, &png).unwrap();
        let (fb, fp) = g.get_frame("wan21", "wave", 1, 3).unwrap();
        assert_eq!((fb, fp.format.as_str()), (png, "png"));
        // length-prefixed key: ("ab","c") differs from ("a","bc")
        assert_ne!(
            derive_key("latent", "m", "ab", 0, 0).unwrap(),
            derive_key("latent", "m", "a", 0, 0).unwrap()
        );
        assert!(derive_key("latent", "m", &"x".repeat(70_000), 0, 0).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn diffusers_folder_roundtrip_and_hostile_entries() {
        let d = tmp("df");
        let src = d.join("sd");
        for c in ["unet", "vae", "text_encoder", "scheduler", "evil"] {
            std::fs::create_dir_all(src.join(c)).unwrap();
        }
        std::fs::write(src.join("model_index.json"), br#"{"_class_name":"T"}"#).unwrap();
        std::fs::write(src.join("unet/config.json"), br#"{"a":1}"#).unwrap();
        std::fs::write(
            src.join("unet/diffusion_pytorch_model-00001-of-00002.safetensors"),
            sample_plain(),
        )
        .unwrap();
        std::fs::write(
            src.join("unet/diffusion_pytorch_model-00002-of-00002.safetensors"),
            lora_peft(),
        )
        .unwrap();
        std::fs::write(src.join("unet/diffusion_pytorch_model.bin"), b"pickle!").unwrap();
        std::fs::write(src.join("vae/diffusion_pytorch_model.safetensors"), sample_plain()).unwrap();
        std::fs::write(src.join("text_encoder/model.safetensors"), sample_plain()).unwrap();
        std::fs::write(src.join("scheduler/scheduler_config.json"), b"{}").unwrap();
        std::fs::write(src.join("evil/x.safetensors"), sample_plain()).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("/etc/passwd", src.join("unet/link.json")).unwrap();
        let dest = d.join("imported");
        let rep = import_diffusers(&src, &dest, &Limits::default()).unwrap();
        assert_eq!(rep.weight_files, 4);
        assert_eq!(rep.components.get("unet"), Some(&2));
        assert!(rep.skipped.iter().any(|s| s.contains("pickle")));
        assert!(rep.skipped.iter().any(|s| s.starts_with("evil")));
        let m = DiffusersModel::open(&dest).unwrap();
        assert_eq!(m.components(), vec!["text_encoder", "unet", "vae"]);
        assert_eq!(m.weight_files("unet").len(), 2);
        let mut p = m
            .open_weights(
                "unet",
                "diffusion_pytorch_model-00002-of-00002.safetensors",
                &Limits::default(),
            )
            .unwrap();
        assert_eq!(
            p.read_tensor("base_model.model.x.lora_B.weight", 100).unwrap(),
            vec![2; 32]
        );
        let out = d.join("exported");
        m.export(&out, &Limits::default()).unwrap();
        for f in [
            "model_index.json",
            "unet/config.json",
            "unet/diffusion_pytorch_model-00001-of-00002.safetensors",
            "vae/diffusion_pytorch_model.safetensors",
            "scheduler/scheduler_config.json",
        ] {
            assert_eq!(
                std::fs::read(src.join(f)).unwrap(),
                std::fs::read(out.join(f)).unwrap(),
                "{f}"
            );
        }
        assert!(!out.join("unet/diffusion_pytorch_model.bin").exists() && !out.join("evil").exists());
        assert!(import_diffusers(&src, &dest, &Limits::default()).is_err(), "no clobber");
        // a bad weight file aborts and leaves no half folder
        std::fs::write(src.join("vae/bad.safetensors"), b"\xff\xff\xff\xff\xff\xff\xff\x7fnope").unwrap();
        let d2 = d.join("imported2");
        assert!(import_diffusers(&src, &d2, &Limits::default()).is_err());
        assert!(!d2.exists());
        let _ = std::fs::remove_dir_all(&d);
    }
}

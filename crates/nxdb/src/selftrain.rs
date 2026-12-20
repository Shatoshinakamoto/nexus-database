// =============================================================================
// File: crates/nxdb/src/selftrain.rs
// Purpose: NXDB-48, the store side of "Self-train" (Train lane of MODEL-BUILDING-TERMS-PLAN: Train, Distil, Fuse,
//          Heal, Self-train). The store turns what it already knows (teach journal documents, lessons, confirmed
//          answers) into TRAINING DATA for per-category adapters, and keeps each trained adapter as a signed,
//          hash-chained, reversible GENERATION stored as a partition. The store grows only under the two growth caps
//          (parameter count and storage size, owner rule 2026-11-30, growth_caps.rs) and the wear budget (wear.rs):
//          either cap, or an exhausted wear budget, refuses the growth BEFORE a byte is written. What stays
//          engine-side: the training itself (gradient steps), the before / after scoring on the LCB-style method or
//          a fact set, and the adapter bytes (the engine hands them in); the store records the scores it is given.
// Inputs:  `Example` records (category, source, text; UNTRUSTED text), a guard registry, caps, a wear context, the
//          adapter bytes and parameter count from the engine, an Ed25519 key (operator).
// Outputs: `selftrain/log.jsonl` (hash chain of generations and selections), `adapters/<category>/gNNNNN.nxdbp`
//          (+ `.sig`), JSON reports (counts, hashes, scores; never example text).
// Security controls:
//   - Guards before training data (NIST SI-10, CWE-20): every example passes the guard registry; the child-safety
//     guard must be present and ON (it is locked, owner D10) or no round runs; an example that any guard fires on
//     (block, flag or route) is dropped and counted, never trained on.
//   - Provenance (NIST SI-7, CWE-345): an example sourced `teach` must match, by SHA-256 of its text, an entry of
//     the store's hash-chained edit log (store_edit `read_log`), so text that was never taught is not trained on.
//   - Caps and wear first (NIST SC-5, CWE-400): parameters (base + all kept generations + this one), storage
//     (all generation bytes ever written, rollbacks do not free them) and the free-disk floor are checked by
//     `GrowthCaps::check`, then the wear ledger is charged as a Background write; a refusal writes nothing.
//   - Integrity and reversibility (NIST AU-10, SI-7): each generation is an Ed25519-signed partition (sign.rs);
//     the log is append-only with `prev` / `hash` links (like the edit log); a rollback appends a `select` entry
//     that makes an earlier generation active again, deleting nothing, so the choice itself is reversible.
//   - No example text in logs or reports (CWE-532, CWE-200); category names are allow-listed `[a-z0-9_-]{1,32}`.
// Dependencies: guards.rs, growth_caps.rs, partition.rs, sign.rs, store_edit.rs (`read_log`), wear.rs; sha2, serde.
// =============================================================================

use crate::growth_caps::{free_disk_bytes, GrowthCaps, Planned};
use crate::guards::{GuardInput, Registry, CHILD_SAFETY_ID};
use crate::partition::{hex, PartitionReader, PartitionWriter, SegmentKind};
use crate::sign::{sign_partition, Signature};
use crate::store::edit::read_log;
use crate::wear::{with_ledger, DriveRef, WriteKind};
use ring::signature::Ed25519KeyPair;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Folder of the generation log inside a store folder.
pub const SELFTRAIN_DIR: &str = "selftrain";
/// Log file name.
pub const LOG_FILE: &str = "log.jsonl";
const MAX_EXAMPLE_BYTES: usize = 64 * 1024;
const MAX_EXAMPLES: usize = 100_000;
const MAX_LOG_BYTES: u64 = 64 << 20;
const MAX_LOG_LINE: usize = 8 * 1024;
const ZERO_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Where a training example came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExampleSource {
    /// A document taught to the store (must appear in the edit log by text hash).
    Teach,
    /// A lesson (LRN) the engine recorded.
    Lesson,
    /// An answer the person confirmed.
    Confirmed,
}

/// One candidate training example.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Example {
    pub category: String,
    pub source: ExampleSource,
    pub text: String,
}

/// Valid category: `[a-z0-9_-]{1,32}` (a path component of the adapter folder, CWE-22).
pub fn valid_category(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// A training set after the guards and the provenance check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Prepared {
    pub category: String,
    /// Examples that passed (their texts, for the engine's trainer).
    #[serde(skip)]
    pub kept: Vec<Example>,
    pub kept_count: usize,
    pub dropped_by_guard: usize,
    pub dropped_unverified: usize,
    pub dropped_other: usize,
    /// SHA-256 over the sorted example hashes: names the data without storing it.
    pub data_sha256: String,
}

fn example_hash(e: &Example) -> String {
    let mut h = Sha256::new();
    h.update(e.category.as_bytes());
    h.update([0]);
    h.update(serde_json::to_vec(&e.source).unwrap_or_default());
    h.update([0]);
    h.update(e.text.as_bytes());
    hex(&h.finalize())
}

/// Filters `examples` of one category into training data.
///
/// `scores` is the engine-side content classifier (guard model scores by `model_ref`, as guards.rs expects). The
/// built-in guards fail closed when a score is missing, so a scorer that returns nothing drops every example.
///
/// `store_dir` is the store whose edit log vouches for `teach` examples (None: every `teach` example is dropped as
/// unverified, fail closed).
///
/// # Errors
/// An invalid category, too many examples, or a registry whose child-safety guard is missing or off.
///
/// # Security
/// Guards run on every example (any firing guard drops it); the child-safety guard must be ON (locked) or nothing
/// runs; `teach` examples need an edit-log match by text hash (CWE-345).
pub fn prepare(
    category: &str,
    examples: &[Example],
    guards: &Registry,
    scores: &dyn Fn(&Example) -> BTreeMap<String, f64>,
    store_dir: Option<&Path>,
) -> Result<Prepared, String> {
    if !valid_category(category) {
        return Err("category must be 1 to 32 characters of a-z, 0-9, _ or -".into());
    }
    if examples.len() > MAX_EXAMPLES {
        return Err("too many examples in one round".into());
    }
    // SECURITY: no training data without the locked child-safety guard in force (owner D10).
    if guards.is_on(CHILD_SAFETY_ID) != Some(true) {
        return Err("the child-safety guard is not on: no training round runs".into());
    }
    let taught: BTreeSet<String> = match store_dir {
        Some(d) => read_log(d, usize::MAX)
            .map_err(|_| "the store's edit log cannot be read".to_string())?
            .tail
            .into_iter()
            .filter(|e| e.op == "teach")
            .filter_map(|e| e.text_sha256)
            .collect(),
        None => BTreeSet::new(),
    };
    let mut p = Prepared {
        category: category.into(),
        kept: Vec::new(),
        kept_count: 0,
        dropped_by_guard: 0,
        dropped_unverified: 0,
        dropped_other: 0,
        data_sha256: String::new(),
    };
    let mut seen = BTreeSet::new();
    for e in examples {
        if e.category != category || e.text.is_empty() || e.text.len() > MAX_EXAMPLE_BYTES {
            p.dropped_other += 1;
            continue;
        }
        if e.source == ExampleSource::Teach && !taught.contains(&hex(&Sha256::digest(e.text.as_bytes()))) {
            p.dropped_unverified += 1;
            continue;
        }
        let fired = guards
            .evaluate(&GuardInput {
                text: e.text.clone(),
                routed_categories: vec![category.into()],
                classifier_scores: scores(e),
            })
            .iter()
            .any(|d| d.fired);
        if fired {
            p.dropped_by_guard += 1;
            continue;
        }
        if seen.insert(example_hash(e)) {
            p.kept.push(e.clone());
        } else {
            p.dropped_other += 1;
        }
    }
    p.kept_count = p.kept.len();
    let mut hs: Vec<String> = seen.into_iter().collect();
    hs.sort();
    let mut h = Sha256::new();
    for x in &hs {
        h.update(x.as_bytes());
    }
    p.data_sha256 = hex(&h.finalize());
    Ok(p)
}

/// One entry of the generation log.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenEntry {
    pub seq: u64,
    pub unix_ms: u64,
    /// `generation` (a trained adapter was stored) or `select` (a generation became active; 0 = no adapter).
    pub op: String,
    pub category: String,
    /// Generation number (generation) or the generation made active (select).
    pub gen: u64,
    pub adapter_root: Option<String>,
    pub adapter_bytes: u64,
    pub parameters: u64,
    pub examples: u64,
    pub dropped_by_guard: u64,
    pub dropped_unverified: u64,
    pub data_sha256: Option<String>,
    /// Scores as the engine measured them (engine / PC check); None when not measured.
    pub score_before: Option<f64>,
    pub score_after: Option<f64>,
    pub prev: String,
    pub hash: String,
}

fn entry_hash(e: &GenEntry) -> String {
    let mut c = e.clone();
    c.hash.clear();
    hex(&Sha256::digest(serde_json::to_vec(&c).expect("plain struct encodes")))
}

/// The log read back and replayed.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Status {
    pub entries: u64,
    /// Every entry parses, `seq` counts up from 0 and every `prev` / `hash` link holds.
    pub chain_ok: bool,
    /// Per category: active generation (0 = none), generations stored, bytes stored.
    pub categories: BTreeMap<String, CategoryStatus>,
    /// Bytes of every generation ever stored (counts against the storage cap; rollbacks free nothing).
    pub total_adapter_bytes: u64,
    /// Parameters of the adapters that are active.
    pub active_parameters: u64,
}

/// One category's replayed state.
#[derive(Debug, Clone, PartialEq, Serialize, Default)]
pub struct CategoryStatus {
    pub active: u64,
    pub generations: u64,
    pub bytes: u64,
    /// Score of the active generation (its `score_after`), or the first generation's `score_before` when none is.
    pub score: Option<f64>,
}

fn log_path(dir: &Path) -> PathBuf {
    dir.join(SELFTRAIN_DIR).join(LOG_FILE)
}

fn read_entries(dir: &Path) -> Result<(Vec<GenEntry>, bool), String> {
    use std::io::BufRead;
    let p = log_path(dir);
    let md = match std::fs::symlink_metadata(&p) {
        Ok(m) => m,
        Err(_) => return Ok((Vec::new(), true)),
    };
    // SECURITY: a regular file only, bounded size (CWE-59, CWE-400).
    if !md.file_type().is_file() || md.len() > MAX_LOG_BYTES {
        return Err("the generation log is not a regular file or is too large".into());
    }
    let f = std::fs::File::open(&p).map_err(|_| "cannot open the generation log")?;
    let mut out: Vec<GenEntry> = Vec::new();
    let mut ok = true;
    for line in std::io::BufReader::new(f).lines() {
        let line = line.map_err(|_| "cannot read the generation log")?;
        if line.len() > MAX_LOG_LINE {
            return Err("a generation log line is too long".into());
        }
        let e: GenEntry = serde_json::from_str(&line).map_err(|_| "a generation log line does not parse")?;
        let prev = out.last().map_or(ZERO_HASH, |p| p.hash.as_str());
        if e.seq != out.len() as u64 || e.prev != prev || e.hash != entry_hash(&e) {
            ok = false;
        }
        out.push(e);
    }
    Ok((out, ok))
}

/// Replays the generation log of `dir` (a store folder).
pub fn status(dir: &Path) -> Result<Status, String> {
    let (es, chain_ok) = read_entries(dir)?;
    let mut cats: BTreeMap<String, CategoryStatus> = BTreeMap::new();
    let mut params: BTreeMap<(String, u64), u64> = BTreeMap::new();
    let mut first_before: BTreeMap<String, Option<f64>> = BTreeMap::new();
    let mut scores: BTreeMap<(String, u64), Option<f64>> = BTreeMap::new();
    let mut total = 0u64;
    for e in &es {
        let c = cats.entry(e.category.clone()).or_default();
        if e.op == "generation" {
            c.generations += 1;
            c.bytes += e.adapter_bytes;
            c.active = e.gen;
            total += e.adapter_bytes;
            params.insert((e.category.clone(), e.gen), e.parameters);
            scores.insert((e.category.clone(), e.gen), e.score_after);
            first_before.entry(e.category.clone()).or_insert(e.score_before);
        } else if e.op == "select" {
            c.active = e.gen;
        }
    }
    let mut active_parameters = 0;
    for (k, c) in cats.iter_mut() {
        if c.active > 0 {
            active_parameters += params.get(&(k.clone(), c.active)).copied().unwrap_or(0);
            c.score = scores.get(&(k.clone(), c.active)).copied().flatten();
        } else {
            c.score = first_before.get(k).copied().flatten();
        }
    }
    Ok(Status {
        entries: es.len() as u64,
        chain_ok,
        categories: cats,
        total_adapter_bytes: total,
        active_parameters,
    })
}

/// Wear context of the drive that holds the store.
pub struct WearCtx<'a> {
    pub ledger: &'a Path,
    pub drive: DriveRef,
    pub now_ms: u64,
}

/// The numbers and keys one generation is stored with.
pub struct Round<'a> {
    pub caps: &'a GrowthCaps,
    /// Parameters of the base model (counted against `max_parameters` together with the kept adapters).
    pub base_parameters: u64,
    pub wear: &'a WearCtx<'a>,
    pub key: &'a Ed25519KeyPair,
    /// Free bytes override (tests); None reads the store's volume.
    pub free_override: Option<u64>,
    pub score_before: Option<f64>,
    pub score_after: Option<f64>,
}

fn append(dir: &Path, mut e: GenEntry) -> Result<GenEntry, String> {
    let (es, ok) = read_entries(dir)?;
    if !ok {
        return Err("the generation log chain is broken: refusing to append".into());
    }
    e.seq = es.len() as u64;
    e.prev = es.last().map_or(ZERO_HASH.to_string(), |p| p.hash.clone());
    e.hash = entry_hash(&e);
    let mut line = serde_json::to_vec(&e).map_err(|_| "cannot encode the log entry")?;
    line.push(b'\n');
    std::fs::create_dir_all(dir.join(SELFTRAIN_DIR)).map_err(|_| "cannot create the selftrain folder")?;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path(dir))
        .map_err(|_| "cannot open the generation log")?;
    f.write_all(&line)
        .and_then(|_| f.sync_data())
        .map_err(|_| "cannot write the generation log")?;
    Ok(e)
}

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// Stores one trained adapter as the next generation of `prep.category`, active at once.
///
/// `adapter` is the engine's trained adapter (opaque bytes) with its parameter count. Order: guards already ran in
/// `prepare`; caps and free-disk floor; wear budget charge; write partition + signature; append the log entry.
///
/// # Errors
/// An empty or oversized adapter, a cap or the free-disk floor crossed, an exhausted wear budget, or a write failure.
/// A refusal writes nothing (a wear charge taken before a failed write is settled back to 0).
///
/// # Security
/// See the file header: caps and wear before any byte, signed partition, append-only chain.
pub fn commit_generation(
    dir: &Path,
    prep: &Prepared,
    adapter: &[u8],
    parameters: u64,
    r: &Round,
) -> Result<GenEntry, String> {
    if adapter.is_empty() || adapter.len() > (1 << 30) || parameters == 0 {
        return Err("the adapter is empty, above 1 GiB or has no parameters".into());
    }
    if prep.kept_count == 0 {
        return Err("no example passed the guards: nothing to train on".into());
    }
    let st = status(dir)?;
    if !st.chain_ok {
        return Err("the generation log chain is broken".into());
    }
    let cat = st.categories.get(&prep.category).cloned().unwrap_or_default();
    let gen = cat.generations + 1;
    // Caps (parameters: base + active adapters of other categories + the new one; storage: every byte ever stored).
    let others: u64 = st
        .categories
        .iter()
        .filter(|(k, _)| **k != prep.category)
        .map(|(k, c)| (k, c.active))
        .map(|(k, a)| if a > 0 { adapter_params(dir, k, a) } else { 0 })
        .sum();
    let planned = Planned {
        parameters: r.base_parameters.saturating_add(others).saturating_add(parameters),
        new_bytes: adapter.len() as u64 + 4096,
        existing_bytes: st.total_adapter_bytes,
    };
    let free = r.free_override.or_else(|| free_disk_bytes(dir));
    r.caps.check(&planned, free)?;
    // Wear budget (NXDB-25): a background write the budget may refuse.
    let dec = with_ledger(r.wear.ledger, |l| {
        l.charge(
            &r.wear.drive,
            WriteKind::Background,
            planned.new_bytes,
            r.wear.now_ms,
            true,
        )
    })
    .map_err(|e| format!("wear ledger: {}", e.0))?;
    if !dec.allowed {
        return Err("growth refused: the daily write-wear budget of this drive is used up".into());
    }
    let res = write_generation(dir, prep, adapter, parameters, r, gen);
    if res.is_err() {
        // Give the charge back: nothing (or a removed partial file) was written.
        let _ = with_ledger(r.wear.ledger, |l| l.settle(&dec, 0));
    }
    res
}

fn adapter_params(dir: &Path, cat: &str, gen: u64) -> u64 {
    read_entries(dir)
        .map(|(es, _)| {
            es.iter()
                .find(|e| e.op == "generation" && e.category == cat && e.gen == gen)
                .map_or(0, |e| e.parameters)
        })
        .unwrap_or(0)
}

fn adapter_path(dir: &Path, cat: &str, gen: u64) -> PathBuf {
    dir.join("adapters").join(cat).join(format!("g{gen:05}.nxdbp"))
}

fn write_generation(
    dir: &Path,
    prep: &Prepared,
    adapter: &[u8],
    parameters: u64,
    r: &Round,
    gen: u64,
) -> Result<GenEntry, String> {
    let path = adapter_path(dir, &prep.category, gen);
    std::fs::create_dir_all(path.parent().expect("has a parent")).map_err(|_| "cannot create the adapter folder")?;
    let sig_path = path.with_extension("nxdbp.sig");
    let built = (|| -> Result<String, String> {
        let mut w = PartitionWriter::create(&path, 1 << 20, 65_536).map_err(|e| e.to_string())?;
        w.set_attr("nxu_format", "nxdb-nxu-v1");
        w.set_attr("category", &prep.category);
        w.set_attr("generation", &gen.to_string());
        w.set_attr("data_sha256", &prep.data_sha256);
        let attrs = BTreeMap::from([("parameters".to_string(), parameters.to_string())]);
        w.add_segment(
            "adapter/weights",
            SegmentKind::Extent,
            attrs,
            &mut &adapter[..],
            adapter.len() as u64,
        )
        .map_err(|e| e.to_string())?;
        let m = w.finish().map_err(|e| e.to_string())?;
        let label = format!("nxu:{}:g{gen:05}", prep.category);
        sign_partition(&path, r.key, &label, now_unix_ms(), &sig_path).map_err(|e| e.0.to_string())?;
        Ok(m.root)
    })();
    let root = match built {
        Ok(root) => root,
        Err(e) => {
            let _ = std::fs::remove_file(&path);
            let _ = std::fs::remove_file(&sig_path);
            return Err(e);
        }
    };
    let adapter_bytes = std::fs::metadata(&path).map_or(adapter.len() as u64, |m| m.len());
    append(
        dir,
        GenEntry {
            seq: 0,
            unix_ms: now_unix_ms(),
            op: "generation".into(),
            category: prep.category.clone(),
            gen,
            adapter_root: Some(root),
            adapter_bytes,
            parameters,
            examples: prep.kept_count as u64,
            dropped_by_guard: prep.dropped_by_guard as u64,
            dropped_unverified: prep.dropped_unverified as u64,
            data_sha256: Some(prep.data_sha256.clone()),
            score_before: r.score_before,
            score_after: r.score_after,
            prev: String::new(),
            hash: String::new(),
        },
    )
}

/// Makes generation `to` of `category` the active one (0 = no adapter). Appends a `select` entry; deletes nothing.
///
/// # Errors
/// An unknown category or generation, or a broken log chain.
pub fn select_generation(dir: &Path, category: &str, to: u64) -> Result<GenEntry, String> {
    let st = status(dir)?;
    let c = st.categories.get(category).ok_or("unknown category")?;
    if !st.chain_ok || to > c.generations {
        return Err("unknown generation or broken log chain".into());
    }
    append(
        dir,
        GenEntry {
            seq: 0,
            unix_ms: now_unix_ms(),
            op: "select".into(),
            category: category.into(),
            gen: to,
            adapter_root: None,
            adapter_bytes: 0,
            parameters: 0,
            examples: 0,
            dropped_by_guard: 0,
            dropped_unverified: 0,
            data_sha256: None,
            score_before: None,
            score_after: None,
            prev: String::new(),
            hash: String::new(),
        },
    )
}

/// Checks one stored generation: its partition verifies end to end, its root equals the log's, and its signature
/// verifies against `trusted` keys.
pub fn verify_generation(dir: &Path, category: &str, gen: u64, trusted: &[[u8; 32]]) -> Result<(), String> {
    let (es, ok) = read_entries(dir)?;
    if !ok {
        return Err("the generation log chain is broken".into());
    }
    let e = es
        .iter()
        .find(|e| e.op == "generation" && e.category == category && e.gen == gen)
        .ok_or("unknown generation")?;
    let p = adapter_path(dir, category, gen);
    let mut r = PartitionReader::open(&p).map_err(|e| e.to_string())?;
    if Some(&r.manifest().root) != e.adapter_root.as_ref() {
        return Err("the adapter partition is not the one the log names".into());
    }
    r.verify_all().map_err(|e| e.to_string())?;
    let sig: Signature = crate::sign::read_signature(&p.with_extension("nxdbp.sig")).map_err(|e| e.0.to_string())?;
    crate::sign::verify_signature(&p, &sig, trusted, now_unix_ms().saturating_add(1)).map_err(|e| e.0.to_string())?;
    Ok(())
}

/// Reads the adapter bytes of generation `gen` of `category` for the engine to load (NXDB-48 round: the engine
/// re-installs exactly what the store holds). Refuses adapters above `max_bytes`.
///
/// # Security
/// [`verify_generation`] runs first (log chain, partition root named by the log, every chunk, and the Ed25519
/// signature against `trusted`, deny by default), so unsigned or changed bytes never reach the engine (NIST SI-7,
/// CWE-345); the size is checked before the buffer is allocated (CWE-400).
pub fn read_generation(
    dir: &Path,
    category: &str,
    gen: u64,
    trusted: &[[u8; 32]],
    max_bytes: u64,
) -> Result<Vec<u8>, String> {
    verify_generation(dir, category, gen, trusted)?;
    let mut r = PartitionReader::open(&adapter_path(dir, category, gen)).map_err(|e| e.to_string())?;
    let len = r
        .segment("adapter/weights")
        .ok_or("the adapter segment is missing")?
        .length;
    if len > max_bytes {
        return Err("the adapter is larger than the cap".into());
    }
    r.read_range("adapter/weights", 0, len, max_bytes)
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guards::{Action, Detector, GuardDef, Lock};
    use crate::sign::{load_or_create_key, public_key_hex, unhex};
    use crate::storage::DeviceClass;
    use crate::store::{build, Store};

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nxdb-st-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// A tiny store with one taught document; returns (work dir, store dir).
    fn store(tag: &str) -> (PathBuf, PathBuf) {
        let d = tmp(tag);
        let mut s = String::new();
        for (i, t) in ["red apple fruit sweet orchard", "river flows into the sea delta"]
            .iter()
            .enumerate()
        {
            let (a, c, sh) = if i == 0 {
                ("A", "x1", "A/X/x1/s000")
            } else {
                ("B", "z1", "B/Z/z1/s000")
            };
            let b = if i == 0 { "X" } else { "Z" };
            s.push_str(
                &serde_json::json!({"id": 100 + i, "l1": a, "l2": b, "l3": c, "shard": sh, "text": t}).to_string(),
            );
            s.push('\n');
        }
        std::fs::write(d.join("corpus.jsonl"), s).unwrap();
        let sd = d.join("store");
        build(&d.join("corpus.jsonl"), &sd, 4).unwrap();
        let mut st = Store::open(&sd, 64).unwrap();
        st.teach("A/X/x1", "plum tree fruit orchard blossom", None).unwrap();
        drop(st);
        (d, sd)
    }

    fn ex(source: ExampleSource, text: &str) -> Example {
        Example {
            category: "fruit".into(),
            source,
            text: text.into(),
        }
    }

    /// Stands in for the engine's classifier: every model_ref scores 0.0 (safe) unless the text says `unsafe-marker`.
    fn safe_scores(e: &Example) -> BTreeMap<String, f64> {
        let v = if e.text.contains("unsafe-marker") { 0.9 } else { 0.0 };
        [
            "nexus-content-safety/child-safety",
            "nexus-content-safety/mass-casualty-weapons",
        ]
        .iter()
        .map(|k| (k.to_string(), v))
        .collect()
    }

    fn guards() -> Registry {
        let mut r = Registry::new();
        r.define(GuardDef {
            id: "test-block".into(),
            title: "test".into(),
            lock: Lock::Switchable,
            default_on: true,
            fail_closed: false,
            detectors: vec![Detector::Lexical {
                terms: vec!["forbiddenword".into()],
            }],
            action: Action::Block,
        })
        .unwrap();
        r
    }

    #[test]
    fn data_is_filtered_by_guards_and_provenance() {
        let (d, sd) = store("prep");
        let exs = [
            ex(ExampleSource::Teach, "plum tree fruit orchard blossom"),
            ex(ExampleSource::Teach, "never taught text"),
            ex(ExampleSource::Lesson, "lesson about fruit"),
            ex(ExampleSource::Confirmed, "contains forbiddenword here"),
            ex(ExampleSource::Lesson, "lesson about fruit"),
            Example {
                category: "other".into(),
                source: ExampleSource::Lesson,
                text: "x".into(),
            },
        ];
        let p = prepare("fruit", &exs, &guards(), &safe_scores, Some(&sd)).unwrap();
        assert_eq!(
            (p.kept_count, p.dropped_by_guard, p.dropped_unverified, p.dropped_other),
            (2, 1, 1, 2)
        );
        // No store: every teach example is unverified.
        let p2 = prepare("fruit", &exs, &guards(), &safe_scores, None).unwrap();
        assert_eq!(p2.dropped_unverified, 2);
        assert_ne!(p.data_sha256, p2.data_sha256);
        assert!(prepare("../x", &exs, &guards(), &safe_scores, None).is_err());
        assert!(guards().is_on(CHILD_SAFETY_ID) == Some(true));
        // The classifier flags a text: dropped. No scores at all: the locked guard fails closed, nothing is kept.
        let flagged = [
            ex(ExampleSource::Lesson, "fine"),
            ex(ExampleSource::Lesson, "has unsafe-marker"),
        ];
        let pf = prepare("fruit", &flagged, &guards(), &safe_scores, None).unwrap();
        assert_eq!((pf.kept_count, pf.dropped_by_guard), (1, 1));
        let none = prepare("fruit", &flagged, &guards(), &|_| BTreeMap::new(), None).unwrap();
        assert_eq!((none.kept_count, none.dropped_by_guard), (0, 2));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn generations_are_capped_wear_checked_signed_and_reversible() {
        let (d, sd) = store("gen");
        let key = load_or_create_key(&d).unwrap().0;
        let trusted = [unhex::<32>(&public_key_hex(&key)).unwrap()];
        let exs = [
            ex(ExampleSource::Lesson, "lesson about fruit"),
            ex(ExampleSource::Confirmed, "plums are fruit"),
        ];
        let prep = prepare("fruit", &exs, &guards(), &safe_scores, Some(&sd)).unwrap();
        let ledger = d.join("wear.json");
        let wear = WearCtx {
            ledger: &ledger,
            drive: DriveRef {
                key: "test-drive".into(),
                class: DeviceClass::Ram,
                capacity_bytes: None,
            },
            now_ms: 1_797_088_336_223,
        };
        let caps = GrowthCaps {
            max_parameters: Some(1_000_100),
            max_storage_bytes: Some(1 << 20),
            min_free_disk_bytes: 0,
        };
        let mk = |caps: &GrowthCaps, before, after| -> Result<GenEntry, String> {
            let r = Round {
                caps,
                base_parameters: 1_000_000,
                wear: &wear,
                key: &key,
                free_override: Some(u64::MAX),
                score_before: before,
                score_after: after,
            };
            commit_generation(&sd, &prep, &vec![7u8; 5000], 60, &r)
        };
        let g1 = mk(&caps, Some(0.40), Some(0.55)).unwrap();
        assert_eq!((g1.gen, g1.seq), (1, 0));
        let g2 = mk(&caps, Some(0.55), Some(0.50)).unwrap();
        assert_eq!(g2.gen, 2);
        let st = status(&sd).unwrap();
        assert!(st.chain_ok);
        let c = &st.categories["fruit"];
        assert_eq!((c.active, c.generations, c.score), (2, 2, Some(0.50)));
        verify_generation(&sd, "fruit", 1, &trusted).unwrap();
        assert!(verify_generation(&sd, "fruit", 1, &[]).is_err(), "deny by default");
        assert_eq!(
            read_generation(&sd, "fruit", 1, &trusted, 1 << 20).unwrap(),
            vec![7u8; 5000]
        );
        assert!(
            read_generation(&sd, "fruit", 1, &[], 1 << 20).is_err(),
            "unsigned for this key: refused"
        );
        assert!(read_generation(&sd, "fruit", 1, &trusted, 4999).is_err(), "cap checked");
        // Rollback restores the earlier generation and its score; nothing is deleted.
        select_generation(&sd, "fruit", 1).unwrap();
        let st = status(&sd).unwrap();
        assert_eq!(
            (st.categories["fruit"].active, st.categories["fruit"].score),
            (1, Some(0.55))
        );
        assert!(adapter_path(&sd, "fruit", 2).exists());
        select_generation(&sd, "fruit", 0).unwrap();
        assert_eq!(
            status(&sd).unwrap().categories["fruit"].score,
            Some(0.40),
            "no adapter: the score before training"
        );
        assert!(select_generation(&sd, "fruit", 3).is_err() && select_generation(&sd, "nope", 0).is_err());
        // Parameter cap: base 1,000,000 + 60 is fine, +120 is over 1,000,100.
        select_generation(&sd, "fruit", 2).unwrap();
        let tight = GrowthCaps {
            max_parameters: Some(1_000_050),
            ..caps
        };
        assert!(mk(&tight, None, None).unwrap_err().contains("parameter cap"));
        // Storage cap counts every generation ever stored (rollbacks free nothing).
        let small = GrowthCaps {
            max_storage_bytes: Some(2 * 70_000),
            ..caps
        };
        let before = status(&sd).unwrap().total_adapter_bytes;
        assert!(before > 2 * 65_536);
        assert!(mk(&small, None, None).unwrap_err().contains("storage cap"));
        assert!(!adapter_path(&sd, "fruit", 3).exists(), "a refusal writes nothing");
        // Free-disk floor.
        let floor = GrowthCaps {
            min_free_disk_bytes: 1 << 30,
            ..caps
        };
        let r = Round {
            caps: &floor,
            base_parameters: 1_000_000,
            wear: &wear,
            key: &key,
            free_override: Some(1 << 20),
            score_before: None,
            score_after: None,
        };
        assert!(commit_generation(&sd, &prep, &[1u8; 10], 1, &r)
            .unwrap_err()
            .contains("kept free"));
        // Tamper: a changed log entry breaks the chain and stops appends.
        let lp = log_path(&sd);
        let txt = std::fs::read_to_string(&lp)
            .unwrap()
            .replacen("\"examples\":2", "\"examples\":9", 1);
        std::fs::write(&lp, txt).unwrap();
        assert!(!status(&sd).unwrap().chain_ok);
        assert!(mk(&caps, None, None).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn an_exhausted_wear_budget_refuses_growth() {
        let (d, sd) = store("wear");
        let key = load_or_create_key(&d).unwrap().0;
        let prep = prepare(
            "fruit",
            &[ex(ExampleSource::Lesson, "lesson")],
            &guards(),
            &safe_scores,
            None,
        )
        .unwrap();
        let ledger = d.join("wear.json");
        let now = 1_797_088_336_223;
        let drive = DriveRef {
            key: "tiny-ssd".into(),
            class: DeviceClass::Ssd,
            capacity_bytes: Some(32_000_000_000),
        };
        // Use the whole daily budget with an operator write, then a background growth must be refused.
        with_ledger(&ledger, |l| l.charge(&drive, WriteKind::Operator, 1 << 40, now, false)).unwrap();
        let wear = WearCtx {
            ledger: &ledger,
            drive,
            now_ms: now,
        };
        let caps = GrowthCaps {
            min_free_disk_bytes: 0,
            ..GrowthCaps::default()
        };
        let r = Round {
            caps: &caps,
            base_parameters: 1,
            wear: &wear,
            key: &key,
            free_override: Some(u64::MAX),
            score_before: None,
            score_after: None,
        };
        let e = commit_generation(&sd, &prep, &[1u8; 100], 5, &r).unwrap_err();
        assert!(e.contains("wear"), "{e}");
        assert!(!sd.join("adapters").exists() && status(&sd).unwrap().entries == 0);
        std::fs::remove_dir_all(&d).unwrap();
    }
}

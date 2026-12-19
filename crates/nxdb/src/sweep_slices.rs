// =============================================================================
// File: crates/nxdb/src/sweep_slices.rs
// Purpose: NXDB-46, partitions as slices for the runtime's sweep modes (nexus-engine `sweep_exec.rs`: full audit,
//          until answered, N cycles, incremental). A sweep reads slices in some order; today the order is the file
//          order or a text ranker. Here a slice is a partition (`SweepSlice`) and:
//            * the ORDER comes from the router: topic probability of the question (router.rs `leaf_posterior`),
//              optionally the word-pair sketch pass (a partition holding the question's word pairs goes first) and
//              optionally divided by the partition's read cost (`router::read_cost` of a device class), so a
//              sweep reaches the answering partition early (`order`, `OrderMode`);
//            * a FULL AUDIT writes a RECEIPT (`Receipt`): one hash-chained entry per partition root read, optionally
//              signed with an Ed25519 key (same `ring` + domain-separation scheme as sign.rs); `verify_receipt`
//              checks chain, signature, and every root against the store as it is now;
//            * an INCREMENTAL sweep (`incremental_plan`, `next_receipt`) rereads only partitions whose root differs
//              from the last verified receipt (or are new) and carries the rest forward with their old read cycle;
//            * each slice may name a `family` (a Bundle member, NXDB-45); `by_family` splits an order into one run
//              per family so each family's executor gets its own slices.
//          This module never runs a model and never decides an answer: the executor still accepts an answer only
//          when its evidence is copied from a slice it was shown. Order changes WHICH slice is shown first, not what
//          counts as an answer.
// Inputs:  question text (UNTRUSTED, only tokenised), router Index (trusted, already verified), partition files
//          (UNTRUSTED, opened through PartitionReader), a previous receipt (UNTRUSTED JSON), an optional signing
//          key (trusted, operator), trusted public keys (operator).
// Outputs: slice orders (index lists), receipts (JSON-serialisable), verification reports, byte counts.
// Security controls:
//   - CWE-345 / CWE-354: a receipt entry hash covers previous hash, partition name, root, bytes, family and read
//     cycle; changing, dropping, adding or reordering any entry breaks the chain (NIST AU-10, SI-7).
//   - CWE-347 / NIST IA-9: the signature covers the chain head under its own domain prefix, so it cannot be replayed
//     as a partition signature (sign.rs) and vice versa; only operator-listed keys are accepted; deny by default.
//   - Completeness: `verify_receipt` requires the receipt's partition set to EQUAL the store's (no partition left
//     out of an audit, none invented), and every root to equal the root the partition has now.
//   - CWE-20: partition names and family names are allow-listed (`valid_name`, `valid_family`); counts bounded
//     (`MAX_SLICES`); a receipt from a file is size-checked by the caller and re-validated here.
//   - CWE-400: all work is linear in the slice count; nothing here reads partition data except `read_root_deep`.
//   - Honest limit: an incremental sweep trusts the manifest root of an unchanged partition (it does not reread
//     chunks); silent bit rot inside a chunk shows only in a deep audit (`read_root_deep` = `verify_all`).
// Dependencies: sha2 (chain), ring (Ed25519, already pinned for sign.rs), router.rs, partition.rs, storage.rs.
// =============================================================================

use crate::partition::{hex, valid_name, PartitionReader};
use crate::router::{read_cost, Index};
use crate::sign::{public_key_hex, unhex, valid_label};
use crate::storage::DeviceClass;
use ring::signature::{Ed25519KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::Path;

/// Receipt format label.
pub const RECEIPT_FORMAT: &str = "nxdb-sweep-receipt-v1";
/// Most slices in one sweep (CWE-400).
pub const MAX_SLICES: usize = 1_000_000;
/// Chain start: 64 zero hex digits.
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
/// Weight of a partition that fails the sketch pass, relative to one that passes (a partition that holds the
/// question's word pairs is about 20 times as likely to hold the answer as its topic alone says; measured, see
/// docs/research/nxdb46-sweep-slices.md).
pub const SKETCH_MISS_WEIGHT: f64 = 0.05;
/// Clock-skew allowance for a signing time, as in sign.rs.
const SKEW_MS: u64 = 5 * 60 * 1000;

/// SECURITY: family names become routing keys: short, plain (CWE-20).
pub fn valid_family(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
}

/// One partition offered as a sweep slice.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SweepSlice {
    /// Partition name (router name, e.g. `a/b/c/shard1`).
    pub partition: String,
    /// Bytes a full read costs.
    pub bytes: u64,
    /// Index into `Index::leaves`.
    pub leaf: usize,
    /// Partition Merkle root (hex) as read now.
    pub root: String,
    /// Optional executor family (Bundle member) this slice belongs to.
    pub family: Option<String>,
}

impl SweepSlice {
    /// Builds a slice, checking names and the root's spelling.
    ///
    /// # Errors
    /// A one-line reason.
    pub fn new(partition: &str, bytes: u64, leaf: usize, root: &str, family: Option<&str>) -> Result<Self, String> {
        if !valid_name(partition) {
            return Err("partition name not allowed".into());
        }
        if unhex::<32>(root).is_none() {
            return Err("root is not 64 lower-case hex digits".into());
        }
        if family.is_some_and(|f| !valid_family(f)) {
            return Err("family name not allowed".into());
        }
        Ok(Self {
            partition: partition.to_string(),
            bytes,
            leaf,
            root: root.to_string(),
            family: family.map(str::to_string),
        })
    }
}

/// Builds the slices of a router index: one per router partition. `root_of(name)` gives the partition's current
/// root (None = the partition is missing: refused); `family_of(name)` its family.
///
/// # Errors
/// More than [`MAX_SLICES`], a missing root, or a bad name.
pub fn slices_from_index(
    ix: &Index,
    root_of: impl Fn(&str) -> Option<String>,
    family_of: impl Fn(&str) -> Option<String>,
) -> Result<Vec<SweepSlice>, String> {
    if ix.partitions.len() > MAX_SLICES {
        return Err("too many slices".into());
    }
    ix.partitions
        .iter()
        .map(|p| {
            let root = root_of(&p.name).ok_or("a partition has no root")?;
            SweepSlice::new(&p.name, p.bytes, p.leaf, &root, family_of(&p.name).as_deref())
        })
        .collect()
}

/// Root of a partition file from its manifest (one header read; the root binds every chunk hash).
///
/// # Errors
/// The file is not a valid partition.
pub fn read_root(path: &Path) -> Result<String, String> {
    PartitionReader::open(path)
        .map(|r| r.manifest().root.clone())
        .map_err(|_| "cannot open partition".to_string())
}

/// Root of a partition file after reading and checking EVERY chunk (a deep audit read). Returns (root, bytes read).
///
/// # Errors
/// A damaged chunk or file.
pub fn read_root_deep(path: &Path) -> Result<(String, u64), String> {
    let mut r = PartitionReader::open(path).map_err(|_| "cannot open partition".to_string())?;
    let root = r.manifest().root.clone();
    let (_, bytes) = r.verify_all().map_err(|_| "a chunk failed its check".to_string())?;
    Ok((root, bytes))
}

/// How slices are ordered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrderMode {
    /// Store order (today's behaviour, the baseline).
    Unordered,
    /// Topic probability only.
    Probability,
    /// Topic probability x sketch pass.
    Sketch,
    /// Topic probability x sketch pass, divided by the read cost on a device class (cheap first when equally likely).
    SketchPerCost(DeviceClass),
}

/// Slice order for a question: indices into `slices`, best first, ties broken by store order (stable, so equal
/// scores never reshuffle between runs).
///
/// Security: only tokenises the question; an unknown leaf index scores 0 instead of panicking (CWE-129).
pub fn order(ix: &Index, slices: &[SweepSlice], question: &str, mode: OrderMode) -> Vec<usize> {
    let mut idx: Vec<usize> = (0..slices.len()).collect();
    if mode == OrderMode::Unordered {
        return idx;
    }
    let post = ix.leaf_posterior(question);
    let pass: HashSet<&str> = if matches!(mode, OrderMode::Sketch | OrderMode::SketchPerCost(_)) {
        // A plain question is no phrase of any document, so the whole-question pass finds nothing; its rare word
        // runs (router spans, NXDB-38c) do. A partition in either set holds the question's words as written.
        let mut set: HashSet<&str> = ix
            .sketch_pass(question, None)
            .into_iter()
            .map(|p| ix.partitions[p].name.as_str())
            .collect();
        // Only the best run (highest weight, then longest): the weaker single-word runs name the whole topic.
        for sp in ix.spans(question, 64, 8, 0.0).into_iter().take(1) {
            set.extend(
                sp.parts
                    .iter()
                    .filter_map(|&p| ix.partitions.get(p))
                    .map(|p| p.name.as_str()),
            );
        }
        set
    } else {
        HashSet::new()
    };
    let score = |s: &SweepSlice| -> f64 {
        let mut x = post.get(s.leaf).copied().unwrap_or(0.0);
        if matches!(mode, OrderMode::Sketch | OrderMode::SketchPerCost(_)) && !pass.contains(s.partition.as_str()) {
            x *= SKETCH_MISS_WEIGHT;
        }
        if let OrderMode::SketchPerCost(c) = mode {
            x /= read_cost(c, s.bytes).max(1e-9);
        }
        x
    };
    let sc: Vec<f64> = slices.iter().map(score).collect();
    idx.sort_by(|&a, &b| sc[b].total_cmp(&sc[a]).then(a.cmp(&b)));
    idx
}

/// Position (1-based) of `partition` in an order, or None.
pub fn rank_of(slices: &[SweepSlice], ord: &[usize], partition: &str) -> Option<usize> {
    ord.iter()
        .position(|&i| slices[i].partition == partition)
        .map(|p| p + 1)
}

/// What a sweep runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SweepKind {
    /// Every slice, no early stop.
    Full,
    /// Slices in order until the executor accepts an answer (it stops the loop; the plan lists the most cycles).
    UntilAnswered { max_cycles: usize },
    /// Exactly this many cycles.
    Cycles(usize),
}

/// Splits an order into cycles of `per_cycle` slices (1..=1,000). The executor runs the cycles in order.
pub fn plan_cycles(ord: &[usize], per_cycle: usize, kind: SweepKind) -> Vec<Vec<usize>> {
    let per = per_cycle.clamp(1, 1000);
    let all = ord.chunks(per).map(<[usize]>::to_vec);
    match kind {
        SweepKind::Full => all.collect(),
        SweepKind::UntilAnswered { max_cycles } | SweepKind::Cycles(max_cycles) => all.take(max_cycles).collect(),
    }
}

/// Splits an order by family, each family's slices in the given order; families appear in order of their best
/// slice. Slices without a family come under `None`. Each group goes to that family's executor.
pub fn by_family(slices: &[SweepSlice], ord: &[usize]) -> Vec<(Option<String>, Vec<usize>)> {
    let mut out: Vec<(Option<String>, Vec<usize>)> = Vec::new();
    for &i in ord {
        let f = slices[i].family.clone();
        match out.iter_mut().find(|(g, _)| *g == f) {
            Some((_, v)) => v.push(i),
            None => out.push((f, vec![i])),
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------------------------
// Receipt
// ---------------------------------------------------------------------------------------------------------------

/// One partition root read, chained to the one before.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptEntry {
    pub partition: String,
    pub root: String,
    pub bytes: u64,
    pub family: Option<String>,
    /// The sweep run in which this root was last actually read (an incremental run keeps the old number).
    pub read_run: u64,
    /// Hash of the entry before (GENESIS for the first).
    pub prev: String,
    /// SHA-256 over domain, prev, and the fields above.
    pub hash: String,
}

/// Detached signature over the chain head.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptSig {
    pub public_key: String,
    pub signed_at_ms: u64,
    pub label: String,
    pub signature: String,
}

/// A sweep receipt.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub format: String,
    /// Sweep run number (1, 2, ...).
    pub run: u64,
    pub entries: Vec<ReceiptEntry>,
    /// Hash of the last entry (GENESIS for an empty receipt).
    pub head: String,
    pub signature: Option<ReceiptSig>,
}

/// Signing request: key, label, time (ms).
pub struct SignWith<'a> {
    pub key: &'a Ed25519KeyPair,
    pub label: &'a str,
    pub now_ms: u64,
}

fn entry_hash(prev: &str, partition: &str, root: &str, bytes: u64, family: Option<&str>, read_run: u64) -> String {
    let mut h = Sha256::new();
    h.update(RECEIPT_FORMAT.as_bytes());
    h.update([0u8]);
    h.update(prev.as_bytes());
    // Length-prefixed fields: no two field splits give the same bytes (CWE-345).
    for f in [partition.as_bytes(), root.as_bytes(), family.unwrap_or("").as_bytes()] {
        h.update((f.len() as u32).to_le_bytes());
        h.update(f);
    }
    h.update([u8::from(family.is_some())]);
    h.update(bytes.to_le_bytes());
    h.update(read_run.to_le_bytes());
    hex(&h.finalize())
}

fn sig_message(head: &str, run: u64, signed_at_ms: u64, label: &str) -> Vec<u8> {
    // SECURITY: own domain prefix, so this can never be replayed as a partition signature.
    let mut m = Vec::new();
    m.extend_from_slice(RECEIPT_FORMAT.as_bytes());
    m.push(0);
    m.extend_from_slice(head.as_bytes());
    m.extend_from_slice(&run.to_le_bytes());
    m.extend_from_slice(&signed_at_ms.to_le_bytes());
    m.extend_from_slice(&(label.len() as u16).to_le_bytes());
    m.extend_from_slice(label.as_bytes());
    m
}

/// Builds a receipt from `(slice index, read_run)` pairs in visiting order.
fn chain(slices: &[SweepSlice], visited: &[(usize, u64)], run: u64, sign: Option<SignWith>) -> Result<Receipt, String> {
    let mut prev = GENESIS.to_string();
    let mut entries = Vec::with_capacity(visited.len());
    for &(i, read_run) in visited {
        let s = slices.get(i).ok_or("slice index out of range")?;
        let hash = entry_hash(&prev, &s.partition, &s.root, s.bytes, s.family.as_deref(), read_run);
        entries.push(ReceiptEntry {
            partition: s.partition.clone(),
            root: s.root.clone(),
            bytes: s.bytes,
            family: s.family.clone(),
            read_run,
            prev: std::mem::replace(&mut prev, hash.clone()),
            hash,
        });
    }
    let signature = match sign {
        None => None,
        Some(w) => {
            if !valid_label(w.label) {
                return Err("bad signer label".into());
            }
            let sig = w.key.sign(&sig_message(&prev, run, w.now_ms, w.label));
            Some(ReceiptSig {
                public_key: public_key_hex(w.key),
                signed_at_ms: w.now_ms,
                label: w.label.to_string(),
                signature: hex(sig.as_ref()),
            })
        }
    };
    Ok(Receipt {
        format: RECEIPT_FORMAT.into(),
        run,
        entries,
        head: prev,
        signature,
    })
}

/// Full-audit receipt: every slice, in the order the sweep visited them (`ord`, a permutation of all slices).
///
/// # Errors
/// `ord` is not a permutation of the slices, or a bad label.
pub fn full_receipt(slices: &[SweepSlice], ord: &[usize], run: u64, sign: Option<SignWith>) -> Result<Receipt, String> {
    // SECURITY: a full audit must name every partition exactly once (completeness, CWE-345).
    let seen: HashSet<usize> = ord.iter().copied().collect();
    if ord.len() != slices.len() || seen.len() != slices.len() || ord.iter().any(|&i| i >= slices.len()) {
        return Err("order is not a permutation of the slices".into());
    }
    let v: Vec<(usize, u64)> = ord.iter().map(|&i| (i, run)).collect();
    chain(slices, &v, run, sign)
}

/// What a verification found out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub entries: usize,
    pub signed: bool,
}

/// Checks the receipt's own chain and (when a signature is present or keys are given) the signature. Does not
/// compare with the store: see [`verify_receipt`].
///
/// # Errors
/// A short reason code.
pub fn verify_chain(r: &Receipt, trusted: Option<&[[u8; 32]]>, now_ms: u64) -> Result<Verified, &'static str> {
    if r.format != RECEIPT_FORMAT || r.entries.len() > MAX_SLICES {
        return Err("bad_format");
    }
    let mut prev = GENESIS.to_string();
    for e in &r.entries {
        if !valid_name(&e.partition)
            || unhex::<32>(&e.root).is_none()
            || e.family.as_deref().is_some_and(|f| !valid_family(f))
        {
            return Err("bad_entry");
        }
        if e.prev != prev
            || e.hash != entry_hash(&prev, &e.partition, &e.root, e.bytes, e.family.as_deref(), e.read_run)
        {
            return Err("chain_broken");
        }
        if e.read_run > r.run {
            return Err("bad_entry");
        }
        prev = e.hash.clone();
    }
    if r.head != prev {
        return Err("chain_broken");
    }
    match (&r.signature, trusted) {
        (None, None) => Ok(Verified {
            entries: r.entries.len(),
            signed: false,
        }),
        (None, Some(_)) => Err("unsigned"),
        (Some(s), t) => {
            if !valid_label(&s.label) {
                return Err("bad_signature");
            }
            let pk = unhex::<32>(&s.public_key).ok_or("bad_signature")?;
            let sg = unhex::<64>(&s.signature).ok_or("bad_signature")?;
            // SECURITY: deny by default: with a signature present, keys must be given and must list the signer.
            let list = t.ok_or("untrusted_key")?;
            if !list.contains(&pk) {
                return Err("untrusted_key");
            }
            if s.signed_at_ms > now_ms.saturating_add(SKEW_MS) {
                return Err("future_time");
            }
            UnparsedPublicKey::new(&ED25519, pk)
                .verify(&sig_message(&r.head, r.run, s.signed_at_ms, &s.label), &sg)
                .map_err(|_| "bad_signature")?;
            Ok(Verified {
                entries: r.entries.len(),
                signed: true,
            })
        }
    }
}

/// Verifies a FULL receipt against the store as it is now: chain (+ signature), the same partition set, and each
/// root equal to the slice's current root.
///
/// # Errors
/// A short reason code (`chain_broken`, `unsigned`, `untrusted_key`, `bad_signature`, `missing_partition`,
/// `unknown_partition`, `duplicate_partition`, `root_changed`, ...).
pub fn verify_receipt(
    r: &Receipt,
    current: &[SweepSlice],
    trusted: Option<&[[u8; 32]]>,
    now_ms: u64,
) -> Result<Verified, &'static str> {
    let v = verify_chain(r, trusted, now_ms)?;
    let now: HashMap<&str, &SweepSlice> = current.iter().map(|s| (s.partition.as_str(), s)).collect();
    let mut seen = HashSet::new();
    for e in &r.entries {
        if !seen.insert(e.partition.as_str()) {
            return Err("duplicate_partition");
        }
        let s = now.get(e.partition.as_str()).ok_or("unknown_partition")?;
        if s.root != e.root {
            return Err("root_changed");
        }
    }
    if seen.len() != now.len() {
        return Err("missing_partition");
    }
    Ok(v)
}

/// What an incremental sweep must reread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncrementalPlan {
    /// Indices (into the current slices) whose root is new or differs from the previous receipt.
    pub reread: Vec<usize>,
    /// Partitions in the previous receipt that no longer exist.
    pub removed: Vec<String>,
    pub unchanged: usize,
    pub bytes_reread: u64,
    pub bytes_full: u64,
}

/// Compares the current slices with the previous receipt. The caller verifies `prev` first (`verify_chain`);
/// an unverified receipt must not decide what is skipped.
///
/// Security: skipping is allowed only for an entry whose partition name AND root both match (the root binds
/// every chunk hash, so a changed partition always differs).
pub fn incremental_plan(prev: &Receipt, current: &[SweepSlice]) -> IncrementalPlan {
    let old: HashMap<&str, &str> = prev
        .entries
        .iter()
        .map(|e| (e.partition.as_str(), e.root.as_str()))
        .collect();
    let mut reread = Vec::new();
    let mut bytes_reread = 0;
    for (i, s) in current.iter().enumerate() {
        if old.get(s.partition.as_str()) != Some(&s.root.as_str()) {
            reread.push(i);
            bytes_reread += s.bytes;
        }
    }
    let names: HashSet<&str> = current.iter().map(|s| s.partition.as_str()).collect();
    let removed = prev
        .entries
        .iter()
        .filter(|e| !names.contains(e.partition.as_str()))
        .map(|e| e.partition.clone())
        .collect();
    IncrementalPlan {
        unchanged: current.len() - reread.len(),
        reread,
        removed,
        bytes_reread,
        bytes_full: current.iter().map(|s| s.bytes).sum(),
    }
}

/// The receipt after an incremental sweep: every current slice, in `ord`; slices in `plan.reread` get this `run`,
/// the rest keep the run in which they were last read (taken from `prev`).
///
/// # Errors
/// `ord` is not a permutation, `run` not greater than the previous run, or a bad label.
pub fn next_receipt(
    prev: &Receipt,
    current: &[SweepSlice],
    plan: &IncrementalPlan,
    ord: &[usize],
    run: u64,
    sign: Option<SignWith>,
) -> Result<Receipt, String> {
    if run <= prev.run {
        return Err("run number must grow".into());
    }
    let seen: HashSet<usize> = ord.iter().copied().collect();
    if ord.len() != current.len() || seen.len() != current.len() || ord.iter().any(|&i| i >= current.len()) {
        return Err("order is not a permutation of the slices".into());
    }
    let changed: HashSet<usize> = plan.reread.iter().copied().collect();
    let old: HashMap<&str, u64> = prev
        .entries
        .iter()
        .map(|e| (e.partition.as_str(), e.read_run))
        .collect();
    let v: Vec<(usize, u64)> = ord
        .iter()
        .map(|&i| {
            let r = if changed.contains(&i) {
                run
            } else {
                old.get(current[i].partition.as_str()).copied().unwrap_or(run)
            };
            (i, r)
        })
        .collect();
    chain(current, &v, run, sign)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::partition::{PartitionWriter, SegmentKind};
    use ring::rand::SystemRandom;
    use std::collections::BTreeMap;

    /// Deterministic tiny generator (no rand crate).
    struct Lcg(u64);
    impl Lcg {
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            self.0 >> 33
        }
    }

    const TOPICS: usize = 30;
    const SHARDS: usize = 4;

    /// 30 topics x 4 shards = 120 partitions. A topic has 10 topic words; a shard has a unique word pair; filler
    /// words are shared by all. Returns (dir, (question, answering partition) pairs).
    fn corpus(tag: &str) -> (std::path::PathBuf, Vec<(String, String)>) {
        let d = std::env::temp_dir().join(format!("nxdb-sweep-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let mut rng = Lcg(7);
        let mut lines = String::new();
        let mut qs = Vec::new();
        for t in 0..TOPICS {
            // Topics are laid out in reverse alphabetical-ish store order on purpose: no file-order luck.
            let topic = format!("area{:02}/sub/leaf", TOPICS - 1 - t);
            for s in 0..SHARDS {
                let shard = format!("{topic}/s{s}");
                let pair = format!("zq{0} yk{0}", lett(t * 10 + s));
                for doc in 0..6 {
                    let mut text = String::new();
                    for _ in 0..30 {
                        text.push_str(&format!("topicword{}w{} ", t, rng.next() % 10));
                        text.push_str(&format!("filler{} ", rng.next() % 40));
                    }
                    if doc == 0 {
                        text.push_str(&pair);
                    }
                    lines.push_str(&format!(
                        "{{\"topic\":\"{topic}\",\"shard\":\"{shard}\",\"text\":\"{text}\"}}\n"
                    ));
                }
                // 2 of 4 shards of every topic are asked about; the question names the topic loosely + the pair.
                if s % 2 == 1 {
                    qs.push((
                        format!("what is zq{0} yk{0} in topicword{t}w3 topicword{t}w5", lett(t * 10 + s)),
                        shard,
                    ));
                }
            }
        }
        std::fs::write(d.join("corpus.jsonl"), lines).unwrap();
        (d, qs)
    }

    /// Number as letters (the router's tokenizer keeps letters, so a unique word must be made of them).
    fn lett(n: usize) -> String {
        n.to_string().bytes().map(|b| (b'a' + (b - b'0')) as char).collect()
    }

    fn root_for(name: &str) -> String {
        hex(&Sha256::digest(name.as_bytes()))
    }

    fn slices(ix: &Index) -> Vec<SweepSlice> {
        slices_from_index(
            ix,
            |n| Some(root_for(n)),
            |n| Some(if n.contains("area0") { "small" } else { "big" }.into()),
        )
        .unwrap()
    }

    #[test]
    fn order_ranks_answering_partition_far_before_store_order() {
        let (d, qs) = corpus("rank");
        let ix = Index::build(&d.join("corpus.jsonl")).unwrap();
        let sl = slices(&ix);
        assert_eq!(sl.len(), TOPICS * SHARDS);
        assert!(qs.len() >= 60);
        let mut rows = Vec::new();
        for (name, mode) in [
            ("unordered", OrderMode::Unordered),
            ("probability", OrderMode::Probability),
            ("sketch", OrderMode::Sketch),
            ("sketch_per_cost_nvme", OrderMode::SketchPerCost(DeviceClass::Nvme)),
        ] {
            let (mut sum, mut worst, mut first) = (0usize, 0usize, 0usize);
            for (q, ans) in &qs {
                let o = order(&ix, &sl, q, mode);
                let mut sorted = o.clone();
                sorted.sort_unstable();
                assert!(sorted.iter().copied().eq(0..sl.len()), "order must be a permutation");
                let r = rank_of(&sl, &o, ans).unwrap();
                sum += r;
                worst = worst.max(r);
                first += usize::from(r == 1);
            }
            let n = qs.len();
            rows.push(format!(
                "mode={name} questions={n} slices={} mean_rank={:.2} worst_rank={worst} rank1={first}/{n}",
                sl.len(),
                sum as f64 / n as f64
            ));
        }
        for r in &rows {
            println!("NXDB46 {r}");
        }
        // The router orders better than store order on this set (the answer is not first by luck of file order).
        let mean = |m| {
            qs.iter()
                .map(|(q, a)| rank_of(&sl, &order(&ix, &sl, q, m), a).unwrap())
                .sum::<usize>() as f64
                / qs.len() as f64
        };
        assert!(mean(OrderMode::Sketch) < mean(OrderMode::Unordered) / 5.0);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn cycles_families_and_bad_names() {
        let (d, _) = corpus("fam");
        let ix = Index::build(&d.join("corpus.jsonl")).unwrap();
        let sl = slices(&ix);
        let o: Vec<usize> = (0..sl.len()).collect();
        assert_eq!(plan_cycles(&o, 10, SweepKind::Full).len(), 12);
        assert_eq!(plan_cycles(&o, 10, SweepKind::Cycles(3)).len(), 3);
        assert_eq!(plan_cycles(&o, 10, SweepKind::UntilAnswered { max_cycles: 5 }).len(), 5);
        assert_eq!(
            plan_cycles(&o, 0, SweepKind::Cycles(2)).len(),
            2,
            "per_cycle floors at 1"
        );
        let g = by_family(&sl, &o);
        assert_eq!(g.iter().map(|x| x.1.len()).sum::<usize>(), sl.len());
        assert!(g.iter().all(|(f, v)| v.iter().all(|&i| &sl[i].family == f)));
        assert!(SweepSlice::new("../x", 1, 0, &root_for("a"), None).is_err());
        assert!(SweepSlice::new("a/b", 1, 0, "XYZ", None).is_err());
        assert!(SweepSlice::new("a/b", 1, 0, &root_for("a"), Some("bad family")).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    fn key() -> Ed25519KeyPair {
        let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap()
    }

    #[test]
    fn receipt_verifies_and_every_tamper_fails() {
        let (d, _) = corpus("rcpt");
        let ix = Index::build(&d.join("corpus.jsonl")).unwrap();
        let sl = slices(&ix);
        let o = order(&ix, &sl, "topicword3w1 filler2", OrderMode::Probability);
        let k = key();
        let trusted = [unhex::<32>(&public_key_hex(&k)).unwrap()];
        let now = 1_000_000u64;
        let r = full_receipt(
            &sl,
            &o,
            1,
            Some(SignWith {
                key: &k,
                label: "audit",
                now_ms: now,
            }),
        )
        .unwrap();
        assert_eq!(
            verify_receipt(&r, &sl, Some(&trusted), now).unwrap(),
            Verified {
                entries: 120,
                signed: true
            }
        );
        // Unsigned receipt: chain only.
        let u = full_receipt(&sl, &o, 1, None).unwrap();
        assert!(verify_receipt(&u, &sl, None, now).is_ok());
        assert_eq!(verify_receipt(&u, &sl, Some(&trusted), now), Err("unsigned"));
        // Untrusted key, no key list.
        assert_eq!(verify_receipt(&r, &sl, Some(&[[9u8; 32]]), now), Err("untrusted_key"));
        assert_eq!(verify_receipt(&r, &sl, None, now), Err("untrusted_key"));
        // Dropped entry, swapped entries, changed root in receipt, changed head, changed store root.
        let mut t = r.clone();
        t.entries.remove(5);
        assert!(verify_receipt(&t, &sl, Some(&trusted), now).is_err());
        let mut t = r.clone();
        t.entries.swap(1, 2);
        assert_eq!(verify_receipt(&t, &sl, Some(&trusted), now), Err("chain_broken"));
        let mut t = r.clone();
        t.entries[3].root = root_for("other");
        assert_eq!(verify_receipt(&t, &sl, Some(&trusted), now), Err("chain_broken"));
        let mut t = r.clone();
        t.head = GENESIS.into();
        assert_eq!(verify_receipt(&t, &sl, Some(&trusted), now), Err("chain_broken"));
        let mut t = r.clone();
        t.run = 2;
        assert_eq!(verify_receipt(&t, &sl, Some(&trusted), now), Err("bad_signature"));
        let mut changed = sl.clone();
        changed[7].root = root_for("edited");
        assert_eq!(verify_receipt(&r, &changed, Some(&trusted), now), Err("root_changed"));
        let mut fewer = sl.clone();
        fewer.pop();
        assert_eq!(
            verify_receipt(&r, &fewer, Some(&trusted), now),
            Err("unknown_partition")
        );
        // A signature in the future is refused.
        assert_eq!(verify_receipt(&r, &sl, Some(&trusted), 0), Err("future_time"));
        // Not a permutation.
        assert!(full_receipt(&sl, &o[1..], 1, None).is_err());
        // Survives a JSON round trip.
        let back: Receipt = serde_json::from_str(&serde_json::to_string(&r).unwrap()).unwrap();
        assert!(verify_receipt(&back, &sl, Some(&trusted), now).is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn incremental_rereads_only_changed_roots() {
        let (d, _) = corpus("inc");
        let ix = Index::build(&d.join("corpus.jsonl")).unwrap();
        let sl = slices(&ix);
        let o: Vec<usize> = (0..sl.len()).collect();
        let r1 = full_receipt(&sl, &o, 1, None).unwrap();
        assert!(verify_chain(&r1, None, 0).is_ok());
        // Nothing changed: nothing reread.
        let p0 = incremental_plan(&r1, &sl);
        assert!(p0.reread.is_empty() && p0.unchanged == 120 && p0.bytes_reread == 0);
        // Three partitions edited, one added, one removed.
        let mut now = sl.clone();
        for i in [4, 50, 99] {
            now[i].root = root_for(&format!("edit{i}"));
        }
        let removed = now.pop().unwrap();
        now.push(SweepSlice::new("area99/sub/leaf/new", 500, 0, &root_for("new"), None).unwrap());
        let p = incremental_plan(&r1, &now);
        assert_eq!(p.reread.len(), 4);
        assert_eq!(p.removed, vec![removed.partition.clone()]);
        assert!(p.bytes_reread < p.bytes_full / 10);
        let o2: Vec<usize> = (0..now.len()).collect();
        let r2 = next_receipt(&r1, &now, &p, &o2, 2, None).unwrap();
        assert!(
            verify_receipt(&r2, &now, None, 0).is_ok(),
            "the new receipt covers the store as it is"
        );
        let fresh = r2.entries.iter().filter(|e| e.read_run == 2).count();
        assert_eq!(fresh, 4);
        assert_eq!(r2.entries.iter().filter(|e| e.read_run == 1).count(), 116);
        assert!(next_receipt(&r1, &now, &p, &o2, 1, None).is_err(), "run must grow");
        println!(
            "NXDB46 incremental slices=120 changed=4 reread_bytes={} full_bytes={} share={:.1}%",
            p.bytes_reread,
            p.bytes_full,
            100.0 * p.bytes_reread as f64 / p.bytes_full as f64
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn real_partition_files_roots_and_deep_read() {
        let d = std::env::temp_dir().join(format!("nxdb-sweep-files-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("a.nxdbp");
        let mut w = PartitionWriter::create(&p, 64 << 10, 1 << 16).unwrap();
        let body = vec![7u8; 200_000];
        w.add_segment(
            "seg/one",
            SegmentKind::Extent,
            BTreeMap::new(),
            &mut &body[..],
            body.len() as u64,
        )
        .unwrap();
        let m = w.finish().unwrap();
        assert_eq!(read_root(&p).unwrap(), m.root);
        let (root, bytes) = read_root_deep(&p).unwrap();
        assert_eq!(root, m.root);
        assert!(bytes >= 200_000);
        // Damage inside the data: manifest root still reads, the deep read fails (the honest limit).
        let mut b = std::fs::read(&p).unwrap();
        let n = b.len();
        b[n - 50] ^= 0xFF;
        std::fs::write(&p, &b).unwrap();
        assert_eq!(read_root(&p).unwrap(), m.root);
        assert!(read_root_deep(&p).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn receipt_cost_numbers() {
        let (d, _) = corpus("cost");
        let ix = Index::build(&d.join("corpus.jsonl")).unwrap();
        let sl = slices(&ix);
        let o: Vec<usize> = (0..sl.len()).collect();
        let k = key();
        let t0 = std::time::Instant::now();
        let r = full_receipt(
            &sl,
            &o,
            1,
            Some(SignWith {
                key: &k,
                label: "audit",
                now_ms: 1,
            }),
        )
        .unwrap();
        let build = t0.elapsed();
        let json = serde_json::to_vec(&r).unwrap();
        let trusted = [unhex::<32>(&public_key_hex(&k)).unwrap()];
        let t1 = std::time::Instant::now();
        verify_receipt(&r, &sl, Some(&trusted), 1).unwrap();
        println!(
            "NXDB46 receipt entries=120 json_bytes={} build_us={} verify_us={} bytes_per_entry={}",
            json.len(),
            build.as_micros(),
            t1.elapsed().as_micros(),
            json.len() / 120
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}

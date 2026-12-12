// =============================================================================
// File: crates/nxdb/src/router.rs
// Purpose: The branching ("lightning") router of plan Layer 3 (row NXDB-5) and its benchmark. Given a query, pick
//          which partitions of a large store to read, and in what order:
//            * flat naive-Bayes over topics with a confidence gate and top-k (the current catdb rule, DBA-1);
//            * beam over the topic tree: keep every branch whose path probability is within a ratio of the leader
//              (the stepped leader of the lightning picture), at every level;
//            * per-partition sketches: a Bloom filter of word pairs per partition, kept in RAM, so a known-item query
//              reads only partitions that can hold all of its word pairs;
//            * storage-aware order: read selected partitions by probability / read cost, which minimises the
//              expected time until the right partition is read (the classic optimal order for sequential search);
//            * hybrid (the measured winner, docs/research/nxdb5-router-bench.md): sketch first, flat top-k topics
//              when no partition (or more than a cap) passes the sketch.
//          The benchmark runs every router on the same store and queries and reports recall, partitions and bytes
//          read, and modelled read time on NVMe, HDD and mixed tiers (figures from storage::DeviceClass::typical).
// Inputs:  corpus and query JSONL files written by scripts/bench/prepare_dbpedia.py (UNTRUSTED files: streamed with
//          per-line and total caps, typed fields, names allow-listed).
// Outputs: a JSON-serialisable BenchReport; library types for routing.
// Security controls: file caps (corpus 4 GiB / 1,000,000 lines, queries 64 MiB / 100,000 lines, 64 KiB per line);
//          query text capped at 64 KiB and 4,096 tokens; partition and topic names allow-listed (CWE-20, CWE-400,
//          CWE-22, CWE-117); all scoring in log space (CWE-682). The non-cryptographic hash in the Bloom filter is
//          only a filter: a false positive costs one extra read and never changes correctness; someone who can write
//          text that makes many partitions pass only causes extra reads, bounded by the hybrid's max_sketch cap.
// Dependencies: serde / serde_json (already pinned), storage module. No new dependency.
// =============================================================================

use crate::storage::DeviceClass;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::io::BufRead;
use std::path::Path;
use std::time::Instant;

const MAX_LINE: usize = 64 * 1024;
const MAX_CORPUS_BYTES: u64 = 4 << 30;
const MAX_CORPUS_LINES: usize = 1_000_000;
const MAX_QUERY_FILE: u64 = 64 << 20;
const MAX_QUERY_LINES: usize = 100_000;
const MAX_QUERY_TOKENS: usize = 4096;
/// Laplace smoothing for naive Bayes.
const ALPHA: f64 = 0.5;
/// Default sketch size: 4 bits per word pair (about 15 % false positives per pair, but a query tests several
/// pairs). Measured on 1,313 DBpedia partitions (docs/research/nxdb5-router-bench.md): same recall as 10 bits,
/// 1.8 instead of 1.78 partitions read per known-item query, 2.5x less RAM.
pub const DEFAULT_SKETCH_BITS: u32 = 4;
/// Words kept for the short known-item query set (three word pairs).
const SHORT_QUERY_WORDS: usize = 4;

/// Lower-cased alphanumeric words.
pub fn tokens(s: &str) -> Vec<String> {
    s.split(|c: char| !c.is_alphanumeric())
        .filter(|t| !t.is_empty())
        .map(|t| t.to_lowercase())
        .collect()
}

fn valid_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && s.bytes().all(|c| c.is_ascii_alphanumeric() || b"_/".contains(&c))
}

/// FNV-1a 64-bit (filter hashing only; not a security hash).
fn fnv(bytes: &[u8], seed: u64) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64 ^ seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    for b in bytes {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// A Bloom filter with double hashing.
#[derive(Debug, Clone)]
pub struct Bloom {
    bits: Vec<u64>,
    m: u64,
    k: u32,
}

impl Bloom {
    /// Sized for `n` items at the default sketch size (DEFAULT_SKETCH_BITS bits per item).
    pub fn with_items(n: usize) -> Self {
        Self::with_bits(n, DEFAULT_SKETCH_BITS)
    }
    /// Sized for `n` items at about `bits_per_item` bits each (clamped to 1..=32), with the optimal hash count
    /// k = round(bits x ln 2). The bit count is rounded up to a power of two so the index is a mask.
    pub fn with_bits(n: usize, bits_per_item: u32) -> Self {
        let b = bits_per_item.clamp(1, 32);
        // SECURITY: n is bounded by the corpus caps (MAX_CORPUS_BYTES), so this cannot overflow u64 (CWE-190).
        let m = ((n.max(1) as u64) * b as u64).next_power_of_two().max(64);
        Bloom {
            bits: vec![0; (m / 64) as usize],
            m,
            k: ((b as f64 * std::f64::consts::LN_2).round() as u32).max(1),
        }
    }
    fn idx(&self, item: &[u8]) -> impl Iterator<Item = u64> + '_ {
        let (h1, h2) = (fnv(item, 1), fnv(item, 2) | 1);
        (0..self.k as u64).map(move |i| h1.wrapping_add(i.wrapping_mul(h2)) & (self.m - 1))
    }
    pub fn insert(&mut self, item: &[u8]) {
        let ix: Vec<u64> = self.idx(item).collect();
        for i in ix {
            self.bits[(i / 64) as usize] |= 1 << (i % 64);
        }
    }
    pub fn contains(&self, item: &[u8]) -> bool {
        self.idx(item)
            .all(|i| self.bits[(i / 64) as usize] & (1 << (i % 64)) != 0)
    }
    pub fn bytes(&self) -> usize {
        self.bits.len() * 8
    }
}

fn bigram(a: &str, b: &str) -> Vec<u8> {
    let mut v = Vec::with_capacity(a.len() + b.len() + 1);
    v.extend_from_slice(a.as_bytes());
    v.push(b' ');
    v.extend_from_slice(b.as_bytes());
    v
}

/// Multinomial naive Bayes over a set of classes.
#[derive(Debug, Clone, Default)]
struct Nb {
    log_prior: Vec<f64>,
    counts: Vec<HashMap<u32, u32>>,
    totals: Vec<f64>,
}

impl Nb {
    fn log_scores(&self, q: &[u32], vocab: f64) -> Vec<f64> {
        (0..self.log_prior.len())
            .map(|c| {
                let denom = (self.totals[c] + ALPHA * vocab).ln();
                self.log_prior[c]
                    + q.iter()
                        .map(|t| ((*self.counts[c].get(t).unwrap_or(&0) as f64) + ALPHA).ln() - denom)
                        .sum::<f64>()
            })
            .collect()
    }
}

/// Softmax of log scores.
fn posterior(ls: &[f64]) -> Vec<f64> {
    let m = ls.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let z: f64 = ls.iter().map(|x| (x - m).exp()).sum();
    ls.iter().map(|x| (x - m).exp() / z).collect()
}

/// One partition of the store.
#[derive(Debug, Clone)]
pub struct Partition {
    pub name: String,
    pub leaf: usize,
    pub bytes: u64,
    pub sketch: Bloom,
}

/// The routing index: vocabulary, flat leaf model, tree models, partitions.
pub struct Index {
    vocab: HashMap<String, u32>,
    pub leaves: Vec<String>,
    flat: Nb,
    /// Level 1 model over level-1 names.
    l1_names: Vec<String>,
    l1: Nb,
    /// For each level-1 index: its level-2 children (names) and model.
    l2: Vec<(Vec<String>, Nb)>,
    /// For each level-2 name: its leaves (indices into `leaves`) and model.
    l3: HashMap<String, (Vec<usize>, Nb)>,
    pub partitions: Vec<Partition>,
    pub by_leaf: Vec<Vec<usize>>,
}

#[derive(Deserialize)]
struct CorpusLine {
    l1: String,
    l2: String,
    l3: String,
    shard: String,
    text: String,
}

/// Reads a JSONL file line by line with caps, calling `f` on each parsed line.
fn read_jsonl<T: for<'de> Deserialize<'de>>(
    path: &Path,
    max_bytes: u64,
    max_lines: usize,
    mut f: impl FnMut(T),
) -> Result<(), String> {
    let meta = std::fs::metadata(path).map_err(|_| "cannot read file".to_string())?;
    if meta.len() > max_bytes {
        return Err("file larger than its cap".into());
    }
    let r = std::io::BufReader::new(std::fs::File::open(path).map_err(|_| "cannot read file".to_string())?);
    for (n, line) in r.lines().enumerate() {
        if n >= max_lines {
            return Err("too many lines".into());
        }
        let line = line.map_err(|_| "read error".to_string())?;
        if line.len() > MAX_LINE {
            return Err(format!("line {} longer than 64 KiB", n + 1));
        }
        if line.trim().is_empty() {
            continue;
        }
        f(serde_json::from_str(&line).map_err(|_| format!("line {} is not valid", n + 1))?);
    }
    Ok(())
}

impl Index {
    /// Builds the index from a corpus JSONL file (`{l1, l2, l3, shard, text}` per line), default sketch size.
    pub fn build(corpus: &Path) -> Result<Index, String> {
        Self::build_with(corpus, DEFAULT_SKETCH_BITS)
    }

    /// Builds the index with sketches of `sketch_bits` bits per word pair (1..=32).
    pub fn build_with(corpus: &Path, sketch_bits: u32) -> Result<Index, String> {
        let mut vocab: HashMap<String, u32> = HashMap::new();
        let mut leaf_ix: BTreeMap<String, usize> = BTreeMap::new();
        let mut leaves: Vec<String> = Vec::new();
        let mut leaf_counts: Vec<HashMap<u32, u32>> = Vec::new();
        let mut leaf_docs: Vec<u64> = Vec::new();
        let mut part_ix: HashMap<String, usize> = HashMap::new();
        let mut parts: Vec<(String, usize, u64, Vec<Vec<u8>>)> = Vec::new();
        let mut bad = None;
        read_jsonl::<CorpusLine>(corpus, MAX_CORPUS_BYTES, MAX_CORPUS_LINES, |d| {
            if bad.is_some() {
                return;
            }
            let leaf = format!("{}/{}/{}", d.l1, d.l2, d.l3);
            if !valid_name(&leaf) || !valid_name(&d.shard) || !d.shard.starts_with(&format!("{leaf}/")) {
                bad = Some("topic or shard name not allowed");
                return;
            }
            let li = *leaf_ix.entry(leaf.clone()).or_insert_with(|| {
                leaves.push(leaf.clone());
                leaf_counts.push(HashMap::new());
                leaf_docs.push(0);
                leaves.len() - 1
            });
            leaf_docs[li] += 1;
            let toks = tokens(&d.text);
            for t in &toks {
                let n = vocab.len() as u32;
                let id = *vocab.entry(t.clone()).or_insert(n);
                *leaf_counts[li].entry(id).or_insert(0) += 1;
            }
            let pi = *part_ix.entry(d.shard.clone()).or_insert_with(|| {
                parts.push((d.shard.clone(), li, 0, Vec::new()));
                parts.len() - 1
            });
            parts[pi].2 += d.text.len() as u64;
            for w in toks.windows(2) {
                parts[pi].3.push(bigram(&w[0], &w[1]));
            }
        })?;
        if let Some(b) = bad {
            return Err(b.into());
        }
        if leaves.len() < 2 {
            return Err("corpus needs at least two topics".into());
        }
        let total_docs: u64 = leaf_docs.iter().sum();
        let nb_of = |members: &[usize]| -> Nb {
            // A class here is a set of leaves (a subtree); counts are summed over its leaves.
            let mut counts: HashMap<u32, u32> = HashMap::new();
            let mut docs = 0u64;
            for &l in members {
                docs += leaf_docs[l];
                for (t, c) in &leaf_counts[l] {
                    *counts.entry(*t).or_insert(0) += c;
                }
            }
            let total = counts.values().map(|c| *c as f64).sum();
            Nb {
                log_prior: vec![(docs as f64 / total_docs as f64).ln()],
                counts: vec![counts],
                totals: vec![total],
            }
        };
        let merge = |models: Vec<Nb>| -> Nb {
            let mut m = Nb::default();
            for x in models {
                m.log_prior.extend(x.log_prior);
                m.counts.extend(x.counts);
                m.totals.extend(x.totals);
            }
            m
        };
        let flat = merge((0..leaves.len()).map(|l| nb_of(&[l])).collect());
        // Tree: level-1 -> level-2 -> leaves.
        let mut tree: BTreeMap<String, BTreeMap<String, Vec<usize>>> = BTreeMap::new();
        for (i, name) in leaves.iter().enumerate() {
            let mut it = name.splitn(3, '/');
            let (a, b) = (it.next().unwrap_or(""), it.next().unwrap_or(""));
            tree.entry(a.to_string())
                .or_default()
                .entry(format!("{a}/{b}"))
                .or_default()
                .push(i);
        }
        let l1_names: Vec<String> = tree.keys().cloned().collect();
        let l1 = merge(
            tree.values()
                .map(|kids| nb_of(&kids.values().flatten().copied().collect::<Vec<_>>()))
                .collect(),
        );
        let mut l2 = Vec::new();
        let mut l3 = HashMap::new();
        for kids in tree.values() {
            let names: Vec<String> = kids.keys().cloned().collect();
            l2.push((names, merge(kids.values().map(|ls| nb_of(ls)).collect())));
            for (n2, ls) in kids {
                l3.insert(
                    n2.clone(),
                    (ls.clone(), merge(ls.iter().map(|l| nb_of(&[*l])).collect())),
                );
            }
        }
        let mut by_leaf = vec![Vec::new(); leaves.len()];
        let partitions: Vec<Partition> = parts
            .into_iter()
            .enumerate()
            .map(|(i, (name, leaf, bytes, grams))| {
                let mut sketch = Bloom::with_bits(grams.len(), sketch_bits);
                for g in &grams {
                    sketch.insert(g);
                }
                by_leaf[leaf].push(i);
                Partition {
                    name,
                    leaf,
                    bytes,
                    sketch,
                }
            })
            .collect();
        Ok(Index {
            vocab,
            leaves,
            flat,
            l1_names,
            l1,
            l2,
            l3,
            partitions,
            by_leaf,
        })
    }

    fn query_ids(&self, q: &str) -> Vec<u32> {
        tokens(q)
            .iter()
            .take(MAX_QUERY_TOKENS)
            .filter_map(|t| self.vocab.get(t).copied())
            .collect()
    }

    /// Flat leaf posterior.
    pub fn leaf_posterior(&self, q: &str) -> Vec<f64> {
        posterior(&self.flat.log_scores(&self.query_ids(q), self.vocab.len() as f64))
    }

    /// Beam over the tree: returns (leaf, path probability) for every leaf whose path probability stays within
    /// `ratio` of the best path at every level.
    pub fn beam(&self, q: &str, ratio: f64) -> Vec<(usize, f64)> {
        let ids = self.query_ids(q);
        let v = self.vocab.len() as f64;
        let p1 = posterior(&self.l1.log_scores(&ids, v));
        let best1 = p1.iter().copied().fold(0.0, f64::max);
        let mut paths2 = Vec::new();
        for (i, p) in p1.iter().enumerate().filter(|(_, p)| **p >= ratio * best1) {
            let (names, m) = &self.l2[i];
            let p2 = posterior(&m.log_scores(&ids, v));
            for (j, pj) in p2.iter().enumerate() {
                paths2.push((names[j].clone(), p * pj));
            }
        }
        let best2 = paths2.iter().map(|x| x.1).fold(0.0, f64::max);
        let mut out = Vec::new();
        for (n2, p) in paths2.into_iter().filter(|x| x.1 >= ratio * best2) {
            let (ls, m) = &self.l3[&n2];
            let p3 = posterior(&m.log_scores(&ids, v));
            for (k, pk) in p3.iter().enumerate() {
                out.push((ls[k], p * pk));
            }
        }
        let best3 = out.iter().map(|x| x.1).fold(0.0, f64::max);
        out.retain(|x| x.1 >= ratio * best3);
        out
    }

    /// Partitions whose sketch holds every word pair of `q` (all partitions when `q` has under two words).
    pub fn sketch_pass(&self, q: &str, among: Option<&[usize]>) -> Vec<usize> {
        let t = tokens(q);
        let grams: Vec<Vec<u8>> = t
            .windows(2)
            .take(MAX_QUERY_TOKENS)
            .map(|w| bigram(&w[0], &w[1]))
            .collect();
        let all: Vec<usize>;
        let cand = match among {
            Some(a) => a,
            None => {
                all = (0..self.partitions.len()).collect();
                &all
            }
        };
        cand.iter()
            .copied()
            .filter(|&p| grams.iter().all(|g| self.partitions[p].sketch.contains(g)))
            .collect()
    }

    /// RAM used by all sketches, bytes.
    pub fn sketch_bytes(&self) -> usize {
        self.partitions.iter().map(|p| p.sketch.bytes()).sum()
    }

    pub fn l1_count(&self) -> usize {
        self.l1_names.len()
    }
}

/// Seconds to read one partition of `bytes` from a device class (one positioning + sequential transfer).
pub fn read_cost(class: DeviceClass, bytes: u64) -> f64 {
    let f = class.typical();
    f.random_read_us / 1e6 + bytes as f64 / (f.seq_read_mb_s * 1e6)
}

/// Tier profile for the benchmark.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Profile {
    Nvme,
    Hdd,
    /// 30 % of partitions on NVMe, 70 % on HDD (fixed by partition index hash).
    Mixed,
}

fn tier_of(profile: Profile, part: usize) -> DeviceClass {
    match profile {
        Profile::Nvme => DeviceClass::Nvme,
        Profile::Hdd => DeviceClass::Hdd,
        Profile::Mixed => {
            if fnv(&(part as u64).to_le_bytes(), 7) % 10 < 3 {
                DeviceClass::Nvme
            } else {
                DeviceClass::Hdd
            }
        }
    }
}

#[derive(Deserialize)]
struct QueryLine {
    id: String,
    query: String,
    #[serde(default)]
    target_shard: Option<String>,
    #[serde(default)]
    target_leaf: Option<String>,
}

/// A benchmark query: text plus target partitions (known-item: one; topical: all partitions of a topic).
pub struct Query {
    pub text: String,
    pub targets: Vec<usize>,
    pub target_leaf: usize,
}

/// Loads queries and resolves their targets in `index`. Queries whose target is unknown are skipped (counted).
pub fn load_queries(index: &Index, path: &Path) -> Result<(Vec<Query>, usize), String> {
    let part_by_name: HashMap<&str, usize> = index
        .partitions
        .iter()
        .enumerate()
        .map(|(i, p)| (p.name.as_str(), i))
        .collect();
    let leaf_by_name: HashMap<&str, usize> = index.leaves.iter().enumerate().map(|(i, l)| (l.as_str(), i)).collect();
    let mut out = Vec::new();
    let mut skipped = 0;
    read_jsonl::<QueryLine>(path, MAX_QUERY_FILE, MAX_QUERY_LINES, |q| {
        if q.id.len() > 128 || q.query.len() > MAX_LINE {
            skipped += 1;
            return;
        }
        match (q.target_shard.as_deref(), q.target_leaf.as_deref()) {
            (Some(s), _) => match part_by_name.get(s) {
                Some(&p) => out.push(Query {
                    text: q.query,
                    targets: vec![p],
                    target_leaf: index.partitions[p].leaf,
                }),
                None => skipped += 1,
            },
            (None, Some(l)) => match leaf_by_name.get(l) {
                Some(&li) => out.push(Query {
                    text: q.query,
                    targets: index.by_leaf[li].clone(),
                    target_leaf: li,
                }),
                None => skipped += 1,
            },
            _ => skipped += 1,
        }
    })?;
    Ok((out, skipped))
}

/// A router configuration in the benchmark.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "router", rename_all = "snake_case")]
pub enum RouterCfg {
    All,
    FlatTopK {
        k: usize,
    },
    /// DBA-1: read the top-k topics when the top-1 posterior is at least `gate`, otherwise everything.
    GateTopK {
        k: usize,
        gate: f64,
    },
    Beam {
        ratio: f64,
    },
    /// Sketch test on every partition.
    SketchAll,
    /// A topic router first, then the sketch test inside its selection; falls back to all sketches when nothing
    /// inside passes.
    BeamSketch {
        ratio: f64,
    },
    /// The proposed default: the sketch test on every partition; when 1..=`max_sketch` partitions pass, read those
    /// (ordered by their topic's probability); otherwise (no exact word-pair match, or too many) read the flat
    /// top-`k` topics. Exact lookups get the sketch, paraphrased / topical questions get the topic router.
    Hybrid {
        max_sketch: usize,
        k: usize,
    },
}

/// Selected partitions with a probability weight each (used for ordering).
fn select(index: &Index, cfg: &RouterCfg, q: &str) -> Vec<(usize, f64)> {
    let all = || (0..index.partitions.len()).map(|p| (p, 1.0)).collect::<Vec<_>>();
    let leaves_to_parts = |ls: Vec<(usize, f64)>| -> Vec<(usize, f64)> {
        ls.into_iter()
            .flat_map(|(l, p)| index.by_leaf[l].iter().map(move |&x| (x, p)))
            .collect()
    };
    let top_k = |post: &[f64], k: usize| -> Vec<(usize, f64)> {
        let mut v: Vec<(usize, f64)> = post.iter().copied().enumerate().collect();
        v.sort_by(|a, b| b.1.total_cmp(&a.1));
        v.truncate(k);
        v
    };
    match cfg {
        RouterCfg::All => all(),
        RouterCfg::FlatTopK { k } => leaves_to_parts(top_k(&index.leaf_posterior(q), *k)),
        RouterCfg::GateTopK { k, gate } => {
            let post = index.leaf_posterior(q);
            let p1 = post.iter().copied().fold(0.0, f64::max);
            if p1 >= *gate {
                leaves_to_parts(top_k(&post, *k))
            } else {
                // Below the gate: everything, still ordered by the router's belief.
                leaves_to_parts(post.into_iter().enumerate().collect())
            }
        }
        RouterCfg::Beam { ratio } => leaves_to_parts(index.beam(q, *ratio)),
        RouterCfg::SketchAll => index.sketch_pass(q, None).into_iter().map(|p| (p, 1.0)).collect(),
        RouterCfg::BeamSketch { ratio } => {
            let sel = leaves_to_parts(index.beam(q, *ratio));
            let w: HashMap<usize, f64> = sel.iter().copied().collect();
            let ids: Vec<usize> = sel.iter().map(|x| x.0).collect();
            let pass = index.sketch_pass(q, Some(&ids));
            if pass.is_empty() {
                index.sketch_pass(q, None).into_iter().map(|p| (p, 1e-6)).collect()
            } else {
                pass.into_iter().map(|p| (p, w[&p])).collect()
            }
        }
        RouterCfg::Hybrid { max_sketch, k } => {
            let post = index.leaf_posterior(q);
            let pass = index.sketch_pass(q, None);
            if !pass.is_empty() && pass.len() <= *max_sketch {
                pass.into_iter().map(|p| (p, post[index.partitions[p].leaf])).collect()
            } else {
                leaves_to_parts(top_k(&post, *k))
            }
        }
    }
}

/// Results of one router on one query set and tier profile.
#[derive(Debug, Clone, Serialize)]
pub struct RouterResult {
    pub cfg: RouterCfg,
    pub queries: usize,
    /// Share of queries for which every target partition was selected.
    pub recall: f64,
    pub mean_partitions: f64,
    pub mean_mb: f64,
    /// Mean modelled seconds to read the whole selection, per tier profile.
    pub read_s_nvme: f64,
    pub read_s_hdd: f64,
    pub read_s_mixed: f64,
    /// Mixed tiers, queries whose targets were selected: mean seconds until the last target partition is read,
    /// reading in order of probability, and in order of probability / read cost.
    pub hit_s_mixed_by_p: Option<f64>,
    pub hit_s_mixed_by_p_per_cost: Option<f64>,
    pub router_us: f64,
}

fn time_to_hit(order: &[usize], targets: &[usize], profile: Profile, bytes: &dyn Fn(usize) -> u64) -> f64 {
    let mut left: std::collections::HashSet<usize> = targets.iter().copied().collect();
    let mut t = 0.0;
    for &p in order {
        t += read_cost(tier_of(profile, p), bytes(p));
        left.remove(&p);
        if left.is_empty() {
            break;
        }
    }
    t
}

/// Runs one router configuration over a query set.
pub fn run_router(index: &Index, cfg: &RouterCfg, queries: &[Query]) -> RouterResult {
    let bytes = |p: usize| index.partitions[p].bytes;
    let (mut hit, mut parts, mut mb, mut us) = (0usize, 0.0, 0.0, 0.0);
    let (mut sn, mut sh, mut sm) = (0.0, 0.0, 0.0);
    let (mut tp, mut tpc, mut nh) = (0.0, 0.0, 0usize);
    for q in queries {
        let t0 = Instant::now();
        let sel = select(index, cfg, &q.text);
        us += t0.elapsed().as_secs_f64() * 1e6;
        let set: std::collections::HashSet<usize> = sel.iter().map(|x| x.0).collect();
        let ok = q.targets.iter().all(|t| set.contains(t));
        parts += sel.len() as f64;
        let b: u64 = sel.iter().map(|x| bytes(x.0)).sum();
        mb += b as f64 / 1e6;
        for (acc, prof) in [
            (&mut sn, Profile::Nvme),
            (&mut sh, Profile::Hdd),
            (&mut sm, Profile::Mixed),
        ] {
            *acc += sel
                .iter()
                .map(|x| read_cost(tier_of(prof, x.0), bytes(x.0)))
                .sum::<f64>();
        }
        if ok {
            hit += 1;
            nh += 1;
            let mut by_p = sel.clone();
            by_p.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
            let mut by_pc = sel.clone();
            let ratio = |x: &(usize, f64)| x.1 / read_cost(tier_of(Profile::Mixed, x.0), bytes(x.0));
            by_pc.sort_by(|a, b| ratio(b).total_cmp(&ratio(a)).then(a.0.cmp(&b.0)));
            let o1: Vec<usize> = by_p.iter().map(|x| x.0).collect();
            let o2: Vec<usize> = by_pc.iter().map(|x| x.0).collect();
            tp += time_to_hit(&o1, &q.targets, Profile::Mixed, &bytes);
            tpc += time_to_hit(&o2, &q.targets, Profile::Mixed, &bytes);
        }
    }
    let n = queries.len().max(1) as f64;
    RouterResult {
        cfg: cfg.clone(),
        queries: queries.len(),
        recall: hit as f64 / n,
        mean_partitions: parts / n,
        mean_mb: mb / n,
        read_s_nvme: sn / n,
        read_s_hdd: sh / n,
        read_s_mixed: sm / n,
        hit_s_mixed_by_p: (nh > 0).then(|| tp / nh as f64),
        hit_s_mixed_by_p_per_cost: (nh > 0).then(|| tpc / nh as f64),
        router_us: us / n,
    }
}

/// Calibrates the DBA-1 gate on a calibration set: the smallest top-1 posterior threshold at which the routed
/// queries have their target topic inside the top-k at least `precision` of the time (falls back to 1.0).
pub fn calibrate_gate(index: &Index, cal: &[Query], k: usize, precision: f64) -> f64 {
    let mut rows: Vec<(f64, bool)> = cal
        .iter()
        .map(|q| {
            let post = index.leaf_posterior(&q.text);
            let mut v: Vec<(usize, f64)> = post.iter().copied().enumerate().collect();
            v.sort_by(|a, b| b.1.total_cmp(&a.1));
            (v[0].1, v.iter().take(k).any(|x| x.0 == q.target_leaf))
        })
        .collect();
    rows.sort_by(|a, b| b.0.total_cmp(&a.0));
    let mut best = 1.0;
    let mut ok = 0usize;
    for (i, (p, hit)) in rows.iter().enumerate() {
        ok += *hit as usize;
        if ok as f64 / (i + 1) as f64 >= precision {
            best = *p;
        }
    }
    best
}

/// The full benchmark report.
#[derive(Debug, Clone, Serialize)]
pub struct BenchReport {
    pub partitions: usize,
    pub topics: usize,
    pub level1: usize,
    pub store_mb: f64,
    pub sketch_ram_mb: f64,
    pub build_s: f64,
    pub sketch_bits: u32,
    pub known_gate: f64,
    pub topical_gate: f64,
    pub known: Vec<RouterResult>,
    /// Known-item queries cut to their first four words (three word pairs): how fragile is the sketch?
    pub known_short: Vec<RouterResult>,
    pub topical: Vec<RouterResult>,
    pub skipped_queries: usize,
}

/// Runs every router on the known-item and topical query sets in `dir` (files from prepare_dbpedia.py), with
/// sketches of `sketch_bits` bits per word pair.
pub fn bench(dir: &Path, sketch_bits: u32) -> Result<BenchReport, String> {
    let t0 = Instant::now();
    let index = Index::build_with(&dir.join("corpus.jsonl"), sketch_bits)?;
    let build_s = t0.elapsed().as_secs_f64();
    let (kc, s1) = load_queries(&index, &dir.join("queries-known-cal.jsonl"))?;
    let (ke, s2) = load_queries(&index, &dir.join("queries-known-eval.jsonl"))?;
    let (tc, s3) = load_queries(&index, &dir.join("queries-topical-cal.jsonl"))?;
    let (te, s4) = load_queries(&index, &dir.join("queries-topical-eval.jsonl"))?;
    let known_gate = calibrate_gate(&index, &kc, 2, 0.95);
    let topical_gate = calibrate_gate(&index, &tc, 2, 0.95);
    // Ratios down to 1e-12 because naive Bayes posteriors are very peaked: small ratios are needed before the
    // beam reaches the recall of the gate (the "equal recall" comparison in the plan).
    let ratios = [0.3, 0.1, 0.03, 0.01, 0.001, 1e-6, 1e-12];
    let mut common = vec![RouterCfg::All];
    common.extend([1, 2, 3, 5, 10, 20].iter().map(|&k| RouterCfg::FlatTopK { k }));
    common.extend(ratios.iter().map(|&r| RouterCfg::Beam { ratio: r }));
    let mut known_cfgs = common.clone();
    known_cfgs.push(RouterCfg::GateTopK { k: 2, gate: known_gate });
    known_cfgs.push(RouterCfg::SketchAll);
    known_cfgs.extend([0.1, 0.01].iter().map(|&r| RouterCfg::BeamSketch { ratio: r }));
    let mut topical_cfgs = common;
    topical_cfgs.push(RouterCfg::GateTopK {
        k: 2,
        gate: topical_gate,
    });
    let hybrid = RouterCfg::Hybrid { max_sketch: 64, k: 20 };
    known_cfgs.push(hybrid.clone());
    let known = known_cfgs.iter().map(|c| run_router(&index, c, &ke)).collect();
    let short: Vec<Query> = ke
        .iter()
        .map(|q| Query {
            text: q
                .text
                .split_whitespace()
                .take(SHORT_QUERY_WORDS)
                .collect::<Vec<_>>()
                .join(" "),
            targets: q.targets.clone(),
            target_leaf: q.target_leaf,
        })
        .collect();
    let short_cfgs = [
        RouterCfg::FlatTopK { k: 3 },
        RouterCfg::Beam { ratio: 0.001 },
        RouterCfg::SketchAll,
        RouterCfg::BeamSketch { ratio: 0.01 },
        hybrid.clone(),
    ];
    let known_short = short_cfgs.iter().map(|c| run_router(&index, c, &short)).collect();
    topical_cfgs.push(hybrid);
    let topical = topical_cfgs.iter().map(|c| run_router(&index, c, &te)).collect();
    Ok(BenchReport {
        partitions: index.partitions.len(),
        topics: index.leaves.len(),
        level1: index.l1_count(),
        store_mb: index.partitions.iter().map(|p| p.bytes).sum::<u64>() as f64 / 1e6,
        sketch_ram_mb: index.sketch_bytes() as f64 / 1e6,
        build_s,
        sketch_bits,
        known_gate,
        topical_gate,
        known,
        known_short,
        topical,
        skipped_queries: s1 + s2 + s3 + s4,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tiny(dir: &Path) {
        let docs = [
            ("A", "X", "x1", "red apple fruit sweet orchard"),
            ("A", "X", "x1", "green apple fruit sour orchard"),
            ("A", "X", "x2", "banana yellow fruit tropical"),
            ("A", "Y", "y1", "carrot root vegetable orange"),
            ("B", "Z", "z1", "river flows into the sea delta"),
            ("B", "Z", "z1", "mountain river valley stream water"),
            ("B", "Z", "z2", "desert sand dune dry heat"),
        ];
        let mut s = String::new();
        for (i, (a, b, c, t)) in docs.iter().enumerate() {
            let shard = format!("{a}/{b}/{c}/s{:03}", i % 2);
            s.push_str(&serde_json::json!({"id": i, "l1": a, "l2": b, "l3": c, "shard": shard, "text": t}).to_string());
            s.push('\n');
        }
        std::fs::write(dir.join("corpus.jsonl"), s).unwrap();
    }

    #[test]
    fn routes_sketches_and_costs() {
        let d = std::env::temp_dir().join(format!("nxdb-router-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        tiny(&d);
        let ix = Index::build(&d.join("corpus.jsonl")).unwrap();
        assert_eq!(ix.leaves.len(), 5);
        let post = ix.leaf_posterior("apple orchard");
        let top = post
            .iter()
            .copied()
            .enumerate()
            .fold((0, 0.0), |a, (i, p)| if p > a.1 { (i, p) } else { a })
            .0;
        assert_eq!(ix.leaves[top], "A/X/x1");
        let beam = ix.beam("apple orchard", 0.1);
        assert!(beam.iter().any(|(l, _)| ix.leaves[*l] == "A/X/x1"));
        assert!(beam.iter().all(|(l, _)| ix.leaves[*l].starts_with("A/")), "{beam:?}");
        // Known item: the sketch passes the shard holding "mountain river valley" and no fruit shard.
        let pass = ix.sketch_pass("mountain river valley", None);
        assert!(!pass.is_empty());
        assert!(pass.iter().all(|p| ix.partitions[*p].name.starts_with("B/Z/z1")));
        // Hybrid: an exact phrase takes the sketch path; unseen wording falls back to the topic router.
        let hybrid = RouterCfg::Hybrid { max_sketch: 64, k: 1 };
        let exact = select(&ix, &hybrid, "mountain river valley");
        assert_eq!(exact.len(), pass.len());
        let topical = select(&ix, &hybrid, "sweet apple from an orchard");
        assert!(!topical.is_empty());
        assert!(
            topical
                .iter()
                .all(|(p, _)| ix.partitions[*p].name.starts_with("A/X/x1")),
            "{topical:?}"
        );
        // HDD reads cost more than NVMe reads for the same bytes.
        assert!(read_cost(DeviceClass::Hdd, 1 << 20) > 10.0 * read_cost(DeviceClass::Nvme, 1 << 20));
        // Hostile names are refused.
        std::fs::write(
            d.join("bad.jsonl"),
            "{\"l1\":\"..\",\"l2\":\"b\",\"l3\":\"c\",\"shard\":\"../b/c/s0\",\"text\":\"x\"}\n",
        )
        .unwrap();
        assert!(Index::build(&d.join("bad.jsonl")).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn order_by_probability_per_cost_is_never_slower_in_expectation() {
        // Two candidates with equal probability: the cheap (NVMe) one first gives the lower expected time.
        let (c_fast, c_slow) = (
            read_cost(DeviceClass::Nvme, 1_000_000),
            read_cost(DeviceClass::Hdd, 1_000_000),
        );
        let expect = |first: f64, second: f64| 0.5 * first + 0.5 * (first + second);
        assert!(expect(c_fast, c_slow) < expect(c_slow, c_fast));
    }

    #[test]
    fn bloom_has_no_false_negatives() {
        // (bits per item, false-positive bound out of 20,000): 10 bits ~1 % expected, 4 bits ~15 % expected.
        for (bits, bound) in [(10, 600), (DEFAULT_SKETCH_BITS, 4_000), (2, 9_000)] {
            let mut b = Bloom::with_bits(1000, bits);
            for i in 0..1000u32 {
                b.insert(&i.to_le_bytes());
            }
            assert!((0..1000u32).all(|i| b.contains(&i.to_le_bytes())));
            let fp = (1000..21_000u32).filter(|i| b.contains(&i.to_le_bytes())).count();
            assert!(fp < bound, "{bits} bits: false positives {fp} of 20000");
        }
    }
}

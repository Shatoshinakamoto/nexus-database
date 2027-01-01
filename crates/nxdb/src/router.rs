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
// NXDB-27b (2026-12-12): `tempered` / `fit_beta` / `calib_bench` and the TopP configuration test whether a fitted
//          temperature makes an adaptive top-p topic router beat flat top-k at equal reads. It does not (negative
//          result, docs/research/nxdb27b-router-temperature.md); they remain as a benchmark only.
// Dependencies: serde / serde_json (already pinned), storage module. No new dependency.
// =============================================================================

use crate::storage::DeviceClass;
use crate::words::WordTable;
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
/// Fewest topics a store can have: routing compares topics, so one alone cannot be routed.
pub const MIN_TOPICS: usize = 2;
/// Words kept for the short known-item query set (three word pairs).
const SHORT_QUERY_WORDS: usize = 4;
/// NXDB-38c: question tokens scanned for runs (`Index::spans`); a longer input is a passage, not a lookup.
pub const MAX_SPAN_TOKENS: usize = 32;
/// NXDB-38c: words that make a question a question ("what is", "tell me about", "can you describe") instead of
/// naming what it is about. They give a run no weight, nor do the composer's stop words (they still count for the
/// topic models and for BM25).
pub const QUESTION_WORDS: &[&str] = &[
    "a",
    "about",
    "an",
    "and",
    "are",
    "brief",
    "can",
    "could",
    "describe",
    "description",
    "detail",
    "details",
    "did",
    "do",
    "does",
    "explain",
    "find",
    "for",
    "give",
    "how",
    "i",
    "in",
    "info",
    "is",
    "know",
    "me",
    "of",
    "on",
    "overview",
    "please",
    "short",
    "should",
    "show",
    "summarise",
    "summarize",
    "summary",
    "tell",
    "the",
    "to",
    "us",
    "was",
    "we",
    "were",
    "what",
    "when",
    "where",
    "which",
    "who",
    "whom",
    "whose",
    "why",
    "will",
    "would",
    "you",
    "your",
];

/// NXDB-38c: least weight of a run: its words must narrow the topics a little ("it" is in about 95 % of the bench
/// topics, so "about it" in "tell me about it" is no run worth reading). Measured on 1,000 plain questions: 0.0001
/// -> 978, 0.05 -> 976, 0.3 -> 973, ln 2 -> 960 found (names made of common words, "Horizon", need a low floor).
pub const MIN_SPAN_WEIGHT: f64 = 0.05;

/// NXDB-38c: a run of a question's words that some partition may hold as written (`Index::spans`).
#[derive(Debug, Clone, PartialEq)]
pub struct Span {
    /// Token range `start..end` of `tokens(q)`.
    pub start: usize,
    pub end: usize,
    /// Partitions (ascending) that may hold the run.
    pub parts: Vec<usize>,
    /// Sum over the run's distinct non-question words of ln(live topics / topics holding the word).
    pub weight: f64,
    /// `weight` / the same sum over all of the question's distinct words (0..=1): how much of what the question is
    /// about the run names.
    pub share: f64,
}

/// NXDB-40: most words an explained topic gap lists.
pub const MAX_GAP_WORDS: usize = 8;

/// NXDB-40: one question word's push toward one topic over another (natural log units; positive favours the first).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct WordPush {
    pub word: String,
    pub push: f64,
}

/// NXDB-40: an explained gap between two topics' scores (`Index::topic_gap`).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TopicGap {
    /// Total log-score gap: `prior_gap` plus every known word's push.
    pub gap: f64,
    /// Part of the gap from the topics' sizes (documents held).
    pub prior_gap: f64,
    /// Strongest words, largest absolute push first (at most `MAX_GAP_WORDS`).
    pub top_words: Vec<WordPush>,
}

/// NXDB-39: sketch passes of word pairs (`"a b"` bytes -> partitions that may hold the pair), kept for one compose.
pub type PairPasses = HashMap<Vec<u8>, Vec<usize>>;

/// Lower-cased alphanumeric words.
pub fn tokens(s: &str) -> Vec<String> {
    s.split(|c: char| !c.is_alphanumeric())
        .filter(|t| !t.is_empty())
        .map(|t| t.to_lowercase())
        .collect()
}

pub(crate) fn valid_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && s.bytes().all(|c| c.is_ascii_alphanumeric() || b"_/".contains(&c))
}

/// Most levels in a topic name (NXDB-37: catdb's category depth).
pub const MAX_TOPIC_DEPTH: usize = 6;

/// A topic name: allow-listed characters (`valid_name`) and 1 to `MAX_TOPIC_DEPTH` non-empty `/`-separated levels.
///
/// Security: no empty level, so no leading, trailing or doubled `/` and never a `..`-like segment (CWE-20, CWE-22).
pub(crate) fn valid_topic(s: &str) -> bool {
    valid_name(s) && s.split('/').count() <= MAX_TOPIC_DEPTH && s.split('/').all(|l| !l.is_empty())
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
        bloom_index(item, self.k, self.m)
    }
    /// Bit count (a power of two).
    pub fn m(&self) -> u64 {
        self.m
    }
    /// Hash count.
    pub fn k(&self) -> u32 {
        self.k
    }
    /// Bit `i` (`i < m`; panics otherwise, callers mask with `m - 1`).
    pub fn bit(&self, i: u64) -> bool {
        self.bits[(i / 64) as usize] & (1 << (i % 64)) != 0
    }
    /// The filter's words (bit i = word i / 64, bit i % 64), for the sliced sketch (NXDB-5c).
    pub(crate) fn words(&self) -> &[u64] {
        &self.bits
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

/// The k bit indices of `item` in a filter of `m` bits (a power of two): double hashing h1 + i * h2 mod m. Shared by
/// `Bloom` and the sliced sketch (NXDB-5c), so both always agree; for m' dividing m, index mod m' is the index a
/// filter of m' bits uses, which is what makes replicated rows exact.
pub(crate) fn bloom_index(item: &[u8], k: u32, m: u64) -> impl Iterator<Item = u64> {
    let (h1, h2) = (fnv(item, 1), fnv(item, 2) | 1);
    (0..k as u64).map(move |i| h1.wrapping_add(i.wrapping_mul(h2)) & (m - 1))
}

/// Sketch item for the word pair (a, b): the two words joined by one space.
pub fn bigram_bytes(a: &str, b: &str) -> Vec<u8> {
    bigram(a, b)
}

fn bigram(a: &str, b: &str) -> Vec<u8> {
    let mut v = Vec::with_capacity(a.len() + b.len() + 1);
    v.extend_from_slice(a.as_bytes());
    v.push(b' ');
    v.extend_from_slice(b.as_bytes());
    v
}

/// One level of the topic tree as a multinomial naive-Bayes model over classes that are sets of leaves (NXDB-36:
/// scored straight from the word-major table). A class's word counts are the sums of its leaves' counts and its
/// prior is ln(max(documents, 1) / all documents), exactly as the v1 hash-map models were built.
#[derive(Debug, Clone, Default)]
struct Level {
    /// Member leaves per class.
    classes: Vec<Vec<usize>>,
    /// (leaf, class) for every member leaf, sorted by leaf: maps a posting to its class.
    of_leaf: Vec<(u32, u32)>,
    log_prior: Vec<f64>,
    /// Word occurrences per class (sum of its leaves' totals).
    totals: Vec<u64>,
}

impl Level {
    fn new(classes: Vec<Vec<usize>>) -> Level {
        let mut of_leaf: Vec<(u32, u32)> = classes
            .iter()
            .enumerate()
            .flat_map(|(c, ls)| ls.iter().map(move |l| (*l as u32, c as u32)))
            .collect();
        of_leaf.sort_unstable();
        let k = classes.len();
        Level {
            classes,
            of_leaf,
            log_prior: vec![0.0; k],
            totals: vec![0; k],
        }
    }

    /// Recomputes priors and word totals from per-leaf documents and word totals (`all_docs` = all documents, at
    /// least 1). Integer sums, so the result does not depend on the order of edits.
    fn refresh(&mut self, leaf_docs: &[u64], leaf_total: &[u64], all_docs: f64) {
        // Saturating sums: counts come from files (hostile values must not wrap or panic; CWE-190).
        for (c, ls) in self.classes.iter().enumerate() {
            let docs = ls.iter().fold(0u64, |a, l| a.saturating_add(leaf_docs[*l]));
            self.log_prior[c] = (docs.max(1) as f64 / all_docs).ln();
            self.totals[c] = ls.iter().fold(0u64, |a, l| a.saturating_add(leaf_total[*l]));
        }
    }

    /// Log joint per class: prior + the sum, over the query's known words in query order, of
    /// ln(count + alpha) - ln(total + alpha * vocab). Same integers and the same f64 operations in the same order as
    /// the v1 model, so the scores are bit-identical (test `scores_match_the_v1_model`).
    fn log_scores(&self, q: &QueryWords, vocab: f64) -> Vec<f64> {
        let k = self.classes.len();
        let denom: Vec<f64> = self.totals.iter().map(|t| (*t as f64 + ALPHA * vocab).ln()).collect();
        // -0.0 is the start value of std's f64 `sum`; with the same start and order the sums are the same bits.
        let mut acc = vec![-0.0f64; k];
        let mut cnt = vec![0u64; k];
        for &i in &q.order {
            cnt.iter_mut().for_each(|c| *c = 0);
            for &(l, c) in &q.posts[i] {
                if let Ok(j) = self.of_leaf.binary_search_by_key(&l, |x| x.0) {
                    let ci = self.of_leaf[j].1 as usize;
                    cnt[ci] = cnt[ci].saturating_add(c as u64);
                }
            }
            for ci in 0..k {
                acc[ci] += (cnt[ci] as f64 + ALPHA).ln() - denom[ci];
            }
        }
        (0..k).map(|c| self.log_prior[c] + acc[c]).collect()
    }
}

/// The known words of one query: postings of each distinct word, and the query order (repeats count again, as in
/// v1).
struct QueryWords {
    posts: Vec<Vec<(u32, u32)>>,
    order: Vec<usize>,
}

/// Softmax of log scores.
/// Softmax of `ls * beta`: the posterior with inverse temperature `beta` (1 = the raw naive-Bayes posterior; below 1
/// spreads an over-confident posterior out).
pub fn tempered(ls: &[f64], beta: f64) -> Vec<f64> {
    let scaled: Vec<f64> = ls.iter().map(|x| x * beta).collect();
    posterior(&scaled)
}

fn posterior(ls: &[f64]) -> Vec<f64> {
    let m = ls.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let z: f64 = ls.iter().map(|x| (x - m).exp()).sum();
    ls.iter().map(|x| (x - m).exp() / z).collect()
}

/// One partition of the store, as the router sees it.
#[derive(Debug, Clone)]
pub struct PartitionInfo {
    pub name: String,
    /// Index into `Index::leaves`.
    pub leaf: usize,
    /// Bytes a read of this partition costs.
    pub bytes: u64,
    /// Word-pair sketch; None when it is not in RAM (then every sketch test passes, so nothing is missed, and the
    /// hybrid router uses topics instead).
    pub sketch: Option<Bloom>,
}

/// Bloom filter holding every word pair of a partition.
pub fn sketch_of(grams: &[Vec<u8>], sketch_bits: u32) -> Bloom {
    let mut b = Bloom::with_bits(grams.len(), sketch_bits);
    for g in grams {
        b.insert(g);
    }
    b
}

/// Topic statistics: what the topic models are built from, and what a store saves in its `router/topics` segment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TopicCounts {
    /// Word list; a word's position is its id.
    pub vocab: Vec<String>,
    /// Leaf topic names (`l1/l2/l3`; since NXDB-37 1 to 6 levels).
    pub leaves: Vec<String>,
    /// Documents per leaf.
    pub leaf_docs: Vec<u64>,
    /// Per leaf: (word id, count), sorted by word id.
    pub leaf_counts: Vec<Vec<(u32, u32)>>,
}

/// The routing index: word-major topic counts, the topic tree models over them, partitions.
pub struct Index {
    /// Word -> (leaf, count) postings as stored in the router file (NXDB-36; v1 routers are transposed into it).
    words: WordTable,
    /// Words changed since the table was written (teach / forget, edits in force): their complete current
    /// postings. An empty list means every occurrence was forgotten (the word is unknown again).
    overlay: HashMap<String, Vec<(u32, u32)>>,
    pub leaves: Vec<String>,
    /// Flat model: one class per leaf.
    flat: Level,
    /// Level 1 model over level-1 names.
    l1_names: Vec<String>,
    l1: Level,
    /// For each level-1 index: its level-2 children (names) and model.
    l2: Vec<(Vec<String>, Level)>,
    /// For each level-2 name: its leaves (indices into `leaves`) and model.
    l3: HashMap<String, (Vec<usize>, Level)>,
    pub partitions: Vec<PartitionInfo>,
    pub by_leaf: Vec<Vec<usize>>,
    /// Sliced sketch used when the per-partition sketches are not in RAM (NXDB-5c).
    sliced: Option<crate::sliced::SlicedSketch>,
    /// Documents per leaf (NXDB-35: kept so teach / forget can update the priors exactly).
    leaf_docs: Vec<u64>,
    /// Word occurrences per leaf (the flat model's class totals).
    leaf_total: Vec<u64>,
    /// The vocabulary size used for smoothing: the router table's word count. NXDB-38h: fixed until the next
    /// compaction (edits change word counts, not this size), so an open never looks up every edited word to see
    /// whether it is new. Measured on the 241k store after 2,000 remembered pages: known and plain answers
    /// identical, topical hits 1,758 -> 1,773 of 2,000 (docs/research/nxdb38h-lazy-edit-words.md).
    vocab_size: usize,
    /// NXDB-38h: committed edit word changes, kept as written and added to a word's postings when it is looked up.
    edits: Option<EditWords>,
}

/// NXDB-38h: the edit word tables in force (the checkpoint's, then each journal record's), each with its topic
/// position -> leaf map. A word's postings are the router table's plus the sum of its changes here (then the
/// overlay, for edits made in this process, replaces them).
pub(crate) struct EditWords {
    tables: Vec<(crate::edit_table::EditTable, Vec<u32>)>,
    /// Lookups where a count went below zero or above u32 (a damaged or hostile but hash-valid store): the count was
    /// clamped. Reported by `edit_word_stats`; compaction refuses such a store.
    clamped: std::sync::atomic::AtomicU64,
}

/// NXDB-38h: adds per-leaf `changes` (leaf, change) to `post` (sorted by leaf). Counts that reach 0 are removed.
/// Returns false when a count would go below 0 or above u32::MAX (it is clamped then).
fn add_changes(post: &mut Vec<(u32, u32)>, changes: &[(u32, i64)]) -> bool {
    let mut ok = true;
    for &(l, d) in changes {
        match post.binary_search_by_key(&l, |x| x.0) {
            Ok(i) => {
                let now = post[i].1 as i128 + d as i128;
                if now <= 0 {
                    ok &= now == 0;
                    post.remove(i);
                } else {
                    ok &= now <= u32::MAX as i128;
                    post[i].1 = now.min(u32::MAX as i128) as u32;
                }
            }
            Err(i) => {
                if d > 0 {
                    ok &= d <= u32::MAX as i64;
                    post.insert(i, (l, d.min(u32::MAX as i64) as u32));
                } else {
                    ok &= d == 0;
                }
            }
        }
    }
    ok
}

/// One corpus line: `{id, l1, l2, l3, shard, text}` (three levels) or, since NXDB-37, `{id, topic, shard, text}`
/// with a topic of 1 to 6 levels (`a/b/c/d`); `id` optional. Exactly one of the two topic forms.
#[derive(Deserialize)]
pub struct CorpusLine {
    #[serde(default)]
    pub id: Option<u64>,
    #[serde(default)]
    pub l1: Option<String>,
    #[serde(default)]
    pub l2: Option<String>,
    #[serde(default)]
    pub l3: Option<String>,
    #[serde(default)]
    pub topic: Option<String>,
    pub shard: String,
    pub text: String,
    /// NXDB-54: optional citation source kept with the document (as `teach --source` keeps it), e.g.
    /// `roster:<path>` for a role built from a roster. Checked by `store::build` (length, no control characters).
    #[serde(default)]
    pub source: Option<String>,
}

impl CorpusLine {
    /// The line's topic name (`l1/l2/l3`, or `topic`), or None when it gives both forms, neither, or only part of
    /// `l1/l2/l3`. The name is not validated here (`valid_topic`).
    pub fn leaf(&self) -> Option<String> {
        match (&self.topic, &self.l1, &self.l2, &self.l3) {
            (Some(t), None, None, None) => Some(t.clone()),
            (None, Some(a), Some(b), Some(c)) => Some(format!("{a}/{b}/{c}")),
            _ => None,
        }
    }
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

/// Reads a query-sized JSONL file (64 MiB / 100,000 lines / 64 KiB per line) into typed rows.
pub fn read_lines<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<Vec<T>, String> {
    let mut v = Vec::new();
    read_jsonl::<T>(path, MAX_QUERY_FILE, MAX_QUERY_LINES, |x| v.push(x))?;
    Ok(v)
}

/// Streams a corpus JSONL file (caps as `read_jsonl`), validates names, counts words per leaf topic, and calls
/// `per_doc(line, leaf name, words)` for every document (partition-level work: sketches, document files).
///
/// Security: topic and shard names are allow-listed and a shard must sit under its own topic (CWE-22, CWE-117).
pub fn scan_corpus(
    corpus: &Path,
    mut per_doc: impl FnMut(&CorpusLine, &str, &[String]),
) -> Result<TopicCounts, String> {
    let mut vocab: HashMap<String, u32> = HashMap::new();
    let mut leaf_ix: BTreeMap<String, usize> = BTreeMap::new();
    let mut tc = TopicCounts::default();
    let mut counts: Vec<HashMap<u32, u32>> = Vec::new();
    let mut bad = None;
    read_jsonl::<CorpusLine>(corpus, MAX_CORPUS_BYTES, MAX_CORPUS_LINES, |d| {
        if bad.is_some() {
            return;
        }
        // SECURITY: allow-listed topic of 1..=6 non-empty levels and a shard under its own topic (CWE-20, CWE-22).
        let Some(leaf) = d.leaf().filter(|l| valid_topic(l)) else {
            bad = Some("topic or shard name not allowed");
            return;
        };
        if !valid_name(&d.shard) || !d.shard.starts_with(&format!("{leaf}/")) {
            bad = Some("topic or shard name not allowed");
            return;
        }
        let li = *leaf_ix.entry(leaf.clone()).or_insert_with(|| {
            tc.leaves.push(leaf.clone());
            counts.push(HashMap::new());
            tc.leaf_docs.push(0);
            tc.leaves.len() - 1
        });
        tc.leaf_docs[li] += 1;
        let toks = tokens(&d.text);
        for t in &toks {
            let id = match vocab.get(t) {
                Some(id) => *id,
                None => {
                    let id = tc.vocab.len() as u32;
                    vocab.insert(t.clone(), id);
                    tc.vocab.push(t.clone());
                    id
                }
            };
            let e = counts[li].entry(id).or_insert(0);
            *e = e.saturating_add(1);
        }
        per_doc(&d, &leaf, &toks);
    })?;
    if let Some(b) = bad {
        return Err(b.into());
    }
    tc.leaf_counts = counts
        .into_iter()
        .map(|m| {
            let mut v: Vec<(u32, u32)> = m.into_iter().collect();
            v.sort_unstable();
            v
        })
        .collect();
    Ok(tc)
}

/// Binary form of a sketch: magic, bit count m (u64 LE), hash count k (u32 LE), then m/64 words (u64 LE).
pub(crate) const SKETCH_MAGIC: &[u8; 8] = b"NXDBWPB1";
/// Largest sketch accepted from a file: 2^34 bits (2 GiB).
pub(crate) const MAX_SKETCH_BITS: u64 = 1 << 34;
/// Binary form of topic counts (see `TopicCounts::encode`).
const TOPICS_MAGIC: &[u8; 8] = b"NXDBTOP1";
/// Caps for decoding topic counts from a file.
const MAX_VOCAB: usize = 16 << 20;
pub(crate) const MAX_LEAVES: usize = 1 << 20;
const MAX_WORD_BYTES: usize = 64 * 1024;

impl Bloom {
    /// Serialises the filter (scheme `nxdb-wordpair-bloom-v1`).
    /// Length of `to_bytes` output.
    pub fn encoded_len(&self) -> u64 {
        20 + self.bits.len() as u64 * 8
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(20 + self.bits.len() * 8);
        v.extend_from_slice(SKETCH_MAGIC);
        v.extend_from_slice(&self.m.to_le_bytes());
        v.extend_from_slice(&self.k.to_le_bytes());
        for w in &self.bits {
            v.extend_from_slice(&w.to_le_bytes());
        }
        v
    }

    /// Parses a filter written by `to_bytes`.
    ///
    /// Security: untrusted bytes: magic, m a power of two in 64..=2^34, k in 1..=32 and an exact length are checked
    /// before anything is allocated (CWE-20, CWE-400).
    pub fn from_bytes(b: &[u8]) -> Result<Bloom, String> {
        let bad = || "sketch is not valid".to_string();
        if b.len() < 20 || &b[..8] != SKETCH_MAGIC {
            return Err(bad());
        }
        let m = u64::from_le_bytes(b[8..16].try_into().map_err(|_| bad())?);
        let k = u32::from_le_bytes(b[16..20].try_into().map_err(|_| bad())?);
        if !m.is_power_of_two() || !(64..=MAX_SKETCH_BITS).contains(&m) || !(1..=32).contains(&k) {
            return Err(bad());
        }
        if (b.len() - 20) as u64 != m / 8 {
            return Err(bad());
        }
        let bits = b[20..]
            .as_chunks::<8>()
            .0
            .iter()
            .map(|c| u64::from_le_bytes(*c))
            .collect();
        Ok(Bloom { bits, m, k })
    }
}

impl TopicCounts {
    /// Binary form: magic, u32 word count, u32 leaf count, words (u16 length + UTF-8), then per leaf: name (u16 length
    /// + bytes), documents (u64), pair count (u32), pairs (u32 word id, u32 count). Little-endian throughout.
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(TOPICS_MAGIC);
        v.extend_from_slice(&(self.vocab.len() as u32).to_le_bytes());
        v.extend_from_slice(&(self.leaves.len() as u32).to_le_bytes());
        for w in &self.vocab {
            // Words come from lines capped at 64 KiB, so their length fits in u16 except a 64 KiB word, which
            // is truncated by the cap in `decode` anyway; clamp so encoding never wraps.
            let b = &w.as_bytes()[..w.len().min(u16::MAX as usize)];
            v.extend_from_slice(&(b.len() as u16).to_le_bytes());
            v.extend_from_slice(b);
        }
        for (i, l) in self.leaves.iter().enumerate() {
            v.extend_from_slice(&(l.len() as u16).to_le_bytes());
            v.extend_from_slice(l.as_bytes());
            v.extend_from_slice(&self.leaf_docs[i].to_le_bytes());
            v.extend_from_slice(&(self.leaf_counts[i].len() as u32).to_le_bytes());
            for (t, c) in &self.leaf_counts[i] {
                v.extend_from_slice(&t.to_le_bytes());
                v.extend_from_slice(&c.to_le_bytes());
            }
        }
        v
    }

    /// Parses `encode` output.
    ///
    /// Security: untrusted bytes: every length is checked against the remaining input before use, counts are capped,
    /// words must be UTF-8, leaf names allow-listed, word ids in range and strictly increasing, and no trailing bytes
    /// (CWE-20, CWE-125, CWE-400).
    pub fn decode(b: &[u8]) -> Result<TopicCounts, String> {
        struct Cur<'a>(&'a [u8]);
        impl<'a> Cur<'a> {
            fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
                if self.0.len() < n {
                    return Err("topic counts are truncated".into());
                }
                let (a, r) = self.0.split_at(n);
                self.0 = r;
                Ok(a)
            }
            fn u16(&mut self) -> Result<u16, String> {
                Ok(u16::from_le_bytes(self.take(2)?.try_into().expect("2")))
            }
            fn u32(&mut self) -> Result<u32, String> {
                Ok(u32::from_le_bytes(self.take(4)?.try_into().expect("4")))
            }
            fn u64(&mut self) -> Result<u64, String> {
                Ok(u64::from_le_bytes(self.take(8)?.try_into().expect("8")))
            }
        }
        let mut c = Cur(b);
        if c.take(8)? != TOPICS_MAGIC {
            return Err("not topic counts".into());
        }
        let nv = c.u32()? as usize;
        let nl = c.u32()? as usize;
        if nv > MAX_VOCAB || nl > MAX_LEAVES {
            return Err("topic counts exceed caps".into());
        }
        let mut tc = TopicCounts::default();
        for _ in 0..nv {
            let n = c.u16()? as usize;
            if n > MAX_WORD_BYTES {
                return Err("word too long".into());
            }
            let w = std::str::from_utf8(c.take(n)?).map_err(|_| "word is not UTF-8".to_string())?;
            tc.vocab.push(w.to_string());
        }
        for _ in 0..nl {
            let n = c.u16()? as usize;
            let name = std::str::from_utf8(c.take(n)?).map_err(|_| "leaf name is not UTF-8".to_string())?;
            if !valid_topic(name) {
                return Err("leaf name not allowed".into());
            }
            tc.leaves.push(name.to_string());
            tc.leaf_docs.push(c.u64()?);
            let np = c.u32()? as usize;
            // Each pair needs 8 bytes: refuse counts the input cannot hold before allocating.
            if np > nv || np.saturating_mul(8) > c.0.len() {
                return Err("topic counts are truncated".into());
            }
            let mut pairs = Vec::with_capacity(np);
            let mut last: Option<u32> = None;
            for _ in 0..np {
                let (t, n) = (c.u32()?, c.u32()?);
                if t as usize >= nv || last.is_some_and(|l| t <= l) {
                    return Err("topic counts are not valid".into());
                }
                last = Some(t);
                pairs.push((t, n));
            }
            tc.leaf_counts.push(pairs);
        }
        if !c.0.is_empty() {
            return Err("trailing bytes after topic counts".into());
        }
        Ok(tc)
    }
}

/// What to do about a corpus or a store with `n` topics when that is too few: one text, so that build and open agree.
/// (`lessons.rs` knows this refusal by the words "at least two topics".)
pub(crate) fn too_few_topics(n: usize) -> String {
    format!(
        "an nxdb store needs at least two topics and this one has {n}: build a new store from a corpus with documents \
         of two or more topics"
    )
}

/// NXDB-36: the word-major table of v1 (leaf-major) topic counts. Words without any count are left out; a word
/// listed twice, or a word id out of range, refuses the counts (CWE-20).
pub(crate) fn table_of(counts: &TopicCounts) -> Result<WordTable, String> {
    let nv = counts.vocab.len();
    let mut per: Vec<Vec<(u32, u32)>> = vec![Vec::new(); nv];
    for (leaf, lc) in counts.leaf_counts.iter().enumerate() {
        for (t, c) in lc {
            if *c > 0 {
                per.get_mut(*t as usize)
                    .ok_or("topic counts are not valid")?
                    .push((leaf as u32, *c));
            }
        }
    }
    let mut order: Vec<usize> = (0..nv).collect();
    order.sort_unstable_by(|a, b| counts.vocab[*a].cmp(&counts.vocab[*b]));
    WordTable::from_sorted(
        order.iter().map(|&i| (counts.vocab[i].as_bytes(), &per[i][..])),
        counts.leaves.len(),
    )
}

impl Index {
    /// Builds the index from a corpus JSONL file (`{l1, l2, l3, shard, text}` per line), default sketch size.
    pub fn build(corpus: &Path) -> Result<Index, String> {
        Self::build_with(corpus, DEFAULT_SKETCH_BITS)
    }

    /// Builds the index with sketches of `sketch_bits` bits per word pair (1..=32).
    pub fn build_with(corpus: &Path, sketch_bits: u32) -> Result<Index, String> {
        // Per partition: (name, leaf name, text bytes, word pairs).
        let mut part_ix: HashMap<String, usize> = HashMap::new();
        let mut parts: Vec<(String, String, u64, Vec<Vec<u8>>)> = Vec::new();
        let counts = scan_corpus(corpus, |d, leaf, toks| {
            let pi = *part_ix.entry(d.shard.clone()).or_insert_with(|| {
                parts.push((d.shard.clone(), leaf.to_string(), 0, Vec::new()));
                parts.len() - 1
            });
            parts[pi].2 += d.text.len() as u64;
            for w in toks.windows(2) {
                parts[pi].3.push(bigram(&w[0], &w[1]));
            }
        })?;
        let leaf_of: HashMap<&str, usize> = counts.leaves.iter().enumerate().map(|(i, l)| (l.as_str(), i)).collect();
        let partitions = parts
            .into_iter()
            .map(|(name, leaf, bytes, grams)| PartitionInfo {
                name,
                leaf: leaf_of[leaf.as_str()],
                bytes,
                sketch: Some(sketch_of(&grams, sketch_bits)),
            })
            .collect();
        Index::from_counts(counts, partitions)
    }

    /// Builds the index from v1 topic counts (leaf-major) and partition descriptions: the counts are transposed
    /// into the word-major table first (NXDB-36). Errors when a partition names a leaf that does not exist, there
    /// are fewer than two topics, or a word is listed twice.
    pub fn from_counts(counts: TopicCounts, parts: Vec<PartitionInfo>) -> Result<Index, String> {
        if counts.leaf_docs.len() != counts.leaves.len() || counts.leaf_counts.len() != counts.leaves.len() {
            return Err("topic counts are inconsistent".into());
        }
        let table = table_of(&counts)?;
        Index::from_table(counts.leaves, counts.leaf_docs, table, parts)
    }

    /// Builds the index from a word-major table (what a v2 router file holds, NXDB-36): no per-word parsing, only
    /// the topic tree (from the leaf names) and the priors are computed.
    pub(crate) fn from_table(
        leaves: Vec<String>,
        leaf_docs: Vec<u64>,
        mut words: WordTable,
        parts: Vec<PartitionInfo>,
    ) -> Result<Index, String> {
        if leaves.len() < MIN_TOPICS {
            return Err(too_few_topics(leaves.len()));
        }
        if leaf_docs.len() != leaves.len() || words.leaf_total.len() != leaves.len() {
            return Err("topic counts are inconsistent".into());
        }
        let leaf_total = std::mem::take(&mut words.leaf_total);
        let vocab_size = words.words as usize;
        let mut ix = Index {
            words,
            overlay: HashMap::new(),
            leaves,
            flat: Level::default(),
            l1_names: Vec::new(),
            l1: Level::default(),
            l2: Vec::new(),
            l3: HashMap::new(),
            partitions: Vec::with_capacity(parts.len()),
            by_leaf: Vec::new(),
            sliced: None,
            leaf_docs,
            leaf_total,
            vocab_size,
            edits: None,
        };
        ix.rebuild_tree();
        for p in parts {
            ix.push_partition(p)?;
        }
        Ok(ix)
    }

    /// Builds the tree levels from the leaf names (level-1 and level-2 names sorted, leaves in index order: the v1
    /// order) and refreshes priors and totals.
    ///
    /// NXDB-37: topics have 1 to 6 levels. The beam's tree keeps three levels: the first level, the first two levels
    /// (a one-level topic is its own group), then every topic under that group, however deep, as one choice. The
    /// default hybrid router scores all topics flat, so depth does not change it.
    fn rebuild_tree(&mut self) {
        let mut tree: BTreeMap<String, BTreeMap<String, Vec<usize>>> = BTreeMap::new();
        for (i, name) in self.leaves.iter().enumerate() {
            let mut it = name.splitn(3, '/');
            let a = it.next().unwrap_or("");
            let group = match it.next() {
                Some(b) => format!("{a}/{b}"),
                None => a.to_string(),
            };
            tree.entry(a.to_string()).or_default().entry(group).or_default().push(i);
        }
        self.flat = Level::new((0..self.leaves.len()).map(|l| vec![l]).collect());
        self.l1_names = tree.keys().cloned().collect();
        self.l1 = Level::new(
            tree.values()
                .map(|kids| kids.values().flatten().copied().collect())
                .collect(),
        );
        self.l2.clear();
        self.l3.clear();
        for kids in tree.values() {
            let names: Vec<String> = kids.keys().cloned().collect();
            self.l2.push((names, Level::new(kids.values().cloned().collect())));
            for (n2, ls) in kids {
                self.l3.insert(
                    n2.clone(),
                    (ls.clone(), Level::new(ls.iter().map(|l| vec![*l]).collect())),
                );
            }
        }
        self.by_leaf.resize(self.leaves.len(), Vec::new());
        self.refresh_models();
    }

    /// Recomputes every level's priors and totals from `leaf_docs` / `leaf_total` (after edits).
    pub(crate) fn refresh_models(&mut self) {
        let all = self.total_docs().max(1) as f64;
        let (d, t) = (&self.leaf_docs, &self.leaf_total);
        self.flat.refresh(d, t, all);
        self.l1.refresh(d, t, all);
        for (_, lv) in &mut self.l2 {
            lv.refresh(d, t, all);
        }
        for (_, lv) in self.l3.values_mut() {
            lv.refresh(d, t, all);
        }
    }

    /// Current postings of `word` (overlay first, then the table plus the committed edits); None when the word is
    /// unknown or all its occurrences were forgotten.
    fn postings(&self, word: &str) -> Option<Vec<(u32, u32)>> {
        let p = self.current(word);
        (!p.is_empty()).then_some(p)
    }

    /// NXDB-54: `word`'s complete current postings `(leaf, count)` (empty when it has none), for scoring that needs
    /// per-topic counts (role picks). Callers must check [`Index::word_table_error`] after their lookups.
    pub(crate) fn word_postings(&self, word: &str) -> Vec<(u32, u32)> {
        self.current(word)
    }

    /// NXDB-54: word occurrences per leaf topic (the flat model's class totals), indexed like `leaves`.
    pub(crate) fn leaf_words(&self) -> &[u64] {
        &self.leaf_total
    }

    /// NXDB-38h: `word`'s complete current postings (empty when it has none): the overlay's when this process
    /// changed the word, else the router table's plus the word's changes in the edit tables, summed per leaf.
    fn current(&self, word: &str) -> Vec<(u32, u32)> {
        if let Some(p) = self.overlay.get(word) {
            return p.clone();
        }
        let mut post = self.words.get(word).unwrap_or_default();
        if let Some(e) = &self.edits {
            let mut sum: Vec<(u32, i64)> = Vec::new();
            for (t, leaf_of) in &e.tables {
                for (pos, d) in t.get(word).unwrap_or_default() {
                    let Some(&l) = leaf_of.get(pos) else { continue };
                    match sum.iter_mut().find(|x| x.0 == l) {
                        Some(x) => x.1 = x.1.saturating_add(d),
                        None => sum.push((l, d)),
                    }
                }
            }
            sum.sort_unstable_by_key(|x| x.0);
            if !add_changes(&mut post, &sum) {
                // SECURITY: a count below zero can only come from damaged or hostile edits; it is clamped (never
                // wrapped: CWE-190) and counted, and compaction refuses the store (CWE-682).
                e.clamped.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
        post
    }

    /// NXDB-38h: installs the committed edit word tables (topics must already be leaves: `add_leaf`) and adds each
    /// table's per-topic totals to the class totals. Call once, before any in-process edit.
    ///
    /// Errors: a table names a topic that is not a leaf, or a class total would go below zero (the edits remove
    /// more than the router holds: CWE-682) or overflow (CWE-190). Nothing is changed then.
    pub(crate) fn set_edit_words(&mut self, tables: Vec<crate::edit_table::EditTable>) -> Result<(), String> {
        let bad = || "the edits remove more than the router holds; the store is inconsistent".to_string();
        let mut totals: Vec<i128> = self.leaf_total.iter().map(|t| *t as i128).collect();
        let mut mapped = Vec::with_capacity(tables.len());
        for t in tables {
            let mut leaf_of = Vec::with_capacity(t.topics().len());
            for (name, sum) in t.topics().iter().zip(t.totals()) {
                let l = self.leaf_index(name).ok_or("edit word table names an unknown topic")?;
                leaf_of.push(l as u32);
                totals[l] += *sum as i128;
            }
            mapped.push((t, leaf_of));
        }
        if totals.iter().any(|t| *t < 0 || *t > u64::MAX as i128) {
            return Err(bad());
        }
        self.leaf_total = totals.into_iter().map(|t| t as u64).collect();
        self.edits = Some(EditWords {
            tables: mapped,
            clamped: std::sync::atomic::AtomicU64::new(0),
        });
        Ok(())
    }

    /// NXDB-54: the vocabulary size the topic models smooth with (the router table's word count).
    pub(crate) fn vocab_size(&self) -> usize {
        self.vocab_size
    }

    /// Test hook: sets the smoothing vocabulary size (to compare an edited index with its compacted router).
    #[cfg(test)]
    pub(crate) fn set_vocab_size(&mut self, n: usize) {
        self.vocab_size = n;
    }

    /// NXDB-38h: (edit word tables in force, word entries in them, lookups whose count had to be clamped).
    pub fn edit_word_stats(&self) -> (usize, u64, u64) {
        match &self.edits {
            None => (0, 0, 0),
            Some(e) => (
                e.tables.len(),
                e.tables.iter().map(|(t, _)| t.words()).sum(),
                e.clamped.load(std::sync::atomic::Ordering::Relaxed),
            ),
        }
    }

    /// Query words known to the router (at most MAX_QUERY_TOKENS tokens considered). A word whose documents were
    /// all forgotten counts as unknown, so teach + forget leaves every score exactly as before (NXDB-35).
    fn query_words(&self, q: &str) -> QueryWords {
        let mut seen: HashMap<String, Option<usize>> = HashMap::new();
        let mut out = QueryWords {
            posts: Vec::new(),
            order: Vec::new(),
        };
        for t in tokens(q).into_iter().take(MAX_QUERY_TOKENS) {
            let slot = match seen.get(&t) {
                Some(s) => *s,
                None => {
                    let s = self.postings(&t).map(|p| {
                        out.posts.push(p);
                        out.posts.len() - 1
                    });
                    seen.insert(t, s);
                    s
                }
            };
            if let Some(i) = slot {
                out.order.push(i);
            }
        }
        out
    }

    /// Index of a leaf topic by name.
    pub fn leaf_index(&self, name: &str) -> Option<usize> {
        self.leaves.iter().position(|l| l == name)
    }

    /// Documents per leaf topic.
    pub fn leaf_docs(&self) -> &[u64] {
        &self.leaf_docs
    }

    /// All documents the topic models count.
    pub fn total_docs(&self) -> u64 {
        self.leaf_docs.iter().fold(0u64, |a, d| a.saturating_add(*d))
    }

    /// NXDB-38i: the first failure (read, chunk hash or block check) of a router word table read on demand, if
    /// any. A failed lookup reads as "word absent", so every caller that routes MUST check this after its lookups
    /// and refuse the result when it is set (`Store::query`, `compose`, `batch` and the MCP server do; fail closed,
    /// NIST SI-7).
    pub fn word_table_error(&self) -> Option<String> {
        // NXDB-38j: the committed edit word tables are checked lazily too: a failure in any of them refuses the
        // query the same way (fail closed).
        self.words.error().or_else(|| {
            self.edits
                .as_ref()
                .and_then(|e| e.tables.iter().find_map(|(t, _)| t.error()))
        })
    }

    /// NXDB-38i: reads and checks the whole router word table (and its stored totals) and keeps it in RAM: needed
    /// before anything walks every word (compaction). No-op for a resident table.
    pub(crate) fn make_words_resident(&mut self) -> Result<(), String> {
        self.words.make_resident()?;
        // NXDB-38j: the committed edit word tables too (read whole, stored totals compared).
        if let Some(e) = &mut self.edits {
            for (t, _) in &mut e.tables {
                t.make_resident()?;
            }
        }
        // The index keeps its own class totals (`leaf_total`, edits applied); the table's copy is not used.
        self.words.leaf_total = Vec::new();
        Ok(())
    }

    /// (words in the table, (leaf, word) pairs in the table, words changed since it was written, table bytes in
    /// RAM).
    pub fn word_stats(&self) -> (u64, u64, usize, usize) {
        (
            self.words.words,
            self.words.pairs,
            self.overlay.len(),
            self.words.bytes(),
        )
    }

    /// NXDB-35 / 36: adds `delta` to `word`'s count in `leaf` (copy-on-write into the overlay). A count that would
    /// go below zero or above u32 is refused before anything changes (CWE-682, CWE-190).
    pub(crate) fn shift_word(&mut self, leaf: usize, word: &str, delta: i64) -> Result<(), String> {
        let bad = || "document words are not in this topic's counts".to_string();
        if leaf >= self.leaves.len() {
            return Err("unknown topic".into());
        }
        let mut post = self.current(word);
        let l = leaf as u32;
        match post.binary_search_by_key(&l, |x| x.0) {
            Ok(i) => {
                let now = u32::try_from(post[i].1 as i128 + delta as i128).map_err(|_| bad())?;
                if now == 0 {
                    post.remove(i);
                } else {
                    post[i].1 = now;
                }
            }
            Err(i) => {
                let now = u32::try_from(delta).map_err(|_| bad())?;
                if now > 0 {
                    post.insert(i, (l, now));
                }
            }
        }
        let total = u64::try_from(self.leaf_total[leaf] as i128 + delta as i128).map_err(|_| bad())?;
        // NXDB-38h: the vocabulary size stays the router table's (see `vocab_size`).
        self.leaf_total[leaf] = total;
        self.overlay.insert(word.to_string(), post);
        Ok(())
    }

    /// NXDB-35: adds `delta` documents to `leaf` (call `refresh_models` after a batch). Below zero is refused.
    pub(crate) fn shift_docs(&mut self, leaf: usize, delta: i64) -> Result<(), String> {
        let d = self.leaf_docs.get_mut(leaf).ok_or("unknown topic")?;
        *d = u64::try_from(*d as i128 + delta as i128).map_err(|_| "topic has no documents to remove".to_string())?;
        Ok(())
    }

    /// NXDB-52: documents in topic `leaf` (edits in force included; 0 for an unknown index).
    pub fn docs_in(&self, leaf: usize) -> u64 {
        self.leaf_docs.get(leaf).copied().unwrap_or(0)
    }

    /// NXDB-35: adds (`sign` = 1) or removes (`sign` = -1) one document's words to / from leaf `leaf` and
    /// recomputes the priors, giving exactly the state a rebuild from the edited counts would give. Removing more
    /// than is there is refused before anything changes (the caller's counts and the store disagree: CWE-682).
    pub fn apply_doc(&mut self, leaf: usize, toks: &[String], sign: i64) -> Result<(), String> {
        if leaf >= self.leaves.len() || !(sign == 1 || sign == -1) {
            return Err("unknown topic".into());
        }
        let mut doc: BTreeMap<&str, u32> = BTreeMap::new();
        for t in toks {
            let e = doc.entry(t.as_str()).or_insert(0);
            *e = e.saturating_add(1);
        }
        if sign < 0 {
            // Check first, change after: a forget never leaves the models half-updated.
            if self.leaf_docs[leaf] == 0 {
                return Err("topic has no documents to remove".into());
            }
            for (w, c) in &doc {
                let have = self
                    .postings(w)
                    .and_then(|p| p.binary_search_by_key(&(leaf as u32), |x| x.0).ok().map(|i| p[i].1))
                    .unwrap_or(0);
                if have < *c {
                    return Err("document words are not in this topic's counts".into());
                }
            }
        }
        for (w, c) in &doc {
            self.shift_word(leaf, w, sign * *c as i64)?;
        }
        self.shift_docs(leaf, sign)?;
        self.refresh_models();
        Ok(())
    }

    /// NXDB-36: the word table with every edit folded in (words at 0 dropped), for writing a compacted router.
    /// NXDB-38h: the committed edit tables' changes are added here (they are not merged at open).
    ///
    /// Errors: an edit change that takes a count below zero or above u32 (inconsistent store: CWE-682, CWE-190).
    pub(crate) fn merged_table(&self) -> Result<WordTable, String> {
        let bad = || "the edits remove more than the router holds; the store is inconsistent".to_string();
        // Every edited word's per-leaf change, summed over the tables (compaction only: memory ~ edited words).
        let mut changes: BTreeMap<String, Vec<(u32, i64)>> = BTreeMap::new();
        if let Some(e) = &self.edits {
            for (t, leaf_of) in &e.tables {
                let mut err = false;
                t.for_each_pos(|w, pos, d| {
                    if self.overlay.contains_key(w) {
                        return;
                    }
                    let Some(&l) = leaf_of.get(pos) else {
                        err = true;
                        return;
                    };
                    let v = changes.entry(w.to_string()).or_default();
                    match v.iter_mut().find(|x| x.0 == l) {
                        Some(x) => match x.1.checked_add(d) {
                            Some(s) => x.1 = s,
                            None => err = true,
                        },
                        None => v.push((l, d)),
                    }
                });
                if err {
                    return Err(bad());
                }
            }
        }
        let mut items: Vec<(String, Vec<(u32, u32)>)> =
            Vec::with_capacity(self.words.words as usize + self.overlay.len() + changes.len());
        let mut ok = true;
        self.words.for_each(|w, mut p| {
            if self.overlay.contains_key(w) {
                return;
            }
            if let Some(mut ch) = changes.remove(w) {
                ch.sort_unstable_by_key(|x| x.0);
                ok &= add_changes(&mut p, &ch);
            }
            if !p.is_empty() {
                items.push((w.to_string(), p));
            }
        });
        for (w, mut ch) in changes {
            ch.sort_unstable_by_key(|x| x.0);
            let mut p = Vec::new();
            ok &= add_changes(&mut p, &ch);
            if !p.is_empty() {
                items.push((w, p));
            }
        }
        if !ok {
            return Err(bad());
        }
        for (w, p) in &self.overlay {
            if !p.is_empty() {
                items.push((w.clone(), p.clone()));
            }
        }
        // str order is byte order: the order the table requires.
        items.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        WordTable::from_sorted(items.iter().map(|(w, p)| (w.as_bytes(), &p[..])), self.leaves.len())
    }

    /// NXDB-35: adds an empty leaf topic (the tree is rebuilt from the names; partitions and sketches are kept).
    pub fn add_leaf(&mut self, name: &str) -> Result<usize, String> {
        if let Some(i) = self.leaf_index(name) {
            return Ok(i);
        }
        if !valid_topic(name) || self.leaves.len() >= MAX_LEAVES {
            return Err("topic not allowed".into());
        }
        self.leaves.push(name.to_string());
        self.leaf_docs.push(0);
        self.leaf_total.push(0);
        self.rebuild_tree();
        Ok(self.leaves.len() - 1)
    }

    /// NXDB-35: appends a partition (a new shard made by teach); returns its index.
    pub fn push_partition(&mut self, p: PartitionInfo) -> Result<usize, String> {
        if p.leaf >= self.leaves.len() {
            return Err("partition names an unknown topic".into());
        }
        let i = self.partitions.len();
        self.by_leaf[p.leaf].push(i);
        self.partitions.push(p);
        Ok(i)
    }

    /// Flat leaf posterior.
    pub fn leaf_posterior(&self, q: &str) -> Vec<f64> {
        posterior(&self.leaf_log_scores(q))
    }

    /// Flat leaf log scores (unnormalised naive-Bayes log joint), for temperature scaling (NXDB-27b).
    pub fn leaf_log_scores(&self, q: &str) -> Vec<f64> {
        self.flat.log_scores(&self.query_words(q), self.vocab_size as f64)
    }

    /// NXDB-40: whether any topic holds `word` (an unknown word does not change any topic score).
    pub fn knows(&self, word: &str) -> bool {
        self.postings(word).is_some()
    }

    /// NXDB-40: why the flat topic model scores leaf `a` above (or below) leaf `b` for `q`: the gap
    /// `leaf_log_scores(q)[a] - leaf_log_scores(q)[b]` split into the part from the topics' sizes and each known
    /// word's push (`ln((count_a + alpha) / (total_a + alpha * V)) - ln((count_b + alpha) / (total_b + alpha * V))`,
    /// counted once per occurrence, as the model counts repeats). None when `a` or `b` is not a leaf.
    ///
    /// Read-only, the same integers as [`Index::leaf_log_scores`]; at most `MAX_QUERY_TOKENS` words are read
    /// (CWE-400). Words come from the question itself, so the answer shows nothing the caller did not give.
    pub fn topic_gap(&self, q: &str, a: usize, b: usize) -> Option<TopicGap> {
        let n = self.leaves.len();
        if a >= n || b >= n || self.flat.totals.len() != n {
            return None;
        }
        let v = self.vocab_size as f64;
        let den_a = (self.flat.totals[a] as f64 + ALPHA * v).ln();
        let den_b = (self.flat.totals[b] as f64 + ALPHA * v).ln();
        let count = |post: &[(u32, u32)], leaf: usize| {
            post.iter()
                .filter(|x| x.0 as usize == leaf)
                .fold(0u64, |acc, x| acc.saturating_add(x.1 as u64))
        };
        // Distinct known words in first-seen order with their summed push.
        let mut words: Vec<WordPush> = Vec::new();
        let mut seen: HashMap<String, Option<(usize, f64)>> = HashMap::new();
        let mut word_gap = 0.0f64;
        for t in tokens(q).into_iter().take(MAX_QUERY_TOKENS) {
            let slot = match seen.get(&t) {
                Some(s) => *s,
                None => {
                    let s = self.postings(&t).map(|post| {
                        let push = ((count(&post, a) as f64 + ALPHA).ln() - den_a)
                            - ((count(&post, b) as f64 + ALPHA).ln() - den_b);
                        words.push(WordPush {
                            word: t.clone(),
                            push: 0.0,
                        });
                        (words.len() - 1, push)
                    });
                    seen.insert(t, s);
                    s
                }
            };
            if let Some((i, push)) = slot {
                words[i].push += push;
                word_gap += push;
            }
        }
        let prior_gap = self.flat.log_prior[a] - self.flat.log_prior[b];
        words.sort_by(|x, y| y.push.abs().total_cmp(&x.push.abs()).then_with(|| x.word.cmp(&y.word)));
        words.truncate(MAX_GAP_WORDS);
        Some(TopicGap {
            gap: prior_gap + word_gap,
            prior_gap,
            top_words: words,
        })
    }

    /// Beam over the tree: returns (leaf, path probability) for every leaf whose path probability stays within
    /// `ratio` of the best path at every level.
    pub fn beam(&self, q: &str, ratio: f64) -> Vec<(usize, f64)> {
        let qw = self.query_words(q);
        let v = self.vocab_size as f64;
        let p1 = posterior(&self.l1.log_scores(&qw, v));
        let best1 = p1.iter().copied().fold(0.0, f64::max);
        let mut paths2 = Vec::new();
        for (i, p) in p1.iter().enumerate().filter(|(_, p)| **p >= ratio * best1) {
            let (names, m) = &self.l2[i];
            let p2 = posterior(&m.log_scores(&qw, v));
            for (j, pj) in p2.iter().enumerate() {
                paths2.push((names[j].clone(), p * pj));
            }
        }
        let best2 = paths2.iter().map(|x| x.1).fold(0.0, f64::max);
        let mut out = Vec::new();
        for (n2, p) in paths2.into_iter().filter(|x| x.1 >= ratio * best2) {
            let (ls, m) = &self.l3[&n2];
            let p3 = posterior(&m.log_scores(&qw, v));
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
        self.sketch_pass_items(&grams, among)
    }

    /// Partitions whose sketch holds every item of `grams` (word pairs made by `bigram_bytes`); all candidates when
    /// `grams` is empty.
    pub fn sketch_pass_items(&self, grams: &[Vec<u8>], among: Option<&[usize]>) -> Vec<usize> {
        let all: Vec<usize>;
        let cand = match among {
            Some(a) => a,
            None => {
                all = (0..self.partitions.len()).collect();
                &all
            }
        };
        // NXDB-5c: no per-partition sketches in RAM but a sliced sketch: read only the rows the word pairs hash to.
        // NXDB-35: partitions changed by teach / forget since the slice was built carry their own sketch, which
        // overrides their (stale) sliced rows; new partitions are not in the sliced file at all.
        if let (Some(s), false) = (&self.sliced, self.partitions.iter().all(|p| p.sketch.is_some())) {
            if self.partitions.iter().any(|p| p.sketch.is_some()) {
                let pass = s.pass(grams);
                return cand
                    .iter()
                    .copied()
                    .filter(|&p| match &self.partitions[p].sketch {
                        Some(b) => grams.iter().all(|g| b.contains(g)),
                        None => pass.as_ref().is_none_or(|v| v.binary_search(&p).is_ok()),
                    })
                    .collect();
            }
            return match s.pass(grams) {
                Some(pass) => match among {
                    None => pass,
                    Some(_) => cand.iter().copied().filter(|p| pass.binary_search(p).is_ok()).collect(),
                },
                // A row failed its check: keep every candidate (recall is never lost to an unreadable sketch).
                None => cand.to_vec(),
            };
        }
        cand.iter()
            .copied()
            // A partition without a sketch in RAM passes (recall is never lost to a missing sketch).
            .filter(|&p| match &self.partitions[p].sketch {
                Some(s) => grams.iter().all(|g| s.contains(g)),
                None => true,
            })
            .collect()
    }

    /// NXDB-38c: runs of `q`'s words that some partition may hold as written, rarest first.
    ///
    /// A plain question ("Who is Edwin Towler?") is not a phrase of any document, so the sketch path (every word
    /// pair of the whole question) finds nothing, while one of its runs ("edwin towler") is a phrase of the
    /// document that answers it. A run of two or more words keeps the partitions whose sketch holds each of its
    /// word pairs AND whose topic's word counts hold each of its words; the counts are exact, so this also removes
    /// sketch false positives from other topics. A single word is a run too, over the partitions of the topics
    /// that hold it. Weight = sum over the run's distinct words of ln(live topics / topics holding the word);
    /// question words (`QUESTION_WORDS`) weigh nothing. Runs under `MIN_SPAN_WEIGHT`, with no partition, or with more than
    /// `max_parts` partitions are dropped, and so are runs whose `share` is under `min_share`; the same word sequence
    /// is kept once. Order: weight, then length, then
    /// fewer partitions, then position; at most `max_spans` runs. Only the first `MAX_SPAN_TOKENS` tokens are
    /// scanned (CWE-400: a long passage costs at most 31 sketch passes here).
    pub fn spans(&self, q: &str, max_parts: usize, max_spans: usize, min_share: f64) -> Vec<Span> {
        self.spans_cached(q, max_parts, max_spans, min_share, &mut PairPasses::new())
    }

    /// [`Index::spans`] reusing the word-pair sketch passes in `passes` and adding the new ones (NXDB-39: the
    /// composer searches a chat message whole, then sentence by sentence, over the same pairs; a pass reads the
    /// sliced sketch from disk in one-shot mode). The result is the same as without the cache.
    pub fn spans_cached(
        &self,
        q: &str,
        max_parts: usize,
        max_spans: usize,
        min_share: f64,
        passes: &mut PairPasses,
    ) -> Vec<Span> {
        let t: Vec<String> = tokens(q).into_iter().take(MAX_SPAN_TOKENS).collect();
        let np = self.partitions.len();
        if t.is_empty() || np == 0 || max_spans == 0 || max_parts == 0 {
            return Vec::new();
        }
        let nw = np.div_ceil(64);
        let live = self.leaf_docs.iter().filter(|d| **d > 0).count().max(1) as f64;
        // Leaves holding each distinct word (ascending; None: no stored document has the word).
        let all: Vec<String> = tokens(q).into_iter().take(MAX_QUERY_TOKENS).collect();
        let mut leaves: HashMap<&str, Option<Vec<u32>>> = HashMap::new();
        for w in &all {
            leaves.entry(w.as_str()).or_insert_with(|| {
                self.postings(w)
                    .map(|p| p.iter().filter(|x| x.1 > 0).map(|x| x.0).collect::<Vec<u32>>())
                    .filter(|l| !l.is_empty())
            });
        }
        let weight = |w: &str| -> f64 {
            match &leaves[w] {
                // Question words and stop words name nothing; in a store with few topics "at" or "of" would
                // otherwise weigh as much as a name.
                Some(ls) if !QUESTION_WORDS.contains(&w) && !crate::compose::is_stopword(w) => {
                    (live / ls.len() as f64).ln().max(0.0)
                }
                _ => 0.0,
            }
        };
        // Partition mask of a set of leaves.
        let mask_of = |ls: &[u32]| -> Vec<u64> {
            let mut m = vec![0u64; nw];
            for &l in ls {
                for &p in self.by_leaf.get(l as usize).map_or(&[][..], |v| &v[..]) {
                    m[p / 64] |= 1u64 << (p % 64);
                }
            }
            m
        };
        let total: f64 = leaves.keys().map(|w| weight(w)).sum();
        // No run can reach the least weight: skip the sketch passes (each may read sliced rows from disk).
        if total < MIN_SPAN_WEIGHT {
            return Vec::new();
        }
        // Per word pair: partitions passing its sketch, in a topic holding both words (None: a word is unknown).
        let mut pair_mask: Vec<Option<Vec<u64>>> = Vec::with_capacity(t.len().saturating_sub(1));
        for w in t.windows(2) {
            let (Some(a), Some(b)) = (&leaves[w[0].as_str()], &leaves[w[1].as_str()]) else {
                pair_mask.push(None);
                continue;
            };
            let both: Vec<u32> = a.iter().copied().filter(|l| b.binary_search(l).is_ok()).collect();
            if both.is_empty() {
                pair_mask.push(None);
                continue;
            }
            let mut m = mask_of(&both);
            let mut pass = vec![0u64; nw];
            let parts = passes
                .entry(bigram(&w[0], &w[1]))
                .or_insert_with_key(|g| self.sketch_pass_items(std::slice::from_ref(g), None));
            for &p in parts.iter() {
                pass[p / 64] |= 1u64 << (p % 64);
            }
            m.iter_mut().zip(&pass).for_each(|(x, y)| *x &= *y);
            pair_mask.push(Some(m));
        }
        let count = |m: &[u64]| m.iter().map(|x| x.count_ones() as usize).sum::<usize>();
        let list = |m: &[u64]| -> Vec<usize> {
            let mut v = Vec::new();
            for (i, &w) in m.iter().enumerate() {
                let mut x = w;
                while x != 0 {
                    v.push(i * 64 + x.trailing_zeros() as usize);
                    x &= x - 1;
                }
            }
            v
        };
        let mut seen: std::collections::HashSet<&[String]> = std::collections::HashSet::new();
        let mut out: Vec<Span> = Vec::new();
        let mut push = |start: usize, end: usize, m: &[u64], out: &mut Vec<Span>| {
            let n = count(m);
            if n == 0 || n > max_parts || !seen.insert(&t[start..end]) {
                return;
            }
            let mut ws: Vec<&str> = t[start..end].iter().map(|x| x.as_str()).collect();
            ws.sort_unstable();
            ws.dedup();
            let w: f64 = ws.iter().map(|x| weight(x)).sum();
            if w >= MIN_SPAN_WEIGHT && w / total >= min_share {
                out.push(Span {
                    start,
                    end,
                    parts: list(m),
                    weight: w,
                    share: (w / total).min(1.0),
                });
            }
        };
        // Every run of consecutive pairs starting at pair i, extended while some partition still holds it all.
        for (i, first) in pair_mask.iter().enumerate() {
            let Some(first) = first else { continue };
            let mut cur = first.clone();
            for (j, next) in pair_mask.iter().enumerate().skip(i) {
                if j > i {
                    match next {
                        Some(m) => cur.iter_mut().zip(m).for_each(|(x, y)| *x &= *y),
                        None => break,
                    }
                }
                if count(&cur) == 0 {
                    break;
                }
                push(i, j + 2, &cur, &mut out);
            }
        }
        for i in 0..t.len() {
            if let Some(ls) = &leaves[t[i].as_str()] {
                let m = mask_of(ls);
                push(i, i + 1, &m, &mut out);
            }
        }
        out.sort_by(|a, b| {
            b.weight
                .total_cmp(&a.weight)
                .then((b.end - b.start).cmp(&(a.end - a.start)))
                .then(a.parts.len().cmp(&b.parts.len()))
                .then(a.start.cmp(&b.start))
        });
        out.truncate(max_spans);
        out
    }

    /// RAM used by all sketches, bytes.
    pub fn sketch_bytes(&self) -> usize {
        let sliced = self
            .sliced
            .as_ref()
            .filter(|s| s.in_ram())
            .map_or(0, |s| s.bytes() as usize);
        self.partitions
            .iter()
            .map(|p| p.sketch.as_ref().map_or(0, |s| s.bytes()))
            .sum::<usize>()
            + sliced
    }

    /// True when the hybrid router's sketch path can run: every partition's sketch is in RAM, or a sliced sketch
    /// (RAM or disk) covers them all (NXDB-5c).
    pub fn sketches_ready(&self) -> bool {
        self.sliced.is_some() || self.partitions.iter().all(|p| p.sketch.is_some())
    }

    /// Sets (or clears) the sliced sketch (NXDB-5c; store.rs opens it).
    pub fn set_sliced(&mut self, s: Option<crate::sliced::SlicedSketch>) {
        self.sliced = s;
    }

    /// The sliced sketch, when one is set.
    pub fn sliced(&self) -> Option<&crate::sliced::SlicedSketch> {
        self.sliced.as_ref()
    }

    /// Drops every sketch from RAM (used when they would exceed a RAM cap).
    pub fn drop_sketches(&mut self) {
        for p in &mut self.partitions {
            p.sketch = None;
        }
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
    /// NXDB-27b experiment: read topics in order of the tempered posterior until their probability adds up to `p`
    /// (at most `max_k` topics). Adaptive: confident queries read few topics, unsure ones read more.
    TopP {
        p: f64,
        beta: f64,
        max_k: usize,
    },
}

/// Selected partitions with a probability weight each (used for ordering).
pub fn select(index: &Index, cfg: &RouterCfg, q: &str) -> Vec<(usize, f64)> {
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
        RouterCfg::TopP { p, beta, max_k } => {
            let post = tempered(&index.leaf_log_scores(q), *beta);
            let mut v: Vec<(usize, f64)> = post.into_iter().enumerate().collect();
            v.sort_by(|a, b| b.1.total_cmp(&a.1));
            let mut cum = 0.0;
            let mut out = Vec::new();
            for (l, pr) in v.into_iter().take(*max_k) {
                out.push((l, pr));
                cum += pr;
                if cum >= *p {
                    break;
                }
            }
            leaves_to_parts(out)
        }
        RouterCfg::Hybrid { max_sketch, k } => select_hybrid(index, q, *max_sketch, *k).0,
    }
}

/// The hybrid router: the partitions whose sketch holds every word pair of `q` when there are 1..=max_sketch of
/// them (second value true: the sketch path), else the flat top-k topics. One sketch pass per call (a sliced sketch
/// on disk reads rows per pass, so callers that need the path use this instead of a second pass).
pub fn select_hybrid(index: &Index, q: &str, max_sketch: usize, k: usize) -> (Vec<(usize, f64)>, bool) {
    let post = index.leaf_posterior(q);
    let topics = |post: &[f64]| -> Vec<(usize, f64)> {
        let mut v: Vec<(usize, f64)> = post.iter().copied().enumerate().collect();
        v.sort_by(|a, b| b.1.total_cmp(&a.1));
        v.truncate(k);
        v.into_iter()
            .flat_map(|(l, p)| index.by_leaf[l].iter().map(move |&x| (x, p)))
            .collect()
    };
    // Without sketches (per-partition in RAM or sliced) the sketch path cannot rule partitions out: topics only.
    if !index.sketches_ready() {
        return (topics(&post), false);
    }
    let pass = index.sketch_pass(q, None);
    if !pass.is_empty() && pass.len() <= max_sketch {
        (
            pass.into_iter().map(|p| (p, post[index.partitions[p].leaf])).collect(),
            true,
        )
    } else {
        (topics(&post), false)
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
    bench_index(&index, dir, sketch_bits, t0.elapsed().as_secs_f64())
}

/// Same as `bench` with an index built elsewhere (for example opened from a store's partition files, NXDB-5b), so
/// the two can be compared line by line. `build_s` is reported as given.
pub fn bench_index(index: &Index, dir: &Path, sketch_bits: u32, build_s: f64) -> Result<BenchReport, String> {
    let (kc, s1) = load_queries(index, &dir.join("queries-known-cal.jsonl"))?;
    let (ke, s2) = load_queries(index, &dir.join("queries-known-eval.jsonl"))?;
    let (tc, s3) = load_queries(index, &dir.join("queries-topical-cal.jsonl"))?;
    let (te, s4) = load_queries(index, &dir.join("queries-topical-eval.jsonl"))?;
    let known_gate = calibrate_gate(index, &kc, 2, 0.95);
    let topical_gate = calibrate_gate(index, &tc, 2, 0.95);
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
    let known = known_cfgs.iter().map(|c| run_router(index, c, &ke)).collect();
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
    let known_short = short_cfgs.iter().map(|c| run_router(index, c, &short)).collect();
    topical_cfgs.push(hybrid);
    let topical = topical_cfgs.iter().map(|c| run_router(index, c, &te)).collect();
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

/// Mean negative log-likelihood of the target leaf under the posterior tempered by `beta`.
pub fn nll(rows: &[(Vec<f64>, usize)], beta: f64) -> f64 {
    let n = rows.len().max(1) as f64;
    rows.iter()
        .map(|(ls, y)| {
            let m = ls.iter().map(|x| x * beta).fold(f64::NEG_INFINITY, f64::max);
            let lse = m + ls.iter().map(|x| (x * beta - m).exp()).sum::<f64>().ln();
            lse - ls[*y] * beta
        })
        .sum::<f64>()
        / n
}

/// Expected calibration error of the top-1 topic (equal-width bins over confidence).
pub fn ece(rows: &[(Vec<f64>, usize)], beta: f64, bins: usize) -> f64 {
    let mut acc = vec![(0.0f64, 0.0f64, 0usize); bins];
    for (ls, y) in rows {
        let post = tempered(ls, beta);
        let (top, conf) = post
            .iter()
            .copied()
            .enumerate()
            .max_by(|a, b| a.1.total_cmp(&b.1))
            .unwrap_or((0, 0.0));
        let b = ((conf * bins as f64) as usize).min(bins - 1);
        acc[b].0 += conf;
        acc[b].1 += f64::from(u8::from(top == *y));
        acc[b].2 += 1;
    }
    let n = rows.len().max(1) as f64;
    acc.iter().filter(|a| a.2 > 0).map(|a| (a.0 - a.1).abs() / n).sum()
}

/// Fits the inverse temperature that minimises `nll` (convex in `beta`): golden-section search on ln(beta) over
/// [ln 1e-4, ln 10], 100 steps.
pub fn fit_beta(rows: &[(Vec<f64>, usize)]) -> f64 {
    let (mut a, mut b) = ((1e-4f64).ln(), (10.0f64).ln());
    let g = (5f64.sqrt() - 1.0) / 2.0;
    let f = |x: f64| nll(rows, x.exp());
    let (mut c, mut d) = (b - g * (b - a), a + g * (b - a));
    let (mut fc, mut fd) = (f(c), f(d));
    for _ in 0..100 {
        if fc < fd {
            b = d;
            d = c;
            fd = fc;
            c = b - g * (b - a);
            fc = f(c);
        } else {
            a = c;
            c = d;
            fc = fd;
            d = a + g * (b - a);
            fd = f(d);
        }
    }
    ((a + b) / 2.0).exp()
}

/// One query set in the calibration benchmark.
#[derive(Debug, Clone, Serialize)]
pub struct CalibSet {
    pub queries: usize,
    /// Inverse temperature fitted on the calibration queries.
    pub beta: f64,
    /// Target-topic NLL and top-1 ECE on the evaluation queries, raw (beta = 1) and tempered.
    pub nll_raw: f64,
    pub nll_fit: f64,
    pub ece_raw: f64,
    pub ece_fit: f64,
    pub flat: Vec<RouterResult>,
    pub top_p_raw: Vec<RouterResult>,
    pub top_p_fit: Vec<RouterResult>,
    /// For each tempered top-p point: flat top-k recall interpolated at the same mean partitions read.
    pub equal_reads: Vec<EqualReads>,
    /// The same comparison for a grid of other inverse temperatures (is the NLL-fitted one simply the wrong one?).
    pub beta_sweep: Vec<SweepPoint>,
}

/// One (beta, p) point of the sweep against flat top-k at equal reads.
#[derive(Debug, Clone, Serialize)]
pub struct SweepPoint {
    pub beta: f64,
    pub p: f64,
    pub mean_partitions: f64,
    pub recall_top_p: f64,
    pub recall_flat_interp: Option<f64>,
}

/// A top-p point against the flat top-k frontier at the same mean reads.
#[derive(Debug, Clone, Serialize)]
pub struct EqualReads {
    pub p: f64,
    pub mean_partitions: f64,
    pub recall_top_p: f64,
    pub recall_flat_interp: Option<f64>,
}

/// Flat top-k recall at `m` mean partitions, linear between the two surrounding k points (None outside the range).
fn flat_recall_at(flat: &[RouterResult], m: f64) -> Option<f64> {
    let mut pts: Vec<(f64, f64)> = flat.iter().map(|r| (r.mean_partitions, r.recall)).collect();
    pts.sort_by(|a, b| a.0.total_cmp(&b.0));
    pts.windows(2).find(|w| w[0].0 <= m && m <= w[1].0).map(|w| {
        let t = if w[1].0 > w[0].0 {
            (m - w[0].0) / (w[1].0 - w[0].0)
        } else {
            0.0
        };
        w[0].1 + t * (w[1].1 - w[0].1)
    })
}

/// Runs the NXDB-27b router experiment on one calibration / evaluation pair.
fn calib_set(index: &Index, cal: &[Query], eval: &[Query]) -> CalibSet {
    let rows = |qs: &[Query]| -> Vec<(Vec<f64>, usize)> {
        qs.iter()
            .map(|q| (index.leaf_log_scores(&q.text), q.target_leaf))
            .collect()
    };
    let (rc, re) = (rows(cal), rows(eval));
    let beta = fit_beta(&rc);
    let ks = [1, 2, 3, 4, 5, 7, 10, 15, 20, 25, 30, 40, 50];
    let ps = [0.5, 0.7, 0.8, 0.9, 0.95, 0.98, 0.99, 0.995, 0.999];
    let max_k = index.leaves.len();
    let flat: Vec<RouterResult> = ks
        .iter()
        .map(|&k| run_router(index, &RouterCfg::FlatTopK { k }, eval))
        .collect();
    let run_p = |b: f64| -> Vec<RouterResult> {
        ps.iter()
            .map(|&p| run_router(index, &RouterCfg::TopP { p, beta: b, max_k }, eval))
            .collect()
    };
    let (top_p_raw, top_p_fit) = (run_p(1.0), run_p(beta));
    let equal_reads = top_p_fit
        .iter()
        .zip(ps)
        .map(|(r, p)| EqualReads {
            p,
            mean_partitions: r.mean_partitions,
            recall_top_p: r.recall,
            recall_flat_interp: flat_recall_at(&flat, r.mean_partitions),
        })
        .collect();
    let mut beta_sweep = Vec::new();
    for b in [0.02, 0.05, 0.1, 0.2, 0.4, 1.0] {
        for p in [0.9, 0.95, 0.99] {
            let r = run_router(index, &RouterCfg::TopP { p, beta: b, max_k }, eval);
            beta_sweep.push(SweepPoint {
                beta: b,
                p,
                mean_partitions: r.mean_partitions,
                recall_top_p: r.recall,
                recall_flat_interp: flat_recall_at(&flat, r.mean_partitions),
            });
        }
    }
    CalibSet {
        beta_sweep,
        queries: eval.len(),
        beta,
        nll_raw: nll(&re, 1.0),
        nll_fit: nll(&re, beta),
        ece_raw: ece(&re, 1.0, 10),
        ece_fit: ece(&re, beta, 10),
        flat,
        top_p_raw,
        top_p_fit,
        equal_reads,
    }
}

/// NXDB-27b report: does a temperature fitted on held-out queries make an adaptive top-p topic router beat flat
/// top-k at equal reads?
#[derive(Debug, Clone, Serialize)]
pub struct CalibReport {
    pub partitions: usize,
    pub topics: usize,
    pub topical: CalibSet,
    /// Known-item queries routed by topics only (what the hybrid does when the sketch path gives up).
    pub known_topics_only: CalibSet,
}

/// Runs the calibration experiment on the query files in `dir` (from prepare_dbpedia.py).
pub fn calib_bench(index: &Index, dir: &Path) -> Result<CalibReport, String> {
    let (kc, _) = load_queries(index, &dir.join("queries-known-cal.jsonl"))?;
    let (ke, _) = load_queries(index, &dir.join("queries-known-eval.jsonl"))?;
    let (tc, _) = load_queries(index, &dir.join("queries-topical-cal.jsonl"))?;
    let (te, _) = load_queries(index, &dir.join("queries-topical-eval.jsonl"))?;
    Ok(CalibReport {
        partitions: index.partitions.len(),
        topics: index.leaves.len(),
        topical: calib_set(index, &tc, &te),
        known_topics_only: calib_set(index, &kc, &ke),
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
    fn spans_find_the_rare_run_of_a_plain_question() {
        let d = std::env::temp_dir().join(format!("nxdb-router-spans-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        tiny(&d);
        let ix = Index::build(&d.join("corpus.jsonl")).unwrap();
        // "mountain river valley" is a phrase of one document; the question around it is not.
        let q = "Tell me about the mountain river valley please";
        assert!(
            ix.sketch_pass(q, None)
                .iter()
                .all(|p| !ix.partitions[*p].name.starts_with("B/Z/z1"))
                || ix.sketch_pass(q, None).is_empty()
        );
        let sp = ix.spans(q, 64, 8, 0.0);
        assert!(!sp.is_empty());
        let t = tokens(q);
        let best = &sp[0];
        // The rarest, then longest run: the three content words ("the mountain" is in no document).
        assert_eq!(t[best.start..best.end].join(" "), "mountain river valley", "{sp:?}");
        assert!(
            best.parts.iter().all(|p| ix.partitions[*p].name.starts_with("B/Z/z1")),
            "{sp:?}"
        );
        assert!((best.share - 1.0).abs() < 1e-9 && best.weight > 0.0);
        // Order: weight never rises down the list.
        assert!(sp.windows(2).all(|w| w[0].weight >= w[1].weight));
        // Runs made of question words only, or crossing an unknown word, are never returned.
        assert!(ix.spans("tell me about it please", 64, 8, 0.0).is_empty());
        let sp2 = ix.spans("mountain zzunknown river", 64, 8, 0.0);
        assert!(sp2.iter().all(|s| s.end - s.start == 1), "{sp2:?}");
        // A run naming a small part of a long question has a small share; the partition cap drops wide runs.
        let long = "mountain river valley banana yellow tropical carrot root vegetable desert sand dune";
        assert!(ix.spans(long, 64, 32, 0.0).iter().all(|s| s.share < 0.7));
        assert!(ix.spans(long, 64, 32, 0.7).is_empty());
        assert!(ix.spans(q, 0, 8, 0.0).is_empty());
        let _ = std::fs::remove_dir_all(&d);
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

    /// The v1 model (hash maps per class, as `from_counts` built it before NXDB-36), kept as the reference: log
    /// joint per class for classes that are sets of leaves.
    fn v1_scores(tc: &TopicCounts, classes: &[Vec<usize>], q: &str) -> Vec<f64> {
        v1_scores_v(tc, classes, q, None)
    }

    /// The v1 model with an explicit vocabulary size (NXDB-38h: edits keep the router's), or the live words.
    fn v1_scores_v(tc: &TopicCounts, classes: &[Vec<usize>], q: &str, vocab_size: Option<f64>) -> Vec<f64> {
        let mut word_total = vec![0u64; tc.vocab.len()];
        for lc in &tc.leaf_counts {
            for (t, c) in lc {
                word_total[*t as usize] += *c as u64;
            }
        }
        let live = vocab_size.unwrap_or_else(|| word_total.iter().filter(|c| **c > 0).count() as f64);
        let vocab: HashMap<&str, u32> = tc
            .vocab
            .iter()
            .enumerate()
            .map(|(i, w)| (w.as_str(), i as u32))
            .collect();
        let ids: Vec<u32> = tokens(q)
            .iter()
            .take(MAX_QUERY_TOKENS)
            .filter_map(|t| vocab.get(t.as_str()).copied())
            .filter(|id| word_total[*id as usize] > 0)
            .collect();
        let total_docs: u64 = tc.leaf_docs.iter().sum::<u64>().max(1);
        classes
            .iter()
            .map(|members| {
                let mut counts: HashMap<u32, u32> = HashMap::new();
                let mut docs = 0u64;
                for &l in members {
                    docs += tc.leaf_docs[l];
                    for (t, c) in &tc.leaf_counts[l] {
                        *counts.entry(*t).or_insert(0) += *c;
                    }
                }
                let total: f64 = counts.values().map(|c| *c as f64).sum();
                let denom = (total + ALPHA * live).ln();
                (docs.max(1) as f64 / total_docs as f64).ln()
                    + ids
                        .iter()
                        .map(|t| ((*counts.get(t).unwrap_or(&0) as f64) + ALPHA).ln() - denom)
                        .sum::<f64>()
            })
            .collect()
    }

    fn bits(v: &[f64]) -> Vec<u64> {
        v.iter().map(|x| x.to_bits()).collect()
    }

    #[test]
    fn a_topic_gap_adds_up_to_the_score_difference() {
        // NXDB-40: prior gap + every word's push must equal the difference of the model's own scores, for every
        // pair of leaves, with repeated and unknown words; the words are listed strongest first.
        let d = std::env::temp_dir().join(format!("nxdb-router-gap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        tiny(&d);
        let tc = scan_corpus(&d.join("corpus.jsonl"), |_, _, _| {}).unwrap();
        let ix = Index::from_counts(tc.clone(), Vec::new()).unwrap();
        let n = ix.leaves.len();
        assert!(n >= 2);
        for q in [
            "apple orchard",
            "river river sea unknownword delta",
            "",
            "zzz",
            "mountain apple banana water heat",
        ] {
            let ls = ix.leaf_log_scores(q);
            for a in 0..n {
                for b in 0..n {
                    let g = ix.topic_gap(q, a, b).unwrap();
                    let want = ls[a] - ls[b];
                    assert!(
                        (g.gap - want).abs() <= 1e-9 * want.abs().max(1.0),
                        "{q} {a} {b}: {} vs {want}",
                        g.gap
                    );
                    assert!(g.top_words.len() <= MAX_GAP_WORDS);
                    assert!(g.top_words.windows(2).all(|w| w[0].push.abs() >= w[1].push.abs()));
                    assert!(g.top_words.iter().all(|w| w.word != "unknownword" && w.word != "zzz"));
                    if a == b {
                        assert_eq!((g.gap, g.prior_gap), (0.0, 0.0));
                    }
                }
            }
        }
        assert!(ix.topic_gap("apple", 0, n).is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn scores_match_the_v1_model() {
        // NXDB-36: the word-major index must give bit-identical scores to the v1 hash-map models, also after
        // teach / forget (apply_doc) and after a round trip through the router file bytes.
        let d = std::env::temp_dir().join(format!("nxdb-router-v1ref-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        tiny(&d);
        let tc = scan_corpus(&d.join("corpus.jsonl"), |_, _, _| {}).unwrap();
        let flat: Vec<Vec<usize>> = (0..tc.leaves.len()).map(|l| vec![l]).collect();
        let mut groups: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        for (i, l) in tc.leaves.iter().enumerate() {
            groups.entry(l.split('/').next().unwrap()).or_default().push(i);
        }
        let l1: Vec<Vec<usize>> = groups.into_values().collect();
        let queries = [
            "apple orchard",
            "river river sea unknownword delta",
            "",
            "zzz",
            "mountain apple banana water heat",
        ];
        let ix = Index::from_counts(tc.clone(), Vec::new()).unwrap();
        let t = table_of(&tc).unwrap();
        let t2 = WordTable::load(&t.index_bytes(), t.data_bytes().to_vec(), tc.leaves.len()).unwrap();
        let ix2 = Index::from_table(tc.leaves.clone(), tc.leaf_docs.clone(), t2, Vec::new()).unwrap();
        for q in queries {
            let want = bits(&v1_scores(&tc, &flat, q));
            assert_eq!(bits(&ix.leaf_log_scores(q)), want, "{q}");
            assert_eq!(bits(&ix2.leaf_log_scores(q)), want, "{q}");
            assert_eq!(
                bits(&ix.l1.log_scores(&ix.query_words(q), ix.vocab_size as f64)),
                bits(&v1_scores(&tc, &l1, q)),
                "{q}"
            );
        }
        // Teach a document with a new word, then forget it: scores match the v1 model of the edited counts with the
        // router's vocabulary size (NXDB-38h: edits do not change it), then the original scores exactly.
        let doc = tokens("apple orchard newword newword");
        let leaf = ix.leaf_index("A/X/x2").unwrap();
        let mut ed = Index::from_counts(tc.clone(), Vec::new()).unwrap();
        ed.apply_doc(leaf, &doc, 1).unwrap();
        let mut corpus = std::fs::read_to_string(d.join("corpus.jsonl")).unwrap();
        corpus.push_str(
            &serde_json::json!({"l1": "A", "l2": "X", "l3": "x2", "shard": "A/X/x2/s009", "text": "apple orchard newword newword"})
                .to_string(),
        );
        corpus.push('\n');
        std::fs::write(d.join("taught.jsonl"), corpus).unwrap();
        let tc2 = scan_corpus(&d.join("taught.jsonl"), |_, _, _| {}).unwrap();
        let base_vocab = Some(ix.vocab_size as f64);
        for q in queries.iter().chain(&["newword apple"]) {
            assert_eq!(
                bits(&ed.leaf_log_scores(q)),
                bits(&v1_scores_v(&tc2, &flat, q, base_vocab)),
                "{q}"
            );
        }
        let merged = ed.merged_table().unwrap();
        assert_eq!(merged.words, t.words + 1);
        // Compaction (a router written from the merged table) gives exactly the v1 model of the edited counts,
        // vocabulary included.
        let cx = Index::from_table(tc2.leaves.clone(), tc2.leaf_docs.clone(), merged, Vec::new()).unwrap();
        for q in queries.iter().chain(&["newword apple"]) {
            assert_eq!(bits(&cx.leaf_log_scores(q)), bits(&v1_scores(&tc2, &flat, q)), "{q}");
        }
        ed.apply_doc(leaf, &doc, -1).unwrap();
        for q in queries.iter().chain(&["newword apple"]) {
            assert_eq!(bits(&ed.leaf_log_scores(q)), bits(&ix.leaf_log_scores(q)), "{q}");
        }
        // Forgetting what is not there is refused and changes nothing.
        assert!(ed.apply_doc(leaf, &tokens("never seen words"), -1).is_err());
        assert_eq!(bits(&ed.leaf_log_scores("apple")), bits(&ix.leaf_log_scores("apple")));
        assert_eq!(ed.merged_table().unwrap().data_bytes(), t.data_bytes());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn edit_word_tables_are_added_per_lookup_and_bad_ones_refused() {
        // NXDB-38h: committed edit tables are added to a word's postings when it is looked up; class totals move at
        // install; a change below zero is clamped and counted, and compaction (merged_table) refuses it.
        use crate::edit_table::{EditTable, WordCounts};
        let d = std::env::temp_dir().join(format!("nxdb-router-ewt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        tiny(&d);
        let tc = scan_corpus(&d.join("corpus.jsonl"), |_, _, _| {}).unwrap();
        let fresh = || Index::from_counts(tc.clone(), Vec::new()).unwrap();
        let ix = fresh();
        let leaf = ix.leaf_index("A/X/x2").unwrap();
        let apple = ix.postings("apple").unwrap();
        let c = apple.iter().find(|x| x.0 == leaf as u32).map_or(0, |x| x.1) as i64;
        let table = |pairs: &[(&str, i64)]| {
            let mut w = WordCounts::new();
            for (word, v) in pairs {
                w.entry("A/X/x2".to_string()).or_default().insert(word.to_string(), *v);
            }
            EditTable::decode(EditTable::encode(&w).unwrap()).unwrap()
        };
        // Two tables (a checkpoint and a record): changes sum per leaf, new words appear, totals move.
        let mut ed = fresh();
        let before_total = ed.leaf_total[leaf];
        ed.set_edit_words(vec![table(&[("apple", 2), ("newword", 3)]), table(&[("newword", -1)])])
            .unwrap();
        let mut want = apple.clone();
        assert!(add_changes(&mut want, &[(leaf as u32, 2)]));
        assert_eq!(ed.postings("apple").unwrap(), want);
        assert_eq!(ed.postings("newword").unwrap(), vec![(leaf as u32, 2)]);
        assert_eq!(ed.leaf_total[leaf], before_total + 4);
        assert_eq!(ed.edit_word_stats(), (2, 3, 0));
        // The vocabulary size stays the router's.
        assert_eq!(ed.vocab_size, ix.vocab_size);
        // Compaction includes the edits.
        let m = ed.merged_table().unwrap();
        assert_eq!(m.get("newword"), Some(vec![(leaf as u32, 2)]));
        assert_eq!(m.get("apple"), Some(want));
        // A word count below zero (the class total stays >= 0): clamped, counted, and compaction refuses.
        let mut bad = fresh();
        bad.set_edit_words(vec![table(&[("apple", -(c + 1)), ("filler", c + 1)])])
            .unwrap();
        assert!(bad
            .postings("apple")
            .is_none_or(|p| p.iter().all(|x| x.0 != leaf as u32)));
        assert_eq!(bad.edit_word_stats().2, 1);
        assert!(bad.merged_table().is_err());
        // A class total below zero is refused at install and changes nothing.
        let mut neg = fresh();
        let t = neg.leaf_total[leaf] as i64;
        assert!(neg.set_edit_words(vec![table(&[("apple", -(t + 1))])]).is_err());
        assert_eq!(neg.leaf_total[leaf] as i64, t);
        assert!(neg.edits.is_none());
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
    fn temperature_fit_and_top_p() {
        // Synthetic scores: the true class gets +3, then the scores are blown up 10x (an over-confident model).
        // The fitted inverse temperature must cool it (well below 1) and cut both NLL and ECE.
        let mut s = 7u64;
        let mut rnd = || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            (s % 1000) as f64 / 1000.0
        };
        let rows: Vec<(Vec<f64>, usize)> = (0..400)
            .map(|i| {
                let y = i % 5;
                let ls: Vec<f64> = (0..5)
                    .map(|c| 10.0 * (rnd() * 4.0 + if c == y { 3.0 } else { 0.0 }))
                    .collect();
                (ls, y)
            })
            .collect();
        let b = fit_beta(&rows);
        assert!((0.03..0.6).contains(&b), "{b}");
        assert!(nll(&rows, b) < nll(&rows, 1.0));
        assert!(ece(&rows, b, 10) < ece(&rows, 1.0, 10));
        assert_eq!(tempered(&[0.0, 0.0], 1.0), vec![0.5, 0.5]);

        // Top-p stops once the mass reaches p and never reads more than max_k topics.
        let d = std::env::temp_dir().join(format!("nxdb-router-topp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        tiny(&d);
        let ix = Index::build(&d.join("corpus.jsonl")).unwrap();
        let topics = |cfg: RouterCfg| -> std::collections::BTreeSet<usize> {
            select(&ix, &cfg, "apple orchard")
                .iter()
                .map(|x| ix.partitions[x.0].leaf)
                .collect()
        };
        let one = topics(RouterCfg::TopP {
            p: 0.01,
            beta: 1.0,
            max_k: 5,
        });
        assert_eq!(one.len(), 1);
        assert_eq!(ix.leaves[*one.iter().next().unwrap()], "A/X/x1");
        assert_eq!(
            topics(RouterCfg::TopP {
                p: 1.1,
                beta: 1.0,
                max_k: 5
            })
            .len(),
            5
        );
        assert_eq!(
            topics(RouterCfg::TopP {
                p: 1.1,
                beta: 1.0,
                max_k: 2
            })
            .len(),
            2
        );
        // A lower beta spreads the mass, so the same p needs at least as many topics.
        let sharp = topics(RouterCfg::TopP {
            p: 0.9,
            beta: 1.0,
            max_k: 5,
        })
        .len();
        let flat = topics(RouterCfg::TopP {
            p: 0.9,
            beta: 0.01,
            max_k: 5,
        })
        .len();
        assert!(flat >= sharp && flat > 1, "{sharp} {flat}");
        std::fs::remove_dir_all(&d).unwrap();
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

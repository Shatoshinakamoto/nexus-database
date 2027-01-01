// =============================================================================
// File: crates/nxdb/src/store.rs
// Purpose: A routed document store on partition files (plan row NXDB-5b): the NXDB-5 router in the live read path.
//          `build` turns a corpus JSONL file into one partition file per shard plus a router file; `Store::open`
//          loads the router state FROM THOSE FILES (every byte chunk-verified); `query` routes a question with the
//          hybrid router (word-pair sketch, else top-k topics), reads the chosen partitions in probability / read
//          cost order, and returns exact matches with what was read and how long it took.
//
//          Layout of a store folder (new folder only):
//            router.nxdbp        v2 (NXDB-36, written by build and compact): segments (meta) `router/leaves`
//                                (JSON: format, topic names, documents per topic), `router/word-index` and
//                                `router/words` (words.rs: word-major counts, read without parsing),
//                                `router/parts` (JSON: per partition file, shard, topic, document bytes, sketch
//                                bytes, Merkle root: a store opens without opening its partitions, and a
//                                partition whose root is not the listed one is never served);
//                                v1 (older stores, still opened): segment `router/topics`, TopicCounts::encode bytes;
//                                attrs: store_format=nxdb-store-v1, router_format=nxdb-router-v2 (absent in v1),
//                                sketch_bits, partitions, edits_generation (after a compaction)
//            parts/p000000.nxdbp segments `docs/jsonl` (table): one `{"id", "text"}` per line;
//                                `router/sketch` (meta): Bloom::to_bytes, scheme nxdb-wordpair-bloom-v1;
//                                attrs: shard, leaf
//
// Inputs:  corpus JSONL (operator file, untrusted content: router.rs caps), store folders (untrusted files: the
//          partition reader verifies every chunk; sketches and topic counts are decoded with caps), query text.
// Outputs: new store folders; query reports (JSON-serialisable).
// Security controls:
//   - Every byte the router uses comes through PartitionReader (manifest caps, Merkle root, per-chunk SHA-256), so a
//     swapped or corrupted sketch is detected, not trusted (NIST SI-7, CWE-345). Signatures (sign.rs) can be checked
//     on the same files before opening.
//   - Decoders for sketches and topic counts check lengths before allocating (CWE-20, CWE-400); segment reads are
//     capped (MAX_TOPICS_BYTES, MAX_SKETCH_BYTES, MAX_DOCS_BYTES); partition count capped (MAX_PARTITIONS).
//   - Partition files are found by an allow-listed name pattern (`p` + 6 digits + `.nxdbp`), never by a name taken
//     from file contents, so a store cannot point the reader outside its folder (CWE-22).
//   - Sketch RAM cap: over the cap, sketches are dropped and the router uses topics only (recall kept, reads grow);
//     the report says so (CWE-400, fail-safe). NXDB-5c: when a sliced sketch file (sliced.rs) exists and matches
//     the store state, the sketch path keeps working from it (rows in RAM if they fit the cap, else read per query,
//     every chunk verified); a stale or invalid sliced file is not used and the report says why.
//   - build writes only into a folder it creates (create_dir fails if it exists), every file through the partition
//     writer's temp + no-clobber publish (CWE-367).
//   - NXDB-18: an optional shared cache (cache.rs) keeps verified, parsed partitions under a byte cap; concurrent
//     queries for the same partition read it once; once full, partitions the admission rule declines are streamed
//     uncached. Only data that passed the chunk checks enters it.
//   - NXDB-35: teach / forget one document (store_edit.rs) replace one partition copy-on-write and record the
//     net change in `edits.nxdbp`; `open` applies it, checks every edited partition's root against it, and finishes
//     an edit a crash interrupted (or refuses the store). See store_edit.rs for the edit controls.
//   - NXDB-36: the v2 router lists every partition with the Merkle root it must have; every partition read checks
//     the file's root against it, so a whole file swapped for another valid partition is refused, not served
//     (NIST SI-7, CWE-345). A partition file in `parts/` that neither the router nor the edits list makes open
//     fail (no planted partitions). The word table is fully validated (words.rs) and topic totals saturate
//     (CWE-20, CWE-190, CWE-400).
//   - NXDB-38j: a full open takes an edited partition's sketch from the place its committed edit recorded, only
//     when the bytes' SHA-256 equals the recorded one (`read_sketch_refs`: length capped before allocating,
//     positional bounded reads); otherwise the file is opened, its root compared with the committed one and the
//     sketch read through its chunk hashes. Its root is checked when a query reads it (NIST SI-7, CWE-345, CWE-400).
// Dependencies: partition.rs, router.rs, storage.rs, cache.rs; serde_json and sha2 (pinned). No new dependency.
// =============================================================================

#[path = "store_edit.rs"]
pub(crate) mod edit;
#[path = "store_import.rs"]
mod import;
#[path = "store_journal.rs"]
mod journal;
// NXDB-52: read-only stats and document pages (runtime op route, MCP).
#[path = "store_list.rs"]
mod list;
/// NXDB-38e: name of the edits journal file in a store folder.
pub use journal::{JOURNAL_FILE, RESEARCH_JOURNAL_FILE};
pub use list::{Passage, Passages, StoreStats, MAX_OFFSET as MAX_PASSAGES_OFFSET, MAX_PAGE as MAX_PASSAGES_PAGE};
#[path = "store_research.rs"]
mod research;
// NXDB-56: hot / warm / archive tiers with use-based moves, sealed archives, detach and verified re-attach.
#[path = "store_tiers.rs"]
pub mod tiers;
// Audit 2026-12-19 item 22: opt-in query-time word variants (plural / singular, -ing / -ed).
#[path = "store_variants.rs"]
pub mod variants;
pub(crate) use edit::edits_in_force;
// NXDB-38: research cache and document import.
pub use import::{
    chunk_markdown, citation_name, import_key, import_unchanged, is_text_label, label_for_name, safe_code,
    ExternalConverter, ImportReport, BIN_ENV, DEFAULT_CHUNK_CHARS, DEFAULT_TIMEOUT, DOC_LABELS, IMPORTS_FILE,
    MAX_CHUNK_CHARS, MAX_DOC_CHUNKS, MAX_DOC_INPUT_BYTES, MAX_DOC_MARKDOWN_BYTES, MIN_CHUNK_CHARS, TEXT_LABELS,
};
pub use research::{
    link_secret, normalize_url, research_lookup_dir, url_key, ResearchLookup, ResearchReport, MAX_PAGE_BYTES,
    MAX_TTL_DAYS, MAX_URL_LEN, RESEARCH_FILE,
};
/// Largest document `teach` takes (NXDB-35).
pub const MAX_TEACH_BYTES: usize = edit::MAX_TEXT_BYTES;
pub use edit::MAX_SOURCE_BYTES;
pub use edit::{
    compact, edit_bench, history_at, index_ids, log_fault, parse_moment, read_log, CompactReport, EditBench,
    EditReport, EditStore, HistoryAt, IdsReport, LogEntry, LogReport, EDITS_FILE, IDS_FILE, LOG_FILE,
};

use crate::cache::{self, CacheStats, Lookup, ParsedPart, PartCache};
use crate::partition::{PartitionReader, PartitionWriter, SegmentKind};
use crate::router::{
    self, bigram_bytes, read_cost, scan_corpus, sketch_of, tokens, Index, PartitionInfo, RouterCfg, TopicCounts,
};
use crate::sliced::{SlicedSketch, SlicedUse};
use crate::storage::{self, DeviceClass};
use crate::words::WordTable;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

/// NXDB-57: fetches a partition file that is not on disk yet (a remote snapshot mirror, snapshot.rs). Called by
/// the store's single partition-open point with the file's path and the Merkle root the router expects for it.
///
/// # Security
/// Implementations must publish the file only after it has passed their integrity checks (the snapshot mirror
/// checks length, SHA-256 and root against the signed manifest); the store then checks the root again and every
/// chunk on read, so a fetcher can never make the store serve bytes the router does not list (NIST SI-7, CWE-345).
pub trait PartFetch: Send + Sync {
    /// Makes `path` exist with root `root`, or returns why it cannot.
    fn fetch(&self, path: &Path, root: &str) -> Result<(), String>;
}

/// Store format label (attribute `store_format` of router.nxdbp).
pub const STORE_FORMAT: &str = "nxdb-store-v1";
/// Sketch scheme label (attribute `scheme` of each `router/sketch` segment).
pub const SKETCH_SCHEME: &str = "nxdb-wordpair-bloom-v1";
/// Most partitions in one store.
pub const MAX_PARTITIONS: usize = 1_000_000;
/// Largest `router/topics` (v1) or `router/words` (v2) segment read.
pub const MAX_TOPICS_BYTES: u64 = 1 << 30;
/// Router format label (attribute `router_format` of router.nxdbp; a router without it is v1) (NXDB-36).
pub const ROUTER_FORMAT: &str = "nxdb-router-v2";
/// Largest `router/leaves` segment read.
const MAX_LEAVES_BYTES: u64 = 256 << 20;
/// Largest `router/word-index` segment read.
const MAX_WORD_INDEX_BYTES: u64 = 256 << 20;
/// Largest `router/sketch` segment read.
pub const MAX_SKETCH_BYTES: u64 = 256 << 20;
/// Largest `docs/jsonl` segment read by a query.
pub const MAX_DOCS_BYTES: u64 = 1 << 30;
/// Largest sketch RAM cap accepted (MiB).
pub const MAX_SKETCH_RAM_MB: u64 = 1 << 20;
/// Default sketch RAM cap.
pub const DEFAULT_SKETCH_RAM_MB: u64 = 1024;
/// Chunk size for store partitions (small partitions; 64 KiB keeps verification granular).
const CHUNK: u64 = 64 * 1024;

/// What `build` made.
#[derive(Debug, Clone, Serialize)]
pub struct BuildReport {
    pub partitions: usize,
    pub topics: usize,
    pub documents: u64,
    pub sketch_bits: u32,
    pub bytes_written: u64,
    pub seconds: f64,
}

/// One shard while building: (leaf name, JSONL bytes, word pairs, document ids).
type ShardBuf = (String, Vec<u8>, Vec<Vec<u8>>, Vec<u64>, Vec<u8>);

/// Name of partition file number `i`.
fn part_file(i: usize) -> String {
    format!("p{i:06}.nxdbp")
}

/// True for names `build` writes: `p` + 6 digits + `.nxdbp`.
/// Partition file names of a store, sorted (store order). Only allow-listed names directly inside `parts/`.
pub(crate) fn list_parts(dir: &Path) -> Result<Vec<String>, String> {
    // SECURITY: only allow-listed file names directly inside parts/ (CWE-22); sorted for a stable order.
    let mut names: Vec<String> = std::fs::read_dir(dir.join("parts"))
        .map_err(|_| "cannot read parts folder".to_string())?
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| is_part_file(n))
        .collect();
    if names.len() > MAX_PARTITIONS {
        return Err("too many partitions".into());
    }
    names.sort();
    Ok(names)
}

/// Checks that `dir` holds an nxdb store (router file with the store format attribute).
pub(crate) fn check_store(dir: &Path) -> Result<(), String> {
    let rr = open_router(dir)?;
    if rr.manifest().attrs.get("store_format").map(String::as_str) != Some(STORE_FORMAT) {
        return Err("not an nxdb store".into());
    }
    Ok(())
}

/// What every command says about a folder that is missing or holds no store: the most frequent mistake is a mistyped path,
/// so it is said in words and not as the bare error of the system. The text names no path, because it can reach a client
/// of a server (CWE-209); a command that takes several folders adds which one it was.
pub const NO_STORE: &str = "no nxdb store there: the folder is missing or holds no router.nxdbp";

/// Opens the router file of the store `dir`; [`NO_STORE`] when there is none.
pub(crate) fn open_router(dir: &Path) -> Result<PartitionReader, String> {
    PartitionReader::open(&dir.join("router.nxdbp")).map_err(|e| match e {
        crate::partition::PartitionError::Io(e) if e.kind() == std::io::ErrorKind::NotFound => NO_STORE.into(),
        e => e.to_string(),
    })
}

/// Loads every partition's sketch into `index` (a second pass, used when a preferred sliced sketch cannot be used).
/// Each sketch is chunk-verified as on the first pass.
fn load_sketches(files: &[PathBuf], metas: &[PartMeta], index: &mut Index) -> Result<(), String> {
    for (i, f) in files.iter().enumerate() {
        // A missing file, or one whose root is not the expected one, gets no sketch: it passes every sketch test
        // (recall kept) and is reported unreadable when a query selects it (NXDB-36).
        let Ok(mut r) = PartitionReader::open(f) else {
            continue;
        };
        if r.manifest().root != metas[i].root {
            continue;
        }
        index.partitions[i].sketch = Some(router::Bloom::from_bytes(&read_segment(
            &mut r,
            "router/sketch",
            MAX_SKETCH_BYTES,
        )?)?);
    }
    Ok(())
}

pub(crate) fn is_part_file(name: &str) -> bool {
    name.len() == 13
        && name.starts_with('p')
        && name.ends_with(".nxdbp")
        && name[1..7].bytes().all(|c| c.is_ascii_digit())
}

/// Builds a store folder at `out` (must not exist) from a corpus JSONL file.
///
/// Memory: documents are grouped per shard in RAM before writing (about the corpus size; the corpus is capped at
/// 4 GiB by router.rs). Errors are one line without file contents.
pub fn build(corpus: &Path, out: &Path, sketch_bits: u32) -> Result<BuildReport, String> {
    build_with_codec(corpus, out, sketch_bits, None)
}

/// Router attribute naming the codec of every partition's `docs/jsonl` segment (`zstd:<level>`); absent = raw.
pub const DOCS_CODEC_ATTR: &str = "docs_codec";

/// Parses a [`DOCS_CODEC_ATTR`] / `--compress` value: `zstd` (level 3) or `zstd:<1..=19>`.
///
/// # Errors
/// Anything else (fail closed: a store whose codec this build does not know is not opened).
pub fn parse_docs_codec(v: &str) -> Result<crate::partition::Codec, String> {
    let level = match v.strip_prefix("zstd") {
        Some("") => 3,
        Some(rest) => rest
            .strip_prefix(':')
            .and_then(|l| l.parse::<i32>().ok())
            .filter(|l| (1..=19).contains(l))
            .ok_or("compression must be zstd or zstd:1..19")?,
        None => return Err("compression must be zstd or zstd:1..19".into()),
    };
    Ok(crate::partition::Codec::Zstd(level))
}

fn docs_codec_text(c: crate::partition::Codec) -> String {
    match c {
        crate::partition::Codec::Zstd(l) => format!("zstd:{l}"),
    }
}

/// [`build`] with the documents of every partition stored per-chunk compressed (audit 2026-12-19 item 14). The
/// choice is recorded in the router, so teach / forget / compact keep writing the same way. Answers do not change:
/// chunk hashes and reads are those of the uncompressed text.
///
/// # Errors
/// As [`build`].
pub fn build_with_codec(
    corpus: &Path,
    out: &Path,
    sketch_bits: u32,
    docs_codec: Option<crate::partition::Codec>,
) -> Result<BuildReport, String> {
    let t0 = Instant::now();
    // SECURITY: create_dir (not create_dir_all) fails when `out` exists, so an existing folder is never written
    // into (CWE-367).
    std::fs::create_dir(out).map_err(|_| "cannot create the store folder (it must not exist)".to_string())?;
    let parts_dir = out.join("parts");
    std::fs::create_dir(&parts_dir).map_err(|_| "cannot create parts folder".to_string())?;
    let mut shards: BTreeMap<String, ShardBuf> = BTreeMap::new();
    let mut docs = 0u64;
    let mut next_id = 0u64;
    let mut bad_source = false;
    // The first document whose source carries a secret, and the parameter's name.
    let mut secret: Option<(u64, String)> = None;
    let scanned = scan_corpus(corpus, |d, leaf, toks| {
        let e = shards
            .entry(d.shard.clone())
            .or_insert_with(|| (leaf.to_string(), Vec::new(), Vec::new(), Vec::new(), Vec::new()));
        let id = d.id.unwrap_or(next_id);
        next_id = id.saturating_add(1);
        // NXDB-54: a corpus line may carry its citation source (the same `source` field teach writes); without one
        // the line is byte-for-byte what it was before.
        let line = match &d.source {
            None => serde_json::json!({"id": id, "text": d.text}).to_string(),
            Some(src) => {
                // SECURITY: same rules as teach's source: 1..=4096 bytes, no control characters (CWE-20, CWE-117), and
                // no link that lets its holder in, because a source is stored in clear and shown (CWE-522, CWE-598).
                if src.is_empty() || src.len() > edit::MAX_SOURCE_BYTES || src.chars().any(char::is_control) {
                    bad_source = true;
                } else if secret.is_none() {
                    secret = research::refuse_link_secret("source", src).err().map(|e| (id, e));
                }
                serde_json::json!({"id": id, "text": d.text, "source": src}).to_string()
            }
        };
        // NXDB-38b: the text hash record of this line (duplicate check by hash).
        push_hash(&mut e.4, &d.text, e.1.len() as u64);
        e.1.extend_from_slice(line.as_bytes());
        e.1.push(b'\n');
        for w in toks.windows(2) {
            e.2.push(bigram_bytes(&w[0], &w[1]));
        }
        e.3.push(id);
        docs += 1;
    });
    // Nothing but the two empty folders exists yet. They go again, so that the corrected corpus can be built into the
    // same place (`remove_dir` never removes a folder that holds anything).
    let refuse = |why: String| -> Result<BuildReport, String> {
        let _ = std::fs::remove_dir(&parts_dir);
        let _ = std::fs::remove_dir(out);
        Err(why)
    };
    let counts = match scanned {
        Ok(c) => c,
        Err(e) => return refuse(e),
    };
    if bad_source {
        return refuse("a corpus line has a source that is empty, over 4096 bytes or holds control characters".into());
    }
    if let Some((id, why)) = secret {
        return refuse(format!("document {id} of the corpus: {why}"));
    }
    // A store with fewer topics is refused by every later command, teach included, so it is refused before it exists.
    if counts.leaves.len() < router::MIN_TOPICS {
        return refuse(router::too_few_topics(counts.leaves.len()));
    }
    if shards.len() > MAX_PARTITIONS {
        return refuse("too many partitions".into());
    }
    let mut written = 0u64;
    let n = shards.len();
    let mut ids: Vec<(u64, u32)> = Vec::with_capacity(docs as usize);
    let leaf_ix: HashMap<&str, u32> = counts
        .leaves
        .iter()
        .enumerate()
        .map(|(i, l)| (l.as_str(), i as u32))
        .collect();
    let mut records = Vec::with_capacity(n);
    for (i, (shard, (leaf, jsonl, grams, doc_ids, hashes))) in shards.into_iter().enumerate() {
        let path = parts_dir.join(part_file(i));
        let (root, bloom, _) = write_part(&path, &shard, &leaf, &jsonl, &grams, &hashes, sketch_bits, docs_codec)?;
        written += std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        ids.extend(doc_ids.into_iter().map(|d| (d, i as u32)));
        records.push(PartRecord {
            file: part_file(i),
            leaf: *leaf_ix.get(leaf.as_str()).ok_or("topic of a shard is missing")?,
            shard,
            bytes: jsonl.len() as u64,
            sketch_bytes: bloom.encoded_len(),
            root,
        });
    }
    // NXDB-36: the router is written word-major (v2) so opening the store reads bytes instead of parsing counts.
    let table = router::table_of(&counts)?;
    let rpath = out.join("router.nxdbp");
    let router_root = write_router(
        &rpath,
        &counts.leaves,
        &counts.leaf_docs,
        &table,
        sketch_bits,
        &records,
        None,
        docs_codec,
    )?;
    written += std::fs::metadata(&rpath).map(|m| m.len()).unwrap_or(0);
    // NXDB-35: the document id index teach / forget use (a duplicate id refuses the build).
    written += edit::write_ids(out, &mut ids, &router_root, n)?;
    Ok(BuildReport {
        partitions: n,
        topics: counts.leaves.len(),
        documents: docs,
        sketch_bits,
        bytes_written: written,
        seconds: t0.elapsed().as_secs_f64(),
    })
}

/// Writes one shard partition: `docs/jsonl`, the word-pair sketch of `grams` and (NXDB-38b) the text hashes of its
/// documents (`hashes`: [`HASH_RECORD`]-byte records in line order, see [`push_hash`]). Used by `build` and by teach /
/// forget (NXDB-35), so the same documents always give the same bytes and the same Merkle root. Returns the root,
/// the sketch and (NXDB-38j) where the sketch is in the file with its SHA-256.
#[allow(clippy::too_many_arguments)]
pub(crate) fn write_part(
    path: &Path,
    shard: &str,
    leaf: &str,
    jsonl: &[u8],
    grams: &[Vec<u8>],
    hashes: &[u8],
    sketch_bits: u32,
    docs_codec: Option<crate::partition::Codec>,
) -> Result<(String, router::Bloom, edit::SketchRef), String> {
    write_part_sketched(
        path,
        shard,
        leaf,
        jsonl,
        sketch_of(grams, sketch_bits),
        grams.len() as u64,
        hashes,
        sketch_bits,
        docs_codec,
    )
}

/// `write_part` with the sketch already made (NXDB-38b: a teach that appends extends the partition's sketch instead
/// of re-reading every document). `items` = word pairs the sketch was sized for, recorded as segment attribute
/// `items` so the next append can check that the size is unchanged.
#[allow(clippy::too_many_arguments)]
pub(crate) fn write_part_sketched(
    path: &Path,
    shard: &str,
    leaf: &str,
    jsonl: &[u8],
    bloom: router::Bloom,
    items: u64,
    hashes: &[u8],
    sketch_bits: u32,
    docs_codec: Option<crate::partition::Codec>,
) -> Result<(String, router::Bloom, edit::SketchRef), String> {
    let sketch = bloom.to_bytes();
    let reserve =
        16 * 1024 + (jsonl.len() as u64 / CHUNK + sketch.len() as u64 / CHUNK + hashes.len() as u64 / CHUNK + 3) * 80;
    let mut w = PartitionWriter::create(path, CHUNK, reserve).map_err(|e| e.to_string())?;
    w.set_attr("shard", shard);
    w.set_attr("leaf", leaf);
    // Only the document text is compressed: sketches and hash records are random-looking bytes that do not shrink.
    w.set_codec(docs_codec).map_err(|e| e.to_string())?;
    w.add_segment(
        "docs/jsonl",
        SegmentKind::Table,
        BTreeMap::new(),
        &mut &jsonl[..],
        jsonl.len() as u64,
    )
    .map_err(|e| e.to_string())?;
    w.set_codec(None).map_err(|e| e.to_string())?;
    let mut sattrs = BTreeMap::new();
    sattrs.insert("scheme".to_string(), SKETCH_SCHEME.to_string());
    sattrs.insert("bits_per_item".to_string(), sketch_bits.to_string());
    sattrs.insert("items".to_string(), items.to_string());
    w.add_segment(
        "router/sketch",
        SegmentKind::Meta,
        sattrs,
        &mut &sketch[..],
        sketch.len() as u64,
    )
    .map_err(|e| e.to_string())?;
    let mut hattrs = BTreeMap::new();
    hattrs.insert("scheme".to_string(), HASHES_SCHEME.to_string());
    w.add_segment(
        HASHES_SEGMENT,
        SegmentKind::Meta,
        hattrs,
        &mut &hashes[..],
        hashes.len() as u64,
    )
    .map_err(|e| e.to_string())?;
    let m = w.finish().map_err(|e| e.to_string())?;
    // NXDB-38j: where the sketch is and its SHA-256, for the edit that records this file: a full store open then
    // reads the sketch at that position and checks the hash instead of parsing the file's manifest.
    let at = m
        .segments
        .iter()
        .find(|s| s.name == "router/sketch")
        .map(|s| s.offset)
        .ok_or("partition written without a sketch")?;
    let sref = edit::SketchRef {
        at,
        sha256: crate::partition::hex(&Sha256::digest(&sketch)),
    };
    Ok((m.root, bloom, sref))
}

/// NXDB-38b: segment holding one record per document line: the first 8 bytes of SHA-256 of the document's text, then
/// the line's byte offset in `docs/jsonl` (both u64 little-endian), in line order. A teach checks for a duplicate
/// text by reading this (16 bytes a document) instead of parsing every line of the topic's partitions; a hash hit
/// is confirmed against the stored text, so a collision can never merge two different texts.
pub(crate) const HASHES_SEGMENT: &str = "docs/hashes";
/// Scheme attribute of [`HASHES_SEGMENT`].
pub(crate) const HASHES_SCHEME: &str = "nxdb-text-sha256-64-v1";
/// Bytes per [`HASHES_SEGMENT`] record.
pub(crate) const HASH_RECORD: usize = 16;

/// NXDB-38b: the 64-bit text key of [`HASHES_SEGMENT`] (first 8 bytes of SHA-256 of the UTF-8 text, little-endian).
/// SHA-256 (FIPS 180-4) is used because it is already the store's hash; the key only selects lines to compare.
pub(crate) fn text_key(text: &str) -> u64 {
    use sha2::{Digest, Sha256};
    let d = Sha256::digest(text.as_bytes());
    u64::from_le_bytes(d[..8].try_into().expect("8 of 32 bytes"))
}

/// Appends the [`HASHES_SEGMENT`] record of a document line with `text` starting at byte `off`.
pub(crate) fn push_hash(out: &mut Vec<u8>, text: &str, off: u64) {
    out.extend_from_slice(&text_key(text).to_le_bytes());
    out.extend_from_slice(&off.to_le_bytes());
}

/// NXDB-38b: parses a [`HASHES_SEGMENT`] of a partition whose `docs/jsonl` is `jsonl_len` bytes: (key, offset) in
/// line order. None when it is malformed (length not a whole number of records, offsets not strictly increasing or
/// past the documents); callers then fall back to reading the documents, so a bad segment can cost time but never
/// hide a duplicate or name a wrong line (fail closed, CWE-345).
pub(crate) fn parse_hashes(b: &[u8], jsonl_len: u64) -> Option<Vec<(u64, u64)>> {
    if !b.len().is_multiple_of(HASH_RECORD) {
        return None;
    }
    let mut out = Vec::with_capacity(b.len() / HASH_RECORD);
    let mut last: Option<u64> = None;
    for r in b.as_chunks::<HASH_RECORD>().0 {
        let k = u64::from_le_bytes(r[..8].try_into().ok()?);
        let off = u64::from_le_bytes(r[8..].try_into().ok()?);
        if off >= jsonl_len || last.is_some_and(|l| off <= l) {
            return None;
        }
        last = Some(off);
        out.push((k, off));
    }
    Some(out)
}

/// Format label of `router/parts` (NXDB-36).
const PARTS_FORMAT: &str = "nxdb-router-parts-v1";
/// NXDB-38i: segment holding the word table's totals, and its format label.
pub(crate) const WORD_SUMS_SEGMENT: &str = "router/word-sums";
const WORD_SUMS_FORMAT: &str = "nxdb-word-sums-v1";
/// Largest `router/word-sums` segment read (one number per topic).
const MAX_WORD_SUMS_BYTES: u64 = 64 << 20;

/// NXDB-38i: `router/word-sums` of a v2 router: the word table's word count (the smoothing vocabulary size), its
/// (topic, word) pairs and the sum of counts per topic, so an open does not read the table to get them.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WordSumsJson {
    format: String,
    words: u64,
    pairs: u64,
    leaf_total: Vec<u64>,
}
/// Largest `router/parts` segment read.
const MAX_PARTS_BYTES: u64 = 512 << 20;

/// One partition as the v2 router lists it (NXDB-36).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PartRecord {
    /// File name in `parts/` (allow-listed pattern).
    pub file: String,
    pub shard: String,
    /// Index into the router's topics.
    pub leaf: u32,
    /// `docs/jsonl` segment bytes.
    pub bytes: u64,
    /// `router/sketch` segment bytes.
    pub sketch_bytes: u64,
    /// Merkle root the file must have.
    pub root: String,
}

/// `router/parts` of a v2 router.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RouterParts {
    format: String,
    parts: Vec<PartRecord>,
}

/// What the store knows of each partition besides the router view: the Merkle root it must have (from the router
/// list, the committed edits, or, for a v1 router, the file as found at open) and its sketch segment size.
#[derive(Debug, Clone, Default)]
pub(crate) struct PartMeta {
    pub root: String,
    pub sketch_bytes: u64,
}

/// `router/leaves` of a v2 router (NXDB-36): topic names and documents per topic.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RouterLeaves {
    format: String,
    leaves: Vec<String>,
    docs: Vec<u64>,
}

/// Writes a v2 router file at `path` (a new file; the caller publishes it): `router/leaves`, `router/word-index`,
/// `router/words`, and since NXDB-38i `router/word-sums`, 64 KiB chunks. Returns its Merkle root. Used by `build`
/// and `compact` (NXDB-36). `table` must be resident (writers never hold a lazy one).
#[allow(clippy::too_many_arguments)]
pub(crate) fn write_router(
    path: &Path,
    leaves: &[String],
    docs: &[u64],
    table: &WordTable,
    sketch_bits: u32,
    parts: &[PartRecord],
    edits_generation: Option<u64>,
    docs_codec: Option<crate::partition::Codec>,
) -> Result<String, String> {
    let lj = serde_json::to_vec(&RouterLeaves {
        format: ROUTER_FORMAT.into(),
        leaves: leaves.to_vec(),
        docs: docs.to_vec(),
    })
    .map_err(|_| "cannot encode the router".to_string())?;
    let pj = serde_json::to_vec(&RouterParts {
        format: PARTS_FORMAT.into(),
        parts: parts.to_vec(),
    })
    .map_err(|_| "cannot encode the router".to_string())?;
    if table.is_lazy() {
        return Err("a router is written from a resident word table".into());
    }
    let sums = table.sums();
    let sj = serde_json::to_vec(&WordSumsJson {
        format: WORD_SUMS_FORMAT.into(),
        words: sums.words,
        pairs: sums.pairs,
        leaf_total: sums.leaf_total,
    })
    .map_err(|_| "cannot encode the router".to_string())?;
    let wi = table.index_bytes();
    let wd = table.data_bytes();
    let total = (lj.len() + pj.len() + wi.len() + wd.len() + sj.len()) as u64;
    let mut w =
        PartitionWriter::create(path, CHUNK, 16 * 1024 + (total / CHUNK + 4) * 80).map_err(|e| e.to_string())?;
    w.set_attr("store_format", STORE_FORMAT);
    w.set_attr("router_format", ROUTER_FORMAT);
    w.set_attr("sketch_bits", &sketch_bits.to_string());
    w.set_attr("partitions", &parts.len().to_string());
    if let Some(c) = docs_codec {
        w.set_attr(DOCS_CODEC_ATTR, &docs_codec_text(c));
    }
    if let Some(g) = edits_generation.filter(|g| *g > 0) {
        w.set_attr("edits_generation", &g.to_string());
    }
    for (name, bytes) in [
        ("router/leaves", &lj[..]),
        ("router/parts", &pj[..]),
        ("router/word-index", &wi[..]),
        ("router/words", wd),
        (WORD_SUMS_SEGMENT, &sj[..]),
    ] {
        w.add_segment(
            name,
            SegmentKind::Meta,
            BTreeMap::new(),
            &mut &bytes[..],
            bytes.len() as u64,
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(w.finish().map_err(|e| e.to_string())?.root)
}

/// Router state read at open: the index (no partitions yet), the router format, and the v2 partition list.
type RouterState = (Index, &'static str, Option<Vec<PartRecord>>);

/// The topic names / document counts and the partition list of a v2 router, validated (NXDB-36; split out for the
/// NXDB-38 light research lookup, which needs the expected partition roots but not the topic models).
///
/// Security: allow-listed, unique topic names; allow-listed file names in strictly increasing order; shards under
/// their own topic; 64-hex roots; the count the router attribute states (CWE-20, CWE-22).
fn read_leaves_and_parts(rr: &mut PartitionReader) -> Result<(RouterLeaves, Vec<PartRecord>), String> {
    let l: RouterLeaves = serde_json::from_slice(&read_segment(rr, "router/leaves", MAX_LEAVES_BYTES)?)
        .map_err(|_| "router topics are not valid JSON of the expected shape".to_string())?;
    let mut seen = HashSet::new();
    // SECURITY: allow-listed, unique topic names; one document count per topic (CWE-20).
    if l.format != ROUTER_FORMAT
        || l.leaves.len() != l.docs.len()
        || l.leaves.len() > router::MAX_LEAVES
        || l.leaves
            .iter()
            .any(|n| !router::valid_topic(n) || !seen.insert(n.as_str()))
    {
        return Err("router topics are not valid".into());
    }
    let rp: RouterParts = serde_json::from_slice(&read_segment(rr, "router/parts", MAX_PARTS_BYTES)?)
        .map_err(|_| "router partition list is not valid JSON of the expected shape".to_string())?;

    let attr_parts = rr
        .manifest()
        .attrs
        .get("partitions")
        .and_then(|p| p.parse::<usize>().ok());
    // SECURITY: allow-listed file names in strictly increasing order (unique, CWE-22), shards under their
    // own topic, topics in range, 64-hex roots, and the count the router attribute states (CWE-20).
    let ok = rp.format == PARTS_FORMAT
        && rp.parts.len() <= MAX_PARTITIONS
        && attr_parts == Some(rp.parts.len())
        && rp.parts.windows(2).all(|w| w[0].file < w[1].file)
        && rp.parts.iter().all(|p| {
            is_part_file(&p.file)
                && (p.leaf as usize) < l.leaves.len()
                && router::valid_name(&p.shard)
                && p.shard
                    .strip_prefix(l.leaves[p.leaf as usize].as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
                && p.root.len() == 64
                && p.root.bytes().all(|b| b.is_ascii_hexdigit())
        });
    if !ok {
        return Err("router partition list is not valid".into());
    }
    Ok((l, rp.parts))
}

/// Reads the topic models of an open router file into an index without partitions: v2 loads the word table as
/// bytes (validated in one pass, no per-word allocation), v1 decodes the topic counts and transposes them.
///
/// Security: segment reads are capped and chunk-verified; topic names are allow-listed and unique; the word table
/// is fully validated by `WordTable::load` before any lookup (CWE-20, CWE-400); an unknown router format is refused,
/// never guessed (fail closed).
fn read_router(rr: &mut PartitionReader) -> Result<RouterState, String> {
    match rr.manifest().attrs.get("router_format").map(String::as_str) {
        None => {
            let counts = TopicCounts::decode(&read_segment(rr, "router/topics", MAX_TOPICS_BYTES)?)?;
            Ok((Index::from_counts(counts, Vec::new())?, "nxdb-router-v1", None))
        }
        Some(ROUTER_FORMAT) => {
            let (l, parts) = read_leaves_and_parts(rr)?;
            let index = read_segment(rr, "router/word-index", MAX_WORD_INDEX_BYTES)?;
            // NXDB-38i: with stored totals the word data is read on demand (chunk hashes and block checks when a
            // lookup first needs them): 13.5 ms of a 17.8 ms open of the 241k bench store was reading, hashing and
            // validating the whole 9.3 MB table for a query that uses a few blocks. Routers without totals (or a
            // platform without positional reads) load and validate it whole, as before.
            let lazy = match rr.segment(WORD_SUMS_SEGMENT) {
                Some(_) => rr.lazy_segment("router/words").ok(),
                None => None,
            };
            let table = match lazy {
                Some(seg) => {
                    if seg.len() > MAX_TOPICS_BYTES {
                        return Err("segment router/words is larger than its cap".into());
                    }
                    let sums = read_word_sums(rr, l.leaves.len())?;
                    WordTable::load_lazy(&index, crate::words::LazySrc::segment(seg), l.leaves.len(), sums, false)?
                }
                None => {
                    let data = read_segment(rr, "router/words", MAX_TOPICS_BYTES)?;
                    WordTable::load(&index, data, l.leaves.len())?
                }
            };
            Ok((
                Index::from_table(l.leaves, l.docs, table, Vec::new())?,
                ROUTER_FORMAT,
                Some(parts),
            ))
        }
        Some(_) => Err("unknown router format (written by a newer nxdb?)".into()),
    }
}

/// NXDB-38i: reads and checks `router/word-sums`: JSON with unknown keys refused, the right format label and one
/// total per topic (`leaves`). Whether the totals fit the table is checked by `WordTable::load_lazy`.
///
/// Security: capped, chunk-verified read; strict schema (CWE-20, CWE-400).
fn read_word_sums(rr: &mut PartitionReader, leaves: usize) -> Result<crate::words::Sums, String> {
    let j: WordSumsJson = serde_json::from_slice(&read_segment(rr, WORD_SUMS_SEGMENT, MAX_WORD_SUMS_BYTES)?)
        .map_err(|_| "router word totals are not valid JSON of the expected shape".to_string())?;
    if j.format != WORD_SUMS_FORMAT || j.leaf_total.len() != leaves {
        return Err("router word totals do not match the router".into());
    }
    Ok(crate::words::Sums {
        words: j.words,
        pairs: j.pairs,
        leaf_total: j.leaf_total,
    })
}

/// NXDB-38b: the router state an edit-only open needs: topic names and document counts and the v2 partition list,
/// with an EMPTY word table (the 9 MB word table of the 241k bench store is the largest part of an open and teach
/// does not route). A v1 router has no partition list: it is read in full (`read_router`), so the caller keeps the
/// models. Returns the state and whether the topic models were loaded.
///
/// Security: same validated reads as `read_router` (`read_leaves_and_parts`); the empty table is only ever used by
/// `EditStore`, which exposes no routing (a query on it is impossible by type, so it can never answer from
/// missing counts: CWE-1284 n/a, fail closed by construction).
fn read_router_light(rr: &mut PartitionReader) -> Result<(RouterState, bool), String> {
    match rr.manifest().attrs.get("router_format").map(String::as_str) {
        Some(ROUTER_FORMAT) => {
            let (l, parts) = read_leaves_and_parts(rr)?;
            let n = l.leaves.len();
            let table = WordTable::from_sorted(std::iter::empty(), n)?;
            Ok((
                (
                    Index::from_table(l.leaves, l.docs, table, Vec::new())?,
                    ROUTER_FORMAT,
                    Some(parts),
                ),
                false,
            ))
        }
        _ => Ok((read_router(rr)?, true)),
    }
}

/// NXDB-38h: what an open needs from a partition file it reads: root, shard and topic attributes, document bytes,
/// sketch size and scheme check, and (when asked) the sketch itself. Checks that need the store (topic names, the
/// committed root) are made by the caller.
struct OpenedPart {
    root: String,
    shard: Option<String>,
    leaf: Option<String>,
    docs_bytes: Option<u64>,
    /// (sketch segment bytes, scheme is SKETCH_SCHEME).
    sketch: Option<(u64, bool)>,
    /// The sketch, read and chunk-verified, when asked for and the segment exists with the right scheme.
    own: Option<Result<router::Bloom, String>>,
}

/// NXDB-38h: opens one partition file (header, manifest; chunk-verified sketch when `want_sketch`).
fn open_part_meta(path: &Path, want_sketch: bool) -> Result<OpenedPart, String> {
    let mut r = PartitionReader::open(path).map_err(|e| e.to_string())?;
    let m = r.manifest();
    let sketch = r.segment("router/sketch").map(|seg| {
        (
            seg.length,
            seg.attrs.get("scheme").map(String::as_str) == Some(SKETCH_SCHEME),
        )
    });
    let mut o = OpenedPart {
        root: m.root.clone(),
        shard: m.attrs.get("shard").cloned(),
        leaf: m.attrs.get("leaf").cloned(),
        docs_bytes: r.segment("docs/jsonl").map(|s| s.length),
        sketch,
        own: None,
    };
    if want_sketch && o.sketch.is_some_and(|(_, ok)| ok) {
        o.own =
            Some(read_segment(&mut r, "router/sketch", MAX_SKETCH_BYTES).and_then(|b| router::Bloom::from_bytes(&b)));
    }
    Ok(o)
}

/// Fewest files worth a thread of their own in `open_parts` (below that, one thread).
const PARALLEL_OPEN_MIN: usize = 32;
/// Most threads `open_parts` uses.
const MAX_OPEN_THREADS: usize = 4;

/// NXDB-38h: opens `todo` (file name, read the sketch?) under `parts`, on up to MAX_OPEN_THREADS threads. Every
/// result (or error) is returned by name; the caller decides what an error means. Read-only.
fn open_parts(parts: &Path, todo: &[(String, bool)]) -> HashMap<String, Result<OpenedPart, String>> {
    let threads = std::thread::available_parallelism()
        .map_or(1, |t| t.get())
        .clamp(1, MAX_OPEN_THREADS)
        .min(todo.len() / PARALLEL_OPEN_MIN)
        .max(1);
    let one = |chunk: &[(String, bool)]| -> Vec<(String, Result<OpenedPart, String>)> {
        chunk
            .iter()
            .map(|(n, want)| (n.clone(), open_part_meta(&parts.join(n), *want)))
            .collect()
    };
    if threads == 1 {
        return one(todo).into_iter().collect();
    }
    let per = todo.len().div_ceil(threads);
    std::thread::scope(|s| {
        let hs: Vec<_> = todo.chunks(per).map(|c| s.spawn(move || one(c))).collect();
        hs.into_iter()
            // A panicking thread loses only its results: those files are opened again on the caller's thread.
            .flat_map(|h| h.join().unwrap_or_default())
            .collect()
    })
}

/// NXDB-38j: reads the sketches `todo` names, each `(partition position, place, length)` in `files`, on up to
/// MAX_OPEN_THREADS threads: the bytes at the recorded place, accepted only when their SHA-256 is the one the
/// committed edit recorded (then parsed). Results are in `todo` order; an error means "read the file instead".
///
/// Security: the expected hash comes from the hash-chained journal or the chunk-verified checkpoint, so the bytes
/// used are exactly the sketch the edit wrote (NIST SI-7, CWE-345); the length is capped before allocating
/// (CWE-400); reads are positional and bounded (CWE-125). The file's root is checked when its documents are read.
fn read_sketch_refs(files: &[PathBuf], todo: &[(usize, edit::SketchRef, u64)]) -> Vec<Result<router::Bloom, String>> {
    let one = |(p, r, len): &(usize, edit::SketchRef, u64)| -> Result<router::Bloom, String> {
        if *len > MAX_SKETCH_BYTES || *len == 0 {
            return Err("sketch size out of range".into());
        }
        let path = files.get(*p).ok_or("no such partition")?;
        let f = std::fs::File::open(path).map_err(|e| e.to_string())?;
        let mut buf = vec![0u8; *len as usize];
        crate::partition::read_exact_at(&f, &mut buf, r.at).map_err(|e| e.to_string())?;
        // SECURITY: only the exact bytes the edit recorded are used (NIST SI-7).
        if crate::partition::hex(&Sha256::digest(&buf)) != r.sha256 {
            return Err("sketch does not match its recorded hash".into());
        }
        router::Bloom::from_bytes(&buf)
    };
    let threads = std::thread::available_parallelism()
        .map_or(1, |t| t.get())
        .clamp(1, MAX_OPEN_THREADS)
        .min(todo.len() / PARALLEL_OPEN_MIN)
        .max(1);
    if threads == 1 {
        return todo.iter().map(one).collect();
    }
    let per = todo.len().div_ceil(threads);
    std::thread::scope(|s| {
        let hs: Vec<_> = todo
            .chunks(per)
            .map(|c| (c.len(), s.spawn(move || c.iter().map(one).collect::<Vec<_>>())))
            .collect();
        hs.into_iter()
            // A panicking thread loses only its results: those sketches are read from their files instead.
            .flat_map(|(n, h)| {
                h.join()
                    .unwrap_or_else(|_| (0..n).map(|_| Err("read thread failed".to_string())).collect())
            })
            .collect()
    })
}

/// Reads a whole segment with a cap, verifying every chunk.
fn read_segment(r: &mut PartitionReader, name: &str, cap: u64) -> Result<Vec<u8>, String> {
    let len = r
        .segment(name)
        .map(|s| s.length)
        .ok_or_else(|| format!("missing segment {name}"))?;
    if len > cap {
        return Err(format!("segment {name} is larger than its cap"));
    }
    r.read_range(name, 0, len, cap).map_err(|e| e.to_string())
}

/// A partition's documents `(id, text, source)`, its `docs/jsonl` byte size and its Merkle root (hex) (NXDB-6;
/// `source` since NXDB-38: the link or file name a document was learned from, when it has one).
pub(crate) type PartDocs = (Vec<(u64, String, Option<String>)>, u64, String);

/// An opened store.
pub struct Store {
    dir: PathBuf,
    pub index: Index,
    /// Partition file per index partition.
    files: Vec<PathBuf>,
    /// Expected root and sketch size per index partition (NXDB-36).
    metas: Vec<PartMeta>,
    /// Drive class of the store folder (used for read order and cost).
    pub class: DeviceClass,
    pub open_seconds: f64,
    /// Sketch bytes found in the files (kept in RAM only when under the cap).
    pub sketch_bytes: u64,
    pub sketches_in_ram: bool,
    /// Sliced sketch state (NXDB-5c): `unused` (per-partition sketches in RAM), `off`, `none` (no file), `ram`,
    /// `disk`, or `not used: <reason>` (stale or invalid file).
    pub sliced: String,
    /// Shared parsed-partition cache (NXDB-18); None = read and parse on every query.
    cache: Option<PartCache>,
    /// NXDB-35 edit state: router root and sketch bits of this store, the edits in force (None = none), and the
    /// document id index (loaded on the first teach / forget).
    router_root: String,
    sketch_bits: u32,
    /// Codec of `docs/jsonl` in every partition this store writes (router attribute `docs_codec`; None = raw).
    docs_codec: Option<crate::partition::Codec>,
    edits: Option<edit::Edits>,
    ids: Option<edit::IdIndex>,
    /// Router attribute `edits_generation`: the last edits generation folded in by `compact` (0 = never).
    edits_folded: u64,
    /// `nxdb-router-v2` (word-major, NXDB-36) or `nxdb-router-v1` (an older store; `compact` upgrades it).
    pub router_format: &'static str,
    /// NXDB-38b: false for an edit-only open (`EditStore`): the topic word counts were not loaded, so this handle
    /// never routes; edits still record their word changes in edits.nxdbp, and a forget loads the models first.
    models: bool,
    /// NXDB-38b: highest document id in ids.nxdbp (read from its header on the first teach; None = not read yet,
    /// Some(None) = the index is empty).
    ids_max: Option<Option<u64>>,
    /// NXDB-38e: bytes this handle wrote to edits.journal and edits.nxdbp (commits and folds), for the CLI's wear
    /// accounting (`--wear-ledger`).
    edits_written: u64,
    /// Bytes of the other files this handle wrote in the store: rewritten partition files, the research cache and the
    /// import record, whole files as they lie on the disk. With `edits_written` this is what a wear ledger charges
    /// ([`Store::disk_bytes_written`]). Atomic because a partition is written through `&self`.
    files_written: std::sync::atomic::AtomicU64,
    /// NXDB-38g: edit-only handle whose edited partitions have no sketch in RAM: `find_duplicate` adds the edited
    /// partitions holding a taught document with the text's key (the edits' `text_keys`) to the sliced candidates.
    dup_keys: bool,
    /// NXDB-57: fetcher for partition files missing on disk (a lazy remote snapshot mirror); None = local only.
    fetcher: Option<std::sync::Arc<dyn PartFetch>>,
    /// State of the store's files just before this handle read them, or just after its own last edit (still under the
    /// edit lock). [`Store::refresh`] compares it with the files as they are now.
    stamp: Option<StateStamp>,
    /// The caller's `sketch_ram_mb` and sliced-sketch choice, for [`Store::refresh`].
    opened_with: (u64, SlicedUse),
    /// Size of the partition cache in MiB (0 = none), for [`Store::refresh`].
    cache_mb: u64,
    /// Which partitions the questions of this handle used, for the tier planner; None = not counted, the handle then
    /// writes nothing ([`Store::count_uses`]).
    uses: Option<std::sync::Mutex<tiers::UseLog>>,
}

/// (length, modified time in ns) of the three files that say which state a store is in: the router, the edits
/// checkpoint and the edits journal. Every teach, forget, fold and compaction changes at least one of them: a teach
/// or forget appends to the journal, which most often is the only one of the three it touches.
pub(crate) type StateStamp = [(u64, u128); 3];

/// The state of store folder `dir` now; None when it has no router (no store). Costs three file look-ups and reads
/// no content.
///
/// Limit: a program that replaces a file by one of the same length and puts the old time back is not noticed. The
/// stamp only decides when to open again; what is read is still checked against its hashes (NIST SI-7).
pub(crate) fn state_stamp(dir: &Path) -> Option<StateStamp> {
    let st = |name: &str| -> (u64, u128) {
        std::fs::metadata(dir.join(name))
            .map(|m| {
                let t = m
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok());
                (m.len(), t.map_or(0, |d| d.as_nanos()))
            })
            .unwrap_or((0, 0))
    };
    let router = st("router.nxdbp");
    (router.0 > 0).then(|| [router, st(EDITS_FILE), st(JOURNAL_FILE)])
}

/// Times a store is read when another program edits it meanwhile; the last time under the edit lock (CWE-400: bounded).
const OPEN_TRIES: usize = 3;

/// Documents for a runtime sweep (`Store::sweep_export`): `(partition#id, text)` in sweep order.
#[derive(Debug, Default, Clone, Serialize)]
pub struct SweepExport {
    pub docs: Vec<(String, String)>,
    pub partitions_read: usize,
    pub truncated: bool,
    pub unreadable: Vec<String>,
}

/// One exact match.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Match {
    pub id: u64,
    pub shard: String,
    /// Up to 200 characters of the document: its beginning when the matching words stand there, else the text around them
    /// with `... ` in front.
    pub snippet: String,
}

/// What one query did.
#[derive(Debug, Clone, Serialize)]
pub struct QueryReport {
    /// `sketch` (exact word pairs), `topics`, `sketch+topics` (sketch partitions read, no exact match, then topics) or
    /// `span` (NXDB-38c: no document holds the whole query; documents holding its rarest run of words, as written).
    pub path: String,
    /// NXDB-38c: words in the run that matched on the `span` path (0 otherwise).
    #[serde(skip_serializing_if = "is_zero")]
    pub span_words: usize,
    /// Partitions in read order (shard names), at most 64 listed.
    pub order: Vec<String>,
    pub partitions_selected: usize,
    /// Partitions scanned for matches (from disk or from the cache), each counted once.
    pub partitions_read: usize,
    /// Of those, searched in the shared cache (NXDB-18). The file is opened then only to show a match that stands
    /// behind the first 200 characters of its document.
    pub partitions_from_cache: usize,
    /// Bytes of the scanned partitions' document segments; a partition searched a second time for a run of words
    /// (`span`) counts again.
    pub bytes_read: u64,
    /// Measured wall time of routing and of reading + matching.
    pub route_ms: f64,
    pub read_ms: f64,
    /// Modelled read time of the selection on the store's drive class (for comparison with the benchmark).
    pub modelled_read_ms: f64,
    pub matches: Vec<Match>,
    /// Audit 2026-12-19 item 22: the re-phrasing that answered when `path` is `variant` (`query_with_variants`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
    /// Selected partitions that could not be read or failed their chunk check (shard names, at most 64). Their
    /// content is never used; a non-empty list means the answer may be missing documents (repair or rebuild them).
    pub partitions_unreadable: Vec<String>,
    /// NXDB-38i: set when the router's word table (read on demand) failed a read, chunk hash or block check during
    /// this query: the routing is not trustworthy, so `matches` is empty. Callers must treat it as an error.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub router_error: Option<String>,
}

impl QueryReport {
    /// True when every selected partition could be read and the routing can be trusted, so no hit really means none.
    pub fn complete(&self) -> bool {
        self.router_error.is_none() && self.partitions_unreadable.is_empty()
    }
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

impl Store {
    /// Opens a store folder: router state from router.nxdbp, one sketch per partition file, all chunk-verified.
    /// Sketches are kept in RAM only if their total is at most `sketch_ram_mb` MiB; over the cap a matching sliced
    /// sketch file is used when present (`SlicedUse::Auto`).
    pub fn open(dir: &Path, sketch_ram_mb: u64) -> Result<Store, String> {
        Self::open_with(dir, sketch_ram_mb, SlicedUse::Auto)
    }

    /// `open` with an explicit sliced-sketch choice (NXDB-5c). `Ram` and `Disk` skip the per-partition sketches and
    /// fail if the sliced file is missing or unusable (the operator asked for it); `Auto` falls back to topics.
    pub fn open_with(dir: &Path, sketch_ram_mb: u64, sliced_use: SlicedUse) -> Result<Store, String> {
        Self::open_inner(dir, sketch_ram_mb, sliced_use, true)
    }

    /// `open_with`; `models` false = NXDB-38b edit-only open (no word table; only `EditStore` asks for it).
    ///
    /// Several files make up one state, and a reader takes no lock. So the state is noted before and after reading: when
    /// another program changed it in between, what was read may be half old and half new, and the store is read again.
    /// Without this, a store that was only being edited could be reported as damaged, or answer without its latest
    /// edits for a moment. An error is returned at once when nothing changed meanwhile.
    ///
    /// The last try holds the edit lock, so that a program that edits without a pause cannot keep readers out. Where the
    /// lock cannot be had (a read-only folder, a long compaction) that try reads without it.
    ///
    /// Security: bounded tries (CWE-400); the state seen before reading is kept in the handle, so a change that no try
    /// could escape is still noticed by [`Store::refresh`] (CWE-362, CWE-367).
    pub(crate) fn open_inner(
        dir: &Path,
        sketch_ram_mb: u64,
        sliced_use: SlicedUse,
        models: bool,
    ) -> Result<Store, String> {
        let mut tries = 1;
        loop {
            let _lock = (tries == OPEN_TRIES).then(|| edit::lock_once(dir).ok());
            let before = state_stamp(dir);
            let r = Self::open_once(dir, sketch_ram_mb, sliced_use, models);
            if tries == OPEN_TRIES || state_stamp(dir) == before {
                return r.map(|mut st| {
                    st.stamp = before;
                    st
                });
            }
            tries += 1;
        }
    }

    /// True while the store's files are in the state this handle has in memory (its own edits included).
    pub fn is_current(&self) -> bool {
        self.stamp.is_some() && state_stamp(&self.dir) == self.stamp
    }

    /// Opens the store again if another program taught, forgot or compacted since this handle read it; true when it
    /// did. A program that keeps a store open (a server) calls this before it answers. Without a change it costs three
    /// file look-ups.
    ///
    /// The options of the first open, the cache size and the fetcher stay. The cache starts empty: it may hold a
    /// partition with a text that was forgotten since (CWE-212, CWE-524).
    ///
    /// # Errors
    /// As for [`Store::open`]. The handle then keeps its old state, so the caller must not answer from it (fail
    /// closed): the next call tries again.
    pub fn refresh(&mut self) -> Result<bool, String> {
        if self.is_current() {
            return Ok(false);
        }
        self.reopen()?;
        Ok(true)
    }

    /// [`Store::refresh`] without looking whether anything changed.
    pub(crate) fn reopen(&mut self) -> Result<(), String> {
        let mut st = Store::open_inner(&self.dir, self.opened_with.0, self.opened_with.1, self.models)?;
        st.set_cache_mb(self.cache_mb);
        st.fetcher = self.fetcher.clone();
        st.edits_written = self.edits_written;
        st.files_written = std::mem::take(&mut self.files_written);
        st.uses = self.uses.take();
        *self = st;
        Ok(())
    }

    /// Notes the state this handle's own edit left behind, so that [`Store::refresh`] does not read it again.
    /// Precondition: the caller holds the edit lock since `begin_edit`, so no other program's edit is in between.
    fn restamp(&mut self) {
        self.stamp = state_stamp(&self.dir);
    }

    /// One try of [`Store::open_inner`].
    fn open_once(dir: &Path, sketch_ram_mb: u64, sliced_use: SlicedUse, models: bool) -> Result<Store, String> {
        let t0 = Instant::now();
        let mut rr = open_router(dir)?;
        if rr.manifest().attrs.get("store_format").map(String::as_str) != Some(STORE_FORMAT) {
            return Err("not an nxdb store".into());
        }
        let router_root = rr.manifest().root.clone();
        let sketch_bits: u32 = rr
            .manifest()
            .attrs
            .get("sketch_bits")
            .and_then(|b| b.parse().ok())
            .filter(|b| (1..=32).contains(b))
            .unwrap_or(router::DEFAULT_SKETCH_BITS);
        // SECURITY: an unknown codec name refuses the open (fail closed) instead of writing raw partitions into a
        // store that says it is compressed, or the other way round.
        let docs_codec = match rr.manifest().attrs.get(DOCS_CODEC_ATTR) {
            None => None,
            Some(v) => Some(parse_docs_codec(v).map_err(|_| "store has an unknown docs_codec".to_string())?),
        };
        let folded = rr
            .manifest()
            .attrs
            .get("edits_generation")
            .and_then(|g| g.parse::<u64>().ok());
        let ((mut index, router_format, listed), models) = if models {
            (read_router(&mut rr)?, true)
        } else {
            read_router_light(&mut rr)?
        };
        // NXDB-35: apply the edits in force (net word and document counts per topic). NXDB-38b: without models only
        // the topics the edits created are added (same names, same order, so topic numbers match a full open).
        let edits = edit::Edits::load_for(dir, &router_root, folded)?;
        if let Some(e) = &edits {
            if models {
                e.apply_to(&mut index, dir)?;
            } else {
                e.add_topics_to(&mut index)?;
            }
        }
        let leaf_of: HashMap<String, usize> = index.leaves.iter().enumerate().map(|(i, l)| (l.clone(), i)).collect();
        // NXDB-38b: an edit-only open with a v2 router skips listing parts/ (0.75 ms for 1,313 files): its edits only
        // touch partitions the router or the edits name, and pick new partition numbers from a fresh listing. A
        // full open still refuses a store holding a partition file nobody names.
        let on_disk = if models || listed.is_none() {
            list_parts(dir)?
        } else {
            Vec::new()
        };
        // NXDB-36: with a v2 router the store's partitions are the router's list plus those the committed edits
        // added, in file-name order (a missing listed file keeps its position and is reported unreadable when read).
        let names: Vec<String> = match &listed {
            None => on_disk,
            Some(list) => {
                let mut set: std::collections::BTreeSet<String> = list.iter().map(|p| p.file.clone()).collect();
                if let Some(e) = &edits {
                    set.extend(e.parts.keys().cloned());
                }
                // SECURITY: a partition file that neither the router nor the committed edits name is not part of
                // this store's state and is refused, not silently served (NIST SI-7, CWE-345).
                if let Some(n) = on_disk.iter().find(|n| !set.contains(*n)) {
                    return Err(format!(
                        "{n} is not part of this store (not in the router or the edits)"
                    ));
                }
                if set.len() > MAX_PARTITIONS {
                    return Err("too many partitions".into());
                }
                set.into_iter().collect()
            }
        };
        let listed_by: HashMap<&str, &PartRecord> = listed.iter().flatten().map(|p| (p.file.as_str(), p)).collect();
        // NXDB-56: partitions moved to the warm tier are read there (a hot copy in parts/ wins); an invalid tier
        // state file makes the open fail (fail closed, CWE-20). No tier file: one failed stat, nothing else.
        let warm = tiers::warm_paths(dir)?;
        let cap = sketch_ram_mb.saturating_mul(1 << 20);
        let mut files = Vec::with_capacity(names.len());
        let mut metas = Vec::with_capacity(names.len());
        let mut sketch_bytes = 0u64;
        // NXDB-5c: in Auto mode a sliced sketch file is preferred (same candidates; on the DBpedia bench its sketch
        // pass took 13 us vs 244 us for 1,313 per-partition filters, at +7 % RAM), so the per-partition sketches
        // are loaded only when there is no sliced file or it cannot be used. Forced sliced modes never load them.
        // NXDB-36: OneShot decides like Auto but reads a usable sliced file from disk (no RAM load).
        let auto_like = matches!(sliced_use, SlicedUse::Auto | SlicedUse::OneShot);
        let prefer_sliced = auto_like && dir.join(crate::sliced::SLICED_FILE).exists();
        let mut keep = sliced_use == SlicedUse::Off || (auto_like && !prefer_sliced);
        // Partitions changed since the sliced sketch / base router (NXDB-35) and the sketches that override them.
        let mut base_roots: Vec<(String, String)> = Vec::new();
        let mut overrides: Vec<(usize, router::Bloom)> = Vec::new();
        // NXDB-38b: edited partitions whose own sketch an edit-only open reads only if it needs sketches at all.
        let mut deferred: Vec<usize> = Vec::new();
        // NXDB-38g: partitions a crash may have left unpublished (the last journal record's); None = unknown.
        let unpublished = edits.as_ref().and_then(|e| e.disk.unpublished.as_ref());
        // NXDB-38h: the partition files this open must read (edited ones on a full open, ones the router does not
        // list) are opened on a few threads first: 11 ms for 286 edited partitions on one thread, mostly the
        // SHA-256 check of the chunk holding each sketch. The loop below then takes their results in order; a file
        // whose root is not the committed one is handled there as before (roll forward or refuse).
        // NXDB-38j: a full open that may use the sliced sketch needs each edited partition's own sketch (its sliced
        // rows are stale). When the committed edit recorded where that sketch is and its SHA-256, it is read there
        // and checked (`read_sketch_refs`) instead of opening the file and parsing its manifest: 3.8 ms for 286
        // edited partitions on 4 threads. The file's root is then checked when a query reads it, as for listed
        // partitions (NXDB-36) and edit-only opens (NXDB-38g).
        let quick_sketch = models && (prefer_sliced || matches!(sliced_use, SlicedUse::Ram | SlicedUse::Disk));
        let take_from_edit = |n: &str, pe: &edit::PartEdit| {
            (!models || (quick_sketch && pe.sketch.is_some()))
                && unpublished.is_some_and(|u| !u.contains(n))
                && pe.bytes.is_some()
                && pe.sketch_bytes.is_some()
        };
        let lazy_edit = |n: &str, pe: Option<&edit::PartEdit>| pe.is_some_and(|pe| take_from_edit(n, pe));
        // NXDB-38j: (partition position, sketch place, sketch bytes) read after the loop.
        let mut quick: Vec<(usize, edit::SketchRef, u64)> = Vec::new();
        // With a router list (v2), only edited partitions can need a read (every other name is listed); a v1
        // router lists none, so every file is read.
        let todo: Vec<(String, bool)> = match (&listed, &edits) {
            (Some(_), None) => Vec::new(),
            (Some(_), Some(e)) => e
                .parts
                .iter()
                .filter(|(n, pe)| !lazy_edit(n, Some(*pe)))
                .map(|(n, _)| (n.clone(), models))
                .collect(),
            (None, _) => names
                .iter()
                .filter_map(|n| {
                    let pe = edits.as_ref().and_then(|e| e.parts.get(n));
                    (!lazy_edit(n, pe)).then(|| (n.clone(), pe.is_some() && models))
                })
                .collect(),
        };
        let mut opened: HashMap<String, Result<OpenedPart, String>> = open_parts(&dir.join("parts"), &todo);
        for n in names {
            let mut path = tiers::resolve(dir, &n, &warm);
            let unread = |e: String| tiers::unreadable_hint(dir, &n).unwrap_or(format!("{n}: {e}"));
            let pe = edits.as_ref().and_then(|e| e.parts.get(&n));
            // NXDB-38g: an edit-only open takes an edited partition's shard, topic and sizes from the committed edits
            // (like NXDB-36 takes an unedited one's from the router list) when the edit recorded them and its
            // publish is known to be finished: the file is not opened here. Its root is checked when it is read
            // (`open_part`, `read_raw_sketch`: a partition that does not have the committed root is refused).
            if let Some((pe, bytes, sk)) = pe
                .filter(|pe| take_from_edit(&n, pe))
                .and_then(|pe| Some((pe, pe.bytes?, pe.sketch_bytes?)))
            {
                let leaf = leaf_of
                    .get(&pe.leaf)
                    .copied()
                    .ok_or_else(|| format!("{n}: unknown topic"))?;
                if let Some(b) = &pe.base_root {
                    base_roots.push((n.clone(), b.clone()));
                }
                sketch_bytes = sketch_bytes.saturating_add(sk);
                match (&pe.sketch, models) {
                    (Some(r), true) => quick.push((index.partitions.len(), r.clone(), sk)),
                    _ => deferred.push(index.partitions.len()),
                }
                index.push_partition(PartitionInfo {
                    name: pe.shard.clone(),
                    leaf,
                    bytes,
                    sketch: None,
                })?;
                metas.push(PartMeta {
                    root: pe.root.clone(),
                    sketch_bytes: sk,
                });
                files.push(path);
                continue;
            }
            if let (None, Some(rec)) = (pe, listed_by.get(n.as_str())) {
                // NXDB-36: everything the router needs is in its list, so the file is not opened here; its root is
                // checked when a query reads it.
                base_roots.push((n.clone(), rec.root.clone()));
                sketch_bytes = sketch_bytes.saturating_add(rec.sketch_bytes);
                index.push_partition(PartitionInfo {
                    name: rec.shard.clone(),
                    leaf: rec.leaf as usize,
                    bytes: rec.bytes,
                    sketch: None,
                })?;
                metas.push(PartMeta {
                    root: rec.root.clone(),
                    sketch_bytes: rec.sketch_bytes,
                });
                files.push(path);
                continue;
            }
            let want_sketch = pe.is_some() && models;
            // The pre-opened result when it has the committed root; otherwise (a failure, or a root that differs)
            // the file is opened again here, on this thread, as before 38h.
            let mut o = match opened.remove(&n) {
                Some(Ok(o)) if pe.is_none_or(|pe| o.root == pe.root) => o,
                _ => match (open_part_meta(&path, want_sketch), pe) {
                    (Ok(o), _) => o,
                    // A crash can lose the rename of a committed edit while no older copy is left (the warm one was
                    // removed after a forget): the finished `.next` file is the partition.
                    (Err(e), Some(pe)) if !path.exists() => {
                        edit::roll_forward(dir, &n, &pe.root).map_err(|_| unread(e))?;
                        path = tiers::resolve(dir, &n, &warm);
                        open_part_meta(&path, want_sketch).map_err(|e| format!("{n}: {e}"))?
                    }
                    (Err(e), _) => return Err(unread(e)),
                },
            };
            if let Some(pe) = pe {
                if o.root != pe.root {
                    // SECURITY: an edited partition must have exactly the root the committed edit recorded; a
                    // crash between commit and rename is finished from the `.next` file, anything else is refused
                    // (NIST SI-7, CWE-345).
                    edit::roll_forward(dir, &n, &pe.root)?;
                    path = tiers::resolve(dir, &n, &warm); // the finished copy is in parts/, also for a warm partition
                    o = open_part_meta(&path, want_sketch).map_err(|e| format!("{n}: {e}"))?;
                }
            }
            match pe {
                Some(pe) => {
                    if let Some(b) = &pe.base_root {
                        base_roots.push((n.clone(), b.clone()));
                    }
                }
                None => base_roots.push((n.clone(), o.root.clone())),
            }
            let shard = o.shard.ok_or_else(|| format!("{n}: no shard"))?;
            let leaf = o
                .leaf
                .and_then(|l| leaf_of.get(&l).copied())
                .ok_or_else(|| format!("{n}: unknown topic"))?;
            let bytes = o.docs_bytes.ok_or_else(|| format!("{n}: no documents"))?;
            let (seg_len, scheme_ok) = o.sketch.ok_or_else(|| format!("{n}: no sketch"))?;
            if !scheme_ok {
                return Err(format!("{n}: unknown sketch scheme"));
            }
            sketch_bytes = sketch_bytes.saturating_add(seg_len);
            if want_sketch {
                // Edited partitions override their (stale) sliced rows with their own sketch.
                let own = o.own.take().ok_or_else(|| format!("{n}: no sketch"))??;
                overrides.push((index.partitions.len(), own));
            } else if pe.is_some() {
                deferred.push(index.partitions.len());
            }
            index.push_partition(PartitionInfo {
                name: shard,
                leaf,
                bytes,
                sketch: None,
            })?;
            metas.push(PartMeta {
                root: o.root,
                sketch_bytes: seg_len,
            });
            files.push(path);
        }
        // NXDB-38j: the edited partitions' own sketches from the places the edits recorded; one that cannot be read
        // there or does not match its hash is read from the file after the file's root check, as before 38j.
        for ((p, _, _), got) in quick.iter().zip(read_sketch_refs(&files, &quick)) {
            let own = match got {
                Ok(b) => b,
                Err(_) => {
                    // Errors name the partition file (never the folder), as the pre-38j path did.
                    let n = files[*p]
                        .file_name()
                        .map(|f| f.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    let mut r = PartitionReader::open(&files[*p]).map_err(|e| format!("{n}: {e}"))?;
                    // SECURITY: the file must be the committed one (NIST SI-7, CWE-345); its chunk hashes then
                    // refuse changed sketch bytes (CWE-354).
                    if r.manifest().root != metas[*p].root {
                        return Err("an edited partition changed while the store was opened; open it again".into());
                    }
                    let b = read_segment(&mut r, "router/sketch", MAX_SKETCH_BYTES).map_err(|e| format!("{n}: {e}"))?;
                    router::Bloom::from_bytes(&b).map_err(|e| format!("{n}: {e}"))?
                }
            };
            overrides.push((*p, own));
        }
        // NXDB-38b: an edit-only handle uses sketches only to look for a duplicate in a topic of more than 64
        // partitions (smaller topics are checked through the partitions' own records); without such a topic it
        // reads no sketch at all (saves the sliced file's open and the edited partitions' sketches).
        let no_sketches = !models && index.by_leaf.iter().all(|v| v.len() <= edit::OWN_SKETCH_TOPIC_PARTS);
        // NXDB-38g: with a text key for every document taught since the router, an edit-only handle finds the
        // edited partitions that may hold a duplicate by key (`find_duplicate`), so their sketches are not read
        // (8.3 ms of a 38 ms remember with 290 edited partitions). Base rows still come from the sliced sketch.
        let dup_keys = !models && prefer_sliced && edits.as_ref().is_none_or(|e| e.keys_complete());
        if no_sketches {
            keep = false;
        } else if dup_keys {
            // Sketches of edited partitions stay unread (sliced rows cover the base partitions).
        } else {
            for p in deferred {
                let mut r = PartitionReader::open(&files[p]).map_err(|e| e.to_string())?;
                if r.manifest().root != metas[p].root {
                    return Err("an edited partition changed while the store was opened; open it again".into());
                }
                let own = router::Bloom::from_bytes(&read_segment(&mut r, "router/sketch", MAX_SKETCH_BYTES)?)?;
                overrides.push((p, own));
            }
        }
        // Per-partition sketches in RAM only under the cap (the files are still verified when read later).
        keep &= sketch_bytes <= cap;
        if keep {
            load_sketches(&files, &metas, &mut index)?;
        }
        // Would the per-partition sketches fit the RAM cap?
        let fits = sketch_bytes <= cap;
        let sliced = match sliced_use {
            _ if no_sketches => "not needed".to_string(),
            SlicedUse::Off => if keep { "unused" } else { "off" }.to_string(),
            SlicedUse::Auto | SlicedUse::OneShot if !prefer_sliced => if keep { "unused" } else { "none" }.to_string(),
            mode => {
                let ram_cap = match mode {
                    SlicedUse::Ram => u64::MAX,
                    SlicedUse::Disk | SlicedUse::OneShot => 0,
                    _ => cap,
                };
                // NXDB-35: the sliced file describes the partitions as they were before any edit (base roots);
                // edited and new partitions use their own sketch (set below).
                match SlicedSketch::open(dir, &base_roots, ram_cap) {
                    // Auto takes the sliced sketch in RAM, or from disk when the per-partition sketches do not fit
                    // either; forced modes take it as asked.
                    Ok(Some(s)) if s.in_ram() || mode != SlicedUse::Auto || !fits => {
                        let st = if s.in_ram() { "ram" } else { "disk" };
                        index.set_sliced(Some(s));
                        st.to_string()
                    }
                    Ok(other) if auto_like => {
                        let why = if other.is_some() {
                            "sliced rows do not fit the RAM cap"
                        } else {
                            "no file"
                        };
                        load_sketches(&files, &metas, &mut index)?;
                        keep = true;
                        format!("unused: {why}")
                    }
                    Err(e) if auto_like => {
                        // SECURITY: a stale or invalid sliced file is never trusted (NIST SI-7); fall back to the
                        // per-partition sketches when they fit, else to topics (recall kept, CWE-636 avoided).
                        if fits {
                            load_sketches(&files, &metas, &mut index)?;
                            keep = true;
                            format!("unused: {e}")
                        } else {
                            format!("not used: {e}")
                        }
                    }
                    Ok(_) => return Err(format!("no {} in the store folder", crate::sliced::SLICED_FILE)),
                    Err(e) => return Err(format!("sliced sketch: {e}")),
                }
            }
        };
        let index_uses_sliced = index.sliced().is_some();
        if index_uses_sliced {
            for (p, b) in overrides {
                index.partitions[p].sketch = Some(b);
            }
        }
        // The drive class only orders query reads: an edit-only handle does not need it.
        let class = if models {
            storage::detect_class(dir).class
        } else {
            DeviceClass::Unknown
        };
        Ok(Store {
            dir: dir.to_path_buf(),
            class,
            index,
            files,
            metas,
            open_seconds: t0.elapsed().as_secs_f64(),
            cache: None,
            sketch_bytes,
            sketches_in_ram: keep,
            sliced,
            router_root,
            sketch_bits,
            docs_codec,
            edits,
            ids: None,
            edits_folded: folded.unwrap_or(0),
            router_format,
            models,
            ids_max: None,
            edits_written: 0,
            files_written: Default::default(),
            dup_keys: dup_keys && index_uses_sliced,
            fetcher: None,
            stamp: None, // set by `open_inner`
            opened_with: (sketch_ram_mb, sliced_use),
            cache_mb: 0,
            uses: None,
        })
    }

    /// Counts from now on which partitions the questions of this handle use, for a store with tiers (NXDB-56): without
    /// it, a partition that only this program reads looks unused and is planned for the archive. The counts go to
    /// `tiers-uses.json` in the store folder after every 64 questions or once a minute, and when the handle is
    /// dropped. They stay across [`Store::refresh`]. A store without tiers gets no file.
    ///
    /// Security: this makes a handle that only reads write one small file, so it is off unless the operator asks for it
    /// (`--count-uses`; least privilege, NIST AC-6).
    pub fn count_uses(&mut self) {
        if self.uses.is_none() {
            self.uses = Some(std::sync::Mutex::new(tiers::UseLog::new(&self.dir)));
        }
    }

    /// Notes one question that used the partitions `parts` (index positions; each counts once).
    pub(crate) fn note_use(&self, parts: impl IntoIterator<Item = usize>) {
        if let Some(log) = &self.uses {
            let files = parts
                .into_iter()
                .filter_map(|p| self.files.get(p)?.file_name()?.to_str());
            log.lock().unwrap_or_else(|e| e.into_inner()).note(files);
        }
    }

    /// Writes the counts of [`Store::count_uses`] when the last write is a minute ago. A program that waits for questions
    /// calls it from time to time; by itself the handle only looks at the clock when a question comes. Never waits: not for
    /// another editor of the store, and not for a question that is being noted.
    pub fn write_uses_when_due(&self) {
        if let Some(Ok(mut log)) = self.uses.as_ref().map(|l| l.try_lock()) {
            log.write_when_due();
        }
    }

    /// Writes the counts of [`Store::count_uses`] now. Nothing to do without them.
    ///
    /// # Errors
    /// The folder cannot be written, or another program holds the edit lock. The counts are kept for the next try.
    pub fn flush_uses(&self) -> Result<(), String> {
        match &self.uses {
            Some(log) => log.lock().unwrap_or_else(|e| e.into_inner()).flush(tiers::USES_WAIT),
            None => Ok(()),
        }
    }

    /// Store folder.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// NXDB-46 runtime hook: the store's documents as sweep slices in the question's order, for a runtime's sweep
    /// executor. Partitions are ordered by `sweep_slices::order` (topic probability x best word run), each read
    /// through the chunk-verified reader; a partition that fails its check is skipped and named in `unreadable`.
    /// Stops at `max_docs` documents or `max_bytes` of text (caps, CWE-400).
    ///
    /// # Errors
    /// More partitions than the slice cap, or a missing partition root.
    pub fn sweep_export(&self, question: &str, max_docs: usize, max_bytes: u64) -> Result<SweepExport, String> {
        use crate::sweep_slices::{order, slices_from_index, OrderMode};
        let slices = slices_from_index(
            &self.index,
            |n| {
                self.index
                    .partitions
                    .iter()
                    .position(|p| p.name == n)
                    .map(|i| self.metas[i].root.clone())
            },
            |_| None,
        )?;
        let ord = order(&self.index, &slices, question, OrderMode::Sketch);
        let mut out = SweepExport::default();
        let mut bytes = 0u64;
        let mut used = Vec::new();
        'parts: for &i in &ord {
            used.push(i);
            // SECURITY: slices are in index order, so `i` is also the partition's file index.
            let Some(mut r) = self.open_part(i) else {
                out.unreadable.push(self.index.partitions[i].name.clone());
                continue;
            };
            let Ok(data) = read_segment(&mut r, "docs/jsonl", MAX_DOCS_BYTES) else {
                out.unreadable.push(self.index.partitions[i].name.clone());
                continue;
            };
            out.partitions_read += 1;
            for line in data.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
                let Ok(d) = serde_json::from_slice::<DocLine>(line) else {
                    continue;
                };
                bytes += d.text.len() as u64;
                if out.docs.len() >= max_docs || bytes > max_bytes {
                    out.truncated = true;
                    break 'parts;
                }
                out.docs
                    .push((format!("{}#{}", self.index.partitions[i].name, d.id), d.text));
            }
        }
        self.note_use(used);
        Ok(out)
    }

    /// Routes `q` with the hybrid router, reads the selection in probability / cost order and returns exact
    /// matches (documents containing the query's words in order). On the sketch path every selected partition is
    /// read; if none of them holds the words in this order (the word pairs were there, the phrase was not), the
    /// query falls back to the topic router (`path` = `sketch+topics`). Topic-path partitions are listed but only
    /// read when `read_topics` is set (the composer, NXDB-6, decides what to read there). At most `limit` matches.
    pub fn query(&self, q: &str, max_sketch: usize, k: usize, limit: usize, read_topics: bool) -> QueryReport {
        let (rep, used) = self.query_uncounted(q, max_sketch, k, limit, read_topics);
        self.note_use(used);
        rep
    }

    /// [`Store::query`] without noting a use ([`Store::count_uses`]); also gives the index positions of the partitions
    /// it selected, for a caller that asks several times for one question and notes one use.
    pub(crate) fn query_uncounted(
        &self,
        q: &str,
        max_sketch: usize,
        k: usize,
        limit: usize,
        read_topics: bool,
    ) -> (QueryReport, Vec<usize>) {
        let t0 = Instant::now();
        // One sketch pass decides both the selection and the path (NXDB-5c: a pass may read sliced rows).
        let (mut sel, sketch_path) = router::select_hybrid(&self.index, q, max_sketch, k);
        self.order_by_p_per_cost(&mut sel);
        let mut route_ms = t0.elapsed().as_secs_f64() * 1e3;
        let want = tokens(q);
        let t1 = Instant::now();
        let mut acc = ReadAcc::default();
        if sketch_path || read_topics {
            self.read_and_match(&sel, &want, limit, &mut acc);
        }
        let mut path = if sketch_path { "sketch" } else { "topics" };
        if sketch_path && acc.matches.is_empty() {
            // Fallback: same as the topic path, minus partitions already read.
            let t2 = Instant::now();
            let done: std::collections::HashSet<usize> = sel.iter().map(|x| x.0).collect();
            let mut tsel: Vec<(usize, f64)> = router::select(&self.index, &RouterCfg::FlatTopK { k }, q)
                .into_iter()
                .filter(|x| !done.contains(&x.0))
                .collect();
            self.order_by_p_per_cost(&mut tsel);
            route_ms += t2.elapsed().as_secs_f64() * 1e3;
            if read_topics {
                self.read_and_match(&tsel, &want, limit, &mut acc);
            }
            sel.extend(tsel);
            path = "sketch+topics";
        }
        // NXDB-38c: nothing holds the whole query as written (a plain question such as "Who is Edwin Towler?"):
        // look for its rarest run of words, within the composer's read budget and share rule.
        let mut span_words = 0;
        if acc.matches.is_empty() {
            let t2 = Instant::now();
            let spans = self.index.spans(q, max_sketch, 16, crate::compose::MIN_SPAN_SHARE);
            // Partitions already scanned: the sketch selection, and the topic selection when it was read.
            let mut done: std::collections::HashSet<usize> = if sketch_path || read_topics {
                sel.iter().map(|x| x.0).collect()
            } else {
                Default::default()
            };
            let post = if spans.is_empty() {
                Vec::new()
            } else {
                self.index.leaf_posterior(q)
            };
            route_ms += t2.elapsed().as_secs_f64() * 1e3;
            // Two budgets: partitions that are read for the first time, and partitions that were searched for other
            // words already (the whole question, or a rarer run). The second kind has to be searched again, because
            // nothing says that it does not hold THIS run; each may be used about once more (CWE-400: bounded).
            let mut left = crate::compose::DEFAULT_SPAN_READS;
            let mut again = done.len().max(crate::compose::DEFAULT_SPAN_READS);
            for sp in &spans {
                let Some(run) = want.get(sp.start..sp.end) else {
                    continue;
                };
                let mut ssel: Vec<(usize, f64)> = sp
                    .parts
                    .iter()
                    .map(|&p| (p, post[self.index.partitions[p].leaf]))
                    .collect();
                self.order_by_p_per_cost(&mut ssel);
                ssel.retain(|x| {
                    let budget = if done.contains(&x.0) { &mut again } else { &mut left };
                    let ok = *budget > 0;
                    *budget = budget.saturating_sub(1);
                    ok
                });
                self.read_and_match(&ssel, run, limit, &mut acc);
                // Listed once each, also a partition that the topic router named and nobody read.
                done.extend(ssel.iter().map(|x| x.0));
                let listed: std::collections::HashSet<usize> = sel.iter().map(|x| x.0).collect();
                sel.extend(ssel.into_iter().filter(|x| !listed.contains(&x.0)));
                if !acc.matches.is_empty() {
                    span_words = run.len();
                    path = "span";
                    break;
                }
                if left == 0 && again == 0 {
                    break;
                }
            }
        }
        let used: Vec<usize> = sel.iter().map(|x| x.0).collect();
        let cost = |p: usize| read_cost(self.class, self.index.partitions[p].bytes);
        // SECURITY: a word table block that failed its read or check made some lookups read as "absent"; the result
        // is withheld and the failure reported (fail closed, NIST SI-7).
        let router_error = self.index.word_table_error();
        if router_error.is_some() {
            acc.matches.clear();
        }
        let rep = QueryReport {
            router_error,
            path: path.to_string(),
            span_words,
            order: sel
                .iter()
                .take(64)
                .map(|(p, _)| self.index.partitions[*p].name.clone())
                .collect(),
            partitions_selected: sel.len(),
            partitions_read: acc.read,
            partitions_from_cache: acc.from_cache,
            bytes_read: acc.bytes,
            route_ms,
            read_ms: t1.elapsed().as_secs_f64() * 1e3,
            modelled_read_ms: sel.iter().map(|(p, _)| cost(*p)).sum::<f64>() * 1e3,
            matches: acc.matches,
            variant: None,
            // SECURITY: damaged partitions are reported, not hidden (fail visible, NIST SI-7 (5)).
            partitions_unreadable: acc
                .unreadable
                .iter()
                .take(64)
                .map(|p| self.index.partitions[*p].name.clone())
                .collect(),
        };
        (rep, used)
    }

    /// Sorts by probability / read cost, highest first (all partitions share one drive class here, so this is
    /// probability / size; with a placement plan the class differs per partition).
    pub(crate) fn order_by_p_per_cost(&self, sel: &mut [(usize, f64)]) {
        let cost = |p: usize| read_cost(self.class, self.index.partitions[p].bytes);
        sel.sort_by(|a, b| (b.1 / cost(b.0)).total_cmp(&(a.1 / cost(a.0))).then(a.0.cmp(&b.0)));
    }

    /// Reads partitions in the given order (chunk-verified) until `limit` matches; unreadable partitions are skipped.
    /// With a cache, a partition already parsed by any thread is reused, and concurrent requests share one read.
    fn read_and_match(&self, sel: &[(usize, f64)], want: &[String], limit: usize, acc: &mut ReadAcc) {
        let needle = cache::needle(want);
        for &(p, _) in sel {
            if acc.matches.len() >= limit {
                break;
            }
            // SECURITY: both paths read only through the chunk-verified reader, so the cache holds verified data.
            let raw = || -> Option<Vec<u8>> {
                let mut r = self.open_part(p)?;
                read_segment(&mut r, "docs/jsonl", MAX_DOCS_BYTES).ok()
            };
            // No cache, or the cache's admission rule declined this partition: stream the lines and build snippets
            // only for matches (the pre-NXDB-18 path, kept because parsing every document for reuse costs 12-16 %
            // more when nothing is reused).
            let stream = |acc: &mut ReadAcc| {
                let Some(data) = raw() else {
                    acc.failed(p);
                    return;
                };
                acc.scanned(p, data.len() as u64);
                for line in data.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
                    let Ok(d) = serde_json::from_slice::<DocLine>(line) else {
                        continue;
                    };
                    if contains_seq(&tokens(&d.text), want) {
                        acc.matches.push(Match {
                            id: d.id,
                            shard: self.index.partitions[p].name.clone(),
                            snippet: cache::snippet_for(&d.text, want),
                        });
                        if acc.matches.len() >= limit {
                            break;
                        }
                    }
                }
            };
            let Some(c) = &self.cache else {
                stream(acc);
                continue;
            };
            let part = match c.get_or_load(p, || raw().map(|d| ParsedPart::parse(&d))) {
                Lookup::Hit(part) => {
                    acc.from_cache += usize::from(!acc.seen.contains(&p));
                    part
                }
                Lookup::Loaded(part) => part,
                Lookup::Bypass => {
                    stream(acc);
                    continue;
                }
                Lookup::Unreadable => {
                    acc.failed(p);
                    continue;
                }
            };
            acc.scanned(p, part.raw_bytes);
            if let Some(n) = &needle {
                let mut found = Vec::new();
                part.find(n, limit - acc.matches.len(), &mut found);
                // The cache keeps the beginning of each text only. A match behind it is shown from the document's own
                // line, read from the file: one open for all such matches of this partition.
                let mut file: Option<Option<PartitionReader>> = None;
                for d in found {
                    let snippet = match d.snippet_of(want) {
                        Some(s) => s.to_string(),
                        None => file
                            .get_or_insert_with(|| self.open_part(p))
                            .as_mut()
                            .and_then(|r| r.read_range("docs/jsonl", d.line.0, d.line.1, MAX_DOCS_BYTES).ok())
                            .and_then(|l| serde_json::from_slice::<DocLine>(&l).ok())
                            // SECURITY: the reader checked root and chunk hashes; the id must be the one that
                            // matched. Else the beginning is shown, which came from verified data too (NIST SI-7).
                            .filter(|l| l.id == d.id)
                            .map_or_else(|| d.snippet.clone(), |l| cache::snippet_for(&l.text, want)),
                    };
                    acc.matches.push(Match {
                        id: d.id,
                        shard: self.index.partitions[p].name.clone(),
                        snippet,
                    });
                }
            }
        }
    }

    /// Opens partition `p` for reading: None when the file is missing or unreadable, or its Merkle root is not the
    /// root this store expects for it (router list, committed edits, or as found at open for a v1 router).
    ///
    /// Security: a partition swapped for another valid file, or rewritten outside teach / forget, is never served
    /// (NXDB-36; NIST SI-7, CWE-345); the query reports it in `partitions_unreadable`.
    fn open_part(&self, p: usize) -> Option<PartitionReader> {
        let (f, want) = (self.files.get(p)?, &self.metas.get(p)?.root);
        if let Some(fetch) = &self.fetcher {
            // NXDB-57: a lazy remote mirror fetches the partition on first use. SECURITY: the fetcher publishes only
            // bytes that match the signed snapshot manifest; the root check below and the chunk checks on read
            // still apply (NIST SI-7, CWE-345). A failed fetch is an unreadable partition, never a partial one.
            if !f.exists() && fetch.fetch(f, want).is_err() {
                return None;
            }
        }
        if let Ok(r) = PartitionReader::open(f) {
            if &r.manifest().root == want {
                return Some(r);
            }
        }
        // NXDB-56: a tier move since this handle opened: look the partition up at its current place. SECURITY: the
        // root check still applies there, so only the committed partition is served (NIST SI-7, CWE-345).
        let alt = tiers::relocate(&self.dir, f.file_name()?.to_str()?)?;
        if &alt == f {
            return None;
        }
        let r = PartitionReader::open(&alt).ok()?;
        (&r.manifest().root == want).then_some(r)
    }

    /// NXDB-6: reads one partition's documents with their full text through the chunk-verified reader. Returns the
    /// documents (`{id, text}` lines; other lines skipped), the segment's byte size and the partition's Merkle root
    /// (hex, for provenance), or None when the file is unreadable or fails verification. The composer needs the full
    /// text, which the NXDB-18 cache does not keep, so this path does not use the cache.
    pub(crate) fn read_docs(&self, p: usize) -> Option<PartDocs> {
        let mut r = self.open_part(p)?;
        let root = r.manifest().root.clone();
        let data = read_segment(&mut r, "docs/jsonl", MAX_DOCS_BYTES).ok()?;
        let docs = data
            .split(|b| *b == b'\n')
            .filter(|l| !l.is_empty())
            .filter_map(|l| serde_json::from_slice::<DocLine>(l).ok())
            .map(|d| (d.id, d.text, d.source))
            .collect();
        Some((docs, data.len() as u64, root))
    }

    /// Why partition `p` could not be read, for a command that needs every partition: its tier with the next step (it is
    /// in an archive, or on a warm drive that is not connected), else that it failed its check.
    pub(crate) fn unread(&self, p: usize) -> String {
        let name = &self.index.partitions[p].name;
        self.tier_hint(p)
            .unwrap_or_else(|| format!("partition {name} failed its check"))
    }

    /// The next step when the file of partition `p` is in an archive or on a warm drive that is not connected.
    pub(crate) fn tier_hint(&self, p: usize) -> Option<String> {
        tiers::unreadable_hint(&self.dir, self.files.get(p)?.file_name()?.to_str()?)
    }

    /// NXDB-57: sets the fetcher used for partition files that are not on disk (a remote snapshot mirror).
    pub fn set_fetcher(&mut self, f: std::sync::Arc<dyn PartFetch>) {
        self.fetcher = Some(f);
    }

    /// Turns the shared partition cache on with `mb` MiB (0 turns it off and drops it).
    pub fn set_cache_mb(&mut self, mb: u64) {
        self.cache_mb = mb;
        self.cache = (mb > 0).then(|| PartCache::new((mb.min(1 << 20) as usize) << 20, self.files.len()));
    }

    /// Cache counters, when the cache is on.
    pub fn cache_stats(&self) -> Option<CacheStats> {
        self.cache.as_ref().map(PartCache::stats)
    }
}

#[derive(Deserialize)]
struct DocLine {
    id: u64,
    text: String,
    /// NXDB-38: where the document came from (a normalised link or `file name[#part-N]`), shown as the citation.
    /// Optional: documents from `store build` have none.
    #[serde(default)]
    source: Option<String>,
}

/// True when `needle` appears in `hay` as consecutive words (an empty needle matches nothing). The cached path's
/// substring search on " w1 w2 " gives the same answer, because words never contain spaces.
fn contains_seq(hay: &[String], needle: &[String]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

/// What a query read so far.
#[derive(Default)]
struct ReadAcc {
    read: usize,
    from_cache: usize,
    bytes: u64,
    matches: Vec<Match>,
    /// Partitions that failed to read or verify, each named once.
    unreadable: Vec<usize>,
    /// Partitions in `read`.
    seen: std::collections::HashSet<usize>,
}

impl ReadAcc {
    /// Notes that partition `p` was searched (`bytes` of documents).
    fn scanned(&mut self, p: usize, bytes: u64) {
        self.read += usize::from(self.seen.insert(p));
        self.bytes += bytes;
    }

    /// Notes that partition `p` could not be read.
    fn failed(&mut self, p: usize) {
        if !self.unreadable.contains(&p) {
            self.unreadable.push(p);
        }
    }
}

/// Matches collected per batch query: enough to include the target when a phrase repeats in a few documents.
const MATCH_LIMIT: usize = 64;

/// Summary of a batch of known-item queries run through the live path.
#[derive(Debug, Clone, Serialize)]
pub struct BatchReport {
    pub queries: usize,
    /// Share of queries whose target document was among the matches.
    pub found: f64,
    pub sketch_path: usize,
    /// Misses where the match list was full (the phrase is in more documents than the limit) and the target was not
    /// among the first ones listed; and where the topic path was taken without reading.
    pub missed_at_limit: usize,
    pub missed_topics_unread: usize,
    /// First 20 missed query ids, for follow-up.
    pub missed_ids: Vec<String>,
    pub mean_partitions_read: f64,
    pub mean_bytes_read: f64,
    pub mean_route_ms: f64,
    pub mean_read_ms: f64,
    pub p50_total_ms: f64,
    pub p95_total_ms: f64,
    pub open_seconds: f64,
    pub sketch_mb: f64,
    pub sketches_in_ram: bool,
    /// Sliced sketch state (NXDB-5c), as `Store::sliced`.
    pub sliced: String,
    /// Sliced rows read from disk per query (disk mode), and rows that failed their check.
    pub sliced_rows_per_query: f64,
    pub sliced_read_errors: u64,
    /// Partition reads that failed (unreadable or failed their chunk check), summed over the queries.
    pub unreadable_reads: usize,
    pub drive_class: DeviceClass,
}

#[derive(Deserialize)]
struct KnownLine {
    #[serde(default)]
    id: String,
    query: String,
    target_doc: u64,
}

/// Runs known-item queries (`{query, target_doc}` JSONL, capped like router.rs query files) through `query`.
pub fn batch(
    store: &Store,
    queries: &Path,
    max_sketch: usize,
    k: usize,
    limit_queries: usize,
    read_topics: bool,
) -> Result<BatchReport, String> {
    let qs: Vec<KnownLine> = router::read_lines(queries)?;
    let qs = &qs[..qs.len().min(limit_queries)];
    let rows0 = store.index.sliced().map_or(0, |s| s.rows_read());
    let mut totals = Vec::with_capacity(qs.len());
    let (mut found, mut sk, mut parts, mut bytes, mut rms, mut dms) = (0usize, 0usize, 0.0, 0.0, 0.0, 0.0);
    let (mut at_limit, mut unread, mut missed_ids, mut bad_reads) = (0usize, 0usize, Vec::new(), 0usize);
    for q in qs {
        let r = store.query(&q.query, max_sketch, k, MATCH_LIMIT, read_topics);
        if let Some(e) = r.router_error {
            return Err(e);
        }
        let hit = r.matches.iter().any(|m| m.id == q.target_doc);
        found += hit as usize;
        if !hit {
            at_limit += (r.matches.len() >= MATCH_LIMIT) as usize;
            unread += (r.partitions_read == 0) as usize;
            if missed_ids.len() < 20 {
                missed_ids.push(q.id.chars().take(64).collect());
            }
        }
        sk += (r.path == "sketch") as usize;
        bad_reads += r.partitions_unreadable.len();
        parts += r.partitions_read as f64;
        bytes += r.bytes_read as f64;
        rms += r.route_ms;
        dms += r.read_ms;
        totals.push(r.route_ms + r.read_ms);
    }
    totals.sort_by(f64::total_cmp);
    let n = qs.len().max(1) as f64;
    let pct = |p: f64| {
        totals
            .get(((totals.len() as f64 - 1.0) * p).round() as usize)
            .copied()
            .unwrap_or(0.0)
    };
    Ok(BatchReport {
        queries: qs.len(),
        found: found as f64 / n,
        sketch_path: sk,
        missed_at_limit: at_limit,
        missed_topics_unread: unread,
        missed_ids,
        mean_partitions_read: parts / n,
        mean_bytes_read: bytes / n,
        mean_route_ms: rms / n,
        mean_read_ms: dms / n,
        p50_total_ms: pct(0.5),
        p95_total_ms: pct(0.95),
        open_seconds: store.open_seconds,
        sketch_mb: store.sketch_bytes as f64 / 1e6,
        sketches_in_ram: store.sketches_in_ram,
        sliced: store.sliced.clone(),
        sliced_rows_per_query: store.index.sliced().map_or(0.0, |s| (s.rows_read() - rows0) as f64 / n),
        sliced_read_errors: store.index.sliced().map_or(0, |s| s.read_errors()),
        unreadable_reads: bad_reads,
        drive_class: store.class,
    })
}

/// One query line for the concurrency benchmark (other keys ignored).
#[derive(Deserialize)]
struct QueryOnly {
    query: String,
}

/// Result of one concurrency run (NXDB-18): `threads` agents share one store (and its cache, if on).
#[derive(Debug, Clone, Serialize)]
pub struct ConcurrencyReport {
    pub threads: usize,
    pub queries_per_thread: usize,
    pub cache_mb: u64,
    pub read_topics: bool,
    /// Popularity skew: query i of the pool is asked with weight 1 / (i + 1)^zipf_s (0 = uniform).
    pub zipf_s: f64,
    pub pool: usize,
    pub total_queries: usize,
    pub wall_s: f64,
    /// Queries per second, all threads together.
    pub qps: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub mean_partitions_read: f64,
    /// Share of scanned partitions served by the cache.
    pub cache_share: f64,
    pub cache: Option<CacheStats>,
    pub open_seconds: f64,
}

/// xorshift64* step (sampling only; not a security RNG).
fn xs(state: &mut u64) -> u64 {
    *state ^= *state >> 12;
    *state ^= *state << 25;
    *state ^= *state >> 27;
    state.wrapping_mul(0x2545_f491_4f6c_dd1d)
}

/// Runs `threads` agents at once, each asking `per_thread` queries drawn from the first `pool` lines of `queries`
/// with Zipf(`zipf_s`) popularity (each thread its own seeded sequence, so hot queries overlap across agents).
#[allow(clippy::too_many_arguments)]
pub fn concurrency(
    store: &Store,
    queries: &Path,
    threads: usize,
    per_thread: usize,
    pool: usize,
    zipf_s: f64,
    seed: u64,
    read_topics: bool,
    max_sketch: usize,
    k: usize,
) -> Result<ConcurrencyReport, String> {
    let qs: Vec<QueryOnly> = router::read_lines(queries)?;
    let pool = pool.min(qs.len());
    if pool == 0 || threads == 0 || per_thread == 0 {
        return Err("concurrency needs at least one query, thread and query per thread".into());
    }
    // Cumulative Zipf weights over the pool.
    let mut cdf = Vec::with_capacity(pool);
    let mut acc = 0.0;
    for i in 0..pool {
        acc += 1.0 / ((i + 1) as f64).powf(zipf_s);
        cdf.push(acc);
    }
    let t0 = Instant::now();
    let per: Vec<(Vec<f64>, usize, usize)> = std::thread::scope(|sc| {
        let handles: Vec<_> = (0..threads)
            .map(|t| {
                let (cdf, qs) = (&cdf, &qs);
                sc.spawn(move || {
                    let mut st = seed ^ ((t as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15)) | 1;
                    let (mut lat, mut parts, mut cached) = (Vec::with_capacity(per_thread), 0usize, 0usize);
                    for _ in 0..per_thread {
                        let u = (xs(&mut st) >> 11) as f64 / (1u64 << 53) as f64 * acc;
                        let i = cdf.partition_point(|c| *c < u).min(pool - 1);
                        let t1 = Instant::now();
                        let r = store.query(&qs[i].query, max_sketch, k, 10, read_topics);
                        lat.push(t1.elapsed().as_secs_f64() * 1e3);
                        parts += r.partitions_read;
                        cached += r.partitions_from_cache;
                    }
                    (lat, parts, cached)
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap_or_default()).collect()
    });
    // NXDB-38i: a word table failure during the run invalidates its numbers (fail closed).
    if let Some(e) = store.index.word_table_error() {
        return Err(e);
    }
    let wall = t0.elapsed().as_secs_f64();
    let mut lat: Vec<f64> = per.iter().flat_map(|x| x.0.iter().copied()).collect();
    lat.sort_by(f64::total_cmp);
    let parts: usize = per.iter().map(|x| x.1).sum();
    let cached: usize = per.iter().map(|x| x.2).sum();
    let n = lat.len().max(1);
    let pct = |p: f64| lat.get(((n - 1) as f64 * p).round() as usize).copied().unwrap_or(0.0);
    Ok(ConcurrencyReport {
        threads,
        queries_per_thread: per_thread,
        cache_mb: store.cache_stats().map_or(0, |c| (c.cap_bytes >> 20) as u64),
        read_topics,
        zipf_s,
        pool,
        total_queries: lat.len(),
        wall_s: wall,
        qps: lat.len() as f64 / wall,
        p50_ms: pct(0.5),
        p95_ms: pct(0.95),
        mean_partitions_read: parts as f64 / n as f64,
        cache_share: if parts > 0 { cached as f64 / parts as f64 } else { 0.0 },
        cache: store.cache_stats(),
        open_seconds: store.open_seconds,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn corpus(dir: &Path) -> PathBuf {
        let docs = [
            ("A", "X", "x1", "s000", "red apple fruit sweet orchard"),
            ("A", "X", "x1", "s001", "green apple fruit sour orchard"),
            ("A", "X", "x2", "s000", "banana yellow fruit tropical"),
            ("A", "Y", "y1", "s000", "carrot root vegetable orange"),
            ("B", "Z", "z1", "s000", "river flows into the sea delta"),
            ("B", "Z", "z1", "s000", "mountain river valley stream water"),
            ("B", "Z", "z2", "s000", "desert sand dune dry heat"),
        ];
        let mut s = String::new();
        for (i, (a, b, c, sh, t)) in docs.iter().enumerate() {
            let shard = format!("{a}/{b}/{c}/{sh}");
            s.push_str(
                &serde_json::json!({"id": 100 + i, "l1": a, "l2": b, "l3": c, "shard": shard, "text": t}).to_string(),
            );
            s.push('\n');
        }
        let p = dir.join("corpus.jsonl");
        std::fs::write(&p, s).unwrap();
        p
    }

    /// NXDB-46 runtime hook: every document comes out once as `partition#id`, the answering partition first, and
    /// the caps stop the export.
    #[test]
    fn sweep_export_orders_and_caps() {
        let d = tmp("sweepexp");
        build(&corpus(&d), &d.join("store"), 4).unwrap();
        let st = Store::open(&d.join("store"), DEFAULT_SKETCH_RAM_MB).unwrap();
        let ex = st.sweep_export("mountain river valley stream", 100, 1 << 20).unwrap();
        assert_eq!(ex.docs.len(), 7);
        assert!(!ex.truncated && ex.unreadable.is_empty());
        let ids: HashSet<_> = ex.docs.iter().map(|(i, _)| i.clone()).collect();
        assert_eq!(ids.len(), 7, "each document once");
        assert!(
            ex.docs[0].1.contains("river"),
            "river partition first: {:?}",
            ex.docs[0]
        );
        let cut = st.sweep_export("apple", 3, 1 << 20).unwrap();
        assert_eq!(cut.docs.len(), 3);
        assert!(cut.truncated);
        let small = st.sweep_export("apple", 100, 40).unwrap();
        assert!(small.truncated && small.docs.len() < 7);
        let _ = std::fs::remove_dir_all(&d);
    }

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nxdb-store-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// NXDB-38i: a corpus whose word table spans several 64 KiB chunks (6,000 documents over 40,000 made-up words).
    fn wide_corpus(dir: &Path) -> PathBuf {
        let word = |mut n: u64| {
            let mut w = String::from("q");
            loop {
                w.push((b'a' + (n % 26) as u8) as char);
                n /= 26;
                if n == 0 {
                    return w;
                }
            }
        };
        let mut s = String::new();
        for i in 0..6_000u64 {
            let (a, b, c) = if i % 2 == 0 { ("A", "X", "x1") } else { ("B", "Z", "z1") };
            let text: Vec<String> = (0..12).map(|k| word((i * 7_919 + k * 104_729) % 40_000)).collect();
            let shard = format!("{a}/{b}/{c}/s00{}", i % 3);
            let line = serde_json::json!({"id": 1_000 + i, "l1": a, "l2": b, "l3": c, "shard": shard,
                "text": text.join(" ")});
            s.push_str(&line.to_string());
            s.push('\n');
        }
        let p = dir.join("wide.jsonl");
        std::fs::write(&p, s).unwrap();
        p
    }

    /// Rewrites `router.nxdbp` as a pre-38i router: the same segments and attributes without `router/word-sums`,
    /// then writes the id index for it (as a store built before 38i has).
    fn drop_word_sums(store: &Path) {
        let path = store.join("router.nxdbp");
        let mut r = PartitionReader::open(&path).unwrap();
        let m = r.manifest().clone();
        let next = store.join("router.nxdbp.next");
        let mut w = PartitionWriter::create(&next, m.chunk_bytes, 1 << 20).unwrap();
        for (k, v) in &m.attrs {
            w.set_attr(k, v);
        }
        for seg in m.segments.iter().filter(|s| s.name != WORD_SUMS_SEGMENT) {
            let b = r.read_range(&seg.name, 0, seg.length, 1 << 30).unwrap();
            w.add_segment(&seg.name, seg.kind, seg.attrs.clone(), &mut &b[..], b.len() as u64)
                .unwrap();
        }
        w.finish().unwrap();
        std::fs::rename(&next, &path).unwrap();
        std::fs::remove_file(store.join("ids.nxdbp")).unwrap();
        index_ids(store).unwrap();
    }

    #[test]
    fn lazy_router_answers_like_resident_and_fails_closed() {
        let d = tmp("lazy-router");
        let store = d.join("store");
        build(&wide_corpus(&d), &store, 4).unwrap();
        let qs: Vec<String> = std::fs::read_to_string(d.join("wide.jsonl"))
            .unwrap()
            .lines()
            .step_by(150)
            .map(|l| {
                let v: serde_json::Value = serde_json::from_str(l).unwrap();
                v["text"]
                    .as_str()
                    .unwrap()
                    .split(' ')
                    .take(3)
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .collect();
        let answers = |st: &Store| -> Vec<String> {
            qs.iter()
                .map(|q| {
                    let r = st.query(q, 64, 3, 10, true);
                    assert_eq!(r.router_error, None);
                    let c = crate::compose::compose(st, q, &crate::compose::ComposeCfg::default()).unwrap();
                    let post: Vec<u64> = st.index.leaf_posterior(q).iter().map(|p| p.to_bits()).collect();
                    let ids: Vec<u64> = r.matches.iter().map(|m| m.id).collect();
                    format!(
                        "{} {ids:?} {:?} {post:?} {}",
                        r.path,
                        r.order,
                        crate::compose::render(&c)
                    )
                })
                .collect()
        };
        // A router written by this version opens lazily: nothing of the word data is read at open.
        let lazy = Store::open(&store, 64).unwrap();
        let mut res = Store::open(&store, 64).unwrap();
        res.index.make_words_resident().unwrap();
        let (data_lazy, data_res) = (lazy.index.word_stats().3, res.index.word_stats().3);
        assert!(data_res > 4 * (64 << 10), "the test needs several chunks: {data_res}");
        assert!(data_lazy < data_res / 4, "{data_lazy} of {data_res} read at open");
        let want = answers(&res);
        assert_eq!(answers(&lazy), want);
        assert!(lazy.index.word_stats().3 <= data_res);
        assert_eq!(lazy.index.word_stats().0, res.index.word_stats().0);
        // Nothing to fold, nothing to upgrade.
        assert!(!compact(&store, false).unwrap().compacted);

        // A router from before 38i (no totals) loads the table whole, answers the same, and compaction upgrades it.
        drop_word_sums(&store);
        let old = Store::open(&store, 64).unwrap();
        assert!(old.index.word_stats().3 >= data_res);
        assert_eq!(answers(&old), want);
        drop(old);
        let rep = compact(&store, false).unwrap();
        assert!(rep.compacted);
        let up = Store::open(&store, 64).unwrap();
        assert!(up.index.word_stats().3 < data_res / 4);
        assert_eq!(answers(&up), want);
        drop(up);

        // A changed byte in the word data: the store opens, the query that needs that chunk is refused (no matches,
        // `router_error`), compose fails, and compaction refuses the store.
        let seg = PartitionReader::open(&store.join("router.nxdbp"))
            .unwrap()
            .segment("router/words")
            .unwrap()
            .clone();
        let mut bytes = std::fs::read(store.join("router.nxdbp")).unwrap();
        bytes[(seg.offset + 3 * (64 << 10) + 5) as usize] ^= 0x10;
        std::fs::write(store.join("router.nxdbp"), &bytes).unwrap();
        let st = Store::open(&store, 64).unwrap();
        let bad = qs
            .iter()
            .find(|q| st.query(q, 64, 3, 10, true).router_error.is_some())
            .expect("a query that needs the damaged chunk")
            .clone();
        let r = st.query(&bad, 64, 3, 10, true);
        assert!(r.matches.is_empty(), "{r:?}");
        assert!(r.router_error.unwrap().contains("does not match its hash"));
        assert!(crate::compose::compose(&st, &bad, &crate::compose::ComposeCfg::default()).is_err());
        drop(st);
        // Compaction reads and checks the whole table before folding edits: refused.
        let mut ed = Store::open(&store, 64).unwrap();
        ed.teach("A/X/x1", "qzzzq qyyyq fresh words", None).unwrap();
        drop(ed);
        assert!(compact(&store, false).unwrap_err().contains("does not match its hash"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn damaged_partition_is_reported_and_never_served() {
        let d = tmp("damaged");
        build(&corpus(&d), &d.join("store"), 4).unwrap();
        let st = Store::open(&d.join("store"), 64).unwrap();
        // Flip one byte of the document text inside the partition that holds "desert sand dune".
        let f = st.files[st
            .index
            .partitions
            .iter()
            .position(|p| p.name == "B/Z/z2/s000")
            .unwrap()]
        .clone();
        let mut b = std::fs::read(&f).unwrap();
        let at = b.windows(6).position(|w| w == b"desert").unwrap();
        b[at] = b'D';
        std::fs::write(&f, b).unwrap();
        let r = st.query("desert sand dune", 64, 3, 10, true);
        assert!(r.matches.is_empty());
        assert_eq!(r.partitions_unreadable, vec!["B/Z/z2/s000".to_string()]);
        // Other partitions still answer.
        assert_eq!(
            st.query("apple orchard", 64, 3, 10, true).partitions_unreadable.len(),
            0
        );
    }

    #[test]
    fn router_list_roots_swaps_strays_and_missing_files() {
        // NXDB-36: the v2 router lists every partition with its root, so the store opens without opening them; a
        // file swapped for another valid partition is reported unreadable (never served), a stray file is refused,
        // and a missing listed file keeps its position and is reported.
        let d = tmp("list");
        build(&corpus(&d), &d.join("store"), 4).unwrap();
        let st = Store::open(&d.join("store"), 64).unwrap();
        assert_eq!(st.router_format, ROUTER_FORMAT);
        let pos = |st: &Store, n: &str| st.index.partitions.iter().position(|p| p.name == n).unwrap();
        let (z1, z2) = (pos(&st, "B/Z/z1/s000"), pos(&st, "B/Z/z2/s000"));
        let (f1, f2) = (st.files[z1].clone(), st.files[z2].clone());
        let original = std::fs::read(&f2).unwrap();
        std::fs::copy(&f1, &f2).unwrap();
        for st in [
            Store::open(&d.join("store"), 64).unwrap(),
            Store::open(&d.join("store"), 0).unwrap(),
        ] {
            let r = st.query("desert sand dune", 64, 3, 10, true);
            assert!(r.matches.is_empty(), "{r:?}");
            assert!(r.partitions_unreadable.contains(&"B/Z/z2/s000".to_string()), "{r:?}");
            assert_eq!(st.query("mountain river valley", 64, 2, 10, true).matches[0].id, 105);
        }
        // The handle opened before the swap also refuses it at read time.
        assert!(st.query("desert sand dune", 64, 3, 10, true).matches.is_empty());
        std::fs::write(&f2, &original).unwrap();
        assert_eq!(
            Store::open(&d.join("store"), 64)
                .unwrap()
                .query("desert sand dune", 64, 3, 10, true)
                .matches[0]
                .id,
            106
        );
        // A stray partition file is refused.
        std::fs::copy(&f1, d.join("store/parts/p000099.nxdbp")).unwrap();
        let e = Store::open(&d.join("store"), 64).err().unwrap();
        assert!(e.contains("not part of this store"), "{e}");
        std::fs::remove_file(d.join("store/parts/p000099.nxdbp")).unwrap();
        // A missing listed file: the store opens, positions stay, the partition is reported unreadable.
        std::fs::remove_file(&f2).unwrap();
        let st3 = Store::open(&d.join("store"), 64).unwrap();
        assert_eq!(pos(&st3, "B/Z/z2/s000"), z2);
        let r = st3.query("desert sand dune", 64, 3, 10, true);
        assert!(r.partitions_unreadable.contains(&"B/Z/z2/s000".to_string()), "{r:?}");
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// C1 of the findings of 2026-12-22: such a corpus built, and then no command could open the store.
    #[test]
    fn a_corpus_with_fewer_than_two_topics_is_refused_and_leaves_no_folder() {
        let d = tmp("one-topic");
        let line = |i: u32, l3: &str| {
            let shard = format!("A/X/{l3}/s000");
            serde_json::json!({"id": i, "l1": "A", "l2": "X", "l3": l3, "shard": shard, "text": "red apple"})
                .to_string()
        };
        let (c, out) = (d.join("c.jsonl"), d.join("store"));
        for bad in [
            String::new(),
            line(0, "x1"),
            format!("{}\n{}", line(0, "x1"), line(1, "x1")),
        ] {
            std::fs::write(&c, bad).unwrap();
            let e = build(&c, &out, 4).unwrap_err();
            assert!(e.contains("at least two topics"), "{e}");
            assert!(
                !out.exists(),
                "the corrected corpus must be able to go to the same place"
            );
        }
        std::fs::write(&c, format!("{}\n{}", line(0, "x1"), line(1, "x2"))).unwrap();
        build(&c, &out, 4).unwrap();
        Store::open(&out, 64).unwrap();
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn v1_router_opens_the_same_and_compact_upgrades_it() {
        // NXDB-36: a store whose router is v1 (leaf-major topic counts, no partition list: stores built before
        // NXDB-36) opens with bit-identical scores and the same answers; `compact` rewrites it as v2.
        let d = tmp("v1");
        let c = corpus(&d);
        build(&c, &d.join("v2"), 4).unwrap();
        build(&c, &d.join("v1"), 4).unwrap();
        let dir = d.join("v1");
        let counts = router::scan_corpus(&c, |_, _, _| {}).unwrap();
        let topics = counts.encode();
        std::fs::remove_file(dir.join("router.nxdbp")).unwrap();
        let mut w = PartitionWriter::create(&dir.join("router.nxdbp"), 1 << 20, 64 * 1024).unwrap();
        w.set_attr("store_format", STORE_FORMAT);
        w.set_attr("sketch_bits", "4");
        w.set_attr("partitions", "6");
        w.add_segment(
            "router/topics",
            SegmentKind::Meta,
            BTreeMap::new(),
            &mut &topics[..],
            topics.len() as u64,
        )
        .unwrap();
        w.finish().unwrap();
        std::fs::remove_file(dir.join("ids.nxdbp")).unwrap();
        index_ids(&dir).unwrap();
        let (a, b) = (Store::open(&dir, 64).unwrap(), Store::open(&d.join("v2"), 64).unwrap());
        assert_eq!((a.router_format, b.router_format), ("nxdb-router-v1", ROUTER_FORMAT));
        let qs = [
            "mountain river valley",
            "apple orchard",
            "sweet apple from an orchard",
            "dry desert",
            "zzz",
        ];
        let same = |x: &Store, y: &Store| {
            for q in qs {
                let bits = |s: &Store| {
                    s.index
                        .leaf_log_scores(q)
                        .iter()
                        .map(|v| v.to_bits())
                        .collect::<Vec<_>>()
                };
                assert_eq!(bits(x), bits(y), "{q}");
                let (rx, ry) = (x.query(q, 64, 2, 10, true), y.query(q, 64, 2, 10, true));
                assert_eq!((rx.path, rx.order, rx.matches), (ry.path, ry.order, ry.matches), "{q}");
            }
        };
        same(&a, &b);
        drop(a);
        let rep = compact(&dir, false).unwrap();
        assert!(rep.compacted && rep.documents == 7, "{rep:?}");
        let mut up = Store::open(&dir, 64).unwrap();
        assert_eq!(up.router_format, ROUTER_FORMAT);
        same(&up, &b);
        assert!(
            !compact(&dir, false).unwrap().compacted,
            "a v2 router without edits has nothing to fold"
        );
        // The upgraded store still takes edits (its id index was rewritten for the new router).
        up.teach("B/Z/z2", "frozen tundra ice plain", Some(500)).unwrap();
        assert_eq!(up.query("frozen tundra ice", 64, 2, 10, true).matches[0].id, 500);
        up.forget(500).unwrap();
        same(&up, &b);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn build_open_query_and_parity() {
        let d = tmp("ok");
        let c = corpus(&d);
        let rep = build(&c, &d.join("store"), 4).unwrap();
        assert_eq!((rep.partitions, rep.topics, rep.documents), (6, 5, 7));
        // An existing folder is refused.
        assert!(build(&c, &d.join("store"), 4).is_err());
        let st = Store::open(&d.join("store"), 64).unwrap();
        assert!(st.sketches_in_ram);
        // Same routing as an index built straight from the corpus.
        let direct = Index::build_with(&c, 4).unwrap();
        for q in [
            "mountain river valley",
            "apple orchard",
            "sweet apple from an orchard",
            "dry desert",
        ] {
            for cfg in [
                RouterCfg::Hybrid { max_sketch: 64, k: 2 },
                RouterCfg::FlatTopK { k: 2 },
                RouterCfg::SketchAll,
            ] {
                let names = |ix: &Index| {
                    let mut v: Vec<String> = router::select(ix, &cfg, q)
                        .iter()
                        .map(|(p, _)| ix.partitions[*p].name.clone())
                        .collect();
                    v.sort();
                    v
                };
                assert_eq!(names(&st.index), names(&direct), "{q} {cfg:?}");
            }
        }
        // Exact lookup through the files.
        let r = st.query("mountain river valley", 64, 2, 10, false);
        assert_eq!(r.path, "sketch");
        assert_eq!(r.matches.len(), 1);
        assert_eq!(r.matches[0].id, 105);
        assert_eq!(r.partitions_read, 1);
        // Every word pair is in shard z1 ("mountain river" in one document, "river flows" and "flows into" in
        // another), but no document holds the phrase: the sketch path finds nothing and falls back to topics.
        let f = st.query("mountain river flows into", 64, 2, 10, false);
        assert_eq!(f.path, "sketch+topics", "{f:?}");
        assert!(f.matches.is_empty());
        // New wording: topic path, nothing read unless asked.
        let t = st.query("sweet apple from an orchard", 64, 1, 10, false);
        assert_eq!(t.path, "topics");
        assert_eq!(t.partitions_read, 0);
        assert!(t.order.iter().all(|s| s.starts_with("A/X/x1/")), "{:?}", t.order);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn cache_gives_the_same_matches() {
        let d = tmp("cache");
        let c = corpus(&d);
        build(&c, &d.join("store"), 4).unwrap();
        let queries = [
            "mountain river valley",
            "apple orchard",
            "fruit",
            "river flows into the sea",
            "sweet apple from an orchard",
            "dry desert",
            "nothing like this",
        ];
        // (path, matches as (id, shard, snippet), partitions read) per query.
        type Answer = (String, Vec<(u64, String, String)>, usize);
        let run = |st: &Store| -> Vec<Answer> {
            queries
                .iter()
                .map(|q| {
                    let r = st.query(q, 64, 3, 10, true);
                    let m = r
                        .matches
                        .iter()
                        .map(|m| (m.id, m.shard.clone(), m.snippet.clone()))
                        .collect();
                    (r.path, m, r.partitions_read)
                })
                .collect()
        };
        let plain = Store::open(&d.join("store"), 64).unwrap();
        let want = run(&plain);
        assert!(plain.cache_stats().is_none());
        // A roomy cache (every partition kept) and the smallest cache (1 MiB, still roomy here) answer the same,
        // twice: once loading, once from the cache.
        let mut cached = Store::open(&d.join("store"), 64).unwrap();
        cached.set_cache_mb(1);
        assert_eq!(run(&cached), want);
        assert_eq!(run(&cached), want);
        let s = cached.cache_stats().unwrap();
        assert!(s.hits > 0 && s.misses > 0 && s.resident_bytes <= s.cap_bytes, "{s:?}");
        // The second pass came from the cache.
        let again = cached.query("apple orchard", 64, 3, 10, true);
        assert_eq!(again.partitions_from_cache, again.partitions_read);
        // A full cache that sends partitions around itself (admission) still answers the same.
        let mut tight = Store::open(&d.join("store"), 64).unwrap();
        tight.cache = Some(PartCache::new(1, tight.files.len()));
        assert_eq!(run(&tight), want);
        tight.cache = Some(PartCache::new(600, tight.files.len()));
        assert_eq!(run(&tight), want);
        assert_eq!(run(&tight), want);
        let s = tight.cache_stats().unwrap();
        assert!(s.bypassed > 0 && s.hits > 0, "{s:?}");
        // Turning it off drops it.
        cached.set_cache_mb(0);
        assert!(cached.cache_stats().is_none());
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// A plain question finds the text also when partitions were read for the whole question before (B10), with and
    /// without the cache, and a match behind the first 200 characters is shown.
    #[test]
    fn a_plain_question_finds_its_run_in_partitions_read_before() {
        let d = tmp("runs");
        let filler = "The harbour master keeps a daily log of tides and ships. ".repeat(6);
        let mut s = String::new();
        for (i, (l3, t)) in [
            (
                "x1",
                format!("{filler}Captain Edwin Towler repaired the northern lighthouse."),
            ),
            ("x1", "green apple fruit sour orchard".to_string()),
            ("z1", "mountain river valley stream water".to_string()),
        ]
        .iter()
        .enumerate()
        {
            let shard = format!("A/B/{l3}/s000");
            s.push_str(
                &serde_json::json!({"id": i, "l1": "A", "l2": "B", "l3": l3, "shard": shard, "text": t}).to_string(),
            );
            s.push('\n');
        }
        std::fs::write(d.join("corpus.jsonl"), s).unwrap();
        build(&d.join("corpus.jsonl"), &d.join("store"), 4).unwrap();
        let mut st = Store::open(&d.join("store"), 64).unwrap();
        let q = "Who is Edwin Towler, please?";
        for cache in [0, 8, 8] {
            if cache > 0 && st.cache_stats().is_none() {
                st.set_cache_mb(cache);
            }
            for read_topics in [false, true] {
                let r = st.query(q, 64, 20, 10, read_topics);
                assert_eq!((r.path.as_str(), r.matches.len()), ("span", 1), "{r:?}");
                assert_eq!(r.matches[0].id, 0);
                let m = &r.matches[0].snippet;
                assert!(
                    m.starts_with("... ") && m.ends_with("Edwin Towler repaired the northern lighthouse."),
                    "{m}"
                );
                // Each partition is counted and listed once, however often it was searched.
                assert!(r.partitions_read <= r.partitions_selected && r.partitions_from_cache <= r.partitions_read);
                let distinct: std::collections::BTreeSet<&String> = r.order.iter().collect();
                assert_eq!(distinct.len(), r.order.len(), "{:?}", r.order);
            }
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn ram_cap_and_tampering() {
        let d = tmp("cap");
        let c = corpus(&d);
        build(&c, &d.join("store"), 4).unwrap();
        // RAM cap 0: sketches dropped, topics path, still finds the document when topics are read.
        let st = Store::open(&d.join("store"), 0).unwrap();
        assert!(!st.sketches_in_ram);
        let r = st.query("mountain river valley", 64, 2, 10, true);
        assert_eq!(r.path, "topics");
        assert!(r.matches.iter().any(|m| m.id == 105));
        // A partition whose sketch bytes were changed on disk is refused at open (chunk hash).
        let p = d.join("store/parts").join(part_file(0));
        let at = PartitionReader::open(&p)
            .unwrap()
            .segment("router/sketch")
            .unwrap()
            .offset as usize;
        let mut bytes = std::fs::read(&p).unwrap();
        bytes[at] ^= 0xff;
        std::fs::write(&p, &bytes).unwrap();
        assert!(Store::open(&d.join("store"), 64).is_err());
        // Only `p` + 6 digits + `.nxdbp` names are opened.
        assert!(!is_part_file("../evil.nxdbp") && !is_part_file("p00000.nxdbp") && is_part_file("p000000.nxdbp"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn sliced_sketch_parity_stale_and_tamper() {
        // NXDB-5c: the sliced sketch gives the same candidates and answers as the per-partition sketches, in RAM
        // and from disk; a file from another store state is refused; a changed row is caught and recall kept.
        let d = tmp("sliced");
        let c = corpus(&d);
        let sd = d.join("store");
        build(&c, &sd, 4).unwrap();
        // Auto with no sliced file: sketches over the cap fall back to topics as before.
        assert_eq!(Store::open(&sd, 0).unwrap().sliced, "none");
        assert_eq!(Store::open_with(&sd, 0, SlicedUse::OneShot).unwrap().sliced, "none");
        assert!(Store::open_with(&sd, 0, SlicedUse::Disk).err().is_some());
        let qs = [
            "mountain river valley",
            "red apple fruit",
            "apple fruit",
            "river flows into",
            "no such words here",
            "banana",
            "",
        ];
        for max_groups in [1, 4, 64] {
            let _ = std::fs::remove_file(sd.join(crate::sliced::SLICED_FILE));
            let rep = crate::sliced::build(&sd, max_groups).unwrap();
            assert_eq!(rep.partitions, 6);
            assert!(crate::sliced::build(&sd, max_groups).is_err(), "no overwrite");
            let per = Store::open_with(&sd, 64, SlicedUse::Off).unwrap();
            assert_eq!(per.sliced, "unused");
            let ram = Store::open_with(&sd, 0, SlicedUse::Ram).unwrap();
            let disk = Store::open_with(&sd, 0, SlicedUse::Disk).unwrap();
            let auto = Store::open(&sd, 0).unwrap();
            assert_eq!(
                (ram.sliced.as_str(), disk.sliced.as_str(), auto.sliced.as_str()),
                ("ram", "disk", "disk")
            );
            // Auto prefers the sliced sketch in RAM when it fits the cap.
            let auto64 = Store::open(&sd, 64).unwrap();
            assert_eq!(auto64.sliced, "ram");
            assert!(!auto64.sketches_in_ram);
            assert!(ram.index.sketches_ready() && disk.index.sketches_ready());
            // NXDB-36: one-shot reads the sliced rows from disk even when they would fit in RAM.
            let one = Store::open_with(&sd, 64, SlicedUse::OneShot).unwrap();
            assert_eq!(one.sliced, "disk");
            for q in qs {
                let want = per.index.sketch_pass(q, None);
                assert_eq!(one.index.sketch_pass(q, None), want, "{q}");
                assert_eq!(ram.index.sketch_pass(q, None), want, "{q}");
                assert_eq!(disk.index.sketch_pass(q, None), want, "{q}");
                assert_eq!(
                    disk.index.sketch_pass(q, Some(&[1, 4, 5])),
                    per.index.sketch_pass(q, Some(&[1, 4, 5]))
                );
                let (a, b) = (per.query(q, 64, 2, 10, false), disk.query(q, 64, 2, 10, false));
                assert_eq!((a.path, a.matches), (b.path, b.matches), "{q}");
            }
            assert!(disk.index.sliced().unwrap().rows_read() > 0);
        }
        // A sliced file from another store state is refused (stale), never trusted.
        let d2 = tmp("sliced2");
        let mut text = std::fs::read_to_string(&c).unwrap();
        text.push_str(
            &serde_json::json!({"id": 999, "l1": "B", "l2": "Z", "l3": "z2", "shard": "B/Z/z2/s000", "text": "oasis palm"})
                .to_string(),
        );
        text.push('\n');
        std::fs::write(d2.join("corpus.jsonl"), text).unwrap();
        build(&d2.join("corpus.jsonl"), &d2.join("store"), 4).unwrap();
        std::fs::copy(
            sd.join(crate::sliced::SLICED_FILE),
            d2.join("store").join(crate::sliced::SLICED_FILE),
        )
        .unwrap();
        let e = Store::open_with(&d2.join("store"), 0, SlicedUse::Disk).err().unwrap();
        assert!(e.contains("stale"), "{e}");
        assert!(Store::open(&d2.join("store"), 0)
            .unwrap()
            .sliced
            .starts_with("not used: stale"));
        // With room for the per-partition sketches, Auto loads those instead.
        let fb = Store::open(&d2.join("store"), 64).unwrap();
        assert!(
            fb.sliced.starts_with("unused: stale") && fb.sketches_in_ram,
            "{}",
            fb.sliced
        );
        let fb1 = Store::open_with(&d2.join("store"), 64, SlicedUse::OneShot).unwrap();
        assert!(
            fb1.sliced.starts_with("unused: stale") && fb1.sketches_in_ram,
            "{}",
            fb1.sliced
        );
        assert!(fb
            .query("oasis palm", 64, 2, 10, false)
            .matches
            .iter()
            .any(|m| m.id == 999));
        // A changed row: RAM mode refuses at open; disk mode counts the error and keeps every partition.
        let f = sd.join(crate::sliced::SLICED_FILE);
        let mut bytes = std::fs::read(&f).unwrap();
        let n = bytes.len();
        bytes[n - 1] ^= 0x01;
        std::fs::write(&f, &bytes).unwrap();
        assert!(Store::open_with(&sd, 0, SlicedUse::Ram).err().is_some());
        let disk = Store::open_with(&sd, 0, SlicedUse::Disk).unwrap();
        let r = disk.query("mountain river valley", 64, 2, 10, false);
        assert!(r.matches.iter().any(|m| m.id == 105));
        assert!(disk.index.sliced().unwrap().read_errors() > 0);
        std::fs::remove_dir_all(&d).unwrap();
        std::fs::remove_dir_all(&d2).unwrap();
    }

    #[test]
    fn encodings_round_trip_and_refuse_garbage() {
        let d = tmp("enc");
        let c = corpus(&d);
        let tc = scan_corpus(&c, |_, _, _| {}).unwrap();
        assert_eq!(TopicCounts::decode(&tc.encode()).unwrap(), tc);
        let mut bad = tc.encode();
        bad.push(0);
        assert!(TopicCounts::decode(&bad).is_err());
        assert!(TopicCounts::decode(&tc.encode()[..20]).is_err());
        let b = sketch_of(&[b"a b".to_vec(), b"c d".to_vec()], 4);
        let rt = router::Bloom::from_bytes(&b.to_bytes()).unwrap();
        assert!(rt.contains(b"a b") && rt.contains(b"c d"));
        let mut bb = b.to_bytes();
        bb[16] = 0; // k = 0
        assert!(router::Bloom::from_bytes(&bb).is_err());
        assert!(router::Bloom::from_bytes(&b.to_bytes()[..24]).is_err()); // truncated bit words
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn nxdb21_lean_mathlib_categorized_store_query() {
        let d = tmp("lean_mathlib");
        let docs = [
            (
                1u64,
                "Mathlib",
                "Algebra",
                "Ring",
                "s000",
                "theorem ring_comm_add (a b : R) : a + b = b + a := add_comm a b",
            ),
            (
                2,
                "Mathlib",
                "Topology",
                "Compact",
                "s000",
                "theorem isCompact_univ_iff : IsCompact (univ : Set X) <-> CompactSpace X",
            ),
            (
                3,
                "Mathlib",
                "Analysis",
                "Measure",
                "s000",
                "theorem lintegral_add_left (f g : alpha -> ENNReal) : integral (f + g) = integral f + integral g",
            ),
            (
                4,
                "Mathlib",
                "NumberTheory",
                "Zeta",
                "s000",
                "theorem riemannZeta_eulerProduct_tprod : riemannZeta s = tprod p",
            ),
        ];
        let mut s = String::new();
        for (id, a, b, c, sh, t) in docs {
            s.push_str(&serde_json::json!({"id": id, "l1": a, "l2": b, "l3": c, "shard": format!("{a}/{b}/{c}/{sh}"), "text": t}).to_string());
            s.push('\n');
        }
        let corpus_path = d.join("lean.jsonl");
        std::fs::write(&corpus_path, s).unwrap();
        let store_dir = d.join("store");
        build(&corpus_path, &store_dir, 4).unwrap();
        let st = Store::open(&store_dir, 64).unwrap();
        let r1 = st.query("riemannZeta eulerProduct tprod", 64, 2, 10, false);
        assert!(r1.matches.iter().any(|m| m.id == 4));
        let r2 = st.query("isCompact_univ_iff CompactSpace", 64, 2, 10, false);
        assert!(r2.matches.iter().any(|m| m.id == 2));
        std::fs::remove_dir_all(&d).unwrap();
    }
}

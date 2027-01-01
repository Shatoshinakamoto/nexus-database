// =============================================================================
// File: crates/nxdb/src/lineage.rs
// Purpose: NXDB-47, "Merge" and "Grow" with the store (MODEL-BUILDING-TERMS-PLAN names: Build lane = Merge, Grow,
//          Bundle, Bake, Carve). A model built from other models is written as a new model folder that KEEPS ITS
//          UNCHANGED PARTITIONS BY REFERENCE: the new `model.nxdbp` (schema, metadata, padding) and `lineage.nxdbp`
//          are written, every partition that is byte-identical to a source's is not copied but named in the lineage
//          record by its partition root, and only new or changed tensors are written (like `grow_nxm` linked
//          generations in nexus-engine). Built here:
//            * grow_depth   stack layer ranges of one or more same-family models (SOLAR-style depth up-scaling).
//                           Every layer partition is shared with its source layer, so no new tensor bytes are
//                           written at all, only metadata (schema, lineage).
//            * merge_linear a weighted average of 2..8 same-shape models of F32 / F16 / BF16 tensors. Partitions that
//                           are identical in every source are shared; the others are written blended. A quantised
//                           tensor is refused unless it is byte-identical in every source.
//          Recorded but NOT built (study only, docs/features/lineage.md section 6): TIES merge, widen, moe (Net2Net
//          neuron copy and expert up-cycling need dequantise / requantise rules and a router that only a runtime
//          check can judge), Bundle (a heterogeneous container, engine-side), Bake and Carve (engine-side).
//          Deterministic merge algorithm (the reference the tests check against): weights are normalised to sum 1;
//          per element, if every source holds the same bits the element is copied unchanged (identity rule, so
//          merging identical parts is exact); otherwise result = round_to_type(round_to_f32(sum_i w_i * x_i)) with
//          the sum taken in f64 in source order and round-to-nearest-even at each rounding; a non-finite result is
//          an error.
//          A merge can also be kept as a recipe (NXDB-83): only `lineage.nxdbp`, with the root and the SHA-256 the
//          merged model will have. Both are computed by streaming the blend through the hash, so no tensor touches the
//          disk; `materialize_recipe` builds the model from the same sources and must reach the same root.
//          Results measured on the output or its sources are kept in the record (NXDB-73, lineage_evidence.rs).
// Inputs:  source model folders (UNTRUSTED partitions, opened with `Model::open`: strict schema, every chunk read is
//          verified), recipes from elsewhere (UNTRUSTED), growth caps (growth_caps.rs), benchmark evidence,
//          operator-chosen destination, weights and layer ranges.
// Outputs: a new model folder (never overwrites) plus a JSON report of numbers (bytes written, shared, full copy).
//          The model opens with `open_composed(dest, sources)`, which re-checks the lineage record.
// Security controls:
//   - Caps before writes (NIST SC-5, CWE-400): parameters, new bytes, storage and free-disk floor are checked by
//     `GrowthCaps::check` BEFORE the first byte is written; a refusal leaves no folder.
//   - By-reference integrity (NIST SI-7, CWE-345): a shared partition is named by its Merkle root; `open_composed`
//     opens each source (its model root must equal the recorded one), opens each shared partition and requires its
//     root to equal the recorded root. Every chunk read afterwards is verified against that partition's manifest.
//   - Kinship check (measured 2026-11-29 in nexus-engine: unrelated parents with weight cosine 0.45 gave 0/8
//     answers): sources must agree on shapes, and their sampled weight cosine must reach 0.8 (the engine's
//     KINSHIP_MIN); a source with no comparable tensor is refused as not comparable (fail closed).
//   - No paths in records (CWE-200, CWE-22): sources are named by model root and partition root, never by path;
//     partition paths come from the allow-list pattern; the lineage text is capped at 16 MiB and strict-parsed.
//   - Writes go to a new folder, removed on any failure; partitions are published no-clobber (partition.rs).
//   - Licences: lineage moves bytes by reference; it does not change a model's licence. Never commit weights.
// Dependencies: model.rs, partition.rs, growth_caps.rs; serde, serde_json, sha2 (pinned). No new dependency.
// =============================================================================

use crate::growth_caps::{free_disk_bytes, GrowthCaps, Planned};
use crate::lineage_evidence::{self as evidence, sha_ok, subject_source, EvidenceLine, ResultComparison, ResultRec};
use crate::model::{
    check_schema, layer_part, segment_names, split_block, valid_part, write_schema_partition, Kv, Model, Schema,
    TensorRec, TensorSource, MODEL_FILE,
};
use crate::partition::{PartitionReader, PartitionWriter, SegmentKind};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// Format name of a lineage record.
pub const LINEAGE_FORMAT: &str = "nxdb-lineage-v1";
/// File of the lineage record inside a composed model folder.
pub const LINEAGE_FILE: &str = "lineage.nxdbp";
const LINEAGE_SEGMENT: &str = "lineage/json";
/// Benchmark results and the output file's SHA-256 have a segment and an attribute of their own: programs that do not
/// know them still open the model.
const RESULTS_SEGMENT: &str = "results/json";
const OUTPUT_SHA_ATTR: &str = "output_sha256";
const MAX_RESULTS_JSON: u64 = 2 << 20;
const MAX_LINEAGE_JSON: u64 = 16 << 20;
const MAX_SOURCES: usize = 8;
const MAX_SHARED: usize = 200_000;
/// Smallest mean weight cosine of a source with the first source (nexus-engine `KINSHIP_MIN`, measured there).
pub const KINSHIP_MIN: f64 = 0.8;
const KINSHIP_LAYERS: u32 = 8;
const KINSHIP_ROWS: u64 = 256;
/// GGML element types the merge may blend.
const T_F32: u32 = 0;
const T_F16: u32 = 1;
const T_BF16: u32 = 30;
/// Bytes a blend step handles at once (a multiple of 4, so whole elements of every blendable type).
const BLEND_BLOCK: usize = 1 << 20;

/// How a model was built from others.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Method {
    MergeLinear,
    GrowDepth,
}

/// One source, named by roots only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceRec {
    pub model_root: String,
    pub source_sha256: String,
    pub layers: u32,
    pub family: Option<String>,
}

/// A partition kept by reference: `part` of the new model is `from_part` of source `from`, root `root`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedPart {
    pub part: String,
    pub from: usize,
    pub from_part: String,
    pub root: String,
}

/// Weight kinship of one source with source 0 (mean cosine over `tensors` sampled tensors).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KinshipRec {
    pub source: usize,
    pub cosine: f64,
    pub tensors: usize,
}

/// One depth segment: layers `[from, to)` of source `source`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DepthSeg {
    pub source: usize,
    pub from: u32,
    pub to: u32,
}

/// Maximum number of evidence records stored on one lineage record (CWE-400).
pub const MAX_EVIDENCE_RECORDS: usize = 256;

/// NXDB-73 / NXDB-78: a count of passed items for the output or one source, written by a check of this machine (the
/// engine's merge probe). Benchmark results have a record of their own, [`ResultRec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceRec {
    pub kind: String,
    /// `output` or `source:<number>`.
    pub subject: String,
    /// SHA-256 of whatever the check wrote down.
    pub record_sha256: String,
    pub signer: String,
    /// The name must say everything that has to be equal for a fair comparison, apart from the number of items.
    pub benchmark: String,
    pub score: u32,
    pub items: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distillation_id: Option<String>,
}

/// The output beside its best source on one benchmark with the same number of items (NXDB-73).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BenchmarkComparison {
    pub benchmark: String,
    pub output_score: Option<u32>,
    pub output_items: Option<u32>,
    pub best_source_score: Option<u32>,
    pub best_source_items: Option<u32>,
    pub regressed_below_best_source: bool,
}

/// All comparisons a lineage record allows; `regressed_below_best_source` when any of them went down.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EvidenceComparison {
    pub regressed_below_best_source: bool,
    pub benchmarks: Vec<BenchmarkComparison>,
    pub results: Vec<ResultComparison>,
}

/// Report returned by `nxdb lineage kinship A B` (NXDB-84).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct KinshipFolderReport {
    pub model_a_root: String,
    pub model_b_root: String,
    pub cosine: f64,
    pub tensors: usize,
    pub min_cosine: f64,
    /// A linear merge takes the two models: related weights, the same shapes, and no metadata difference that a merge
    /// refuses.
    pub compatible: bool,
    /// Metadata keys in which the models differ and which a merge takes only with `--soft-metadata` (then from the first
    /// source). Empty when the option is not needed.
    pub soft_metadata_keys: Vec<String>,
    /// Why a merge would refuse the pair (its own message); absent when `compatible`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refused_because: Option<String>,
}

/// The lineage record of a composed model (`lineage.nxdbp`, segment `lineage/json`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lineage {
    pub format: String,
    pub method: Method,
    pub sources: Vec<SourceRec>,
    /// Merge weights as given after normalisation (empty for grow).
    pub weights: Vec<f64>,
    /// Depth segments in output order (empty for merge).
    pub segments: Vec<DepthSeg>,
    pub kinship: Vec<KinshipRec>,
    /// Root of the new `model.nxdbp`: the output root.
    pub output_model_root: String,
    pub shared: Vec<SharedPart>,
    pub written: Vec<String>,
    pub parameters: u64,
    /// Merge with [`MergeOptions::soft_metadata`]: the non-`general.*` metadata keys whose values differed between
    /// the sources; the output carries source 0's values. Empty (and absent from the record) otherwise, so records
    /// written before 2026-12-22 read unchanged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub metadata_from_first: Vec<String>,
    /// NXDB-73 / NXDB-78: Bounded evidence records (benchmarks, host cards, distillation IDs) for output and sources.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<EvidenceRec>,
    /// NXDB-83: this folder is a recipe: the model itself is not here until [`materialize_recipe`] builds it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub recipe_only: bool,
    /// NXDB-73: benchmark results of the output and its sources (kept beside this record, not in its JSON).
    #[serde(skip)]
    pub results: Vec<ResultRec>,
    /// SHA-256 of the output as a GGUF file (what `lineage export` writes); `None` in records from before 2026-12-26.
    #[serde(skip)]
    pub output_sha256: Option<String>,
}

/// Key of one comparison row in [`Lineage::evaluate_evidence`]: the benchmark's name and its number of items.
type BenchmarkKey<'a> = (&'a str, u32);

/// The two sides of one comparison row: the output's best score and the best source's best score.
type BestScores = (Option<u32>, Option<u32>);

impl Lineage {
    /// Sets the output beside its best source, benchmark by benchmark (NXDB-73).
    ///
    /// Accuracy (CWE-682): only what was measured the same way is compared: an [`EvidenceRec`] with one of the same
    /// benchmark and number of items, a [`ResultRec`] with one of the same benchmark, version and settings. Anything
    /// else gets a row of its own, with the other side empty.
    pub fn evaluate_evidence(&self) -> EvidenceComparison {
        // One row per (benchmark, items): the output's best score and the best source's best score.
        let mut rows: BTreeMap<BenchmarkKey<'_>, BestScores> = BTreeMap::new();
        for e in &self.evidence {
            let row = rows.entry((&e.benchmark, e.items)).or_default();
            let side = if e.subject == "output" { &mut row.0 } else { &mut row.1 };
            *side = (*side).max(Some(e.score));
        }
        let benchmarks: Vec<BenchmarkComparison> = rows
            .into_iter()
            .map(|((benchmark, items), (out, best))| BenchmarkComparison {
                benchmark: benchmark.into(),
                output_score: out,
                output_items: out.map(|_| items),
                best_source_score: best,
                best_source_items: best.map(|_| items),
                regressed_below_best_source: out.zip(best).is_some_and(|(o, b)| o < b),
            })
            .collect();
        let results = evidence::compare(&self.results);
        EvidenceComparison {
            regressed_below_best_source: benchmarks.iter().any(|b| b.regressed_below_best_source)
                || results.iter().any(|r| r.regressed_below_best_source),
            benchmarks,
            results,
        }
    }

    /// The SHA-256 of each source's model file, in lineage order.
    fn source_files(&self) -> Vec<&str> {
        self.sources.iter().map(|s| s.source_sha256.as_str()).collect()
    }
}

/// Options of [`merge_linear_with`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MergeOptions {
    /// Lets the sources differ in "soft" metadata only: `tokenizer.chat_template` and `<arch>.context_length`
    /// (`general.*` may always differ). Everything that changes how the weights are read (shapes, types, vocabulary,
    /// merges, rope, norms, heads) must still be equal. Off by default. Real same-parent pairs need it: Qwen2.5 0.5B
    /// Instruct and Qwen2.5 Coder 0.5B Instruct differ only in their chat template and context length.
    pub soft_metadata: bool,
    /// NXDB-83: write only the recipe (`lineage.nxdbp`). The blend is streamed through the hash, not to the disk.
    pub recipe_only: bool,
}

/// Caps and the numbers a growth step is checked with.
pub struct Limits<'a> {
    pub caps: &'a GrowthCaps,
    /// Bytes already counted against the storage cap (other generations).
    pub existing_bytes: u64,
    /// Free bytes on the destination volume; `None` reads them from the destination's parent folder.
    pub free_override: Option<u64>,
}

/// What a build wrote, measured.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct BuildReport {
    pub method: Method,
    pub layers: u32,
    pub parameters: u64,
    /// Bytes this build put on disk (every file of the new folder, including the fixed manifest reserves of
    /// `model.nxdbp`, `lineage.nxdbp` and each written partition: a fixed overhead, about 64 KiB per file).
    pub bytes_written: u64,
    /// Tensor payload bytes this build wrote (segments of written partitions): 0 for a depth grow.
    pub tensor_bytes_written: u64,
    /// Tensor payload bytes of the whole composed model: what a full copy would write.
    pub tensor_bytes_total: u64,
    /// Bytes of partitions kept by reference.
    pub bytes_shared: u64,
    /// Size of the model as a GGUF file: what a full copy would write.
    pub full_copy_bytes: u64,
    pub shared_parts: usize,
    pub written_parts: usize,
    pub output_root: String,
}

// ----------------------------------------------------------------------------------------------------------------
// Element codecs (the deterministic merge rule)
// ----------------------------------------------------------------------------------------------------------------

/// f32 -> f16 bits, round to nearest even; overflow gives infinity (the caller refuses non-finite results first).
pub fn f32_to_f16(x: f32) -> u16 {
    let b = x.to_bits();
    let s = ((b >> 16) & 0x8000) as u16;
    let e = ((b >> 23) & 0xff) as i32;
    let m = b & 0x7f_ffff;
    if e == 0xff {
        return s | 0x7c00 | if m != 0 { 0x200 } else { 0 };
    }
    let ne = e - 127 + 15;
    if ne >= 0x1f {
        return s | 0x7c00;
    }
    if ne <= 0 {
        if ne < -10 {
            return s;
        }
        let m24 = m | 0x80_0000;
        let shift = (14 - ne) as u32;
        let mut h = (m24 >> shift) as u16;
        let rem = m24 & ((1 << shift) - 1);
        let half = 1u32 << (shift - 1);
        if rem > half || (rem == half && h & 1 == 1) {
            h += 1;
        }
        return s | h;
    }
    let mut h = (((ne as u32) << 10) | (m >> 13)) as u16;
    let rem = m & 0x1fff;
    if rem > 0x1000 || (rem == 0x1000 && h & 1 == 1) {
        h += 1;
    }
    s | h
}

/// f16 bits -> f32 (exact).
pub fn f16_to_f32(h: u16) -> f32 {
    let s = ((h as u32) & 0x8000) << 16;
    let e = ((h >> 10) & 0x1f) as u32;
    let m = (h & 0x3ff) as u32;
    let bits = match (e, m) {
        (0, 0) => s,
        (0, _) => {
            // Subnormal: normalise.
            let mut e2 = 127 - 15 + 1;
            let mut m2 = m;
            while m2 & 0x400 == 0 {
                m2 <<= 1;
                e2 -= 1;
            }
            s | ((e2 as u32) << 23) | ((m2 & 0x3ff) << 13)
        }
        (0x1f, _) => s | 0x7f80_0000 | (m << 13),
        _ => s | ((e + 127 - 15) << 23) | (m << 13),
    };
    f32::from_bits(bits)
}

/// f32 -> bf16 bits, round to nearest even (NaN stays NaN).
pub fn f32_to_bf16(x: f32) -> u16 {
    let b = x.to_bits();
    if x.is_nan() {
        return ((b >> 16) | 0x40) as u16;
    }
    let lsb = (b >> 16) & 1;
    ((b.wrapping_add(0x7fff + lsb)) >> 16) as u16
}

fn bf16_to_f32(h: u16) -> f32 {
    f32::from_bits((h as u32) << 16)
}

fn elem_size(ty: u32) -> Option<usize> {
    match ty {
        T_F32 => Some(4),
        T_F16 | T_BF16 => Some(2),
        _ => None,
    }
}

fn decode(ty: u32, b: &[u8]) -> f64 {
    match ty {
        T_F32 => f32::from_le_bytes([b[0], b[1], b[2], b[3]]) as f64,
        T_F16 => f16_to_f32(u16::from_le_bytes([b[0], b[1]])) as f64,
        _ => bf16_to_f32(u16::from_le_bytes([b[0], b[1]])) as f64,
    }
}

/// Blends one block of equal-length source blocks into `out` by the deterministic rule in the file header.
///
/// # Errors
/// A non-finite result (CWE-682): a merge never writes NaN or infinity it made itself.
pub fn blend_block(ty: u32, blocks: &[&[u8]], weights: &[f64], out: &mut Vec<u8>) -> Result<(), String> {
    let es = elem_size(ty).ok_or("tensor type cannot be blended")?;
    let n = blocks[0].len() / es;
    out.clear();
    out.reserve(blocks[0].len());
    for j in 0..n {
        let at = j * es;
        let first = &blocks[0][at..at + es];
        // Identity rule: all sources agree bitwise, the element is copied (exact; also keeps NaN payloads of inputs).
        if blocks.iter().all(|b| &b[at..at + es] == first) {
            out.extend_from_slice(first);
            continue;
        }
        let mut acc = 0f64;
        for (b, w) in blocks.iter().zip(weights) {
            acc += w * decode(ty, &b[at..at + es]);
        }
        let r = acc as f32;
        if !acc.is_finite() || !r.is_finite() {
            return Err("merge produced a non-finite value".into());
        }
        match ty {
            T_F32 => out.extend_from_slice(&r.to_le_bytes()),
            T_F16 => {
                let h = f32_to_f16(r);
                if h & 0x7c00 == 0x7c00 {
                    return Err("merge produced a value outside the f16 range".into());
                }
                out.extend_from_slice(&h.to_le_bytes());
            }
            _ => out.extend_from_slice(&f32_to_bf16(r).to_le_bytes()),
        }
    }
    Ok(())
}

/// A `Read` that yields one blended segment block by block (so the writer never holds a whole tensor).
struct BlendReader<'a> {
    readers: &'a mut [PartitionReader],
    name: String,
    ty: u32,
    weights: &'a [f64],
    len: u64,
    pos: u64,
    buf: Vec<u8>,
    at: usize,
}

impl<'a> BlendReader<'a> {
    fn new(readers: &'a mut [PartitionReader], name: String, ty: u32, weights: &'a [f64], len: u64) -> Self {
        BlendReader {
            readers,
            name,
            ty,
            weights,
            len,
            pos: 0,
            buf: Vec::new(),
            at: 0,
        }
    }
}

impl Read for BlendReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.at == self.buf.len() {
            if self.pos == self.len {
                return Ok(0);
            }
            let n = (self.len - self.pos).min(BLEND_BLOCK as u64);
            let io = |m: String| std::io::Error::other(m);
            let mut blocks = Vec::with_capacity(self.readers.len());
            for r in self.readers.iter_mut() {
                blocks.push(
                    r.read_range(&self.name, self.pos, n, BLEND_BLOCK as u64)
                        .map_err(|e| io(e.to_string()))?,
                );
            }
            let refs: Vec<&[u8]> = blocks.iter().map(Vec::as_slice).collect();
            blend_block(self.ty, &refs, self.weights, &mut self.buf).map_err(io)?;
            self.pos += n;
            self.at = 0;
        }
        let k = (self.buf.len() - self.at).min(out.len());
        out[..k].copy_from_slice(&self.buf[self.at..self.at + k]);
        self.at += k;
        Ok(k)
    }
}

// ----------------------------------------------------------------------------------------------------------------
// Checks shared by both builds
// ----------------------------------------------------------------------------------------------------------------

fn source_rec(m: &Model) -> SourceRec {
    SourceRec {
        model_root: m.root.clone(),
        source_sha256: m.schema.source.sha256.clone(),
        layers: m.schema.layers,
        family: m.schema.family.clone(),
    }
}

fn open_sources(paths: &[&Path]) -> Result<Vec<Model>, String> {
    if paths.is_empty() || paths.len() > MAX_SOURCES {
        return Err("between 1 and 8 source models are needed".into());
    }
    paths.iter().map(|p| Model::open(p)).collect()
}

/// Metadata equality for "same shape": every key except `general.*` (names, urls) must match; the architecture too. The
/// order of the keys in a file means nothing; a key that a file names twice counts twice.
fn same_metadata(a: &[Kv], b: &[Kv]) -> bool {
    let kept = |all: &[Kv]| {
        let named = |k: &&Kv| !k.key.starts_with("general.") || k.key == "general.architecture";
        let mut v: Vec<Kv> = all.iter().filter(named).cloned().collect();
        v.sort_by(|x, y| x.key.cmp(&y.key));
        v
    };
    kept(a) == kept(b)
}

/// Keys a soft-metadata merge lets differ (besides `general.*`): the chat template and the context length.
fn soft_key(key: &str, arch: &str) -> bool {
    key == "tokenizer.chat_template"
        || key.strip_prefix(arch).and_then(|r| r.strip_prefix('.')) == Some("context_length")
}

/// The non-`general.*` keys whose values differ between `a` and `b` (sorted), or an error naming the first key that
/// a soft merge may not take from source 0.
///
/// # Security
/// Allow-list (CWE-20): only the chat template and the context length may differ; a vocabulary, merge table, rope
/// or shape key that differs is refused, because the blended weights would be read with the wrong tokenizer or
/// geometry (CWE-682). A key present in one source only counts as different.
fn soft_metadata_diff(a: &[Kv], b: &[Kv], arch: &str) -> Result<Vec<String>, String> {
    let ma: BTreeMap<&str, &Kv> = a.iter().map(|k| (k.key.as_str(), k)).collect();
    let mb: BTreeMap<&str, &Kv> = b.iter().map(|k| (k.key.as_str(), k)).collect();
    let keys: BTreeSet<&str> = ma.keys().chain(mb.keys()).copied().collect();
    let mut out = Vec::new();
    for k in keys {
        if k.starts_with("general.") && k != "general.architecture" {
            continue;
        }
        if ma.get(k) != mb.get(k) {
            if !soft_key(k, arch) {
                return Err(format!(
                    "sources differ in metadata key {k}: only the chat template and context length may differ"
                ));
            }
            out.push(k.to_string());
        }
    }
    Ok(out)
}

fn dequant_rows(m: &Model, t: &TensorRec) -> Option<Vec<f64>> {
    let es = elem_size(t.ggml_type)?;
    if t.experts.is_some() || t.dims.len() != 2 {
        return None;
    }
    let rows = t.dims[1];
    let row_bytes = t.bytes / rows;
    let take = rows.min(KINSHIP_ROWS);
    let mut r = m.part(&t.part).ok()?;
    let mut v = Vec::new();
    for k in 0..take {
        let row = if take == 1 { 0 } else { k * (rows - 1) / (take - 1) };
        let b = r.read_range(&t.role, row * row_bytes, row_bytes, row_bytes).ok()?;
        v.extend(b.chunks_exact(es).map(|c| decode(t.ggml_type, c)));
    }
    Some(v)
}

fn cosine(a: &[f64], b: &[f64]) -> f64 {
    let (mut d, mut na, mut nb) = (0f64, 0f64, 0f64);
    for (x, y) in a.iter().zip(b) {
        d += x * y;
        na += x * x;
        nb += y * y;
    }
    let c = d / (na.sqrt() * nb.sqrt());
    // SECURITY: NaN (zero or non-finite weights) counts as 0, so the check fails closed.
    if c.is_finite() {
        c
    } else {
        0.0
    }
}

/// Mean cosine of `other` with `base` over `attn_output.weight` and `ffn_down.weight` of up to 8 evenly spaced
/// layers (the engine's sample), and how many tensors were comparable. Quantised tensors are not comparable.
pub fn kinship(base: &Model, other: &Model) -> (f64, usize) {
    let layers = base.schema.layers.min(other.schema.layers);
    if layers == 0 {
        return (0.0, 0);
    }
    let n = layers.min(KINSHIP_LAYERS);
    let (mut sum, mut cnt) = (0f64, 0usize);
    for k in 0..n {
        let l = if n == 1 { 0 } else { k * (layers - 1) / (n - 1) };
        for role in ["attn_output.weight", "ffn_down.weight"] {
            let name = format!("blk.{l}.{role}");
            let find = |m: &Model| m.schema.tensors.iter().find(|t| t.name == name).cloned();
            if let (Some(ta), Some(tb)) = (find(base), find(other)) {
                if ta.dims == tb.dims && ta.ggml_type == tb.ggml_type {
                    if let (Some(a), Some(b)) = (dequant_rows(base, &ta), dequant_rows(other, &tb)) {
                        sum += cosine(&a, &b);
                        cnt += 1;
                    }
                }
            }
        }
    }
    if cnt == 0 {
        (0.0, 0)
    } else {
        (sum / cnt as f64, cnt)
    }
}

/// Measures weight kinship between two NXDB model folders before a merge (NXDB-84), and asks the checks of a merge with
/// `--soft-metadata`, so that `compatible` never promises a merge that is then refused.
///
/// # Errors
/// A folder that does not open.
pub fn kinship_folders(a: &Path, b: &Path) -> Result<KinshipFolderReport, String> {
    let ms = [Model::open(a)?, Model::open(b)?];
    let (cosine, tensors) = kinship(&ms[0], &ms[1]);
    let checked = check_shapes(&ms, true).and_then(|soft| {
        kinship_all(&ms)?;
        check_quantised(
            &ms,
            &differing_parts(&ms)?.iter().map(String::as_str).collect::<Vec<_>>(),
        )?;
        Ok(soft)
    });
    let (soft, refused) = match checked {
        Ok(soft) => (soft, None),
        Err(e) => (BTreeSet::new(), Some(e)),
    };
    let [ma, mb] = ms;
    Ok(KinshipFolderReport {
        model_a_root: ma.root,
        model_b_root: mb.root,
        cosine,
        tensors,
        min_cosine: KINSHIP_MIN,
        compatible: refused.is_none(),
        soft_metadata_keys: soft.into_iter().collect(),
        refused_because: refused,
    })
}

/// Checks evidence records for a model with `sources` sources (NXDB-73, NXDB-78), before they are attached and again
/// whenever they are read.
///
/// SECURITY: names are printable ASCII without spaces and bounded (CWE-20, CWE-117: they are printed as they are).
///
/// # Errors
/// The first field that is out of its range, in words; `bad_evidence_subject`.
pub fn validate_evidence(records: &[EvidenceRec], sources: usize) -> Result<(), String> {
    let word = |s: &str, max: usize| (1..=max).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic());
    if records.len() > MAX_EVIDENCE_RECORDS {
        return Err(format!("too many evidence records (max {MAX_EVIDENCE_RECORDS})"));
    }
    for r in records {
        subject_source(&r.subject, sources)?;
        for (field, ok) in [
            ("kind", word(&r.kind, 64)),
            ("signer", word(&r.signer, 128)),
            ("benchmark", word(&r.benchmark, 128)),
            ("record_sha256", sha_ok(&r.record_sha256)),
            ("score (above items)", r.score <= r.items),
            (
                "distillation_id",
                r.distillation_id.as_deref().is_none_or(|d| word(d, 128)),
            ),
        ] {
            if !ok {
                return Err(format!("evidence refused: {field}"));
            }
        }
    }
    Ok(())
}

fn kinship_all(ms: &[Model]) -> Result<Vec<KinshipRec>, String> {
    let mut out = Vec::new();
    for (i, m) in ms.iter().enumerate().skip(1) {
        let (c, n) = kinship(&ms[0], m);
        // SECURITY: nothing could be compared, so it is unknown whether the source is related: refuse (fail closed,
        // CWE-636), but do not call it unrelated, because no weight was looked at.
        if n == 0 {
            return Err(format!(
                "cannot tell whether source {i} is related to source 0: no tensor could be compared. The check reads \
                 attn_output.weight and ffn_down.weight as F32, F16 or BF16; compressed (quantised) files cannot be \
                 compared. Import the F16 or BF16 files of the same models, combine those and compress the result"
            ));
        }
        if c < KINSHIP_MIN {
            return Err(format!(
                "source {i} is unrelated to source 0 (weight cosine {c:.2} over {n} tensors, need {KINSHIP_MIN}): combine only models of the same parent"
            ));
        }
        out.push(KinshipRec {
            source: i,
            cosine: c,
            tensors: n,
        });
    }
    Ok(out)
}

fn parameters_of(ts: &[TensorRec]) -> u64 {
    ts.iter().fold(0u64, |a, t| {
        a.saturating_add(t.dims.iter().fold(1u64, |p, d| p.saturating_mul(*d)))
    })
}

fn align_up(x: u64, a: u64) -> u64 {
    x.div_ceil(a) * a
}

/// Reads a partition's root without reading its data.
fn part_root(path: &Path) -> Result<String, String> {
    let r = PartitionReader::open(path).map_err(|e| e.to_string())?;
    Ok(r.manifest().root.clone())
}

fn dir_bytes(d: &Path) -> Result<u64, String> {
    let mut n = 0;
    let mut stack = vec![d.to_path_buf()];
    while let Some(p) = stack.pop() {
        for e in std::fs::read_dir(&p).map_err(|_| "cannot list the new model folder")? {
            let e = e.map_err(|_| "cannot list the new model folder")?;
            let md = std::fs::symlink_metadata(e.path()).map_err(|_| "cannot stat a file")?;
            if md.is_dir() {
                stack.push(e.path());
            } else {
                n += md.len();
            }
        }
    }
    Ok(n)
}

/// Checks the planned growth against the caps before anything is written.
fn check_caps(lim: &Limits, dest: &Path, parameters: u64, new_bytes: u64) -> Result<(), String> {
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let free = lim.free_override.or_else(|| free_disk_bytes(parent));
    lim.caps.check(
        &Planned {
            parameters,
            new_bytes,
            existing_bytes: lim.existing_bytes,
        },
        free,
    )
}

/// Fills in the layout-dependent fields of a composed schema (header length, data start, padding, size, hash) by
/// measuring the model it describes, and writes `model.nxdbp`. `blend` gives the tensors that are not stored. Returns
/// the root and the SHA-256 of the model as a GGUF file.
fn finish_model(
    dest: &Path,
    mut schema: Schema,
    metadata: &[Kv],
    refs: &BTreeMap<String, PathBuf>,
    blend: Option<&TensorSource<'_>>,
) -> Result<(String, String), String> {
    let align = schema.source.alignment;
    // Offsets (relative to the data area) and padding between tensors: zero bytes, aligned.
    let mut at = 0u64;
    let n = schema.tensors.len();
    let mut gaps = vec![0u64; n + 1];
    for i in 0..n {
        schema.tensors[i].offset = at;
        let end = at + schema.tensors[i].bytes;
        let next = if i + 1 < n { align_up(end, align) } else { end };
        gaps[i + 1] = next - end;
        at = next;
    }
    schema.source.tensor_order = schema.tensors.iter().map(|t| t.name.clone()).collect();
    // The header length does not depend on the data layout, so measure it with a model held in memory.
    schema.source.gap_lens = gaps.clone();
    let probe = Model::from_parts(dest, schema.clone(), metadata.to_vec(), Vec::new(), refs.clone());
    let header_len = probe.header_len()?;
    let data_start = align_up(header_len, align);
    gaps[0] = data_start - header_len;
    schema.source.data_start = data_start;
    schema.source.gap_lens = gaps.clone();
    let pad = vec![0u8; gaps.iter().sum::<u64>() as usize];
    schema.source.bytes = data_start + at;
    check_schema(&schema)?;
    // Hash of the GGUF these records rebuild (streams every partition once; reads, writes nothing).
    let probe = Model::from_parts(dest, schema.clone(), metadata.to_vec(), pad.clone(), refs.clone());
    let (bytes, sha) = probe.stream_hash(blend)?;
    if bytes != schema.source.bytes {
        return Err("composed model size does not match its layout".into());
    }
    schema.source.sha256 = sha.clone();
    Ok((write_schema_partition(dest, metadata, &schema, &pad)?, sha))
}

fn write_lineage(dest: &Path, l: &Lineage) -> Result<(), String> {
    let json = serde_json::to_vec(l).map_err(|e| e.to_string())?;
    let results = serde_json::to_vec(&l.results).map_err(|e| e.to_string())?;
    let mut w =
        PartitionWriter::create_replacing(&dest.join(LINEAGE_FILE), 64 << 10, 65_536).map_err(|e| e.to_string())?;
    w.set_attr("lineage_format", LINEAGE_FORMAT);
    if let Some(sha) = &l.output_sha256 {
        w.set_attr(OUTPUT_SHA_ATTR, sha);
    }
    let mut add = |name: &str, bytes: &[u8]| {
        w.add_segment(
            name,
            SegmentKind::Meta,
            BTreeMap::new(),
            &mut &bytes[..],
            bytes.len() as u64,
        )
        .map(|_| ())
        .map_err(|e| e.to_string())
    };
    add(LINEAGE_SEGMENT, &json)?;
    if !l.results.is_empty() {
        add(RESULTS_SEGMENT, &results)?;
    }
    w.finish().map_err(|e| e.to_string())?;
    Ok(())
}

/// Attaches evidence records to a composed model's `lineage.nxdbp` (NXDB-73, NXDB-96); one with the same kind, subject
/// and benchmark is replaced. Returns all records the model then has.
///
/// # Errors
/// [`validate_evidence`]; a record that cannot be read or written. The old record stays whole on any error.
pub fn attach_evidence(dest: &Path, new_records: &[EvidenceRec]) -> Result<Vec<EvidenceRec>, String> {
    let mut l = read_lineage(dest)?;
    validate_evidence(new_records, l.sources.len())?;
    for rec in new_records {
        if let Some(existing) = l
            .evidence
            .iter_mut()
            .find(|e| e.kind == rec.kind && e.subject == rec.subject && e.benchmark == rec.benchmark)
        {
            *existing = rec.clone();
        } else {
            l.evidence.push(rec.clone());
        }
    }
    validate_evidence(&l.evidence, l.sources.len())?;
    write_lineage(dest, &l)?;
    Ok(l.evidence)
}

/// Attaches the lines of `nexus-bench evidence` to a composed model or a recipe (NXDB-73): all of them or none. A line
/// that names a model file by SHA-256 goes to the output or the source with that file; for a line without one,
/// `subject` (`output` or `source:<number>`) says which model it is about. Per subject and way of measuring, the newest
/// result is kept. Returns the updated record and how many results were taken.
///
/// # Errors
/// `line N: <code>` with the codes of [`EvidenceLine::parse`], `evidence_other_model`, `evidence_needs_subject` or
/// `bad_evidence_subject`; `no_evidence`; `too_many_results`; a record that cannot be read or written.
///
/// # Security
/// The lines are untrusted text and not signed: see the header of lineage_evidence.rs.
pub fn attach_results(dest: &Path, lines: &str, subject: Option<&str>) -> Result<(Lineage, usize), String> {
    let mut l = read_lineage(dest)?;
    let mut new = Vec::new();
    for (i, line) in lines.lines().enumerate().filter(|(_, x)| !x.is_empty()) {
        // SECURITY (CWE-400): bounded before the line is parsed.
        if new.len() >= evidence::MAX_RESULTS {
            return Err("too_many_results".into());
        }
        let files = (l.output_sha256.as_deref(), &l.source_files()[..]);
        let rec = EvidenceLine::parse(line.as_bytes())
            .map_err(String::from)
            .and_then(|e| evidence::assign(e, subject, files))
            .map_err(|e| format!("line {}: {e}", i + 1))?;
        new.push(rec);
    }
    if new.is_empty() {
        return Err("no_evidence".into());
    }
    let taken = evidence::merge_in(&mut l.results, new)?;
    if taken > 0 {
        write_lineage(dest, &l)?;
    }
    Ok((l, taken))
}

fn report(dest: &Path, l: &Lineage, m: &Model, shared_bytes: u64) -> Result<BuildReport, String> {
    Ok(BuildReport {
        method: l.method,
        layers: m.schema.layers,
        parameters: l.parameters,
        bytes_written: dir_bytes(dest)?,
        tensor_bytes_written: l.written.iter().map(|p| part_bytes(&m.schema, p)).sum(),
        tensor_bytes_total: m.schema.tensors.iter().map(|t| t.bytes).sum(),
        bytes_shared: shared_bytes,
        full_copy_bytes: m.schema.source.bytes,
        shared_parts: l.shared.len(),
        written_parts: l.written.len() + 2,
        output_root: l.output_model_root.clone(),
    })
}

fn part_bytes(schema: &Schema, part: &str) -> u64 {
    schema.tensors.iter().filter(|t| t.part == part).map(|t| t.bytes).sum()
}

/// Runs `body` on a new folder `dest`; removes the folder if it fails.
fn in_new_folder<T>(dest: &Path, body: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    if std::fs::symlink_metadata(dest).is_ok() {
        return Err("the model folder exists; refusing to overwrite".into());
    }
    std::fs::create_dir(dest).map_err(|_| "cannot create the model folder".to_string())?;
    let r = body();
    if r.is_err() {
        // The folder was created by this call and holds only files this call wrote.
        let _ = std::fs::remove_dir_all(dest);
    }
    r
}

// ----------------------------------------------------------------------------------------------------------------
// Grow: depth
// ----------------------------------------------------------------------------------------------------------------

/// Depth up-scaling: the new model's layers are the listed layer ranges of the sources, in order. Every layer
/// partition (and the global and row-table partitions of source 0) is kept by reference; no tensor bytes are written.
///
/// # Errors
/// Sources that do not open or are not the same family and width, a range outside its source, per-layer metadata
/// arrays (refused, since their meaning after stacking is not known), unrelated sources, a cap crossed, or a write
/// failure. A refusal leaves no folder.
///
/// # Security
/// Caps checked first; sources opened with strict schema checks; only partition paths from the allow-list.
pub fn grow_depth(sources: &[&Path], segs: &[DepthSeg], dest: &Path, lim: &Limits) -> Result<BuildReport, String> {
    let ms = open_sources(sources)?;
    if segs.is_empty() {
        return Err("no layer ranges".into());
    }
    let base = &ms[0];
    let arch = base.schema.family.clone().ok_or("source 0 names no architecture")?;
    for m in &ms {
        if m.schema.family.as_deref() != Some(arch.as_str()) {
            return Err("sources are not the same family".into());
        }
    }
    let layer_recs = |m: &Model, l: u32| -> Vec<TensorRec> {
        m.schema
            .tensors
            .iter()
            .filter(|t| t.layer == Some(l))
            .cloned()
            .collect()
    };
    let shape = |ts: &[TensorRec]| -> Vec<(String, u32, Vec<u64>)> {
        ts.iter()
            .map(|t| (t.role.clone(), t.ggml_type, t.dims.clone()))
            .collect()
    };
    // Reference shape: the first layer of the first segment. Every used layer must match it.
    let s0 = segs[0];
    if s0.source >= ms.len() || s0.from >= ms[s0.source].schema.layers {
        return Err("a layer range is outside its source".into());
    }
    let ref_shape = shape(&layer_recs(&ms[s0.source], s0.from));
    let mut new_layers: Vec<(usize, u32)> = Vec::new();
    for s in segs {
        if s.source >= ms.len() || s.from >= s.to || s.to > ms[s.source].schema.layers {
            return Err("a layer range is outside its source".into());
        }
        for l in s.from..s.to {
            if shape(&layer_recs(&ms[s.source], l)) != ref_shape {
                return Err("a layer does not have the shape of the first layer".into());
            }
            new_layers.push((s.source, l));
        }
    }
    let n_new = u32::try_from(new_layers.len()).map_err(|_| "too many layers")?;
    // Global tensors of every source must have source 0's shapes (same vocabulary and width).
    let globals = |m: &Model| -> Vec<(String, u32, Vec<u64>)> {
        m.schema
            .tensors
            .iter()
            .filter(|t| t.layer.is_none())
            .map(|t| (t.name.clone(), t.ggml_type, t.dims.clone()))
            .collect()
    };
    let tok = |m: &Model| m.metadata.iter().find(|k| k.key == "tokenizer.ggml.tokens").cloned();
    for m in &ms[1..] {
        if globals(m) != globals(base) || tok(m) != tok(base) {
            return Err("sources differ in vocabulary or global tensors".into());
        }
    }
    // Metadata: block_count set to the new depth; per-layer arrays refused (meaning unknown after stacking).
    let mut metadata = base.metadata.clone();
    let bc_key = format!("{arch}.block_count");
    let mut set = false;
    for kv in &mut metadata {
        if kv.key == bc_key && (kv.ty == 4 || kv.ty == 10) {
            kv.v = serde_json::json!(n_new);
            set = true;
        } else if kv.ty == 9 && !kv.key.starts_with("tokenizer.") {
            let len = kv.v.get("values").and_then(|v| v.as_array()).map_or(0, Vec::len) as u32;
            if len == base.schema.layers && len > 1 {
                return Err("a per-layer metadata array cannot be stacked".into());
            }
        }
    }
    if !set {
        return Err("the metadata has no integer block_count".into());
    }
    let kin = kinship_all(&ms)?;
    // Tensor records of the new model: globals in source order, then every new layer.
    let mut tensors: Vec<TensorRec> = base
        .schema
        .tensors
        .iter()
        .filter(|t| t.layer.is_none())
        .cloned()
        .collect();
    let mut shared: Vec<SharedPart> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for t in &tensors {
        if seen.insert(t.part.clone()) {
            shared.push(SharedPart {
                part: t.part.clone(),
                from: 0,
                from_part: t.part.clone(),
                root: String::new(),
            });
        }
    }
    for (i, (si, l)) in new_layers.iter().enumerate() {
        let i = i as u32;
        let part = layer_part(i);
        for t in layer_recs(&ms[*si], *l) {
            if split_block(&t.name) != Some((*l, t.role.as_str())) {
                return Err("a layer tensor is not named blk.N.role".into());
            }
            tensors.push(TensorRec {
                name: format!("blk.{i}.{}", t.role),
                layer: Some(i),
                part: part.clone(),
                ..t
            });
        }
        shared.push(SharedPart {
            part,
            from: *si,
            from_part: layer_part(*l),
            root: String::new(),
        });
    }
    let mut schema = base.schema.clone();
    schema.layers = n_new;
    schema.tensors = tensors;
    let parameters = parameters_of(&schema.tensors);
    // Roots of the shared partitions, read from the sources (manifest only).
    let mut refs: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut shared_bytes = 0u64;
    for s in &mut shared {
        let path = ms[s.from].dir().join(&s.from_part);
        s.root = part_root(&path)?;
        refs.insert(s.part.clone(), path);
        shared_bytes += part_bytes(&schema, &s.part);
    }
    // Caps before the first byte: new bytes are the schema, metadata and lineage (a generous bound, 1 MiB + JSON).
    let meta_est =
        serde_json::to_vec(&metadata).map_or(0, |v| v.len() as u64) + 4096 * (schema.tensors.len() as u64 + 16);
    check_caps(lim, dest, parameters, meta_est + (1 << 20))?;
    in_new_folder(dest, || {
        if n_new > 0 {
            std::fs::create_dir(dest.join("layers")).map_err(|_| "cannot create layers/")?;
        }
        let (root, sha) = finish_model(dest, schema, &metadata, &refs, None)?;
        let l = Lineage {
            format: LINEAGE_FORMAT.into(),
            method: Method::GrowDepth,
            sources: ms.iter().map(source_rec).collect(),
            weights: Vec::new(),
            segments: segs.to_vec(),
            kinship: kin,
            output_model_root: root,
            shared,
            written: vec![MODEL_FILE.into()],
            parameters,
            metadata_from_first: Vec::new(),
            evidence: Vec::new(),
            recipe_only: false,
            results: Vec::new(),
            output_sha256: Some(sha),
        };
        write_lineage(dest, &l)?;
        let m = open_composed(dest, sources)?.0;
        report(dest, &l, &m, shared_bytes)
    })
}

// ----------------------------------------------------------------------------------------------------------------
// Merge: linear
// ----------------------------------------------------------------------------------------------------------------

/// Linear merge of 2..=8 same-shape models: `weights` (positive, finite, normalised to sum 1) blend the F32 / F16 /
/// BF16 tensors by the deterministic rule in the file header. A partition identical in every source is kept by
/// reference; a quantised tensor must be byte-identical in every source or the merge is refused.
///
/// # Errors
/// Fewer than two sources, a weight count or value out of range, sources that differ in shape or metadata, unrelated
/// sources (kinship), a quantised tensor that differs, a cap crossed, a non-finite result, or a write failure.
///
/// # Security
/// Caps checked before any write; the new folder is removed on failure; every source chunk read is verified.
pub fn merge_linear(sources: &[&Path], weights: &[f64], dest: &Path, lim: &Limits) -> Result<BuildReport, String> {
    merge_linear_with(sources, weights, dest, lim, &MergeOptions::default())
}

/// [`merge_linear`] with options: `soft_metadata` lets same-parent sources differ in chat template and context
/// length (source 0's values are kept, and the differing keys are recorded in the lineage); `recipe_only` writes the
/// lineage record alone, for [`materialize_recipe`].
///
/// # Errors
/// As [`merge_linear`]; with `soft_metadata`, a differing key outside the allow-list names the key.
///
/// # Security
/// As [`merge_linear`]; the soft allow-list is two keys (CWE-20), recorded in the lineage for audit (NIST AU-3).
pub fn merge_linear_with(
    sources: &[&Path],
    weights: &[f64],
    dest: &Path,
    lim: &Limits,
    opts: &MergeOptions,
) -> Result<BuildReport, String> {
    let total: f64 = weights.iter().sum();
    let normal: Vec<f64> = weights.iter().map(|x| x / total).collect();
    // The caller's weights are checked too: two negative ones would normalise to positive ones.
    if !total.is_finite() || weights.iter().any(|w| !w.is_finite() || *w <= 0.0) {
        return Err("weights must be positive and finite".into());
    }
    merge_exact(sources, &normal, dest, lim, opts, None)
}

/// Refuses sources whose shapes or metadata a merge cannot take. With `soft`, returns the metadata keys that differ and
/// that the merge takes from source 0.
fn check_shapes(ms: &[Model], soft: bool) -> Result<BTreeSet<String>, String> {
    let base = &ms[0];
    for m in &ms[1..] {
        let same = m.schema.family == base.schema.family
            && m.schema.layers == base.schema.layers
            && m.schema.tensors.len() == base.schema.tensors.len()
            && m.schema.tensors.iter().zip(&base.schema.tensors).all(|(a, b)| {
                (
                    &a.name,
                    &a.kind,
                    a.layer,
                    &a.role,
                    a.ggml_type,
                    &a.dims,
                    a.bytes,
                    a.experts,
                    &a.part,
                ) == (
                    &b.name,
                    &b.kind,
                    b.layer,
                    &b.role,
                    b.ggml_type,
                    &b.dims,
                    b.bytes,
                    b.experts,
                    &b.part,
                )
            })
            && (soft || same_metadata(&m.metadata, &base.metadata));
        if !same {
            return Err("sources differ in shape or metadata: a linear merge needs the same architecture".into());
        }
    }
    // SECURITY: with soft metadata, only the allow-listed keys may differ; they are recorded (CWE-20, NIST AU-3).
    let mut keys: BTreeSet<String> = BTreeSet::new();
    if soft {
        let arch = base.schema.family.clone().unwrap_or_default();
        for m in &ms[1..] {
            keys.extend(soft_metadata_diff(&base.metadata, &m.metadata, &arch)?);
        }
    }
    Ok(keys)
}

/// The partitions of source 0 that are not the same in every source (their roots are compared, no data is read).
fn differing_parts(ms: &[Model]) -> Result<Vec<String>, String> {
    let parts: BTreeSet<&str> = ms[0].schema.tensors.iter().map(|t| t.part.as_str()).collect();
    let mut out = Vec::new();
    for p in parts {
        let roots: Vec<String> = ms
            .iter()
            .map(|m| part_root(&m.dir().join(p)))
            .collect::<Result<_, _>>()?;
        if roots.iter().any(|r| *r != roots[0]) {
            out.push(p.to_string());
        }
    }
    Ok(out)
}

/// A tensor of the partitions `to_write` that differs between the sources must be blendable (F32, F16 or BF16).
fn check_quantised(ms: &[Model], to_write: &[&str]) -> Result<(), String> {
    for t in ms[0]
        .schema
        .tensors
        .iter()
        .filter(|t| to_write.contains(&t.part.as_str()))
    {
        if elem_size(t.ggml_type).is_some() {
            continue;
        }
        for name in segment_names(t) {
            let roots: Vec<String> = ms
                .iter()
                .map(|m| {
                    let r = m.part(&t.part)?;
                    r.segment(&name)
                        .map(|s| s.root.clone())
                        .ok_or_else(|| "segment missing".to_string())
                })
                .collect::<Result<_, _>>()?;
            if roots.iter().any(|r| *r != roots[0]) {
                return Err(format!(
                    "tensor {} is quantised and differs between sources: refused",
                    t.name
                ));
            }
        }
    }
    Ok(())
}

/// The merge itself. `w` sums to 1 and is used as it is: dividing by the sum a second time can change a weight's last
/// digit, and with it the merged model. `recipe`: the record this merge must reproduce, whose evidence it takes over.
fn merge_exact(
    sources: &[&Path],
    w: &[f64],
    dest: &Path,
    lim: &Limits,
    opts: &MergeOptions,
    recipe: Option<&Lineage>,
) -> Result<BuildReport, String> {
    let ms = open_sources(sources)?;
    if let Some(r) = recipe {
        // SECURITY: the wrong model is refused before anything is computed or written (CWE-345).
        same_sources(r, &ms)?;
    }
    if ms.len() < 2 || w.len() != ms.len() {
        return Err("a merge needs 2 to 8 sources and one weight each".into());
    }
    // SECURITY: a recipe's weights come from a file (CWE-20).
    if w.iter().any(|x| !x.is_finite() || *x <= 0.0) || (w.iter().sum::<f64>() - 1.0).abs() > 1e-9 {
        return Err("a recipe's weights must be positive and finite, with a sum of 1".into());
    }
    let base = &ms[0];
    let soft = check_shapes(&ms, opts.soft_metadata)?;
    let kin = kinship_all(&ms)?;
    // Which partitions are identical in every source (roots only), and which tensors need blending.
    let parts: BTreeSet<&str> = base.schema.tensors.iter().map(|t| t.part.as_str()).collect();
    let mut shared: Vec<SharedPart> = Vec::new();
    let mut refs: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut to_write: Vec<&str> = Vec::new();
    let mut shared_bytes = 0u64;
    for p in &parts {
        let roots: Vec<String> = ms
            .iter()
            .map(|m| part_root(&m.dir().join(p)))
            .collect::<Result<_, _>>()?;
        if roots.iter().all(|r| *r == roots[0]) {
            let path = base.dir().join(p);
            refs.insert((*p).into(), path);
            shared.push(SharedPart {
                part: (*p).into(),
                from: 0,
                from_part: (*p).into(),
                root: roots[0].clone(),
            });
            shared_bytes += part_bytes(&base.schema, p);
        } else {
            to_write.push(p);
        }
    }
    // A tensor that differs between sources must be blendable.
    check_quantised(&ms, &to_write)?;
    // Caps before the first byte. A recipe also writes the schema and metadata once (its root is read from them).
    let records = serde_json::to_vec(&base.metadata).map_or(0, |v| v.len() as u64)
        + 4096 * (base.schema.tensors.len() as u64 + 16)
        + (1 << 20);
    let tensors: u64 = to_write.iter().map(|p| part_bytes(&base.schema, p)).sum();
    let parameters = parameters_of(&base.schema.tensors);
    check_caps(
        lim,
        dest,
        parameters,
        records + if opts.recipe_only { 0 } else { tensors },
    )?;
    let blend = Blend {
        ms: &ms,
        parts: &to_write,
        weights: w,
    };
    in_new_folder(dest, || {
        let (root, sha) = if opts.recipe_only {
            // No tensor is written on the way, and nothing of the model stays.
            let source = |t: &TensorRec, out: &mut dyn Write| blend.copy(t, out);
            let ids = finish_model(dest, base.schema.clone(), &base.metadata, &refs, Some(&source))?;
            std::fs::remove_file(dest.join(MODEL_FILE)).map_err(|_| "cannot remove the schema file")?;
            ids
        } else {
            if base.schema.layers > 0 {
                std::fs::create_dir(dest.join("layers")).map_err(|_| "cannot create layers/")?;
            }
            for p in &to_write {
                write_blended_part(&blend, p, dest)?;
            }
            finish_model(dest, base.schema.clone(), &base.metadata, &refs, None)?
        };
        // SECURITY: the recipe's root is the proof that this is the model its evidence is about (NIST SI-7).
        if recipe.is_some_and(|r| r.output_model_root != root) {
            return Err("the merged model is not the one the recipe names".into());
        }
        let mut written: Vec<String> = Vec::new();
        if !opts.recipe_only {
            written.extend(to_write.iter().map(|p| (*p).to_string()));
            written.push(MODEL_FILE.into());
        }
        let l = Lineage {
            format: LINEAGE_FORMAT.into(),
            method: Method::MergeLinear,
            sources: ms.iter().map(source_rec).collect(),
            weights: w.to_vec(),
            segments: Vec::new(),
            kinship: kin,
            output_model_root: root,
            shared,
            written,
            parameters,
            metadata_from_first: soft.iter().cloned().collect(),
            evidence: recipe.map(|r| r.evidence.clone()).unwrap_or_default(),
            recipe_only: opts.recipe_only,
            results: recipe.map(|r| r.results.clone()).unwrap_or_default(),
            output_sha256: Some(sha),
        };
        write_lineage(dest, &l)?;
        if opts.recipe_only {
            return Ok(BuildReport {
                method: l.method,
                layers: base.schema.layers,
                parameters,
                bytes_written: dir_bytes(dest)?,
                tensor_bytes_written: 0,
                tensor_bytes_total: base.schema.tensors.iter().map(|t| t.bytes).sum(),
                bytes_shared: shared_bytes,
                full_copy_bytes: base.schema.source.bytes,
                shared_parts: l.shared.len(),
                written_parts: 0,
                output_root: l.output_model_root,
            });
        }
        let m = open_composed(dest, sources)?.0;
        report(dest, &l, &m, shared_bytes)
    })
}

/// NXDB-83: builds the model a recipe describes from `sources` (the models it names, in its order) into the new folder
/// `dest`. The recipe's evidence comes along, because the root proves that it is the same model.
///
/// # Errors
/// A folder that is no merge recipe, other sources than the recipe names (nothing is written then), a result with
/// another root (the folder is removed), and everything [`merge_linear`] refuses.
pub fn materialize_recipe(
    recipe_dir: &Path,
    sources: &[&Path],
    dest: &Path,
    lim: &Limits<'_>,
) -> Result<BuildReport, String> {
    let l = read_lineage(recipe_dir)?;
    if !l.recipe_only || l.method != Method::MergeLinear {
        return Err("not a recipe-only linear merge".into());
    }
    let opts = MergeOptions {
        soft_metadata: !l.metadata_from_first.is_empty(),
        recipe_only: false,
    };
    merge_exact(sources, &l.weights, dest, lim, &opts, Some(&l))
}

/// The tensors of a merge that are stored nowhere yet: they are blended while they are read.
struct Blend<'a> {
    ms: &'a [Model],
    /// The partitions that differ between the sources.
    parts: &'a [&'a str],
    weights: &'a [f64],
}

impl Blend<'_> {
    /// Partition `part` of every source.
    fn open(&self, part: &str) -> Result<Vec<PartitionReader>, String> {
        self.ms.iter().map(|m| m.part(part)).collect()
    }

    /// A [`TensorSource`]: writes tensor `t` if it is in one of the blended partitions.
    fn copy(&self, t: &TensorRec, out: &mut dyn Write) -> Result<Option<u64>, String> {
        if !self.parts.contains(&t.part.as_str()) {
            return Ok(None);
        }
        let mut readers = self.open(&t.part)?;
        let mut n = 0u64;
        for name in segment_names(t) {
            n += if elem_size(t.ggml_type).is_some() {
                let len = readers[0].segment(&name).ok_or("segment missing")?.length;
                let mut r = BlendReader::new(&mut readers, name, t.ggml_type, self.weights, len);
                std::io::copy(&mut r, out).map_err(|e| e.to_string())?
            } else {
                // Quantised and identical in every source (checked before the build).
                readers[0].copy_segment(&name, out).map_err(|e| e.to_string())?
            };
        }
        Ok(Some(n))
    }
}

/// Writes one partition of the merged model: every tensor segment blended (or copied when quantised and identical).
fn write_blended_part(blend: &Blend<'_>, part: &str, dest: &Path) -> Result<(), String> {
    let base = &blend.ms[0];
    let ts: Vec<&TensorRec> = base.schema.tensors.iter().filter(|t| t.part == part).collect();
    let chunk = if part == "rows.nxdbp" { 64 << 10 } else { 1 << 20 };
    let segs: u64 = ts.iter().map(|t| t.experts.unwrap_or(1)).sum();
    let total: u64 = ts.iter().map(|t| t.bytes).sum();
    let reserve = 65_536 + (total / chunk + segs) * 72 + segs * 512;
    let mut readers = blend.open(part)?;
    let mut out = PartitionWriter::create(&dest.join(part), chunk, reserve).map_err(|e| e.to_string())?;
    for (k, v) in &readers[0].manifest().attrs.clone() {
        out.set_attr(k, v);
    }
    for t in ts {
        for name in segment_names(t) {
            let entry = readers[0].segment(&name).ok_or("segment missing")?.clone();
            if elem_size(t.ggml_type).is_some() {
                let mut br = BlendReader::new(&mut readers, name.clone(), t.ggml_type, blend.weights, entry.length);
                out.add_segment(&name, entry.kind, entry.attrs.clone(), &mut br, entry.length)
                    .map_err(|e| e.to_string())?;
            } else {
                // Quantised and identical in every source (checked before the write): copy the source's bytes.
                let bytes = readers[0]
                    .read_range(&name, 0, entry.length, entry.length)
                    .map_err(|e| e.to_string())?;
                out.add_segment(&name, entry.kind, entry.attrs.clone(), &mut &bytes[..], entry.length)
                    .map_err(|e| e.to_string())?;
            }
        }
    }
    out.finish().map_err(|e| e.to_string())?;
    Ok(())
}

// ----------------------------------------------------------------------------------------------------------------
// Open and verify a composed model
// ----------------------------------------------------------------------------------------------------------------

/// Reads and checks a lineage record from a composed model folder or a recipe.
///
/// # Errors
/// No record, or one that breaks a rule (fail closed: nothing of it is used).
pub fn read_lineage(dest: &Path) -> Result<Lineage, String> {
    let mut r = PartitionReader::open(&dest.join(LINEAGE_FILE)).map_err(|e| format!("no lineage record: {e}"))?;
    let mut seg = |name: &str, cap: u64| -> Result<Option<Vec<u8>>, String> {
        let Some(len) = r.segment(name).map(|s| s.length) else {
            return Ok(None);
        };
        if len > cap {
            return Err("lineage record above its cap".into());
        }
        r.read_range(name, 0, len, cap).map(Some).map_err(|e| e.to_string())
    };
    let b = seg(LINEAGE_SEGMENT, MAX_LINEAGE_JSON)?.ok_or("lineage record has no body")?;
    let mut l: Lineage = serde_json::from_slice(&b).map_err(|_| "lineage record refused")?;
    if let Some(b) = seg(RESULTS_SEGMENT, MAX_RESULTS_JSON)? {
        l.results = serde_json::from_slice(&b).map_err(|_| "lineage record refused")?;
    }
    l.output_sha256 = r.manifest().attrs.get(OUTPUT_SHA_ATTR).cloned();
    // SECURITY: evidence is checked when it is read as when it is attached (NIST SI-7).
    validate_evidence(&l.evidence, l.sources.len())?;
    evidence::check_all(&l.results, l.sources.len())?;
    if l.format != LINEAGE_FORMAT
        || l.sources.is_empty()
        || l.sources.len() > MAX_SOURCES
        || l.shared.len() > MAX_SHARED
        || l.output_sha256.as_deref().is_some_and(|x| !sha_ok(x))
    {
        return Err("lineage record refused".into());
    }
    if l.shared
        .iter()
        .any(|s| !valid_part(&s.part) || !valid_part(&s.from_part) || s.from >= l.sources.len())
        || l.written.iter().any(|p| p != MODEL_FILE && !valid_part(p))
    {
        return Err("lineage record names a partition outside the allow-list".into());
    }
    Ok(l)
}

/// Checks that `ms` are the source models a record names, in its order.
fn same_sources(l: &Lineage, ms: &[Model]) -> Result<(), String> {
    if ms.len() != l.sources.len() {
        return Err("the number of source folders differs from the lineage record".into());
    }
    if ms.iter().zip(&l.sources).any(|(m, rec)| m.root != rec.model_root) {
        return Err("a source model is not the one the lineage record names".into());
    }
    Ok(())
}

/// Checks a recipe's or composed model's source folders against its record, without opening the model itself.
///
/// # Errors
/// A folder that does not open as a model, or is not the one the record names in that place.
pub fn check_sources(l: &Lineage, sources: &[&Path]) -> Result<(), String> {
    same_sources(l, &open_sources(sources)?)
}

/// Opens a composed model: `sources` are the source model folders in the order of the lineage record. Each source's
/// model root and each shared partition's root must equal what the record names, or the open is refused. A recipe
/// holds no model to open.
///
/// # Security
/// Substituting a source or a shared partition is detected by its Merkle root (NIST SI-7, CWE-345); a path in the
/// record is never followed (there are none).
pub fn open_composed(dest: &Path, sources: &[&Path]) -> Result<(Model, Lineage), String> {
    let l = read_lineage(dest)?;
    if l.recipe_only {
        return Err("this folder is a recipe: build the model with `nxdb lineage materialize`".into());
    }
    check_sources(&l, sources)?;
    let mut refs = BTreeMap::new();
    for s in &l.shared {
        let path = sources[s.from].join(&s.from_part);
        if part_root(&path)? != s.root {
            return Err("a shared partition does not match its recorded root".into());
        }
        refs.insert(s.part.clone(), path);
    }
    let m = Model::open_with_refs(dest, refs)?;
    if m.root != l.output_model_root {
        return Err("the model schema is not the one the lineage record names".into());
    }
    Ok((m, l))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::import_gguf;

    fn xs(seed: u64, n: usize) -> Vec<f32> {
        let mut s = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        (0..n)
            .map(|_| {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                ((s >> 40) as f32 / (1u64 << 23) as f32) - 1.0
            })
            .collect()
    }

    fn enc(ty: u32, v: &[f32]) -> Vec<u8> {
        v.iter()
            .flat_map(|x| match ty {
                T_F32 => x.to_le_bytes().to_vec(),
                T_F16 => f32_to_f16(*x).to_le_bytes().to_vec(),
                _ => f32_to_bf16(*x).to_le_bytes().to_vec(),
            })
            .collect()
    }

    fn put_str(h: &mut Vec<u8>, s: &str) {
        h.extend((s.len() as u64).to_le_bytes());
        h.extend(s.as_bytes());
    }

    /// Layer tensors: (role, dims). Globals: token table (rows), output norm, optional quantised extra.
    const LROLES: [(&str, [u64; 2]); 3] = [
        ("attn_output.weight", [8, 8]),
        ("ffn_down.weight", [16, 8]),
        ("attn_norm.weight", [8, 1]),
    ];
    type Layer = Vec<Vec<f32>>;

    fn layer_vals(seed: u64, noise: f32, l: u64) -> Layer {
        LROLES
            .iter()
            .enumerate()
            .map(|(i, (_, d))| {
                let n = (d[0] * d[1]) as usize;
                let a = xs(100 + l * 10 + i as u64, n);
                let b = xs(seed * 7777 + l * 10 + i as u64, n);
                a.iter().zip(&b).map(|(x, y)| x + noise * y).collect()
            })
            .collect()
    }

    /// A GGUF of `layers` (each three tensors), globals, element type `ty`, optional quantised extra tensor.
    fn gguf(layers: &[Layer], glob: &[Vec<f32>], ty: u32, q: Option<&[u8]>) -> Vec<u8> {
        struct T {
            name: String,
            dims: Vec<u64>,
            ty: u32,
            data: Vec<u8>,
        }
        let mut ts = vec![
            T {
                name: "token_embd.weight".into(),
                dims: vec![8, 10],
                ty,
                data: enc(ty, &glob[0]),
            },
            T {
                name: "output_norm.weight".into(),
                dims: vec![8],
                ty,
                data: enc(ty, &glob[1]),
            },
        ];
        if let Some(q) = q {
            ts.push(T {
                name: "rope_freqs.weight".into(),
                dims: vec![32, 2],
                ty: 8,
                data: q.to_vec(),
            });
        }
        for (l, ly) in layers.iter().enumerate() {
            for (i, (role, d)) in LROLES.iter().enumerate() {
                let dims = if d[1] == 1 { vec![d[0]] } else { d.to_vec() };
                ts.push(T {
                    name: format!("blk.{l}.{role}"),
                    dims,
                    ty,
                    data: enc(ty, &ly[i]),
                });
            }
        }
        let mut h = Vec::new();
        h.extend(0x4655_4747u32.to_le_bytes());
        h.extend(3u32.to_le_bytes());
        h.extend((ts.len() as u64).to_le_bytes());
        h.extend(3u64.to_le_bytes());
        put_str(&mut h, "general.architecture");
        h.extend(8u32.to_le_bytes());
        put_str(&mut h, "testarch");
        put_str(&mut h, "testarch.block_count");
        h.extend(4u32.to_le_bytes());
        h.extend((layers.len() as u32).to_le_bytes());
        put_str(&mut h, "tokenizer.ggml.tokens");
        h.extend(9u32.to_le_bytes());
        h.extend(8u32.to_le_bytes());
        h.extend(3u64.to_le_bytes());
        for s in ["a", "b", "c"] {
            put_str(&mut h, s);
        }
        let mut off = 0u64;
        let mut offs = Vec::new();
        for t in &ts {
            offs.push(off);
            off = (off + t.data.len() as u64).div_ceil(32) * 32;
        }
        for (t, o) in ts.iter().zip(&offs) {
            put_str(&mut h, &t.name);
            h.extend((t.dims.len() as u32).to_le_bytes());
            for d in &t.dims {
                h.extend(d.to_le_bytes());
            }
            h.extend(t.ty.to_le_bytes());
            h.extend(o.to_le_bytes());
        }
        while h.len() % 32 != 0 {
            h.push(0);
        }
        for (t, o) in ts.iter().zip(&offs) {
            let _ = o;
            h.extend(&t.data);
            while h.len() % 32 != 0 && t.name != ts.last().unwrap().name {
                h.push(0);
            }
        }
        h
    }

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nxdb-lin-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn globals(seed: u64) -> Vec<Vec<f32>> {
        vec![xs(seed, 80), xs(seed + 1, 8)]
    }

    fn model(d: &Path, name: &str, layers: &[Layer], glob: &[Vec<f32>], ty: u32, q: Option<&[u8]>) -> PathBuf {
        let f = d.join(format!("{name}.gguf"));
        std::fs::write(&f, gguf(layers, glob, ty, q)).unwrap();
        let out = d.join(name);
        import_gguf(&f, &out).unwrap();
        out
    }

    fn open_lim(caps: &GrowthCaps) -> Limits<'_> {
        Limits {
            caps,
            existing_bytes: 0,
            free_override: Some(u64::MAX),
        }
    }

    #[test]
    fn f16_codec_matches_a_brute_force_nearest_even_reference() {
        // Reference: nearest finite f16 by enumeration, ties to the even code.
        let table: Vec<(u16, f32)> = (0..=0xffffu16)
            .map(|h| (h, f16_to_f32(h)))
            .filter(|(_, v)| v.is_finite())
            .collect();
        let mut probes = xs(5, 4000);
        probes.extend(xs(6, 2000).iter().map(|x| x * 1e-6));
        probes.extend([0.0, 1.0, 65504.0, 1e-8, 6.0e-8, 3.0e-8]);
        for p in probes {
            let got = f32_to_f16(p);
            let best =
                table
                    .iter()
                    .map(|(h, v)| (((*v as f64) - p as f64).abs(), *h))
                    .fold((f64::MAX, 0u16), |a, b| {
                        if b.0 < a.0
                            || (b.0 == a.0
                                && b.1 & 1 == 0
                                && a.1 & 1 == 1
                                && (b.1 & 0x7fff) != 0
                                && (a.1 & 0x7fff) != 0)
                        {
                            b
                        } else {
                            a
                        }
                    });
            assert_eq!((f16_to_f32(got) as f64 - p as f64).abs(), best.0, "{p}");
        }
        assert_eq!(f32_to_f16(1.0), 0x3c00);
        assert_eq!(f32_to_bf16(1.0), 0x3f80);
    }

    #[test]
    fn depth_grow_writes_no_tensor_bytes_and_equals_the_reference_gguf() {
        let d = tmp("depth");
        let layers: Vec<Layer> = (0..4).map(|l| layer_vals(0, 0.0, l)).collect();
        let g = globals(1);
        let src = model(&d, "src", &layers, &g, T_F32, None);
        let caps = GrowthCaps::default();
        let rep = grow_depth(
            &[&src],
            &[
                DepthSeg {
                    source: 0,
                    from: 0,
                    to: 3,
                },
                DepthSeg {
                    source: 0,
                    from: 1,
                    to: 4,
                },
            ],
            &d.join("grown"),
            &open_lim(&caps),
        )
        .unwrap();
        assert_eq!(rep.layers, 6);
        // Reference: the same layers stacked by hand, built as a plain GGUF.
        let stacked: Vec<Layer> = [0, 1, 2, 1, 2, 3].iter().map(|l| layers[*l].clone()).collect();
        let want = gguf(&stacked, &g, T_F32, None);
        let (m, lin) = open_composed(&d.join("grown"), &[&src]).unwrap();
        m.export_gguf(&d.join("out.gguf")).unwrap();
        assert_eq!(
            std::fs::read(d.join("out.gguf")).unwrap(),
            want,
            "bytes equal the by-hand stacking"
        );
        assert_eq!(lin.method, Method::GrowDepth);
        assert_eq!(lin.shared.len(), 6 + 2, "six layers plus globals and rows by reference");
        assert_eq!(rep.tensor_bytes_written, 0, "{rep:?}");
        assert!(
            rep.tensor_bytes_total > 0 && rep.bytes_shared == rep.tensor_bytes_total,
            "{rep:?}"
        );
        assert!(
            !d.join("grown/layers").read_dir().unwrap().any(|_| true),
            "no layer partition is written"
        );
        println!("depth grow: {rep:?}");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn caps_refuse_before_any_write_and_leave_no_folder() {
        let d = tmp("caps");
        let layers: Vec<Layer> = (0..4).map(|l| layer_vals(0, 0.0, l)).collect();
        let src = model(&d, "src", &layers, &globals(1), T_F32, None);
        let seg = [
            DepthSeg {
                source: 0,
                from: 0,
                to: 4,
            },
            DepthSeg {
                source: 0,
                from: 0,
                to: 4,
            },
        ];
        let p = GrowthCaps {
            max_parameters: Some(10),
            ..GrowthCaps::default()
        };
        assert!(grow_depth(&[&src], &seg, &d.join("g1"), &open_lim(&p))
            .unwrap_err()
            .contains("parameter cap"));
        let s = GrowthCaps {
            max_storage_bytes: Some(100),
            ..GrowthCaps::default()
        };
        assert!(grow_depth(&[&src], &seg, &d.join("g2"), &open_lim(&s))
            .unwrap_err()
            .contains("storage cap"));
        let f = GrowthCaps::default();
        let lim = Limits {
            caps: &f,
            existing_bytes: 0,
            free_override: Some(1000),
        };
        assert!(grow_depth(&[&src], &seg, &d.join("g3"), &lim)
            .unwrap_err()
            .contains("kept free"));
        for n in ["g1", "g2", "g3"] {
            assert!(!d.join(n).exists());
        }
        // Within the caps it works, and the existing bytes count against the storage cap.
        let ok = GrowthCaps {
            max_parameters: Some(10_000),
            max_storage_bytes: Some(10 << 20),
            min_free_disk_bytes: 0,
        };
        assert!(grow_depth(&[&src], &seg, &d.join("g4"), &open_lim(&ok)).is_ok());
        let lim = Limits {
            caps: &ok,
            existing_bytes: 10 << 20,
            free_override: Some(u64::MAX),
        };
        assert!(grow_depth(&[&src], &seg, &d.join("g5"), &lim).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }

    fn reference_merge(ty: u32, a: &[f32], b: &[f32], w: [f64; 2]) -> Vec<u8> {
        let table: Vec<(u16, f32)> = (0..=0xffffu16)
            .map(|h| (h, f16_to_f32(h)))
            .filter(|(_, v)| v.is_finite())
            .collect();
        let (ea, eb) = (enc(ty, a), enc(ty, b));
        let sz = if ty == T_F32 { 4 } else { 2 };
        let dec = |e: &[u8], i: usize| -> f64 {
            match ty {
                T_F32 => f32::from_le_bytes(e[i * 4..i * 4 + 4].try_into().unwrap()) as f64,
                T_F16 => f16_to_f32(u16::from_le_bytes([e[i * 2], e[i * 2 + 1]])) as f64,
                _ => f32::from_bits((u16::from_le_bytes([e[i * 2], e[i * 2 + 1]]) as u32) << 16) as f64,
            }
        };
        let mut out = Vec::new();
        for i in 0..a.len() {
            if ea[i * sz..i * sz + sz] == eb[i * sz..i * sz + sz] {
                out.extend(&ea[i * sz..i * sz + sz]);
                continue;
            }
            let r = (w[0] * dec(&ea, i) + w[1] * dec(&eb, i)) as f32;
            match ty {
                T_F32 => out.extend(r.to_le_bytes()),
                T_F16 => {
                    let mut best = (f64::MAX, 0u16);
                    for (h, v) in &table {
                        let e = ((*v as f64) - r as f64).abs();
                        if e < best.0 || (e == best.0 && h & 1 == 0) {
                            best = (e, *h);
                        }
                    }
                    out.extend(best.1.to_le_bytes());
                }
                _ => {
                    // bf16: nearest of the two neighbours by truncation, ties to even.
                    let lo = (r.to_bits() >> 16) as u16;
                    let (vl, vh) = (bf16_to_f32(lo) as f64, bf16_to_f32(lo.wrapping_add(1)) as f64);
                    let (dl, dh) = ((r as f64 - vl).abs(), (vh - r as f64).abs());
                    let pick = if dl < dh || (dl == dh && lo & 1 == 0) {
                        lo
                    } else {
                        lo.wrapping_add(1)
                    };
                    out.extend(pick.to_le_bytes());
                }
            }
        }
        out
    }

    #[test]
    fn linear_merge_matches_the_reference_for_f32_f16_and_bf16() {
        for ty in [T_F32, T_F16, T_BF16] {
            let d = tmp(&format!("merge{ty}"));
            let la: Vec<Layer> = (0..3).map(|l| layer_vals(0, 0.0, l)).collect();
            // B: the same parent, layers 1 and 2 changed a little; globals and layer 0 identical.
            let lb: Vec<Layer> = (0..3)
                .map(|l| if l == 0 { la[0].clone() } else { layer_vals(3, 0.05, l) })
                .collect();
            let g = globals(1);
            let a = model(&d, "a", &la, &g, ty, None);
            let b = model(&d, "b", &lb, &g, ty, None);
            let caps = GrowthCaps::default();
            let rep = merge_linear(&[&a, &b], &[1.0, 3.0], &d.join("m"), &open_lim(&caps)).unwrap();
            let blended: Vec<Layer> = (0..3)
                .map(|l| {
                    (0..3)
                        .map(|i| bytes_to_vals(ty, &reference_merge(ty, &la[l][i], &lb[l][i], [0.25, 0.75])))
                        .collect()
                })
                .collect();
            // Re-encoding the reference values is exact (they are already in the type's grid).
            let want = gguf(&blended, &g, ty, None);
            let (m, lin) = open_composed(&d.join("m"), &[&a, &b]).unwrap();
            m.export_gguf(&d.join("out.gguf")).unwrap();
            assert_eq!(std::fs::read(d.join("out.gguf")).unwrap(), want, "type {ty}");
            // Finding: partition attrs (the source file's SHA-256) are part of a partition root, so partitions of
            // two different GGUF imports never share a root: a merge of separate imports shares nothing.
            assert!(lin.shared.is_empty());
            assert_eq!(rep.tensor_bytes_written, rep.tensor_bytes_total, "{rep:?}");
            // The same GGUF imported twice has equal partition roots: a merge of the two shares every partition and,
            // by the identity rule, reproduces the source exactly.
            if ty == T_F32 {
                let a2 = model(&d, "a2", &la, &g, ty, None);
                let r2 = merge_linear(&[&a, &a2], &[1.0, 1.0], &d.join("m2"), &open_lim(&caps)).unwrap();
                assert_eq!((r2.tensor_bytes_written, r2.shared_parts), (0, 5), "{r2:?}");
                let (m2, _) = open_composed(&d.join("m2"), &[&a, &a2]).unwrap();
                m2.export_gguf(&d.join("o2.gguf")).unwrap();
                assert_eq!(std::fs::read(d.join("o2.gguf")).unwrap(), gguf(&la, &g, ty, None));
            }
            println!("merge type {ty}: {rep:?}");
            std::fs::remove_dir_all(&d).unwrap();
        }
    }

    fn bytes_to_vals(ty: u32, b: &[u8]) -> Vec<f32> {
        match ty {
            T_F32 => b.chunks(4).map(|c| f32::from_le_bytes(c.try_into().unwrap())).collect(),
            T_F16 => b
                .chunks(2)
                .map(|c| f16_to_f32(u16::from_le_bytes([c[0], c[1]])))
                .collect(),
            _ => b
                .chunks(2)
                .map(|c| bf16_to_f32(u16::from_le_bytes([c[0], c[1]])))
                .collect(),
        }
    }

    /// B8 of the findings of 2026-12-22: when no tensor can be compared, that is what the message says.
    #[test]
    fn sources_that_cannot_be_compared_are_refused_without_calling_them_unrelated() {
        let d = tmp("no-compare");
        let e1 = model(&d, "e1", &[], &globals(1), T_F32, None);
        let e2 = model(&d, "e2", &[], &globals(5), T_F32, None);
        let caps = GrowthCaps::default();
        let e = merge_linear(&[&e1, &e2], &[1.0, 1.0], &d.join("m"), &open_lim(&caps)).unwrap_err();
        assert!(e.contains("could be compared") && !e.contains("is unrelated"), "{e}");
        assert!(!d.join("m").exists());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn unrelated_quantised_and_tampered_inputs_are_refused() {
        let d = tmp("refuse");
        let la: Vec<Layer> = (0..2).map(|l| layer_vals(0, 0.0, l)).collect();
        let a = model(&d, "a", &la, &globals(1), T_F32, None);
        let caps = GrowthCaps::default();
        // Unrelated weights (cosine near 0).
        let lu: Vec<Layer> = (0..2)
            .map(|l| {
                (0..3)
                    .map(|i| xs(900 + l * 3 + i, LROLES[i as usize].1.iter().product::<u64>() as usize))
                    .collect()
            })
            .collect();
        let u = model(&d, "u", &lu, &globals(1), T_F32, None);
        let e = merge_linear(&[&a, &u], &[1.0, 1.0], &d.join("m1"), &open_lim(&caps)).unwrap_err();
        assert!(e.contains("unrelated"), "{e}");
        assert!(!d.join("m1").exists());
        // Quantised tensor that differs: refused; identical: carried over.
        let q1 = vec![1u8; 68];
        let mut q2 = q1.clone();
        q2[5] = 9;
        let lb: Vec<Layer> = (0..2).map(|l| layer_vals(3, 0.05, l)).collect();
        let qa = model(&d, "qa", &la, &globals(1), T_F32, Some(&q1));
        let qb = model(&d, "qb", &lb, &globals(1), T_F32, Some(&q2));
        let qc = model(&d, "qc", &lb, &globals(1), T_F32, Some(&q1));
        let e = merge_linear(&[&qa, &qb], &[1.0, 1.0], &d.join("m2"), &open_lim(&caps)).unwrap_err();
        assert!(e.contains("quantised"), "{e}");
        assert!(merge_linear(&[&qa, &qc], &[1.0, 1.0], &d.join("m3"), &open_lim(&caps)).is_ok());
        // Bad weights, one source, different shapes.
        let b = model(&d, "b", &lb, &globals(1), T_F32, None);
        assert!(merge_linear(&[&a, &b], &[1.0, -1.0], &d.join("m4"), &open_lim(&caps)).is_err());
        assert!(merge_linear(&[&a], &[1.0], &d.join("m5"), &open_lim(&caps)).is_err());
        let a3: Vec<Layer> = (0..3).map(|l| layer_vals(0, 0.0, l)).collect();
        let c = model(&d, "c3", &a3, &globals(1), T_F32, None);
        assert!(merge_linear(&[&a, &c], &[1.0, 1.0], &d.join("m6"), &open_lim(&caps)).is_err());
        // Tamper: a shared partition changed in the source, or a different source offered.
        let seg = [
            DepthSeg {
                source: 0,
                from: 0,
                to: 2,
            },
            DepthSeg {
                source: 0,
                from: 0,
                to: 2,
            },
        ];
        grow_depth(&[&a], &seg, &d.join("g"), &open_lim(&caps)).unwrap();
        assert!(open_composed(&d.join("g"), &[&b]).is_err(), "wrong source");
        assert!(open_composed(&d.join("g"), &[&a, &a]).is_err(), "wrong count");
        let p = a.join("layers/l00001.nxdbp");
        let mut bytes = std::fs::read(&p).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x10;
        std::fs::write(&p, bytes).unwrap();
        // Opening checks roots (manifests); the changed data byte is caught when the chunk is read and verified.
        let (gm, _) = open_composed(&d.join("g"), &[&a]).unwrap();
        assert!(
            gm.verify_rebuild().is_err(),
            "a changed shared partition is detected on read"
        );
        // A swapped partition (another manifest) is caught at open by its root.
        std::fs::copy(b.join("layers/l00001.nxdbp"), &p).unwrap();
        assert!(
            open_composed(&d.join("g"), &[&a]).is_err(),
            "a swapped shared partition is detected at open"
        );
        // Existing folder never overwritten.
        assert!(grow_depth(&[&b], &seg, &d.join("g"), &open_lim(&caps)).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn soft_metadata_allows_only_template_and_context_length() {
        let kv = |k: &str, v: serde_json::Value| Kv {
            key: k.into(),
            ty: 8,
            v,
        };
        let a = vec![
            kv("general.architecture", "qwen2".into()),
            kv("general.name", "a".into()),
            kv("qwen2.context_length", 8192.into()),
            kv("tokenizer.chat_template", "A".into()),
            kv("tokenizer.ggml.merges", "m".into()),
        ];
        let mut b = a.clone();
        b[1].v = "b".into();
        b[2].v = 32768.into();
        b[3].v = "B".into();
        assert_eq!(
            soft_metadata_diff(&a, &b, "qwen2").unwrap(),
            vec![
                "qwen2.context_length".to_string(),
                "tokenizer.chat_template".to_string()
            ]
        );
        // A tokenizer, architecture or missing key is never soft.
        let mut c = a.clone();
        c[4].v = "other".into();
        assert!(soft_metadata_diff(&a, &c, "qwen2")
            .unwrap_err()
            .contains("tokenizer.ggml.merges"));
        let mut c = a.clone();
        c[0].v = "llama".into();
        assert!(soft_metadata_diff(&a, &c, "qwen2").is_err());
        assert!(soft_metadata_diff(&a, &a[..4], "qwen2").is_err());
        // A look-alike key of another architecture is not soft.
        let mut c = a.clone();
        c.push(kv("llama.context_length", 1.into()));
        assert!(soft_metadata_diff(&a, &c, "qwen2").is_err());
        assert!(soft_key("qwen2.context_length", "qwen2") && !soft_key("qwen2x.context_length", "qwen2"));
        // Old records (no field) still read.
        let old = r#"{"format":"f","method":"merge_linear","sources":[],"weights":[],"segments":[],"kinship":[],
            "output_model_root":"r","shared":[],"written":[],"parameters":0}"#;
        let l: Lineage = serde_json::from_str(old).unwrap();
        assert!(l.metadata_from_first.is_empty());
        assert!(l.evidence.is_empty());
        assert!(!serde_json::to_string(&l).unwrap().contains("metadata_from_first"));
        assert!(!serde_json::to_string(&l).unwrap().contains("evidence"));
    }

    fn rec(subject: &str, benchmark: &str, score: u32, items: u32) -> EvidenceRec {
        EvidenceRec {
            kind: "merge-sanity-probe".into(),
            subject: subject.into(),
            record_sha256: "c".repeat(64),
            signer: "nexus-runtime:nxdb96".into(),
            benchmark: benchmark.into(),
            score,
            items,
            distillation_id: None,
        }
    }

    const RECIPE: MergeOptions = MergeOptions {
        soft_metadata: false,
        recipe_only: true,
    };

    /// A new folder with two models that differ in layer 1 and in the first number of the token table.
    fn pair(name: &str, ty: u32) -> (PathBuf, PathBuf, PathBuf) {
        let d = tmp(name);
        let mut layers: Vec<Layer> = (0..2).map(|l| layer_vals(0, 0.0, l)).collect();
        let mut g = globals(1);
        g[0][0] = 0.0;
        let a = model(&d, "a", &layers, &g, ty, None);
        layers[1] = layer_vals(3, 0.05, 1);
        // 0.75 of this number lies halfway between two f32 values, 0.7499999999999999 of it just below the middle:
        // the merged number tells which of the two weights was used.
        g[0][0] = 1.0 + f32::EPSILON;
        let b = model(&d, "b", &layers, &g, ty, None);
        (d, a, b)
    }

    fn files(d: &Path) -> Vec<String> {
        let names = std::fs::read_dir(d).unwrap();
        names.map(|e| e.unwrap().file_name().into_string().unwrap()).collect()
    }

    #[test]
    fn nxdb73_78_evidence_is_checked_and_compared_only_with_its_like() {
        let (d, a, b) = pair("evidence", T_F32);
        let m = d.join("m");
        merge_linear(&[&a, &b], &[1.0, 1.0], &m, &open_lim(&GrowthCaps::default())).unwrap();
        let mut output = rec("output", "sanity", 7, 10);
        output.distillation_id = Some("dst-20261224-01".into());
        attach_evidence(&m, &[rec("source:0", "sanity", 6, 10), output.clone()]).unwrap();
        assert!(
            !read_lineage(&m)
                .unwrap()
                .evaluate_evidence()
                .regressed_below_best_source
        );
        // 60 of 100 is another measurement than 7 of 10: it gets a row of its own.
        attach_evidence(&m, &[rec("source:1", "sanity", 60, 100)]).unwrap();
        let c = read_lineage(&m).unwrap().evaluate_evidence();
        assert_eq!(c.benchmarks.len(), 2, "{c:?}");
        assert!(!c.regressed_below_best_source);
        // The same subject and benchmark again: replaced.
        let all = attach_evidence(&m, &[rec("source:1", "sanity", 8, 10)]).unwrap();
        assert_eq!(all.len(), 3);
        assert_eq!(all[1], output);
        let c = read_lineage(&m).unwrap().evaluate_evidence();
        assert_eq!(
            (c.benchmarks[0].output_score, c.benchmarks[0].best_source_score),
            (Some(7), Some(8))
        );
        assert!(c.regressed_below_best_source);
        // Refused, and nothing of the call is kept.
        type Change = fn(&mut EvidenceRec);
        let bad: [Change; 7] = [
            |r| r.subject = "source:2".into(),
            |r| r.record_sha256 = "C".repeat(64),
            |r| r.kind = String::new(),
            |r| r.signer = "a\nb".into(),
            |r| r.benchmark = "b".repeat(129),
            |r| r.score = 11,
            |r| r.distillation_id = Some(" ".into()),
        ];
        for (i, change) in bad.iter().enumerate() {
            let mut r = rec("output", "other", 1, 10);
            change(&mut r);
            assert!(attach_evidence(&m, &[rec("output", "new", 1, 1), r]).is_err(), "{i}");
        }
        assert_eq!(read_lineage(&m).unwrap().evidence, all);
        // SECURITY: a record that holds such an entry is refused as a whole.
        let mut l = read_lineage(&m).unwrap();
        l.evidence[0].subject = "source:9".into();
        write_lineage(&m, &l).unwrap();
        assert_eq!(read_lineage(&m).unwrap_err(), "bad_evidence_subject");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn nxdb83_a_recipe_is_only_its_record_and_needs_no_room_for_tensors() {
        let (d, a, b) = pair("recipe-room", T_F32);
        let run = |recipe_only: bool, cap: u64| {
            let caps = GrowthCaps {
                max_storage_bytes: Some(cap),
                ..GrowthCaps::default()
            };
            let (out, opts) = (d.join("out"), MergeOptions { recipe_only, ..RECIPE });
            let r = merge_linear_with(&[&a, &b], &[0.1, 0.3], &out, &open_lim(&caps), &opts).ok()?;
            let names = files(&out);
            std::fs::remove_dir_all(&out).unwrap();
            Some((r, names))
        };
        // The smallest storage cap each of the two passes with.
        let least = |recipe_only: bool| {
            let (mut no, mut yes) = (0u64, 1 << 22);
            while yes - no > 1 {
                let mid = (no + yes) / 2;
                *(if run(recipe_only, mid).is_some() {
                    &mut yes
                } else {
                    &mut no
                }) = mid;
            }
            yes
        };
        let (merge, recipe) = (run(false, 1 << 22).unwrap(), run(true, 1 << 22).unwrap());
        assert_eq!(recipe.1, [LINEAGE_FILE]);
        assert_eq!((recipe.0.tensor_bytes_written, recipe.0.written_parts), (0, 0));
        assert_eq!(recipe.0.output_root, merge.0.output_root);
        assert!(merge.0.tensor_bytes_written > 0);
        assert_eq!(least(false) - least(true), merge.0.tensor_bytes_written);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn nxdb83_a_recipe_builds_its_model_and_keeps_its_evidence() {
        let caps = GrowthCaps::default();
        let lim = open_lim(&caps);
        let (d, a, b) = pair("recipe-build", T_F32);
        let (recipe, built) = (d.join("recipe"), d.join("built"));
        // Normalised once, 0.1 and 0.3 are 0.25 and 0.7499999999999999; a second time, 0.25000000000000006 and 0.75.
        let made = merge_linear_with(&[&a, &b], &[0.1, 0.3], &recipe, &lim, &RECIPE).unwrap();
        let sha = read_lineage(&recipe).unwrap().output_sha256.unwrap();
        let line = |file: &str, value: u32| {
            format!(
                r#"{{"format":"nexus-bench-evidence-v1","kind":"result","record_sha256":"{h}","record_id":"{id}","signer":"{h}","model_cid":"{id}","benchmark":"gsm8k","value_micro":{value},"direction":"higher","items":100,"hardware_class":"cpu","time_ms":1,"benchmark_version":"1","settings_sha256":"{h}","model_sha256":"{file}"}}"#,
                h = "0".repeat(64),
                id = format!("bafkreia{}", "a".repeat(51)),
            )
        };
        let source = read_lineage(&recipe).unwrap().sources[1].source_sha256.clone();
        let lines = format!("{}\r\n\n{}\n", line(&sha, 500_000), line(&source, 600_000));
        let (l, taken) = attach_results(&recipe, &lines, None).unwrap();
        assert_eq!(taken, 2);
        assert_eq!(
            (&l.results[0].subject[..], &l.results[1].subject[..]),
            ("output", "source:1")
        );
        assert!(l.evaluate_evidence().regressed_below_best_source);
        assert_eq!(attach_results(&recipe, &lines, None).unwrap().1, 0, "nothing newer");
        attach_evidence(&recipe, &[rec("output", "sanity", 1, 1)]).unwrap();
        // One line that is not about this model: none is kept.
        let foreign = format!(
            "{}\n{}",
            line(&sha, 1).replace(r#""time_ms":1"#, r#""time_ms":2"#),
            line(&"1".repeat(64), 1)
        );
        assert_eq!(
            attach_results(&recipe, &foreign, None).unwrap_err(),
            "line 2: evidence_other_model"
        );
        assert_eq!(attach_results(&recipe, "\n", None).unwrap_err(), "no_evidence");
        let l = read_lineage(&recipe).unwrap();
        assert_eq!(l.results[0].line.value_micro, 500_000);

        assert!(open_composed(&recipe, &[&a, &b]).err().unwrap().contains("materialize"));
        let rep = materialize_recipe(&recipe, &[&a, &b], &built, &lim).unwrap();
        assert_eq!(rep.output_root, made.output_root);
        let (m, got) = open_composed(&built, &[&a, &b]).unwrap();
        assert_eq!(m.export_gguf(&d.join("out.gguf")).unwrap().sha256, sha);
        assert_eq!(
            (got.weights, got.evidence, got.results),
            (l.weights, l.evidence, l.results)
        );
        assert_eq!(got.output_sha256, Some(sha));
        assert!(!got.recipe_only);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn nxdb83_a_recipe_is_refused_with_other_models_or_other_numbers() {
        let caps = GrowthCaps::default();
        let lim = open_lim(&caps);
        let (d, a, b) = pair("recipe-refused", T_F32);
        let (recipe, out) = (d.join("recipe"), d.join("out"));
        merge_linear_with(&[&a, &b], &[0.1, 0.3], &recipe, &lim, &RECIPE).unwrap();
        let refused = |sources: &[&Path], why: &str| {
            let e = materialize_recipe(&recipe, sources, &out, &lim).unwrap_err();
            assert!(e.contains(why), "{e}");
            assert!(!out.exists());
        };
        refused(&[&b, &a], "not the one the lineage record names");
        refused(&[&a], "number of source folders");
        refused(&[], "source models are needed");
        // SECURITY: a recipe from elsewhere with changed numbers.
        let good = read_lineage(&recipe).unwrap();
        for (weights, why) in [
            (vec![0.5, 0.5], "not the one the recipe names"),
            (vec![0.25, 0.25], "positive and finite, with a sum of 1"),
            (vec![1.5, -0.5], "positive and finite, with a sum of 1"),
            (vec![1.0], "one weight each"),
        ] {
            let l = Lineage {
                weights,
                ..good.clone()
            };
            write_lineage(&recipe, &l).unwrap();
            refused(&[&a, &b], why);
        }
        write_lineage(
            &recipe,
            &Lineage {
                recipe_only: false,
                ..good.clone()
            },
        )
        .unwrap();
        refused(&[&a, &b], "not a recipe");
        // A hash of the output that is no hash.
        let odd = Some("x".repeat(64));
        write_lineage(
            &recipe,
            &Lineage {
                output_sha256: odd,
                ..good
            },
        )
        .unwrap();
        refused(&[&a, &b], "lineage record refused");
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// The same sources and weights give the same model on every machine and in every later version: whoever changes
    /// one of these values breaks the recipes that people already have.
    #[test]
    fn nxdb83_merged_models_have_fixed_roots() {
        let caps = GrowthCaps::default();
        for (ty, root, sha) in GOLDEN {
            let (d, a, b) = pair(&format!("golden{ty}"), ty);
            let out = d.join("m");
            merge_linear(&[&a, &b], &[0.1, 0.3], &out, &open_lim(&caps)).unwrap();
            let l = read_lineage(&out).unwrap();
            assert_eq!(
                (&l.output_model_root[..], l.output_sha256.as_deref()),
                (root, Some(sha)),
                "type {ty}"
            );
            std::fs::remove_dir_all(&d).unwrap();
        }
    }

    /// Tensor type, model root, SHA-256 of the model as a GGUF file.
    const GOLDEN: [(u32, &str, &str); 3] = [
        (
            T_F32,
            "6928888720c2de9f2c7953c4723d4ea367c240ea6344c84c733e9ef63897da4f",
            "e0ec2c58975beaff1c8bbf2b920e7e7c3ad0c6d364732ec6a52913a98202e827",
        ),
        (
            T_F16,
            "b39c41c181ad09ac0d01d474dff8049799fb3660d04bef8583cfa11295ee3519",
            "54a2e6df605349fd289c3ae6f5e9d991175b0e9e4c6ae450126673a9fac1f0a1",
        ),
        (
            T_BF16,
            "52d453280556698adf33ea1fa067d10627238c39030494d02e5f62710da83a14",
            "453ea6b9395792327a5bd58bc84f2b9c092501d393e596758af77607e54ca73a",
        ),
    ];

    /// `kinship` promises a merge only when the merge takes the pair.
    #[test]
    fn kinship_says_compatible_only_for_a_pair_that_can_be_merged() {
        let d = tmp("kinship-merge");
        let la: Vec<Layer> = (0..2).map(|l| layer_vals(0, 0.0, l)).collect();
        let lb: Vec<Layer> = (0..2).map(|l| layer_vals(3, 0.05, l)).collect();
        let g = globals(1);
        let a = model(&d, "a", &la, &g, T_F32, None);
        let b = model(&d, "b", &lb, &g, T_F32, None);
        let deeper: Vec<Layer> = (0..3).map(|l| layer_vals(0, 0.0, l)).collect();
        let c = model(&d, "c", &deeper, &g, T_F32, None);
        let r = kinship_folders(&a, &b).unwrap();
        assert!(
            r.compatible && r.refused_because.is_none() && r.soft_metadata_keys.is_empty(),
            "{r:?}"
        );
        let r = kinship_folders(&a, &c).unwrap();
        assert!(!r.compatible && r.cosine > 0.9 && r.refused_because.is_some(), "{r:?}");
        // The order of the metadata in a file means nothing: such a pair merges without an option, as `kinship` says.
        let swapped = |m: &[Kv]| -> Vec<Kv> { m.iter().rev().cloned().collect() };
        let meta = Model::open(&a).unwrap().metadata;
        assert!(meta.len() > 2 && same_metadata(&meta, &swapped(&meta)));
        let twice: Vec<Kv> = meta.iter().chain(&meta[..]).cloned().collect();
        assert!(!same_metadata(&meta, &twice) && !same_metadata(&meta, &meta[1..]));
        let _ = std::fs::remove_dir_all(&d);
    }
}

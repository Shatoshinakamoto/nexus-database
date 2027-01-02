// =============================================================================
// File: crates/nxdb/src/model.rs
// Purpose: NXDB-60a, the native model schema (`nxdb-model-v1`, plan section 2.12): a GGUF model converted into
//          records a database-driven runtime asks for by key, instead of a model file kept as it is (TWL-4 kept the
//          GGUF header as the model's description). A model folder holds:
//            model.nxdbp            `model/json` (the schema: family, layer count, every tensor's kind, layer, role,
//                                   type, shape, size and where it lives), `model/metadata` (every GGUF key with its
//                                   type and exact value: integers as numbers, floats as their bits), `source/gaps`
//                                   (the source's padding bytes, so the source can be rebuilt byte for byte)
//            layers/lNNNNN.nxdbp    one partition per transformer block; a stacked MoE expert tensor is split into
//                                   one segment per expert (`<role>/eNNNN`), so a runtime reads only chosen experts
//            globals.nxdbp          tensors outside the blocks (output norm, output head, rope tables)
//            rows.nxdbp             lookup tables read by row (token embeddings, per-layer embeddings), 64 KiB
//                                   chunks so one row's read checks little more than the row
//          `export_gguf` rebuilds the GGUF from the records and proves it byte-identical (SHA-256), so a model run
//          from NXDB gives the same logits as the source by construction.
// Inputs:  a GGUF file (UNTRUSTED: downloads, peers) or a model folder (UNTRUSTED partitions); destination paths
//          (operator).
// Outputs: new files and folders only (never overwrites); JSON reports (names, sizes, hashes; never weights).
// Trust boundary: the GGUF header is parsed with hard caps on every count and length, checked arithmetic, an
//          allow-list of value types and of tensor element types (unknown types are refused, since their sizes are
//          unknown), and checks that every tensor lies inside the file, aligned, in order, without overlap. Model
//          folders are read through the partition reader (every chunk verified) and a strict schema check; partition
//          paths come from an allow-list pattern, never from free text (CWE-20, CWE-22, CWE-190, CWE-400, CWE-787).
// Security controls:
//   - Integrity (NIST SI-7): the source SHA-256 is recorded at import; export hashes while writing and deletes its
//     output when the hash differs; every tensor and row read is chunk-verified.
//   - Exact values: floats are kept as bit patterns and booleans as their byte, so no JSON rounding can change a
//     model's metadata (CWE-681).
//   - Caps (CWE-400): header 512 MiB, strings 16 MiB, arrays 16 Mi items, nesting depth 2, 1 Mi keys, 65,535 tensors,
//     4 dims, 2^48 elements, 100,000 layers, 4,096 experts per tensor, metadata JSON 512 MiB, padding 64 MiB.
//   - Licences: this code moves bytes; it does not change a model's licence. Never commit or share converted
//     copies of non-redistributable weights (for example TwIL-8B, webAI Non-Commercial 1.0).
// Dependencies: partition.rs, gguf.rs (`ggml_block`); serde, serde_json, sha2 (pinned). No new dependency.
// =============================================================================

use crate::gguf::ggml_block;
use crate::partition::{hex, publish_no_clobber, temp_path_for, PartitionReader, PartitionWriter, SegmentKind};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Format name of a model folder (`model/json` `format`, partition attribute `model_format`).
pub const MODEL_FORMAT: &str = "nxdb-model-v1";
/// The schema partition inside a model folder.
pub const MODEL_FILE: &str = "model.nxdbp";

const GGUF_MAGIC: u32 = 0x4655_4747;
const MAX_HEADER_BYTES: u64 = 512 << 20;
const MAX_STRING: u64 = 16 << 20;
const MAX_ARRAY: u64 = 16 << 20;
const MAX_KV: u64 = 1 << 20;
const MAX_TENSORS: u64 = 65_535;
const MAX_DIMS: u32 = 4;
const MAX_ELEMENTS: u64 = 1 << 48;
const MAX_LAYERS: u32 = 100_000;
const MAX_EXPERTS: u64 = 4096;
const MAX_METADATA_JSON: u64 = 512 << 20;
const MAX_SCHEMA_JSON: u64 = 64 << 20;
const MAX_GAP_BYTES: u64 = 64 << 20;
const DEFAULT_ALIGNMENT: u64 = 32;
/// Tensors read by row: their segments go to `rows.nxdbp`.
const ROW_TABLES: [&str; 2] = ["token_embd.weight", "per_layer_token_embd.weight"];

/// One GGUF metadata entry with its exact value: `ty` is the GGUF value type (0 u8 .. 12 f64); integers are JSON
/// numbers, f32 / f64 their bit patterns (u32 / u64), bool its byte, strings UTF-8, arrays `{"elem": T, "values": []}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Kv {
    pub key: String,
    pub ty: u32,
    pub v: Value,
}

/// Where the model came from, and what is needed to rebuild it byte for byte.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    /// `gguf` (other sources are later rows of NXDB-60).
    pub format: String,
    pub version: u32,
    pub bytes: u64,
    pub sha256: String,
    pub alignment: u64,
    /// Absolute offset of the tensor data area.
    pub data_start: u64,
    /// Tensor names in the order the source header lists them (offsets may be in another order).
    pub tensor_order: Vec<String>,
    /// Padding lengths: [0] from the header's end to the data area, then one after each tensor (offset order).
    pub gap_lens: Vec<u64>,
}

/// One tensor of the model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TensorRec {
    pub name: String,
    /// `layer` (inside a block), `global`, or `rows` (a lookup table read by row).
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layer: Option<u32>,
    /// The name inside its block (`attn_q.weight`), or the whole name outside blocks.
    pub role: String,
    pub ggml_type: u32,
    pub dims: Vec<u64>,
    pub bytes: u64,
    /// Offset in the source data area.
    pub offset: u64,
    /// The partition holding it, model-relative.
    pub part: String,
    /// Experts it was split into (one segment each), for stacked MoE tensors.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub experts: Option<u64>,
}

/// The schema (`model/json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Schema {
    pub format: String,
    /// `general.architecture` (the runtime family), when the source names one.
    pub family: Option<String>,
    /// Transformer blocks (highest `blk.N` + 1).
    pub layers: u32,
    pub source: Source,
    /// Tensors in source offset order.
    pub tensors: Vec<TensorRec>,
}

/// What an import wrote.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ImportReport {
    pub family: Option<String>,
    pub layers: u32,
    pub tensors: usize,
    pub layer_tensors: usize,
    pub global_tensors: usize,
    pub row_tables: usize,
    /// Stacked expert tensors split per expert, and the expert segments they became.
    pub expert_tensors: usize,
    pub expert_segments: u64,
    pub metadata_keys: usize,
    pub source_bytes: u64,
    pub source_sha256: String,
    pub partitions: usize,
    pub model_root: String,
    pub seconds: f64,
}

/// What an export wrote.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ExportReport {
    pub bytes: u64,
    pub sha256: String,
    pub matches_source: bool,
    pub seconds: f64,
}

/// Result of [`Model::selective_cost`].
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SelectiveCost {
    pub model_bytes: u64,
    /// Tensors every request needs (not expert-split, not lookup tables).
    pub dense_bytes: u64,
    /// The requested rows and experts only.
    pub selected_bytes: u64,
    pub needed_bytes: u64,
    /// `needed_bytes / model_bytes`.
    pub fraction_read: f64,
}

/// One row read by key.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RowRead {
    pub table: String,
    pub row: u64,
    pub rows: u64,
    pub bytes: u64,
    /// SHA-256 of the row's bytes (the weights themselves are not printed).
    pub sha256: String,
    pub micros: f64,
}

// A metadata value for people to read (`nxdb model show --metadata`): floats decoded from their bits, arrays as
// their element type and length, strings over 200 characters cut (marked with their full length). The stored value
// is unchanged; this is display only. (Note left without its item; kept as a plain comment.)

/// Tokenizer vocabulary records extracted from `Model.metadata` (NXDB-60).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelVocab {
    pub model: Option<String>,
    pub tokens: Vec<String>,
    pub scores: Vec<f32>,
    pub merges: Vec<String>,
    pub bos_token_id: Option<u64>,
    pub eos_token_id: Option<u64>,
    pub unk_token_id: Option<u64>,
    pub pad_token_id: Option<u64>,
    pub add_bos_token: Option<bool>,
    pub add_eos_token: Option<bool>,
}

/// Chat template and stop-word records extracted from `Model.metadata` (NXDB-60).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelTemplate {
    pub chat_template: Option<String>,
    pub stop_words: Vec<String>,
}

pub fn display_value(kv: &Kv) -> Value {
    match (kv.ty, &kv.v) {
        (6, Value::Number(n)) => n
            .as_u64()
            .and_then(|b| u32::try_from(b).ok())
            .map_or(Value::Null, |b| serde_json::json!(f32::from_bits(b))),
        (12, Value::Number(n)) => n.as_u64().map_or(Value::Null, |b| serde_json::json!(f64::from_bits(b))),
        (7, Value::Number(n)) => Value::Bool(n.as_u64() == Some(1)),
        (9, Value::Object(o)) => serde_json::json!({
            "elem": o.get("elem").cloned().unwrap_or(Value::Null),
            "len": o.get("values").and_then(Value::as_array).map_or(0, Vec::len),
        }),
        (8, Value::String(t)) if t.chars().count() > 200 => {
            serde_json::json!({"text": t.chars().take(200).collect::<String>(), "chars": t.chars().count()})
        }
        (_, v) => v.clone(),
    }
}

/// SHA-256 of `b` as lowercase hex (reports print a row's hash, never its weights).
pub fn sha256_hex(b: &[u8]) -> String {
    hex(&Sha256::digest(b))
}

pub(crate) fn err(m: impl Into<String>) -> String {
    m.into()
}

/// Bounded little-endian reader for the GGUF header.
struct Hdr<R: Read> {
    inner: R,
    pos: u64,
    limit: u64,
}

impl<R: Read> Hdr<R> {
    fn take(&mut self, n: u64) -> Result<(), String> {
        let end = self.pos.checked_add(n).ok_or("gguf: header offset overflow")?;
        if end > self.limit {
            return Err(err("gguf: header runs past the file or the 512 MiB cap"));
        }
        self.pos = end;
        Ok(())
    }
    fn arr<const N: usize>(&mut self) -> Result<[u8; N], String> {
        self.take(N as u64)?;
        let mut b = [0u8; N];
        self.inner.read_exact(&mut b).map_err(|_| "gguf: header truncated")?;
        Ok(b)
    }
    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.arr::<4>()?))
    }
    fn u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.arr::<8>()?))
    }
    fn string(&mut self) -> Result<String, String> {
        let n = self.u64()?;
        if n > MAX_STRING {
            return Err(err("gguf: string longer than 16 MiB"));
        }
        self.take(n)?;
        let mut b = vec![0u8; n as usize];
        self.inner.read_exact(&mut b).map_err(|_| "gguf: header truncated")?;
        String::from_utf8(b).map_err(|_| err("gguf: string is not UTF-8"))
    }
    /// One scalar of GGUF type `t` as its exact JSON form.
    fn scalar(&mut self, t: u32) -> Result<Value, String> {
        Ok(match t {
            0 | 7 => Value::from(self.arr::<1>()?[0]),
            1 => Value::from(self.arr::<1>()?[0] as i8),
            2 => Value::from(u16::from_le_bytes(self.arr::<2>()?)),
            3 => Value::from(i16::from_le_bytes(self.arr::<2>()?)),
            4 | 6 => Value::from(self.u32()?),
            5 => Value::from(i32::from_le_bytes(self.arr::<4>()?)),
            10 | 12 => Value::from(self.u64()?),
            11 => Value::from(i64::from_le_bytes(self.arr::<8>()?)),
            8 => Value::from(self.string()?),
            _ => return Err(err("gguf: unknown metadata value type")),
        })
    }
    fn value(&mut self, t: u32, depth: u32) -> Result<Value, String> {
        if t != 9 {
            return self.scalar(t);
        }
        if depth >= 2 {
            return Err(err("gguf: arrays nested too deeply"));
        }
        let et = self.u32()?;
        let count = self.u64()?;
        if count > MAX_ARRAY {
            return Err(err("gguf: array longer than 16 Mi items"));
        }
        let mut vals = Vec::with_capacity(count.min(1 << 16) as usize);
        for _ in 0..count {
            vals.push(self.value(et, depth + 1)?);
        }
        Ok(serde_json::json!({"elem": et, "values": vals}))
    }
}

/// Writes one value of GGUF type `t` from its JSON form; refuses any value that does not fit its type exactly.
fn put_value(out: &mut Vec<u8>, t: u32, v: &Value, depth: u32) -> Result<(), String> {
    let bad = || err("model metadata: a value does not match its type");
    let int = |v: &Value| v.as_i64().ok_or_else(bad);
    let uint = |v: &Value| v.as_u64().ok_or_else(bad);
    match t {
        0 | 7 => out.push(u8::try_from(uint(v)?).map_err(|_| bad())?),
        1 => out.push(i8::try_from(int(v)?).map_err(|_| bad())? as u8),
        2 => out.extend(u16::try_from(uint(v)?).map_err(|_| bad())?.to_le_bytes()),
        3 => out.extend(i16::try_from(int(v)?).map_err(|_| bad())?.to_le_bytes()),
        4 | 6 => out.extend(u32::try_from(uint(v)?).map_err(|_| bad())?.to_le_bytes()),
        5 => out.extend(i32::try_from(int(v)?).map_err(|_| bad())?.to_le_bytes()),
        10 | 12 => out.extend(uint(v)?.to_le_bytes()),
        11 => out.extend(int(v)?.to_le_bytes()),
        8 => {
            let s = v.as_str().ok_or_else(bad)?;
            out.extend((s.len() as u64).to_le_bytes());
            out.extend(s.as_bytes());
        }
        9 => {
            if depth >= 2 {
                return Err(err("model metadata: arrays nested too deeply"));
            }
            let o = v.as_object().filter(|o| o.len() == 2).ok_or_else(bad)?;
            let et = u32::try_from(o.get("elem").and_then(Value::as_u64).ok_or_else(bad)?).map_err(|_| bad())?;
            let vals = o.get("values").and_then(Value::as_array).ok_or_else(bad)?;
            out.extend(et.to_le_bytes());
            out.extend((vals.len() as u64).to_le_bytes());
            for x in vals {
                put_value(out, et, x, depth + 1)?;
            }
        }
        _ => return Err(err("model metadata: unknown value type")),
    }
    Ok(())
}

/// Allow-listed names: segment-safe tensor names (`[A-Za-z0-9._:+-]`, 1..=200 bytes, no `/`).
pub(crate) fn valid_tensor_name(s: &str) -> bool {
    (1..=200).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:+-".contains(&b))
}

/// Model-relative partition paths a schema may name (CWE-22): `globals.nxdbp`, `rows.nxdbp`, `layers/lNNNNN.nxdbp`.
pub(crate) fn valid_part(s: &str) -> bool {
    s == "globals.nxdbp"
        || s == "rows.nxdbp"
        || (s.len() == 19
            && s.starts_with("layers/l")
            && s.ends_with(".nxdbp")
            && s[8..13].bytes().all(|b| b.is_ascii_digit()))
}

pub(crate) fn layer_part(l: u32) -> String {
    format!("layers/l{l:05}.nxdbp")
}

/// Splits `blk.N.role` into (N, role).
pub(crate) fn split_block(name: &str) -> Option<(u32, &str)> {
    let rest = name.strip_prefix("blk.")?;
    let (n, role) = rest.split_once('.')?;
    if n.is_empty() || n.len() > 6 || !n.bytes().all(|b| b.is_ascii_digit()) || role.is_empty() {
        return None;
    }
    Some((n.parse().ok()?, role))
}

/// A stacked expert tensor: 3 dims, a role naming experts, the expert count in the outermost dim.
pub(crate) fn expert_count(role: &str, dims: &[u64]) -> Option<u64> {
    // `then` (not `then_some`): the argument must not be read unless the length check passed.
    (dims.len() == 3 && role.contains("_exps") && (2..=MAX_EXPERTS).contains(&dims[2])).then(|| dims[2])
}

/// Parsed GGUF header: metadata, tensor infos in header order, header length.
struct Parsed {
    version: u32,
    kvs: Vec<Kv>,
    /// (name, dims, ggml type, offset), header order.
    infos: Vec<(String, Vec<u64>, u32, u64)>,
    header_len: u64,
    alignment: u64,
}

fn parse_header(src: &Path, file_len: u64) -> Result<Parsed, String> {
    let f = File::open(src).map_err(|_| err("cannot open the GGUF file"))?;
    let mut r = Hdr {
        inner: BufReader::with_capacity(1 << 20, f),
        pos: 0,
        limit: file_len.min(MAX_HEADER_BYTES),
    };
    if r.u32()? != GGUF_MAGIC {
        return Err(err("gguf: bad magic"));
    }
    let version = r.u32()?;
    if !(2..=3).contains(&version) {
        return Err(err("gguf: only versions 2 and 3 are supported"));
    }
    let n_tensors = r.u64()?;
    let kv_count = r.u64()?;
    if n_tensors > MAX_TENSORS || kv_count > MAX_KV {
        return Err(err("gguf: tensor or metadata count above the cap"));
    }
    let mut kvs = Vec::with_capacity(kv_count.min(4096) as usize);
    let mut alignment = DEFAULT_ALIGNMENT;
    let mut keys = BTreeSet::new();
    for _ in 0..kv_count {
        let key = r.string()?;
        if key.len() > 256 || key.chars().any(char::is_control) || !keys.insert(key.clone()) {
            return Err(err("gguf: metadata key too long, not printable or repeated"));
        }
        let ty = r.u32()?;
        let v = r.value(ty, 0)?;
        if key == "general.alignment" {
            // SECURITY: alignment drives every offset below; only sane powers of two (CWE-1284).
            let a = v
                .as_u64()
                .filter(|a| ty == 4 && a.is_power_of_two() && (8..=(1 << 20)).contains(a));
            alignment = a.ok_or("gguf: general.alignment must be a u32 power of two in 8..=1 MiB")?;
        }
        kvs.push(Kv { key, ty, v });
    }
    let mut infos = Vec::with_capacity(n_tensors as usize);
    for _ in 0..n_tensors {
        let name = r.string()?;
        let n_dims = r.u32()?;
        if !(1..=MAX_DIMS).contains(&n_dims) {
            return Err(err("gguf: tensor must have 1..=4 dimensions"));
        }
        let mut dims = Vec::with_capacity(n_dims as usize);
        for _ in 0..n_dims {
            dims.push(r.u64()?);
        }
        let t = r.u32()?;
        let off = r.u64()?;
        infos.push((name, dims, t, off));
    }
    Ok(Parsed {
        version,
        kvs,
        infos,
        header_len: r.pos,
        alignment,
    })
}

/// Bytes a tensor needs, from its type's block size (None: unknown type or not a whole number of blocks).
pub(crate) fn tensor_bytes(dims: &[u64], t: u32) -> Option<u64> {
    let (be, bb) = ggml_block(t)?;
    let el = dims
        .iter()
        .try_fold(1u64, |a, d| a.checked_mul(*d))
        .filter(|e| *e <= MAX_ELEMENTS)?;
    el.is_multiple_of(be).then(|| (el / be).checked_mul(bb))?
}

/// Builds the schema (and checks the layout) from a parsed header.
fn schema_of(p: &Parsed, file_len: u64, sha256: String) -> Result<Schema, String> {
    let a = p.alignment;
    let data_start = p
        .header_len
        .checked_add(a - 1)
        .map(|v| v / a * a)
        .ok_or("gguf: overflow")?;
    if data_start > file_len {
        return Err(err("gguf: no data area"));
    }
    let data_len = file_len - data_start;
    let mut names = BTreeSet::new();
    let mut tensors = Vec::with_capacity(p.infos.len());
    let mut layers = 0u32;
    for (name, dims, t, off) in &p.infos {
        if !valid_tensor_name(name) || !names.insert(name.as_str()) {
            return Err(format!("tensor name {name:?} is not allowed or repeated"));
        }
        if off % a != 0 {
            return Err(err("gguf: tensor offset not aligned"));
        }
        let bytes =
            tensor_bytes(dims, *t).ok_or_else(|| format!("tensor {name}: element type {t} is not supported yet"))?;
        // A lookup table needs a row dimension (2+ dims); a 1-dim table stays a plain global tensor.
        let (kind, layer, role, part) = if ROW_TABLES.contains(&name.as_str()) && dims.len() >= 2 {
            ("rows", None, name.clone(), "rows.nxdbp".to_string())
        } else if let Some((l, role)) = split_block(name) {
            if l >= MAX_LAYERS {
                return Err(err("gguf: block number above the cap"));
            }
            layers = layers.max(l + 1);
            ("layer", Some(l), role.to_string(), layer_part(l))
        } else {
            ("global", None, name.clone(), "globals.nxdbp".to_string())
        };
        let experts = if kind == "layer" {
            expert_count(&role, dims)
        } else {
            None
        };
        tensors.push(TensorRec {
            name: name.clone(),
            kind: kind.into(),
            layer,
            role,
            ggml_type: *t,
            dims: dims.clone(),
            bytes,
            offset: *off,
            part,
            experts,
        });
    }
    tensors.sort_by_key(|t| t.offset);
    // SECURITY: every tensor inside the data area, in order, without overlap (CWE-787 for later loaders).
    let mut gap_lens = vec![data_start - p.header_len];
    for i in 0..tensors.len() {
        let end = tensors[i]
            .offset
            .checked_add(tensors[i].bytes)
            .ok_or("gguf: overflow")?;
        let next = tensors.get(i + 1).map(|t| t.offset).unwrap_or(data_len);
        if end > next || (i + 1 < tensors.len() && tensors[i].offset >= next) {
            return Err(err("gguf: tensors overlap or run past the file"));
        }
        gap_lens.push(next - end);
    }
    if tensors.is_empty() {
        gap_lens.push(data_len);
    } else if tensors[0].offset != 0 {
        // Bytes between the data start and the first tensor belong to the first gap.
        gap_lens[0] += tensors[0].offset;
    }
    if gap_lens.iter().sum::<u64>() > MAX_GAP_BYTES {
        return Err(err("gguf: more than 64 MiB of padding"));
    }
    Ok(Schema {
        format: MODEL_FORMAT.into(),
        family: p
            .kvs
            .iter()
            .find(|k| k.key == "general.architecture" && k.ty == 8)
            .and_then(|k| k.v.as_str())
            .filter(|s| s.len() <= 64 && s.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c)))
            .map(str::to_string),
        layers,
        source: Source {
            format: "gguf".into(),
            version: p.version,
            bytes: file_len,
            sha256,
            alignment: a,
            data_start,
            tensor_order: p.infos.iter().map(|i| i.0.clone()).collect(),
            gap_lens,
        },
        tensors,
    })
}

/// Checks a schema read back from a model folder (fail closed).
pub(crate) fn check_schema(s: &Schema) -> Result<(), String> {
    let bad = |m: &str| Err(format!("model schema refused: {m}"));
    if s.format != MODEL_FORMAT || s.source.format != "gguf" {
        return bad("unknown format");
    }
    if s.layers > MAX_LAYERS || s.tensors.len() as u64 > MAX_TENSORS {
        return bad("counts above the caps");
    }
    let src = &s.source;
    if !(src.alignment.is_power_of_two() && (8..=(1 << 20)).contains(&src.alignment))
        || src.sha256.len() != 64
        || !src.sha256.bytes().all(|b| b.is_ascii_hexdigit())
        || src.gap_lens.len() != s.tensors.len().max(1) + usize::from(!s.tensors.is_empty())
        || src.gap_lens.iter().sum::<u64>() > MAX_GAP_BYTES
        || src.tensor_order.len() != s.tensors.len()
    {
        return bad("source description");
    }
    let order: BTreeSet<&str> = src.tensor_order.iter().map(String::as_str).collect();
    let mut prev_end = 0u64;
    for (i, t) in s.tensors.iter().enumerate() {
        let ok = valid_tensor_name(&t.name)
            && order.contains(t.name.as_str())
            && valid_part(&t.part)
            && ["layer", "global", "rows"].contains(&t.kind.as_str())
            && (t.kind != "rows" || t.dims.len() >= 2)
            && (t.kind == "layer") == t.layer.is_some()
            && t.layer.is_none_or(|l| l < s.layers && t.part == layer_part(l))
            && tensor_bytes(&t.dims, t.ggml_type) == Some(t.bytes)
            && (i == 0 || t.offset >= prev_end)
            && t.experts.is_none_or(|e| expert_count(&t.role, &t.dims) == Some(e));
        if !ok {
            return bad("tensor record");
        }
        prev_end = t.offset.saturating_add(t.bytes);
    }
    if order.len() != s.tensors.len() {
        return bad("tensor order repeats a name");
    }
    Ok(())
}

/// Segment names of a tensor inside its partition (one per expert when split).
pub(crate) fn segment_names(t: &TensorRec) -> Vec<String> {
    match t.experts {
        Some(n) => (0..n).map(|e| format!("{}/e{e:04}", t.role)).collect(),
        None => vec![t.role.clone()],
    }
}

/// NXDB-60a: converts the GGUF at `src` into a new model folder `dest` (must not exist).
///
/// # Errors
/// A header that fails a check, an element type not supported yet, a tensor name outside the allow-list, or a
/// write failure. On error the new folder is removed (it holds only files this call wrote).
///
/// # Security
/// Parses only the header with caps; tensor bytes are copied, never interpreted; every partition is published
/// no-clobber; the source SHA-256 is recorded so export can prove a byte-identical rebuild (NIST SI-7).
pub fn import_gguf(src: &Path, dest: &Path) -> Result<ImportReport, String> {
    let t0 = Instant::now();
    if std::fs::symlink_metadata(dest).is_ok() {
        return Err(err("the model folder exists; refusing to overwrite"));
    }
    let file_len = std::fs::metadata(src)
        .map_err(|_| err("cannot read the GGUF file"))?
        .len();
    let parsed = parse_header(src, file_len)?;
    // Pass 1: the whole file's SHA-256 and every padding byte, in file order.
    let mut f = BufReader::with_capacity(4 << 20, File::open(src).map_err(|_| err("cannot open the GGUF file"))?);
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf).map_err(|_| err("cannot read the GGUF file"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let schema = schema_of(&parsed, file_len, hex(&hasher.finalize()))?;
    let mut src_file = File::open(src).map_err(|_| err("cannot open the GGUF file"))?;
    let mut gaps = Vec::new();
    {
        let mut at = parsed.header_len;
        let mut read_gap = |at: u64, len: u64, gaps: &mut Vec<u8>| -> Result<(), String> {
            src_file.seek(SeekFrom::Start(at)).map_err(|_| err("seek"))?;
            let mut g = vec![0u8; len as usize];
            src_file.read_exact(&mut g).map_err(|_| err("cannot read padding"))?;
            gaps.extend(g);
            Ok(())
        };
        read_gap(at, schema.source.gap_lens[0], &mut gaps)?;
        for (i, t) in schema.tensors.iter().enumerate() {
            at = schema.source.data_start + t.offset + t.bytes;
            read_gap(at, schema.source.gap_lens[i + 1], &mut gaps)?;
        }
    }
    std::fs::create_dir(dest).map_err(|_| err("cannot create the model folder"))?;
    let result = write_model(src, dest, &parsed.kvs, &schema, &gaps);
    match result {
        Ok((root, partitions)) => {
            let n = |k: &str| schema.tensors.iter().filter(|t| t.kind == k).count();
            Ok(ImportReport {
                family: schema.family.clone(),
                layers: schema.layers,
                tensors: schema.tensors.len(),
                layer_tensors: n("layer"),
                global_tensors: n("global"),
                row_tables: n("rows"),
                expert_tensors: schema.tensors.iter().filter(|t| t.experts.is_some()).count(),
                expert_segments: schema.tensors.iter().filter_map(|t| t.experts).sum(),
                metadata_keys: parsed.kvs.len(),
                source_bytes: file_len,
                source_sha256: schema.source.sha256.clone(),
                partitions,
                model_root: root,
                seconds: t0.elapsed().as_secs_f64(),
            })
        }
        Err(e) => {
            // The folder was created by this call and holds only its files.
            let _ = std::fs::remove_dir_all(dest);
            Err(e)
        }
    }
}

/// Writes every partition of a model folder; returns the schema partition's root and the partition count.
fn write_model(src: &Path, dest: &Path, kvs: &[Kv], schema: &Schema, gaps: &[u8]) -> Result<(String, usize), String> {
    let mut by_part: BTreeMap<&str, Vec<&TensorRec>> = BTreeMap::new();
    for t in &schema.tensors {
        by_part.entry(t.part.as_str()).or_default().push(t);
    }
    if schema.layers > 0 {
        std::fs::create_dir(dest.join("layers")).map_err(|_| err("cannot create layers/"))?;
    }
    let mut f = File::open(src).map_err(|_| err("cannot open the GGUF file"))?;
    for (part, ts) in &by_part {
        let chunk = if *part == "rows.nxdbp" { 64 << 10 } else { 1 << 20 };
        let segs: u64 = ts.iter().map(|t| t.experts.unwrap_or(1)).sum();
        let total: u64 = ts.iter().map(|t| t.bytes).sum();
        let reserve = 65_536 + (total / chunk + segs) * 72 + segs * 512;
        let mut w = PartitionWriter::create(&dest.join(part), chunk, reserve).map_err(|e| e.to_string())?;
        w.set_attr("model_format", MODEL_FORMAT);
        w.set_attr("source_sha256", &schema.source.sha256);
        for t in ts {
            let names = segment_names(t);
            let each = t.bytes / names.len() as u64;
            for (k, name) in names.iter().enumerate() {
                let mut attrs = BTreeMap::from([
                    ("tensor".to_string(), t.name.clone()),
                    ("ggml_type".to_string(), t.ggml_type.to_string()),
                    (
                        "dims".to_string(),
                        t.dims.iter().map(u64::to_string).collect::<Vec<_>>().join("x"),
                    ),
                ]);
                if t.experts.is_some() {
                    attrs.insert("expert".to_string(), k.to_string());
                }
                let at = schema.source.data_start + t.offset + each * k as u64;
                f.seek(SeekFrom::Start(at)).map_err(|_| err("seek"))?;
                let kind = if t.kind == "rows" {
                    SegmentKind::Table
                } else {
                    SegmentKind::Extent
                };
                w.add_segment(name, kind, attrs, &mut (&mut f).take(each), each)
                    .map_err(|e| e.to_string())?;
            }
        }
        w.finish().map_err(|e| e.to_string())?;
    }
    let root = write_schema_partition(dest, kvs, schema, gaps)?;
    Ok((root, by_part.len() + 1))
}

/// Writes `model.nxdbp` (schema, metadata, padding) into `dest` and returns its partition root. Shared by the
/// importer and by lineage.rs (NXDB-47), which writes the schema of a grown or merged model.
pub(crate) fn write_schema_partition(dest: &Path, kvs: &[Kv], schema: &Schema, gaps: &[u8]) -> Result<String, String> {
    let schema_json = serde_json::to_vec(schema).map_err(|e| e.to_string())?;
    let meta_json = serde_json::to_vec(kvs).map_err(|e| e.to_string())?;
    if schema_json.len() as u64 > MAX_SCHEMA_JSON || meta_json.len() as u64 > MAX_METADATA_JSON {
        return Err(err("model schema or metadata above the caps"));
    }
    let total = (schema_json.len() + meta_json.len() + gaps.len()) as u64;
    let mut w = PartitionWriter::create(&dest.join(MODEL_FILE), 1 << 20, 65_536 + (total >> 20) * 72)
        .map_err(|e| e.to_string())?;
    w.set_attr("model_format", MODEL_FORMAT);
    w.set_attr("source_sha256", &schema.source.sha256);
    if let Some(fam) = &schema.family {
        w.set_attr("family", fam);
    }
    for (name, bytes) in [
        ("model/json", &schema_json[..]),
        ("model/metadata", &meta_json[..]),
        ("source/gaps", gaps),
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
    let m = w.finish().map_err(|e| e.to_string())?;
    Ok(m.root)
}

/// Writes a tensor's bytes and answers how many, or `None` when the model's own partition has them.
pub(crate) type TensorSource<'a> = dyn Fn(&TensorRec, &mut dyn Write) -> Result<Option<u64>, String> + 'a;

/// A model folder opened for reading: its schema, metadata and padding, every byte verified.
pub struct Model {
    dir: PathBuf,
    pub schema: Schema,
    pub metadata: Vec<Kv>,
    gaps: Vec<u8>,
    pub root: String,
    /// NXDB-47: model-relative partition path -> another file that holds it (a grown or merged model keeps the
    /// partitions it did not change in its sources). Empty for an ordinary model folder.
    refs: BTreeMap<String, PathBuf>,
}

impl Model {
    /// Opens `dir` and checks its schema (strict JSON, allow-listed partition paths, sizes from element types).
    pub fn open(dir: &Path) -> Result<Self, String> {
        Self::open_with_refs(dir, BTreeMap::new())
    }

    /// NXDB-47: opens `dir` where the partitions named in `refs` (model-relative path -> file) are read from those
    /// files instead of from `dir`. The caller (lineage.rs) has already checked each file's partition root against
    /// the root the lineage record names; every chunk read is still verified against its own manifest.
    pub(crate) fn open_with_refs(dir: &Path, refs: BTreeMap<String, PathBuf>) -> Result<Self, String> {
        let mut r = PartitionReader::open(&dir.join(MODEL_FILE)).map_err(|e| format!("not an nxdb model: {e}"))?;
        if r.manifest().attrs.get("model_format").map(String::as_str) != Some(MODEL_FORMAT) {
            return Err(err("not an nxdb model"));
        }
        let mut seg = |name: &str, cap: u64| -> Result<Vec<u8>, String> {
            let len = r.segment(name).ok_or_else(|| format!("model has no {name}"))?.length;
            if len > cap {
                return Err(format!("{name} above its cap"));
            }
            r.read_range(name, 0, len, cap)
                .map_err(|e| format!("{name} does not verify: {e}"))
        };
        let schema: Schema =
            serde_json::from_slice(&seg("model/json", MAX_SCHEMA_JSON)?).map_err(|_| err("model/json refused"))?;
        let metadata: Vec<Kv> = serde_json::from_slice(&seg("model/metadata", MAX_METADATA_JSON)?)
            .map_err(|_| err("model/metadata refused"))?;
        let gaps = seg("source/gaps", MAX_GAP_BYTES)?;
        check_schema(&schema)?;
        if gaps.len() as u64 != schema.source.gap_lens.iter().sum::<u64>() || metadata.len() as u64 > MAX_KV {
            return Err(err("model padding or metadata does not match the schema"));
        }
        let root = r.manifest().root.clone();
        Ok(Self {
            dir: dir.to_path_buf(),
            schema,
            metadata,
            gaps,
            root,
            refs,
        })
    }

    /// NXDB-47: a model held in memory only (no folder yet), used to measure the header of a model lineage.rs is
    /// composing; nothing is read from disk until a partition is asked for.
    pub(crate) fn from_parts(
        dir: &Path,
        schema: Schema,
        metadata: Vec<Kv>,
        gaps: Vec<u8>,
        refs: BTreeMap<String, PathBuf>,
    ) -> Self {
        Self {
            dir: dir.to_path_buf(),
            schema,
            metadata,
            gaps,
            root: String::new(),
            refs,
        }
    }

    pub(crate) fn part(&self, rel: &str) -> Result<PartitionReader, String> {
        if !valid_part(rel) {
            return Err(err("partition path refused"));
        }
        // SECURITY: a referenced partition path was fixed by the verified lineage record, never by free text.
        let path = self.refs.get(rel).cloned().unwrap_or_else(|| self.dir.join(rel));
        PartitionReader::open(&path).map_err(|e| format!("{rel}: {e}"))
    }

    /// NXDB-47: the folder this model was opened from.
    pub(crate) fn dir(&self) -> &Path {
        &self.dir
    }

    /// NXDB-47: length of the rebuilt GGUF header (it does not depend on the data layout or the padding).
    pub(crate) fn header_len(&self) -> Result<u64, String> {
        Ok(self.header()?.len() as u64)
    }

    /// The GGUF header rebuilt from the records (metadata in source order, tensor infos in header order).
    fn header(&self) -> Result<Vec<u8>, String> {
        let s = &self.schema;
        let mut h = Vec::new();
        h.extend(GGUF_MAGIC.to_le_bytes());
        h.extend(s.source.version.to_le_bytes());
        h.extend((s.tensors.len() as u64).to_le_bytes());
        h.extend((self.metadata.len() as u64).to_le_bytes());
        for kv in &self.metadata {
            h.extend((kv.key.len() as u64).to_le_bytes());
            h.extend(kv.key.as_bytes());
            h.extend(kv.ty.to_le_bytes());
            put_value(&mut h, kv.ty, &kv.v, 0)?;
        }
        let by_name: BTreeMap<&str, &TensorRec> = s.tensors.iter().map(|t| (t.name.as_str(), t)).collect();
        for n in &s.source.tensor_order {
            let t = by_name.get(n.as_str()).ok_or("tensor order names an unknown tensor")?;
            h.extend((t.name.len() as u64).to_le_bytes());
            h.extend(t.name.as_bytes());
            h.extend((t.dims.len() as u32).to_le_bytes());
            for d in &t.dims {
                h.extend(d.to_le_bytes());
            }
            h.extend(t.ggml_type.to_le_bytes());
            h.extend(t.offset.to_le_bytes());
        }
        Ok(h)
    }

    /// NXDB-60a: rebuilds the source GGUF at `dest` (must not exist) and proves it byte-identical; the output is
    /// deleted when its SHA-256 differs from the source's.
    pub fn export_gguf(&self, dest: &Path) -> Result<ExportReport, String> {
        let t0 = Instant::now();
        if dest.exists() {
            return Err(err("destination exists; refusing to overwrite"));
        }
        let tmp = temp_path_for(dest).map_err(|e| e.to_string())?;
        let res = (|| -> Result<ExportReport, String> {
            let file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)
                .map_err(|_| err("cannot create the output"))?;
            let (n, sha, buf) = self.rebuild(std::io::BufWriter::with_capacity(4 << 20, crate::wear::Counted(file)))?;
            let file = buf.into_inner().map_err(|_| err("write failed"))?;
            file.0.sync_all().map_err(|_| err("sync failed"))?;
            Ok(ExportReport {
                bytes: n,
                sha256: sha,
                matches_source: true,
                seconds: t0.elapsed().as_secs_f64(),
            })
        })();
        match res {
            Ok(rep) => {
                publish_no_clobber(&tmp, dest).map_err(|e| e.to_string())?;
                Ok(rep)
            }
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                Err(e)
            }
        }
    }

    /// NXDB-60a: rebuilds the source in memory-bounded streaming form and proves it byte-identical (SHA-256 and
    /// size), writing nothing: the check a peer or a server runs on a model folder it was given.
    ///
    /// # Errors
    /// A record that does not verify, a size that differs from the schema, or a rebuilt hash that differs.
    /// Rebuilds only the GGUF header bytes (magic, counts, KV metadata, tensor directory) for zero-copy loaders.
    pub fn gguf_header_bytes(&self) -> Result<Vec<u8>, String> {
        self.header()
    }

    /// Extracts tokenizer vocabulary records (`tokenizer.ggml.*`) from the schema metadata.
    pub fn vocab(&self) -> ModelVocab {
        let str_kv = |k: &str| -> Option<String> {
            self.metadata
                .iter()
                .find(|kv| kv.key == k)
                .and_then(|kv| kv.v.as_str().map(str::to_string))
        };
        let u64_kv =
            |k: &str| -> Option<u64> { self.metadata.iter().find(|kv| kv.key == k).and_then(|kv| kv.v.as_u64()) };
        let bool_kv = |k: &str| -> Option<bool> {
            self.metadata
                .iter()
                .find(|kv| kv.key == k)
                .and_then(|kv| kv.v.as_u64())
                .map(|b| b != 0)
        };
        let str_arr = |k: &str| -> Vec<String> {
            self.metadata
                .iter()
                .find(|kv| kv.key == k)
                .and_then(|kv| kv.v.get("values"))
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
                .unwrap_or_default()
        };
        let scores = self
            .metadata
            .iter()
            .find(|kv| kv.key == "tokenizer.ggml.scores")
            .and_then(|kv| kv.v.get("values"))
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_u64().map(|bits| f32::from_bits(bits as u32)))
                    .collect()
            })
            .unwrap_or_default();

        ModelVocab {
            model: str_kv("tokenizer.ggml.model"),
            tokens: str_arr("tokenizer.ggml.tokens"),
            scores,
            merges: str_arr("tokenizer.ggml.merges"),
            bos_token_id: u64_kv("tokenizer.ggml.bos_token_id"),
            eos_token_id: u64_kv("tokenizer.ggml.eos_token_id"),
            unk_token_id: u64_kv("tokenizer.ggml.unk_token_id"),
            pad_token_id: u64_kv("tokenizer.ggml.pad_token_id"),
            add_bos_token: bool_kv("tokenizer.ggml.add_bos_token"),
            add_eos_token: bool_kv("tokenizer.ggml.add_eos_token"),
        }
    }

    /// Extracts chat template (`tokenizer.chat_template`) and stop words from the schema metadata.
    pub fn template(&self) -> ModelTemplate {
        let chat_template = self
            .metadata
            .iter()
            .find(|kv| kv.key == "tokenizer.chat_template")
            .and_then(|kv| kv.v.as_str().map(str::to_string));
        let mut stop_words: Vec<String> = self
            .metadata
            .iter()
            .find(|kv| kv.key == "tokenizer.stop_words" || kv.key == "general.stop_words")
            .and_then(|kv| kv.v.get("values"))
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
            .unwrap_or_default();
        if let Some(eos_id) = self
            .metadata
            .iter()
            .find(|kv| kv.key == "tokenizer.ggml.eos_token_id")
            .and_then(|kv| kv.v.as_u64())
        {
            let v = self.vocab();
            if let Some(tok) = v.tokens.get(eos_id as usize) {
                if !stop_words.contains(tok) {
                    stop_words.push(tok.clone());
                }
            }
        }
        ModelTemplate {
            chat_template,
            stop_words,
        }
    }

    pub fn verify_rebuild(&self) -> Result<ExportReport, String> {
        let t0 = Instant::now();
        let (n, sha, _) = self.rebuild(std::io::sink())?;
        Ok(ExportReport {
            bytes: n,
            sha256: sha,
            matches_source: true,
            seconds: t0.elapsed().as_secs_f64(),
        })
    }

    /// NXDB-50/60: rebuilds the verified source GGUF into memory and returns its bytes.
    ///
    /// This is the engine-loading path: the caller gets the exact source bytes (byte-identical SHA-256,
    /// verified by the rebuild) so it can feed them through the existing GGUF loader and get bit-identical
    /// logits without re-implementing tensor classification. Only the GGUF header+padding+tensor payloads
    /// are produced; no temp file is written by this method.
    ///
    /// # Security
    /// - The returned bytes are verified against the recorded source SHA-256 and size (NIST SI-7, CWE-345).
    /// - Allocation is bounded by the recorded source size (`source.bytes`), which was validated at open;
    ///   callers that cannot afford the full source in RAM must use `export_gguf` to a temp file instead.
    pub fn rebuild_bytes(&self) -> Result<Vec<u8>, String> {
        let cap = usize::try_from(self.schema.source.bytes).map_err(|_| err("source size exceeds address space"))?;
        let buf = Vec::with_capacity(cap.min(64 * 1024 * 1024));
        let (n, _sha, out) = self.rebuild(buf)?;
        if n != self.schema.source.bytes {
            return Err(err("rebuilt size differs from the source record"));
        }
        Ok(out)
    }

    /// Streams header, padding and every tensor (in source offset order) into `w`, hashing as it goes. Returns the
    /// byte count, the SHA-256 and the writer; fails unless both match the source recorded at import (NIST SI-7).
    fn rebuild<W: Write>(&self, w: W) -> Result<(u64, String, W), String> {
        let (n, sha, inner) = self.rebuild_unchecked(w, None)?;
        if sha != self.schema.source.sha256 || n != self.schema.source.bytes {
            return Err(err("rebuilt bytes do not match the source SHA-256"));
        }
        Ok((n, sha, inner))
    }

    /// NXDB-47: the byte count and SHA-256 of the GGUF these records rebuild, without comparing them with the
    /// recorded source hash (lineage.rs uses it once, to fill in the hash of a model it has just composed). `other`
    /// gives the tensors that are not stored (NXDB-83: a recipe is hashed without writing its tensors).
    pub(crate) fn stream_hash(&self, other: Option<&TensorSource<'_>>) -> Result<(u64, String), String> {
        let (n, sha, _) = self.rebuild_unchecked(std::io::sink(), other)?;
        Ok((n, sha))
    }

    fn rebuild_unchecked<W: Write>(&self, w: W, other: Option<&TensorSource<'_>>) -> Result<(u64, String, W), String> {
        let mut out = HashOut {
            inner: w,
            h: Sha256::new(),
            n: 0,
        };
        let s = &self.schema;
        let header = self.header()?;
        if header.len() as u64 + s.source.gap_lens[0] != s.source.data_start + s.tensors.first().map_or(0, |t| t.offset)
            && !s.tensors.is_empty()
        {
            return Err(err("rebuilt header length does not match the source layout"));
        }
        out.write_all(&header).map_err(|_| err("write failed"))?;
        // `gaps` length equals the sum of `gap_lens` (checked at open), so every slice below is in bounds.
        let mut g = 0usize;
        let mut gap = |out: &mut HashOut<W>, i: usize| -> Result<(), String> {
            let len = s.source.gap_lens[i] as usize;
            out.write_all(&self.gaps[g..g + len]).map_err(|_| err("write failed"))?;
            g += len;
            Ok(())
        };
        gap(&mut out, 0)?;
        let mut open: Option<(String, PartitionReader)> = None;
        for (i, t) in s.tensors.iter().enumerate() {
            let mut n = 0u64;
            if let Some(written) = other.map(|f| f(t, &mut out)).transpose()?.flatten() {
                n = written;
            } else {
                if open.as_ref().is_none_or(|(p, _)| p != &t.part) {
                    open = Some((t.part.clone(), self.part(&t.part)?));
                }
                let (_, r) = open.as_mut().expect("opened above");
                for name in segment_names(t) {
                    n += r
                        .copy_segment(&name, &mut out)
                        .map_err(|e| format!("{}: {e}", t.name))?;
                }
            }
            if n != t.bytes {
                return Err(format!("{}: stored size differs from the schema", t.name));
            }
            gap(&mut out, i + 1)?;
        }
        let HashOut { inner, h, n } = out;
        let sha = hex(&h.finalize());
        Ok((n, sha, inner))
    }

    /// NXDB-60a / 61: reads row `row` of lookup table `table` (a `rows` tensor) by key: only the chunks holding
    /// the row are read and checked. Rows are the outermost dimension (ggml order), so a row is contiguous. Opens
    /// the table for this one read; a runtime that reads many rows keeps a [`RowTable`] open instead.
    pub fn read_row(&self, table: &str, row: u64) -> Result<(Vec<u8>, RowRead), String> {
        let t0 = Instant::now();
        let mut t = self.row_table(table)?;
        let b = t.read(row)?;
        let rep = RowRead {
            table: table.to_string(),
            row,
            rows: t.rows,
            bytes: t.row_bytes,
            sha256: hex(&Sha256::digest(&b)),
            micros: t0.elapsed().as_secs_f64() * 1e6,
        };
        Ok((b, rep))
    }

    /// NXDB-61 / step 4: reads ONE expert of a stacked MoE tensor (`blk.<layer>.<role>`, for example
    /// `ffn_gate_exps.weight`) by key: only that expert's chunks are read and verified; the other experts of the
    /// tensor stay on disk.
    ///
    /// # Errors
    /// No such layer tensor, a tensor that is not expert-split, an expert past the end, or a chunk that does not
    /// verify (no bytes are returned).
    pub fn read_expert(&self, layer: u32, role: &str, expert: u64) -> Result<Vec<u8>, String> {
        let t = self
            .schema
            .tensors
            .iter()
            .find(|t| t.kind == "layer" && t.layer == Some(layer) && t.role == role)
            .ok_or_else(|| format!("no tensor {role} in layer {layer}"))?;
        let n = t.experts.ok_or("tensor is not split into experts")?;
        if expert >= n {
            return Err(format!("expert {expert} is past the tensor's {n} experts"));
        }
        let name = format!("{}/e{expert:04}", t.role);
        let mut r = self.part(&t.part)?;
        let len = r.segment(&name).ok_or("expert segment missing")?.length;
        r.read_range(&name, 0, len, len.max(1))
            .map_err(|e| format!("expert does not verify: {e}"))
    }

    /// Step 4: what a request would have to read from disk, against the whole model. Always needed: every dense
    /// tensor (attention, norms, shared and output weights, anything that is neither an expert tensor nor a lookup
    /// table). Selected: the listed lookup rows and the listed expert segments. Everything else stays unread.
    /// This is an honest account, not a promise: for a dense model `selected` is small but `dense` is nearly the
    /// whole file, and the report says so.
    ///
    /// # Errors
    /// An unknown table, layer, role, or an index past the end.
    pub fn selective_cost(
        &self,
        rows: &[(String, u64)],
        experts: &[(u32, String, u64)],
    ) -> Result<SelectiveCost, String> {
        let mut dense = 0u64;
        let mut model = 0u64;
        for t in &self.schema.tensors {
            model += t.bytes;
            if t.experts.is_none() && t.kind != "rows" {
                dense += t.bytes;
            }
        }
        let mut selected = 0u64;
        for (table, row) in rows {
            let t = self
                .schema
                .tensors
                .iter()
                .find(|t| &t.name == table && t.kind == "rows")
                .ok_or_else(|| format!("no lookup table named {table}"))?;
            let n = *t.dims.last().ok_or("table has no dims")?;
            if n == 0 || *row >= n {
                return Err(format!("row {row} is past the table's {n} rows"));
            }
            selected += t.bytes / n;
        }
        for (layer, role, e) in experts {
            let t = self
                .schema
                .tensors
                .iter()
                .find(|t| t.kind == "layer" && t.layer == Some(*layer) && &t.role == role)
                .ok_or_else(|| format!("no tensor {role} in layer {layer}"))?;
            let n = t.experts.ok_or("tensor is not split into experts")?;
            if *e >= n {
                return Err(format!("expert {e} is past the tensor's {n} experts"));
            }
            selected += t.bytes / n;
        }
        let needed = dense + selected;
        Ok(SelectiveCost {
            model_bytes: model,
            dense_bytes: dense,
            selected_bytes: selected,
            needed_bytes: needed,
            fraction_read: if model == 0 { 0.0 } else { needed as f64 / model as f64 },
        })
    }

    /// Opens lookup table `table` for many keyed row reads (its partition manifest is parsed once).
    ///
    /// # Errors
    /// No `rows` tensor of that name, a table whose size does not split into whole rows, or a partition that does
    /// not open.
    pub fn row_table(&self, table: &str) -> Result<RowTable, String> {
        let t = self
            .schema
            .tensors
            .iter()
            .find(|t| t.name == table && t.kind == "rows")
            .ok_or_else(|| format!("no lookup table named {table}"))?;
        let rows = *t.dims.last().ok_or("table has no dims")?;
        // SECURITY: rows must split the table evenly, or a row offset could straddle two rows (CWE-682).
        if t.dims.len() < 2 || rows == 0 || t.bytes % rows != 0 {
            return Err(err("table is not row-shaped"));
        }
        Ok(RowTable {
            reader: self.part(&t.part)?,
            segment: t.role.clone(),
            rows,
            row_bytes: t.bytes / rows,
        })
    }
}

/// NXDB-61 groundwork: one lookup table held open for keyed row reads. Each read touches only the chunk(s) that
/// hold the row and verifies them (SHA-256) before returning bytes.
pub struct RowTable {
    reader: PartitionReader,
    segment: String,
    /// Rows in the table (the outermost dimension).
    pub rows: u64,
    /// Bytes per row (one row's quantized blocks).
    pub row_bytes: u64,
}

impl RowTable {
    /// Reads row `row`, verified.
    ///
    /// # Errors
    /// A row past the end, or a chunk that does not verify (the bytes are not returned).
    pub fn read(&mut self, row: u64) -> Result<Vec<u8>, String> {
        if row >= self.rows {
            return Err(format!("row {row} is past the table's {} rows", self.rows));
        }
        self.reader
            .read_range(&self.segment, row * self.row_bytes, self.row_bytes, 64 << 20)
            .map_err(|e| format!("row does not verify: {e}"))
    }
}

struct HashOut<W: Write> {
    inner: W,
    h: Sha256,
    n: u64,
}

impl<W: Write> Write for HashOut<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let k = self.inner.write(buf)?;
        self.h.update(&buf[..k]);
        self.n += k as u64;
        Ok(k)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_str(b: &mut Vec<u8>, s: &str) {
        b.extend((s.len() as u64).to_le_bytes());
        b.extend(s.as_bytes());
    }

    /// A small GGUF v3: metadata of every scalar type plus arrays, two blocks (one with a stacked expert tensor),
    /// a token embedding table, an output norm; header order differs from offset order; padding bytes non-zero.
    fn synth_gguf(path: &Path) -> Vec<u8> {
        let mut h = Vec::new();
        h.extend(GGUF_MAGIC.to_le_bytes());
        h.extend(3u32.to_le_bytes());
        // (name, dims, type) in header order; offsets assigned in a different order below.
        let tensors: Vec<(&str, Vec<u64>, u32)> = vec![
            ("output_norm.weight", vec![64], 0),
            ("token_embd.weight", vec![64, 10], 1),
            ("blk.1.attn_q.weight", vec![64, 64], 8),
            ("blk.0.attn_q.weight", vec![64, 64], 1),
            ("blk.0.ffn_gate_exps.weight", vec![64, 32, 4], 0),
        ];
        h.extend((tensors.len() as u64).to_le_bytes());
        h.extend(9u64.to_le_bytes());
        put_str(&mut h, "general.architecture");
        h.extend(8u32.to_le_bytes());
        put_str(&mut h, "testarch");
        put_str(&mut h, "general.alignment");
        h.extend(4u32.to_le_bytes());
        h.extend(64u32.to_le_bytes());
        put_str(&mut h, "t.f32");
        h.extend(6u32.to_le_bytes());
        h.extend(0.1f32.to_bits().to_le_bytes());
        put_str(&mut h, "t.f64");
        h.extend(12u32.to_le_bytes());
        h.extend((-1e-7f64).to_bits().to_le_bytes());
        put_str(&mut h, "t.i8");
        h.extend(1u32.to_le_bytes());
        h.push(0xF0);
        put_str(&mut h, "t.bool");
        h.extend(7u32.to_le_bytes());
        h.push(1);
        put_str(&mut h, "t.i64");
        h.extend(11u32.to_le_bytes());
        h.extend(i64::MIN.to_le_bytes());
        put_str(&mut h, "tokenizer.ggml.tokens");
        h.extend(9u32.to_le_bytes());
        h.extend(8u32.to_le_bytes());
        h.extend(3u64.to_le_bytes());
        for s in ["<s>", "héllo", ""] {
            put_str(&mut h, s);
        }
        put_str(&mut h, "tokenizer.ggml.scores");
        h.extend(9u32.to_le_bytes());
        h.extend(6u32.to_le_bytes());
        h.extend(2u64.to_le_bytes());
        h.extend((-1.5f32).to_bits().to_le_bytes());
        h.extend(f32::NAN.to_bits().to_le_bytes());
        // Offsets: lay the data out in a fixed order that differs from header order.
        let layout_order = [4usize, 3, 0, 1, 2];
        let mut offs = vec![0u64; tensors.len()];
        let mut at = 0u64;
        for &i in &layout_order {
            offs[i] = at;
            at += tensor_bytes(&tensors[i].1, tensors[i].2).unwrap();
            at = at.div_ceil(64) * 64;
        }
        for (i, (n, d, t)) in tensors.iter().enumerate() {
            put_str(&mut h, n);
            h.extend((d.len() as u32).to_le_bytes());
            for x in d {
                h.extend(x.to_le_bytes());
            }
            h.extend(t.to_le_bytes());
            h.extend(offs[i].to_le_bytes());
        }
        // Header padding: non-zero bytes to prove gaps are kept as they are.
        while h.len() % 64 != 0 {
            h.push(0xAB);
        }
        let mut data = vec![0xCDu8; at as usize];
        for &i in &layout_order {
            let n = tensor_bytes(&tensors[i].1, tensors[i].2).unwrap() as usize;
            for (k, b) in data[offs[i] as usize..offs[i] as usize + n].iter_mut().enumerate() {
                *b = (k as u8).wrapping_mul(31).wrapping_add(i as u8);
            }
        }
        h.extend(data);
        std::fs::write(path, &h).unwrap();
        h
    }

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nxdb-model-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_gguf_becomes_records_and_comes_back_byte_identical() {
        let d = tmp("roundtrip");
        let src = synth_gguf(&d.join("m.gguf"));
        let rep = import_gguf(&d.join("m.gguf"), &d.join("model")).unwrap();
        assert_eq!(rep.family.as_deref(), Some("testarch"));
        assert_eq!(
            (rep.layers, rep.tensors, rep.row_tables, rep.global_tensors),
            (2, 5, 1, 1)
        );
        assert_eq!((rep.expert_tensors, rep.expert_segments), (1, 4));
        assert!(d.join("model/layers/l00000.nxdbp").exists() && d.join("model/rows.nxdbp").exists());
        let m = Model::open(&d.join("model")).unwrap();
        let out = m.export_gguf(&d.join("back.gguf")).unwrap();
        assert!(out.matches_source);
        assert_eq!(std::fs::read(d.join("back.gguf")).unwrap(), src);
        // Keyed row read: row 3 of the token table is the source's bytes for that row.
        let (row, rr) = m.read_row("token_embd.weight", 3).unwrap();
        assert_eq!(rr.rows, 10);
        let t = m.schema.tensors.iter().find(|t| t.name == "token_embd.weight").unwrap();
        let start = (m.schema.source.data_start + t.offset + 3 * rr.bytes) as usize;
        assert_eq!(row, src[start..start + rr.bytes as usize].to_vec());
        assert!(m.read_row("token_embd.weight", 10).is_err());
        assert!(
            m.read_row("blk.0.attn_q.weight", 0).is_err(),
            "only lookup tables are read by row"
        );
        // A held-open table gives the same rows as one-off reads, and refuses a row past the end.
        let mut tab = m.row_table("token_embd.weight").unwrap();
        assert_eq!((tab.rows, tab.row_bytes), (10, rr.bytes));
        assert_eq!(tab.read(3).unwrap(), row);
        assert!(tab.read(10).is_err());
        // The rebuild check writes nothing and proves the same hash as the export.
        assert_eq!(m.verify_rebuild().unwrap().sha256, out.sha256);
        // Display decodes float bits; the stored value stays the bit pattern.
        let f = m.metadata.iter().find(|k| k.key == "t.f32").unwrap();
        assert_eq!(f.v, serde_json::json!(0.1f32.to_bits()));
        assert_eq!(display_value(f), serde_json::json!(0.1f32));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_changed_stored_byte_stops_the_export() {
        let d = tmp("tamper");
        synth_gguf(&d.join("m.gguf"));
        import_gguf(&d.join("m.gguf"), &d.join("model")).unwrap();
        let p = d.join("model/layers/l00001.nxdbp");
        let mut b = std::fs::read(&p).unwrap();
        let last = b.len() - 1;
        b[last] ^= 0x40;
        std::fs::write(&p, b).unwrap();
        let m = Model::open(&d.join("model")).unwrap();
        assert!(m.export_gguf(&d.join("back.gguf")).is_err());
        assert!(!d.join("back.gguf").exists(), "nothing is published");
        assert!(m.verify_rebuild().is_err(), "the rebuild check sees the change too");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn hostile_inputs_are_refused() {
        let d = tmp("hostile");
        let src = synth_gguf(&d.join("m.gguf"));
        // Unknown element type: patch the last tensor info's type (header order: blk.0.ffn_gate_exps last).
        let mut b = src.clone();
        let name = b"blk.0.ffn_gate_exps.weight";
        let pos = b.windows(name.len()).position(|w| w == name).unwrap() + name.len() + 4 + 3 * 8;
        b[pos..pos + 4].copy_from_slice(&99u32.to_le_bytes());
        std::fs::write(d.join("bad.gguf"), &b).unwrap();
        assert!(import_gguf(&d.join("bad.gguf"), &d.join("m1"))
            .unwrap_err()
            .contains("not supported"));
        assert!(!d.join("m1").exists(), "a failed import leaves nothing");
        // An existing destination is never overwritten.
        std::fs::create_dir(d.join("m2")).unwrap();
        assert!(import_gguf(&d.join("m.gguf"), &d.join("m2")).is_err());
        // Partition paths and tensor names outside the allow-lists.
        for p in ["../x.nxdbp", "layers/l1.nxdbp", "layers/l00001.nxdbp/x", "other.nxdbp"] {
            assert!(!valid_part(p), "{p}");
        }
        assert!(!valid_tensor_name("a/b") && !valid_tensor_name(""));
        // A value that does not fit its type is refused when rebuilding the header.
        let mut out = Vec::new();
        assert!(put_value(&mut out, 0, &Value::from(300), 0).is_err());
        assert!(put_value(
            &mut out,
            9,
            &serde_json::json!({"elem": 9, "values": [{"elem": 9, "values": [{"elem": 0, "values": []}]}]}),
            0
        )
        .is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn one_expert_and_a_cost_report_without_reading_the_rest() {
        let d = tmp("selective");
        synth_gguf(&d.join("m.gguf"));
        import_gguf(&d.join("m.gguf"), &d.join("model")).unwrap();
        let m = Model::open(&d.join("model")).unwrap();
        let e2 = m.read_expert(0, "ffn_gate_exps.weight", 2).unwrap();
        let t = m
            .schema
            .tensors
            .iter()
            .find(|t| t.name == "blk.0.ffn_gate_exps.weight")
            .unwrap();
        assert_eq!(e2.len() as u64, t.bytes / 4);
        // The expert equals that slice of the source GGUF's tensor bytes.
        let src = std::fs::read(d.join("m.gguf")).unwrap();
        let at = (m.schema.source.data_start + t.offset + 2 * (t.bytes / 4)) as usize;
        assert_eq!(&src[at..at + e2.len()], &e2[..]);
        assert!(m.read_expert(0, "ffn_gate_exps.weight", 4).is_err());
        assert!(m.read_expert(1, "ffn_gate_exps.weight", 0).is_err());
        assert!(m.read_expert(0, "attn_q.weight", 0).is_err());

        let c = m
            .selective_cost(
                &[("token_embd.weight".into(), 3)],
                &[(0, "ffn_gate_exps.weight".into(), 2)],
            )
            .unwrap();
        assert!(c.needed_bytes < c.model_bytes && c.fraction_read > 0.0 && c.fraction_read < 1.0);
        assert_eq!(c.needed_bytes, c.dense_bytes + c.selected_bytes);
        assert!(m.selective_cost(&[("token_embd.weight".into(), 10)], &[]).is_err());
        // Tamper with one expert chunk: that expert refuses, nothing is returned.
        let p = d.join("model/layers/l00000.nxdbp");
        let mut b = std::fs::read(&p).unwrap();
        let mlen = u64::from_le_bytes(b[16..24].try_into().unwrap()) as usize;
        let man: serde_json::Value = serde_json::from_slice(&b[24..24 + mlen]).unwrap();
        let seg = man["segments"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["name"] == "ffn_gate_exps.weight/e0001")
            .unwrap();
        b[seg["offset"].as_u64().unwrap() as usize + 1] ^= 0xFF;
        std::fs::write(&p, b).unwrap();
        let m = Model::open(&d.join("model")).unwrap();
        assert!(m.read_expert(0, "ffn_gate_exps.weight", 1).is_err());
        assert!(
            m.read_expert(0, "ffn_gate_exps.weight", 2).is_ok(),
            "other experts are unaffected"
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn vocab_and_template_records_extract_from_imported_gguf() {
        let dir = tmp("vocab");
        let src = dir.join("m.gguf");
        let mut g = Vec::new();
        g.extend_from_slice(&GGUF_MAGIC.to_le_bytes());
        g.extend_from_slice(&3u32.to_le_bytes()); // v3
        g.extend_from_slice(&1u64.to_le_bytes()); // 1 tensor
        g.extend_from_slice(&4u64.to_le_bytes()); // 4 kv
        let push_str = |buf: &mut Vec<u8>, s: &str| {
            buf.extend_from_slice(&(s.len() as u64).to_le_bytes());
            buf.extend_from_slice(s.as_bytes());
        };
        // 1. tokenizer.ggml.model = "llama"
        push_str(&mut g, "tokenizer.ggml.model");
        g.extend_from_slice(&8u32.to_le_bytes());
        push_str(&mut g, "llama");
        // 2. tokenizer.ggml.tokens = ["<s>", "</s>", "hi"]
        push_str(&mut g, "tokenizer.ggml.tokens");
        g.extend_from_slice(&9u32.to_le_bytes());
        g.extend_from_slice(&8u32.to_le_bytes());
        g.extend_from_slice(&3u64.to_le_bytes());
        for t in ["<s>", "</s>", "hi"] {
            push_str(&mut g, t);
        }
        // 3. tokenizer.ggml.eos_token_id = 1
        push_str(&mut g, "tokenizer.ggml.eos_token_id");
        g.extend_from_slice(&4u32.to_le_bytes());
        g.extend_from_slice(&1u32.to_le_bytes());
        // 4. tokenizer.chat_template = "{{ messages }}"
        push_str(&mut g, "tokenizer.chat_template");
        g.extend_from_slice(&8u32.to_le_bytes());
        push_str(&mut g, "{{ messages }}");
        // 1 tensor: "blk.0.attn_q.weight" F32 [4]
        push_str(&mut g, "blk.0.attn_q.weight");
        g.extend_from_slice(&1u32.to_le_bytes());
        g.extend_from_slice(&4u64.to_le_bytes());
        g.extend_from_slice(&0u32.to_le_bytes()); // F32
        g.extend_from_slice(&0u64.to_le_bytes()); // offset 0
        while g.len() % 32 != 0 {
            g.push(0);
        }
        g.extend_from_slice(&[0u8; 16]); // 4 * f32
        std::fs::write(&src, &g).unwrap();

        let dst = dir.join("m.nxdb");
        import_gguf(&src, &dst).unwrap();
        let m = Model::open(&dst).unwrap();
        let v = m.vocab();
        assert_eq!(v.model.as_deref(), Some("llama"));
        assert_eq!(v.tokens, vec!["<s>", "</s>", "hi"]);
        assert_eq!(v.eos_token_id, Some(1));
        let tpl = m.template();
        assert_eq!(tpl.chat_template.as_deref(), Some("{{ messages }}"));
        assert_eq!(tpl.stop_words, vec!["</s>"]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

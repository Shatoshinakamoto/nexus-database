// =============================================================================
// File: crates/nxdb/src/safetensors.rs
// Purpose: NXDB-41 / NXDB-42 shared building block: a hardened `.safetensors` reader and a converter into NXDB
//          partitions (plan section 2.10). Diffusion UNets, VAEs, text encoders, vision encoders and LoRA / style /
//          edit adapters (kohya or PEFT) are all shipped as safetensors; this module imports one file into ONE
//          partition and exports it back byte for byte:
//            source/header   (Meta)    the exact source bytes of the 8-byte length and the JSON header
//            t/<name>        (Extent)  one segment per tensor, in the source's offset order; attrs: dtype, shape,
//                                      index (offset order). A name that is not a legal segment name is stored as
//                                      `x/<sha256 prefix of the name>` (the real name stays in `source/header`).
//          Partition attrs: `st_format`, `source_sha256`, `source_bytes`.
// Inputs:  a `.safetensors` file (UNTRUSTED: downloads, peers) or a partition made by `import`; destination paths
//          (operator).
// Outputs: new files only (never overwrites); reports (names, sizes, hashes; never weights).
// Trust boundary: the header is parsed with hard caps (header bytes, tensor count, dims, dim size, elements),
//          checked arithmetic, a dtype allow-list (sub-byte and unknown dtypes are refused because their sizes are
//          not whole bytes / not known), strict JSON (duplicate keys and unknown tensor fields refused) and one
//          layout rule: tensors must tile the data buffer exactly (offsets inside the file, sorted, no overlap, no
//          gap, no trailing bytes), so a size claim can never reach past the real file and a rebuild is exactly
//          header + tensors (CWE-20, CWE-22, CWE-190, CWE-400, CWE-787, CWE-1284).
// Security controls:
//   - Integrity (NIST SI-7): the source SHA-256 is recorded at import (hashed while streaming); export hashes while
//     writing and deletes its output when the hash differs; every tensor read is chunk-verified by the partition.
//   - Path safety (CWE-22): tensor names never become file names; they are mapped to partition segment names that
//     pass `partition::valid_name`, or to a hash.
//   - No pickle, no decoding: tensor bytes are copied, never interpreted (CWE-502).
//   - Resource caps (CWE-400): header 32 MiB, 65,000 tensors, 8 dims, 2^48 elements, 1 TiB file (all overridable
//     downwards or upwards through `Limits`), allocation only after the caps and the file length are checked.
// Dependencies: partition.rs; serde, serde_json, sha2 (pinned). No new dependency.
// =============================================================================

use crate::partition::{
    hex, publish_no_clobber, temp_path_for, valid_name, PartitionReader, PartitionWriter, SegmentKind,
};
use serde::de::{MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{BufReader, Read, Write};
use std::path::Path;
use std::time::Instant;

/// Value of the partition attribute `st_format`.
pub const ST_FORMAT: &str = "nxdb-safetensors-v1";
/// Segment holding the source's length prefix and JSON header, byte for byte.
pub const HEADER_SEGMENT: &str = "source/header";
const SPEC_LEN_BYTES: u64 = 8;
/// Most keys a header object may hold while it is read (a hard stop before `Limits::max_tensors` is applied).
const MAX_KEYS: usize = 1 << 17;

/// Caps for one parse. SECURITY: every value bounds an allocation or a loop that a hostile header controls.
#[derive(Debug, Clone)]
pub struct Limits {
    /// Largest JSON header accepted (bytes).
    pub max_header: u64,
    /// Most tensors accepted (the partition format allows 65,536 segments; one is the header).
    pub max_tensors: usize,
    /// Most dims per tensor.
    pub max_dims: usize,
    /// Most elements per tensor.
    pub max_elements: u64,
    /// Largest source file accepted (bytes).
    pub max_file_bytes: u64,
    /// Partition chunk size (power of two, 64 KiB..=64 MiB): the unit of hash checking and of one read.
    pub chunk_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_header: 32 << 20,
            max_tensors: 65_000,
            max_dims: 8,
            max_elements: 1 << 48,
            max_file_bytes: 1 << 40,
            chunk_bytes: 1 << 20,
        }
    }
}

/// Element types accepted. Sub-byte types (F4, F6) and anything unknown are refused (CWE-1284).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Dtype {
    Bool,
    U8,
    I8,
    F8E5M2,
    F8E4M3,
    I16,
    U16,
    F16,
    Bf16,
    I32,
    U32,
    F32,
    I64,
    U64,
    F64,
}

impl Dtype {
    /// Parses the safetensors dtype string; `None` for anything outside the allow-list.
    pub fn parse(s: &str) -> Option<Dtype> {
        Some(match s {
            "BOOL" => Dtype::Bool,
            "U8" => Dtype::U8,
            "I8" => Dtype::I8,
            "F8_E5M2" => Dtype::F8E5M2,
            "F8_E4M3" => Dtype::F8E4M3,
            "I16" => Dtype::I16,
            "U16" => Dtype::U16,
            "F16" => Dtype::F16,
            "BF16" => Dtype::Bf16,
            "I32" => Dtype::I32,
            "U32" => Dtype::U32,
            "F32" => Dtype::F32,
            "I64" => Dtype::I64,
            "U64" => Dtype::U64,
            "F64" => Dtype::F64,
            _ => return None,
        })
    }

    /// The safetensors spelling.
    pub fn name(self) -> &'static str {
        match self {
            Dtype::Bool => "BOOL",
            Dtype::U8 => "U8",
            Dtype::I8 => "I8",
            Dtype::F8E5M2 => "F8_E5M2",
            Dtype::F8E4M3 => "F8_E4M3",
            Dtype::I16 => "I16",
            Dtype::U16 => "U16",
            Dtype::F16 => "F16",
            Dtype::Bf16 => "BF16",
            Dtype::I32 => "I32",
            Dtype::U32 => "U32",
            Dtype::F32 => "F32",
            Dtype::I64 => "I64",
            Dtype::U64 => "U64",
            Dtype::F64 => "F64",
        }
    }

    /// Bytes per element.
    pub fn size(self) -> u64 {
        match self {
            Dtype::Bool | Dtype::U8 | Dtype::I8 | Dtype::F8E5M2 | Dtype::F8E4M3 => 1,
            Dtype::I16 | Dtype::U16 | Dtype::F16 | Dtype::Bf16 => 2,
            Dtype::I32 | Dtype::U32 | Dtype::F32 => 4,
            Dtype::I64 | Dtype::U64 | Dtype::F64 => 8,
        }
    }
}

/// One tensor of a parsed header. `begin..end` are offsets inside the data buffer (after the header).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TensorInfo {
    pub name: String,
    pub dtype: Dtype,
    pub shape: Vec<u64>,
    pub begin: u64,
    pub end: u64,
}

impl TensorInfo {
    /// Data bytes of the tensor.
    pub fn bytes(&self) -> u64 {
        self.end - self.begin
    }
}

/// A parsed and fully checked header.
#[derive(Debug, Clone)]
pub struct Header {
    /// Tensors in offset order (ties: smaller first), tiling the data buffer exactly.
    pub tensors: Vec<TensorInfo>,
    /// `__metadata__` (string to string), possibly empty.
    pub metadata: BTreeMap<String, String>,
    /// The source's length prefix plus JSON header, byte for byte.
    pub raw: Vec<u8>,
    /// File offset of the first data byte.
    pub data_start: u64,
    /// Total source length.
    pub file_len: u64,
}

fn err(m: &str) -> String {
    format!("safetensors: {m}")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTensor {
    dtype: String,
    shape: Vec<u64>,
    data_offsets: [u64; 2],
}

enum Entry {
    Meta(Value),
    Tensor(RawTensor),
}

/// Ordered (key, entry) pairs; a duplicate key is an error (the same name could otherwise mean two tensors).
struct Pairs(Vec<(String, Entry)>);

impl<'de> Deserialize<'de> for Pairs {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V(usize);
        impl<'de> Visitor<'de> for V {
            type Value = Pairs;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a safetensors header object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Pairs, A::Error> {
                let mut out: Vec<(String, Entry)> = Vec::new();
                let mut seen = BTreeSet::new();
                while let Some(k) = m.next_key::<String>()? {
                    // SECURITY: the count cap is checked while reading, so a header of millions of keys cannot grow
                    // the vector without bound (CWE-400).
                    if out.len() > self.0 {
                        return Err(serde::de::Error::custom("too many tensors"));
                    }
                    if !seen.insert(k.clone()) {
                        return Err(serde::de::Error::custom("duplicate key"));
                    }
                    let e = if k == "__metadata__" {
                        Entry::Meta(m.next_value::<Value>()?)
                    } else {
                        Entry::Tensor(m.next_value::<RawTensor>()?)
                    };
                    out.push((k, e));
                }
                Ok(Pairs(out))
            }
        }
        d.deserialize_map(V(MAX_KEYS))
    }
}

/// Reads the length prefix and header of `path` and checks them against `limits` and the real file length.
///
/// # Security
/// The file must be a regular file; the header length is checked against the cap and the file length BEFORE any
/// allocation; the header is then fully validated by [`parse_header_bytes`].
pub fn parse_header(path: &Path, limits: &Limits) -> Result<Header, String> {
    let meta = std::fs::metadata(path).map_err(|_| err("cannot read the file"))?;
    if !meta.is_file() {
        return Err(err("not a regular file"));
    }
    let file_len = meta.len();
    if file_len > limits.max_file_bytes {
        return Err(err("file larger than the cap"));
    }
    let mut f = File::open(path).map_err(|_| err("cannot open the file"))?;
    let mut len8 = [0u8; 8];
    f.read_exact(&mut len8)
        .map_err(|_| err("file shorter than the length prefix"))?;
    let n = u64::from_le_bytes(len8);
    if n > limits.max_header || n > file_len.saturating_sub(SPEC_LEN_BYTES) {
        return Err(err("header length claim is larger than the cap or the file"));
    }
    let mut raw = vec![0u8; (SPEC_LEN_BYTES + n) as usize];
    raw[..8].copy_from_slice(&len8);
    f.read_exact(&mut raw[8..])
        .map_err(|_| err("file shorter than its header"))?;
    parse_header_bytes(raw, file_len, limits)
}

/// Validates `raw` (8-byte length prefix + JSON header) for a file of `file_len` bytes.
///
/// # Errors
/// Anything outside the caps, the dtype allow-list, the size arithmetic or the exact-tiling rule.
pub fn parse_header_bytes(raw: Vec<u8>, file_len: u64, limits: &Limits) -> Result<Header, String> {
    if raw.len() < 9 {
        return Err(err("header too short"));
    }
    let n = u64::from_le_bytes(raw[..8].try_into().expect("8 bytes"));
    if n != (raw.len() - 8) as u64 || n > limits.max_header {
        return Err(err("header length mismatch"));
    }
    let data_start = SPEC_LEN_BYTES + n;
    let data_len = file_len
        .checked_sub(data_start)
        .ok_or_else(|| err("header past the end of the file"))?;
    if raw[8] != b'{' {
        return Err(err("header must start with an object"));
    }
    let pairs: Pairs = serde_json::from_slice(&raw[8..]).map_err(|_| err("header is not strict JSON"))?;
    let mut metadata = BTreeMap::new();
    let mut tensors = Vec::new();
    for (k, e) in pairs.0 {
        match e {
            Entry::Meta(v) => {
                let obj = v.as_object().ok_or_else(|| err("__metadata__ must be an object"))?;
                if obj.len() > 4096 {
                    return Err(err("too many metadata entries"));
                }
                for (mk, mv) in obj {
                    let s = mv.as_str().ok_or_else(|| err("__metadata__ values must be strings"))?;
                    metadata.insert(mk.clone(), s.to_string());
                }
            }
            Entry::Tensor(t) => {
                if tensors.len() >= limits.max_tensors {
                    return Err(err("too many tensors"));
                }
                if k.is_empty() || k.len() > 4096 {
                    return Err(err("tensor name length out of range"));
                }
                let dtype = Dtype::parse(&t.dtype).ok_or_else(|| err("dtype not in the allow-list"))?;
                if t.shape.len() > limits.max_dims {
                    return Err(err("too many dims"));
                }
                // SECURITY: checked arithmetic on the element count and byte size: a size claim cannot wrap (CWE-190).
                let mut elems: u64 = 1;
                for &d in &t.shape {
                    elems = elems.checked_mul(d).ok_or_else(|| err("element count overflows"))?;
                    if elems > limits.max_elements {
                        return Err(err("tensor has more elements than the cap"));
                    }
                }
                let want = elems
                    .checked_mul(dtype.size())
                    .ok_or_else(|| err("byte size overflows"))?;
                let [b, e] = t.data_offsets;
                if e < b || e > data_len {
                    return Err(err("tensor offsets outside the file"));
                }
                if e - b != want {
                    return Err(err("tensor size does not match dtype and shape"));
                }
                tensors.push(TensorInfo {
                    name: k,
                    dtype,
                    shape: t.shape,
                    begin: b,
                    end: e,
                });
            }
        }
    }
    // Exact tiling: sorted by offset, each tensor starts where the last ended, the last ends at the file's end.
    tensors.sort_by(|a, b| (a.begin, a.end, &a.name).cmp(&(b.begin, b.end, &b.name)));
    let mut cursor = 0u64;
    for t in &tensors {
        if t.begin != cursor {
            return Err(err("tensors overlap or leave a gap"));
        }
        cursor = t.end;
    }
    if cursor != data_len {
        return Err(err("bytes after the last tensor"));
    }
    Ok(Header {
        tensors,
        metadata,
        raw,
        data_start,
        file_len,
    })
}

/// The partition segment name of tensor `name`: `t/<name>` when that is a legal segment name, else `x/<hash>`.
/// SECURITY: a hostile name (`../x`, control characters, 4 KiB of text) can never reach a path (CWE-22, CWE-117).
pub fn mapped_name(name: &str) -> String {
    let direct = format!("t/{name}");
    if valid_name(&direct) {
        direct
    } else {
        let h = Sha256::digest(name.as_bytes());
        format!("x/{}", &hex(&h)[..32])
    }
}

fn shape_attr(shape: &[u64]) -> String {
    shape.iter().map(u64::to_string).collect::<Vec<_>>().join("x")
}

/// Hashes everything read through it.
struct HashRead<R: Read> {
    inner: R,
    h: Sha256,
    n: u64,
}

impl<R: Read> Read for HashRead<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let k = self.inner.read(buf)?;
        self.h.update(&buf[..k]);
        self.n += k as u64;
        Ok(k)
    }
}

/// Hashes everything written through it.
struct HashWrite<W: Write> {
    inner: W,
    h: Sha256,
    n: u64,
}

impl<W: Write> Write for HashWrite<W> {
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

/// What an import did.
#[derive(Debug, Clone, Serialize)]
pub struct ImportReport {
    pub tensors: usize,
    pub bytes: u64,
    pub sha256: String,
    pub seconds: f64,
}

/// What an export did.
#[derive(Debug, Clone, Serialize)]
pub struct ExportReport {
    pub bytes: u64,
    pub sha256: String,
    pub matches_source: bool,
    pub seconds: f64,
}

/// Imports `src` (a `.safetensors` file) into the new partition `dest`.
///
/// # Errors
/// A header outside the caps, an existing `dest`, a source that changes while it is read, or an I/O error. On any
/// error no partial `dest` is left behind (the writer deletes its temp file).
///
/// # Security
/// The header is validated first ([`parse_header`]); the source is then streamed once, hashed on the way, and the
/// header bytes read again are compared with the validated ones (a file swapped in between is refused, CWE-367).
pub fn import(src: &Path, dest: &Path, limits: &Limits) -> Result<ImportReport, String> {
    let t0 = Instant::now();
    if std::fs::symlink_metadata(dest).is_ok() {
        return Err(err("destination exists; refusing to overwrite"));
    }
    let header = parse_header(src, limits)?;
    let segs = header.tensors.len() as u64 + 1;
    let reserve = 65_536 + (header.file_len / limits.chunk_bytes + segs) * 72 + segs * 768;
    let mut w = PartitionWriter::create(dest, limits.chunk_bytes, reserve).map_err(|e| e.to_string())?;
    let file = File::open(src).map_err(|_| err("cannot open the file"))?;
    let mut rd = HashRead {
        inner: BufReader::with_capacity(4 << 20, file),
        h: Sha256::new(),
        n: 0,
    };
    // Segment 1: the header bytes, compared with what was validated.
    let mut hdr = vec![0u8; header.raw.len()];
    rd.read_exact(&mut hdr)
        .map_err(|_| err("source changed while reading"))?;
    if hdr != header.raw {
        return Err(err("source changed while reading"));
    }
    w.add_segment(
        HEADER_SEGMENT,
        SegmentKind::Meta,
        BTreeMap::new(),
        &mut hdr.as_slice(),
        hdr.len() as u64,
    )
    .map_err(|e| e.to_string())?;
    // The other segments follow in offset order; the tiling rule means this reads the whole file once.
    for (i, t) in header.tensors.iter().enumerate() {
        let mut attrs = BTreeMap::new();
        attrs.insert("dtype".to_string(), t.dtype.name().to_string());
        attrs.insert("shape".to_string(), shape_attr(&t.shape));
        attrs.insert("index".to_string(), i.to_string());
        let m = mapped_name(&t.name);
        if m.starts_with("x/") && t.name.len() <= 1024 && !t.name.chars().any(char::is_control) {
            attrs.insert("name".to_string(), t.name.clone());
        }
        let mut part = (&mut rd).take(t.bytes());
        w.add_segment(&m, SegmentKind::Extent, attrs, &mut part, t.bytes())
            .map_err(|e| e.to_string())?;
    }
    if rd.n != header.file_len {
        return Err(err("source changed while reading"));
    }
    let sha = hex(&rd.h.finalize());
    w.set_attr("st_format", ST_FORMAT);
    w.set_attr("source_sha256", &sha);
    w.set_attr("source_bytes", &header.file_len.to_string());
    w.finish().map_err(|e| e.to_string())?;
    Ok(ImportReport {
        tensors: header.tensors.len(),
        bytes: header.file_len,
        sha256: sha,
        seconds: t0.elapsed().as_secs_f64(),
    })
}

/// A safetensors partition opened for reading (every read is chunk-verified by the partition reader).
pub struct StPartition {
    reader: PartitionReader,
    header: Header,
    sha256: String,
    by_name: BTreeMap<String, usize>,
}

impl StPartition {
    /// Opens `path`, re-validates the stored header with the same rules as `import`, and checks that every tensor
    /// has exactly one extent segment of the right length.
    ///
    /// # Security
    /// A partition file is untrusted too (a signed one can be hostile): nothing the partition says is used before
    /// it is checked against the header bytes, which are themselves chunk-verified.
    pub fn open(path: &Path, limits: &Limits) -> Result<StPartition, String> {
        let mut reader = PartitionReader::open(path).map_err(|e| e.to_string())?;
        if reader.manifest().attrs.get("st_format").map(String::as_str) != Some(ST_FORMAT) {
            // `nxdb convert import` keeps the same file under other segment names, so say what helps.
            let converted = reader.manifest().attrs.get("source_format").map(String::as_str) == Some("safetensors");
            return Err(err(if converted {
                "made by `nxdb convert import`, not by an image store: rebuild the file with `nxdb convert export` and \
                 import that"
            } else {
                "not a safetensors partition"
            }));
        }
        let sha256 = reader
            .manifest()
            .attrs
            .get("source_sha256")
            .cloned()
            .ok_or_else(|| err("missing source hash"))?;
        let file_len: u64 = reader
            .manifest()
            .attrs
            .get("source_bytes")
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| err("missing source size"))?;
        let seg = reader
            .segment(HEADER_SEGMENT)
            .ok_or_else(|| err("missing header segment"))?;
        if seg.length > limits.max_header + SPEC_LEN_BYTES {
            return Err(err("header segment larger than the cap"));
        }
        let mut raw = Vec::with_capacity(seg.length as usize);
        reader
            .copy_segment(HEADER_SEGMENT, &mut raw)
            .map_err(|e| e.to_string())?;
        let header = parse_header_bytes(raw, file_len, limits)?;
        let mut by_name = BTreeMap::new();
        for (i, t) in header.tensors.iter().enumerate() {
            let s = reader
                .segment(&mapped_name(&t.name))
                .ok_or_else(|| err("tensor segment missing"))?;
            if s.kind != SegmentKind::Extent || s.length != t.bytes() {
                return Err(err("tensor segment does not match the header"));
            }
            by_name.insert(t.name.clone(), i);
        }
        Ok(StPartition {
            reader,
            header,
            sha256,
            by_name,
        })
    }

    /// Tensors in offset order.
    pub fn tensors(&self) -> &[TensorInfo] {
        &self.header.tensors
    }

    /// `__metadata__` of the source.
    pub fn metadata(&self) -> &BTreeMap<String, String> {
        &self.header.metadata
    }

    /// SHA-256 (hex) of the source file recorded at import.
    pub fn source_sha256(&self) -> &str {
        &self.sha256
    }

    /// One tensor's description.
    pub fn info(&self, name: &str) -> Option<&TensorInfo> {
        self.by_name.get(name).map(|&i| &self.header.tensors[i])
    }

    /// Reads the whole tensor `name`; refuses tensors above `max_bytes`.
    ///
    /// # Security
    /// Only the chunks the tensor covers are read, each checked against its hash (NIST SI-7); `max_bytes` bounds
    /// the allocation (CWE-400).
    pub fn read_tensor(&mut self, name: &str, max_bytes: u64) -> Result<Vec<u8>, String> {
        let t = self.info(name).ok_or_else(|| err("no such tensor"))?.clone();
        self.read_range(name, 0, t.bytes(), max_bytes)
    }

    /// Reads `len` bytes at `offset` inside tensor `name` (chunk-verified, bounded by `max_bytes`).
    pub fn read_range(&mut self, name: &str, offset: u64, len: u64, max_bytes: u64) -> Result<Vec<u8>, String> {
        self.info(name).ok_or_else(|| err("no such tensor"))?;
        self.reader
            .read_range(&mapped_name(name), offset, len, max_bytes)
            .map_err(|e| e.to_string())
    }

    /// Checks every chunk of the partition.
    pub fn verify(&mut self) -> Result<(usize, u64), String> {
        self.reader.verify_all().map_err(|e| e.to_string())
    }

    /// Rebuilds the source file in memory and proves it byte-identical by SHA-256 (NXDB-41: the runtime loads
    /// diffusion components from a partition with no temp file). Refuses sources above `max_bytes`.
    ///
    /// # Security
    /// The size check comes before the allocation (CWE-400); every chunk is verified while it is copied and the
    /// whole result is hashed against the source hash recorded at import, so a changed partition never reaches the
    /// caller (NIST SI-7, fail closed).
    pub fn to_bytes(&mut self, max_bytes: u64) -> Result<Vec<u8>, String> {
        if self.header.file_len > max_bytes {
            return Err(err("source larger than the cap"));
        }
        let mut out = Vec::with_capacity(self.header.file_len as usize);
        out.extend_from_slice(&self.header.raw);
        let names: Vec<String> = self.header.tensors.iter().map(|t| mapped_name(&t.name)).collect();
        for m in names {
            self.reader.copy_segment(&m, &mut out).map_err(|e| e.to_string())?;
        }
        if out.len() as u64 != self.header.file_len || hex(&Sha256::digest(&out)) != self.sha256 {
            return Err(err("rebuilt bytes differ from the source hash"));
        }
        Ok(out)
    }

    /// Rebuilds the source file at `dest` (must not exist) and proves it byte-identical by SHA-256; the output is
    /// deleted when the hash differs from the one recorded at import.
    pub fn export(&mut self, dest: &Path) -> Result<ExportReport, String> {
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
            let mut out = HashWrite {
                inner: std::io::BufWriter::with_capacity(4 << 20, crate::wear::Counted(file)),
                h: Sha256::new(),
                n: 0,
            };
            out.write_all(&self.header.raw).map_err(|_| err("write failed"))?;
            let names: Vec<String> = self.header.tensors.iter().map(|t| mapped_name(&t.name)).collect();
            for m in names {
                self.reader.copy_segment(&m, &mut out).map_err(|e| e.to_string())?;
            }
            out.flush().map_err(|_| err("write failed"))?;
            let sha = hex(&out.h.clone().finalize());
            if out.n != self.header.file_len || sha != self.sha256 {
                return Err(err("rebuilt file differs from the source hash"));
            }
            let file = out.inner.into_inner().map_err(|_| err("write failed"))?;
            file.0.sync_all().map_err(|_| err("sync failed"))?;
            Ok(ExportReport {
                bytes: self.header.file_len,
                sha256: sha,
                matches_source: true,
                seconds: t0.elapsed().as_secs_f64(),
            })
        })();
        match res {
            Ok(r) => {
                publish_no_clobber(&tmp, dest).map_err(|e| e.to_string())?;
                Ok(r)
            }
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                Err(e)
            }
        }
    }
}

/// Writes a minimal valid safetensors file (test and bench helper; also useful for fixtures elsewhere).
/// `tensors`: (name, dtype, shape, bytes); `metadata` becomes `__metadata__` when non-empty.
pub fn build_bytes(tensors: &[(&str, Dtype, &[u64], Vec<u8>)], metadata: &[(&str, &str)]) -> Vec<u8> {
    let mut obj = serde_json::Map::new();
    if !metadata.is_empty() {
        let m: serde_json::Map<String, Value> =
            metadata.iter().map(|(k, v)| (k.to_string(), Value::from(*v))).collect();
        obj.insert("__metadata__".into(), Value::Object(m));
    }
    let mut at = 0u64;
    let mut data = Vec::new();
    for (name, dt, shape, bytes) in tensors {
        let e = at + bytes.len() as u64;
        obj.insert(
            name.to_string(),
            serde_json::json!({"dtype": dt.name(), "shape": shape, "data_offsets": [at, e]}),
        );
        data.extend_from_slice(bytes);
        at = e;
    }
    let mut hdr = serde_json::to_vec(&Value::Object(obj)).expect("json");
    while !hdr.len().is_multiple_of(8) {
        hdr.push(b' ');
    }
    let mut out = (hdr.len() as u64).to_le_bytes().to_vec();
    out.extend(hdr);
    out.extend(data);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!(
            "nxdb-st-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn sample() -> Vec<u8> {
        build_bytes(
            &[
                ("a.weight", Dtype::F32, &[2, 3], (0..24).collect()),
                ("b", Dtype::F16, &[4], (100..108).collect()),
                ("empty", Dtype::U8, &[0], vec![]),
                ("../evil name\u{1}", Dtype::I8, &[3], vec![7, 8, 9]),
            ],
            &[("format", "pt")],
        )
    }

    fn raw_with_header(json: &str, data: &[u8]) -> Vec<u8> {
        let mut h = json.as_bytes().to_vec();
        while !h.len().is_multiple_of(8) {
            h.push(b' ');
        }
        let mut o = (h.len() as u64).to_le_bytes().to_vec();
        o.extend(h);
        o.extend_from_slice(data);
        o
    }

    fn parse(b: Vec<u8>) -> Result<Header, String> {
        let n = b.len() as u64;
        let hl = u64::from_le_bytes(b[..8].try_into().unwrap()) as usize;
        let mut raw = b[..8 + hl].to_vec();
        raw.truncate(8 + hl);
        parse_header_bytes(raw, n, &Limits::default())
    }

    #[test]
    fn roundtrip_byte_identical_and_single_tensor_read() {
        let d = tmp("rt");
        let src = d.join("m.safetensors");
        let bytes = sample();
        std::fs::write(&src, &bytes).unwrap();
        let part = d.join("m.nxdbp");
        let rep = import(&src, &part, &Limits::default()).unwrap();
        assert_eq!(rep.tensors, 4);
        assert_eq!(rep.bytes, bytes.len() as u64);
        let mut p = StPartition::open(&part, &Limits::default()).unwrap();
        assert_eq!(p.read_tensor("b", 1 << 20).unwrap(), (100..108).collect::<Vec<u8>>());
        assert_eq!(p.info("a.weight").unwrap().shape, vec![2, 3]);
        assert_eq!(p.metadata().get("format").map(String::as_str), Some("pt"));
        assert_eq!(p.read_range("a.weight", 4, 4, 16).unwrap(), vec![4, 5, 6, 7]);
        assert!(p.read_tensor("a.weight", 8).is_err(), "max_bytes bounds the read");
        let out = d.join("out.safetensors");
        let ex = p.export(&out).unwrap();
        assert!(ex.matches_source);
        assert_eq!(std::fs::read(&out).unwrap(), bytes);
        assert!(import(&src, &part, &Limits::default()).is_err(), "no clobber");
        assert!(p.export(&out).is_err(), "no clobber on export");
        // NXDB-41: in-memory rebuild is the same bytes; the cap is checked before allocating.
        assert_eq!(p.to_bytes(1 << 20).unwrap(), bytes);
        assert!(
            p.to_bytes(bytes.len() as u64 - 1).is_err(),
            "cap refuses a larger source"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn hostile_names_never_reach_paths() {
        assert_eq!(mapped_name("model.layers.0.weight"), "t/model.layers.0.weight");
        for bad in ["../x", "a//b", "has space", "ctl\u{0}", "/abs", ""] {
            let m = mapped_name(bad);
            assert!(m.starts_with("x/") && valid_name(&m), "{bad:?} -> {m}");
        }
        assert_ne!(mapped_name("a b"), mapped_name("a  b"));
    }

    #[test]
    fn size_claim_bombs_and_bad_headers_are_refused() {
        // Header length claims more than the file.
        let mut b = sample();
        b[..8].copy_from_slice(&u64::MAX.to_le_bytes());
        let d = tmp("bomb");
        let p = d.join("x.safetensors");
        std::fs::write(&p, &b).unwrap();
        assert!(parse_header(&p, &Limits::default()).is_err());
        let small = Limits {
            max_header: 16,
            ..Limits::default()
        };
        std::fs::write(&p, sample()).unwrap();
        assert!(parse_header(&p, &small).is_err(), "header cap");
        let cases: Vec<(&str, &str, Vec<u8>)> = vec![
            (
                "offset past file",
                r#"{"a":{"dtype":"U8","shape":[4],"data_offsets":[0,1000000]}}"#,
                vec![0; 4],
            ),
            (
                "shape overflow",
                r#"{"a":{"dtype":"F32","shape":[4294967296,4294967296,4294967296],"data_offsets":[0,4]}}"#,
                vec![0; 4],
            ),
            (
                "huge dim",
                r#"{"a":{"dtype":"U8","shape":[18446744073709551615,2],"data_offsets":[0,0]}}"#,
                vec![],
            ),
            (
                "size mismatch",
                r#"{"a":{"dtype":"F32","shape":[2],"data_offsets":[0,4]}}"#,
                vec![0; 4],
            ),
            (
                "bad dtype",
                r#"{"a":{"dtype":"F4","shape":[2],"data_offsets":[0,1]}}"#,
                vec![0; 1],
            ),
            (
                "unknown dtype",
                r#"{"a":{"dtype":"EVIL","shape":[1],"data_offsets":[0,1]}}"#,
                vec![0; 1],
            ),
            (
                "overlap",
                r#"{"a":{"dtype":"U8","shape":[4],"data_offsets":[0,4]},"b":{"dtype":"U8","shape":[4],"data_offsets":[2,6]}}"#,
                vec![0; 6],
            ),
            (
                "gap",
                r#"{"a":{"dtype":"U8","shape":[2],"data_offsets":[0,2]},"b":{"dtype":"U8","shape":[2],"data_offsets":[4,6]}}"#,
                vec![0; 6],
            ),
            (
                "trailing bytes",
                r#"{"a":{"dtype":"U8","shape":[2],"data_offsets":[0,2]}}"#,
                vec![0; 9],
            ),
            (
                "end before begin",
                r#"{"a":{"dtype":"U8","shape":[0],"data_offsets":[3,1]}}"#,
                vec![0; 4],
            ),
            (
                "duplicate key",
                r#"{"a":{"dtype":"U8","shape":[1],"data_offsets":[0,1]},"a":{"dtype":"U8","shape":[1],"data_offsets":[1,2]}}"#,
                vec![0; 2],
            ),
            (
                "unknown field",
                r#"{"a":{"dtype":"U8","shape":[1],"data_offsets":[0,1],"x":1}}"#,
                vec![0; 1],
            ),
            ("not an object", r#"[1,2]"#, vec![]),
            ("metadata not strings", r#"{"__metadata__":{"k":1}}"#, vec![]),
            (
                "too many dims",
                r#"{"a":{"dtype":"U8","shape":[1,1,1,1,1,1,1,1,1],"data_offsets":[0,1]}}"#,
                vec![0; 1],
            ),
        ];
        for (what, json, data) in cases {
            assert!(parse(raw_with_header(json, &data)).is_err(), "{what} must be refused");
        }
        assert!(parse(raw_with_header(
            r#"{"a":{"dtype":"U8","shape":[2],"data_offsets":[0,2]}}"#,
            &[1, 2]
        ))
        .is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn tensor_count_cap() {
        let mut j = String::from("{");
        for i in 0..10 {
            j.push_str(&format!(
                r#"{}"t{i}":{{"dtype":"U8","shape":[0],"data_offsets":[0,0]}}"#,
                if i > 0 { "," } else { "" }
            ));
        }
        j.push('}');
        let b = raw_with_header(&j, &[]);
        let hl = u64::from_le_bytes(b[..8].try_into().unwrap()) as usize;
        let lim = Limits {
            max_tensors: 5,
            ..Limits::default()
        };
        assert!(parse_header_bytes(b[..8 + hl].to_vec(), b.len() as u64, &lim).is_err());
    }

    #[test]
    fn corrupted_partition_is_caught_on_read_and_open() {
        let d = tmp("corrupt");
        let src = d.join("m.safetensors");
        std::fs::write(&src, sample()).unwrap();
        let part = d.join("m.nxdbp");
        import(&src, &part, &Limits::default()).unwrap();
        let mut raw = std::fs::read(&part).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0xFF; // flips a byte of the last tensor's data
        std::fs::write(&part, &raw).unwrap();
        let mut p = StPartition::open(&part, &Limits::default()).unwrap();
        assert!(p.read_tensor("../evil name\u{1}", 100).is_err(), "hash-checked read");
        assert!(p.verify().is_err());
        assert_eq!(p.read_tensor("b", 100).unwrap().len(), 8, "other chunks still readable");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn refuses_non_regular_and_short_files() {
        let d = tmp("short");
        let p = d.join("x");
        std::fs::write(&p, [1, 2, 3]).unwrap();
        assert!(parse_header(&p, &Limits::default()).is_err());
        assert!(
            parse_header(&d, &Limits::default()).is_err(),
            "a directory is not a file"
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}

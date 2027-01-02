// =============================================================================
// File: crates/nxdb/src/gguf.rs
// Purpose: GGUF <-> NXDB partition (rows TWL-4 and the GGUF half of NXDB-20). `import_gguf` splits a GGUF model
//          file into an `nxdb-partition-v1` file: one `gguf/header` segment (every byte before the first tensor)
//          and one `extent` segment per tensor, each 4096-aligned so a loader can map or direct-read a tensor on
//          its own. `export_gguf` joins the segments back and proves the result is byte-identical to the source
//          (SHA-256), which makes "same model, same scores" true by construction rather than by sampling.
// Inputs: a GGUF file (UNTRUSTED: downloads, peers) or a partition file (UNTRUSTED); destination paths (operator).
// Outputs: new files only (never overwrites); JSON-serialisable reports.
// Trust boundary: the GGUF header parser reads only the header, with hard caps on every count and length,
//          checked arithmetic, an allow-list of value types and of tensor element types, and a check that every
//          tensor lies inside the file in order without overlap (CWE-20, CWE-190, CWE-400, CWE-787, CWE-1284).
//          Tensor bytes are copied, never interpreted.
// Security controls:
//   - Size caps: header <= 512 MiB, strings <= 16 MiB, arrays <= 16 Mi items, nesting depth 2, <= 65,535 tensors,
//     <= 4 dims (GGML_MAX_DIMS), element count <= 2^48 (NIST SC-5, CWE-400).
//   - Exported files are hashed while written and refused (deleted) if the SHA-256 differs from the source hash
//     recorded at import (NIST SI-7); publishing is no-clobber (see partition::publish_no_clobber, CWE-367).
//   - Licences: this code moves bytes; it does not change a model's licence. Partitions of non-redistributable
//     weights (for example TwIL-8B, webAI Non-Commercial 1.0) must not be committed or shared.
// Dependencies: sha2 (source/export hashes), serde (reports), partition module. No new dependency.
// =============================================================================

use crate::partition::{
    hex, invalid, publish_no_clobber, temp_path_for, PartitionError, PartitionReader, PartitionWriter, SegmentKind,
    DEFAULT_CHUNK, MAX_CHUNK, MAX_MANIFEST_BYTES,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{BufReader, Read, Write};
use std::path::Path;

type Result<T> = std::result::Result<T, PartitionError>;

/// GGUF magic `GGUF` read as a little-endian u32.
const GGUF_MAGIC: u32 = 0x4655_4747;
const MAX_HEADER_BYTES: u64 = 512 << 20;
const MAX_STRING: u64 = 16 << 20;
const MAX_ARRAY: u64 = 16 << 20;
const MAX_KV: u64 = 1 << 20;
const MAX_TENSORS: u64 = 65_535;
const MAX_DIMS: u32 = 4;
const MAX_ELEMENTS: u64 = 1 << 48;
const DEFAULT_ALIGNMENT: u64 = 32;
/// Target upper bound on chunk hashes in one manifest; bigger files get bigger chunks.
const TARGET_MAX_CHUNKS: u64 = 200_000;
/// Name of the header segment.
pub const HEADER_SEGMENT: &str = "gguf/header";

/// One tensor as described by the GGUF header.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct TensorInfo {
    pub name: String,
    pub dims: Vec<u64>,
    pub ggml_type: u32,
    /// Offset relative to the start of the tensor data area.
    pub offset: u64,
    /// Bytes the tensor needs (from the type's block size), when the type is known.
    pub bytes: Option<u64>,
}

/// What the header parser learned.
#[derive(Debug, Clone, Serialize)]
pub struct GgufLayout {
    pub version: u32,
    pub kv_count: u64,
    pub alignment: u64,
    /// Absolute file offset where tensor data starts.
    pub data_start: u64,
    pub file_len: u64,
    pub architecture: Option<String>,
    /// Tensors sorted by offset.
    pub tensors: Vec<TensorInfo>,
}

/// (elements per block, bytes per block) for known ggml types; ids match ggml.h (and nexus-ollama quant.rs).
pub fn ggml_block(t: u32) -> Option<(u64, u64)> {
    Some(match t {
        0 => (1, 4),           // F32
        1 | 25 | 30 => (1, 2), // F16, I16, BF16
        24 => (1, 1),          // I8
        26 => (1, 4),          // I32
        27 | 28 => (1, 8),     // I64, F64
        2 | 20 => (32, 18),    // Q4_0, IQ4_NL
        39 => (32, 17),        // MXFP4
        3 => (32, 20),         // Q4_1
        6 => (32, 22),         // Q5_0
        7 => (32, 24),         // Q5_1
        8 => (32, 34),         // Q8_0
        9 => (32, 36),         // Q8_1
        10 => (256, 84),       // Q2_K
        11 | 21 => (256, 110), // Q3_K, IQ3_S
        12 => (256, 144),      // Q4_K
        13 => (256, 176),      // Q5_K
        14 => (256, 210),      // Q6_K
        15 => (256, 292),      // Q8_K
        16 | 35 => (256, 66),  // IQ2_XXS, TQ2_0
        17 => (256, 74),       // IQ2_XS
        18 => (256, 98),       // IQ3_XXS
        19 => (256, 50),       // IQ1_S
        22 => (256, 82),       // IQ2_S
        23 => (256, 136),      // IQ4_XS
        29 => (256, 56),       // IQ1_M
        34 => (256, 54),       // TQ1_0
        _ => return None,
    })
}

/// Bounded little-endian reader that tracks its position and refuses to pass the header cap.
struct HeaderReader<R: Read> {
    inner: R,
    pos: u64,
    limit: u64,
}

impl<R: Read> HeaderReader<R> {
    fn take(&mut self, n: u64) -> Result<()> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| invalid("gguf: header offset overflow"))?;
        if end > self.limit {
            return Err(invalid("gguf: header runs past the file or the 512 MiB cap"));
        }
        self.pos = end;
        Ok(())
    }
    fn bytes<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N as u64)?;
        let mut b = [0u8; N];
        self.inner.read_exact(&mut b)?;
        Ok(b)
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.bytes::<4>()?))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.bytes::<8>()?))
    }
    /// Skips `n` bytes without allocating more than a small buffer.
    fn skip(&mut self, n: u64) -> Result<()> {
        self.take(n)?;
        let copied = std::io::copy(&mut (&mut self.inner).take(n), &mut std::io::sink())?;
        if copied != n {
            return Err(invalid("gguf: header truncated"));
        }
        Ok(())
    }
    /// Reads a GGUF string (u64 length + bytes), keeping it only if `keep` and it is at most `max_keep` bytes.
    fn string(&mut self, keep: bool, max_keep: u64) -> Result<Option<String>> {
        let n = self.u64()?;
        if n > MAX_STRING {
            return Err(invalid("gguf: string longer than 16 MiB"));
        }
        if keep && n <= max_keep {
            self.take(n)?;
            let mut b = vec![0u8; n as usize];
            self.inner.read_exact(&mut b)?;
            return Ok(Some(
                String::from_utf8(b).map_err(|_| invalid("gguf: string is not UTF-8"))?,
            ));
        }
        self.skip(n)?;
        Ok(None)
    }
}

/// Size in bytes of a fixed-width GGUF value type, or None for string/array.
fn scalar_size(t: u32) -> Result<Option<u64>> {
    Ok(match t {
        0 | 1 | 7 => Some(1), // u8, i8, bool
        2 | 3 => Some(2),     // u16, i16
        4..=6 => Some(4),     // u32, i32, f32
        10..=12 => Some(8),   // u64, i64, f64
        8 | 9 => None,        // string, array
        _ => return Err(invalid("gguf: unknown metadata value type")),
    })
}

/// Skips one metadata value of type `t`; returns a small u32/string value when asked (for alignment/architecture).
fn skip_value<R: Read>(r: &mut HeaderReader<R>, t: u32, depth: u32) -> Result<()> {
    match scalar_size(t)? {
        Some(n) => r.skip(n),
        None if t == 8 => r.string(false, 0).map(|_| ()),
        None => {
            if depth >= 2 {
                return Err(invalid("gguf: arrays nested too deeply"));
            }
            let et = r.u32()?;
            let count = r.u64()?;
            if count > MAX_ARRAY {
                return Err(invalid("gguf: array longer than 16 Mi items"));
            }
            match scalar_size(et)? {
                Some(n) => r.skip(
                    n.checked_mul(count)
                        .ok_or_else(|| invalid("gguf: array size overflow"))?,
                ),
                None => {
                    for _ in 0..count {
                        skip_value(r, et, depth + 1)?;
                    }
                    Ok(())
                }
            }
        }
    }
}

/// Parses the header of the GGUF file at `path` (versions 2 and 3). Reads only the header.
pub fn read_layout(path: &Path) -> Result<GgufLayout> {
    let file = File::open(path)?;
    let file_len = file.metadata()?.len();
    let mut r = HeaderReader {
        inner: BufReader::with_capacity(1 << 20, file),
        pos: 0,
        limit: file_len.min(MAX_HEADER_BYTES),
    };
    if r.u32()? != GGUF_MAGIC {
        return Err(invalid("gguf: bad magic"));
    }
    let version = r.u32()?;
    if !(2..=3).contains(&version) {
        return Err(invalid("gguf: only versions 2 and 3 are supported"));
    }
    let n_tensors = r.u64()?;
    let kv_count = r.u64()?;
    if n_tensors > MAX_TENSORS || kv_count > MAX_KV {
        return Err(invalid("gguf: tensor or metadata count above the cap"));
    }
    let mut alignment = DEFAULT_ALIGNMENT;
    let mut architecture = None;
    for _ in 0..kv_count {
        let key = r.string(true, 256)?.unwrap_or_default();
        let t = r.u32()?;
        if key == "general.alignment" && t == 4 {
            let a = r.u32()? as u64;
            // SECURITY: alignment drives every offset below; only sane powers of two (CWE-1284).
            if !(a.is_power_of_two() && (8..=(1 << 20)).contains(&a)) {
                return Err(invalid("gguf: general.alignment must be a power of two in 8..=1 MiB"));
            }
            alignment = a;
        } else if key == "general.architecture" && t == 8 {
            architecture = r
                .string(true, 64)?
                .filter(|s| s.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c)));
        } else {
            skip_value(&mut r, t, 0)?;
        }
    }
    let mut tensors = Vec::with_capacity(n_tensors as usize);
    for _ in 0..n_tensors {
        let name = r
            .string(true, 1024)?
            .ok_or_else(|| invalid("gguf: tensor name longer than 1 KiB"))?;
        let n_dims = r.u32()?;
        if !(1..=MAX_DIMS).contains(&n_dims) {
            return Err(invalid("gguf: tensor must have 1..=4 dimensions"));
        }
        let mut dims = Vec::with_capacity(n_dims as usize);
        let mut elements: u64 = 1;
        for _ in 0..n_dims {
            let d = r.u64()?;
            elements = elements
                .checked_mul(d)
                .filter(|e| *e <= MAX_ELEMENTS)
                .ok_or_else(|| invalid("gguf: tensor too large"))?;
            dims.push(d);
        }
        let ggml_type = r.u32()?;
        let offset = r.u64()?;
        if offset % alignment != 0 {
            return Err(invalid("gguf: tensor offset not aligned"));
        }
        let bytes = match ggml_block(ggml_type) {
            Some((be, bb)) => {
                if !elements.is_multiple_of(be) {
                    return Err(invalid("gguf: element count not a multiple of the block size"));
                }
                Some(
                    (elements / be)
                        .checked_mul(bb)
                        .ok_or_else(|| invalid("gguf: tensor size overflow"))?,
                )
            }
            None => None,
        };
        tensors.push(TensorInfo {
            name,
            dims,
            ggml_type,
            offset,
            bytes,
        });
    }
    let data_start = r
        .pos
        .checked_add(alignment - 1)
        .map(|v| v / alignment * alignment)
        .ok_or_else(|| invalid("gguf: overflow"))?;
    if data_start > file_len {
        return Err(invalid("gguf: no data area"));
    }
    tensors.sort_by_key(|t| t.offset);
    // SECURITY: every tensor must fit, in order, without overlap, inside the file (CWE-787 for later loaders).
    let data_len = file_len - data_start;
    for i in 0..tensors.len() {
        let start = tensors[i].offset;
        let next = tensors.get(i + 1).map(|t| t.offset).unwrap_or(data_len);
        // Strictly increasing offsets: no repeats, no zero-length extents, nothing at or past the end.
        if start >= next {
            return Err(invalid("gguf: tensor offsets repeat or run past the file"));
        }
        if let Some(b) = tensors[i].bytes {
            if start.checked_add(b).is_none_or(|end| end > next) {
                return Err(invalid("gguf: tensor overlaps the next one or the end of the file"));
            }
        }
    }
    let mut names = std::collections::BTreeSet::new();
    if !tensors.iter().all(|t| names.insert(t.name.as_str())) {
        return Err(invalid("gguf: repeated tensor name"));
    }
    Ok(GgufLayout {
        version,
        kv_count,
        alignment,
        data_start,
        file_len,
        architecture,
        tensors,
    })
}

/// Result of an import.
#[derive(Debug, Clone, Serialize)]
pub struct ImportReport {
    pub source_len: u64,
    pub source_sha256: String,
    pub partition_root: String,
    pub partition_len: u64,
    pub segments: usize,
    pub chunk_bytes: u64,
    pub tensors: usize,
    pub architecture: Option<String>,
}

/// Picks a chunk size (power of two, >= 1 MiB) so a file of `len` bytes has at most about 200k chunks.
fn chunk_for(len: u64) -> u64 {
    let mut c = DEFAULT_CHUNK;
    while c < MAX_CHUNK && len / c > TARGET_MAX_CHUNKS {
        c *= 2;
    }
    c
}

/// Segment name for a tensor: `tensor/<name>` when the name is allowed, else `tensor-idx/<index>` (the original
/// name is then kept only in the header segment).
fn segment_name(t: &TensorInfo, idx: usize) -> String {
    let n = format!("tensor/{}", t.name);
    if crate::partition::valid_name(&n) {
        n
    } else {
        format!("tensor-idx/{idx}")
    }
}

/// Reader that hashes everything read through it.
struct HashingReader<'a, R: Read> {
    inner: &'a mut R,
    hasher: &'a mut Sha256,
}

impl<R: Read> Read for HashingReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }
}

/// Splits the GGUF at `src` into a new partition at `dest`. `chunk_bytes` 0 means automatic.
///
/// Every byte of the source lands in exactly one segment, in order: `gguf/header` = bytes before the first tensor,
/// then one extent per tensor spanning to the next tensor's offset (so alignment padding is kept). Attributes record
/// the source length and SHA-256 so `export_gguf` can prove a byte-identical round trip.
pub fn import_gguf(src: &Path, dest: &Path, chunk_bytes: u64) -> Result<ImportReport> {
    let layout = read_layout(src)?;
    let cb = if chunk_bytes == 0 {
        chunk_for(layout.file_len)
    } else {
        chunk_bytes
    };
    // Manifest space: per chunk ~67 bytes of hex, per segment ~1 KiB with attributes; plus slack.
    let est_chunks = layout.file_len / cb + layout.tensors.len() as u64 + 2;
    let reserve = (65_536 + est_chunks * 70 + (layout.tensors.len() as u64 + 1) * 1024).min(MAX_MANIFEST_BYTES);
    let mut w = PartitionWriter::create(dest, cb, reserve)?;
    let mut f = BufReader::with_capacity(4 << 20, File::open(src)?);
    let mut hasher = Sha256::new();
    let first = layout
        .tensors
        .first()
        .map(|t| t.offset)
        .unwrap_or(layout.file_len - layout.data_start);
    let header_len = layout.data_start + first;
    {
        let mut hr = HashingReader {
            inner: &mut f,
            hasher: &mut hasher,
        };
        let attrs = BTreeMap::from([("gguf.version".to_string(), layout.version.to_string())]);
        w.add_segment(HEADER_SEGMENT, SegmentKind::Meta, attrs, &mut hr, header_len)?;
    }
    let data_len = layout.file_len - layout.data_start;
    for (i, t) in layout.tensors.iter().enumerate() {
        let next = layout.tensors.get(i + 1).map(|n| n.offset).unwrap_or(data_len);
        let len = next - t.offset;
        let mut attrs = BTreeMap::from([
            ("ggml_type".to_string(), t.ggml_type.to_string()),
            (
                "dims".to_string(),
                t.dims.iter().map(u64::to_string).collect::<Vec<_>>().join("x"),
            ),
            ("gguf.offset".to_string(), t.offset.to_string()),
        ]);
        if let Some(b) = t.bytes {
            attrs.insert("tensor_bytes".to_string(), b.to_string());
        }
        if t.name.len() <= 1024 && !t.name.chars().any(char::is_control) {
            attrs.insert("tensor_name".to_string(), t.name.clone());
        }
        let mut hr = HashingReader {
            inner: &mut f,
            hasher: &mut hasher,
        };
        w.add_segment(&segment_name(t, i), SegmentKind::Extent, attrs, &mut hr, len)?;
    }
    let sha = hex(&hasher.finalize());
    w.set_attr("source_format", "gguf");
    w.set_attr("source_len", &layout.file_len.to_string());
    w.set_attr("source_sha256", &sha);
    w.set_attr("gguf.alignment", &layout.alignment.to_string());
    if let Some(a) = &layout.architecture {
        w.set_attr("architecture", a);
    }
    let m = w.finish()?;
    let partition_len = std::fs::metadata(dest)?.len();
    Ok(ImportReport {
        source_len: layout.file_len,
        source_sha256: sha,
        partition_root: m.root,
        partition_len,
        segments: m.segments.len(),
        chunk_bytes: cb,
        tensors: layout.tensors.len(),
        architecture: layout.architecture,
    })
}

/// Result of an export.
#[derive(Debug, Clone, Serialize)]
pub struct ExportReport {
    pub bytes: u64,
    pub sha256: String,
    pub matches_source: bool,
}

/// Rebuilds the GGUF from a partition made by [`import_gguf`] and writes it to a new file at `dest`.
///
/// SECURITY: every chunk is verified while copying; the output is hashed and, if it does not equal the
/// `source_sha256` recorded at import, it is deleted and an integrity error is returned (NIST SI-7).
pub fn export_gguf(part: &Path, dest: &Path) -> Result<ExportReport> {
    let mut r = PartitionReader::open(part)?;
    let m = r.manifest().clone();
    if m.attrs.get("source_format").map(String::as_str) != Some("gguf") {
        return Err(invalid("partition was not imported from a GGUF file"));
    }
    let want_sha = m
        .attrs
        .get("source_sha256")
        .cloned()
        .ok_or_else(|| invalid("missing source_sha256"))?;
    let want_len: u64 = m
        .attrs
        .get("source_len")
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| invalid("missing source_len"))?;
    let names: Vec<String> = m.segments.iter().map(|s| s.name.clone()).collect();
    if names.first().map(String::as_str) != Some(HEADER_SEGMENT)
        || !names[1..]
            .iter()
            .all(|n| n.starts_with("tensor/") || n.starts_with("tensor-idx/"))
    {
        return Err(invalid("partition segments are not a GGUF split"));
    }
    let total: u64 = m
        .segments
        .iter()
        .try_fold(0u64, |a, s| a.checked_add(s.length))
        .ok_or_else(|| invalid("length overflow"))?;
    if total != want_len {
        return Err(invalid("segment lengths do not add up to the source length"));
    }
    if dest.exists() {
        return Err(invalid("destination exists; refusing to overwrite"));
    }
    let tmp = temp_path_for(dest)?;
    let result = (|| -> Result<ExportReport> {
        let file = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        let mut out = HashingWriter {
            inner: std::io::BufWriter::with_capacity(4 << 20, crate::wear::Counted(file)),
            hasher: Sha256::new(),
            n: 0,
        };
        for n in &names {
            r.copy_segment(n, &mut out)?;
        }
        let HashingWriter { inner, hasher, n } = out;
        let file = inner.into_inner().map_err(|e| PartitionError::Io(e.into_error()))?;
        file.0.sync_all()?;
        let sha = hex(&hasher.finalize());
        if sha != want_sha || n != want_len {
            return Err(PartitionError::Integrity(
                "exported bytes do not match the source SHA-256".into(),
            ));
        }
        Ok(ExportReport {
            bytes: n,
            sha256: sha,
            matches_source: true,
        })
    })();
    match result {
        Ok(rep) => {
            publish_no_clobber(&tmp, dest)?;
            Ok(rep)
        }
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

struct HashingWriter<W: Write> {
    inner: W,
    hasher: Sha256,
    n: u64,
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let k = self.inner.write(buf)?;
        self.hasher.update(&buf[..k]);
        self.n += k as u64;
        Ok(k)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Reads one tensor's bytes (without padding) from a GGUF partition, verifying its chunks. `max_len` caps memory.
pub fn read_tensor(r: &mut PartitionReader, tensor_name: &str, max_len: u64) -> Result<Vec<u8>> {
    let seg = r
        .manifest()
        .segments
        .iter()
        .find(|s| s.attrs.get("tensor_name").map(String::as_str) == Some(tensor_name))
        .cloned()
        .ok_or_else(|| invalid("no such tensor"))?;
    let len: u64 = seg
        .attrs
        .get("tensor_bytes")
        .and_then(|v| v.parse().ok())
        .unwrap_or(seg.length);
    if len > seg.length {
        return Err(invalid("tensor_bytes larger than its extent"));
    }
    r.read_range(&seg.name, 0, len, max_len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::partition::ALIGN;

    fn tmpdir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("nxdb-gguf-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn put_str(b: &mut Vec<u8>, s: &str) {
        b.extend_from_slice(&(s.len() as u64).to_le_bytes());
        b.extend_from_slice(s.as_bytes());
    }

    /// Builds a small valid GGUF v3: 3 KV pairs (one string array), two F32 tensors and one Q8_0 tensor.
    fn tiny_gguf() -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&GGUF_MAGIC.to_le_bytes());
        b.extend_from_slice(&3u32.to_le_bytes());
        b.extend_from_slice(&3u64.to_le_bytes()); // tensors
        b.extend_from_slice(&3u64.to_le_bytes()); // kv
        put_str(&mut b, "general.architecture");
        b.extend_from_slice(&8u32.to_le_bytes());
        put_str(&mut b, "llama");
        put_str(&mut b, "general.alignment");
        b.extend_from_slice(&4u32.to_le_bytes());
        b.extend_from_slice(&32u32.to_le_bytes());
        put_str(&mut b, "tokenizer.ggml.tokens");
        b.extend_from_slice(&9u32.to_le_bytes());
        b.extend_from_slice(&8u32.to_le_bytes());
        b.extend_from_slice(&2u64.to_le_bytes());
        put_str(&mut b, "a");
        put_str(&mut b, "bb");
        // tensors: (name, dims, type, offset)
        let ts: [(&str, &[u64], u32, u64); 3] = [
            ("tok.weight", &[8, 4], 0, 0),
            ("blk.0.w", &[64], 8, 128),
            ("out.norm", &[3], 0, 224),
        ];
        for (name, dims, ty, off) in ts {
            put_str(&mut b, name);
            b.extend_from_slice(&(dims.len() as u32).to_le_bytes());
            for d in dims {
                b.extend_from_slice(&d.to_le_bytes());
            }
            b.extend_from_slice(&ty.to_le_bytes());
            b.extend_from_slice(&off.to_le_bytes());
        }
        while b.len() % 32 != 0 {
            b.push(0);
        }
        // data: 128 bytes f32 (32 elems), 68 bytes q8_0 (2 blocks) + pad to 224, 12 bytes f32.
        for i in 0..236u32 {
            b.push((i * 7 % 256) as u8);
        }
        b
    }

    #[test]
    fn layout_is_parsed_and_checked() {
        let d = tmpdir("layout");
        let p = d.join("m.gguf");
        std::fs::write(&p, tiny_gguf()).unwrap();
        let l = read_layout(&p).unwrap();
        assert_eq!(l.architecture.as_deref(), Some("llama"));
        assert_eq!(l.alignment, 32);
        assert_eq!(l.tensors.len(), 3);
        assert_eq!(l.tensors[1].bytes, Some(68));
        assert_eq!(l.data_start % 32, 0);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn import_export_is_byte_identical_and_tensors_read_back() {
        let d = tmpdir("rt");
        let src = d.join("m.gguf");
        let bytes = tiny_gguf();
        std::fs::write(&src, &bytes).unwrap();
        let part = d.join("m.nxdbp");
        let rep = import_gguf(&src, &part, 0).unwrap();
        assert_eq!(rep.segments, 4);
        assert_eq!(rep.source_len, bytes.len() as u64);
        let out = d.join("back.gguf");
        let e = export_gguf(&part, &out).unwrap();
        assert!(e.matches_source);
        assert_eq!(std::fs::read(&out).unwrap(), bytes);
        let l = read_layout(&src).unwrap();
        let mut r = PartitionReader::open(&part).unwrap();
        let q = read_tensor(&mut r, "blk.0.w", 1 << 20).unwrap();
        let s = (l.data_start + 128) as usize;
        assert_eq!(q, bytes[s..s + 68]);
        // Every tensor extent starts on a 4096 boundary in the partition.
        assert!(r.manifest().segments.iter().all(|s| s.offset % ALIGN == 0));
        // Export refuses to overwrite.
        assert!(export_gguf(&part, &out).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn hostile_gguf_headers_are_refused() {
        let d = tmpdir("hostile");
        let p = d.join("h.gguf");
        let good = tiny_gguf();
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("bad magic", {
                let mut b = good.clone();
                b[0] = b'X';
                b
            }),
            ("version 1", {
                let mut b = good.clone();
                b[4..8].copy_from_slice(&1u32.to_le_bytes());
                b
            }),
            ("huge tensor count", {
                let mut b = good.clone();
                b[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
                b
            }),
            ("huge kv count", {
                let mut b = good.clone();
                b[16..24].copy_from_slice(&(1u64 << 40).to_le_bytes());
                b
            }),
            ("truncated", good[..60].to_vec()),
            ("huge string length", {
                let mut b = good.clone();
                b[24..32].copy_from_slice(&(u64::MAX - 3).to_le_bytes());
                b
            }),
        ];
        for (what, b) in cases {
            std::fs::write(&p, &b).unwrap();
            assert!(read_layout(&p).is_err(), "{what}");
        }
        // A tensor that runs past the end of the file.
        let mut b = good.clone();
        b.truncate(b.len() - 20);
        std::fs::write(&p, &b).unwrap();
        assert!(read_layout(&p).is_err(), "tensor past the end");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn export_refuses_a_partition_that_is_not_a_gguf_split() {
        let d = tmpdir("notgguf");
        let p = d.join("x.nxdbp");
        let mut w = PartitionWriter::create(&p, crate::partition::MIN_CHUNK, 4096).unwrap();
        w.add_segment("a", SegmentKind::Table, BTreeMap::new(), &mut b"abc".as_slice(), 3)
            .unwrap();
        w.finish().unwrap();
        assert!(export_gguf(&p, &d.join("o.gguf")).is_err());
        assert!(!d.join("o.gguf").exists());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn chunk_size_grows_for_huge_files() {
        assert_eq!(chunk_for(5 << 30), DEFAULT_CHUNK);
        assert!(chunk_for(400u64 << 30) >= 2 << 20);
        assert!(chunk_for(u64::MAX) <= MAX_CHUNK);
    }
}

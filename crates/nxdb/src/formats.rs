// =============================================================================
// File: crates/nxdb/src/formats.rs
// Purpose: step 2 of the owner's plan: every public model format can be put INTO NXDB and rebuilt byte for byte, so
//          nothing is turned away. `import_any` detects the format from its bytes and stores it as a partition:
//            - GGUF: tensor-aware (the existing `gguf` module);
//            - safetensors: tensor-aware here (header + one extent per tensor + gaps), keyed reads of single tensors;
//            - ONNX: tensor-aware (protobuf framing walked, never interpreted; large embedded initialisers cut out);
//            - PyTorch zip checkpoints: tensor-aware along zip entries (pickle never read);
//            - everything else (other pickles, TFLite, diffusers files, Core ML, `.nexus`, `.nxm`,
//              `.dbrt`, unknown): stored whole as `raw/file` with the detected format name. Stored means bytes only:
//              nothing is parsed as code, unpickled or executed, so formats that can carry code are safe to hold.
//          `export_any` rebuilds the exact file and deletes it if its SHA-256 differs from the recorded source.
// Honest limits: "stored whole" formats are archived and verified, not yet split per tensor; per-tensor splitting of
//          diffusers folders and pickle-free tensor reads are the next converters (each added to
//          `detect` + a splitter, with the same round-trip test).
// Inputs:  a model file (UNTRUSTED). Outputs: a partition file (new, never overwritten), reports.
// Security: caps on header sizes; checked arithmetic; every chunk hashed; publish is no-clobber (CWE-367); the
//          rebuild is proven by SHA-256 (NIST SI-7); no content is interpreted beyond the safetensors JSON header
//          (serde_json data parser, bounded) (CWE-502 avoided by never unpickling).
// =============================================================================

use crate::gguf;
use crate::partition::{
    hex, invalid, publish_no_clobber, temp_path_for, PartitionError, PartitionReader, PartitionWriter, SegmentKind,
    MAX_MANIFEST_BYTES,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{BufReader, Read, Write};
use std::path::Path;

type Result<T> = std::result::Result<T, PartitionError>;

/// Largest safetensors JSON header accepted (the reference implementation's own limit is 100 MB).
const MAX_ST_HEADER: u64 = 100 << 20;
const DEFAULT_CHUNK_BYTES: u64 = 1 << 20;

/// What a file is, decided by its bytes first and its extension second.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Format {
    Gguf,
    Safetensors,
    Onnx,
    /// PyTorch `.bin` / `.pt` / `.ckpt` (ZIP container or raw pickle). Stored as bytes, never unpickled.
    TorchPickle,
    Tflite,
    NexusV1,
    NxmV2,
    Dbrt,
    Unknown,
}

impl Format {
    pub fn name(self) -> &'static str {
        match self {
            Format::Gguf => "gguf",
            Format::Safetensors => "safetensors",
            Format::Onnx => "onnx",
            Format::TorchPickle => "torch-pickle",
            Format::Tflite => "tflite",
            Format::NexusV1 => "nexus-v1",
            Format::NxmV2 => "nxm-v2",
            Format::Dbrt => "dbrt",
            Format::Unknown => "unknown",
        }
    }
}

/// Detects the format from the first bytes (`head`) and the file name.
pub fn detect(head: &[u8], file_name: &str) -> Format {
    let ext = file_name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    if head.starts_with(b"GGUF") {
        return Format::Gguf;
    }
    if head.starts_with(b"DBRT\0\x01\0\0") {
        return Format::Dbrt;
    }
    if head.starts_with(b"PK\x03\x04") || head.first() == Some(&0x80) {
        return Format::TorchPickle;
    }
    if head.len() >= 8 && &head[4..8] == b"TFL3" {
        return Format::Tflite;
    }
    if head.len() >= 16 {
        let n = u64::from_le_bytes(head[0..8].try_into().unwrap());
        if n > 1 && n <= MAX_ST_HEADER && head[8] == b'{' {
            return Format::Safetensors;
        }
    }
    match ext.as_str() {
        "onnx" => Format::Onnx,
        "nexus" => Format::NexusV1,
        "nxm" => Format::NxmV2,
        "tflite" => Format::Tflite,
        "bin" | "pt" | "pth" | "ckpt" => Format::TorchPickle,
        _ => Format::Unknown,
    }
}

/// What an import did.
#[derive(Debug, Clone, Serialize)]
pub struct AnyImport {
    pub format: Format,
    /// `tensor-aware` or `stored-whole`.
    pub mode: &'static str,
    pub source_len: u64,
    pub source_sha256: String,
    pub segments: usize,
    pub tensors: usize,
    pub partition_root: String,
}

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

fn chunk_for(len: u64) -> u64 {
    let mut c = DEFAULT_CHUNK_BYTES;
    while c < (64 << 20) && len / c > 200_000 {
        c *= 2;
    }
    c
}

fn name_ok(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 200
        && n.chars().all(|c| c.is_ascii_alphanumeric() || "._:+-".contains(c))
        && n != "."
        && n != ".."
}

struct StTensor {
    name: String,
    dtype: String,
    shape: Vec<u64>,
    begin: u64,
    end: u64,
}

/// Parses a safetensors header read from `head8_and_json` (8-byte length + JSON). Returns `(data_start, tensors)`.
fn parse_safetensors(f: &mut File, file_len: u64) -> Result<(u64, Vec<StTensor>)> {
    let mut lenb = [0u8; 8];
    f.read_exact(&mut lenb)?;
    let n = u64::from_le_bytes(lenb);
    if n == 0 || n > MAX_ST_HEADER || 8 + n > file_len {
        return Err(invalid("safetensors header length is out of range"));
    }
    let mut json = vec![0u8; n as usize];
    f.read_exact(&mut json)?;
    let v: serde_json::Value = serde_json::from_slice(&json).map_err(|_| invalid("safetensors header is not JSON"))?;
    let obj = v.as_object().ok_or_else(|| invalid("safetensors header is not an object"))?;
    let data_start = 8 + n;
    let data_len = file_len - data_start;
    let mut out = Vec::new();
    for (k, t) in obj {
        if k == "__metadata__" {
            continue;
        }
        let dtype = t["dtype"].as_str().ok_or_else(|| invalid("tensor without dtype"))?;
        let offs = t["data_offsets"].as_array().filter(|a| a.len() == 2).ok_or_else(|| invalid("tensor without data_offsets"))?;
        let (b, e) = (offs[0].as_u64(), offs[1].as_u64());
        let (Some(b), Some(e)) = (b, e) else { return Err(invalid("bad data_offsets")) };
        if b > e || e > data_len {
            return Err(invalid("tensor range lies outside the file"));
        }
        let shape: Vec<u64> = t["shape"]
            .as_array()
            .map(|a| a.iter().filter_map(|x| x.as_u64()).collect())
            .unwrap_or_default();
        if dtype.len() > 32 || out.len() >= 1_000_000 {
            return Err(invalid("safetensors header above its caps"));
        }
        out.push(StTensor { name: k.clone(), dtype: dtype.to_string(), shape, begin: b, end: e });
    }
    out.sort_by(|a, b| a.begin.cmp(&b.begin).then(a.end.cmp(&b.end)).then(a.name.cmp(&b.name)));
    let mut prev = 0u64;
    for t in &out {
        if t.begin < prev {
            return Err(invalid("safetensors tensors overlap"));
        }
        prev = t.end;
    }
    Ok((data_start, out))
}

/// One tensor's byte range in the source file (absolute offsets, file order, non-overlapping).
struct Cut {
    name: String,
    dtype: String,
    dims: Vec<u64>,
    begin: u64,
    end: u64,
}

fn st_cuts(data_start: u64, ts: Vec<StTensor>) -> Vec<Cut> {
    ts.into_iter()
        .filter(|t| t.end > t.begin)
        .map(|t| Cut { name: t.name, dtype: t.dtype, dims: t.shape, begin: data_start + t.begin, end: data_start + t.end })
        .collect()
}

/// Smallest ONNX initialiser worth its own segment; smaller ones stay in the gaps (keeps segment counts sane).
const ONNX_MIN_TENSOR: u64 = 4096;
const ONNX_MAX_TENSORS: usize = 1_000_000;

struct Pb<'a> {
    r: BufReader<&'a mut File>,
    pos: u64,
}

impl Pb<'_> {
    fn byte(&mut self) -> Result<u8> {
        let mut b = [0u8; 1];
        self.r.read_exact(&mut b)?;
        self.pos += 1;
        Ok(b[0])
    }
    fn varint(&mut self) -> Result<u64> {
        let mut v = 0u64;
        for i in 0..10 {
            let b = self.byte()?;
            v |= u64::from(b & 0x7f) << (7 * i);
            if b & 0x80 == 0 {
                return Ok(v);
            }
        }
        Err(invalid("protobuf varint too long"))
    }
    fn skip(&mut self, n: u64, end: u64) -> Result<()> {
        let to = self.pos.checked_add(n).filter(|t| *t <= end).ok_or_else(|| invalid("protobuf field overruns its parent"))?;
        self.r.seek_relative(i64::try_from(n).map_err(|_| invalid("skip too large"))?)?;
        self.pos = to;
        Ok(())
    }
    /// Reads the next field header; returns `(field, wire_type)`.
    fn tag(&mut self) -> Result<(u64, u8)> {
        let t = self.varint()?;
        Ok((t >> 3, (t & 7) as u8))
    }
    /// Length of a length-delimited field, bounds-checked against `end`.
    fn len(&mut self, end: u64) -> Result<u64> {
        let n = self.varint()?;
        if self.pos.checked_add(n).map_or(true, |t| t > end) {
            return Err(invalid("protobuf length overruns its parent"));
        }
        Ok(n)
    }
    fn skip_value(&mut self, wt: u8, end: u64) -> Result<()> {
        match wt {
            0 => self.varint().map(|_| ()),
            1 => self.skip(8, end),
            2 => {
                let n = self.len(end)?;
                self.skip(n, end)
            }
            5 => self.skip(4, end),
            _ => Err(invalid("unsupported protobuf wire type")),
        }
    }
}

/// Splits an ONNX model WITHOUT interpreting it: walks the protobuf framing (`ModelProto.graph` ->
/// `GraphProto.initializer` -> `TensorProto.raw_data`) and returns each large embedded initialiser's byte range.
/// Everything else (graph nodes, metadata, small tensors) stays in the gaps. Any framing doubt is an `Err` and the
/// caller stores the file whole. Initialisers kept in external files are not embedded and are not cut.
fn parse_onnx(f: &mut File, file_len: u64) -> Result<Vec<Cut>> {
    let mut p = Pb { r: BufReader::new(f), pos: 0 };
    let mut out = Vec::new();
    // ModelProto: field 7 = graph.
    while p.pos < file_len {
        let (fno, wt) = p.tag()?;
        if fno == 7 && wt == 2 {
            let n = p.len(file_len)?;
            let gend = p.pos + n;
            onnx_graph(&mut p, gend, &mut out)?;
            if p.pos != gend {
                return Err(invalid("graph framing mismatch"));
            }
        } else {
            p.skip_value(wt, file_len)?;
        }
    }
    if p.pos != file_len {
        return Err(invalid("onnx framing mismatch"));
    }
    out.sort_by_key(|c: &Cut| c.begin);
    if out.windows(2).any(|w| w[0].end > w[1].begin) {
        return Err(invalid("onnx tensors overlap"));
    }
    Ok(out)
}

fn onnx_graph(p: &mut Pb, end: u64, out: &mut Vec<Cut>) -> Result<()> {
    while p.pos < end {
        let (fno, wt) = p.tag()?;
        if fno == 5 && wt == 2 {
            let n = p.len(end)?;
            let tend = p.pos + n;
            onnx_tensor(p, tend, out)?;
            if p.pos != tend {
                return Err(invalid("tensor framing mismatch"));
            }
        } else {
            p.skip_value(wt, end)?;
        }
    }
    Ok(())
}

fn onnx_tensor(p: &mut Pb, end: u64, out: &mut Vec<Cut>) -> Result<()> {
    let (mut name, mut dtype, mut dims, mut raw) = (String::new(), 0u64, Vec::new(), None);
    while p.pos < end {
        let (fno, wt) = p.tag()?;
        match (fno, wt) {
            (1, 0) => dims.push(p.varint()?),
            (1, 2) => {
                let n = p.len(end)?;
                let pend = p.pos + n;
                while p.pos < pend {
                    dims.push(p.varint()?);
                    if dims.len() > 64 {
                        return Err(invalid("too many dims"));
                    }
                }
                if p.pos != pend {
                    return Err(invalid("packed dims mismatch"));
                }
            }
            (2, 0) => dtype = p.varint()?,
            (8, 2) => {
                let n = p.len(end)?;
                if n > 1024 {
                    return Err(invalid("tensor name too long"));
                }
                let mut b = vec![0u8; n as usize];
                p.r.read_exact(&mut b)?;
                p.pos += n;
                name = String::from_utf8_lossy(&b).into_owned();
            }
            (9, 2) => {
                let n = p.len(end)?;
                raw = Some((p.pos, n));
                p.skip(n, end)?;
            }
            _ => p.skip_value(wt, end)?,
        }
        if dims.len() > 64 {
            return Err(invalid("too many dims"));
        }
    }
    if let Some((begin, n)) = raw {
        if n >= ONNX_MIN_TENSOR {
            if out.len() >= ONNX_MAX_TENSORS {
                return Err(invalid("too many tensors"));
            }
            out.push(Cut { name, dtype: format!("onnx{dtype}"), dims, begin, end: begin + n });
        }
    }
    Ok(())
}

/// Smallest zip entry worth its own segment, and caps for the central directory.
const ZIP_MIN_ENTRY: u64 = 4096;
const ZIP_MAX_CD: u64 = 64 << 20;

fn le16(b: &[u8], o: usize) -> Result<u64> {
    b.get(o..o + 2).map(|x| u64::from(u16::from_le_bytes([x[0], x[1]]))).ok_or_else(|| invalid("zip record is truncated"))
}
fn le32(b: &[u8], o: usize) -> Result<u64> {
    b.get(o..o + 4).map(|x| u64::from(u32::from_le_bytes([x[0], x[1], x[2], x[3]]))).ok_or_else(|| invalid("zip record is truncated"))
}
fn le64(b: &[u8], o: usize) -> Result<u64> {
    b.get(o..o + 8)
        .map(|x| u64::from_le_bytes([x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7]]))
        .ok_or_else(|| invalid("zip record is truncated"))
}

/// Splits a PyTorch zip checkpoint (`.pt`/`.pth`/`.bin`) along its zip entries, WITHOUT unpickling anything: only the
/// zip directory is read. Each STORED (uncompressed) entry of 4 KiB or more, other than `*.pkl`, becomes one tensor
/// segment (PyTorch stores each tensor's raw bytes as one such entry). Compressed or odd entries, the pickle and the
/// zip framing stay in the gaps. Any doubt is an `Err` and the file is stored whole.
fn parse_zip(f: &mut File, file_len: u64) -> Result<Vec<Cut>> {
    use std::io::{Seek, SeekFrom};
    let tail_len = file_len.min(65_536 + 22 + 20 + 56);
    f.seek(SeekFrom::Start(file_len - tail_len))?;
    let mut tail = vec![0u8; tail_len as usize];
    f.read_exact(&mut tail)?;
    let eocd = (0..tail.len().saturating_sub(21))
        .rev()
        .find(|&i| tail[i..i + 4] == [0x50, 0x4b, 0x05, 0x06])
        .ok_or_else(|| invalid("no zip end record"))?;
    let (mut count, mut cd_size, mut cd_off) = (le16(&tail, eocd + 10)?, le32(&tail, eocd + 12)?, le32(&tail, eocd + 16)?);
    if count == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_off == 0xFFFF_FFFF {
        // zip64: locator sits right before the end record and points at the zip64 end record.
        let loc = eocd.checked_sub(20).ok_or_else(|| invalid("no zip64 locator"))?;
        if tail[loc..loc + 4] != [0x50, 0x4b, 0x06, 0x07] {
            return Err(invalid("no zip64 locator"));
        }
        let rec_at = le64(&tail, loc + 8)?;
        if rec_at.checked_add(56).map_or(true, |e| e > file_len) {
            return Err(invalid("zip64 record outside the file"));
        }
        f.seek(SeekFrom::Start(rec_at))?;
        let mut rec = [0u8; 56];
        f.read_exact(&mut rec)?;
        if rec[..4] != [0x50, 0x4b, 0x06, 0x06] {
            return Err(invalid("bad zip64 record"));
        }
        count = le64(&rec, 32)?;
        cd_size = le64(&rec, 40)?;
        cd_off = le64(&rec, 48)?;
    }
    if cd_size > ZIP_MAX_CD || cd_off.checked_add(cd_size).map_or(true, |e| e > file_len) || count > 1_000_000 {
        return Err(invalid("zip directory out of range"));
    }
    f.seek(SeekFrom::Start(cd_off))?;
    let mut cd = vec![0u8; cd_size as usize];
    f.read_exact(&mut cd)?;
    let mut out: Vec<Cut> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut at = 0usize;
    for _ in 0..count {
        if cd.get(at..at + 4) != Some(&[0x50, 0x4b, 0x01, 0x02][..]) {
            return Err(invalid("bad zip directory entry"));
        }
        let (flags, method) = (le16(&cd, at + 8)?, le16(&cd, at + 10)?);
        let (mut csize, mut usize_, nlen, elen, clen, mut lho) =
            (le32(&cd, at + 20)?, le32(&cd, at + 24)?, le16(&cd, at + 28)? as usize, le16(&cd, at + 30)? as usize, le16(&cd, at + 32)? as usize, le32(&cd, at + 42)?);
        let name_b = cd.get(at + 46..at + 46 + nlen).ok_or_else(|| invalid("zip name is truncated"))?;
        let extra = cd.get(at + 46 + nlen..at + 46 + nlen + elen).ok_or_else(|| invalid("zip extra is truncated"))?;
        // zip64 extended info (id 1): values appear, in order, for each 32-bit field that was 0xFFFFFFFF.
        let mut e = 0usize;
        while e + 4 <= extra.len() {
            let (id, sz) = (le16(extra, e)?, le16(extra, e + 2)? as usize);
            if id == 1 {
                let mut o = e + 4;
                for fld in [&mut usize_, &mut csize, &mut lho] {
                    if *fld == 0xFFFF_FFFF {
                        *fld = le64(extra, o)?;
                        o += 8;
                    }
                }
            }
            e += 4 + sz;
        }
        at += 46 + nlen + elen + clen;
        let name = String::from_utf8_lossy(name_b).into_owned();
        if method != 0 || flags & 1 != 0 || csize != usize_ || name.ends_with('/') || name.ends_with(".pkl") || csize < ZIP_MIN_ENTRY {
            continue;
        }
        f.seek(SeekFrom::Start(lho))?;
        let mut lh = [0u8; 30];
        f.read_exact(&mut lh)?;
        if lh[..4] != [0x50, 0x4b, 0x03, 0x04] {
            return Err(invalid("bad zip local header"));
        }
        let begin = lho + 30 + le16(&lh, 26)? + le16(&lh, 28)?;
        let end = begin.checked_add(csize).filter(|e| *e <= file_len).ok_or_else(|| invalid("zip entry outside the file"))?;
        let seg_name: String = name.chars().map(|c| if c == '/' { ':' } else { c }).collect();
        if !seen.insert(seg_name.clone()) {
            return Err(invalid("duplicate zip entry names"));
        }
        if out.len() >= 1_000_000 {
            return Err(invalid("too many zip entries"));
        }
        out.push(Cut { name: seg_name, dtype: "zip-entry".into(), dims: Vec::new(), begin, end });
    }
    out.sort_by_key(|c| c.begin);
    if out.windows(2).any(|w| w[0].end > w[1].begin) {
        return Err(invalid("zip entries overlap"));
    }
    Ok(out)
}

/// Imports any model file into a new partition at `dest`. Detects the format; tensor-aware for GGUF and
/// safetensors, stored whole (and verified) for everything else.
pub fn import_any(src: &Path, dest: &Path) -> Result<AnyImport> {
    let mut f = File::open(src)?;
    let file_len = f.metadata()?.len();
    let mut head = vec![0u8; 64.min(file_len as usize)];
    f.read_exact(&mut head)?;
    let name = src.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let fmt = detect(&head, name);

    if fmt == Format::Gguf {
        let r = gguf::import_gguf(src, dest, 0)?;
        return Ok(AnyImport {
            format: fmt,
            mode: "tensor-aware",
            source_len: r.source_len,
            source_sha256: r.source_sha256,
            segments: r.segments,
            tensors: r.tensors,
            partition_root: r.partition_root,
        });
    }

    let cb = chunk_for(file_len);
    use std::io::Seek;
    // Tensor-aware layout (prefix, cuts) when the format has a safe splitter and it parses; else stored whole.
    let layout: Option<(&'static str, Vec<Cut>)> = match fmt {
        Format::Safetensors => {
            f.seek(std::io::SeekFrom::Start(0))?;
            parse_safetensors(&mut f, file_len).ok().map(|(ds, ts)| ("st", st_cuts(ds, ts)))
        }
        Format::Onnx => {
            f.seek(std::io::SeekFrom::Start(0))?;
            parse_onnx(&mut f, file_len).ok().filter(|c| !c.is_empty()).map(|c| ("onnx", c))
        }
        Format::TorchPickle => {
            f.seek(std::io::SeekFrom::Start(0))?;
            parse_zip(&mut f, file_len).ok().filter(|c| !c.is_empty()).map(|c| ("pt", c))
        }
        _ => None,
    };
    let mode = if layout.is_some() { "tensor-aware" } else { "stored-whole" };
    let seg_guess = layout.as_ref().map(|(_, t)| t.len() * 2 + 4).unwrap_or(2) as u64;
    let reserve = (65_536 + (file_len / cb + seg_guess) * 70 + seg_guess * 1024).min(MAX_MANIFEST_BYTES);
    let mut w = PartitionWriter::create(dest, cb, reserve)?;
    f.seek(std::io::SeekFrom::Start(0))?;
    let mut rd = BufReader::with_capacity(4 << 20, f);
    let mut hasher = Sha256::new();
    let mut tensors = 0usize;
    match &layout {
        Some((prefix, cuts)) => {
            let mut cursor = 0u64;
            for (i, c) in cuts.iter().enumerate() {
                if c.begin > cursor {
                    let gap = if cursor == 0 { format!("{prefix}/header") } else { format!("{prefix}/gap/{i}") };
                    let mut hr = HashingReader { inner: &mut rd, hasher: &mut hasher };
                    w.add_segment(&gap, SegmentKind::Meta, BTreeMap::new(), &mut hr, c.begin - cursor)?;
                }
                let len = c.end - c.begin;
                let seg = if name_ok(&c.name) { format!("tensor/{}", c.name) } else { format!("tensor-idx/{i}") };
                let attrs = BTreeMap::from([
                    ("dtype".to_string(), c.dtype.clone()),
                    ("dims".to_string(), c.dims.iter().map(u64::to_string).collect::<Vec<_>>().join("x")),
                    ("tensor_name".to_string(), c.name.chars().take(1024).filter(|ch| !ch.is_control()).collect()),
                ]);
                let mut hr = HashingReader { inner: &mut rd, hasher: &mut hasher };
                w.add_segment(&seg, SegmentKind::Extent, attrs, &mut hr, len)?;
                tensors += 1;
                cursor = c.end;
            }
            if file_len > cursor {
                let mut hr = HashingReader { inner: &mut rd, hasher: &mut hasher };
                w.add_segment(&format!("{prefix}/tail"), SegmentKind::Meta, BTreeMap::new(), &mut hr, file_len - cursor)?;
            }
        }
        None => {
            let mut hr = HashingReader { inner: &mut rd, hasher: &mut hasher };
            if file_len == 0 {
                return Err(invalid("empty file"));
            }
            w.add_segment("raw/file", SegmentKind::Extent, BTreeMap::new(), &mut hr, file_len)?;
        }
    }
    let sha = hex(&hasher.finalize());
    w.set_attr("source_format", fmt.name());
    w.set_attr("source_len", &file_len.to_string());
    w.set_attr("source_sha256", &sha);
    w.set_attr("import_mode", mode);
    let m = w.finish()?;
    Ok(AnyImport {
        format: fmt,
        mode,
        source_len: file_len,
        source_sha256: sha,
        segments: m.segments.len(),
        tensors,
        partition_root: m.root,
    })
}

/// Result of [`export_any`].
#[derive(Debug, Clone, Serialize)]
pub struct AnyExport {
    pub format: String,
    pub bytes: u64,
    pub sha256: String,
    pub matches_source: bool,
}

/// Rebuilds the original file of ANY partition made by [`import_any`] (or `gguf::import_gguf`) at a new path and
/// proves it byte-identical; a mismatch deletes the output.
pub fn export_any(part: &Path, dest: &Path) -> Result<AnyExport> {
    let mut r = PartitionReader::open(part)?;
    let m = r.manifest().clone();
    let fmt = m.attrs.get("source_format").cloned().ok_or_else(|| invalid("partition has no source_format"))?;
    let want_sha = m.attrs.get("source_sha256").cloned().ok_or_else(|| invalid("missing source_sha256"))?;
    let want_len: u64 = m
        .attrs
        .get("source_len")
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| invalid("missing source_len"))?;
    let total = m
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
    let result = (|| -> Result<AnyExport> {
        let file = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        let mut out = HashingWriter { inner: std::io::BufWriter::with_capacity(4 << 20, file), hasher: Sha256::new(), n: 0 };
        for s in &m.segments {
            r.copy_segment(&s.name, &mut out)?;
        }
        let HashingWriter { inner, hasher, n } = out;
        let file = inner.into_inner().map_err(|e| PartitionError::Io(e.into_error()))?;
        file.sync_all()?;
        let sha = hex(&hasher.finalize());
        if sha != want_sha || n != want_len {
            return Err(PartitionError::Integrity("exported bytes do not match the source SHA-256".into()));
        }
        Ok(AnyExport { format: fmt.clone(), bytes: n, sha256: sha, matches_source: true })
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

/// Reads one tensor of a tensor-aware partition (safetensors or ONNX) by name (verified chunks only).
pub fn read_tensor(part: &Path, tensor: &str, max_len: u64) -> Result<Vec<u8>> {
    read_safetensors_tensor(part, tensor, max_len)
}

/// Reads one tensor of a safetensors partition by name (verified chunks only).
pub fn read_safetensors_tensor(part: &Path, tensor: &str, max_len: u64) -> Result<Vec<u8>> {
    let mut r = PartitionReader::open(part)?;
    let seg = format!("tensor/{tensor}");
    let len = r.segment(&seg).ok_or_else(|| invalid("no such tensor"))?.length;
    r.read_range(&seg, 0, len, max_len)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(n: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("nxdb-formats-{n}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn make_safetensors(path: &Path) -> Vec<u8> {
        let a: Vec<u8> = (0..32u8).collect(); // 4 f32 x2 = tensor a: [2,4]? use 32 bytes
        let b: Vec<u8> = (100..116u8).collect(); // 16 bytes
        let header = serde_json::json!({
            "__metadata__": {"format": "pt"},
            "b.weight": {"dtype": "F32", "shape": [4], "data_offsets": [40, 56]},
            "a.weight": {"dtype": "F32", "shape": [2, 4], "data_offsets": [0, 32]},
        });
        let mut h = serde_json::to_vec(&header).unwrap();
        while h.len() % 8 != 0 {
            h.push(b' ');
        }
        let mut file = Vec::new();
        file.extend((h.len() as u64).to_le_bytes());
        file.extend(&h);
        file.extend(&a);
        file.extend([0xEEu8; 8]); // a gap between the tensors (not produced by the reference writer, but legal to hold)
        file.extend(&b);
        file.extend([0xFFu8; 5]); // trailing bytes
        std::fs::write(path, &file).unwrap();
        file
    }

    #[test]
    fn safetensors_is_split_per_tensor_and_comes_back_identical() {
        let d = tmp("st");
        let src = make_safetensors(&d.join("m.safetensors"));
        let r = import_any(&d.join("m.safetensors"), &d.join("m.nxdbp")).unwrap();
        assert_eq!((r.format, r.mode, r.tensors), (Format::Safetensors, "tensor-aware", 2));
        let a = read_safetensors_tensor(&d.join("m.nxdbp"), "a.weight", 1 << 20).unwrap();
        assert_eq!(a, (0..32u8).collect::<Vec<_>>());
        let out = export_any(&d.join("m.nxdbp"), &d.join("back.safetensors")).unwrap();
        assert!(out.matches_source);
        assert_eq!(std::fs::read(d.join("back.safetensors")).unwrap(), src);
        assert!(export_any(&d.join("m.nxdbp"), &d.join("back.safetensors")).is_err(), "never overwrites");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn other_formats_are_stored_whole_and_never_executed() {
        let d = tmp("raw");
        // A pickle stream that would run code if loaded: it is only ever copied.
        let mut evil = vec![0x80u8, 0x04, 0x95];
        evil.extend(b"cos\nsystem\n(S'touch /tmp/NXDB_PWNED'\ntR.");
        std::fs::write(d.join("w.bin"), &evil).unwrap();
        std::fs::write(d.join("m.onnx"), b"\x08\x07\x12\x04test-onnx-bytes").unwrap();
        std::fs::write(d.join("x.unknownfmt"), b"anything at all").unwrap();
        for (file, fmt) in [("w.bin", Format::TorchPickle), ("m.onnx", Format::Onnx), ("x.unknownfmt", Format::Unknown)] {
            let r = import_any(&d.join(file), &d.join(format!("{file}.nxdbp"))).unwrap();
            assert_eq!((r.format, r.mode), (fmt, "stored-whole"));
            let o = export_any(&d.join(format!("{file}.nxdbp")), &d.join(format!("back-{file}"))).unwrap();
            assert!(o.matches_source);
            assert_eq!(std::fs::read(d.join(file)).unwrap(), std::fs::read(d.join(format!("back-{file}"))).unwrap());
        }
        assert!(!Path::new("/tmp/NXDB_PWNED").exists());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn hostile_safetensors_header_is_stored_whole_not_refused_and_not_trusted() {
        let d = tmp("hostile");
        // Claims a tensor far outside the file.
        let h = br#"{"t":{"dtype":"F32","shape":[1],"data_offsets":[0,999999999]}}"#;
        let mut f = Vec::new();
        f.extend((h.len() as u64).to_le_bytes());
        f.extend(h);
        f.extend([1u8; 16]);
        std::fs::write(d.join("bad.safetensors"), &f).unwrap();
        let r = import_any(&d.join("bad.safetensors"), &d.join("bad.nxdbp")).unwrap();
        assert_eq!((r.format, r.mode, r.tensors), (Format::Safetensors, "stored-whole", 0));
        export_any(&d.join("bad.nxdbp"), &d.join("back")).unwrap();
        assert_eq!(std::fs::read(d.join("back")).unwrap(), f);
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Minimal protobuf writer for the ONNX test fixture.
    fn pb_varint(mut v: u64, o: &mut Vec<u8>) {
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                o.push(b);
                return;
            }
            o.push(b | 0x80);
        }
    }
    fn pb_ld(fno: u64, body: &[u8], o: &mut Vec<u8>) {
        pb_varint(fno << 3 | 2, o);
        pb_varint(body.len() as u64, o);
        o.extend(body);
    }
    fn onnx_tensor_bytes(name: &str, raw: &[u8]) -> Vec<u8> {
        let mut t = Vec::new();
        pb_varint(1 << 3, &mut t);
        pb_varint(raw.len() as u64 / 4, &mut t); // dims
        pb_varint(2 << 3, &mut t);
        pb_varint(1, &mut t); // FLOAT
        pb_ld(8, name.as_bytes(), &mut t);
        pb_ld(9, raw, &mut t);
        t
    }

    #[test]
    fn onnx_initialisers_are_split_and_the_file_comes_back_identical() {
        let d = tmp("onnx");
        let w1: Vec<u8> = (0..8192u32).map(|i| (i % 251) as u8).collect();
        let w2: Vec<u8> = (0..5000u32).map(|i| (i % 13) as u8 + 1).collect();
        let tiny = vec![7u8; 16]; // below the cut-out threshold: stays in a gap
        let mut graph = Vec::new();
        pb_ld(1, b"node-bytes-not-interpreted", &mut graph);
        pb_ld(5, &onnx_tensor_bytes("w1", &w1), &mut graph);
        pb_ld(5, &onnx_tensor_bytes("tiny", &tiny), &mut graph);
        pb_ld(5, &onnx_tensor_bytes("w2", &w2), &mut graph);
        pb_ld(2, b"graph-name", &mut graph);
        let mut model = Vec::new();
        pb_varint(1 << 3, &mut model);
        pb_varint(8, &mut model); // ir_version
        pb_ld(7, &graph, &mut model);
        pb_ld(4, b"producer-trailer", &mut model);
        std::fs::write(d.join("m.onnx"), &model).unwrap();
        let r = import_any(&d.join("m.onnx"), &d.join("m.nxdbp")).unwrap();
        assert_eq!((r.format, r.mode, r.tensors), (Format::Onnx, "tensor-aware", 2));
        assert_eq!(read_tensor(&d.join("m.nxdbp"), "w2", 1 << 20).unwrap(), w2);
        assert_eq!(read_tensor(&d.join("m.nxdbp"), "w1", 1 << 20).unwrap(), w1);
        export_any(&d.join("m.nxdbp"), &d.join("back.onnx")).unwrap();
        assert_eq!(std::fs::read(d.join("back.onnx")).unwrap(), model);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn hostile_onnx_framing_is_stored_whole() {
        let d = tmp("onnx-bad");
        // graph claims a length far beyond the file
        let mut f = vec![0x3a, 0xff, 0xff, 0xff, 0x7f];
        f.extend([0u8; 32]);
        std::fs::write(d.join("bad.onnx"), &f).unwrap();
        let r = import_any(&d.join("bad.onnx"), &d.join("bad.nxdbp")).unwrap();
        assert_eq!((r.format, r.mode, r.tensors), (Format::Onnx, "stored-whole", 0));
        export_any(&d.join("bad.nxdbp"), &d.join("back")).unwrap();
        assert_eq!(std::fs::read(d.join("back")).unwrap(), f);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn torch_zip_entries_are_split_without_unpickling_and_round_trip() {
        let d = tmp("zip");
        let t0: Vec<u8> = (0..6000u32).map(|i| (i % 7) as u8).collect();
        let t1: Vec<u8> = (0..4096u32).map(|i| (i % 11) as u8 + 3).collect();
        let pkl = b"\x80\x02cos\nsystem\n(S'touch /tmp/NXDB_PWNED2'\ntR.".to_vec();
        let mut f = Vec::new();
        let mut cd = Vec::new();
        let mut n = 0u16;
        for (name, data) in [("a/data.pkl", &pkl), ("a/data/0", &t0), ("a/data/1", &t1)] {
            let lho = f.len() as u32;
            f.extend([0x50, 0x4b, 3, 4, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]); // ver..crc(0)
            f.extend((data.len() as u32).to_le_bytes());
            f.extend((data.len() as u32).to_le_bytes());
            f.extend((name.len() as u16).to_le_bytes());
            f.extend(0u16.to_le_bytes());
            f.extend(name.as_bytes());
            f.extend(data.iter());
            cd.extend([0x50, 0x4b, 1, 2, 20, 0, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            cd.extend((data.len() as u32).to_le_bytes());
            cd.extend((data.len() as u32).to_le_bytes());
            cd.extend((name.len() as u16).to_le_bytes());
            cd.extend([0u8; 8]); // extra, comment, disk, int attr
            cd.extend([0u8; 4]); // ext attr
            cd.extend(lho.to_le_bytes());
            cd.extend(name.as_bytes());
            n += 1;
        }
        let cd_off = f.len() as u32;
        f.extend(&cd);
        f.extend([0x50, 0x4b, 5, 6, 0, 0, 0, 0]);
        f.extend(n.to_le_bytes());
        f.extend(n.to_le_bytes());
        f.extend((cd.len() as u32).to_le_bytes());
        f.extend(cd_off.to_le_bytes());
        f.extend(0u16.to_le_bytes());
        std::fs::write(d.join("m.pt"), &f).unwrap();
        let r = import_any(&d.join("m.pt"), &d.join("m.nxdbp")).unwrap();
        assert_eq!((r.format, r.mode, r.tensors), (Format::TorchPickle, "tensor-aware", 2));
        assert_eq!(read_tensor(&d.join("m.nxdbp"), "a:data:0", 1 << 20).unwrap(), t0);
        assert_eq!(read_tensor(&d.join("m.nxdbp"), "a:data:1", 1 << 20).unwrap(), t1);
        export_any(&d.join("m.nxdbp"), &d.join("back.pt")).unwrap();
        assert_eq!(std::fs::read(d.join("back.pt")).unwrap(), f);
        assert!(!Path::new("/tmp/NXDB_PWNED2").exists());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn detect_by_bytes() {
        assert_eq!(detect(b"GGUF\x03\0\0\0", "x"), Format::Gguf);
        assert_eq!(detect(b"PK\x03\x04rest", "model.pt"), Format::TorchPickle);
        assert_eq!(detect(b"\0\0\0\0TFL3\0\0\0\0\0\0\0\0", "m.bin"), Format::Tflite);
    }
}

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
//          Export and tensor reads also open the partitions of the image and adapter stores (safetensors.rs), which name
//          their segments differently; both writers stay as they are, so no root and no signature changes.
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
    /// Diffusers / Hugging Face / multi-file model directory stored as one partition.
    Folder,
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
            Format::Folder => "folder",
            Format::Unknown => "unknown",
        }
    }
}

/// Detects the format from the first bytes (`head`) and the file name.
pub fn detect(head: &[u8], file_name: &str) -> Format {
    let ext = file_name
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    if head.starts_with(b"GGUF") {
        return Format::Gguf;
    }
    if head.starts_with(b"DBRT\0\x01\0\0") {
        return Format::Dbrt;
    }
    if head.starts_with(b"NEXUS\0\x01\0") {
        return Format::NexusV1;
    }
    if head.starts_with(b"NXM\0\x02\0\0\0") {
        return Format::NxmV2;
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
        && n.chars().all(|c| c.is_ascii_alphanumeric() || "._/:+-".contains(c))
        && !n.starts_with('/')
        && n.split('/').all(|part| !part.is_empty() && part != "." && part != "..")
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
    let obj = v
        .as_object()
        .ok_or_else(|| invalid("safetensors header is not an object"))?;
    let data_start = 8 + n;
    let data_len = file_len - data_start;
    let mut out = Vec::new();
    for (k, t) in obj {
        if k == "__metadata__" {
            continue;
        }
        let dtype = t["dtype"].as_str().ok_or_else(|| invalid("tensor without dtype"))?;
        let offs = t["data_offsets"]
            .as_array()
            .filter(|a| a.len() == 2)
            .ok_or_else(|| invalid("tensor without data_offsets"))?;
        let (b, e) = (offs[0].as_u64(), offs[1].as_u64());
        let (Some(b), Some(e)) = (b, e) else {
            return Err(invalid("bad data_offsets"));
        };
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
        out.push(StTensor {
            name: k.clone(),
            dtype: dtype.to_string(),
            shape,
            begin: b,
            end: e,
        });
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
        .map(|t| Cut {
            name: t.name,
            dtype: t.dtype,
            dims: t.shape,
            begin: data_start + t.begin,
            end: data_start + t.end,
        })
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
        let to = self
            .pos
            .checked_add(n)
            .filter(|t| *t <= end)
            .ok_or_else(|| invalid("protobuf field overruns its parent"))?;
        self.r
            .seek_relative(i64::try_from(n).map_err(|_| invalid("skip too large"))?)?;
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
        if self.pos.checked_add(n).is_none_or(|t| t > end) {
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
    let mut p = Pb {
        r: BufReader::new(f),
        pos: 0,
    };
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
            out.push(Cut {
                name,
                dtype: format!("onnx{dtype}"),
                dims,
                begin,
                end: begin + n,
            });
        }
    }
    Ok(())
}

/// Smallest zip entry worth its own segment, and caps for the central directory.
const ZIP_MIN_ENTRY: u64 = 4096;
const ZIP_MAX_CD: u64 = 64 << 20;

fn le16(b: &[u8], o: usize) -> Result<u64> {
    b.get(o..o + 2)
        .map(|x| u64::from(u16::from_le_bytes([x[0], x[1]])))
        .ok_or_else(|| invalid("zip record is truncated"))
}
fn le32(b: &[u8], o: usize) -> Result<u64> {
    b.get(o..o + 4)
        .map(|x| u64::from(u32::from_le_bytes([x[0], x[1], x[2], x[3]])))
        .ok_or_else(|| invalid("zip record is truncated"))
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
    let (mut count, mut cd_size, mut cd_off) = (
        le16(&tail, eocd + 10)?,
        le32(&tail, eocd + 12)?,
        le32(&tail, eocd + 16)?,
    );
    if count == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_off == 0xFFFF_FFFF {
        // zip64: locator sits right before the end record and points at the zip64 end record.
        let loc = eocd.checked_sub(20).ok_or_else(|| invalid("no zip64 locator"))?;
        if tail[loc..loc + 4] != [0x50, 0x4b, 0x06, 0x07] {
            return Err(invalid("no zip64 locator"));
        }
        let rec_at = le64(&tail, loc + 8)?;
        if rec_at.checked_add(56).is_none_or(|e| e > file_len) {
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
    if cd_size > ZIP_MAX_CD || cd_off.checked_add(cd_size).is_none_or(|e| e > file_len) || count > 1_000_000 {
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
        let (mut csize, mut usize_, nlen, elen, clen, mut lho) = (
            le32(&cd, at + 20)?,
            le32(&cd, at + 24)?,
            le16(&cd, at + 28)? as usize,
            le16(&cd, at + 30)? as usize,
            le16(&cd, at + 32)? as usize,
            le32(&cd, at + 42)?,
        );
        let name_b = cd
            .get(at + 46..at + 46 + nlen)
            .ok_or_else(|| invalid("zip name is truncated"))?;
        let extra = cd
            .get(at + 46 + nlen..at + 46 + nlen + elen)
            .ok_or_else(|| invalid("zip extra is truncated"))?;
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
        if method != 0
            || flags & 1 != 0
            || csize != usize_
            || name.ends_with('/')
            || name.ends_with(".pkl")
            || csize < ZIP_MIN_ENTRY
        {
            continue;
        }
        f.seek(SeekFrom::Start(lho))?;
        let mut lh = [0u8; 30];
        f.read_exact(&mut lh)?;
        if lh[..4] != [0x50, 0x4b, 0x03, 0x04] {
            return Err(invalid("bad zip local header"));
        }
        let begin = lho + 30 + le16(&lh, 26)? + le16(&lh, 28)?;
        let end = begin
            .checked_add(csize)
            .filter(|e| *e <= file_len)
            .ok_or_else(|| invalid("zip entry outside the file"))?;
        let seg_name: String = name.chars().map(|c| if c == '/' { ':' } else { c }).collect();
        if !seen.insert(seg_name.clone()) {
            return Err(invalid("duplicate zip entry names"));
        }
        if out.len() >= 1_000_000 {
            return Err(invalid("too many zip entries"));
        }
        out.push(Cut {
            name: seg_name,
            dtype: "zip-entry".into(),
            dims: Vec::new(),
            begin,
            end,
        });
    }
    out.sort_by_key(|c| c.begin);
    if out.windows(2).any(|w| w[0].end > w[1].begin) {
        return Err(invalid("zip entries overlap"));
    }
    Ok(out)
}

const MAX_NATIVE_HEADER: u64 = 64 << 20;
const MAX_NATIVE_TENSORS: usize = 1_000_000;

/// Splits a `.dbrt` file (`DBRT\0\x01\0\0` + u64 header_len + JSON) per tensor.
/// Any framing doubt returns `Err` so the caller falls back to stored-whole.
fn parse_dbrt(f: &mut File, file_len: u64) -> Result<Vec<Cut>> {
    if file_len < 16 {
        return Err(invalid("dbrt too short"));
    }
    let mut head = [0u8; 16];
    f.read_exact(&mut head)?;
    if &head[..8] != b"DBRT\0\x01\0\0" {
        return Err(invalid("bad dbrt magic"));
    }
    let hlen = u64::from_le_bytes(head[8..16].try_into().unwrap());
    let data_floor = 16u64.checked_add(hlen).ok_or_else(|| invalid("dbrt header overflow"))?;
    if hlen > (16 << 20) || data_floor > file_len {
        return Err(invalid("dbrt header length out of range"));
    }
    let mut json = vec![0u8; hlen as usize];
    f.read_exact(&mut json)?;
    let v: serde_json::Value = serde_json::from_slice(&json).map_err(|_| invalid("dbrt header is not JSON"))?;
    let tensors = v
        .get("tensors")
        .and_then(|t| t.as_object())
        .ok_or_else(|| invalid("dbrt missing tensors"))?;
    if tensors.len() > MAX_NATIVE_TENSORS {
        return Err(invalid("too many dbrt tensors"));
    }
    let mut out = Vec::new();
    for (name, e) in tensors {
        let dtype = e
            .get("dtype")
            .and_then(|x| x.as_str())
            .ok_or_else(|| invalid("dbrt tensor missing dtype"))?;
        let offset = e
            .get("offset")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| invalid("dbrt tensor missing offset"))?;
        let nbytes = e
            .get("nbytes")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| invalid("dbrt tensor missing nbytes"))?;
        let dims: Vec<u64> = e
            .get("shape")
            .and_then(|s| s.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_u64()).collect())
            .unwrap_or_default();
        let end = offset
            .checked_add(nbytes)
            .ok_or_else(|| invalid("dbrt tensor overflow"))?;
        if offset < data_floor || end > file_len {
            return Err(invalid("dbrt tensor outside file"));
        }
        if nbytes > 0 {
            out.push(Cut {
                name: name.clone(),
                dtype: dtype.to_string(),
                dims,
                begin: offset,
                end,
            });
        }
    }
    out.sort_by_key(|c| c.begin);
    if out.windows(2).any(|w| w[0].end > w[1].begin) {
        return Err(invalid("dbrt tensors overlap"));
    }
    Ok(out)
}

/// Splits a `.nexus` v1 file (`NEXUS\0\x01\0` 64-byte header + JSON manifest + aligned payload) per tensor.
fn parse_nexus(f: &mut File, file_len: u64) -> Result<Vec<Cut>> {
    use std::io::{Seek, SeekFrom};
    if file_len < 64 {
        return Err(invalid("nexus too short"));
    }
    let mut hdr = [0u8; 64];
    f.read_exact(&mut hdr)?;
    if &hdr[..8] != b"NEXUS\0\x01\0" {
        return Err(invalid("bad nexus magic"));
    }
    let man_off = u64::from(u32::from_le_bytes(hdr[12..16].try_into().unwrap()));
    let man_len = u64::from(u32::from_le_bytes(hdr[16..20].try_into().unwrap()));
    let pay_off = u64::from(u32::from_le_bytes(hdr[20..24].try_into().unwrap()));
    let pay_len = u64::from_le_bytes(hdr[24..32].try_into().unwrap());
    let man_end = man_off
        .checked_add(man_len)
        .ok_or_else(|| invalid("nexus manifest overflow"))?;
    let pay_end = pay_off
        .checked_add(pay_len)
        .ok_or_else(|| invalid("nexus payload overflow"))?;
    if man_off < 64 || man_len > MAX_NATIVE_HEADER || man_end > pay_off || pay_end > file_len {
        return Err(invalid("nexus header offsets out of range"));
    }
    f.seek(SeekFrom::Start(man_off))?;
    let mut json = vec![0u8; man_len as usize];
    f.read_exact(&mut json)?;
    let v: serde_json::Value = serde_json::from_slice(&json).map_err(|_| invalid("nexus manifest is not JSON"))?;
    let tensors = v
        .get("tensors")
        .and_then(|t| t.as_array())
        .ok_or_else(|| invalid("nexus missing tensors"))?;
    if tensors.len() > MAX_NATIVE_TENSORS {
        return Err(invalid("too many nexus tensors"));
    }
    let mut out = Vec::with_capacity(tensors.len());
    for t in tensors {
        let name = t
            .get("name")
            .and_then(|x| x.as_str())
            .ok_or_else(|| invalid("nexus tensor missing name"))?;
        let byte_off = t
            .get("byte_offset")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| invalid("nexus missing byte_offset"))?;
        let byte_len = t
            .get("byte_len")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| invalid("nexus missing byte_len"))?;
        let dtype = t.get("dtype").and_then(|x| x.as_str()).unwrap_or("nexus");
        let dims: Vec<u64> = t
            .get("shape")
            .and_then(|s| s.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_u64()).collect())
            .unwrap_or_default();
        let begin = pay_off
            .checked_add(byte_off)
            .ok_or_else(|| invalid("nexus tensor offset overflow"))?;
        let end = begin
            .checked_add(byte_len)
            .ok_or_else(|| invalid("nexus tensor end overflow"))?;
        if end > pay_end {
            return Err(invalid("nexus tensor outside payload"));
        }
        if byte_len > 0 {
            out.push(Cut {
                name: name.to_string(),
                dtype: dtype.to_string(),
                dims,
                begin,
                end,
            });
        }
    }
    out.sort_by_key(|c| c.begin);
    if out.windows(2).any(|w| w[0].end > w[1].begin) {
        return Err(invalid("nexus tensors overlap"));
    }
    Ok(out)
}

/// Splits an `.nxm` v2 8-segment container (`NXM\0\x02\0\0\0` + 4096B superblock) along its 8 segments.
fn parse_nxm_v2(f: &mut File, file_len: u64) -> Result<Vec<Cut>> {
    const NAMES: [&str; 8] = [
        "seg0_superblock",
        "seg1_execution_dag",
        "seg2_tiled_weights",
        "seg3_ssm_state_templates",
        "seg4_spatial_engram_index",
        "seg5_verifier_grammar_contracts",
        "seg6_multimodal_codecs",
        "seg7_cow_episodic_adapter_ring",
    ];
    if file_len < 4096 {
        return Err(invalid("nxm v2 too short"));
    }
    let mut page0 = [0u8; 4096];
    f.read_exact(&mut page0)?;
    if &page0[..8] != b"NXM\0\x02\0\0\0" {
        return Err(invalid("bad nxm v2 magic"));
    }
    let mut out = Vec::new();
    for (i, name) in NAMES.iter().enumerate() {
        let base = 48 + i * 16;
        let off = u64::from_le_bytes(page0[base..base + 8].try_into().unwrap());
        let len = u64::from_le_bytes(page0[base + 8..base + 16].try_into().unwrap());
        if len == 0 {
            continue;
        }
        let end = off.checked_add(len).ok_or_else(|| invalid("nxm v2 segment overflow"))?;
        if off < 4096 || end > file_len {
            return Err(invalid("nxm v2 segment outside file"));
        }
        out.push(Cut {
            name: (*name).to_string(),
            dtype: "nxm-v2-seg".to_string(),
            dims: vec![len],
            begin: off,
            end,
        });
    }
    out.sort_by_key(|c| c.begin);
    if out.windows(2).any(|w| w[0].end > w[1].begin) {
        return Err(invalid("nxm v2 segments overlap"));
    }
    Ok(out)
}

const TFLITE_MIN_BUFFER: u64 = 4096;

fn read_u16_at(f: &mut File, file_len: u64, off: u64) -> Result<u16> {
    use std::io::{Seek, SeekFrom};
    if off.checked_add(2).is_none_or(|e| e > file_len) {
        return Err(invalid("tflite u16 out of range"));
    }
    f.seek(SeekFrom::Start(off))?;
    let mut b = [0u8; 2];
    f.read_exact(&mut b)?;
    Ok(u16::from_le_bytes(b))
}

fn read_u32_at(f: &mut File, file_len: u64, off: u64) -> Result<u32> {
    use std::io::{Seek, SeekFrom};
    if off.checked_add(4).is_none_or(|e| e > file_len) {
        return Err(invalid("tflite u32 out of range"));
    }
    f.seek(SeekFrom::Start(off))?;
    let mut b = [0u8; 4];
    f.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

fn read_i32_at(f: &mut File, file_len: u64, off: u64) -> Result<i32> {
    use std::io::{Seek, SeekFrom};
    if off.checked_add(4).is_none_or(|e| e > file_len) {
        return Err(invalid("tflite i32 out of range"));
    }
    f.seek(SeekFrom::Start(off))?;
    let mut b = [0u8; 4];
    f.read_exact(&mut b)?;
    Ok(i32::from_le_bytes(b))
}

fn fb_vtable(f: &mut File, file_len: u64, table_off: u64) -> Result<(u64, u16)> {
    let soff = read_i32_at(f, file_len, table_off)?;
    let vtable_off = i64::try_from(table_off)
        .ok()
        .and_then(|t| t.checked_sub(i64::from(soff)))
        .and_then(|v| u64::try_from(v).ok())
        .ok_or_else(|| invalid("tflite vtable offset out of range"))?;
    let vlen = read_u16_at(f, file_len, vtable_off)?;
    if vlen < 4 || vtable_off.checked_add(u64::from(vlen)).is_none_or(|e| e > file_len) {
        return Err(invalid("tflite vtable size out of range"));
    }
    Ok((vtable_off, vlen))
}

fn fb_field_u16(f: &mut File, file_len: u64, vtable_off: u64, vlen: u16, slot: u16) -> Result<u16> {
    let pos = 4u16.saturating_add(slot.saturating_mul(2));
    if pos + 2 > vlen {
        return Ok(0);
    }
    read_u16_at(f, file_len, vtable_off + u64::from(pos))
}

/// Splits a `.tflite` FlatBuffer (`TFL3` at bytes 4..8) along `Model.buffers[i].data` (>= 4 KiB).
/// Walks only FlatBuffer framing; nothing is executed. Any framing doubt falls back to stored-whole.
fn parse_tflite(f: &mut File, file_len: u64) -> Result<Vec<Cut>> {
    use std::io::{Seek, SeekFrom};
    if file_len < 16 {
        return Err(invalid("tflite too short"));
    }
    f.seek(SeekFrom::Start(0))?;
    let mut head = [0u8; 8];
    f.read_exact(&mut head)?;
    if &head[4..8] != b"TFL3" {
        return Err(invalid("bad tflite magic"));
    }
    let root_off = u64::from(u32::from_le_bytes(head[0..4].try_into().unwrap()));
    let (vt_off, vt_len) = fb_vtable(f, file_len, root_off)?;
    // tflite.Model field 4 = buffers ([Buffer])
    let bufs_foff = fb_field_u16(f, file_len, vt_off, vt_len, 4)?;
    if bufs_foff == 0 {
        return Ok(Vec::new());
    }
    let bufs_field_pos = root_off + u64::from(bufs_foff);
    let bufs_rel = u64::from(read_u32_at(f, file_len, bufs_field_pos)?);
    let bufs_vec = bufs_field_pos
        .checked_add(bufs_rel)
        .ok_or_else(|| invalid("tflite buffers vec overflow"))?;
    let count = u64::from(read_u32_at(f, file_len, bufs_vec)?);
    if count > 1_000_000 {
        return Err(invalid("too many tflite buffers"));
    }
    let vec_data = bufs_vec + 4;
    if vec_data.checked_add(count * 4).is_none_or(|e| e > file_len) {
        return Err(invalid("tflite buffers vector truncated"));
    }
    let mut out = Vec::new();
    for i in 0..count {
        let elem_pos = vec_data + i * 4;
        let rel = u64::from(read_u32_at(f, file_len, elem_pos)?);
        let buf_table = elem_pos
            .checked_add(rel)
            .ok_or_else(|| invalid("tflite buffer table overflow"))?;
        let (bvt_off, bvt_len) = fb_vtable(f, file_len, buf_table)?;
        // tflite.Buffer field 0 = data ([uint8])
        let data_foff = fb_field_u16(f, file_len, bvt_off, bvt_len, 0)?;
        if data_foff == 0 {
            continue;
        }
        let data_field_pos = buf_table + u64::from(data_foff);
        let data_rel = u64::from(read_u32_at(f, file_len, data_field_pos)?);
        let data_vec = data_field_pos
            .checked_add(data_rel)
            .ok_or_else(|| invalid("tflite data vec overflow"))?;
        let byte_len = u64::from(read_u32_at(f, file_len, data_vec)?);
        let begin = data_vec + 4;
        let end = begin
            .checked_add(byte_len)
            .filter(|e| *e <= file_len)
            .ok_or_else(|| invalid("tflite data truncated"))?;
        if byte_len >= TFLITE_MIN_BUFFER {
            out.push(Cut {
                name: format!("buf_{i}"),
                dtype: "tflite-u8".to_string(),
                dims: vec![byte_len],
                begin,
                end,
            });
        }
    }
    out.sort_by_key(|c| c.begin);
    if out.windows(2).any(|w| w[0].end > w[1].begin) {
        return Err(invalid("tflite buffers overlap"));
    }
    Ok(out)
}

const MAX_FOLDER_FILES: usize = 10_000;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct FolderFileEntry {
    rel: String,
    format: String,
    mode: String,
    len: u64,
    sha256: String,
    segments: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct FolderManifest {
    files: Vec<FolderFileEntry>,
}

fn valid_rel_path(rel: &str) -> bool {
    !rel.is_empty()
        && !rel.starts_with('/')
        && !rel.contains('\\')
        && !rel.chars().any(char::is_control)
        && rel.split('/').all(|c| !c.is_empty() && c != "." && c != "..")
}

// `root` is passed down unchanged so every level sees the same top folder (kept for path checks).
#[allow(clippy::only_used_in_recursion)]
fn walk_dir_sorted(root: &Path, cur: &Path, prefix: &str, out: &mut Vec<(String, std::path::PathBuf)>) -> Result<()> {
    let mut entries: Vec<_> = std::fs::read_dir(cur)?.collect::<std::result::Result<Vec<_>, _>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        if out.len() >= MAX_FOLDER_FILES {
            return Err(invalid("folder has too many files"));
        }
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(invalid("refusing to follow symlinks inside model folder"));
        }
        let fname = entry.file_name();
        let name_str = fname.to_str().ok_or_else(|| invalid("non-UTF-8 file name in folder"))?;
        let rel = if prefix.is_empty() {
            name_str.to_string()
        } else {
            format!("{prefix}/{name_str}")
        };
        if !valid_rel_path(&rel) {
            return Err(invalid("unsafe relative path in model folder"));
        }
        if meta.is_dir() {
            walk_dir_sorted(root, &path, &rel, out)?;
        } else if meta.is_file() {
            out.push((rel, path));
        }
    }
    Ok(())
}

/// Imports a diffusers / Hugging Face / multi-file model directory into one NXDB partition.
/// Every regular file is included; safetensors, ONNX and PyTorch zip members are split per tensor,
/// while configs/tokenizers/other weights are stored as verified whole-file segments. Symlinks are refused.
pub fn import_dir(src: &Path, dest: &Path) -> Result<AnyImport> {
    let mut files = Vec::new();
    walk_dir_sorted(src, src, "", &mut files)?;
    if files.is_empty() {
        return Err(invalid("model folder is empty"));
    }

    let mut total_bytes = 0u64;
    let mut total_cuts = 0usize;
    struct PreparedFile {
        rel: String,
        path: std::path::PathBuf,
        fmt: Format,
        len: u64,
        layout: Option<(&'static str, Vec<Cut>)>,
    }
    let mut prepared = Vec::with_capacity(files.len());
    for (rel, path) in files {
        let mut f = File::open(&path)?;
        let len = f.metadata()?.len();
        total_bytes = total_bytes
            .checked_add(len)
            .ok_or_else(|| invalid("folder size overflow"))?;
        let mut head = vec![0u8; 64.min(len as usize)];
        f.read_exact(&mut head)?;
        let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let fmt = detect(&head, fname);
        use std::io::Seek;
        let layout: Option<(&'static str, Vec<Cut>)> = if len > 0 {
            match fmt {
                Format::Safetensors => {
                    f.seek(std::io::SeekFrom::Start(0))?;
                    parse_safetensors(&mut f, len)
                        .ok()
                        .map(|(ds, ts)| ("st", st_cuts(ds, ts)))
                }
                Format::Onnx => {
                    f.seek(std::io::SeekFrom::Start(0))?;
                    parse_onnx(&mut f, len)
                        .ok()
                        .filter(|c| !c.is_empty())
                        .map(|c| ("onnx", c))
                }
                Format::TorchPickle => {
                    f.seek(std::io::SeekFrom::Start(0))?;
                    parse_zip(&mut f, len).ok().filter(|c| !c.is_empty()).map(|c| ("pt", c))
                }
                Format::Dbrt => {
                    f.seek(std::io::SeekFrom::Start(0))?;
                    parse_dbrt(&mut f, len)
                        .ok()
                        .filter(|c| !c.is_empty())
                        .map(|c| ("dbrt", c))
                }
                Format::NexusV1 => {
                    f.seek(std::io::SeekFrom::Start(0))?;
                    parse_nexus(&mut f, len)
                        .ok()
                        .filter(|c| !c.is_empty())
                        .map(|c| ("nexus", c))
                }
                Format::NxmV2 => {
                    f.seek(std::io::SeekFrom::Start(0))?;
                    parse_nxm_v2(&mut f, len)
                        .ok()
                        .filter(|c| !c.is_empty())
                        .map(|c| ("nxm", c))
                }
                Format::Tflite => {
                    f.seek(std::io::SeekFrom::Start(0))?;
                    parse_tflite(&mut f, len)
                        .ok()
                        .filter(|c| !c.is_empty())
                        .map(|c| ("tflite", c))
                }
                _ => None,
            }
        } else {
            None
        };
        if let Some((_, ref cuts)) = layout {
            total_cuts += cuts.len();
        }
        prepared.push(PreparedFile {
            rel,
            path,
            fmt,
            len,
            layout,
        });
    }

    let cb = chunk_for(total_bytes.max(1));
    let seg_guess = (prepared.len() * 2 + total_cuts * 2 + 4) as u64;
    let reserve = (65_536 + (total_bytes / cb + seg_guess) * 70 + seg_guess * 1024).min(MAX_MANIFEST_BYTES);
    let mut w = PartitionWriter::create(dest, cb, reserve)?;

    let mut manifest_entries = Vec::with_capacity(prepared.len());
    let mut folder_hasher = Sha256::new();
    let mut tensors = 0usize;
    let mut any_tensor_aware = false;

    for (fi, pf) in prepared.into_iter().enumerate() {
        let mut segs = Vec::new();
        let mut file_hasher = Sha256::new();
        let mut file_mode = "stored-whole";
        if pf.len > 0 {
            let f = File::open(&pf.path)?;
            let mut rd = BufReader::with_capacity(4 << 20, f);
            match &pf.layout {
                Some((prefix, cuts)) => {
                    file_mode = "tensor-aware";
                    any_tensor_aware = true;
                    let mut cursor = 0u64;
                    for (ci, c) in cuts.iter().enumerate() {
                        if c.begin > cursor {
                            let gap = if cursor == 0 {
                                format!("f/{fi}/{prefix}/header")
                            } else {
                                format!("f/{fi}/{prefix}/gap/{ci}")
                            };
                            let mut hr = HashingReader {
                                inner: &mut rd,
                                hasher: &mut file_hasher,
                            };
                            w.add_segment(&gap, SegmentKind::Meta, BTreeMap::new(), &mut hr, c.begin - cursor)?;
                            segs.push(gap);
                        }
                        let seg_len = c.end - c.begin;
                        let candidate = format!("f/{fi}/tensor/{}", c.name);
                        let seg = if name_ok(&c.name) && candidate.len() <= 250 {
                            candidate
                        } else {
                            format!("f/{fi}/tensor-idx/{ci}")
                        };
                        let attrs = BTreeMap::from([
                            ("dtype".to_string(), c.dtype.clone()),
                            (
                                "dims".to_string(),
                                c.dims.iter().map(u64::to_string).collect::<Vec<_>>().join("x"),
                            ),
                            (
                                "tensor_name".to_string(),
                                c.name.chars().take(1024).filter(|ch| !ch.is_control()).collect(),
                            ),
                            (
                                "file_rel".to_string(),
                                pf.rel.chars().take(1024).filter(|ch| !ch.is_control()).collect(),
                            ),
                        ]);
                        let mut hr = HashingReader {
                            inner: &mut rd,
                            hasher: &mut file_hasher,
                        };
                        w.add_segment(&seg, SegmentKind::Extent, attrs, &mut hr, seg_len)?;
                        segs.push(seg);
                        tensors += 1;
                        cursor = c.end;
                    }
                    if pf.len > cursor {
                        let tail = format!("f/{fi}/{prefix}/tail");
                        let mut hr = HashingReader {
                            inner: &mut rd,
                            hasher: &mut file_hasher,
                        };
                        w.add_segment(&tail, SegmentKind::Meta, BTreeMap::new(), &mut hr, pf.len - cursor)?;
                        segs.push(tail);
                    }
                }
                None => {
                    let raw = format!("f/{fi}/raw");
                    let attrs = BTreeMap::from([
                        (
                            "file_rel".to_string(),
                            pf.rel.chars().take(1024).filter(|ch| !ch.is_control()).collect(),
                        ),
                        ("source_format".to_string(), pf.fmt.name().to_string()),
                    ]);
                    let mut hr = HashingReader {
                        inner: &mut rd,
                        hasher: &mut file_hasher,
                    };
                    w.add_segment(&raw, SegmentKind::Extent, attrs, &mut hr, pf.len)?;
                    segs.push(raw);
                }
            }
        }
        let file_sha = hex(&file_hasher.finalize());
        folder_hasher.update(pf.rel.as_bytes());
        folder_hasher.update(b"\0");
        folder_hasher.update(pf.len.to_le_bytes());
        folder_hasher.update(file_sha.as_bytes());
        manifest_entries.push(FolderFileEntry {
            rel: pf.rel,
            format: pf.fmt.name().to_string(),
            mode: file_mode.to_string(),
            len: pf.len,
            sha256: file_sha,
            segments: segs,
        });
    }

    let fm_bytes = serde_json::to_vec(&FolderManifest {
        files: manifest_entries,
    })
    .map_err(|e| invalid(format!("folder manifest encode: {e}")))?;
    let fm_len = fm_bytes.len() as u64;
    let mut fm_cur = std::io::Cursor::new(fm_bytes);
    w.add_segment(
        "folder/manifest",
        SegmentKind::Meta,
        BTreeMap::new(),
        &mut fm_cur,
        fm_len,
    )?;

    let folder_sha = hex(&folder_hasher.finalize());
    let mode = if any_tensor_aware {
        "tensor-aware"
    } else {
        "stored-whole"
    };
    w.set_attr("source_format", Format::Folder.name());
    w.set_attr("source_len", &total_bytes.to_string());
    w.set_attr("source_sha256", &folder_sha);
    w.set_attr("import_mode", mode);
    let m = w.finish()?;
    Ok(AnyImport {
        format: Format::Folder,
        mode,
        source_len: total_bytes,
        source_sha256: folder_sha,
        segments: m.segments.len(),
        tensors,
        partition_root: m.root,
    })
}

/// Rebuilds a folder partition into a new directory at `dest` and verifies every file's SHA-256 and length.
pub fn export_dir(part: &Path, dest: &Path) -> Result<AnyExport> {
    if dest.exists() {
        return Err(invalid("destination exists; refusing to overwrite"));
    }
    let mut r = PartitionReader::open(part)?;
    let m = r.manifest().clone();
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
    let fm_seg_len = r
        .segment("folder/manifest")
        .ok_or_else(|| invalid("missing folder/manifest"))?
        .length;
    let fm_raw = r.read_range("folder/manifest", 0, fm_seg_len, MAX_MANIFEST_BYTES)?;
    let fm: FolderManifest = serde_json::from_slice(&fm_raw).map_err(|_| invalid("invalid folder/manifest JSON"))?;

    let tmp_dir = temp_path_for(dest)?;
    std::fs::create_dir_all(&tmp_dir)?;
    let result = (|| -> Result<AnyExport> {
        let mut total_bytes = 0u64;
        let mut folder_hasher = Sha256::new();
        for entry in &fm.files {
            if !valid_rel_path(&entry.rel) {
                return Err(invalid("unsafe relative path in folder/manifest"));
            }
            let out_path = tmp_dir.join(&entry.rel);
            if let Some(parent) = out_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let file = OpenOptions::new().write(true).create_new(true).open(&out_path)?;
            let mut hw = HashingWriter {
                inner: std::io::BufWriter::with_capacity(4 << 20, crate::wear::Counted(file)),
                hasher: Sha256::new(),
                n: 0,
            };
            for seg in &entry.segments {
                r.copy_segment(seg, &mut hw)?;
            }
            let HashingWriter { inner, hasher, n } = hw;
            let file = inner.into_inner().map_err(|e| PartitionError::Io(e.into_error()))?;
            file.0.sync_all()?;
            let sha = hex(&hasher.finalize());
            if sha != entry.sha256 || n != entry.len {
                return Err(PartitionError::Integrity(format!(
                    "exported file {} does not match recorded SHA-256",
                    entry.rel
                )));
            }
            total_bytes = total_bytes
                .checked_add(n)
                .ok_or_else(|| invalid("folder length overflow"))?;
            folder_hasher.update(entry.rel.as_bytes());
            folder_hasher.update(b"\0");
            folder_hasher.update(n.to_le_bytes());
            folder_hasher.update(sha.as_bytes());
        }
        let folder_sha = hex(&folder_hasher.finalize());
        if folder_sha != want_sha || total_bytes != want_len {
            return Err(PartitionError::Integrity(
                "exported folder does not match recorded SHA-256".into(),
            ));
        }
        Ok(AnyExport {
            format: Format::Folder.name().to_string(),
            bytes: total_bytes,
            sha256: folder_sha,
            matches_source: true,
        })
    })();

    match result {
        Ok(rep) => {
            if dest.exists() {
                let _ = std::fs::remove_dir_all(&tmp_dir);
                return Err(invalid("destination exists; refusing to overwrite"));
            }
            std::fs::rename(&tmp_dir, dest)?;
            Ok(rep)
        }
        Err(e) => {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            Err(e)
        }
    }
}

/// Imports any model file or directory into a new partition at `dest`. Detects the format; tensor-aware for GGUF and
/// safetensors, stored whole (and verified) for everything else.
pub fn import_any(src: &Path, dest: &Path) -> Result<AnyImport> {
    let meta = std::fs::symlink_metadata(src)?;
    if meta.file_type().is_symlink() {
        return Err(invalid("refusing to follow a symlink at the source root"));
    }
    if meta.is_dir() {
        return import_dir(src, dest);
    }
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
            parse_safetensors(&mut f, file_len)
                .ok()
                .map(|(ds, ts)| ("st", st_cuts(ds, ts)))
        }
        Format::Onnx => {
            f.seek(std::io::SeekFrom::Start(0))?;
            parse_onnx(&mut f, file_len)
                .ok()
                .filter(|c| !c.is_empty())
                .map(|c| ("onnx", c))
        }
        Format::TorchPickle => {
            f.seek(std::io::SeekFrom::Start(0))?;
            parse_zip(&mut f, file_len)
                .ok()
                .filter(|c| !c.is_empty())
                .map(|c| ("pt", c))
        }
        Format::Dbrt => {
            f.seek(std::io::SeekFrom::Start(0))?;
            parse_dbrt(&mut f, file_len)
                .ok()
                .filter(|c| !c.is_empty())
                .map(|c| ("dbrt", c))
        }
        Format::NexusV1 => {
            f.seek(std::io::SeekFrom::Start(0))?;
            parse_nexus(&mut f, file_len)
                .ok()
                .filter(|c| !c.is_empty())
                .map(|c| ("nexus", c))
        }
        Format::NxmV2 => {
            f.seek(std::io::SeekFrom::Start(0))?;
            parse_nxm_v2(&mut f, file_len)
                .ok()
                .filter(|c| !c.is_empty())
                .map(|c| ("nxm", c))
        }
        Format::Tflite => {
            f.seek(std::io::SeekFrom::Start(0))?;
            parse_tflite(&mut f, file_len)
                .ok()
                .filter(|c| !c.is_empty())
                .map(|c| ("tflite", c))
        }
        _ => None,
    };
    let mode = if layout.is_some() {
        "tensor-aware"
    } else {
        "stored-whole"
    };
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
                    let gap = if cursor == 0 {
                        format!("{prefix}/header")
                    } else {
                        format!("{prefix}/gap/{i}")
                    };
                    let mut hr = HashingReader {
                        inner: &mut rd,
                        hasher: &mut hasher,
                    };
                    w.add_segment(&gap, SegmentKind::Meta, BTreeMap::new(), &mut hr, c.begin - cursor)?;
                }
                let len = c.end - c.begin;
                let seg = if name_ok(&c.name) {
                    format!("tensor/{}", c.name)
                } else {
                    format!("tensor-idx/{i}")
                };
                let attrs = BTreeMap::from([
                    ("dtype".to_string(), c.dtype.clone()),
                    (
                        "dims".to_string(),
                        c.dims.iter().map(u64::to_string).collect::<Vec<_>>().join("x"),
                    ),
                    (
                        "tensor_name".to_string(),
                        c.name.chars().take(1024).filter(|ch| !ch.is_control()).collect(),
                    ),
                ]);
                let mut hr = HashingReader {
                    inner: &mut rd,
                    hasher: &mut hasher,
                };
                w.add_segment(&seg, SegmentKind::Extent, attrs, &mut hr, len)?;
                tensors += 1;
                cursor = c.end;
            }
            if file_len > cursor {
                let mut hr = HashingReader {
                    inner: &mut rd,
                    hasher: &mut hasher,
                };
                w.add_segment(
                    &format!("{prefix}/tail"),
                    SegmentKind::Meta,
                    BTreeMap::new(),
                    &mut hr,
                    file_len - cursor,
                )?;
            }
        }
        None => {
            let mut hr = HashingReader {
                inner: &mut rd,
                hasher: &mut hasher,
            };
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

/// Opens a partition that the image and adapter stores made (`safetensors::import`); `None` when `r` is not one.
///
/// # Security
/// `StPartition::open` checks the stored header under its own caps before anything is used (CWE-20, CWE-400).
fn image_store_part(r: &PartitionReader, part: &Path) -> Result<Option<crate::safetensors::StPartition>> {
    use crate::safetensors::{Limits, StPartition, ST_FORMAT};
    if r.manifest().attrs.get("st_format").map(String::as_str) != Some(ST_FORMAT) {
        return Ok(None);
    }
    StPartition::open(part, &Limits::default())
        .map(Some)
        .map_err(|e| invalid(&e))
}

/// Rebuilds the original file of ANY partition made by [`import_any`], `gguf::import_gguf` or `safetensors::import` at a
/// new path and proves it byte-identical; a mismatch deletes the output.
pub fn export_any(part: &Path, dest: &Path) -> Result<AnyExport> {
    let mut r = PartitionReader::open(part)?;
    if let Some(mut p) = image_store_part(&r, part)? {
        let e = p.export(dest).map_err(|e| invalid(&e))?;
        return Ok(AnyExport {
            format: Format::Safetensors.name().into(),
            bytes: e.bytes,
            sha256: e.sha256,
            matches_source: e.matches_source,
        });
    }
    let m = r.manifest().clone();
    let fmt = m
        .attrs
        .get("source_format")
        .cloned()
        .ok_or_else(|| invalid("partition has no source_format"))?;
    if fmt == "folder" {
        drop(r);
        return export_dir(part, dest);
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
        let file = crate::wear::Counted(file);
        let mut out = HashingWriter {
            inner: std::io::BufWriter::with_capacity(4 << 20, file),
            hasher: Sha256::new(),
            n: 0,
        };
        for s in &m.segments {
            r.copy_segment(&s.name, &mut out)?;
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
        Ok(AnyExport {
            format: fmt.clone(),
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

/// Reads one tensor of a tensor-aware partition (single file or folder) by name (verified chunks only).
/// For folder partitions, pass either `f/<idx>/tensor/<name>` (exact segment) or `<name>`. A partition of the image
/// stores is read too.
pub fn read_tensor(part: &Path, tensor: &str, max_len: u64) -> Result<Vec<u8>> {
    let mut r = PartitionReader::open(part)?;
    if let Some(mut p) = image_store_part(&r, part)? {
        return p.read_tensor(tensor, max_len).map_err(|e| invalid(&e));
    }
    let direct = format!("tensor/{tensor}");
    if let Some(s) = r.segment(&direct) {
        let len = s.length;
        return r.read_range(&direct, 0, len, max_len);
    }
    if r.segment(tensor).is_some() {
        let len = r.segment(tensor).unwrap().length;
        return r.read_range(tensor, 0, len, max_len);
    }
    // Search folder member tensor segments (`f/<idx>/tensor/<name>`).
    let suffix = format!("/tensor/{tensor}");
    if let Some(seg_name) = r
        .manifest()
        .segments
        .iter()
        .find(|s| s.name.starts_with("f/") && s.name.ends_with(&suffix))
        .map(|s| s.name.clone())
    {
        let len = r.segment(&seg_name).unwrap().length;
        return r.read_range(&seg_name, 0, len, max_len);
    }
    // A name that cannot be a segment name (a space, `:`) is stored under a number and kept in `tensor_name`.
    if let Some((seg_name, len)) = r
        .manifest()
        .segments
        .iter()
        .find(|s| s.name.contains("tensor-idx/") && s.attrs.get("tensor_name").map(String::as_str) == Some(tensor))
        .map(|s| (s.name.clone(), s.length))
    {
        return r.read_range(&seg_name, 0, len, max_len);
    }
    Err(invalid("no such tensor"))
}

/// Reads one tensor of a safetensors partition by name (verified chunks only).
pub fn read_safetensors_tensor(part: &Path, tensor: &str, max_len: u64) -> Result<Vec<u8>> {
    let mut r = PartitionReader::open(part)?;
    let seg = format!("tensor/{tensor}");
    let len = r.segment(&seg).ok_or_else(|| invalid("no such tensor"))?.length;
    r.read_range(&seg, 0, len, max_len)
}

/// Largest partition that a `.nxm` container takes as a component: writer and reader hold it in memory (CWE-400).
pub const MAX_NXM_COMPONENT: u64 = 512 << 20;

/// NXDB-44: Declares an NXDB partition as an explicit component inside a `.nxm` v2.1 composite
/// container (`nxm_declared_component = "nxdb"`), preserving its exact bytes and Merkle root.
///
/// # Security
/// Never hides a second format (CWE-345): records `nxdb_merkle_root` and `component_name` in the
/// `.nxm` partition manifest and verifies the source partition before wrapping. A partition larger than
/// [`MAX_NXM_COMPONENT`], which [`extract_nxdb_from_nxm`] would refuse, is refused before it is read (CWE-400).
pub fn declare_nxdb_in_nxm(
    nxdb_part: &Path,
    out_nxm: &Path,
    component_name: &str,
) -> std::result::Result<String, String> {
    if component_name.is_empty() || component_name.len() > 128 || component_name.contains("..") {
        return Err("invalid component name".into());
    }
    if std::fs::metadata(nxdb_part).is_ok_and(|m| m.len() > MAX_NXM_COMPONENT) {
        return Err(format!("the partition is larger than {} MiB", MAX_NXM_COMPONENT >> 20));
    }
    let mut r = PartitionReader::open(nxdb_part).map_err(|e| e.to_string())?;
    r.verify_all().map_err(|e| e.to_string())?;
    let orig_root = r.manifest().root.clone();
    let raw = std::fs::read(nxdb_part).map_err(|e| format!("read nxdb partition: {e}"))?;

    let room = crate::partition::manifest_room(4096, raw.len() as u64, 65_536);
    let mut w = PartitionWriter::create(out_nxm, 65_536, room).map_err(|e| e.to_string())?;
    let mut attrs = BTreeMap::new();
    attrs.insert("nxm_declared_component".into(), "nxdb".into());
    attrs.insert("component_name".into(), component_name.into());
    attrs.insert("nxdb_merkle_root".into(), orig_root.clone());
    w.add_segment(
        "nxm/nxdb_component",
        SegmentKind::Extent,
        attrs,
        &mut &raw[..],
        raw.len() as u64,
    )
    .map_err(|e| e.to_string())?;
    w.finish().map_err(|e| e.to_string())?;
    Ok(orig_root)
}

/// NXDB-44: Extracts a declared NXDB component from a `.nxm` composite container and verifies
/// that its Merkle root matches the declared `nxdb_merkle_root`.
pub fn extract_nxdb_from_nxm(nxm_path: &Path, out_nxdb_part: &Path) -> std::result::Result<String, String> {
    let mut r = PartitionReader::open(nxm_path).map_err(|e| e.to_string())?;
    r.verify_all().map_err(|e| e.to_string())?;
    let seg = r
        .manifest()
        .segments
        .iter()
        .find(|s| s.name == "nxm/nxdb_component")
        .ok_or_else(|| "missing nxm/nxdb_component segment".to_string())?
        .clone();
    let declared_root = seg
        .attrs
        .get("nxdb_merkle_root")
        .cloned()
        .ok_or_else(|| "missing nxdb_merkle_root attr".to_string())?;
    let bytes = r
        .read_range("nxm/nxdb_component", 0, seg.length, MAX_NXM_COMPONENT)
        .map_err(|e| e.to_string())?;
    std::fs::write(out_nxdb_part, &bytes).map_err(|e| format!("write extracted nxdbp: {e}"))?;
    let mut vr = PartitionReader::open(out_nxdb_part).map_err(|e| e.to_string())?;
    vr.verify_all().map_err(|e| e.to_string())?;
    if vr.manifest().root != declared_root {
        let _ = std::fs::remove_file(out_nxdb_part);
        return Err("extracted NXDB Merkle root mismatch".into());
    }
    Ok(declared_root)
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
        while !h.len().is_multiple_of(8) {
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
        assert!(
            export_any(&d.join("m.nxdbp"), &d.join("back.safetensors")).is_err(),
            "never overwrites"
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// C14 of 2026-12-22: the image and adapter stores name their segments differently, so `nxdb convert` could not give
    /// back a file that they hold.
    #[test]
    fn partitions_of_the_image_stores_are_exported_and_read_too() {
        use crate::safetensors::{build_bytes, import, Dtype, Limits, StPartition};
        let d = tmp("st-image");
        let src = build_bytes(
            &[
                ("a.weight", Dtype::F32, &[2], (0..8u8).collect()),
                ("has space", Dtype::U8, &[3], vec![7, 8, 9]),
            ],
            &[("made", "here")],
        );
        std::fs::write(d.join("m.safetensors"), &src).unwrap();
        import(&d.join("m.safetensors"), &d.join("image.nxdbp"), &Limits::default()).unwrap();
        import_any(&d.join("m.safetensors"), &d.join("convert.nxdbp")).unwrap();
        for part in ["image", "convert"] {
            let p = d.join(format!("{part}.nxdbp"));
            let back = d.join(format!("{part}.back"));
            let out = export_any(&p, &back).unwrap();
            assert_eq!(
                (out.format.as_str(), out.matches_source),
                ("safetensors", true),
                "{part}"
            );
            assert_eq!(std::fs::read(&back).unwrap(), src, "{part}");
            assert!(export_any(&p, &back).is_err(), "{part}: never overwrites");
            // A name that is no legal segment name is found by its name in both layouts.
            assert_eq!(
                read_tensor(&p, "a.weight", 1 << 20).unwrap(),
                (0..8u8).collect::<Vec<_>>()
            );
            assert_eq!(read_tensor(&p, "has space", 1 << 20).unwrap(), [7, 8, 9], "{part}");
            assert!(read_tensor(&p, "has spac", 1 << 20).is_err() && read_tensor(&p, "a.weight", 4).is_err());
        }
        // The other way round the answer names the way out.
        let e = StPartition::open(&d.join("convert.nxdbp"), &Limits::default())
            .err()
            .unwrap();
        assert!(e.contains("nxdb convert export"), "{e}");
        // SECURITY: a changed byte of a tensor is refused and leaves no file (NIST SI-7).
        let mut bytes = std::fs::read(d.join("image.nxdbp")).unwrap();
        let at = bytes.windows(8).position(|w| w == [0, 1, 2, 3, 4, 5, 6, 7]).unwrap();
        bytes[at] ^= 1;
        std::fs::write(d.join("bad.nxdbp"), bytes).unwrap();
        assert!(export_any(&d.join("bad.nxdbp"), &d.join("bad.back")).is_err());
        assert!(!d.join("bad.back").exists());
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
        for (file, fmt) in [
            ("w.bin", Format::TorchPickle),
            ("m.onnx", Format::Onnx),
            ("x.unknownfmt", Format::Unknown),
        ] {
            let r = import_any(&d.join(file), &d.join(format!("{file}.nxdbp"))).unwrap();
            assert_eq!((r.format, r.mode), (fmt, "stored-whole"));
            let o = export_any(&d.join(format!("{file}.nxdbp")), &d.join(format!("back-{file}"))).unwrap();
            assert!(o.matches_source);
            assert_eq!(
                std::fs::read(d.join(file)).unwrap(),
                std::fs::read(d.join(format!("back-{file}"))).unwrap()
            );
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
    fn diffusers_folder_splits_safetensors_and_round_trips_byte_identical() {
        let d = tmp("diffusers");
        let src_dir = d.join("sd-model");
        std::fs::create_dir_all(src_dir.join("unet")).unwrap();
        std::fs::write(
            src_dir.join("model_index.json"),
            br#"{"_class_name":"StableDiffusionPipeline"}"#,
        )
        .unwrap();
        std::fs::write(src_dir.join("empty.txt"), b"").unwrap();
        let unet_bytes = make_safetensors(&src_dir.join("unet/diffusion_pytorch_model.safetensors"));

        let part = d.join("sd.nxdbp");
        let rep = import_any(&src_dir, &part).unwrap();
        assert_eq!((rep.format, rep.mode, rep.tensors), (Format::Folder, "tensor-aware", 2));
        assert_eq!(
            read_tensor(&part, "a.weight", 1 << 20).unwrap(),
            (0..32u8).collect::<Vec<_>>()
        );

        let out_dir = d.join("sd-back");
        let exp = export_any(&part, &out_dir).unwrap();
        assert!(exp.matches_source);
        assert_eq!(
            std::fs::read(out_dir.join("model_index.json")).unwrap(),
            br#"{"_class_name":"StableDiffusionPipeline"}"#
        );
        assert_eq!(std::fs::read(out_dir.join("empty.txt")).unwrap(), b"");
        assert_eq!(
            std::fs::read(out_dir.join("unet/diffusion_pytorch_model.safetensors")).unwrap(),
            unet_bytes
        );
        assert!(export_any(&part, &out_dir).is_err(), "never overwrites");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn dbrt_nexus_and_nxm_v2_split_per_tensor_and_round_trip() {
        let d = tmp("native");

        // 1. .dbrt
        let dbrt_w = (0..64u8).collect::<Vec<_>>();
        let hdr = serde_json::json!({
            "format": 2,
            "meta": {"kind": "dbrt-nexus-v1"},
            "tensors": {"t/w": {"dtype": "f32", "shape": [16], "offset": 4096, "nbytes": 64, "sha256": "00"}}
        });
        let hbytes = serde_json::to_vec(&hdr).unwrap();
        let mut dbrt = Vec::new();
        dbrt.extend_from_slice(b"DBRT\0\x01\0\0");
        dbrt.extend_from_slice(&(hbytes.len() as u64).to_le_bytes());
        dbrt.extend_from_slice(&hbytes);
        dbrt.resize(4096, 0);
        dbrt.extend_from_slice(&dbrt_w);
        std::fs::write(d.join("m.dbrt"), &dbrt).unwrap();
        let r1 = import_any(&d.join("m.dbrt"), &d.join("m.dbrt.nxdbp")).unwrap();
        assert_eq!((r1.format, r1.mode, r1.tensors), (Format::Dbrt, "tensor-aware", 1));
        assert_eq!(read_tensor(&d.join("m.dbrt.nxdbp"), "t/w", 1 << 20).unwrap(), dbrt_w);
        export_any(&d.join("m.dbrt.nxdbp"), &d.join("back.dbrt")).unwrap();
        assert_eq!(std::fs::read(d.join("back.dbrt")).unwrap(), dbrt);

        // 2. .nexus v1
        let nx_w = (100..148u8).collect::<Vec<_>>();
        let man = serde_json::json!({
            "tensors": [{"name": "blk.0.w", "shape": [12], "dtype": "F32", "byte_offset": 0, "byte_len": 48}]
        });
        let mbytes = serde_json::to_vec(&man).unwrap();
        let pay_off = ((64 + mbytes.len()).div_ceil(64) * 64) as u32;
        let mut nx = Vec::new();
        nx.extend_from_slice(b"NEXUS\0\x01\0");
        nx.extend_from_slice(&0u16.to_le_bytes());
        nx.extend_from_slice(&64u16.to_le_bytes());
        nx.extend_from_slice(&64u32.to_le_bytes());
        nx.extend_from_slice(&(mbytes.len() as u32).to_le_bytes());
        nx.extend_from_slice(&pay_off.to_le_bytes());
        nx.extend_from_slice(&(nx_w.len() as u64).to_le_bytes());
        nx.extend_from_slice(&[0u8; 32]);
        nx.extend_from_slice(&mbytes);
        nx.resize(pay_off as usize, 0);
        nx.extend_from_slice(&nx_w);
        std::fs::write(d.join("m.nexus"), &nx).unwrap();
        let r2 = import_any(&d.join("m.nexus"), &d.join("m.nexus.nxdbp")).unwrap();
        assert_eq!((r2.format, r2.mode, r2.tensors), (Format::NexusV1, "tensor-aware", 1));
        assert_eq!(read_tensor(&d.join("m.nexus.nxdbp"), "blk.0.w", 1 << 20).unwrap(), nx_w);
        export_any(&d.join("m.nexus.nxdbp"), &d.join("back.nexus")).unwrap();
        assert_eq!(std::fs::read(d.join("back.nexus")).unwrap(), nx);

        // 3. .nxm v2
        let seg2 = vec![0x5Au8; 128];
        let mut nxm = vec![0u8; 4096 + 4096];
        nxm[..8].copy_from_slice(b"NXM\0\x02\0\0\0");
        let base = 48 + 2 * 16;
        nxm[base..base + 8].copy_from_slice(&4096u64.to_le_bytes());
        nxm[base + 8..base + 16].copy_from_slice(&(seg2.len() as u64).to_le_bytes());
        nxm[4096..4096 + seg2.len()].copy_from_slice(&seg2);
        std::fs::write(d.join("m.nxm"), &nxm).unwrap();
        let r3 = import_any(&d.join("m.nxm"), &d.join("m.nxm.nxdbp")).unwrap();
        assert_eq!((r3.format, r3.mode, r3.tensors), (Format::NxmV2, "tensor-aware", 1));
        assert_eq!(
            read_tensor(&d.join("m.nxm.nxdbp"), "seg2_tiled_weights", 1 << 20).unwrap(),
            seg2
        );
        export_any(&d.join("m.nxm.nxdbp"), &d.join("back.nxm")).unwrap();
        assert_eq!(std::fs::read(d.join("back.nxm")).unwrap(), nxm);

        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn tflite_buffers_split_and_round_trip() {
        let d = tmp("tflite");
        // Build a minimal valid FlatBuffer with TFL3 magic and Model.buffers (slot 4) -> 1 Buffer >= 4096 bytes.
        let payload: Vec<u8> = (0..5120u32).map(|i| (i % 199) as u8).collect();
        let mut buf = vec![0u8; 128];
        // Root table at 16, vtable at 8 (soff = -8? wait: table - vtable = +8 => soff = 8)
        buf[0..4].copy_from_slice(&16u32.to_le_bytes());
        buf[4..8].copy_from_slice(b"TFL3");
        // Model vtable at 8: size=14 (4 + 5*2), obj_size=8, slot 4 (at 8+12=20? wait: 8..22 overlaps 16!)
        // Put Model vtable at 32 (size=14, obj=8), Model table at 56 (soff = 56 - 32 = 24), field 4 at 56+4=60.
        buf.resize(256, 0);
        buf[0..4].copy_from_slice(&56u32.to_le_bytes());
        buf[32..34].copy_from_slice(&14u16.to_le_bytes()); // vtable_size
        buf[34..36].copy_from_slice(&8u16.to_le_bytes()); // obj_size
        buf[32 + 4 + 4 * 2..32 + 4 + 4 * 2 + 2].copy_from_slice(&4u16.to_le_bytes()); // slot 4 -> +4
        buf[56..60].copy_from_slice(&24i32.to_le_bytes()); // Model soff -> vtable at 32
                                                           // buffers vector at 80: rel = 80 - 60 = 20
        buf[60..64].copy_from_slice(&20u32.to_le_bytes());
        buf[80..84].copy_from_slice(&2u32.to_le_bytes()); // 2 buffers: buf_0 empty, buf_1 large
                                                          // elem 0 at 84 -> Buffer0 at 100 (rel = 16); elem 1 at 88 -> Buffer1 at 120 (rel = 32)
        buf[84..88].copy_from_slice(&16u32.to_le_bytes());
        buf[88..92].copy_from_slice(&32u32.to_le_bytes());
        // Buffer0 vtable at 94 (size=4, obj=4), Buffer0 table at 100 (soff = 6)
        buf[94..96].copy_from_slice(&4u16.to_le_bytes());
        buf[96..98].copy_from_slice(&4u16.to_le_bytes());
        buf[100..104].copy_from_slice(&6i32.to_le_bytes());
        // Buffer1 vtable at 110 (size=6, obj=8, slot 0 -> +4), Buffer1 table at 120 (soff = 10)
        buf[110..112].copy_from_slice(&6u16.to_le_bytes());
        buf[112..114].copy_from_slice(&8u16.to_le_bytes());
        buf[114..116].copy_from_slice(&4u16.to_le_bytes());
        buf[120..124].copy_from_slice(&10i32.to_le_bytes());
        // data vector at 140: rel = 140 - 124 = 16
        buf[124..128].copy_from_slice(&16u32.to_le_bytes());
        buf[140..144].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        buf.resize(144, 0);
        buf.extend_from_slice(&payload);

        std::fs::write(d.join("m.tflite"), &buf).unwrap();
        let r = import_any(&d.join("m.tflite"), &d.join("m.tflite.nxdbp")).unwrap();
        assert_eq!((r.format, r.mode, r.tensors), (Format::Tflite, "tensor-aware", 1));
        assert_eq!(
            read_tensor(&d.join("m.tflite.nxdbp"), "buf_1", 1 << 20).unwrap(),
            payload
        );
        export_any(&d.join("m.tflite.nxdbp"), &d.join("back.tflite")).unwrap();
        assert_eq!(std::fs::read(d.join("back.tflite")).unwrap(), buf);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn detect_by_bytes() {
        assert_eq!(detect(b"GGUF\x03\0\0\0", "x"), Format::Gguf);
        assert_eq!(detect(b"PK\x03\x04rest", "model.pt"), Format::TorchPickle);
        assert_eq!(detect(b"\0\0\0\0TFL3\0\0\0\0\0\0\0\0", "m.bin"), Format::Tflite);
    }

    #[test]
    fn nxdb44_polyglot_nxm_component_round_trips_identical_root() {
        let d = tmp("nxdb44");
        let part = d.join("part.nxdbp");
        let mut pw = PartitionWriter::create(&part, 65536, 65536).unwrap();
        let data = b"hello nxdb44 composite component";
        let mut a = BTreeMap::new();
        a.insert("role".into(), "test".into());
        pw.add_segment("meta/test", SegmentKind::Meta, a, &mut &data[..], data.len() as u64)
            .unwrap();
        // Over 3 MB: more chunk hashes than the 4 KiB the manifest had before 2026-12-26.
        let big = vec![7u8; 6_000_001];
        pw.add_segment(
            "extent/test",
            SegmentKind::Extent,
            BTreeMap::new(),
            &mut &big[..],
            big.len() as u64,
        )
        .unwrap();
        let orig_root = pw.finish().unwrap().root;

        let nxm = d.join("composite.nxm");
        // One that the reader would refuse is refused before it is read (the test file is a hole without data).
        let large = d.join("large.nxdbp");
        std::fs::File::create(&large)
            .unwrap()
            .set_len(MAX_NXM_COMPONENT + 1)
            .unwrap();
        assert!(declare_nxdb_in_nxm(&large, &nxm, "weights-0")
            .unwrap_err()
            .contains("larger than 512 MiB"));
        assert!(!nxm.exists());
        let wrapped_root = declare_nxdb_in_nxm(&part, &nxm, "weights-0").unwrap();
        assert_eq!(wrapped_root, orig_root);

        let back = d.join("back.nxdbp");
        let back_root = extract_nxdb_from_nxm(&nxm, &back).unwrap();
        assert_eq!(back_root, orig_root);
        assert_eq!(std::fs::read(&back).unwrap(), std::fs::read(&part).unwrap());
        let _ = std::fs::remove_dir_all(&d);
    }
}

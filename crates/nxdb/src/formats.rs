// =============================================================================
// File: crates/nxdb/src/formats.rs
// Purpose: step 2 of the owner's plan: every public model format can be put INTO NXDB and rebuilt byte for byte, so
//          nothing is turned away. `import_any` detects the format from its bytes and stores it as a partition:
//            - GGUF: tensor-aware (the existing `gguf` module);
//            - safetensors: tensor-aware here (header + one extent per tensor + gaps), keyed reads of single tensors;
//            - everything else (ONNX, PyTorch pickle/zip, TFLite, diffusers files, Core ML, `.nexus`, `.nxm`,
//              `.dbrt`, unknown): stored whole as `raw/file` with the detected format name. Stored means bytes only:
//              nothing is parsed as code, unpickled or executed, so formats that can carry code are safe to hold.
//          `export_any` rebuilds the exact file and deletes it if its SHA-256 differs from the recorded source.
// Honest limits: "stored whole" formats are archived and verified, not yet split per tensor; per-tensor splitting of
//          ONNX initialisers, diffusers folders and pickle-free tensor reads are the next converters (each added to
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
    let (parsed, mode) = if fmt == Format::Safetensors {
        use std::io::Seek;
        f.seek(std::io::SeekFrom::Start(0))?;
        match parse_safetensors(&mut f, file_len) {
            Ok(p) => (Some(p), "tensor-aware"),
            // A header that does not parse is still a file worth keeping: store it whole, never refuse.
            Err(_) => (None, "stored-whole"),
        }
    } else {
        (None, "stored-whole")
    };
    let seg_guess = parsed.as_ref().map(|(_, t)| t.len() * 2 + 4).unwrap_or(2) as u64;
    let reserve = (65_536 + (file_len / cb + seg_guess) * 70 + seg_guess * 1024).min(MAX_MANIFEST_BYTES);
    let mut w = PartitionWriter::create(dest, cb, reserve)?;
    use std::io::Seek;
    f.seek(std::io::SeekFrom::Start(0))?;
    let mut rd = BufReader::with_capacity(4 << 20, f);
    let mut hasher = Sha256::new();
    let mut tensors = 0usize;
    match &parsed {
        Some((data_start, ts)) => {
            let mut hr = HashingReader { inner: &mut rd, hasher: &mut hasher };
            w.add_segment("st/header", SegmentKind::Meta, BTreeMap::new(), &mut hr, *data_start)?;
            let mut cursor = 0u64;
            for (i, t) in ts.iter().enumerate() {
                if t.begin > cursor {
                    let mut hr = HashingReader { inner: &mut rd, hasher: &mut hasher };
                    w.add_segment(&format!("st/gap/{i}"), SegmentKind::Meta, BTreeMap::new(), &mut hr, t.begin - cursor)?;
                }
                let len = t.end - t.begin;
                if len > 0 {
                    let seg = if name_ok(&t.name) { format!("tensor/{}", t.name) } else { format!("tensor-idx/{i}") };
                    let attrs = BTreeMap::from([
                        ("dtype".to_string(), t.dtype.clone()),
                        ("dims".to_string(), t.shape.iter().map(u64::to_string).collect::<Vec<_>>().join("x")),
                        ("tensor_name".to_string(), t.name.chars().take(1024).filter(|c| !c.is_control()).collect()),
                    ]);
                    let mut hr = HashingReader { inner: &mut rd, hasher: &mut hasher };
                    w.add_segment(&seg, SegmentKind::Extent, attrs, &mut hr, len)?;
                    tensors += 1;
                }
                cursor = t.end;
            }
            let data_len = file_len - data_start;
            if data_len > cursor {
                let mut hr = HashingReader { inner: &mut rd, hasher: &mut hasher };
                w.add_segment("st/tail", SegmentKind::Meta, BTreeMap::new(), &mut hr, data_len - cursor)?;
            }
        }
        None => {
            let mut hr = HashingReader { inner: &mut rd, hasher: &mut hasher };
            // A zero-byte file has nothing to store as a segment; keep one empty-safe path by requiring length > 0.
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

    #[test]
    fn detect_by_bytes() {
        assert_eq!(detect(b"GGUF\x03\0\0\0", "x"), Format::Gguf);
        assert_eq!(detect(b"PK\x03\x04rest", "model.pt"), Format::TorchPickle);
        assert_eq!(detect(b"\0\0\0\0TFL3\0\0\0\0\0\0\0\0", "m.bin"), Format::Tflite);
    }
}

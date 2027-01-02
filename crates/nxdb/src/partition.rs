// =============================================================================
// File: crates/nxdb/src/partition.rs
// Purpose: NXDB partition files (`nxdb-partition-v1`, row NXDB-10): one file holding named, typed segments
//          (weight extents, postings, vectors, graph, tables, tool bundles, caches), each split into fixed-size
//          chunks with a SHA-256 per chunk, so any byte range of any segment can be read and verified on its own.
//          This is the storage unit the router places on RAM / NVMe / SSD / HDD tiers.
// Inputs: segment bytes from callers (writer); partition files from disk (reader), which are UNTRUSTED.
// Outputs: verified segment bytes or byte ranges; a manifest with a Merkle root over every chunk.
// Trust boundary: a partition file may come from a peer or a download. The reader parses it with hard caps,
//          checked arithmetic and an allow-list of segment kinds and name characters, and verifies every chunk it
//          returns against the manifest (CWE-20, CWE-22, CWE-190, CWE-345, CWE-400, CWE-1284).
// Security controls:
//   - Integrity: SHA-256 per chunk; a domain-separated Merkle tree (leaf 0x00, node 0x01, segment 0x02, partition
//     0x03) gives one root for the whole file, so a reordered, renamed, re-typed or truncated segment, an edited
//     attribute (tensor type, shape, source hash) or a changed chunk size changes the root (NIST SI-7).
//   - Origin is NOT proven by this file alone: an unsigned partition only proves it is internally consistent.
//     TODO(security): Ed25519 signature over the root (NXDB-10b), reusing the signed-pack scheme of EMB-14.
//   - Writer: temp file created with create_new in the target folder, fsync, then published with a hard link that
//     fails if the name exists (atomic no-clobber), so a crash never leaves a half-written partition under the final
//     name and a file created meanwhile is never replaced (CWE-367, CWE-459).
//   - Lazy segments (NXDB-38i, `lazy_segment`): chunks are read later through a duplicated handle of the file whose
//     manifest was verified at open, at an explicit position, and each chunk's SHA-256 is checked before its bytes
//     are used; a failed chunk stays failed (fail closed). A file renamed over the path later is never mixed in,
//     and a file changed in place fails the hash (NIST SI-7, CWE-345, CWE-367).
// Dependencies: serde/serde_json (manifest), sha2 (hashes). No new dependency.
// =============================================================================

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// File magic: ASCII `NXDBPRT1`.
pub const MAGIC: [u8; 8] = *b"NXDBPRT1";
/// Format version written in the header.
pub const VERSION: u32 = 1;
/// Format name in the manifest.
pub const FORMAT: &str = "nxdb-partition-v1";
/// Segment data alignment (bytes): page and O_DIRECT friendly.
pub const ALIGN: u64 = 4096;
/// NXDB-58.33c: partition attribute naming a smaller segment alignment (a power of two in
/// [`MIN_SEGMENT_ALIGN`]..=[`ALIGN`]) for small files that are read with positional reads, never mapped (embodied
/// body checkpoints). Absent = [`ALIGN`]. Covered by the partition root like every attribute.
pub const SEGMENT_ALIGN_ATTR: &str = "segment_align";
/// Smallest segment alignment a partition may name.
pub const MIN_SEGMENT_ALIGN: u64 = 64;
/// Audit 2026-12-19 item 14: segment attribute naming the per-chunk codec (`zstd`). It is part of the segment leaf,
/// so a codec cannot be added or stripped without changing the partition root.
pub const CODEC_ATTR: &str = "codec";
/// The one codec readers accept.
pub const CODEC_ZSTD: &str = "zstd";
/// Largest stored frame for a chunk: the chunk plus zstd's worst-case expansion margin (frames that do not shrink
/// are stored raw, so a valid writer never comes near it).
fn max_frame(chunk: u64) -> u64 {
    chunk + chunk / 128 + 1024
}
/// Largest manifest accepted. SECURITY: bounds JSON parsing work and memory (CWE-400).
pub const MAX_MANIFEST_BYTES: u64 = 64 << 20;
/// Most segments in one partition. SECURITY: CWE-400.
pub const MAX_SEGMENTS: usize = 65_536;
/// Longest segment name, in bytes.
pub const MAX_NAME_BYTES: usize = 256;
/// Most attributes per segment, and longest attribute key / value.
pub const MAX_ATTRS: usize = 32;
pub const MAX_ATTR_BYTES: usize = 1024;
/// Allowed chunk sizes: powers of two from 64 KiB to 64 MiB. Default 1 MiB.
pub const MIN_CHUNK: u64 = 64 << 10;
pub const MAX_CHUNK: u64 = 64 << 20;
pub const DEFAULT_CHUNK: u64 = 1 << 20;

/// Space to keep for the manifest of a partition with `bytes` of data in chunks of `chunk` bytes: `base` for names and
/// attributes, and for every chunk its 64-digit hash with the punctuation. With a fixed space the writer finds only at the
/// end that a larger file does not fit.
pub fn manifest_room(base: u64, bytes: u64, chunk: u64) -> u64 {
    let hashes = bytes.div_ceil(chunk.max(1)).saturating_mul(80);
    base.saturating_add(hashes).min(MAX_MANIFEST_BYTES)
}
/// Fixed header: magic (8) + version (4) + flags (4) + manifest length (8).
const HEADER_BYTES: u64 = 24;
/// Ranges of at least this many chunks are checked on several threads (NXDB-36), with at most this many threads.
const PAR_MIN_CHUNKS: u64 = 8;
const PAR_MAX_THREADS: usize = 8;

/// What a segment holds. An allow-list: unknown kinds are refused on read (CWE-1284).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum SegmentKind {
    /// Raw weight bytes (a tensor, an expert, an adapter) or any byte range read by offset.
    Extent,
    /// Inverted-index postings (full text).
    Postings,
    /// Embedding vectors or vector-index data.
    Vectors,
    /// Graph adjacency (code graph, knowledge graph, spatial neighbourhoods).
    Graph,
    /// Spatial index data (geohash / tiles).
    Spatial,
    /// Row data (tables, ledgers).
    Table,
    /// Cached intermediate results (KV pages, recurrent state snapshots, answers).
    Cache,
    /// Tool or skill bundles (MCP tool descriptions, skills).
    Tool,
    /// Metadata of the source (for example a GGUF header).
    Meta,
}

/// One segment's entry in the manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SegmentEntry {
    pub name: String,
    pub kind: SegmentKind,
    /// Absolute file offset of the first byte (multiple of [`ALIGN`]).
    pub offset: u64,
    /// Length in bytes.
    pub length: u64,
    /// SHA-256 (hex) of every chunk, in order. The last chunk may be short.
    pub chunks: Vec<String>,
    /// Merkle root (hex) over `chunks`.
    pub root: String,
    /// Free-form attributes (tensor type, shape, source offsets), bounded.
    #[serde(default)]
    pub attrs: BTreeMap<String, String>,
    /// Audit 2026-12-19 item 14: one stored frame per chunk when the segment has a [`CODEC_ATTR`]; empty otherwise
    /// (and then not written, so uncompressed manifests are byte-identical to before). Old readers refuse a manifest
    /// with this field (`deny_unknown_fields`): they fail closed instead of misreading compressed bytes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub frames: Vec<Frame>,
}

/// One stored chunk of a compressed segment. `chunks` still hold the hashes of the UNCOMPRESSED chunks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Frame {
    /// Stored bytes.
    pub n: u64,
    /// True = zstd frame; false = the raw chunk (compression did not save an eighth).
    pub z: bool,
    /// SHA-256(0x04 || stored bytes), hex: checked BEFORE the bytes reach the decoder.
    pub h: String,
}

impl SegmentEntry {
    /// Bytes the segment occupies in the file (its length, or the sum of its frames when compressed).
    pub fn stored_len(&self) -> u64 {
        if self.frames.is_empty() {
            self.length
        } else {
            self.frames.iter().map(|f| f.n).sum()
        }
    }

    /// True when the segment's chunks are stored through a codec (read them only via `PartitionReader`).
    pub fn is_compressed(&self) -> bool {
        self.attrs.contains_key(CODEC_ATTR)
    }
}

/// Hash of one stored frame: SHA-256(0x04 || bytes) (its own domain tag, never equal to a chunk leaf).
fn frame_hash(bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([4u8]);
    h.update(bytes);
    h.finalize().into()
}

/// Per-chunk compression for [`PartitionWriter::set_codec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Codec {
    /// zstd at this level (1..=19).
    Zstd(i32),
}

/// The partition manifest stored after the fixed header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub format: String,
    pub chunk_bytes: u64,
    pub segments: Vec<SegmentEntry>,
    /// Merkle root (hex) over all segment leaves.
    pub root: String,
    /// Free-form partition attributes (source file name and SHA-256, creator), bounded.
    #[serde(default)]
    pub attrs: BTreeMap<String, String>,
}

/// Errors. Messages never include file contents (CWE-209).
#[derive(Debug)]
pub enum PartitionError {
    Io(std::io::Error),
    Invalid(String),
    Integrity(String),
}

impl std::fmt::Display for PartitionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "i/o error: {}", e.kind()),
            Self::Invalid(m) => write!(f, "invalid partition: {m}"),
            Self::Integrity(m) => write!(f, "integrity check failed: {m}"),
        }
    }
}

impl std::error::Error for PartitionError {}

impl From<std::io::Error> for PartitionError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

type Result<T> = std::result::Result<T, PartitionError>;

pub(crate) fn invalid(m: impl Into<String>) -> PartitionError {
    PartitionError::Invalid(m.into())
}

/// Hash of one chunk: SHA-256(0x00 || bytes).
/// Crate-visible alias of `leaf_hash` for `partition_map` (same leaf domain tag).
pub(crate) fn leaf_hash_pub(bytes: &[u8]) -> [u8; 32] {
    leaf_hash(bytes)
}

fn leaf_hash(bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0u8]);
    h.update(bytes);
    h.finalize().into()
}

/// Merkle root over leaf hashes: node = SHA-256(0x01 || left || right); an odd node is carried up unchanged; the
/// root of an empty list is SHA-256(0x01).
pub fn merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return Sha256::digest([1u8]).into();
    }
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|pair| match pair {
                [l, r] => {
                    let mut h = Sha256::new();
                    h.update([1u8]);
                    h.update(l);
                    h.update(r);
                    h.finalize().into()
                }
                [one] => *one,
                _ => unreachable!("chunks(2) yields one or two items"),
            })
            .collect();
    }
    level[0]
}

/// Canonical bytes of an attribute map: JSON of a BTreeMap (sorted keys, serde_json escaping), so the same map
/// always hashes the same.
fn attrs_bytes(a: &BTreeMap<String, String>) -> std::borrow::Cow<'static, [u8]> {
    // NXDB-58.11b: an empty map is `{}` without a serializer call (the same bytes; tested).
    if a.is_empty() {
        return std::borrow::Cow::Borrowed(b"{}");
    }
    std::borrow::Cow::Owned(serde_json::to_vec(a).unwrap_or_default())
}

/// The JSON string of `kind` (quotes included) as serde writes it: the bytes a segment leaf hashes (NXDB-58.11b:
/// no serializer call per segment at every open; equality with serde is tested for every kind).
fn kind_json(kind: SegmentKind) -> &'static str {
    match kind {
        SegmentKind::Extent => r#""extent""#,
        SegmentKind::Postings => r#""postings""#,
        SegmentKind::Vectors => r#""vectors""#,
        SegmentKind::Graph => r#""graph""#,
        SegmentKind::Spatial => r#""spatial""#,
        SegmentKind::Table => r#""table""#,
        SegmentKind::Cache => r#""cache""#,
        SegmentKind::Tool => r#""tool""#,
        SegmentKind::Meta => r#""meta""#,
    }
}

/// Leaf for a whole segment in the partition tree:
/// SHA-256(0x02 || kind || 0 || name || 0 || length || root || attrs JSON).
/// Binding name, kind, length and attributes means a renamed, re-typed or re-described segment changes the root.
/// (Name and kind cannot contain a 0 byte: names are allow-listed and kinds are fixed words.)
fn segment_leaf(e: &SegmentEntry, seg_root: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([2u8]);
    h.update(kind_json(e.kind).as_bytes());
    h.update([0u8]);
    h.update(e.name.as_bytes());
    h.update([0u8]);
    h.update(e.length.to_le_bytes());
    h.update(seg_root);
    h.update(attrs_bytes(&e.attrs));
    h.finalize().into()
}

/// Partition root: SHA-256(0x03 || Merkle root of segment leaves || chunk size || partition attrs JSON).
fn partition_root(seg_leaves: &[[u8; 32]], chunk_bytes: u64, attrs: &BTreeMap<String, String>) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([3u8]);
    h.update(merkle_root(seg_leaves));
    h.update(chunk_bytes.to_le_bytes());
    h.update(attrs_bytes(attrs));
    h.finalize().into()
}

/// Lowercase hex of `b`. NXDB-58.11: written from a table (a `format!` per byte made the manifest check at every
/// open cost ~15 µs for a 6-segment checkpoint, and every chunk read paid it again); same output.
pub(crate) fn hex(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(H[(x >> 4) as usize] as char);
        s.push(H[(x & 15) as usize] as char);
    }
    s
}

pub(crate) fn unhex32(s: &str) -> Option<[u8; 32]> {
    // Lowercase hex digits only (uppercase or anything else refused, as before; NXDB-58.11b: decoded in place).
    let nib = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let b = s.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (o, p) in out.iter_mut().zip(b.as_chunks::<2>().0) {
        *o = (nib(p[0])? << 4) | nib(p[1])?;
    }
    Some(out)
}

/// `h` is exactly the lowercase hex of `d` (compared in place, no allocation; NXDB-58.11b).
fn hex_eq(d: &[u8], h: &str) -> bool {
    const H: &[u8; 16] = b"0123456789abcdef";
    let h = h.as_bytes();
    h.len() == d.len() * 2
        && d.iter()
            .zip(h.as_chunks::<2>().0)
            .all(|(&x, p)| p[0] == H[(x >> 4) as usize] && p[1] == H[(x & 15) as usize])
}

/// Segment names: 1..=256 bytes of `[A-Za-z0-9._/:+-]`, no empty path parts, no `..`.
/// SECURITY: names may later become file names on export or keys in a catalog (CWE-22, CWE-117).
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_BYTES
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._/:+-".contains(&c))
        && !name.starts_with('/')
        && name
            .split('/')
            .all(|part| !part.is_empty() && part != ".." && part != ".")
}

fn valid_attrs(a: &BTreeMap<String, String>) -> bool {
    a.len() <= MAX_ATTRS
        && a.iter().all(|(k, v)| {
            !k.is_empty()
                && k.len() <= MAX_ATTR_BYTES
                && v.len() <= MAX_ATTR_BYTES
                && k.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
                && !v.chars().any(char::is_control)
        })
}

fn align_up(x: u64) -> Option<u64> {
    align_up_to(x, ALIGN)
}

/// Rounds `x` up to a multiple of `a` (a power of two).
fn align_up_to(x: u64, a: u64) -> Option<u64> {
    x.checked_add(a - 1).map(|v| v / a * a)
}

/// The segment alignment a manifest names (NXDB-58.33c), [`ALIGN`] when it names none.
///
/// SECURITY: only powers of two in 64..=4096 are accepted (fail closed on anything else, CWE-20).
fn manifest_align(attrs: &BTreeMap<String, String>) -> Result<u64> {
    match attrs.get(SEGMENT_ALIGN_ATTR) {
        None => Ok(ALIGN),
        Some(v) => match v.parse::<u64>() {
            Ok(a) if a.is_power_of_two() && (MIN_SEGMENT_ALIGN..=ALIGN).contains(&a) && v == &a.to_string() => Ok(a),
            _ => Err(invalid("segment alignment not allowed")),
        },
    }
}

/// Writes a partition. Segments are streamed to a temp file; `finish` writes the manifest and renames atomically.
///
/// Layout: header (24 bytes) + manifest JSON, padded to [`ALIGN`]; then each segment at an aligned offset. The
/// manifest is written last, into space reserved up front, so segment data never moves.
pub struct PartitionWriter {
    file: File,
    tmp: PathBuf,
    dest: PathBuf,
    chunk_bytes: u64,
    reserve: u64,
    pos: u64,
    segments: Vec<SegmentEntry>,
    attrs: BTreeMap<String, String>,
    /// NXDB-38b: `finish` replaces `dest` (rename over it) instead of refusing an existing file.
    replace: bool,
    /// NXDB-58.33c: segment alignment ([`ALIGN`] unless [`PartitionWriter::set_segment_align`] made it smaller) and
    /// the manifest space asked for (to place the first segment again after a smaller alignment).
    align: u64,
    manifest_reserve: u64,
    /// Codec for the following segments (None = stored raw, the default).
    codec: Option<Codec>,
}

impl PartitionWriter {
    /// NXDB-38b: like [`PartitionWriter::create`], but `finish` atomically REPLACES `dest` if it exists: for a
    /// store's commit files (edits, research cache) whose replacement is the point, so they need no `.next` name,
    /// hard link and extra folder sync (one rename + one folder sync instead).
    ///
    /// SECURITY: same temp file rules as `create`; the rename is atomic (readers see the old or the new file, never
    /// a mix: CWE-367), and the data is synced before it, the folder after it, so a crash keeps one whole file.
    pub fn create_replacing(dest: &Path, chunk_bytes: u64, manifest_reserve: u64) -> Result<Self> {
        let mut w = Self::create_inner(dest, chunk_bytes, manifest_reserve, true)?;
        w.replace = true;
        Ok(w)
    }

    /// Starts a partition at `dest`. `chunk_bytes` must be a power of two in 64 KiB..=64 MiB. `manifest_reserve` is
    /// the space kept for the manifest (rounded up to [`ALIGN`]); `finish` fails if the manifest does not fit.
    ///
    /// SECURITY: the temp file is created with `create_new` next to `dest` (no clobbering, same filesystem for an
    /// atomic rename); an existing `dest` is refused so nothing is overwritten by accident.
    pub fn create(dest: &Path, chunk_bytes: u64, manifest_reserve: u64) -> Result<Self> {
        Self::create_inner(dest, chunk_bytes, manifest_reserve, false)
    }

    fn create_inner(dest: &Path, chunk_bytes: u64, manifest_reserve: u64, replace: bool) -> Result<Self> {
        if !(chunk_bytes.is_power_of_two() && (MIN_CHUNK..=MAX_CHUNK).contains(&chunk_bytes)) {
            return Err(invalid("chunk size must be a power of two in 64 KiB..=64 MiB"));
        }
        if manifest_reserve > MAX_MANIFEST_BYTES {
            return Err(invalid("manifest reserve above the 64 MiB cap"));
        }
        if !replace && dest.exists() {
            return Err(invalid("destination exists; refusing to overwrite"));
        }
        let tmp = temp_path_for(dest)?;
        let file = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        let reserve =
            align_up(HEADER_BYTES + manifest_reserve.max(ALIGN)).ok_or_else(|| invalid("reserve overflow"))?;
        Ok(Self {
            file,
            tmp,
            dest: dest.to_path_buf(),
            chunk_bytes,
            reserve,
            pos: reserve,
            segments: Vec::new(),
            attrs: BTreeMap::new(),
            replace: false,
            align: ALIGN,
            manifest_reserve,
            codec: None,
        })
    }

    /// NXDB-58.33c: places segments on `align`-byte boundaries (a power of two in 64..=4096) instead of 4 KiB, and
    /// the first one right after the manifest space, for small files read with positional reads (never mapped or
    /// read with O_DIRECT). Recorded as the [`SEGMENT_ALIGN_ATTR`] attribute, so readers check the same layout.
    /// Call before the first segment.
    ///
    /// # Errors
    /// An alignment out of range, or segments already added.
    pub fn set_segment_align(&mut self, align: u64) -> Result<()> {
        if !(align.is_power_of_two() && (MIN_SEGMENT_ALIGN..=ALIGN).contains(&align)) || !self.segments.is_empty() {
            return Err(invalid("segment alignment not allowed"));
        }
        self.align = align;
        self.reserve =
            align_up_to(HEADER_BYTES + self.manifest_reserve, align).ok_or_else(|| invalid("reserve overflow"))?;
        self.pos = self.reserve;
        self.attrs.insert(SEGMENT_ALIGN_ATTR.to_string(), align.to_string());
        Ok(())
    }

    /// Audit 2026-12-19 item 14: compresses each chunk of the segments added after this call (None = raw). A chunk
    /// whose frame would not save an eighth is stored raw. Chunk hashes, segment roots and reads stay those of the
    /// uncompressed bytes; the segment gets the [`CODEC_ATTR`] attribute.
    ///
    /// # Errors
    /// A zstd level outside 1..=19.
    pub fn set_codec(&mut self, codec: Option<Codec>) -> Result<()> {
        if let Some(Codec::Zstd(l)) = codec {
            if !(1..=19).contains(&l) {
                return Err(invalid("zstd level must be 1..=19"));
            }
        }
        self.codec = codec;
        Ok(())
    }

    /// Sets a partition attribute (bounded; checked again in `finish`).
    pub fn set_attr(&mut self, key: &str, value: &str) {
        self.attrs.insert(key.to_string(), value.to_string());
    }

    /// Streams one segment from `src` (exactly `length` bytes) and records its chunk hashes.
    pub fn add_segment(
        &mut self,
        name: &str,
        kind: SegmentKind,
        attrs: BTreeMap<String, String>,
        src: &mut dyn Read,
        length: u64,
    ) -> Result<()> {
        if !valid_name(name) {
            return Err(invalid("segment name not allowed"));
        }
        if !valid_attrs(&attrs) {
            return Err(invalid("segment attributes out of bounds"));
        }
        if self.segments.len() >= MAX_SEGMENTS {
            return Err(invalid("too many segments"));
        }
        if self.segments.iter().any(|s| s.name == name) {
            return Err(invalid("duplicate segment name"));
        }
        // SECURITY: the codec attribute is the writer's to set, never the caller's (a forged one would make readers
        // look for frames that are not there).
        if attrs.contains_key(CODEC_ATTR) {
            return Err(invalid("segment attribute 'codec' is reserved"));
        }
        let mut attrs = attrs;
        if self.codec.is_some() {
            attrs.insert(CODEC_ATTR.to_string(), CODEC_ZSTD.to_string());
        }
        let offset = align_up_to(self.pos, self.align).ok_or_else(|| invalid("offset overflow"))?;
        self.file.seek(SeekFrom::Start(offset))?;
        let mut chunks = Vec::new();
        let mut leaves = Vec::new();
        let mut frames = Vec::new();
        let mut stored = 0u64;
        let mut left = length;
        let mut buf = vec![0u8; self.chunk_bytes as usize];
        while left > 0 {
            let n = left.min(self.chunk_bytes) as usize;
            src.read_exact(&mut buf[..n])?;
            let raw = &buf[..n];
            match self.codec {
                None => {
                    crate::wear::count_sent(n);
                    self.file.write_all(raw)?
                }
                Some(Codec::Zstd(level)) => {
                    let z = zstd::bulk::compress(raw, level).map_err(|_| invalid("zstd compression failed"))?;
                    // Keep the frame only when it saves at least an eighth of the chunk.
                    let (bytes, is_z): (&[u8], bool) = if z.len() * 8 < n * 7 { (&z, true) } else { (raw, false) };
                    crate::wear::count_sent(bytes.len());
                    self.file.write_all(bytes)?;
                    stored += bytes.len() as u64;
                    frames.push(Frame {
                        n: bytes.len() as u64,
                        z: is_z,
                        h: hex(&frame_hash(bytes)),
                    });
                }
            }
            let h = leaf_hash(raw);
            leaves.push(h);
            chunks.push(hex(&h));
            left -= n as u64;
        }
        if self.codec.is_none() {
            stored = length;
        }
        let root = merkle_root(&leaves);
        self.segments.push(SegmentEntry {
            name: name.to_string(),
            kind,
            offset,
            length,
            chunks,
            root: hex(&root),
            attrs,
            frames,
        });
        self.pos = offset.checked_add(stored).ok_or_else(|| invalid("length overflow"))?;
        Ok(())
    }

    /// Writes the manifest, syncs, and renames the temp file to the destination. Returns the manifest.
    pub fn finish(mut self) -> Result<Manifest> {
        // NXDB-58.33c: the recorded alignment is always the one the segments were placed with (a later `set_attr`
        // cannot make the manifest disagree with the layout).
        if self.align == ALIGN {
            self.attrs.remove(SEGMENT_ALIGN_ATTR);
        } else {
            self.attrs
                .insert(SEGMENT_ALIGN_ATTR.to_string(), self.align.to_string());
        }
        if !valid_attrs(&self.attrs) {
            return Err(invalid("partition attributes out of bounds"));
        }
        let leaves: Vec<[u8; 32]> = self
            .segments
            .iter()
            .map(|e| segment_leaf(e, &unhex32(&e.root).expect("own hex")))
            .collect();
        let manifest = Manifest {
            format: FORMAT.to_string(),
            chunk_bytes: self.chunk_bytes,
            segments: std::mem::take(&mut self.segments),
            root: hex(&partition_root(&leaves, self.chunk_bytes, &self.attrs)),
            attrs: std::mem::take(&mut self.attrs),
        };
        let json = serde_json::to_vec(&manifest).map_err(|_| invalid("manifest encode"))?;
        if HEADER_BYTES + json.len() as u64 > self.reserve {
            let _ = std::fs::remove_file(&self.tmp);
            return Err(invalid(format!(
                "manifest needs {} bytes; reserve more (--manifest-mb) or use bigger chunks",
                json.len()
            )));
        }
        crate::wear::count_sent(HEADER_BYTES as usize + json.len());
        self.file.seek(SeekFrom::Start(0))?;
        self.file.write_all(&MAGIC)?;
        self.file.write_all(&VERSION.to_le_bytes())?;
        self.file.write_all(&0u32.to_le_bytes())?;
        self.file.write_all(&(json.len() as u64).to_le_bytes())?;
        self.file.write_all(&json)?;
        // Make the file at least as long as the reserved area even with no segments.
        let end = self.pos.max(self.reserve);
        self.file.set_len(end)?;
        self.file.sync_all()?;
        if self.replace {
            // SECURITY: one atomic step (POSIX rename / MoveFileEx REPLACE_EXISTING): readers see the old file or
            // the new one, never a mix (CWE-367).
            rename_atomic(&self.tmp, &self.dest)?;
            // Unix: sync the folder so the rename survives a crash (Windows std has no folder handle to sync;
            // NTFS journals the rename itself).
            #[cfg(unix)]
            if let Some(dir) = self.dest.parent().filter(|d| !d.as_os_str().is_empty()) {
                File::open(dir).and_then(|d| d.sync_all())?;
            }
        } else {
            publish_no_clobber(&self.tmp, &self.dest)?;
        }
        Ok(manifest)
    }
}

/// Renames `from` over `to` in one step: readers see the old file or the new one, never a mix (CWE-367).
///
/// On Windows a virus scanner, the search indexer or a reader that has just closed can hold a file for some
/// milliseconds. The rename then fails with access denied (5), a sharing violation (32) or a lock violation (33),
/// so it is tried again for at most 2 seconds. Every other error, and one that lasts, is returned (CWE-400).
pub(crate) fn rename_atomic(from: &Path, to: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    for _ in 0..80 {
        match std::fs::rename(from, to) {
            Err(e) if matches!(e.raw_os_error(), Some(5 | 32 | 33)) => {
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            done => return done,
        }
    }
    std::fs::rename(from, to)
}

/// Moves a finished, synced temp file to `dest` without ever replacing an existing file, then syncs the folder.
/// On any refusal the temp file is removed.
///
/// SECURITY: no check-then-act race (CWE-367). A hard link is atomic and fails with AlreadyExists if the name was
/// taken meanwhile; the temp name is then removed. Filesystems without hard links (FAT, exFAT, some network shares)
/// fall back to check + rename, which is still atomic for readers but has a small race window (documented).
pub(crate) fn publish_no_clobber(tmp: &Path, dest: &Path) -> Result<()> {
    match std::fs::hard_link(tmp, dest) {
        Ok(()) => {
            let _ = std::fs::remove_file(tmp);
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = std::fs::remove_file(tmp);
            return Err(invalid("destination appeared while writing; refusing to overwrite"));
        }
        Err(_) => {
            if dest.exists() {
                let _ = std::fs::remove_file(tmp);
                return Err(invalid("destination appeared while writing; refusing to overwrite"));
            }
            rename_atomic(tmp, dest)?;
        }
    }
    if let Some(dir) = dest.parent().filter(|d| !d.as_os_str().is_empty()) {
        if let Ok(d) = File::open(dir) {
            let _ = d.sync_all();
        }
    }
    Ok(())
}

/// Temp-file path next to `dest`: `.<name>.tmp-<pid>` (same folder, so the final link/rename stays on one
/// filesystem). A name so long that the addition would pass the limit of 255 bytes, which `dest` itself keeps, is
/// replaced by its hash.
pub(crate) fn temp_path_for(dest: &Path) -> Result<PathBuf> {
    let file_name = dest
        .file_name()
        .ok_or_else(|| invalid("destination has no file name"))?;
    let end = format!(".tmp-{}", std::process::id());
    let mut tmp_name = std::ffi::OsString::from(".");
    if 1 + file_name.len() + end.len() <= 255 {
        tmp_name.push(file_name);
    } else {
        tmp_name.push(hex(&Sha256::digest(file_name.as_encoded_bytes())));
    }
    tmp_name.push(end);
    Ok(dest.with_file_name(tmp_name))
}

/// Writes the NEW file `dest` through a temp file beside it: `fill` writes the bytes, and only when it succeeded does
/// the synced file get its name. Returns what `fill` returned. After any error nothing is left behind.
///
/// SECURITY: an existing file or link is refused, never replaced (CWE-59, CWE-367), and bytes that did not pass their
/// check never appear under the name the caller asked for (CWE-459, NIST SI-7).
pub fn write_new_with<T>(dest: &Path, fill: impl FnOnce(&mut File) -> Result<T>) -> Result<T> {
    if std::fs::symlink_metadata(dest).is_ok() {
        return Err(invalid("destination exists; refusing to overwrite"));
    }
    let tmp = temp_path_for(dest)?;
    let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
    let done = fill(&mut f).and_then(|n| f.sync_all().map(|()| n).map_err(PartitionError::from));
    drop(f);
    match done {
        Ok(n) => publish_no_clobber(&tmp, dest).map(|()| n),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

impl Drop for PartitionWriter {
    fn drop(&mut self) {
        // A writer dropped without `finish` leaves no temp file behind (CWE-459).
        if self.tmp.exists() {
            let _ = std::fs::remove_file(&self.tmp);
        }
    }
}

/// Reads and verifies a partition file.
pub struct PartitionReader {
    /// NXDB-58.11b: shared with the reader's [`LazySegment`]s (one open file, no duplicated handle per segment:
    /// eight `dup` + `close` pairs were a measurable share of a body open).
    file: std::sync::Arc<File>,
    file_len: u64,
    manifest: Manifest,
    /// Per segment: file offset of each stored frame (empty for raw segments).
    frame_at: Vec<Vec<u64>>,
}

/// Bytes read at once from the start of a partition when it is opened: the header and, for a small manifest, the
/// whole manifest in one read (NXDB-58.11b).
const HEAD_READ: u64 = 16 << 10;

impl PartitionReader {
    /// Opens `path`, parses the header and manifest with caps, and checks the manifest's internal consistency:
    /// segment layout (aligned, in bounds, not overlapping), chunk counts, every segment root and the partition root.
    /// Data chunks are verified when read.
    pub fn open(path: &Path) -> Result<Self> {
        Self::from_file(File::open(path)?)
    }

    /// As [`PartitionReader::open`], on a file the caller opened (NXDB-58.11b: the body opens its checkpoint without
    /// following a link and checks the handle itself, CWE-59 / CWE-367). The file must be positioned at its start.
    ///
    /// # Errors
    /// As [`PartitionReader::open`].
    pub fn from_file(file: File) -> Result<Self> {
        let file_len = file.metadata()?.len();
        if file_len < HEADER_BYTES {
            return Err(invalid("file shorter than the header"));
        }
        // NXDB-58.11b: the header and (for a small manifest) the whole manifest in one read. SECURITY: the read is
        // capped (HEAD_READ) and the manifest length is checked against its cap and the file before more is read
        // (CWE-400, CWE-125).
        let first = HEAD_READ.min(file_len);
        let mut buf = vec![0u8; first as usize];
        (&file)
            .read_exact(&mut buf)
            .map_err(|_| invalid("file shorter than the header"))?;
        let head = &buf[..HEADER_BYTES as usize];
        if head[..8] != MAGIC {
            return Err(invalid("not an NXDB partition (bad magic)"));
        }
        let version = u32::from_le_bytes(head[8..12].try_into().expect("4 bytes"));
        if version != VERSION {
            return Err(invalid("unsupported partition version"));
        }
        let flags = u32::from_le_bytes(head[12..16].try_into().expect("4 bytes"));
        if flags != 0 {
            return Err(invalid("unknown header flags"));
        }
        let mlen = u64::from_le_bytes(head[16..24].try_into().expect("8 bytes"));
        if mlen == 0 || mlen > MAX_MANIFEST_BYTES || HEADER_BYTES + mlen > file_len {
            return Err(invalid("manifest length out of bounds"));
        }
        let end = (HEADER_BYTES + mlen) as usize;
        if end > buf.len() {
            // A manifest larger than the first read: the rest follows at the file position the first read left.
            let have = buf.len();
            buf.resize(end, 0);
            (&file).read_exact(&mut buf[have..])?;
        }
        let json = &buf[HEADER_BYTES as usize..end];
        let manifest: Manifest = serde_json::from_slice(json).map_err(|_| invalid("manifest is not valid JSON"))?;
        check_manifest(&manifest, HEADER_BYTES + mlen, file_len)?;
        let frame_at = manifest
            .segments
            .iter()
            .map(|s| {
                let mut at = s.offset;
                s.frames
                    .iter()
                    .map(|f| {
                        let a = at;
                        at += f.n; // in bounds: check_manifest summed them against the file length
                        a
                    })
                    .collect()
            })
            .collect();
        Ok(Self {
            file: std::sync::Arc::new(file),
            file_len,
            manifest,
            frame_at,
        })
    }

    /// The verified manifest.
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// Looks up a segment by name.
    pub fn segment(&self, name: &str) -> Option<&SegmentEntry> {
        self.manifest.segments.iter().find(|s| s.name == name)
    }

    /// Index of segment `name` in the manifest.
    fn segment_index(&self, name: &str) -> Result<usize> {
        self.manifest
            .segments
            .iter()
            .position(|s| s.name == name)
            .ok_or_else(|| invalid("no such segment"))
    }

    /// Chunk `ci` of compressed segment `si`, decoded and verified.
    ///
    /// SECURITY (NIST SI-7, CWE-345, CWE-409): the stored frame's hash is checked before the decoder sees it; the
    /// decoder may produce at most the chunk's exact length, and the output must equal it; the decoded chunk must
    /// then match its leaf hash, the same check as for raw chunks. Nothing is returned on any failure.
    fn frame_chunk(&self, si: usize, ci: u64) -> Result<Vec<u8>> {
        let seg = &self.manifest.segments[si];
        let fr = &seg.frames[ci as usize];
        let cb = self.manifest.chunk_bytes;
        let raw_len = cb.min(seg.length - ci * cb) as usize;
        let mut stored = vec![0u8; fr.n as usize];
        let mut f = &*self.file;
        f.seek(SeekFrom::Start(self.frame_at[si][ci as usize]))?;
        f.read_exact(&mut stored)?;
        if hex(&frame_hash(&stored)) != fr.h {
            return Err(PartitionError::Integrity(format!(
                "segment frame {ci} does not match its hash"
            )));
        }
        let raw = if fr.z {
            let d = zstd::bulk::decompress(&stored, raw_len)
                .map_err(|_| PartitionError::Integrity(format!("segment frame {ci} does not decode")))?;
            if d.len() != raw_len {
                return Err(PartitionError::Integrity(format!(
                    "segment frame {ci} decodes to the wrong size"
                )));
            }
            d
        } else {
            stored
        };
        if hex(&leaf_hash(&raw)) != seg.chunks[ci as usize] {
            return Err(PartitionError::Integrity(format!(
                "segment chunk {ci} does not match its hash"
            )));
        }
        Ok(raw)
    }

    /// Reads `len` bytes at `offset` inside segment `name`, verifying every chunk the range touches.
    /// SECURITY: `len` is capped by the caller's `max_len` so a hostile request cannot allocate without bound.
    pub fn read_range(&mut self, name: &str, offset: u64, len: u64, max_len: u64) -> Result<Vec<u8>> {
        // NXDB-60a: the segment is found by index, not cloned: a clone copied every chunk hash of the segment on
        // each read (2,003 strings for a 131 MB row table), which cost more than the read itself.
        let si = self.segment_index(name)?;
        let (seg_offset, seg_length) = (self.manifest.segments[si].offset, self.manifest.segments[si].length);
        let end = offset.checked_add(len).ok_or_else(|| invalid("range overflow"))?;
        if end > seg_length {
            return Err(invalid("range past the end of the segment"));
        }
        if len > max_len {
            return Err(invalid("range larger than allowed"));
        }
        let cb = self.manifest.chunk_bytes;
        let mut out = Vec::with_capacity(len as usize);
        if len == 0 {
            return Ok(out);
        }
        let first = offset / cb;
        let last = (end - 1) / cb;
        if self.manifest.segments[si].is_compressed() {
            for ci in first..=last {
                let raw = self.frame_chunk(si, ci)?;
                let c_start = ci * cb;
                let from = offset.max(c_start) - c_start;
                let to = end.min(c_start + raw.len() as u64) - c_start;
                out.extend_from_slice(&raw[from as usize..to as usize]);
            }
            return Ok(out);
        }
        // NXDB-36: a long range is read in one call and its chunks are checked on several threads (same checks,
        // same result; opening a store reads ~10-20 MiB router / sketch segments this way).
        if last - first + 1 >= PAR_MIN_CHUNKS {
            return self.read_range_par(si, offset, end, first, last);
        }
        let mut buf = vec![0u8; cb as usize];
        for ci in first..=last {
            let c_start = ci * cb;
            let c_len = cb.min(seg_length - c_start);
            let mut f = &*self.file;
            f.seek(SeekFrom::Start(seg_offset + c_start))?;
            f.read_exact(&mut buf[..c_len as usize])?;
            if hex(&leaf_hash(&buf[..c_len as usize])) != self.manifest.segments[si].chunks[ci as usize] {
                return Err(PartitionError::Integrity(format!(
                    "segment chunk {ci} does not match its hash"
                )));
            }
            let from = offset.max(c_start) - c_start;
            let to = end.min(c_start + c_len) - c_start;
            out.extend_from_slice(&buf[from as usize..to as usize]);
        }
        Ok(out)
    }

    /// `read_range` for ranges of at least PAR_MIN_CHUNKS chunks: one read of the covering chunks, then every chunk
    /// hash checked on up to PAR_MAX_THREADS threads before any byte is returned.
    ///
    /// Security: identical guarantees to the sequential path: every returned byte belongs to a chunk whose SHA-256
    /// matched the manifest; the first mismatching chunk is named (NIST SI-7, CWE-345). The buffer is at most the
    /// requested length plus two chunks (the caller's `max_len` was already checked; CWE-400).
    fn read_range_par(&mut self, si: usize, offset: u64, end: u64, first: u64, last: u64) -> Result<Vec<u8>> {
        let cb = self.manifest.chunk_bytes;
        // Field borrows: the manifest is read while the file handle is used (disjoint fields, no clone).
        let seg = &self.manifest.segments[si];
        let span_start = first * cb;
        let span_end = ((last + 1) * cb).min(seg.length);
        let mut buf = vec![0u8; (span_end - span_start) as usize];
        let mut f = &*self.file;
        f.seek(SeekFrom::Start(seg.offset + span_start))?;
        f.read_exact(&mut buf)?;
        let n = (last - first + 1) as usize;
        let threads = std::thread::available_parallelism()
            .map_or(1, |t| t.get())
            .clamp(1, PAR_MAX_THREADS)
            .min(n / 4)
            .max(1);
        let per = n.div_ceil(threads);
        let check = |from: usize, to: usize| -> Option<u64> {
            (from..to).find_map(|i| {
                let ci = first + i as u64;
                let a = i * cb as usize;
                let b = (a + cb as usize).min(buf.len());
                (hex(&leaf_hash(&buf[a..b])) != seg.chunks[ci as usize]).then_some(ci)
            })
        };
        let bad = std::thread::scope(|s| {
            let hs: Vec<_> = (0..threads)
                .map(|t| {
                    let (a, b) = (t * per, ((t + 1) * per).min(n));
                    s.spawn(move || check(a, b))
                })
                .collect();
            hs.into_iter().filter_map(|h| h.join().unwrap_or(Some(u64::MAX))).min()
        });
        if let Some(ci) = bad {
            return Err(PartitionError::Integrity(format!(
                "segment chunk {ci} does not match its hash"
            )));
        }
        let from = (offset - span_start) as usize;
        buf.truncate((end - span_start) as usize);
        buf.drain(..from);
        Ok(buf)
    }

    /// Streams a whole segment to `out`, verifying every chunk. Returns the bytes written.
    pub fn copy_segment(&mut self, name: &str, out: &mut dyn Write) -> Result<u64> {
        let si = self.segment_index(name)?;
        if self.manifest.segments[si].is_compressed() {
            let mut done = 0u64;
            for ci in 0..self.manifest.segments[si].chunks.len() as u64 {
                let raw = self.frame_chunk(si, ci)?;
                out.write_all(&raw)?;
                done += raw.len() as u64;
            }
            return Ok(done);
        }
        let seg = &self.manifest.segments[si];
        let cb = self.manifest.chunk_bytes;
        let mut buf = vec![0u8; cb as usize];
        let mut f = &*self.file;
        f.seek(SeekFrom::Start(seg.offset))?;
        let mut done = 0u64;
        for (ci, want) in seg.chunks.iter().enumerate() {
            let n = cb.min(seg.length - done) as usize;
            f.read_exact(&mut buf[..n])?;
            if &hex(&leaf_hash(&buf[..n])) != want {
                return Err(PartitionError::Integrity(format!(
                    "segment chunk {ci} does not match its hash"
                )));
            }
            out.write_all(&buf[..n])?;
            done += n as u64;
        }
        Ok(done)
    }

    /// Reads every chunk of every segment and checks it, and checks that the rest of the file is empty
    /// ([`PartitionReader::check_gaps`]). Returns (segments, bytes of the segments) verified.
    pub fn verify_all(&mut self) -> Result<(usize, u64)> {
        let names: Vec<String> = self.manifest.segments.iter().map(|s| s.name.clone()).collect();
        let mut bytes = 0;
        for n in &names {
            bytes += self.copy_segment(n, &mut std::io::sink())?;
        }
        self.check_gaps()?;
        Ok((names.len(), bytes))
    }

    /// Checks that every byte outside the header, the manifest and the segments is zero, as the writer leaves it: the
    /// spare room after the manifest, the space before each aligned segment and anything after the last one.
    ///
    /// # Security
    /// No hash covers these bytes and no reader uses them, so without this check somebody could hide data in a file, or
    /// add to it, that `verify` calls whole and a signature seems to cover (CWE-345, CWE-354, NIST SI-7). Added zeros are
    /// not told apart from the writer's own.
    ///
    /// # Errors
    /// [`PartitionError::Integrity`] with the first such byte's position.
    fn check_gaps(&self) -> Result<()> {
        // The header names the manifest's length; `from_file` checked it against the file.
        let mut f = &*self.file;
        let mut head = [0u8; HEADER_BYTES as usize];
        f.seek(SeekFrom::Start(0))?;
        f.read_exact(&mut head)?;
        let mut at = HEADER_BYTES + u64::from_le_bytes(head[16..24].try_into().expect("8 bytes"));
        let mut buf = vec![0u8; 64 << 10];
        let used = self.manifest.segments.iter().map(|s| {
            let stored = if s.is_compressed() {
                s.frames.iter().map(|f| f.n).sum()
            } else {
                s.length
            };
            (s.offset, s.offset + stored)
        });
        // In order and in bounds: `check_manifest`. The file's end is the end of the last gap.
        for (from, to) in used.chain([(self.file_len, self.file_len)]) {
            f.seek(SeekFrom::Start(at))?;
            while at < from {
                let n = (from - at).min(buf.len() as u64) as usize;
                f.read_exact(&mut buf[..n])?;
                if let Some(i) = buf[..n].iter().position(|b| *b != 0) {
                    return Err(PartitionError::Integrity(format!(
                        "byte {} of the file belongs to no segment and is not empty: something was added to the file",
                        at + i as u64
                    )));
                }
                at += n as u64;
            }
            at = to;
        }
        Ok(())
    }

    /// Total file length in bytes.
    pub fn file_len(&self) -> u64 {
        self.file_len
    }

    /// NXDB-38i: segment `name` as a [`LazySegment`]: its chunks are read and checked when first needed, through
    /// the same open file (so a file renamed over this one later is never mixed in; NXDB-58.11b: shared, not
    /// duplicated).
    ///
    /// Errors: no such segment, or a platform without positional reads.
    pub(crate) fn lazy_segment(&self, name: &str) -> Result<LazySegment> {
        let seg = self.segment(name).ok_or_else(|| invalid("no such segment"))?;
        if seg.is_compressed() {
            return Err(invalid("compressed segments are read through read_range, not lazily"));
        }
        if !cfg!(any(unix, windows)) {
            return Err(invalid("lazy segment reads are not supported on this platform"));
        }
        Ok(LazySegment {
            file: std::sync::Arc::clone(&self.file),
            offset: seg.offset,
            length: seg.length,
            chunk_bytes: self.manifest.chunk_bytes,
            hashes: seg.chunks.clone(),
            chunks: (0..seg.chunks.len()).map(|_| std::sync::OnceLock::new()).collect(),
        })
    }
}

/// NXDB-38i: one segment of an open partition, read chunk by chunk on demand. Each chunk is read once, its
/// SHA-256 checked against the (already verified) manifest, and kept; a chunk that fails stays failed. Shared
/// between threads (`&self` reads at a position, no shared file offset).
///
/// Security: identical guarantee to `read_range`: every byte returned belongs to a chunk whose SHA-256 matched
/// the manifest (NIST SI-7, CWE-345); ranges are checked against the segment length with checked arithmetic
/// (CWE-125, CWE-190); memory is bounded by the segment's length, itself capped by the caller (CWE-400).
pub(crate) struct LazySegment {
    /// The partition's open file, shared with its reader and the other segments (reads here are positional).
    file: std::sync::Arc<File>,
    /// File offset of the segment's first byte.
    offset: u64,
    length: u64,
    chunk_bytes: u64,
    /// Expected chunk hashes (hex), from the verified manifest.
    hashes: Vec<String>,
    chunks: Vec<std::sync::OnceLock<std::result::Result<std::sync::Arc<[u8]>, String>>>,
}

impl std::fmt::Debug for LazySegment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LazySegment")
            .field("length", &self.length)
            .field("chunks", &self.chunks.len())
            .field("loaded", &self.loaded_bytes())
            .finish()
    }
}

impl LazySegment {
    /// NXDB-58.11d: bytes `offset..offset + length` of `file` as a segment WITHOUT chunk hashes (the body's tail
    /// index: keyed blocks whose index hash comes from the file's own checked header). Only
    /// [`LazySegment::read_unverified`] works on it; [`LazySegment::read`] fails closed (no chunk to check).
    ///
    /// # Security
    /// The caller checks everything read against SHA-256 hashes it trusts (`body_kb::read_index` with the index
    /// hash, then each page and block against the index), as for any keyed-blocks read (NIST SI-7).
    pub(crate) fn unchunked(file: std::sync::Arc<File>, offset: u64, length: u64) -> LazySegment {
        LazySegment {
            file,
            offset,
            length,
            chunk_bytes: length.max(1),
            hashes: Vec::new(),
            chunks: Vec::new(),
        }
    }

    /// Segment length in bytes.
    pub(crate) fn len(&self) -> u64 {
        self.length
    }

    /// Bytes of the chunks read so far (RAM held by this segment).
    pub(crate) fn loaded_bytes(&self) -> usize {
        self.chunks
            .iter()
            .filter_map(|c| c.get().and_then(|r| r.as_ref().ok()).map(|b| b.len()))
            .sum()
    }

    /// Chunk `ci`, read and checked on first use.
    fn chunk(&self, ci: usize) -> std::result::Result<std::sync::Arc<[u8]>, String> {
        let cell = self.chunks.get(ci).ok_or("chunk out of range")?;
        cell.get_or_init(|| {
            let start = ci as u64 * self.chunk_bytes;
            let n = self.chunk_bytes.min(self.length - start) as usize;
            let mut buf = vec![0u8; n];
            read_exact_at(&self.file, &mut buf, self.offset + start).map_err(|e| format!("read failed: {e}"))?;
            // SECURITY: the chunk is used only when its SHA-256 matches the manifest (NIST SI-7, CWE-345).
            if !hex_eq(&leaf_hash(&buf), &self.hashes[ci]) {
                return Err(format!("segment chunk {ci} does not match its hash"));
            }
            Ok(std::sync::Arc::from(buf))
        })
        .clone()
    }

    /// Bytes `start..end` of the segment read from the file WITHOUT their chunk check (NXDB-58.11: keyed blocks
    /// carry finer hashes than the 64 KiB chunks, so hashing whole chunks to read 4 KiB is wasted).
    ///
    /// # Security
    /// The caller must check every byte returned against a SHA-256 that itself comes from the verified manifest
    /// (directly, or through bytes checked that way) before using it (NIST SI-7, CWE-345); `body_kb.rs` is the only
    /// caller. The range is checked against the segment length (CWE-125) and bounded by it (CWE-400).
    pub(crate) fn read_unverified(&self, start: u64, end: u64) -> std::result::Result<Vec<u8>, String> {
        if start > end || end > self.length {
            return Err("range past the end of the segment".into());
        }
        let mut buf = vec![0u8; (end - start) as usize];
        read_exact_at(&self.file, &mut buf, self.offset + start).map_err(|e| format!("read failed: {e}"))?;
        Ok(buf)
    }

    /// Bytes `start..end` of the segment, every chunk they touch checked.
    pub(crate) fn read(&self, start: u64, end: u64) -> std::result::Result<Vec<u8>, String> {
        if start > end || end > self.length {
            return Err("range past the end of the segment".into());
        }
        let mut out = Vec::with_capacity((end - start) as usize);
        if start == end {
            return Ok(out);
        }
        let cb = self.chunk_bytes;
        for ci in start / cb..=(end - 1) / cb {
            let c = self.chunk(ci as usize)?;
            let c_start = ci * cb;
            let from = (start.max(c_start) - c_start) as usize;
            let to = (end.min(c_start + c.len() as u64) - c_start) as usize;
            out.extend_from_slice(&c[from..to]);
        }
        Ok(out)
    }
}

/// Reads exactly `buf.len()` bytes at `pos` without moving a shared file offset (NXDB-38i).
#[cfg(unix)]
pub(crate) fn read_exact_at(f: &File, buf: &mut [u8], pos: u64) -> std::io::Result<()> {
    std::os::unix::fs::FileExt::read_exact_at(f, buf, pos)
}

/// Reads exactly `buf.len()` bytes at `pos` (Windows: `seek_read` may return fewer bytes, so it loops). `seek_read`
/// also moves the handle's file pointer, which the reader and its lazy segments share. That is harmless:
/// `PartitionReader` seeks to an explicit offset before every read, and every read here passes its own offset.
#[cfg(windows)]
pub(crate) fn read_exact_at(f: &File, mut buf: &mut [u8], mut pos: u64) -> std::io::Result<()> {
    while !buf.is_empty() {
        match std::os::windows::fs::FileExt::seek_read(f, buf, pos) {
            Ok(0) => return Err(std::io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => {
                buf = &mut buf[n..];
                pos += n as u64;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Platforms without positional reads: `lazy_segment` refuses before any read.
#[cfg(not(any(unix, windows)))]
pub(crate) fn read_exact_at(_f: &File, _buf: &mut [u8], _pos: u64) -> std::io::Result<()> {
    Err(std::io::ErrorKind::Unsupported.into())
}

/// Checks a parsed manifest against the file: format, chunk size, names, kinds, attributes, layout (aligned, in
/// bounds, sorted, not overlapping, not inside the header), chunk counts, segment roots and the partition root.
fn check_manifest(m: &Manifest, header_end: u64, file_len: u64) -> Result<()> {
    if m.format != FORMAT {
        return Err(invalid("unknown format name"));
    }
    if !(m.chunk_bytes.is_power_of_two() && (MIN_CHUNK..=MAX_CHUNK).contains(&m.chunk_bytes)) {
        return Err(invalid("chunk size out of range"));
    }
    if m.segments.len() > MAX_SEGMENTS {
        return Err(invalid("too many segments"));
    }
    if !valid_attrs(&m.attrs) {
        return Err(invalid("partition attributes out of bounds"));
    }
    let align = manifest_align(&m.attrs)?;
    let mut prev_end = header_end;
    let mut names = std::collections::BTreeSet::new();
    let mut leaves = Vec::with_capacity(m.segments.len());
    for s in &m.segments {
        if !valid_name(&s.name) || !names.insert(s.name.as_str()) {
            return Err(invalid("segment name not allowed or repeated"));
        }
        if !valid_attrs(&s.attrs) {
            return Err(invalid("segment attributes out of bounds"));
        }
        // Audit 2026-12-19 item 14: a compressed segment names the one codec, has one frame per chunk, and every
        // frame is in bounds (raw frames exactly the chunk; zstd frames 1..=max_frame); a raw one has no frames.
        let want_chunks = s.length.div_ceil(m.chunk_bytes);
        match s.attrs.get(CODEC_ATTR).map(String::as_str) {
            None if s.frames.is_empty() => {}
            Some(CODEC_ZSTD) if s.frames.len() as u64 == want_chunks => {
                for (i, f) in s.frames.iter().enumerate() {
                    let raw = m.chunk_bytes.min(s.length - i as u64 * m.chunk_bytes);
                    let ok = if f.z {
                        f.n >= 1 && f.n <= max_frame(m.chunk_bytes)
                    } else {
                        f.n == raw
                    };
                    if !ok || unhex32(&f.h).is_none() {
                        return Err(invalid("compressed frame out of bounds"));
                    }
                }
            }
            _ => return Err(invalid("segment codec or frames not allowed")),
        }
        let stored = s
            .frames
            .iter()
            .try_fold(0u64, |a, f| a.checked_add(f.n))
            .ok_or_else(|| invalid("segment overflow"))?;
        let stored = if s.frames.is_empty() { s.length } else { stored };
        let end = s
            .offset
            .checked_add(stored)
            .ok_or_else(|| invalid("segment overflow"))?;
        if s.offset % align != 0 || s.offset < prev_end || end > file_len {
            return Err(invalid("segment layout out of bounds or overlapping"));
        }
        prev_end = end;
        if s.chunks.len() as u64 != want_chunks {
            return Err(invalid("chunk count does not match the segment length"));
        }
        let leaves_s: Vec<[u8; 32]> = s
            .chunks
            .iter()
            .map(|c| unhex32(c).ok_or_else(|| invalid("bad chunk hash")))
            .collect::<Result<_>>()?;
        let root = merkle_root(&leaves_s);
        if !hex_eq(&root, &s.root) {
            return Err(PartitionError::Integrity(
                "segment root does not match its chunks".into(),
            ));
        }
        leaves.push(segment_leaf(s, &root));
    }
    if !hex_eq(&partition_root(&leaves, m.chunk_bytes, &m.attrs), &m.root) {
        return Err(PartitionError::Integrity(
            "partition root does not match its segments".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A program that holds the old file for a moment delays the replacement instead of failing it, and a missing
    /// source still fails at once.
    #[cfg(windows)]
    #[test]
    fn rename_waits_for_a_file_that_is_held_for_a_moment() {
        use std::os::windows::fs::OpenOptionsExt;
        let d = std::env::temp_dir().join(format!("nxdb-rename-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let (from, to) = (d.join("new"), d.join("old"));
        std::fs::write(&from, b"new").unwrap();
        std::fs::write(&to, b"old").unwrap();
        // share_mode(0): nobody else may open, rename or replace the file while this handle lives.
        let held = std::fs::OpenOptions::new().read(true).share_mode(0).open(&to).unwrap();
        assert!(std::fs::rename(&from, &to).is_err(), "the handle does not block, so the test proves nothing");
        let t = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(200));
            drop(held);
        });
        rename_atomic(&from, &to).unwrap();
        t.join().unwrap();
        assert_eq!(std::fs::read(&to).unwrap(), b"new");
        let start = std::time::Instant::now();
        assert!(rename_atomic(&from, &to).is_err());
        assert!(start.elapsed() < std::time::Duration::from_secs(1));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn manifest_shortcuts_equal_the_serializer() {
        // NXDB-58.11b: the bytes the roots hash must not change.
        for k in [
            SegmentKind::Extent,
            SegmentKind::Postings,
            SegmentKind::Vectors,
            SegmentKind::Graph,
            SegmentKind::Spatial,
            SegmentKind::Table,
            SegmentKind::Cache,
            SegmentKind::Tool,
            SegmentKind::Meta,
        ] {
            assert_eq!(kind_json(k), serde_json::to_string(&k).unwrap());
        }
        assert_eq!(
            &*attrs_bytes(&BTreeMap::new()),
            &serde_json::to_vec(&BTreeMap::<String, String>::new()).unwrap()[..]
        );
        let mut a = BTreeMap::new();
        a.insert("k".to_string(), "v\"x".to_string());
        assert_eq!(&*attrs_bytes(&a), &serde_json::to_vec(&a).unwrap()[..]);
        let d: [u8; 32] = Sha256::digest(b"x").into();
        let h = hex(&d);
        assert_eq!(unhex32(&h), Some(d));
        assert!(hex_eq(&d, &h));
        assert!(!hex_eq(&d, &h.to_uppercase()));
        assert!(!hex_eq(&d, &h[..62]));
        assert_eq!(unhex32(&h.to_uppercase()), None);
        assert_eq!(unhex32(&h[..63]), None);
        assert_eq!(unhex32(&format!("{}g", &h[..63])), None);
        assert_eq!(unhex32(&format!("{}+", &h[..63])), None);
    }

    #[test]
    fn hex_is_lowercase_two_digits_per_byte() {
        let all: Vec<u8> = (0..=255).collect();
        let want: String = all.iter().map(|x| format!("{x:02x}")).collect();
        assert_eq!(hex(&all), want);
        assert_eq!(hex(&[]), "");
    }

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nxdb-part-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn sample(dest: &Path) -> (Vec<u8>, Vec<u8>) {
        let a: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        let b: Vec<u8> = b"hello partition".to_vec();
        let mut w = PartitionWriter::create(dest, MIN_CHUNK, 1 << 20).unwrap();
        w.set_attr("source", "test");
        let attrs = BTreeMap::from([("ggml_type".to_string(), "q4_k".to_string())]);
        w.add_segment(
            "tensor/blk.0.w",
            SegmentKind::Extent,
            attrs,
            &mut a.as_slice(),
            a.len() as u64,
        )
        .unwrap();
        w.add_segment(
            "docs/readme",
            SegmentKind::Table,
            BTreeMap::new(),
            &mut b.as_slice(),
            b.len() as u64,
        )
        .unwrap();
        w.add_segment("empty", SegmentKind::Meta, BTreeMap::new(), &mut [].as_slice(), 0)
            .unwrap();
        w.finish().unwrap();
        (a, b)
    }

    /// NXDB-58.33c: a partition with 64-byte segment alignment is small, reads and verifies; the alignment is
    /// bounded, fixed before the first segment, and checked by readers against the layout.
    #[test]
    fn compact_alignment_round_trips_and_is_checked() {
        let d = tmpdir("align");
        let p = d.join("c.nxdbp");
        let mut w = PartitionWriter::create(&p, MIN_CHUNK, 1024).unwrap();
        for bad in [0, 32, 100, 8192] {
            assert!(w.set_segment_align(bad).is_err(), "{bad}");
        }
        w.set_segment_align(64).unwrap();
        // A caller attribute cannot change the recorded alignment.
        w.set_attr(SEGMENT_ALIGN_ATTR, "4096");
        for (i, n) in [3usize, 181, 0, 2833].iter().enumerate() {
            let v = vec![i as u8 + 1; *n];
            w.add_segment(
                &format!("s{i}"),
                SegmentKind::Table,
                BTreeMap::new(),
                &mut v.as_slice(),
                *n as u64,
            )
            .unwrap();
        }
        assert!(w.set_segment_align(128).is_err(), "after a segment");
        w.finish().unwrap();
        let len = std::fs::metadata(&p).unwrap().len();
        assert!(len < 8192, "{len}");
        let mut r = PartitionReader::open(&p).unwrap();
        r.verify_all().unwrap();
        assert_eq!(
            r.manifest().attrs.get(SEGMENT_ALIGN_ATTR).map(String::as_str),
            Some("64")
        );
        for (i, n) in [3usize, 181, 0, 2833].iter().enumerate() {
            let e = r.segment(&format!("s{i}")).unwrap().clone();
            assert_eq!(e.offset % 64, 0);
            assert_eq!(e.length, *n as u64);
        }
        // Default writers keep 4 KiB alignment and record no attribute.
        let q = d.join("a.nxdbp");
        sample(&q);
        assert!(!PartitionReader::open(&q)
            .unwrap()
            .manifest()
            .attrs
            .contains_key(SEGMENT_ALIGN_ATTR));
        // Readers refuse a named alignment out of range or not matching the layout.
        assert!(manifest_align(&BTreeMap::from([(SEGMENT_ALIGN_ATTR.to_string(), "48".to_string())])).is_err());
        assert!(manifest_align(&BTreeMap::from([(SEGMENT_ALIGN_ATTR.to_string(), "064".to_string())])).is_err());
        assert_eq!(manifest_align(&BTreeMap::new()).unwrap(), ALIGN);
        let mut m = PartitionReader::open(&p).unwrap().manifest().clone();
        m.attrs.insert(SEGMENT_ALIGN_ATTR.to_string(), "4096".to_string());
        assert!(check_manifest(&m, 24, len).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn round_trip_and_ranges_are_verified() {
        let d = tmpdir("rt");
        let p = d.join("x.nxdbp");
        let (a, b) = sample(&p);
        let mut r = PartitionReader::open(&p).unwrap();
        assert_eq!(r.manifest().segments.len(), 3);
        assert_eq!(r.segment("tensor/blk.0.w").unwrap().offset % ALIGN, 0);
        // A range across a chunk boundary (64 KiB chunks).
        let got = r.read_range("tensor/blk.0.w", 65_000, 2_000, 1 << 20).unwrap();
        assert_eq!(got, a[65_000..67_000]);
        let mut all = Vec::new();
        r.copy_segment("docs/readme", &mut all).unwrap();
        assert_eq!(all, b);
        assert_eq!(r.read_range("empty", 0, 0, 1).unwrap(), Vec::<u8>::new());
        assert_eq!(r.verify_all().unwrap(), (3, a.len() as u64 + b.len() as u64));
        assert!(r.read_range("tensor/blk.0.w", 299_999, 2, 10).is_err(), "past the end");
        assert!(r.read_range("tensor/blk.0.w", 0, 1000, 10).is_err(), "above max_len");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn replacing_writer_swaps_the_file_in_one_step() {
        // NXDB-38b: `create_replacing` writes a temp file and renames it over the destination (edits and cache
        // files); `create` still never overwrites.
        let d = tmpdir("replace");
        let p = d.join("x.nxdbp");
        let write = |w: &mut PartitionWriter, body: &[u8]| {
            w.add_segment(
                "docs/a",
                SegmentKind::Meta,
                BTreeMap::new(),
                &mut &body[..],
                body.len() as u64,
            )
            .unwrap();
        };
        let mut w = PartitionWriter::create_replacing(&p, MIN_CHUNK, 4096).unwrap();
        write(&mut w, b"first");
        let m1 = w.finish().unwrap();
        assert!(PartitionWriter::create(&p, MIN_CHUNK, 4096).is_err());
        let mut w = PartitionWriter::create_replacing(&p, MIN_CHUNK, 4096).unwrap();
        write(&mut w, b"second");
        let m2 = w.finish().unwrap();
        assert_ne!(m1.root, m2.root);
        let mut r = PartitionReader::open(&p).unwrap();
        assert_eq!(r.manifest().root, m2.root);
        assert_eq!(r.read_range("docs/a", 0, 6, 64).unwrap(), b"second");
        // No temp file is left behind; an abandoned writer removes its temp file and keeps the old file.
        let w = PartitionWriter::create_replacing(&p, MIN_CHUNK, 4096).unwrap();
        drop(w);
        let names: Vec<_> = std::fs::read_dir(&d).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names, vec![std::ffi::OsString::from("x.nxdbp")]);
        assert_eq!(PartitionReader::open(&p).unwrap().manifest().root, m2.root);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn flipped_data_byte_is_caught_on_read() {
        let d = tmpdir("flip");
        let p = d.join("x.nxdbp");
        sample(&p);
        let off = PartitionReader::open(&p)
            .unwrap()
            .segment("tensor/blk.0.w")
            .unwrap()
            .offset
            + 70_000;
        let mut bytes = std::fs::read(&p).unwrap();
        bytes[off as usize] ^= 0x01;
        std::fs::write(&p, &bytes).unwrap();
        let mut r = PartitionReader::open(&p).unwrap(); // manifest still consistent
        assert!(
            r.read_range("tensor/blk.0.w", 0, 100, 1 << 20).is_ok(),
            "chunk 0 untouched"
        );
        assert!(matches!(
            r.read_range("tensor/blk.0.w", 69_000, 2_000, 1 << 20),
            Err(PartitionError::Integrity(_))
        ));
        assert!(r.verify_all().is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Findings of 2026-12-26, 40: bytes that no segment covers were not looked at, so a file could carry anything
    /// after its last chunk, or in the room kept for the manifest, and still be called whole.
    #[test]
    fn bytes_outside_the_segments_are_found() {
        let d = tmpdir("gaps");
        let p = d.join("x.nxdbp");
        sample(&p);
        let good = std::fs::read(&p).unwrap();
        let (gap, first) = {
            let mut r = PartitionReader::open(&p).unwrap();
            r.verify_all().unwrap();
            let s = &r.manifest().segments;
            (s[0].offset + s[0].length, s[0].offset)
        };
        assert!(gap < PartitionReader::open(&p).unwrap().manifest().segments[1].offset);
        for at in [first as usize - 1, gap as usize, good.len()] {
            let mut bad = good.clone();
            if at == bad.len() {
                bad.extend_from_slice(b"hidden");
            } else {
                bad[at] = b'h';
            }
            std::fs::write(&p, &bad).unwrap();
            let mut r = PartitionReader::open(&p).unwrap();
            let e = r.verify_all().unwrap_err().to_string();
            assert!(e.contains(&format!("byte {at} ")), "{e}");
        }
        // Zeros at the end carry nothing.
        let mut longer = good.clone();
        longer.extend_from_slice(&[0; 100]);
        std::fs::write(&p, &longer).unwrap();
        PartitionReader::open(&p).unwrap().verify_all().unwrap();
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn long_ranges_are_checked_in_parallel_with_the_same_result() {
        // NXDB-36: ranges of 8+ chunks take the parallel path; it must return the same bytes and catch the same
        // changed chunk as the sequential path.
        let d = tmpdir("par");
        let p = d.join("x.nxdbp");
        let a: Vec<u8> = (0..(40 * MIN_CHUNK as u32 + 123)).map(|i| (i % 249) as u8).collect();
        let mut w = PartitionWriter::create(&p, MIN_CHUNK, 1 << 20).unwrap();
        w.add_segment(
            "big",
            SegmentKind::Extent,
            BTreeMap::new(),
            &mut a.as_slice(),
            a.len() as u64,
        )
        .unwrap();
        w.finish().unwrap();
        let mut r = PartitionReader::open(&p).unwrap();
        let cb = MIN_CHUNK as usize;
        for (off, len) in [
            (0, a.len()),
            (cb - 7, 9 * cb),
            (3 * cb, 8 * cb),
            (5, a.len() - 5),
            (cb * 30 + 1, 10 * cb),
        ] {
            let got = r.read_range("big", off as u64, len as u64, 1 << 30).unwrap();
            assert_eq!(got, a[off..off + len], "{off} {len}");
        }
        let seg_off = r.segment("big").unwrap().offset as usize;
        let mut bytes = std::fs::read(&p).unwrap();
        bytes[seg_off + 13 * cb + 99] ^= 0x01;
        std::fs::write(&p, &bytes).unwrap();
        let mut r = PartitionReader::open(&p).unwrap();
        match r.read_range("big", 0, a.len() as u64, 1 << 30) {
            Err(PartitionError::Integrity(m)) => assert!(m.contains("chunk 13 "), "{m}"),
            other => panic!("changed chunk not caught: {:?}", other.map(|v| v.len())),
        }
        // A long range that avoids the changed chunk still reads.
        assert!(r.read_range("big", 14 * cb as u64, 10 * cb as u64, 1 << 30).is_ok());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn tampered_manifest_is_refused() {
        let d = tmpdir("tamper");
        let p = d.join("x.nxdbp");
        sample(&p);
        let bytes = std::fs::read(&p).unwrap();
        let mlen = u64::from_le_bytes(bytes[16..24].try_into().unwrap()) as usize;
        let json = String::from_utf8(bytes[24..24 + mlen].to_vec()).unwrap();
        // Same length edits so the header stays valid: rename a segment, change its kind, edit a segment attribute,
        // edit a partition attribute.
        for (from, to) in [
            ("docs/readme", "docs/readmf"),
            ("\"table\"", "\"graph\""),
            ("\"q4_k\"", "\"q8_0\""),
            ("\"test\"", "\"tost\""),
        ] {
            let edited = json.replacen(from, to, 1);
            assert_eq!(edited.len(), json.len());
            let mut b2 = bytes.clone();
            b2[24..24 + mlen].copy_from_slice(edited.as_bytes());
            let q = d.join("t.nxdbp");
            std::fs::write(&q, &b2).unwrap();
            assert!(
                matches!(PartitionReader::open(&q), Err(PartitionError::Integrity(_))),
                "{from}"
            );
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn hostile_headers_and_names_are_refused() {
        let d = tmpdir("hostile");
        let q = d.join("h.nxdbp");
        let mut b = Vec::new();
        b.extend_from_slice(&MAGIC);
        b.extend_from_slice(&VERSION.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&(u64::MAX).to_le_bytes());
        std::fs::write(&q, &b).unwrap();
        assert!(PartitionReader::open(&q).is_err(), "huge manifest length");
        std::fs::write(&q, b"NOTAPART").unwrap();
        assert!(PartitionReader::open(&q).is_err(), "short / bad magic");
        for bad in [
            "",
            "../x",
            "a/../b",
            "/abs",
            "a//b",
            "sp ace",
            "new\nline",
            &"x".repeat(300),
        ] {
            assert!(!valid_name(bad), "{bad:?}");
        }
        assert!(valid_name("tensor/blk.0.ffn_down.weight"));
        // Writer refuses to overwrite and refuses bad chunk sizes.
        let p = d.join("x.nxdbp");
        sample(&p);
        assert!(PartitionWriter::create(&p, MIN_CHUNK, 4096).is_err());
        assert!(PartitionWriter::create(&d.join("y"), 1000, 4096).is_err());
        // No temp file is left behind by a dropped writer.
        {
            let _w = PartitionWriter::create(&d.join("z.nxdbp"), MIN_CHUNK, 4096).unwrap();
        }
        let left: Vec<_> = std::fs::read_dir(&d)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name())
            .collect();
        assert_eq!(left.len(), 2, "{left:?}"); // h.nxdbp + x.nxdbp
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn merkle_root_is_domain_separated() {
        let a = leaf_hash(b"a");
        let b = leaf_hash(b"b");
        assert_ne!(merkle_root(&[a, b]), merkle_root(&[b, a]));
        assert_eq!(merkle_root(&[a]), a);
        // A node hash cannot be passed off as a leaf of the concatenated bytes.
        let mut cat = a.to_vec();
        cat.extend_from_slice(&b);
        assert_ne!(merkle_root(&[a, b]), leaf_hash(&cat));
    }

    /// Audit 2026-12-19 item 14: compressed segments read back byte-identical, keep the raw chunk hashes and roots,
    /// mix zstd and raw frames, and refuse every kind of tampering before or after the decoder.
    #[test]
    fn compressed_segments_round_trip_and_refuse_tampering() {
        let d = tmpdir("codec");
        // Text-like data (compresses) then pseudo-random data (stays raw), 5 chunks in all.
        let mut data: Vec<u8> = (0..150_000u32)
            .map(|i| b"the quick brown fox "[(i % 20) as usize])
            .collect();
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..170_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            data.push(x as u8);
        }
        let write = |name: &str, codec: Option<Codec>| -> PathBuf {
            let p = d.join(name);
            let mut w = PartitionWriter::create(&p, MIN_CHUNK, 1 << 16).unwrap();
            w.set_codec(codec).unwrap();
            w.add_segment(
                "docs/jsonl",
                SegmentKind::Table,
                BTreeMap::new(),
                &mut &data[..],
                data.len() as u64,
            )
            .unwrap();
            w.finish().unwrap();
            p
        };
        let raw_p = write("raw.nxdbp", None);
        let z_p = write("z.nxdbp", Some(Codec::Zstd(3)));
        let raw = PartitionReader::open(&raw_p).unwrap();
        let mut z = PartitionReader::open(&z_p).unwrap();
        let (rs, zs) = (
            raw.segment("docs/jsonl").unwrap().clone(),
            z.segment("docs/jsonl").unwrap().clone(),
        );
        // Same chunk hashes and segment root; the codec attribute changes the partition root.
        assert_eq!(
            (rs.chunks.clone(), rs.root.clone()),
            (zs.chunks.clone(), zs.root.clone())
        );
        assert!(rs.frames.is_empty() && zs.is_compressed() && zs.frames.len() == 5);
        assert!(zs.frames[0].z && !zs.frames[4].z, "{:?}", zs.frames);
        assert!(std::fs::metadata(&z_p).unwrap().len() < std::fs::metadata(&raw_p).unwrap().len());
        // A raw manifest has no frames key at all (byte-identical to the format before codecs).
        assert!(!serde_json::to_string(raw.manifest()).unwrap().contains("frames"));
        // Reads: whole, straddling, tail.
        let mut all = Vec::new();
        z.copy_segment("docs/jsonl", &mut all).unwrap();
        assert_eq!(all, data);
        for (o, l) in [
            (0u64, 10u64),
            (65_530, 20),
            (140_000, 90_000),
            (data.len() as u64 - 7, 7),
        ] {
            assert_eq!(
                z.read_range("docs/jsonl", o, l, 1 << 20).unwrap(),
                data[o as usize..(o + l) as usize]
            );
        }
        assert_eq!(z.verify_all().unwrap().1, data.len() as u64);
        assert!(z.lazy_segment("docs/jsonl").is_err());
        assert!(crate::partition_map::VerifiedMap::open(&z_p)
            .unwrap()
            .slice("docs/jsonl", 0, 1)
            .is_err());
        // Tamper: one byte inside the first (zstd) frame -> frame hash refused before decoding.
        let mut b = std::fs::read(&z_p).unwrap();
        b[zs.offset as usize + 3] ^= 1;
        std::fs::write(d.join("t1.nxdbp"), &b).unwrap();
        let mut t1 = PartitionReader::open(&d.join("t1.nxdbp")).unwrap();
        assert!(matches!(
            t1.read_range("docs/jsonl", 0, 1, 10),
            Err(PartitionError::Integrity(_))
        ));
        assert!(t1.verify_all().is_err());
        // The codec attribute is reserved for the writer.
        let mut w = PartitionWriter::create(&d.join("bad.nxdbp"), MIN_CHUNK, 4096).unwrap();
        let mut a = BTreeMap::new();
        a.insert(CODEC_ATTR.to_string(), CODEC_ZSTD.to_string());
        assert!(w.add_segment("x", SegmentKind::Table, a, &mut &b"abc"[..], 3).is_err());
        assert!(w.set_codec(Some(Codec::Zstd(0))).is_err() && w.set_codec(Some(Codec::Zstd(20))).is_err());
    }

    /// A manifest whose frames disagree with the codec attribute or the bounds is refused at open.
    #[test]
    fn compressed_manifest_rules_are_checked_at_open() {
        let base = SegmentEntry {
            name: "s".into(),
            kind: SegmentKind::Table,
            offset: 4096,
            length: 100,
            chunks: vec![hex(&leaf_hash(&[0u8; 100]))],
            root: String::new(),
            attrs: BTreeMap::new(),
            frames: Vec::new(),
        };
        let mk = |e: &SegmentEntry| {
            let mut e = e.clone();
            let l = unhex32(&e.chunks[0]).unwrap();
            e.root = hex(&merkle_root(&[l]));
            let leaf = segment_leaf(&e, &merkle_root(&[l]));
            Manifest {
                format: FORMAT.into(),
                chunk_bytes: MIN_CHUNK,
                root: hex(&partition_root(&[leaf], MIN_CHUNK, &BTreeMap::new())),
                segments: vec![e],
                attrs: BTreeMap::new(),
            }
        };
        assert!(check_manifest(&mk(&base), 100, 1 << 20).is_ok());
        let fr = |n: u64, z: bool| Frame {
            n,
            z,
            h: "0".repeat(64),
        };
        let mut zattr = base.clone();
        zattr.attrs.insert(CODEC_ATTR.into(), CODEC_ZSTD.into());
        // codec without frames; frames without codec; unknown codec; raw frame of the wrong size; oversized frame.
        let mut c1 = zattr.clone();
        c1.frames.clear();
        let mut c2 = base.clone();
        c2.frames = vec![fr(100, false)];
        let mut c3 = zattr.clone();
        c3.attrs.insert(CODEC_ATTR.into(), "lz77".into());
        c3.frames = vec![fr(10, true)];
        let mut c4 = zattr.clone();
        c4.frames = vec![fr(99, false)];
        let mut c5 = zattr.clone();
        c5.frames = vec![fr(max_frame(MIN_CHUNK) + 1, true)];
        for (i, e) in [c1, c2, c3, c4, c5].iter().enumerate() {
            assert!(check_manifest(&mk(e), 100, 1 << 20).is_err(), "case {i}");
        }
        let mut ok = zattr.clone();
        ok.frames = vec![fr(40, true)];
        assert!(check_manifest(&mk(&ok), 100, 1 << 20).is_ok());
    }
}

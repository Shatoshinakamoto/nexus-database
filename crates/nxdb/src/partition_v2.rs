// =============================================================================
// File: crates/nxdb/src/partition_v2.rs
// Purpose: HWOPT-17 — `nxdb-partition-v2` compact binary manifest format storing
//          raw `[u8; 32]` SHA-256 chunk/segment/partition hashes instead of
//          64-byte hex JSON strings (>2x smaller chunk tables), plus read-mostly
//          weight chunk presets (`1 MiB` and `4 MiB`).
//          Computes the exact same domain-separated Merkle tree as
//          `nxdb-partition-v1` (`partition.rs`) so manifests convert losslessly
//          with identical partition roots.
// Security controls:
//   - Hard caps on manifest size, segments, chunks/segment, name & attr lengths
//     (CWE-400, CWE-1284).
//   - Checked arithmetic on all offsets, lengths, and cursor advances (CWE-190).
//   - Rejects wrong magic/version/flags, unknown SegmentKind, non-power-of-two
//     chunk sizes, duplicate/unsorted names or attr keys, trailing bytes, and
//     any Merkle root mismatch (CWE-20, CWE-345, NIST SI-7).
//   - Atomic no-clobber write (`create_new` + `sync_all` + `hard_link`) and
//     symlink/reparse check on read/write paths (CWE-59, CWE-367).
// Dependencies: sha2 (existing), crate::partition (pure hash/types reuse). Zero new deps.
// =============================================================================

use crate::partition::{
    hex, invalid, leaf_hash_pub, merkle_root, unhex32, Frame, Manifest, PartitionError, SegmentEntry, SegmentKind,
    ALIGN, DEFAULT_CHUNK, MAX_ATTRS, MAX_ATTR_BYTES, MAX_CHUNK, MAX_MANIFEST_BYTES, MAX_NAME_BYTES, MAX_SEGMENTS,
    MIN_CHUNK,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// File magic for compact binary partition manifests.
pub const MAGIC_V2: [u8; 8] = *b"NXDBPRT2";
/// Header format version.
pub const VERSION_V2: u32 = 2;
/// Format label.
pub const FORMAT_V2: &str = "nxdb-partition-v2";
/// Fixed file header size: magic(8) + version(4) + flags(4) + manifest_len(8).
pub const HEADER_BYTES_V2: u64 = 24;
/// Upper bound on chunks per segment accepted during binary decoding (CWE-400).
pub const MAX_CHUNKS_PER_SEG: usize = 1_048_576;

/// Read-mostly chunk preset: fine-grained 64 KiB (document stores).
pub const CHUNK_SMALL_64K: u64 = 64 << 10;
/// Read-mostly chunk preset: balanced 1 MiB (default weights / mixed).
pub const CHUNK_WEIGHT_1M: u64 = DEFAULT_CHUNK;
/// Read-mostly chunk preset: coarse 4 MiB (read-mostly bulk weights; 16x fewer hashes than 64 KiB).
pub const CHUNK_WEIGHT_4M: u64 = 4 << 20;

/// Compact compressed-frame descriptor storing a raw `[u8; 32]` SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameV2 {
    pub n: u64,
    pub z: bool,
    pub h: [u8; 32],
}

/// Compact segment entry storing raw `[u8; 32]` SHA-256 digests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentEntryV2 {
    pub name: String,
    pub kind: SegmentKind,
    pub offset: u64,
    pub length: u64,
    pub chunks: Vec<[u8; 32]>,
    pub root: [u8; 32],
    pub attrs: BTreeMap<String, String>,
    pub frames: Vec<FrameV2>,
}

/// Compact binary manifest (`nxdb-partition-v2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestV2 {
    pub chunk_bytes: u64,
    pub segments: Vec<SegmentEntryV2>,
    pub root: [u8; 32],
    pub attrs: BTreeMap<String, String>,
}

impl SegmentEntryV2 {
    /// Bytes this segment occupies on disk (raw length or sum of frame sizes).
    pub fn stored_len(&self) -> Option<u64> {
        if self.frames.is_empty() {
            Some(self.length)
        } else {
            self.frames.iter().try_fold(0u64, |acc, f| acc.checked_add(f.n))
        }
    }
}

fn kind_to_tag(k: SegmentKind) -> u8 {
    match k {
        SegmentKind::Extent => 0,
        SegmentKind::Postings => 1,
        SegmentKind::Vectors => 2,
        SegmentKind::Graph => 3,
        SegmentKind::Spatial => 4,
        SegmentKind::Table => 5,
        SegmentKind::Cache => 6,
        SegmentKind::Tool => 7,
        SegmentKind::Meta => 8,
    }
}

fn tag_to_kind(tag: u8) -> Result<SegmentKind, PartitionError> {
    match tag {
        0 => Ok(SegmentKind::Extent),
        1 => Ok(SegmentKind::Postings),
        2 => Ok(SegmentKind::Vectors),
        3 => Ok(SegmentKind::Graph),
        4 => Ok(SegmentKind::Spatial),
        5 => Ok(SegmentKind::Table),
        6 => Ok(SegmentKind::Cache),
        7 => Ok(SegmentKind::Tool),
        8 => Ok(SegmentKind::Meta),
        _ => Err(invalid("unknown segment kind tag")),
    }
}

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

fn attrs_canonical_json(a: &BTreeMap<String, String>) -> std::borrow::Cow<'static, [u8]> {
    if a.is_empty() {
        std::borrow::Cow::Borrowed(b"{}")
    } else {
        std::borrow::Cow::Owned(serde_json::to_vec(a).unwrap_or_default())
    }
}

/// Computes the v1-identical segment leaf hash:
/// `SHA-256(0x02 || kind_json || 0 || name || 0 || length_le || seg_root || attrs_json)`.
pub fn segment_leaf_v2(e: &SegmentEntryV2, seg_root: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([2u8]);
    h.update(kind_json(e.kind).as_bytes());
    h.update([0u8]);
    h.update(e.name.as_bytes());
    h.update([0u8]);
    h.update(e.length.to_le_bytes());
    h.update(seg_root);
    h.update(attrs_canonical_json(&e.attrs));
    h.finalize().into()
}

/// Computes the v1-identical partition root hash:
/// `SHA-256(0x03 || merkle_root(seg_leaves) || chunk_bytes_le || attrs_json)`.
pub fn partition_root_v2(seg_leaves: &[[u8; 32]], chunk_bytes: u64, attrs: &BTreeMap<String, String>) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([3u8]);
    h.update(merkle_root(seg_leaves));
    h.update(chunk_bytes.to_le_bytes());
    h.update(attrs_canonical_json(attrs));
    h.finalize().into()
}

fn valid_chunk_size(chunk_bytes: u64) -> bool {
    chunk_bytes.is_power_of_two() && (MIN_CHUNK..=MAX_CHUNK).contains(&chunk_bytes)
}

fn validate_name(name: &str) -> Result<(), PartitionError> {
    if name.is_empty() || name.len() > MAX_NAME_BYTES {
        return Err(invalid("segment name length out of range"));
    }
    let ok = name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/'));
    if !ok || name.contains("..") || name.starts_with('/') {
        return Err(invalid("segment name contains disallowed characters"));
    }
    Ok(())
}

fn validate_attrs(attrs: &BTreeMap<String, String>) -> Result<(), PartitionError> {
    if attrs.len() > MAX_ATTRS {
        return Err(invalid("too many attributes"));
    }
    for (k, v) in attrs {
        if k.is_empty() || k.len() > MAX_ATTR_BYTES || v.len() > MAX_ATTR_BYTES {
            return Err(invalid("attribute key or value length out of range"));
        }
    }
    Ok(())
}

/// Estimated manifest size in bytes for a single-segment or multi-segment v2 file.
/// Uses `32 B` per raw chunk hash (plus `0` quoting/comma overhead).
pub fn manifest_room_v2(base: u64, data_bytes: u64, chunk_bytes: u64) -> u64 {
    let hashes = data_bytes.div_ceil(chunk_bytes.max(1)).saturating_mul(32);
    base.saturating_add(hashes).min(MAX_MANIFEST_BYTES)
}

/// Converts a `nxdb-partition-v1` [`Manifest`] losslessly into [`ManifestV2`].
/// Fails closed if any hex digest is malformed or counts/roots disagree.
pub fn from_v1_manifest(m: &Manifest) -> Result<ManifestV2, PartitionError> {
    if !valid_chunk_size(m.chunk_bytes) {
        return Err(invalid("chunk_bytes must be a power of two in allowed range"));
    }
    if m.segments.len() > MAX_SEGMENTS {
        return Err(invalid("too many segments"));
    }
    validate_attrs(&m.attrs)?;
    let root = unhex32(&m.root).ok_or_else(|| invalid("bad partition root hex"))?;
    let mut segments = Vec::with_capacity(m.segments.len());
    for s in &m.segments {
        validate_name(&s.name)?;
        validate_attrs(&s.attrs)?;
        if s.chunks.len() > MAX_CHUNKS_PER_SEG {
            return Err(invalid("too many chunks in segment"));
        }
        let seg_root = unhex32(&s.root).ok_or_else(|| invalid("bad segment root hex"))?;
        let mut chunks = Vec::with_capacity(s.chunks.len());
        for c in &s.chunks {
            chunks.push(unhex32(c).ok_or_else(|| invalid("bad chunk hash hex"))?);
        }
        let mut frames = Vec::with_capacity(s.frames.len());
        for f in &s.frames {
            let h = unhex32(&f.h).ok_or_else(|| invalid("bad frame hash hex"))?;
            frames.push(FrameV2 { n: f.n, z: f.z, h });
        }
        segments.push(SegmentEntryV2 {
            name: s.name.clone(),
            kind: s.kind,
            offset: s.offset,
            length: s.length,
            chunks,
            root: seg_root,
            attrs: s.attrs.clone(),
            frames,
        });
    }
    let out = ManifestV2 {
        chunk_bytes: m.chunk_bytes,
        segments,
        root,
        attrs: m.attrs.clone(),
    };
    verify_manifest_v2(&out)?;
    Ok(out)
}

/// Converts a [`ManifestV2`] back to a `nxdb-partition-v1` [`Manifest`] with identical Merkle root.
pub fn to_v1_manifest(m: &ManifestV2) -> Result<Manifest, PartitionError> {
    verify_manifest_v2(m)?;
    let segments = m
        .segments
        .iter()
        .map(|s| SegmentEntry {
            name: s.name.clone(),
            kind: s.kind,
            offset: s.offset,
            length: s.length,
            chunks: s.chunks.iter().map(|h| hex(h)).collect(),
            root: hex(&s.root),
            attrs: s.attrs.clone(),
            frames: s
                .frames
                .iter()
                .map(|f| Frame {
                    n: f.n,
                    z: f.z,
                    h: hex(&f.h),
                })
                .collect(),
        })
        .collect();
    Ok(Manifest {
        format: crate::partition::FORMAT.to_string(),
        chunk_bytes: m.chunk_bytes,
        segments,
        root: hex(&m.root),
        attrs: m.attrs.clone(),
    })
}

/// Validates structural caps, ordering, chunk counts, and every Merkle root.
pub fn verify_manifest_v2(m: &ManifestV2) -> Result<(), PartitionError> {
    if !valid_chunk_size(m.chunk_bytes) {
        return Err(invalid("chunk_bytes out of range or not power of two"));
    }
    if m.segments.len() > MAX_SEGMENTS {
        return Err(invalid("too many segments"));
    }
    validate_attrs(&m.attrs)?;

    let mut seg_leaves = Vec::with_capacity(m.segments.len());
    let mut prev_name: Option<&str> = None;
    for s in &m.segments {
        validate_name(&s.name)?;
        if let Some(prev) = prev_name {
            if s.name.as_str() <= prev {
                return Err(invalid("segments must be strictly sorted and unique by name"));
            }
        }
        prev_name = Some(s.name.as_str());
        validate_attrs(&s.attrs)?;
        let expected_chunks = if s.length == 0 {
            0
        } else {
            usize::try_from(s.length.div_ceil(m.chunk_bytes)).map_err(|_| invalid("chunk count overflow"))?
        };
        if s.chunks.len() != expected_chunks || s.chunks.len() > MAX_CHUNKS_PER_SEG {
            return Err(invalid("chunk hash count does not match segment length"));
        }
        if !s.frames.is_empty() && s.frames.len() != s.chunks.len() {
            return Err(invalid("frame count does not match chunk count"));
        }
        let seg_root = merkle_root(&s.chunks);
        if seg_root != s.root {
            return Err(PartitionError::Integrity("segment root mismatch".into()));
        }
        seg_leaves.push(segment_leaf_v2(s, &seg_root));
    }

    let root = partition_root_v2(&seg_leaves, m.chunk_bytes, &m.attrs);
    if root != m.root {
        return Err(PartitionError::Integrity("partition root mismatch".into()));
    }
    Ok(())
}

fn push_len_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), PartitionError> {
    let n = u32::try_from(bytes.len()).map_err(|_| invalid("field exceeds u32"))?;
    out.extend_from_slice(&n.to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn push_attrs(out: &mut Vec<u8>, attrs: &BTreeMap<String, String>) -> Result<(), PartitionError> {
    validate_attrs(attrs)?;
    let n = u16::try_from(attrs.len()).map_err(|_| invalid("too many attrs"))?;
    out.extend_from_slice(&n.to_le_bytes());
    for (k, v) in attrs {
        push_len_bytes(out, k.as_bytes())?;
        push_len_bytes(out, v.as_bytes())?;
    }
    Ok(())
}

/// Serializes a validated [`ManifestV2`] into the compact binary format with raw 32-byte hashes.
/// Layout:
/// - `MAGIC_V2 (8)` | `VERSION_V2: u32 LE` | `chunk_bytes: u64 LE` | `partition_root: [u8; 32]`
/// - `partition_attrs` (`u16 count`, sorted `(u32 klen, k, u32 vlen, v)`)
/// - `seg_count: u32 LE`, then per segment:
///   `kind: u8` | `name` | `offset: u64 LE` | `length: u64 LE` | `seg_root: [u8; 32]`
///   | `attrs` | `chunk_count: u32 LE` | `chunks: [u8; 32] * chunk_count`
///   | `frame_count: u32 LE` | `(n: u64 LE, z: u8, h: [u8; 32]) * frame_count`
pub fn encode_manifest_v2(m: &ManifestV2) -> Result<Vec<u8>, PartitionError> {
    verify_manifest_v2(m)?;
    let mut out = Vec::with_capacity(128 + m.segments.len() * 96);
    out.extend_from_slice(&MAGIC_V2);
    out.extend_from_slice(&VERSION_V2.to_le_bytes());
    out.extend_from_slice(&m.chunk_bytes.to_le_bytes());
    out.extend_from_slice(&m.root);
    push_attrs(&mut out, &m.attrs)?;
    let seg_count = u32::try_from(m.segments.len()).map_err(|_| invalid("segment count overflow"))?;
    out.extend_from_slice(&seg_count.to_le_bytes());
    for s in &m.segments {
        out.push(kind_to_tag(s.kind));
        push_len_bytes(&mut out, s.name.as_bytes())?;
        out.extend_from_slice(&s.offset.to_le_bytes());
        out.extend_from_slice(&s.length.to_le_bytes());
        out.extend_from_slice(&s.root);
        push_attrs(&mut out, &s.attrs)?;
        let c_count = u32::try_from(s.chunks.len()).map_err(|_| invalid("chunk count overflow"))?;
        out.extend_from_slice(&c_count.to_le_bytes());
        for c in &s.chunks {
            out.extend_from_slice(c);
        }
        let f_count = u32::try_from(s.frames.len()).map_err(|_| invalid("frame count overflow"))?;
        out.extend_from_slice(&f_count.to_le_bytes());
        for f in &s.frames {
            out.extend_from_slice(&f.n.to_le_bytes());
            out.push(u8::from(f.z));
            out.extend_from_slice(&f.h);
        }
    }
    if (out.len() as u64) > MAX_MANIFEST_BYTES {
        return Err(invalid("encoded manifest exceeds MAX_MANIFEST_BYTES"));
    }
    Ok(out)
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], PartitionError> {
        let end = self.pos.checked_add(n).ok_or_else(|| invalid("cursor overflow"))?;
        if end > self.buf.len() {
            return Err(invalid("truncated manifest"));
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn take_u8(&mut self) -> Result<u8, PartitionError> {
        Ok(self.take(1)?[0])
    }

    fn take_u16(&mut self) -> Result<u16, PartitionError> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn take_u32(&mut self) -> Result<u32, PartitionError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn take_u64(&mut self) -> Result<u64, PartitionError> {
        let b = self.take(8)?;
        let arr: [u8; 8] = b.try_into().map_err(|_| invalid("bad u64"))?;
        Ok(u64::from_le_bytes(arr))
    }

    fn take_hash(&mut self) -> Result<[u8; 32], PartitionError> {
        let b = self.take(32)?;
        let arr: [u8; 32] = b.try_into().map_err(|_| invalid("bad hash"))?;
        Ok(arr)
    }

    fn take_string(&mut self, max_len: usize) -> Result<String, PartitionError> {
        let n = usize::try_from(self.take_u32()?).map_err(|_| invalid("string len overflow"))?;
        if n > max_len {
            return Err(invalid("string field exceeds limit"));
        }
        let b = self.take(n)?;
        std::str::from_utf8(b)
            .map(str::to_owned)
            .map_err(|_| invalid("invalid utf-8 in manifest"))
    }

    fn take_attrs(&mut self) -> Result<BTreeMap<String, String>, PartitionError> {
        let count = usize::from(self.take_u16()?);
        if count > MAX_ATTRS {
            return Err(invalid("too many attributes"));
        }
        let mut map = BTreeMap::new();
        let mut prev_key: Option<String> = None;
        for _ in 0..count {
            let k = self.take_string(MAX_ATTR_BYTES)?;
            if k.is_empty() {
                return Err(invalid("empty attribute key"));
            }
            if let Some(prev) = &prev_key {
                if &k <= prev {
                    return Err(invalid("attribute keys must be strictly sorted and unique"));
                }
            }
            let v = self.take_string(MAX_ATTR_BYTES)?;
            prev_key = Some(k.clone());
            map.insert(k, v);
        }
        Ok(map)
    }
}

/// Decodes and fully verifies a compact binary `nxdb-partition-v2` manifest.
pub fn decode_manifest_v2(buf: &[u8]) -> Result<ManifestV2, PartitionError> {
    if (buf.len() as u64) > MAX_MANIFEST_BYTES {
        return Err(invalid("manifest exceeds MAX_MANIFEST_BYTES"));
    }
    let mut cur = Cursor { buf, pos: 0 };
    if cur.take(8)? != MAGIC_V2 {
        return Err(invalid("bad manifest magic"));
    }
    if cur.take_u32()? != VERSION_V2 {
        return Err(invalid("unsupported manifest version"));
    }
    let chunk_bytes = cur.take_u64()?;
    if !valid_chunk_size(chunk_bytes) {
        return Err(invalid("chunk_bytes out of range or not power of two"));
    }
    let root = cur.take_hash()?;
    let attrs = cur.take_attrs()?;
    let seg_count = usize::try_from(cur.take_u32()?).map_err(|_| invalid("seg count overflow"))?;
    if seg_count > MAX_SEGMENTS {
        return Err(invalid("too many segments"));
    }
    let mut segments = Vec::with_capacity(seg_count.min(256));
    for _ in 0..seg_count {
        let kind = tag_to_kind(cur.take_u8()?)?;
        let name = cur.take_string(MAX_NAME_BYTES)?;
        let offset = cur.take_u64()?;
        let length = cur.take_u64()?;
        let seg_root = cur.take_hash()?;
        let seg_attrs = cur.take_attrs()?;
        let c_count = usize::try_from(cur.take_u32()?).map_err(|_| invalid("chunk count overflow"))?;
        if c_count > MAX_CHUNKS_PER_SEG {
            return Err(invalid("too many chunks in segment"));
        }
        let mut chunks = Vec::with_capacity(c_count.min(4096));
        for _ in 0..c_count {
            chunks.push(cur.take_hash()?);
        }
        let f_count = usize::try_from(cur.take_u32()?).map_err(|_| invalid("frame count overflow"))?;
        if f_count > MAX_CHUNKS_PER_SEG {
            return Err(invalid("too many frames in segment"));
        }
        let mut frames = Vec::with_capacity(f_count.min(4096));
        for _ in 0..f_count {
            let n = cur.take_u64()?;
            let z_byte = cur.take_u8()?;
            if z_byte > 1 {
                return Err(invalid("invalid frame bool byte"));
            }
            let h = cur.take_hash()?;
            frames.push(FrameV2 { n, z: z_byte == 1, h });
        }
        segments.push(SegmentEntryV2 {
            name,
            kind,
            offset,
            length,
            chunks,
            root: seg_root,
            attrs: seg_attrs,
            frames,
        });
    }
    if cur.pos != buf.len() {
        return Err(invalid("trailing bytes after manifest"));
    }
    let m = ManifestV2 {
        chunk_bytes,
        segments,
        root,
        attrs,
    };
    verify_manifest_v2(&m)?;
    Ok(m)
}

fn check_no_symlink(path: &Path) -> Result<(), PartitionError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(invalid("refusing symlink path"));
        }
    }
    Ok(())
}

/// Input tuple for [`write_partition_v2`]: `(name, kind, payload, attrs)`.
pub type RawSegmentV2<'a> = (&'a str, SegmentKind, &'a [u8], BTreeMap<String, String>);

/// Writes a verified single- or multi-segment `nxdb-partition-v2` file atomically (no clobber).
/// Segments are sorted by name and aligned to [`ALIGN`] (`4096 B`) for direct I/O friendliness.
pub fn write_partition_v2(
    path: &Path,
    chunk_bytes: u64,
    attrs: BTreeMap<String, String>,
    raw_segments: &[RawSegmentV2<'_>],
) -> Result<ManifestV2, PartitionError> {
    if !valid_chunk_size(chunk_bytes) {
        return Err(invalid("chunk_bytes out of range or not power of two"));
    }
    if raw_segments.len() > MAX_SEGMENTS {
        return Err(invalid("too many segments"));
    }
    check_no_symlink(path)?;

    let mut ordered: Vec<_> = raw_segments.iter().collect();
    ordered.sort_by_key(|(name, _, _, _)| *name);

    // Precompute hashes & verify unique names before reserving aligned offsets.
    let mut entries = Vec::with_capacity(ordered.len());
    let mut prev: Option<&str> = None;
    for (name, kind, data, seg_attrs) in &ordered {
        validate_name(name)?;
        validate_attrs(seg_attrs)?;
        if let Some(p) = prev {
            if *name <= p {
                return Err(invalid("duplicate segment name"));
            }
        }
        prev = Some(name);
        let mut chunks = Vec::new();
        for piece in data.chunks(chunk_bytes as usize) {
            chunks.push(leaf_hash_pub(piece));
        }
        let seg_root = merkle_root(&chunks);
        entries.push(SegmentEntryV2 {
            name: (*name).to_string(),
            kind: *kind,
            offset: 0,
            length: data.len() as u64,
            chunks,
            root: seg_root,
            attrs: seg_attrs.clone(),
            frames: Vec::new(),
        });
    }

    // Reserve worst-case manifest size before computing aligned offsets.
    let mut dummy_leaves = Vec::with_capacity(entries.len());
    for e in &entries {
        dummy_leaves.push(segment_leaf_v2(e, &e.root));
    }
    let root = partition_root_v2(&dummy_leaves, chunk_bytes, &attrs);
    let mut manifest = ManifestV2 {
        chunk_bytes,
        segments: entries,
        root,
        attrs,
    };
    let placeholder_len = encode_manifest_v2(&manifest)?.len() as u64;
    let mut cursor = align_up(
        HEADER_BYTES_V2
            .checked_add(placeholder_len)
            .ok_or_else(|| invalid("header overflow"))?,
    )?;
    for (e, (_, _, data, _)) in manifest.segments.iter_mut().zip(ordered.iter()) {
        e.offset = cursor;
        cursor = align_up(
            cursor
                .checked_add(data.len() as u64)
                .ok_or_else(|| invalid("file size overflow"))?,
        )?;
    }
    let encoded = encode_manifest_v2(&manifest)?;
    debug_assert_eq!(encoded.len() as u64, placeholder_len);

    // Atomic create_new + sync_all + hard_link no-clobber publish.
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp = tmp_path(parent, path);
    let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
    let write_res = (|| -> Result<(), PartitionError> {
        f.write_all(&MAGIC_V2)?;
        f.write_all(&VERSION_V2.to_le_bytes())?;
        f.write_all(&0u32.to_le_bytes())?;
        f.write_all(&(encoded.len() as u64).to_le_bytes())?;
        f.write_all(&encoded)?;
        let mut pos = HEADER_BYTES_V2 + encoded.len() as u64;
        for (e, (_, _, data, _)) in manifest.segments.iter().zip(ordered.iter()) {
            if e.offset > pos {
                write_zeros(&mut f, e.offset - pos)?;
                pos = e.offset;
            }
            f.write_all(data)?;
            pos += data.len() as u64;
        }
        f.sync_all()?;
        Ok(())
    })();
    drop(f);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::hard_link(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(PartitionError::Io(err));
    }
    let _ = fs::remove_file(&tmp);
    Ok(manifest)
}

fn align_up(v: u64) -> Result<u64, PartitionError> {
    let rem = v % ALIGN;
    if rem == 0 {
        Ok(v)
    } else {
        v.checked_add(ALIGN - rem).ok_or_else(|| invalid("alignment overflow"))
    }
}

fn write_zeros(f: &mut File, mut n: u64) -> Result<(), PartitionError> {
    static ZEROS: [u8; 4096] = [0u8; 4096];
    while n > 0 {
        let step = n.min(ZEROS.len() as u64) as usize;
        f.write_all(&ZEROS[..step])?;
        n -= step as u64;
    }
    Ok(())
}

fn tmp_path(parent: &Path, target: &Path) -> PathBuf {
    let stem = target.file_name().and_then(|s| s.to_str()).unwrap_or("part");
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    parent.join(format!(".{stem}.{}.{nanos}.tmp", std::process::id()))
}

/// Verified reader over a `nxdb-partition-v2` file.
pub struct PartitionV2Reader {
    file: File,
    file_len: u64,
    pub manifest: ManifestV2,
}

impl PartitionV2Reader {
    /// Opens and verifies the fixed header and compact binary manifest.
    pub fn open(path: &Path) -> Result<Self, PartitionError> {
        check_no_symlink(path)?;
        let mut file = File::open(path)?;
        let file_len = file.metadata()?.len();
        if file_len < HEADER_BYTES_V2 {
            return Err(invalid("file shorter than v2 header"));
        }
        let mut hdr = [0u8; HEADER_BYTES_V2 as usize];
        file.read_exact(&mut hdr)?;
        if hdr[0..8] != MAGIC_V2 {
            return Err(invalid("bad v2 file magic"));
        }
        let ver = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
        let flags = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]);
        let mlen = u64::from_le_bytes(hdr[16..24].try_into().map_err(|_| invalid("bad mlen"))?);
        if ver != VERSION_V2 || flags != 0 {
            return Err(invalid("unsupported v2 version or nonzero flags"));
        }
        if mlen > MAX_MANIFEST_BYTES || HEADER_BYTES_V2.saturating_add(mlen) > file_len {
            return Err(invalid("manifest length out of bounds"));
        }
        let mut buf = vec![0u8; mlen as usize];
        file.read_exact(&mut buf)?;
        let manifest = decode_manifest_v2(&buf)?;
        for s in &manifest.segments {
            if !s.offset.is_multiple_of(ALIGN) {
                return Err(invalid("segment offset not ALIGN-aligned"));
            }
            let stored = s
                .stored_len()
                .ok_or_else(|| invalid("segment stored length overflow"))?;
            let end = s
                .offset
                .checked_add(stored)
                .ok_or_else(|| invalid("segment end overflow"))?;
            if end > file_len {
                return Err(invalid("segment extends past end of file"));
            }
        }
        Ok(Self {
            file,
            file_len,
            manifest,
        })
    }

    /// Reads an uncompressed segment and verifies every chunk's SHA-256 before returning bytes.
    pub fn read_segment(&mut self, name: &str) -> Result<Vec<u8>, PartitionError> {
        let seg = self
            .manifest
            .segments
            .iter()
            .find(|s| s.name == name)
            .ok_or_else(|| invalid("segment not found"))?;
        if !seg.frames.is_empty() {
            return Err(invalid("compressed segment not supported in direct v2 read"));
        }
        let end = seg
            .offset
            .checked_add(seg.length)
            .ok_or_else(|| invalid("segment end overflow"))?;
        if end > self.file_len {
            return Err(invalid("segment truncated"));
        }
        let out_len = usize::try_from(seg.length).map_err(|_| invalid("segment too large"))?;
        let mut out = vec![0u8; out_len];
        self.file.seek(SeekFrom::Start(seg.offset))?;
        self.file.read_exact(&mut out)?;
        let chunk_sz = self.manifest.chunk_bytes as usize;
        for (i, piece) in out.chunks(chunk_sz).enumerate() {
            let expected = seg.chunks.get(i).ok_or_else(|| invalid("missing chunk hash"))?;
            if &leaf_hash_pub(piece) != expected {
                return Err(PartitionError::Integrity("chunk hash mismatch".into()));
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::partition::PartitionWriter;

    fn tmp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "nxdb_part_v2_{tag}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|t| t.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::create_dir_all(&d);
        d
    }

    #[test]
    fn v2_manifest_smaller_than_v1_json_and_root_identical() {
        let dir = tmp_dir("parity");
        let v1_path = dir.join("a.nxdbp");
        let v2_path = dir.join("b.nxdbp2");
        let payload = vec![0x5Au8; 64 * 1024 * 16]; // 1 MiB across 16 chunks of 64 KiB
        let mut w = PartitionWriter::create(&v1_path, CHUNK_SMALL_64K, 16 * 1024).unwrap();
        let mut src = payload.as_slice();
        w.add_segment(
            "weights/layer0",
            SegmentKind::Extent,
            BTreeMap::new(),
            &mut src,
            payload.len() as u64,
        )
        .unwrap();
        let v1_m = w.finish().unwrap();
        let v1_json = serde_json::to_vec(&v1_m).unwrap();

        let v2_from_v1 = from_v1_manifest(&v1_m).unwrap();
        let v2_bin = encode_manifest_v2(&v2_from_v1).unwrap();
        assert!(
            v2_bin.len() * 2 < v1_json.len(),
            "expected >2x smaller manifest: v2={} v1={}",
            v2_bin.len(),
            v1_json.len()
        );
        assert_eq!(to_v1_manifest(&v2_from_v1).unwrap().root, v1_m.root);

        let v2_written = write_partition_v2(
            &v2_path,
            CHUNK_SMALL_64K,
            BTreeMap::new(),
            &[("weights/layer0", SegmentKind::Extent, &payload, BTreeMap::new())],
        )
        .unwrap();
        assert_eq!(hex(&v2_written.root), v1_m.root);
        assert_eq!(decode_manifest_v2(&v2_bin).unwrap(), v2_from_v1);

        let mut reader = PartitionV2Reader::open(&v2_path).unwrap();
        assert_eq!(reader.read_segment("weights/layer0").unwrap(), payload);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn v2_4m_chunk_preset_reduces_hashes_16x() {
        let dir = tmp_dir("preset4m");
        let p = dir.join("bulk.nxdbp2");
        let payload = vec![0x33u8; (CHUNK_WEIGHT_4M as usize) + 123];
        let m = write_partition_v2(
            &p,
            CHUNK_WEIGHT_4M,
            BTreeMap::new(),
            &[("weights/bulk", SegmentKind::Extent, &payload, BTreeMap::new())],
        )
        .unwrap();
        assert_eq!(m.segments[0].chunks.len(), 2);
        let mut r = PartitionV2Reader::open(&p).unwrap();
        assert_eq!(r.read_segment("weights/bulk").unwrap(), payload);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn v2_rejects_corruption_trailing_bytes_and_bad_magic() {
        let dir = tmp_dir("neg");
        let p = dir.join("t.nxdbp2");
        let payload = b"hello hwopt-17 partition v2".to_vec();
        let m = write_partition_v2(
            &p,
            CHUNK_WEIGHT_1M,
            BTreeMap::new(),
            &[("doc/a", SegmentKind::Meta, &payload, BTreeMap::new())],
        )
        .unwrap();
        let mut bin = encode_manifest_v2(&m).unwrap();
        let mut bad_magic = bin.clone();
        bad_magic[0] ^= 1;
        assert!(decode_manifest_v2(&bad_magic).is_err());

        let mut trailing = bin.clone();
        trailing.push(0);
        assert!(decode_manifest_v2(&trailing).is_err());

        // Flip a byte inside the single chunk hash -> root mismatch.
        let last = bin.len() - 5;
        bin[last] ^= 0xFF;
        assert!(decode_manifest_v2(&bin).is_err());

        // Flip a payload byte on disk -> chunk hash mismatch on read.
        let offset = m.segments[0].offset;
        let mut file = OpenOptions::new().read(true).write(true).open(&p).unwrap();
        file.seek(SeekFrom::Start(offset)).unwrap();
        file.write_all(b"X").unwrap();
        drop(file);
        let mut r = PartitionV2Reader::open(&p).unwrap();
        assert!(matches!(r.read_segment("doc/a"), Err(PartitionError::Integrity(_))));
        let _ = fs::remove_dir_all(&dir);
    }
}

// =============================================================================
// File: crates/nxdb/src/nxm_interop.rs
// Purpose: NXDB-44, polyglot `.nxm` / `.nexus` interop (plan section 2.10), the DECLARED kind only.
//          1. `pack_folders` writes NXDB partition / model folders as declared components of a `.nxm` v2.1 composite
//             (nexus-engine docs/specs/unx-composite-container-v2-1.md): each folder is one packed `file-set` blob whose
//             members (`model.nxdbp`, `layers/l00000.nxdbp`, `kinds.json`, ...) are listed with their SHA-256 and
//             absolute offset in the JCS directory, so a second runtime can find every byte from the header alone.
//          2. `NxmFile` is a strict re-reader: it reads a folder back byte-identical (`unpack_component`) with the
//             same folder root, or reads one member without unpacking (`read_member`).
//          3. `NexusView` is a read-only view of a `.nexus` v1 file (docs/specs/nexus-format.md): its tensors and layer
//             lists as extents (name, layer, role, dtype, absolute offset, length) that NXDB code can read the way it
//             reads partition extents. Nothing is converted and nothing is written.
// Inputs:  folders, `.nxm` files and `.nexus` files: all UNTRUSTED (downloads, peers).
// Outputs: new files / folders only (never overwrites); JSON-able reports (names, sizes, hashes; never weights).
// Trust boundary: file bytes in; every length, offset and count is checked with checked arithmetic against caps
//          before it is used.
// Security controls (the section 2.10 point: no hidden second format):
//   - Hidden tails (CWE-434, CWE-502): the file must end exactly at `logical_eof`; a byte after it refuses the file.
//   - Hidden gaps (CWE-436): every byte that no declared extent covers (alignment padding, the page 0 filler, the
//     tail guard) must be zero and shorter than a fixed bound; a payload hidden in padding refuses the file.
//   - Unaligned, overlapping or out-of-bounds extents (CWE-190, CWE-787): refused; segments 1..7 must be empty.
//   - Unknown components (CWE-20): a component whose `format` is not `nxdb-folder-v1`, a linked (external) blob, a
//     binding / pipeline / production / licence / tag record this reader does not understand: refused, not skipped.
//   - Directory (CWE-345): SHA-256 of the stored bytes checked against the locator before parsing, strict RFC 8785
//     canonical form (parse, re-encode, compare bytes), unknown keys refused (serde deny_unknown_fields), caps on size,
//     counts and depth (CWE-400).
//   - Members (CWE-22, CWE-434): names from an allow-list pattern (no `..`, no absolute paths, depth <= 2); a
//     `.nxdbp` member must start with the partition magic, a `.json` member must be small valid JSON; nothing else.
//   - Integrity (NIST SI-7): blob SHA-256 + RFC 6962 chunk-tree root + each member's SHA-256 are checked while
//     reading; `unpack` writes into a temp folder and publishes it with a rename only after every check passes.
//   - ZIP polyglot tail (UNX-SR-02, CWE-436): the last 65,557 bytes are scanned for ZIP end records; the writer pads
//     the tail with 65,536 zero bytes when one is found, the reader refuses a file where one is still present.
//   - Origin is NOT proven: this container is unsigned here (no `sig_block`); a signature layer is the engine's.
//   - `.nexus` has a SHA-256 over its manifest and an optional one over the payload, no per-tensor hash: the view
//     says so (`verify_payload` is the only integrity check of tensor bytes) and never trusts the tensor table before
//     the manifest hash passed.
// Known drift (recorded, not hidden): the spec text puts `reserved_zero` at locator bytes 88..96 and a u32 `flags`;
//          the engine's `composite_v21.rs` (the code that reads the file) writes `logical_eof` there and a u16
//          `minor_version` + u16 `flags`. This module follows the engine's code. Loading in the engine is PC-NXDB-44-1.
// Dependencies: partition.rs (hex, no-clobber publish, partition magic); serde, serde_json, sha2 (pinned). No new
//          dependency.
// =============================================================================

use crate::partition::{hex, publish_no_clobber, temp_path_for, MAGIC as PARTITION_MAGIC};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// `.nxm` v2 legacy magic (8 bytes).
const NXM_MAGIC: [u8; 8] = *b"NXM\x00\x02\x00\x00\x00";
const LOC_MAGIC: &[u8; 8] = b"NXM21LOC";
const PAGE: u64 = 4096;
const SLOT_A: usize = 512;
const SLOT_B: usize = 1024;
const SLOT_LEN: usize = 128;
const FLAG_PACKED: u16 = 1 << 1;
/// Directory cap (spec: 16 MiB).
pub const MAX_DIRECTORY_BYTES: u64 = 16 << 20;
const ZIP_TAIL_WINDOW: u64 = 65_557;
const ZIP_TAIL_GUARD: u64 = 65_536;
const HDF5_MAGIC: [u8; 8] = *b"\x89HDF\r\n\x1a\n";
/// Chunk size of the blob chunk tree (spec allows 64 KiB .. 16 MiB powers of four-ish; 1 MiB is in the list).
pub const CHUNK_BYTES: u32 = 1 << 20;
const ALLOWED_CHUNKS: [u32; 5] = [65_536, 262_144, 1_048_576, 4_194_304, 16_777_216];
/// The one component format this reader knows.
pub const COMPONENT_FORMAT: &str = "nxdb-folder-v1";
const MAX_JCS_DEPTH: usize = 8;
/// Largest `.json` member (the optional per-partition kinds sidecar).
const MAX_JSON_MEMBER: u64 = 1 << 20;
/// Longest gap of zero fill between declared extents (one page of alignment padding), and at the very end.
const MAX_GAP: u64 = PAGE;
const MAX_END_GAP: u64 = PAGE + ZIP_TAIL_GUARD;

/// Caps (CWE-400). Defaults are generous but finite; callers may lower them.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Components per file (spec cap 1,024).
    pub max_components: usize,
    /// Members per folder.
    pub max_members: usize,
    /// Bytes of one folder (sum of members).
    pub max_blob_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_components: 256,
            max_members: 65_536 + 2,
            max_blob_bytes: 1 << 42,
        }
    }
}

fn err<T>(m: impl Into<String>) -> Result<T, String> {
    Err(m.into())
}

fn align_up(v: u64) -> Result<u64, String> {
    v.checked_add(PAGE - 1)
        .map(|x| x / PAGE * PAGE)
        .ok_or_else(|| "offset overflow".to_string())
}

fn sha_hex(b: &[u8]) -> String {
    hex(&Sha256::digest(b))
}

fn parse_u64(s: &str) -> Result<u64, String> {
    // SECURITY: decimal ASCII only, no sign, no leading zero except "0", at most 20 digits (spec pattern).
    if s.is_empty() || s.len() > 20 || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0')) {
        return err("number is not canonical decimal");
    }
    s.parse::<u64>().map_err(|_| "number out of range".to_string())
}

fn valid_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn valid_uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase() || b == b'-')
}

fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
}

// ---------------------------------------------------------------------------------------------------------------
// RFC 8785 canonical JSON (integers and ASCII-safe strings only; the directory has no floats).
// ---------------------------------------------------------------------------------------------------------------

/// Canonical JSON bytes of `v`: keys sorted by UTF-16 code units, no whitespace, integers only, depth <= 8.
/// SECURITY: a single canonical encoding means the stored directory bytes are the bytes that were hashed (CWE-345).
pub fn jcs(v: &Value) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    jcs_into(v, 0, &mut out)?;
    Ok(out)
}

fn jcs_into(v: &Value, depth: usize, out: &mut Vec<u8>) -> Result<(), String> {
    if depth > MAX_JCS_DEPTH {
        return err("directory nesting too deep");
    }
    match v {
        Value::Null => out.extend(b"null"),
        Value::Bool(b) => out.extend(if *b { &b"true"[..] } else { &b"false"[..] }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.extend(i.to_string().as_bytes());
            } else if let Some(u) = n.as_u64() {
                out.extend(u.to_string().as_bytes());
            } else {
                return err("directory holds a non-integer number");
            }
        }
        Value::String(s) => jcs_string(s, out),
        Value::Array(a) => {
            out.push(b'[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                jcs_into(x, depth + 1, out)?;
            }
            out.push(b']');
        }
        Value::Object(m) => {
            let mut keys: Vec<(Vec<u16>, &String)> = m.keys().map(|k| (k.encode_utf16().collect(), k)).collect();
            keys.sort();
            out.push(b'{');
            for (i, (_, k)) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                jcs_string(k, out);
                out.push(b':');
                jcs_into(&m[*k], depth + 1, out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

fn jcs_string(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for c in s.chars() {
        match c {
            '"' => out.extend(b"\\\""),
            '\\' => out.extend(b"\\\\"),
            '\u{8}' => out.extend(b"\\b"),
            '\u{c}' => out.extend(b"\\f"),
            '\n' => out.extend(b"\\n"),
            '\r' => out.extend(b"\\r"),
            '\t' => out.extend(b"\\t"),
            c if (c as u32) < 0x20 => out.extend(format!("\\u{:04x}", c as u32).as_bytes()),
            c => {
                let mut b = [0u8; 4];
                out.extend(c.encode_utf8(&mut b).as_bytes());
            }
        }
    }
    out.push(b'"');
}

// ---------------------------------------------------------------------------------------------------------------
// RFC 6962 chunk tree + streaming hasher
// ---------------------------------------------------------------------------------------------------------------

fn leaf_hash(chunk: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0u8]);
    h.update(chunk);
    h.finalize().into()
}

fn node_hash(l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([1u8]);
    h.update(l);
    h.update(r);
    h.finalize().into()
}

/// RFC 6962 section 2.1 Merkle tree hash over leaf hashes (an empty blob is SHA-256 of nothing).
fn tree_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves.len() {
        0 => Sha256::digest(b"").into(),
        1 => leaves[0],
        n => {
            let mut k = 1usize;
            while k * 2 < n {
                k *= 2;
            }
            node_hash(&tree_root(&leaves[..k]), &tree_root(&leaves[k..]))
        }
    }
}

/// Hashes a byte stream: whole SHA-256, byte count, and the chunk-tree root over `chunk`-byte chunks.
struct TreeHasher {
    chunk: usize,
    buf: Vec<u8>,
    leaves: Vec<[u8; 32]>,
    full: Sha256,
    total: u64,
}

impl TreeHasher {
    fn new(chunk: usize) -> Self {
        Self {
            chunk,
            buf: Vec::with_capacity(chunk),
            leaves: Vec::new(),
            full: Sha256::new(),
            total: 0,
        }
    }
    fn update(&mut self, mut d: &[u8]) {
        self.full.update(d);
        self.total += d.len() as u64;
        while !d.is_empty() {
            let take = (self.chunk - self.buf.len()).min(d.len());
            self.buf.extend_from_slice(&d[..take]);
            d = &d[take..];
            if self.buf.len() == self.chunk {
                self.leaves.push(leaf_hash(&self.buf));
                self.buf.clear();
            }
        }
    }
    fn finish(mut self) -> ([u8; 32], u64, [u8; 32]) {
        if !self.buf.is_empty() {
            self.leaves.push(leaf_hash(&self.buf));
        }
        (self.full.finalize().into(), self.total, tree_root(&self.leaves))
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Folder members
// ---------------------------------------------------------------------------------------------------------------

/// A member name: 1 or 2 path parts of `[A-Za-z0-9._-]` (not starting with a dot), ending `.nxdbp` or `.json`.
/// SECURITY: names become file names on unpack, so no separators beyond one level, no `..`, no absolute paths, no
/// drive letters or stream names (CWE-22, CWE-59); the extension allow-list keeps any other format out (CWE-434).
pub fn valid_member_name(n: &str) -> bool {
    if n.is_empty() || n.len() > 128 || !(n.ends_with(".nxdbp") || n.ends_with(".json")) {
        return false;
    }
    let parts: Vec<&str> = n.split('/').collect();
    parts.len() <= 2
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.len() <= 64
                && !p.starts_with('.')
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        })
}

/// One member of a folder blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberInfo {
    pub name: String,
    pub bytes: u64,
    pub sha256: String,
    /// Absolute offset in the `.nxm` file.
    pub offset: u64,
}

/// Lists a folder's members (sorted by name), refusing anything outside the allow-list. Files are opened without
/// following links; symlinks, devices and other non-regular files are refused (CWE-59).
fn list_folder(dir: &Path, lim: &Limits) -> Result<Vec<(String, PathBuf, u64)>, String> {
    fn walk(
        base: &Path,
        rel: &str,
        depth: usize,
        out: &mut Vec<(String, PathBuf, u64)>,
        max: usize,
    ) -> Result<(), String> {
        let rd = std::fs::read_dir(base).map_err(|e| format!("cannot read folder: {e}"))?;
        for ent in rd {
            let ent = ent.map_err(|e| format!("cannot read folder: {e}"))?;
            let fname = ent.file_name().to_string_lossy().into_owned();
            let rel_name = if rel.is_empty() {
                fname.clone()
            } else {
                format!("{rel}/{fname}")
            };
            let md = std::fs::symlink_metadata(ent.path()).map_err(|e| format!("cannot stat member: {e}"))?;
            if md.is_dir() {
                // Only one level of sub-folder (`layers/`) is part of the layout.
                if depth >= 1 {
                    return err("folder is nested deeper than the layout allows");
                }
                walk(&ent.path(), &rel_name, depth + 1, out, max)?;
            } else if md.is_file() {
                if !valid_member_name(&rel_name) {
                    return err(
                        "folder holds a file outside the allow-list (only .nxdbp partitions and small .json sidecars)",
                    );
                }
                if out.len() >= max {
                    return err("folder has too many members");
                }
                out.push((rel_name, ent.path(), md.len()));
            } else {
                return err("folder holds a link or special file");
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    walk(dir, "", 0, &mut out, lim.max_members)?;
    if out.is_empty() {
        return err("folder has no members");
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// Checks one member's first bytes against its declared kind (no hidden second format inside a member).
fn check_member_kind(name: &str, head: &[u8], len: u64) -> Result<(), String> {
    if name.ends_with(".nxdbp") {
        if len < 8 || head.len() < 8 || head[..8] != PARTITION_MAGIC {
            return err(format!("member {name} is not an nxdb partition"));
        }
    } else if len == 0 || len > MAX_JSON_MEMBER {
        return err(format!("member {name} is not a small JSON sidecar"));
    }
    Ok(())
}

/// Folder root: `SHA-256("nxdb-folder-v1:" || for each member sorted by name: name 0x00 sha256-hex 0x0a)`.
/// SECURITY: covers every member's name and every byte, so a renamed, added, dropped or changed member changes it.
pub fn folder_root_of(members: &[(String, String)]) -> String {
    let mut sorted: Vec<&(String, String)> = members.iter().collect();
    sorted.sort();
    let mut h = Sha256::new();
    h.update(b"nxdb-folder-v1:");
    for (n, s) in sorted {
        h.update(n.as_bytes());
        h.update([0u8]);
        h.update(s.as_bytes());
        h.update([10u8]);
    }
    hex(&h.finalize())
}

/// Folder root of a folder on disk (hashes every member).
pub fn folder_root(dir: &Path) -> Result<String, String> {
    let lim = Limits::default();
    let mut ms = Vec::new();
    for (name, path, len) in list_folder(dir, &lim)? {
        let mut f = File::open(&path).map_err(|e| format!("cannot open member: {e}"))?;
        let mut h = Sha256::new();
        let mut buf = vec![0u8; 1 << 20];
        let mut total = 0u64;
        loop {
            let n = f.read(&mut buf).map_err(|e| format!("cannot read member: {e}"))?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
            total += n as u64;
        }
        if total != len {
            return err("member changed while reading");
        }
        ms.push((name, hex(&h.finalize())));
    }
    Ok(folder_root_of(&ms))
}

// ---------------------------------------------------------------------------------------------------------------
// Directory types (strict: unknown keys refused)
// ---------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct DProfile {
    version: String,
    min_reader_version: String,
    file_uuid: String,
    generation: String,
    features: Vec<String>,
}
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct DLegacy {
    encrypted_segments_mask: u8,
    segment_sha256: Vec<String>,
}
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct DMember {
    rel_name: String,
    byte_len: String,
    sha256: String,
    offset: Option<String>,
}
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct DBlob {
    sha256: String,
    byte_len: String,
    chunk_size_bytes: u32,
    chunk_tree_root_sha256: String,
    kind: String,
    members: Option<Vec<DMember>>,
}
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct DComp {
    id: String,
    name: String,
    role: String,
    format: String,
    blob_sha256: String,
    required: bool,
    props: BTreeMap<String, Value>,
}
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct DIdentity {
    legacy_digests: DLegacy,
    blobs: Vec<DBlob>,
    components: Vec<DComp>,
    bindings: Vec<Value>,
    pipelines: Vec<Value>,
    tag_record: Value,
    defaults: Value,
    licenses: Vec<Value>,
    productions: Vec<Value>,
}
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct DExtent {
    offset: String,
    byte_len: String,
}
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct DBlobLoc {
    sha256: String,
    storage_mode: String,
    offset: Option<String>,
    byte_len: Option<String>,
}
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct DLocation {
    legacy_extents: Vec<DExtent>,
    blob_locations: Vec<DBlobLoc>,
}
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct DLedgerEntry {
    generation: String,
    action: String,
    summary: String,
    identity_root_sha256: String,
    // Optional engine fields, kept so an engine-written directory still parses; their content is not interpreted.
    capability_diff: Option<Value>,
    license_aggregate: Option<Value>,
}
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct DLedger {
    entries: Vec<DLedgerEntry>,
}
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Directory {
    profile: DProfile,
    identity: DIdentity,
    location: DLocation,
    identity_root_sha256: String,
    ledger: DLedger,
}

fn identity_root(identity: &Value) -> Result<String, String> {
    let mut h = Sha256::new();
    h.update(b"nxm-identity-v2.1:");
    h.update(jcs(identity)?);
    Ok(hex(&h.finalize()))
}

fn segments_root(d: &[[u8; 32]; 8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"NXM_V2_SEGMENTS_ROOT_V1:");
    h.update([0u8]);
    for x in d {
        h.update(x);
    }
    h.finalize().into()
}

fn encode_slot(generation: u64, dir_off: u64, dir_len: u64, dir_sha: &[u8; 32], eof: u64) -> [u8; SLOT_LEN] {
    let mut b = [0u8; SLOT_LEN];
    b[0..8].copy_from_slice(LOC_MAGIC);
    b[8..10].copy_from_slice(&1u16.to_le_bytes());
    b[10..12].copy_from_slice(&FLAG_PACKED.to_le_bytes());
    b[16..24].copy_from_slice(&generation.to_le_bytes());
    b[24..32].copy_from_slice(&dir_off.to_le_bytes());
    b[32..40].copy_from_slice(&dir_len.to_le_bytes());
    b[40..72].copy_from_slice(dir_sha);
    b[88..96].copy_from_slice(&eof.to_le_bytes());
    let mut h = Sha256::new();
    h.update(b"nxm-locator-v1:");
    h.update(&b[0..96]);
    let d: [u8; 32] = h.finalize().into();
    b[96..128].copy_from_slice(&d);
    b
}

fn zip_magic_in(b: &[u8]) -> bool {
    b.windows(4)
        .any(|w| w == b"PK\x05\x06" || w == b"PK\x06\x06" || w == b"PK\x06\x07")
}

// ---------------------------------------------------------------------------------------------------------------
// Writer
// ---------------------------------------------------------------------------------------------------------------

/// One folder to embed: component id (`[a-z0-9._-]{1,64}`), display name, and the folder path.
#[derive(Debug, Clone)]
pub struct FolderInput {
    pub id: String,
    pub name: String,
    pub folder: PathBuf,
}

/// What a pack wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackReport {
    pub file_bytes: u64,
    pub components: Vec<(String, String)>,
    pub blobs: usize,
    pub members: usize,
    pub payload_bytes: u64,
    /// `identity_root_sha256` of the directory.
    pub identity_root: String,
}

/// Writes `inputs` as declared components of a new `.nxm` v2.1 composite at `dest` (must not exist).
///
/// Layout: page 0 (legacy header + locator slot A) | SEG 0 manifest | one packed blob per distinct folder (4096
/// aligned; members back to back inside it) | JCS directory | zero padding (+ 65,536 zero bytes when the tail would
/// hold a ZIP end record). Members are hashed while they are copied; a size change during the copy fails the pack.
///
/// Security: temp file + no-clobber publish (CWE-367, CWE-459); member allow-list and kind checks (CWE-22, CWE-434);
/// the written file is immediately re-opened with the strict reader, and the temp file is removed when that fails.
pub fn pack_folders(inputs: &[FolderInput], file_uuid: &str, dest: &Path, lim: &Limits) -> Result<PackReport, String> {
    if !valid_uuid(file_uuid) {
        return err("file_uuid must be a lowercase 36-character UUID");
    }
    if inputs.is_empty() || inputs.len() > lim.max_components {
        return err("component count out of range");
    }
    let mut ids = BTreeSet::new();
    for i in inputs {
        if !valid_id(&i.id) || !ids.insert(i.id.clone()) {
            return err("component ids must be unique [a-z0-9._-]{1,64}");
        }
        if i.name.is_empty() || i.name.len() > 128 || !i.name.bytes().all(|b| b.is_ascii_graphic() || b == b' ') {
            return err("component name must be 1..128 printable ASCII characters");
        }
    }
    if dest.exists() {
        return err("destination exists; refusing to overwrite");
    }
    let tmp = temp_path_for(dest).map_err(|e| e.to_string())?;
    let r = pack_inner(inputs, file_uuid, &tmp, lim);
    match r {
        Ok(rep) => {
            // SECURITY: the strict reader must accept what was written before it is published.
            let check = NxmFile::open(&tmp, lim).and_then(|f| f.verify());
            if let Err(e) = check {
                let _ = std::fs::remove_file(&tmp);
                return err(format!("written file failed its own check: {e}"));
            }
            publish_no_clobber(&tmp, dest).map_err(|e| e.to_string())?;
            Ok(rep)
        }
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

fn pack_inner(inputs: &[FolderInput], file_uuid: &str, tmp: &Path, lim: &Limits) -> Result<PackReport, String> {
    let io = |e: std::io::Error| format!("write failed: {e}");
    // Plan every folder: members, sizes. Identical folders (same member list and bytes) share one blob below.
    struct Plan {
        files: Vec<(String, PathBuf, u64)>,
        total: u64,
    }
    let mut plans = Vec::new();
    for i in inputs {
        let files = list_folder(&i.folder, lim)?;
        let mut total = 0u64;
        for f in &files {
            total = total.checked_add(f.2).ok_or("folder size overflow")?;
        }
        if total > lim.max_blob_bytes {
            return err("folder above the byte cap");
        }
        plans.push(Plan { files, total });
    }
    let seg0 = serde_json::to_vec(&json!({
        "format": "nxm-v2",
        "nxm_profile": "2.1-composite",
        "file_uuid": file_uuid,
        "note": "Universal Multi-Modal .nxm v2.1 composite container (see Page 0 NXM21LOC)"
    }))
    .map_err(|e| e.to_string())?;
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(tmp)
        .map_err(io)?;
    f.write_all(&[0u8; PAGE as usize]).map_err(io)?;
    f.write_all(&seg0).map_err(io)?;
    let mut cursor = align_up(PAGE + seg0.len() as u64)?;
    f.set_len(cursor).map_err(io)?;

    let mut blobs: Vec<Value> = Vec::new();
    let mut locs: Vec<Value> = Vec::new();
    let mut comps: Vec<Value> = Vec::new();
    let mut blob_by_root: BTreeMap<String, String> = BTreeMap::new();
    let mut payload = 0u64;
    let mut member_count = 0usize;
    let mut reported = Vec::new();
    for (i, plan) in inputs.iter().zip(&plans) {
        // Dedupe on the folder root: computed from a first read of the member bytes (hash only).
        let mut member_hashes = Vec::new();
        for (name, path, len) in &plan.files {
            let mut mf = File::open(path).map_err(|e| format!("cannot open member: {e}"))?;
            let mut head = [0u8; 8];
            let n = mf.read(&mut head).map_err(|e| format!("cannot read member: {e}"))?;
            check_member_kind(name, &head[..n], *len)?;
            mf.seek(SeekFrom::Start(0)).map_err(io)?;
            let mut h = Sha256::new();
            let mut buf = vec![0u8; 1 << 20];
            let mut total = 0u64;
            loop {
                let n = mf.read(&mut buf).map_err(|e| format!("cannot read member: {e}"))?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
                total += n as u64;
            }
            if total != *len {
                return err("member changed while reading");
            }
            member_hashes.push((name.clone(), hex(&h.finalize())));
        }
        let root = folder_root_of(&member_hashes);
        if let Some(existing) = blob_by_root.get(&root) {
            comps.push(component_json(i, existing, &root, plan.files.len()));
            reported.push((i.id.clone(), root.clone()));
            continue;
        }
        // HDF5 guard: a blob that starts with the HDF5 signature must not sit at 512 * 2^k.
        let first8 = {
            let mut h = [0u8; 8];
            let mut mf = File::open(&plan.files[0].1).map_err(|e| format!("cannot open member: {e}"))?;
            let n = mf.read(&mut h).map_err(|e| format!("cannot read member: {e}"))?;
            (h, n)
        };
        if first8.1 == 8
            && first8.0 == HDF5_MAGIC
            && cursor >= 512
            && cursor % 512 == 0
            && (cursor / 512).is_power_of_two()
        {
            cursor += PAGE;
        }
        let blob_off = cursor;
        f.seek(SeekFrom::Start(blob_off)).map_err(io)?;
        let mut th = TreeHasher::new(CHUNK_BYTES as usize);
        let mut dm: Vec<Value> = Vec::new();
        let mut at = blob_off;
        for ((name, path, len), (_, msha)) in plan.files.iter().zip(&member_hashes) {
            let mut mf = File::open(path).map_err(|e| format!("cannot open member: {e}"))?;
            let mut h = Sha256::new();
            let mut buf = vec![0u8; 1 << 20];
            let mut total = 0u64;
            loop {
                let n = mf.read(&mut buf).map_err(|e| format!("cannot read member: {e}"))?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
                th.update(&buf[..n]);
                f.write_all(&buf[..n]).map_err(io)?;
                total += n as u64;
            }
            if total != *len || hex(&h.finalize()) != *msha {
                return err("member changed while it was copied");
            }
            dm.push(json!({"rel_name": name, "byte_len": len.to_string(), "sha256": msha, "offset": at.to_string()}));
            at += len;
            member_count += 1;
        }
        let (full, total, troot) = th.finish();
        debug_assert_eq!(total, plan.total);
        let bsha = hex(&full);
        blobs.push(json!({
            "sha256": bsha, "byte_len": total.to_string(), "chunk_size_bytes": CHUNK_BYTES,
            "chunk_tree_root_sha256": hex(&troot), "kind": "file-set", "members": dm
        }));
        locs.push(json!({"sha256": bsha, "storage_mode": "packed", "offset": blob_off.to_string(), "byte_len": total.to_string()}));
        blob_by_root.insert(root.clone(), bsha.clone());
        comps.push(component_json(i, &bsha, &root, plan.files.len()));
        reported.push((i.id.clone(), root));
        payload += total;
        cursor = align_up(blob_off + total.max(1))?;
    }
    // Directory.
    let seg_empty = sha_hex(b"");
    let mut seg_sha = vec![Value::String(seg_empty); 8];
    seg_sha[0] = Value::String(sha_hex(&seg0));
    let mut ext = vec![json!({"offset": "0", "byte_len": "0"}); 8];
    ext[0] = json!({"offset": PAGE.to_string(), "byte_len": seg0.len().to_string()});
    let identity = json!({
        "legacy_digests": {"encrypted_segments_mask": 0, "segment_sha256": seg_sha},
        "blobs": blobs, "components": comps, "bindings": [], "pipelines": [],
        "tag_record": {}, "defaults": {}, "licenses": [], "productions": []
    });
    let id_root = identity_root(&identity)?;
    let dir = json!({
        "profile": {"version": "2.1", "min_reader_version": "2.1", "file_uuid": file_uuid, "generation": "1",
                    "features": ["composite-v2.1", "packed-blobs"]},
        "identity": identity,
        "location": {"legacy_extents": ext, "blob_locations": locs},
        "identity_root_sha256": id_root,
        "ledger": {"entries": [{"generation": "1", "action": "create",
                                "summary": format!("Created composite with {} component(s)", inputs.len()),
                                "identity_root_sha256": id_root}]}
    });
    let dir_bytes = jcs(&dir)?;
    if dir_bytes.len() as u64 > MAX_DIRECTORY_BYTES {
        return err("directory above its cap");
    }
    let dir_sha: [u8; 32] = Sha256::digest(&dir_bytes).into();
    let dir_off = cursor;
    f.set_len(dir_off).map_err(io)?;
    f.seek(SeekFrom::Start(dir_off)).map_err(io)?;
    f.write_all(&dir_bytes).map_err(io)?;
    let mut eof = align_up(dir_off + dir_bytes.len() as u64)?;
    f.set_len(eof).map_err(io)?;
    // ZIP tail guard.
    let win = ZIP_TAIL_WINDOW.min(eof);
    let mut tail = vec![0u8; win as usize];
    f.seek(SeekFrom::Start(eof - win)).map_err(io)?;
    f.read_exact(&mut tail).map_err(io)?;
    if zip_magic_in(&tail) {
        eof += ZIP_TAIL_GUARD;
        f.set_len(eof).map_err(io)?;
        let win = ZIP_TAIL_WINDOW.min(eof);
        let mut tail = vec![0u8; win as usize];
        f.seek(SeekFrom::Start(eof - win)).map_err(io)?;
        f.read_exact(&mut tail).map_err(io)?;
        if zip_magic_in(&tail) {
            return err("tail still holds a ZIP end record after padding");
        }
    }
    // Page 0 last: legacy header, then locator slot A (generation 1 is odd).
    let mut sd = [[0u8; 32]; 8];
    for d in sd.iter_mut() {
        *d = Sha256::digest(b"").into();
    }
    sd[0] = Sha256::digest(&seg0).into();
    let mut p0 = [0u8; PAGE as usize];
    p0[0..8].copy_from_slice(&NXM_MAGIC);
    p0[16..48].copy_from_slice(&segments_root(&sd));
    p0[48..56].copy_from_slice(&PAGE.to_le_bytes());
    p0[56..64].copy_from_slice(&(seg0.len() as u64).to_le_bytes());
    p0[SLOT_A..SLOT_A + SLOT_LEN].copy_from_slice(&encode_slot(1, dir_off, dir_bytes.len() as u64, &dir_sha, eof));
    f.seek(SeekFrom::Start(0)).map_err(io)?;
    f.write_all(&p0).map_err(io)?;
    f.sync_all().map_err(io)?;
    Ok(PackReport {
        file_bytes: eof,
        components: reported,
        blobs: blob_by_root.len(),
        members: member_count,
        payload_bytes: payload,
        identity_root: id_root,
    })
}

fn component_json(i: &FolderInput, blob_sha: &str, root: &str, members: usize) -> Value {
    json!({
        "id": i.id, "name": i.name, "role": "data", "format": COMPONENT_FORMAT, "blob_sha256": blob_sha,
        "required": true,
        "props": {"nxdb_folder_root": root, "nxdb_members": members.to_string()}
    })
}

// ---------------------------------------------------------------------------------------------------------------
// Strict reader
// ---------------------------------------------------------------------------------------------------------------

/// A component of an opened file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComponentInfo {
    pub id: String,
    pub name: String,
    pub folder_root: String,
    pub blob_sha256: String,
    pub blob_offset: u64,
    pub blob_bytes: u64,
    pub members: Vec<MemberInfo>,
}

/// An opened, structurally checked `.nxm` v2.1 composite holding NXDB folders. `open` reads page 0, the directory
/// and the zero gaps only; `verify` / `unpack_component` read the blob bytes.
#[derive(Debug)]
pub struct NxmFile {
    path: PathBuf,
    pub file_bytes: u64,
    pub file_uuid: String,
    pub identity_root: String,
    pub components: Vec<ComponentInfo>,
    chunk: u32,
    blob_tree: BTreeMap<String, String>,
}

fn read_at(f: &mut File, off: u64, len: usize) -> Result<Vec<u8>, String> {
    let mut b = vec![0u8; len];
    f.seek(SeekFrom::Start(off)).map_err(|e| format!("read failed: {e}"))?;
    f.read_exact(&mut b).map_err(|e| format!("read failed: {e}"))?;
    Ok(b)
}

fn zero_gap(f: &mut File, from: u64, to: u64, max: u64) -> Result<(), String> {
    if to < from {
        return err("extents overlap");
    }
    if to - from > max {
        return err("an undeclared region is larger than alignment padding");
    }
    if to > from && read_at(f, from, (to - from) as usize)?.iter().any(|&b| b != 0) {
        return err("an undeclared region holds non-zero bytes (hidden data)");
    }
    Ok(())
}

impl NxmFile {
    /// Opens and structurally verifies `path` (see the header for every check). Does not read blob bytes.
    pub fn open(path: &Path, lim: &Limits) -> Result<Self, String> {
        let mut f = File::open(path).map_err(|e| format!("cannot open: {e}"))?;
        let md = f.metadata().map_err(|e| format!("cannot stat: {e}"))?;
        if !md.is_file() {
            return err("not a regular file");
        }
        let len = md.len();
        if len < 2 * PAGE {
            return err("shorter than the minimum .nxm v2.1 container");
        }
        let p0 = read_at(&mut f, 0, PAGE as usize)?;
        if p0[0..8] != NXM_MAGIC {
            return err("not a .nxm v2 file");
        }
        // SECURITY: reserved page 0 bytes must be zero (spec section 1); mask must be 0 in v2.1.
        if p0[8] != 0
            || p0[9..16].iter().any(|&b| b != 0)
            || p0[176..SLOT_A].iter().any(|&b| b != 0)
            || p0[SLOT_A + SLOT_LEN..SLOT_B].iter().any(|&b| b != 0)
            || p0[SLOT_B + SLOT_LEN..].iter().any(|&b| b != 0)
        {
            return err("reserved page 0 bytes are not zero");
        }
        // Slot B must be empty: this reader accepts one generation (no appended history = no dead bytes to hide in).
        if p0[SLOT_B..SLOT_B + SLOT_LEN].iter().any(|&b| b != 0) {
            return err("a second locator generation is present; only single-generation files are read");
        }
        let slot = &p0[SLOT_A..SLOT_A + SLOT_LEN];
        if &slot[0..8] != LOC_MAGIC {
            return err("no NXM21LOC locator (not a v2.1 composite)");
        }
        let mut h = Sha256::new();
        h.update(b"nxm-locator-v1:");
        h.update(&slot[0..96]);
        if slot[96..128] != h.finalize()[..] {
            return err("locator checksum mismatch");
        }
        let u16at = |o: usize| u16::from_le_bytes(slot[o..o + 2].try_into().unwrap());
        let u64at = |o: usize| u64::from_le_bytes(slot[o..o + 8].try_into().unwrap());
        if u16at(8) != 1 || u16at(10) != FLAG_PACKED || slot[12..16].iter().any(|&b| b != 0) {
            return err("locator version or flags not supported");
        }
        let (generation, dir_off, dir_len, sig_off, sig_len, eof) =
            (u64at(16), u64at(24), u64at(32), u64at(72), u64at(80), u64at(88));
        if generation != 1 || sig_off != 0 || sig_len != 0 {
            return err("only unsigned generation 1 is read");
        }
        // SECURITY: no hidden tail: the file ends exactly at the declared end (CWE-434, CWE-502).
        if eof != len || eof % PAGE != 0 {
            return err("bytes follow the declared end of the container (hidden tail) or the end is unaligned");
        }
        if dir_off < 2 * PAGE || dir_off % PAGE != 0 || dir_len == 0 || dir_len > MAX_DIRECTORY_BYTES {
            return err("directory extent invalid");
        }
        let dir_end = dir_off.checked_add(dir_len).ok_or("directory extent overflow")?;
        if dir_end > eof {
            return err("directory extent beyond the end");
        }
        // Tail scan (UNX-SR-02).
        let win = ZIP_TAIL_WINDOW.min(eof);
        if zip_magic_in(&read_at(&mut f, eof - win, win as usize)?) {
            return err("a ZIP end record sits in the last 65,557 bytes (polyglot)");
        }
        let dir_bytes = read_at(&mut f, dir_off, dir_len as usize)?;
        if slot[40..72] != Sha256::digest(&dir_bytes)[..] {
            return err("directory SHA-256 does not match the locator");
        }
        // Strict canonical form: parse, re-encode, compare bytes (also rejects duplicate keys, whitespace, floats).
        let val: Value = serde_json::from_slice(&dir_bytes).map_err(|_| "directory is not JSON".to_string())?;
        if jcs(&val)? != dir_bytes {
            return err("directory is not in canonical (RFC 8785) form");
        }
        let d: Directory = serde_json::from_value(val.clone()).map_err(|e| format!("directory refused: {e}"))?;
        if d.profile.version != "2.1"
            || d.profile.min_reader_version != "2.1"
            || d.profile.generation != "1"
            || !valid_uuid(&d.profile.file_uuid)
            || d.profile.features.len() > 16
        {
            return err("directory profile not supported");
        }
        if identity_root(&val["identity"])? != d.identity_root_sha256 {
            return err("identity_root_sha256 does not match the identity");
        }
        // Declared structures only: the tables this reader does not understand must be empty.
        let id = &d.identity;
        if id.legacy_digests.encrypted_segments_mask != 0
            || id.legacy_digests.segment_sha256.len() != 8
            || !id.bindings.is_empty()
            || !id.pipelines.is_empty()
            || !id.productions.is_empty()
            || !id.licenses.is_empty()
            || id.tag_record != json!({})
            || id.defaults != json!({})
        {
            return err("directory holds structures this reader does not know (bindings, pipelines, licences, ...)");
        }
        if d.ledger.entries.len() != 1
            || d.ledger.entries[0].generation != "1"
            || d.ledger.entries[0].identity_root_sha256 != d.identity_root_sha256
        {
            return err("ledger does not match a single generation");
        }
        let _ = (&d.ledger.entries[0].action, &d.ledger.entries[0].summary);
        let _ = (
            &d.ledger.entries[0].capability_diff,
            &d.ledger.entries[0].license_aggregate,
        );
        // Legacy segments: SEG 0 only; segments 1..7 empty; SEG 0 is the manifest the writer produced.
        if d.location.legacy_extents.len() != 8 {
            return err("legacy extent table must have 8 entries");
        }
        let mut seg_sha = [[0u8; 32]; 8];
        let mut seg_end = 0u64;
        for (i, e) in d.location.legacy_extents.iter().enumerate() {
            let (o, l) = (parse_u64(&e.offset)?, parse_u64(&e.byte_len)?);
            let p0o = u64::from_le_bytes(p0[48 + i * 16..56 + i * 16].try_into().unwrap());
            let p0l = u64::from_le_bytes(p0[56 + i * 16..64 + i * 16].try_into().unwrap());
            if (o, l) != (p0o, p0l) {
                return err("legacy extent table disagrees with page 0");
            }
            if i == 0 {
                if o != PAGE || l == 0 || l > (1 << 20) {
                    return err("SEG 0 extent invalid");
                }
                seg_end = o + l;
                let s0 = read_at(&mut f, o, l as usize)?;
                let v: Value = serde_json::from_slice(&s0).map_err(|_| "SEG 0 is not JSON".to_string())?;
                if v["nxm_profile"] != "2.1-composite" || v["file_uuid"] != d.profile.file_uuid.as_str() {
                    return err("SEG 0 does not match the directory");
                }
                seg_sha[0] = Sha256::digest(&s0).into();
                if id.legacy_digests.segment_sha256[0] != hex(&seg_sha[0]) {
                    return err("SEG 0 digest mismatch");
                }
            } else {
                if (o, l) != (0, 0) {
                    return err("legacy segments 1..7 must be empty");
                }
                seg_sha[i] = Sha256::digest(b"").into();
                if id.legacy_digests.segment_sha256[i] != sha_hex(b"") {
                    return err("empty segment digest mismatch");
                }
            }
        }
        if segments_root(&seg_sha)[..] != p0[16..48] {
            return err("legacy segments root mismatch");
        }
        // Blobs and components.
        if id.components.is_empty() || id.components.len() > lim.max_components || id.blobs.len() > id.components.len()
        {
            return err("component or blob count out of range");
        }
        if id.blobs.len() != d.location.blob_locations.len() {
            return err("blob and location tables differ in length");
        }
        let mut extents: Vec<(u64, u64, String)> = vec![(0, PAGE, "page0".into()), (PAGE, seg_end, "seg0".into())];
        let mut blob_info: BTreeMap<String, (u64, u64, Vec<MemberInfo>, String)> = BTreeMap::new();
        for (b, l) in id.blobs.iter().zip(&d.location.blob_locations) {
            if !valid_hex64(&b.sha256) || !valid_hex64(&b.chunk_tree_root_sha256) || b.kind != "file-set" {
                return err("blob record invalid");
            }
            if !ALLOWED_CHUNKS.contains(&b.chunk_size_bytes) || b.chunk_size_bytes != CHUNK_BYTES {
                return err("blob chunk size not supported");
            }
            if l.sha256 != b.sha256 || l.storage_mode != "packed" {
                return err("blob is not packed in this file (linked or mismatched location)");
            }
            let blen = parse_u64(&b.byte_len)?;
            let (Some(lo), Some(ll)) = (&l.offset, &l.byte_len) else {
                return err("packed blob without offset or length");
            };
            let (boff, bl) = (parse_u64(lo)?, parse_u64(ll)?);
            if bl != blen || blen > lim.max_blob_bytes || boff < 2 * PAGE || boff % PAGE != 0 {
                return err("packed blob extent invalid or unaligned");
            }
            let bend = boff.checked_add(blen).ok_or("blob extent overflow")?;
            if bend > dir_off {
                return err("blob extent runs into the directory or past the end");
            }
            let members = b.members.as_ref().ok_or("file-set blob without members")?;
            if members.is_empty() || members.len() > lim.max_members {
                return err("member count out of range");
            }
            let mut at = boff;
            let mut out = Vec::new();
            let mut prev: Option<&str> = None;
            for m in members {
                if !valid_member_name(&m.rel_name) || !valid_hex64(&m.sha256) {
                    return err("member record invalid");
                }
                // Sorted and unique: the order the folder root uses.
                if prev.is_some_and(|p| p >= m.rel_name.as_str()) {
                    return err("members not sorted or duplicated");
                }
                prev = Some(&m.rel_name);
                let ml = parse_u64(&m.byte_len)?;
                let mo = parse_u64(m.offset.as_deref().ok_or("member without offset")?)?;
                if mo != at {
                    return err("member offsets are not contiguous inside the blob");
                }
                at = at.checked_add(ml).ok_or("member extent overflow")?;
                out.push(MemberInfo {
                    name: m.rel_name.clone(),
                    bytes: ml,
                    sha256: m.sha256.clone(),
                    offset: mo,
                });
            }
            if at != bend {
                return err("members do not cover the blob exactly");
            }
            if blob_info
                .insert(b.sha256.clone(), (boff, blen, out, b.chunk_tree_root_sha256.clone()))
                .is_some()
            {
                return err("duplicate blob");
            }
            extents.push((boff, bend, format!("blob:{}", b.sha256)));
        }
        extents.push((dir_off, dir_end, "directory".into()));
        // Pairwise non-overlap + zero gaps (hidden-data check).
        extents.sort();
        for w in extents.windows(2) {
            if w[0].1 > w[1].0 {
                return err(format!("overlapping extents {} and {}", w[0].2, w[1].2));
            }
        }
        for w in extents.windows(2) {
            zero_gap(&mut f, w[0].1, w[1].0, MAX_GAP)?;
        }
        zero_gap(&mut f, dir_end, eof, MAX_END_GAP)?;
        let mut used = BTreeSet::new();
        let mut comps = Vec::new();
        let mut ids = BTreeSet::new();
        for c in &id.components {
            if c.format != COMPONENT_FORMAT {
                return err(format!(
                    "unknown component format '{}' (only {COMPONENT_FORMAT})",
                    c.format
                ));
            }
            if c.role != "data"
                || !c.required
                || !valid_id(&c.id)
                || !ids.insert(c.id.clone())
                || c.name.is_empty()
                || c.name.len() > 128
            {
                return err("component record invalid");
            }
            let (boff, blen, members, _) = blob_info
                .get(&c.blob_sha256)
                .ok_or("component names a blob that is not in the file")?;
            let root = match c.props.get("nxdb_folder_root") {
                Some(Value::String(s)) if valid_hex64(s) => s.clone(),
                _ => return err("component lacks nxdb_folder_root"),
            };
            if c.props.len() != 2 || !c.props.get("nxdb_members").is_some_and(|v| v.is_string()) {
                return err("component props not understood");
            }
            let list: Vec<(String, String)> = members.iter().map(|m| (m.name.clone(), m.sha256.clone())).collect();
            if folder_root_of(&list) != root {
                return err("declared folder root does not match the member hashes");
            }
            used.insert(c.blob_sha256.clone());
            comps.push(ComponentInfo {
                id: c.id.clone(),
                name: c.name.clone(),
                folder_root: root,
                blob_sha256: c.blob_sha256.clone(),
                blob_offset: *boff,
                blob_bytes: *blen,
                members: members.clone(),
            });
        }
        if used.len() != blob_info.len() {
            return err("a blob belongs to no declared component (hidden data)");
        }
        let blob_tree = blob_info.iter().map(|(k, v)| (k.clone(), v.3.clone())).collect();
        Ok(Self {
            path: path.to_path_buf(),
            file_bytes: len,
            file_uuid: d.profile.file_uuid,
            identity_root: d.identity_root_sha256,
            components: comps,
            chunk: CHUNK_BYTES,
            blob_tree,
        })
    }

    fn component(&self, id: &str) -> Result<&ComponentInfo, String> {
        self.components
            .iter()
            .find(|c| c.id == id)
            .ok_or_else(|| "no such component".to_string())
    }

    /// Streams one component's blob, checks its SHA-256, chunk-tree root and every member's SHA-256, and (when `out`
    /// is given) writes the members below it. Nothing is trusted before the whole blob verified.
    fn stream(&self, c: &ComponentInfo, out: Option<&Path>) -> Result<(), String> {
        let mut f = File::open(&self.path).map_err(|e| format!("cannot open: {e}"))?;
        f.seek(SeekFrom::Start(c.blob_offset))
            .map_err(|e| format!("read failed: {e}"))?;
        let mut th = TreeHasher::new(self.chunk as usize);
        let mut buf = vec![0u8; 1 << 20];
        for m in &c.members {
            let mut mh = Sha256::new();
            let mut sink = match out {
                Some(root) => {
                    let p = root.join(&m.name);
                    if let Some(parent) = p.parent() {
                        std::fs::create_dir_all(parent).map_err(|e| format!("write failed: {e}"))?;
                    }
                    Some(
                        OpenOptions::new()
                            .write(true)
                            .create_new(true)
                            .open(&p)
                            .map_err(|e| format!("write failed: {e}"))?,
                    )
                }
                None => None,
            };
            let mut left = m.bytes;
            let mut first = true;
            while left > 0 {
                let n = (left as usize).min(buf.len());
                f.read_exact(&mut buf[..n]).map_err(|e| format!("read failed: {e}"))?;
                if first {
                    check_member_kind(&m.name, &buf[..n.min(8)], m.bytes)?;
                    first = false;
                }
                mh.update(&buf[..n]);
                th.update(&buf[..n]);
                if let Some(s) = sink.as_mut() {
                    s.write_all(&buf[..n]).map_err(|e| format!("write failed: {e}"))?;
                }
                left -= n as u64;
            }
            if let Some(s) = sink {
                s.sync_all().map_err(|e| format!("write failed: {e}"))?;
            }
            if hex(&mh.finalize()) != m.sha256 {
                return err(format!("member {} does not match its SHA-256", m.name));
            }
            if m.bytes == 0 {
                check_member_kind(&m.name, &[], 0)?;
            }
        }
        let (full, total, root) = th.finish();
        if total != c.blob_bytes || hex(&full) != c.blob_sha256 {
            return err("blob SHA-256 mismatch");
        }
        if self.blob_tree.get(&c.blob_sha256).map(String::as_str) != Some(hex(&root).as_str()) {
            return err("blob chunk-tree root mismatch");
        }
        Ok(())
    }

    /// Verifies every component's blob (hashes only; writes nothing).
    pub fn verify(&self) -> Result<(), String> {
        for c in &self.components {
            self.stream(c, None)?;
        }
        Ok(())
    }

    /// Unpacks one component into the new folder `dest` (must not exist; its parent must). The folder is built
    /// beside `dest` and renamed into place only after every hash matched; a failure removes it.
    pub fn unpack_component(&self, id: &str, dest: &Path) -> Result<String, String> {
        let c = self.component(id)?;
        if dest.exists() {
            return err("destination exists; refusing to overwrite");
        }
        let tmp = temp_path_for(dest).map_err(|e| e.to_string())?;
        std::fs::create_dir(&tmp).map_err(|e| format!("cannot create folder: {e}"))?;
        let r = self.stream(c, Some(&tmp));
        match r {
            Ok(()) => {
                if dest.exists() {
                    let _ = std::fs::remove_dir_all(&tmp);
                    return err("destination appeared while unpacking; refusing to overwrite");
                }
                std::fs::rename(&tmp, dest).map_err(|e| format!("cannot publish folder: {e}"))?;
                Ok(c.folder_root.clone())
            }
            Err(e) => {
                let _ = std::fs::remove_dir_all(&tmp);
                Err(e)
            }
        }
    }

    /// Reads one member's bytes without unpacking; the member's SHA-256 is checked. `cap` bounds the allocation.
    pub fn read_member(&self, id: &str, name: &str, cap: u64) -> Result<Vec<u8>, String> {
        let m = self
            .component(id)?
            .members
            .iter()
            .find(|m| m.name == name)
            .ok_or("no such member")?;
        if m.bytes > cap {
            return err("member above the read cap");
        }
        let b = read_at(
            &mut File::open(&self.path).map_err(|e| format!("cannot open: {e}"))?,
            m.offset,
            m.bytes as usize,
        )?;
        if sha_hex(&b) != m.sha256 {
            return err("member does not match its SHA-256");
        }
        Ok(b)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// `.nexus` read-only view
// ---------------------------------------------------------------------------------------------------------------

const NEXUS_MAGIC: [u8; 8] = *b"NEXUS\x00\x01\x00";
const NEXUS_HEADER: usize = 64;
const MAX_NEXUS_MANIFEST: u32 = 64 << 20;
const MAX_NEXUS_TENSORS: usize = 65_535;
const MAX_NEXUS_LAYERS: usize = 100_000;

#[derive(Debug, Deserialize)]
struct NxArch {
    family: String,
    kind: String,
    num_layers: usize,
}
#[derive(Debug, Deserialize)]
struct NxLayer {
    index: usize,
    kind: String,
    tensors: BTreeMap<String, String>,
}
#[derive(Debug, Deserialize)]
struct NxTensor {
    name: String,
    shape: Vec<u64>,
    dtype: String,
    byte_offset: u64,
    byte_len: u64,
}
/// Only these manifest fields are read (the rest is covered by the manifest SHA-256 but not interpreted).
#[derive(Debug, Deserialize)]
struct NxManifest {
    format_version: u32,
    architecture: NxArch,
    layers: Vec<NxLayer>,
    tensors: Vec<NxTensor>,
    #[serde(default)]
    payload_sha256: Option<String>,
}

/// One tensor of a `.nexus` file as an NXDB-style extent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extent {
    pub name: String,
    /// Layer index when a layer's tensor map names it.
    pub layer: Option<u32>,
    /// The layer-local role (`q_proj`, `a_log`, ...) when a layer names it.
    pub role: Option<String>,
    pub dtype: String,
    pub shape: Vec<u64>,
    /// Absolute file offset.
    pub offset: u64,
    pub bytes: u64,
}

/// A strict, read-only view of a `.nexus` v1 file. There is no write method; the file is opened read-only.
#[derive(Debug)]
pub struct NexusView {
    path: PathBuf,
    pub family: String,
    pub arch_kind: String,
    /// Per layer, in order: the `.nexus` layer kind string (`attention_mlp`, `mamba_ssm`, ...).
    pub layer_kinds: Vec<String>,
    pub extents: Vec<Extent>,
    payload_offset: u64,
    payload_len: u64,
    payload_sha256: Option<String>,
}

fn valid_tensor_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 256
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':' | b'/'))
}

impl NexusView {
    /// Opens `path` and checks header, manifest hash, tensor table, alignment, overlap, zero padding and the end of
    /// the file. Tensor bytes are not read.
    pub fn open(path: &Path) -> Result<Self, String> {
        let mut f = File::open(path).map_err(|e| format!("cannot open: {e}"))?;
        let md = f.metadata().map_err(|e| format!("cannot stat: {e}"))?;
        if !md.is_file() {
            return err("not a regular file");
        }
        let flen = md.len();
        if flen < NEXUS_HEADER as u64 {
            return err("shorter than the 64-byte header");
        }
        let h = read_at(&mut f, 0, NEXUS_HEADER)?;
        if h[0..8] != NEXUS_MAGIC {
            return err("not a .nexus v1 file");
        }
        let flags = u16::from_le_bytes([h[8], h[9]]);
        let align = u16::from_le_bytes([h[10], h[11]]) as u64;
        let moff = u32::from_le_bytes(h[12..16].try_into().unwrap());
        let mlen = u32::from_le_bytes(h[16..20].try_into().unwrap());
        let poff = u32::from_le_bytes(h[20..24].try_into().unwrap()) as u64;
        let plen = u64::from_le_bytes(h[24..32].try_into().unwrap());
        if flags & !0xF != 0 {
            return err("reserved header flags set");
        }
        if align == 0 || !align.is_power_of_two() || align > PAGE {
            return err("alignment must be a power of two up to 4096");
        }
        if moff as usize != NEXUS_HEADER || mlen == 0 || mlen > MAX_NEXUS_MANIFEST {
            return err("manifest offset or length invalid");
        }
        let mend = NEXUS_HEADER as u64 + mlen as u64;
        let want_poff = mend.div_ceil(align) * align;
        if poff != want_poff {
            return err("payload offset is not the aligned end of the manifest");
        }
        // SECURITY: no hidden tail (CWE-434): the file is exactly header + manifest + padding + payload.
        if poff.checked_add(plen) != Some(flen) {
            return err("file length does not equal payload offset + payload length (hidden tail or truncation)");
        }
        let man = read_at(&mut f, moff as u64, mlen as usize)?;
        // SECURITY: the manifest hash is checked before the manifest is parsed (CWE-345).
        if h[32..64] != Sha256::digest(&man)[..] {
            return err("manifest SHA-256 mismatch");
        }
        zero_gap(&mut f, mend, poff, PAGE)?;
        let m: NxManifest = serde_json::from_slice(&man).map_err(|e| format!("manifest refused: {e}"))?;
        if m.format_version != 1 {
            return err("unsupported .nexus format version");
        }
        if m.tensors.len() > MAX_NEXUS_TENSORS
            || m.layers.len() > MAX_NEXUS_LAYERS
            || m.layers.len() != m.architecture.num_layers
        {
            return err("tensor or layer count out of range");
        }
        let token =
            |s: &str| !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
        if !token(&m.architecture.family) || !token(&m.architecture.kind) {
            return err("architecture strings invalid");
        }
        // Tensor table.
        let mut by_name: BTreeMap<&str, usize> = BTreeMap::new();
        for (i, t) in m.tensors.iter().enumerate() {
            if !valid_tensor_name(&t.name)
                || !token(&t.dtype)
                || t.shape.len() > 8
                || by_name.insert(&t.name, i).is_some()
            {
                return err("tensor record invalid or duplicated");
            }
            if t.byte_offset % align != 0 {
                return err("tensor offset is not aligned");
            }
            let end = t.byte_offset.checked_add(t.byte_len).ok_or("tensor extent overflow")?;
            if end > plen {
                return err("tensor extends past the payload");
            }
        }
        let mut order: Vec<usize> = (0..m.tensors.len()).collect();
        order.sort_by_key(|&i| m.tensors[i].byte_offset);
        let mut at = 0u64;
        for &i in &order {
            let t = &m.tensors[i];
            if t.byte_offset < at {
                return err("tensor extents overlap");
            }
            zero_gap(&mut f, poff + at, poff + t.byte_offset, align)?;
            at = t.byte_offset + t.byte_len;
        }
        zero_gap(&mut f, poff + at, poff + plen, align)?;
        // Layers: contiguous indices; every named tensor must exist.
        let mut layer_of: BTreeMap<&str, (u32, &str)> = BTreeMap::new();
        let mut kinds = Vec::new();
        for (i, l) in m.layers.iter().enumerate() {
            if l.index != i || !token(&l.kind) || l.tensors.len() > 8192 {
                return err("layer records invalid or out of order");
            }
            for (role, tname) in &l.tensors {
                if !by_name.contains_key(tname.as_str()) {
                    return err("a layer names a tensor that is not in the table");
                }
                layer_of.insert(tname, (i as u32, role));
            }
            kinds.push(l.kind.clone());
        }
        if let Some(p) = &m.payload_sha256 {
            if !valid_hex64(p) {
                return err("payload digest is not hex");
            }
        }
        let extents = m
            .tensors
            .iter()
            .map(|t| {
                let lr = layer_of.get(t.name.as_str());
                Extent {
                    name: t.name.clone(),
                    layer: lr.map(|x| x.0),
                    role: lr.map(|x| x.1.to_string()),
                    dtype: t.dtype.clone(),
                    shape: t.shape.clone(),
                    offset: poff + t.byte_offset,
                    bytes: t.byte_len,
                }
            })
            .collect();
        Ok(Self {
            path: path.to_path_buf(),
            family: m.architecture.family,
            arch_kind: m.architecture.kind,
            layer_kinds: kinds,
            extents,
            payload_offset: poff,
            payload_len: plen,
            payload_sha256: m.payload_sha256,
        })
    }

    /// Extents of one layer.
    pub fn layer_extents(&self, layer: u32) -> Vec<&Extent> {
        self.extents.iter().filter(|e| e.layer == Some(layer)).collect()
    }

    /// Reads one tensor's bytes (read-only). Not hash-checked per tensor: `.nexus` has no per-tensor digest; call
    /// `verify_payload` for the one integrity check the format offers.
    pub fn read_extent(&self, name: &str, cap: u64) -> Result<Vec<u8>, String> {
        let e = self.extents.iter().find(|e| e.name == name).ok_or("no such tensor")?;
        if e.bytes > cap {
            return err("tensor above the read cap");
        }
        read_at(
            &mut File::open(&self.path).map_err(|e| format!("cannot open: {e}"))?,
            e.offset,
            e.bytes as usize,
        )
    }

    /// `Some(true)` when the recorded payload SHA-256 matches, `Some(false)` when it does not, `None` when the file
    /// records none (older compilers).
    pub fn verify_payload(&self) -> Result<Option<bool>, String> {
        let Some(want) = &self.payload_sha256 else {
            return Ok(None);
        };
        let mut f = File::open(&self.path).map_err(|e| format!("cannot open: {e}"))?;
        f.seek(SeekFrom::Start(self.payload_offset))
            .map_err(|e| format!("read failed: {e}"))?;
        let mut h = Sha256::new();
        let mut buf = vec![0u8; 1 << 20];
        let mut left = self.payload_len;
        while left > 0 {
            let n = (left as usize).min(buf.len());
            f.read_exact(&mut buf[..n]).map_err(|e| format!("read failed: {e}"))?;
            h.update(&buf[..n]);
            left -= n as u64;
        }
        Ok(Some(hex(&h.finalize()) == *want))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::partition::{PartitionWriter, SegmentKind};

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nxdb-nxm-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Writes a small real partition file with one segment of `n` pseudo-random-ish bytes.
    fn part(dest: &Path, seed: u8, n: usize) {
        std::fs::create_dir_all(dest.parent().unwrap()).unwrap();
        let mut w = PartitionWriter::create(dest, if n > (8 << 20) { 1 << 20 } else { 64 << 10 }, 4096 * 4).unwrap();
        let data: Vec<u8> = (0..n).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect();
        w.add_segment(
            "data/x",
            SegmentKind::Table,
            Default::default(),
            &mut &data[..],
            data.len() as u64,
        )
        .unwrap();
        w.finish().unwrap();
    }

    fn folder(root: &Path, seed: u8) -> PathBuf {
        part(&root.join("model.nxdbp"), seed, 150_000);
        part(&root.join("layers/l00000.nxdbp"), seed + 1, 70_000);
        part(&root.join("layers/l00001.nxdbp"), seed + 2, 1000);
        std::fs::write(root.join("kinds.json"), b"{\"k\":1}").unwrap();
        root.to_path_buf()
    }

    fn input(id: &str, p: &Path) -> FolderInput {
        FolderInput {
            id: id.into(),
            name: id.into(),
            folder: p.to_path_buf(),
        }
    }

    const UUID: &str = "11111111-2222-3333-4444-555555555555";

    #[test]
    fn a_folder_goes_into_nxm_and_comes_back_byte_identical_with_the_same_root() {
        let d = tmp("rt");
        let f = folder(&d.join("src"), 7);
        let rep = pack_folders(&[input("m1", &f)], UUID, &d.join("a.nxm"), &Limits::default()).unwrap();
        assert_eq!((rep.blobs, rep.members), (1, 4));
        let n = NxmFile::open(&d.join("a.nxm"), &Limits::default()).unwrap();
        n.verify().unwrap();
        let root = n.unpack_component("m1", &d.join("out")).unwrap();
        assert_eq!(root, folder_root(&f).unwrap());
        assert_eq!(folder_root(&d.join("out")).unwrap(), root);
        for rel in [
            "model.nxdbp",
            "layers/l00000.nxdbp",
            "layers/l00001.nxdbp",
            "kinds.json",
        ] {
            assert_eq!(
                std::fs::read(f.join(rel)).unwrap(),
                std::fs::read(d.join("out").join(rel)).unwrap(),
                "{rel}"
            );
        }
        // The partition's own Merkle root is the same on both sides.
        let r = |p: &Path| {
            crate::partition::PartitionReader::open(p)
                .unwrap()
                .manifest()
                .root
                .clone()
        };
        assert_eq!(r(&f.join("model.nxdbp")), r(&d.join("out/model.nxdbp")));
        // A member can be read without unpacking, hash-checked.
        assert_eq!(n.read_member("m1", "kinds.json", 1 << 20).unwrap(), b"{\"k\":1}");
        assert!(n.read_member("m1", "kinds.json", 3).is_err());
        // Unpacking never overwrites.
        assert!(n.unpack_component("m1", &d.join("out")).is_err());
        // Packing is deterministic (same bytes in, same file out).
        pack_folders(&[input("m1", &f)], UUID, &d.join("b.nxm"), &Limits::default()).unwrap();
        assert_eq!(
            std::fs::read(d.join("a.nxm")).unwrap(),
            std::fs::read(d.join("b.nxm")).unwrap()
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn many_folders_and_identical_folders_share_a_blob() {
        let d = tmp("many");
        let a = folder(&d.join("a"), 1);
        let b = folder(&d.join("b"), 50);
        let a2 = {
            // A byte-identical copy of `a`.
            let c = d.join("a2");
            std::fs::create_dir_all(c.join("layers")).unwrap();
            for rel in [
                "model.nxdbp",
                "layers/l00000.nxdbp",
                "layers/l00001.nxdbp",
                "kinds.json",
            ] {
                std::fs::copy(a.join(rel), c.join(rel)).unwrap();
            }
            c
        };
        let rep = pack_folders(
            &[input("fam-a", &a), input("fam-b", &b), input("fam-a2", &a2)],
            UUID,
            &d.join("x.nxm"),
            &Limits::default(),
        )
        .unwrap();
        assert_eq!((rep.blobs, rep.components.len()), (2, 3));
        let n = NxmFile::open(&d.join("x.nxm"), &Limits::default()).unwrap();
        n.verify().unwrap();
        for (id, src) in [("fam-a", &a), ("fam-b", &b), ("fam-a2", &a2)] {
            n.unpack_component(id, &d.join(format!("o-{id}"))).unwrap();
            assert_eq!(
                folder_root(&d.join(format!("o-{id}"))).unwrap(),
                folder_root(src).unwrap()
            );
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    fn packed(d: &Path) -> PathBuf {
        let f = folder(&d.join("src"), 3);
        pack_folders(&[input("m1", &f)], UUID, &d.join("a.nxm"), &Limits::default()).unwrap();
        d.join("a.nxm")
    }

    fn open_after(d: &Path, edit: impl Fn(&mut Vec<u8>)) -> Result<NxmFile, String> {
        let mut b = std::fs::read(d.join("a.nxm")).unwrap();
        edit(&mut b);
        let p = d.join("bad.nxm");
        std::fs::write(&p, b).unwrap();
        NxmFile::open(&p, &Limits::default())
    }

    #[test]
    fn hidden_tails_gaps_and_changed_bytes_are_refused() {
        let d = tmp("hostile");
        packed(&d);
        // A hidden tail (a ZIP or pickle appended).
        let e = open_after(&d, |b| b.extend(b"PK\x03\x04 hidden")).unwrap_err();
        assert!(e.contains("hidden tail"), "{e}");
        // A hidden payload in the alignment padding after SEG 0 (page 1 is mostly padding).
        let e = open_after(&d, |b| b[4096 + 200] = 0x41).unwrap_err();
        assert!(e.contains("non-zero") || e.contains("hidden"), "{e}");
        // A ZIP end record in the tail window (inside the directory padding region).
        let e = open_after(&d, |b| {
            let n = b.len();
            b[n - 10..n - 6].copy_from_slice(b"PK\x05\x06");
        })
        .unwrap_err();
        assert!(e.contains("ZIP") || e.contains("non-zero"), "{e}");
        // A flipped bit in the directory: hash mismatch; in page 0 filler: refused; wrong magic: refused.
        let e = open_after(&d, |b| {
            let n = b.len();
            let pos = b.iter().rposition(|&x| x == b'}').unwrap();
            assert!(pos < n);
            b[pos - 3] ^= 1;
        })
        .unwrap_err();
        assert!(e.contains("directory"), "{e}");
        assert!(open_after(&d, |b| b[300] = 1).is_err());
        assert!(open_after(&d, |b| b[0] = b'X').is_err());
        // Truncation, and a changed blob byte (open succeeds: structure only; verify and unpack refuse).
        assert!(open_after(&d, |b| b.truncate(b.len() - 4096)).is_err());
        let n = open_after(&d, |b| b[8192 + 5000] ^= 0x10).unwrap();
        assert!(n.verify().is_err());
        assert!(n.unpack_component("m1", &d.join("o")).is_err());
        assert!(!d.join("o").exists(), "a failed unpack publishes nothing");
        // Unknown component format and a second generation slot.
        assert!(open_after(&d, |b| b[SLOT_B] = 1).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Rewrites the directory of a packed file through `edit` and fixes every hash, so the refusal comes from the
    /// semantic check and not from a hash mismatch.
    fn rewrite_dir(d: &Path, edit: impl Fn(&mut Value)) -> Result<NxmFile, String> {
        let mut b = std::fs::read(d.join("a.nxm")).unwrap();
        let slot = SLOT_A;
        let off = u64::from_le_bytes(b[slot + 24..slot + 32].try_into().unwrap()) as usize;
        let len = u64::from_le_bytes(b[slot + 32..slot + 40].try_into().unwrap()) as usize;
        let mut v: Value = serde_json::from_slice(&b[off..off + len]).unwrap();
        edit(&mut v);
        let id = identity_root(&v["identity"]).unwrap();
        v["identity_root_sha256"] = json!(id);
        v["ledger"]["entries"][0]["identity_root_sha256"] = json!(id);
        let nd = jcs(&v).unwrap();
        // Keep the old region size: pad with zeros (or fail the test if the new directory is longer).
        assert!(nd.len() <= len + 4000);
        let mut newb = b[..off].to_vec();
        newb.extend(&nd);
        while !newb.len().is_multiple_of(4096) {
            newb.push(0);
        }
        let eof = newb.len() as u64;
        let dsha: [u8; 32] = Sha256::digest(&nd).into();
        let s = encode_slot(1, off as u64, nd.len() as u64, &dsha, eof);
        newb[slot..slot + SLOT_LEN].copy_from_slice(&s);
        b = newb;
        let p = d.join("bad.nxm");
        std::fs::write(&p, b).unwrap();
        NxmFile::open(&p, &Limits::default())
    }

    #[test]
    fn unknown_components_and_undeclared_structures_are_refused() {
        let d = tmp("decl");
        packed(&d);
        assert!(rewrite_dir(&d, |_| {}).is_ok(), "the harness itself is sound");
        let e = rewrite_dir(&d, |v| v["identity"]["components"][0]["format"] = json!("gguf")).unwrap_err();
        assert!(e.contains("unknown component"), "{e}");
        let e = rewrite_dir(&d, |v| v["identity"]["pipelines"] = json!([{"id": "p"}])).unwrap_err();
        assert!(e.contains("does not know"), "{e}");
        let e = rewrite_dir(&d, |v| v["identity"]["extra"] = json!(1)).unwrap_err();
        assert!(e.contains("refused"), "{e}");
        let e = rewrite_dir(&d, |v| {
            v["location"]["blob_locations"][0]["storage_mode"] = json!("linked")
        })
        .unwrap_err();
        assert!(e.contains("not packed"), "{e}");
        // Unaligned blob offset.
        let e = rewrite_dir(&d, |v| {
            v["location"]["blob_locations"][0]["offset"] = json!("8193");
        })
        .unwrap_err();
        assert!(e.contains("unaligned") || e.contains("contiguous"), "{e}");
        // Overlap: move the blob onto SEG 0's page.
        let e = rewrite_dir(&d, |v| {
            v["location"]["blob_locations"][0]["offset"] = json!("4096");
        })
        .unwrap_err();
        assert!(
            e.contains("overlap") || e.contains("contiguous") || e.contains("unaligned"),
            "{e}"
        );
        // A member name that escapes, and a member that is not a partition / JSON.
        let e = rewrite_dir(&d, |v| {
            v["identity"]["blobs"][0]["members"][0]["rel_name"] = json!("../x.nxdbp")
        })
        .unwrap_err();
        assert!(e.contains("member record invalid"), "{e}");
        let e = rewrite_dir(&d, |v| {
            v["identity"]["blobs"][0]["members"][0]["rel_name"] = json!("a.pkl")
        })
        .unwrap_err();
        assert!(e.contains("member record invalid"), "{e}");
        // A blob that no component declares.
        let e = rewrite_dir(&d, |v| v["identity"]["components"] = json!([])).unwrap_err();
        assert!(e.contains("count"), "{e}");
        // A directory that is valid JSON but not canonical (a space).
        let mut b = std::fs::read(d.join("a.nxm")).unwrap();
        let off = u64::from_le_bytes(b[SLOT_A + 24..SLOT_A + 32].try_into().unwrap()) as usize;
        let len = u64::from_le_bytes(b[SLOT_A + 32..SLOT_A + 40].try_into().unwrap()) as usize;
        let mut nd = b[off..off + len].to_vec();
        nd.insert(1, b' ');
        let dsha: [u8; 32] = Sha256::digest(&nd).into();
        let eof = (b.len()) as u64;
        b.truncate(off);
        b.extend(&nd);
        while b.len() as u64 != eof {
            b.push(0);
        }
        let s = encode_slot(1, off as u64, nd.len() as u64, &dsha, eof);
        b[SLOT_A..SLOT_A + SLOT_LEN].copy_from_slice(&s);
        std::fs::write(d.join("bad.nxm"), &b).unwrap();
        assert!(NxmFile::open(&d.join("bad.nxm"), &Limits::default())
            .unwrap_err()
            .contains("canonical"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn the_writer_refuses_foreign_files_links_and_overwrites() {
        let d = tmp("writer");
        let f = folder(&d.join("src"), 9);
        // A file that is not a partition, and one outside the allow-list.
        std::fs::write(f.join("extra.nxdbp"), b"PK\x03\x04 not a partition").unwrap();
        let e = pack_folders(&[input("m", &f)], UUID, &d.join("a.nxm"), &Limits::default()).unwrap_err();
        assert!(e.contains("not an nxdb partition"), "{e}");
        std::fs::remove_file(f.join("extra.nxdbp")).unwrap();
        std::fs::write(f.join("weights.bin"), b"x").unwrap();
        assert!(pack_folders(&[input("m", &f)], UUID, &d.join("a.nxm"), &Limits::default()).is_err());
        std::fs::remove_file(f.join("weights.bin")).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/etc/passwd", f.join("link.json")).unwrap();
            assert!(pack_folders(&[input("m", &f)], UUID, &d.join("a.nxm"), &Limits::default()).is_err());
            std::fs::remove_file(f.join("link.json")).unwrap();
        }
        assert!(pack_folders(&[input("Bad Id", &f)], UUID, &d.join("a.nxm"), &Limits::default()).is_err());
        assert!(pack_folders(&[input("m", &f)], "not-a-uuid", &d.join("a.nxm"), &Limits::default()).is_err());
        assert!(!d.join("a.nxm").exists(), "failed packs leave nothing");
        pack_folders(&[input("m", &f)], UUID, &d.join("a.nxm"), &Limits::default()).unwrap();
        assert!(pack_folders(&[input("m", &f)], UUID, &d.join("a.nxm"), &Limits::default()).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn canonical_json_matches_rfc_8785_examples() {
        let v = json!({"b": 1, "a": [true, null, "x\n\"y"], "é": {"z": 0, "A": -5}});
        assert_eq!(
            String::from_utf8(jcs(&v).unwrap()).unwrap(),
            "{\"a\":[true,null,\"x\\n\\\"y\"],\"b\":1,\"é\":{\"A\":-5,\"z\":0}}"
        );
        assert!(jcs(&json!(1.5)).is_err());
        // RFC 6962: 3 leaves = H(H(l0,l1), l2); empty = SHA-256("").
        let l: Vec<[u8; 32]> = (0..3u8).map(|i| leaf_hash(&[i])).collect();
        assert_eq!(tree_root(&l), node_hash(&node_hash(&l[0], &l[1]), &l[2]));
        assert_eq!(tree_root(&[]).to_vec(), Sha256::digest(b"").to_vec());
    }

    /// Cost of the round trip on a larger folder; run with `--release -- --ignored --nocapture` (numbers only).
    #[test]
    #[ignore]
    fn measure_round_trip_cost() {
        let d = tmp("bench");
        let mb: usize = std::env::var("NXDB_BENCH_MB")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(256);
        let f = d.join("src");
        for i in 0..8 {
            part(&f.join(format!("layers/l{i:05}.nxdbp")), i as u8, mb * (1 << 20) / 8);
        }
        part(&f.join("model.nxdbp"), 99, 1 << 20);
        let t = std::time::Instant::now();
        let src_root = folder_root(&f).unwrap();
        let t_hash = t.elapsed();
        let t = std::time::Instant::now();
        let rep = pack_folders(&[input("m", &f)], UUID, &d.join("a.nxm"), &Limits::default()).unwrap();
        let t_pack = t.elapsed();
        let t = std::time::Instant::now();
        let n = NxmFile::open(&d.join("a.nxm"), &Limits::default()).unwrap();
        let t_open = t.elapsed();
        let t = std::time::Instant::now();
        n.verify().unwrap();
        let t_verify = t.elapsed();
        let t = std::time::Instant::now();
        let root = n.unpack_component("m", &d.join("out")).unwrap();
        let t_unpack = t.elapsed();
        assert_eq!(root, src_root);
        assert_eq!(folder_root(&d.join("out")).unwrap(), src_root);
        println!(
            "BENCH payload={} B file={} B overhead={} B; folder_root(hash only)={:?} pack(+self-check)={:?} open={:?} verify={:?} unpack={:?}",
            rep.payload_bytes,
            rep.file_bytes,
            rep.file_bytes - rep.payload_bytes,
            t_hash,
            t_pack,
            t_open,
            t_verify,
            t_unpack
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    // ---- .nexus view ----

    /// A tiny `.nexus` v1 file written to the spec: header, manifest, padding, 64-byte aligned payload.
    fn nexus_file(path: &Path, tail: &[u8], payload_digest: bool) -> Vec<u8> {
        let tensors: Vec<(&str, Vec<u8>)> = vec![
            ("token_embd.weight", vec![1u8; 100]),
            ("layers.0.attn.q_proj.weight", vec![2u8; 70]),
            ("layers.1.ssm.in_proj.weight", vec![3u8; 64]),
        ];
        let mut payload = Vec::new();
        let mut entries = Vec::new();
        for (n, b) in &tensors {
            while payload.len() % 64 != 0 {
                payload.push(0);
            }
            entries.push(json!({"name": n, "shape": [b.len()], "dtype": "F32", "byte_offset": payload.len(), "byte_len": b.len()}));
            payload.extend(b);
        }
        let mut m = json!({
            "format_version": 1,
            "source": {"format": "gguf", "origin": "x", "digest": "sha256:00", "quant_policy": "f16"},
            "architecture": {"kind": "hybrid_attention_ssm", "family": "jamba", "num_layers": 2},
            "layers": [
                {"index": 0, "kind": "attention_mlp", "tensors": {"q_proj": "layers.0.attn.q_proj.weight"}},
                {"index": 1, "kind": "mamba_ssm", "tensors": {"in_proj": "layers.1.ssm.in_proj.weight"}}
            ],
            "tensors": entries,
            "unrelated": {"kept": "but not read"}
        });
        if payload_digest {
            m["payload_sha256"] = json!(sha_hex(&payload));
        }
        let man = serde_json::to_vec(&m).unwrap();
        let poff = (64 + man.len()).div_ceil(64) * 64;
        let mut f = Vec::new();
        f.extend(NEXUS_MAGIC);
        f.extend(0u16.to_le_bytes());
        f.extend(64u16.to_le_bytes());
        f.extend(64u32.to_le_bytes());
        f.extend((man.len() as u32).to_le_bytes());
        f.extend((poff as u32).to_le_bytes());
        f.extend((payload.len() as u64).to_le_bytes());
        f.extend(Sha256::digest(&man));
        f.extend(&man);
        while f.len() < poff {
            f.push(0);
        }
        f.extend(&payload);
        f.extend(tail);
        std::fs::write(path, &f).unwrap();
        f
    }

    #[test]
    fn nexus_layers_are_readable_as_extents_read_only() {
        let d = tmp("nexus");
        let raw = nexus_file(&d.join("m.nexus"), b"", true);
        let v = NexusView::open(&d.join("m.nexus")).unwrap();
        assert_eq!(
            (v.family.as_str(), v.layer_kinds.clone()),
            ("jamba", vec!["attention_mlp".to_string(), "mamba_ssm".to_string()])
        );
        assert_eq!(v.extents.len(), 3);
        let l1 = v.layer_extents(1);
        assert_eq!((l1.len(), l1[0].role.as_deref()), (1, Some("in_proj")));
        assert_eq!(
            v.read_extent("layers.1.ssm.in_proj.weight", 1 << 20).unwrap(),
            vec![3u8; 64]
        );
        assert_eq!(
            v.read_extent("token_embd.weight", 10).unwrap_err(),
            "tensor above the read cap"
        );
        let e = &v.extents[1];
        assert_eq!(
            &raw[e.offset as usize..(e.offset + e.bytes) as usize],
            &vec![2u8; 70][..]
        );
        assert_eq!(v.verify_payload().unwrap(), Some(true));
        // Without a recorded digest the view says so instead of claiming a check.
        nexus_file(&d.join("n.nexus"), b"", false);
        assert_eq!(
            NexusView::open(&d.join("n.nexus")).unwrap().verify_payload().unwrap(),
            None
        );
        // Hidden tail, changed manifest, changed padding, changed payload byte (digest), truncation.
        nexus_file(&d.join("t.nexus"), b"PK\x05\x06", true);
        assert!(NexusView::open(&d.join("t.nexus")).unwrap_err().contains("hidden tail"));
        for (i, pos) in [(0usize, 70usize), (1, 64 + 200)].iter().enumerate() {
            let mut b = raw.clone();
            let p = pos.1.min(b.len() - 1);
            b[p] ^= 1;
            std::fs::write(d.join(format!("c{i}.nexus")), &b).unwrap();
            let r = NexusView::open(&d.join(format!("c{i}.nexus")));
            assert!(
                r.is_err() || r.unwrap().verify_payload().unwrap() == Some(false),
                "case {i}"
            );
        }
        let mut b = raw.clone();
        let last = b.len() - 1;
        b[last] ^= 1;
        std::fs::write(d.join("p.nexus"), &b).unwrap();
        assert_eq!(
            NexusView::open(&d.join("p.nexus")).unwrap().verify_payload().unwrap(),
            Some(false)
        );
        let mut b = raw.clone();
        b.truncate(b.len() - 8);
        std::fs::write(d.join("s.nexus"), &b).unwrap();
        assert!(NexusView::open(&d.join("s.nexus")).is_err());
        // A non-zero byte in the padding between tensors (hidden data).
        let mut b = raw.clone();
        let poff = u32::from_le_bytes(b[20..24].try_into().unwrap()) as usize;
        b[poff + 100] = 7;
        std::fs::write(d.join("g.nexus"), &b).unwrap();
        assert!(NexusView::open(&d.join("g.nexus")).unwrap_err().contains("non-zero"));
        std::fs::remove_dir_all(&d).unwrap();
    }
}

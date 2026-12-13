// =============================================================================
// File: crates/nxdb/src/body_code.rs
// Purpose: NXDB-58.3 (EMB-3 carried into NXDB, plan section 2.16): the code graph of an embodied agent.
//          Programming without driving an editor and without re-reading whole files: a project root is indexed
//          into files, symbols (functions, types, classes, methods, modules) and references; an agent outlines a
//          file, finds a symbol, reads just that symbol, finds where its name is used, and replaces just that
//          symbol with a SHA-256 precondition, an atomic write and an undo journal. Same scanners, handles, error
//          codes and answers as nexus-embodb `codegraph.rs`.
//          What NXDB changes:
//          - The index is kept on disk as one partition plus a small log of per-file re-indexes (folded into the
//            partition when it grows), instead of a SQLite table written row by row.
//          - NXDB-58.3b (format `nxdb-codegraph-v2`): the partition holds four KB3 keyed-block segments (body_kb.rs:
//            a binary key table per block, so a read parses only its value): `outline/kb` (`path:` -> the file's
//            record, a handle -> its compact symbol record; a file's keys kept in one block when they fit, so an
//            outline reads one block), `defs/kb` and `uses/kb` (name -> paged definitions / uses), `refs/kb` (path
//            -> the file's references, read only to rebuild the whole index). An open checks the manifest only;
//            each block index is read and checked on first use; an answer reads and checks one or two 8 KiB blocks
//            (the last one per segment is kept for the next read); the log is an overlay of per-file entries. The
//            whole index is decoded into memory only for a write (re-index, replace, undo) or `bench`. The NXDB-58.3
//            layout (`nxdb-codegraph-v1`, one JSON segment, decoded at open) is still read.
//          - Every edit and undo is a record in the body's hash-chained journal (body.rs, faculty `code`), so the
//            edit history is tamper-evident, readable at any past moment and checked by `nxdb body verify`. The
//            bytes an undo restores are kept as one file per edit under `code-before/` in the body folder, and an
//            undo only writes them back after their SHA-256 matches the journal.
//          - If an edit cannot be journaled, the file is put back as it was (no unaudited change, NIST AU-2).
// Inputs:  the root folder (chosen by the owner); handles, paths and replacement text from an agent or a model
//          (UNTRUSTED). File contents are data; nothing here runs code.
// Outputs: symbols, texts, reference lines; edited files under the root.
// Security controls:
//   - Root confinement (CWE-22, CWE-59): relative paths only, no `..`, no `:`, canonical path under the canonical
//     root, links never followed while indexing, edits only touch indexed regular files.
//   - Optimistic concurrency (CWE-367): a replace needs the SHA-256 of the symbol text the agent read; the whole
//     file is re-read just before writing; an undo only restores when the file is exactly what the edit wrote.
//   - Atomic writes (CWE-377, CWE-59): temp file in the same folder, created exclusively with a random name,
//     synced, renamed over the original; the original permissions are kept.
//   - Integrity (NIST SI-7, CWE-345): no index byte is used before its SHA-256 matched: a block index against the
//     segment attribute in the verified manifest, a block against its index entry, a decoded segment through its
//     partition chunks. A block that fails answers `index_damaged` (fail closed; `index` rebuilds). Each log line
//     carries its SHA-256 (a bad or torn line ends the log; the files it names are re-indexed on their next
//     read). Undo bytes are checked against the journaled hash before they are written back.
//   - Privacy (CWE-200, CWE-359): the journal names the root by a salted hash, never its absolute path (which
//     can hold a user name).
//   - Bounds (CWE-400, CWE-770): file <= 2 MiB, files <= 50,000, depth <= 32, replacement <= 1 MiB, undo bytes
//     <= 64 MiB per body (oldest dropped; their undo then answers `undo_expired`), refs <= 200,000, index log
//     <= 64 MiB, index segment <= 1 GiB, keyed blocks <= 2^20 per segment with keys <= 4,096 bytes (an index with
//     a longer key is written as v1), keys collected by one outline read <= 2^20, names asked 1..=256 bytes.
// Dependencies: serde / serde_json (pinned), sha2 via body_atlas::sha256_hex, ring (CSPRNG temp names, already a
//          dependency of the body), crate::partition (lazy segments), crate::body_kb (keyed blocks),
//          crate::codescan (copy of nexus-codescan).
// =============================================================================

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{BufRead, Write};
use std::path::{Component, Path, PathBuf};

use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};

use crate::body::Body;
use crate::body_atlas::{printable, sha256_hex};
use crate::body_kb::{self, Index as KbIndex};
use crate::codescan::{clean, scan, Lang, Symbol};
use crate::partition::{LazySegment, PartitionReader, PartitionWriter, SegmentKind};

/// Largest source file indexed or edited.
pub const MAX_FILE_BYTES: usize = 2 << 20;
/// Most files indexed.
pub const MAX_FILES: usize = 50_000;
/// Largest replacement text.
pub const MAX_REPLACEMENT_BYTES: usize = 1 << 20;
/// Undo bytes kept per body (oldest dropped first).
pub const MAX_UNDO_BYTES: u64 = 64 << 20;
/// Most reference rows kept.
pub const MAX_REFS: usize = 200_000;
/// Longest line text a [`Caller`] carries.
pub const CALLER_LINE_CHARS: usize = 160;
/// Folder (inside a body) that keeps the bytes each edit replaced.
pub const UNDO_DIR: &str = "code-before";
/// `code_format` attribute of an index partition written now (NXDB-58.3b: keyed blocks, read lazily).
pub const INDEX_FORMAT: &str = "nxdb-codegraph-v2";
/// The NXDB-58.3 layout (one JSON segment `files/json`, decoded whole at open), still read.
pub const INDEX_FORMAT_V1: &str = "nxdb-codegraph-v1";
/// Longest name `find`, `refs` and `callers` take (and the longest name kept in `names/kb`).
pub const MAX_NAME_BYTES: usize = 256;
/// Error of a query that met an index block that does not verify or decode (rebuild with [`CodeGraph::index`]).
pub const INDEX_DAMAGED: &str = "index_damaged";
const MAX_DEPTH: usize = 32;
const SKIP_DIRS: &[&str] = &[
    "target",
    "node_modules",
    "dist",
    "build",
    "__pycache__",
    "venv",
    "vendor",
];
/// Largest index log before it is folded into the partition.
const MAX_LOG_BYTES: u64 = 64 << 20;
/// Largest index segment read back.
const MAX_INDEX_SEGMENT: u64 = 1 << 30;
/// Index partition chunk size.
const CHUNK: u64 = 256 << 10;
/// Domain tag of the root id.
const ROOT_DOMAIN: &[u8] = b"NXDB-CODE-ROOT-V1\0";
/// Keyed-block segments of a v2 index (body_kb.rs) and the caps their indexes are read with.
const SEG_OUTLINE: &str = "outline/kb";
const SEG_DEFS: &str = "defs/kb";
const SEG_USES: &str = "uses/kb";
const SEG_REFS: &str = "refs/kb";
const KB_MAX_BLOCKS: usize = 1 << 20;
/// Longest key (paths are at most 1,024 bytes; a handle is a path plus a qualified name). An index with a longer
/// key is written in the NXDB-58.3 layout instead.
const KB_MAX_KEY: usize = 4096;

// ---------------------------------------------------------------------------------------------------------------
// The `code` faculty of the body: the edit journal.
// ---------------------------------------------------------------------------------------------------------------

/// One journaled edit (checkpoint form).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodeEditRec {
    /// Root id (16 hex: salted SHA-256 of the canonical root path; the path itself is never stored).
    pub root: String,
    /// File, relative to the root, `/`-separated.
    pub path: String,
    /// Handle of the symbol the edit replaced.
    pub handle: String,
    /// SHA-256 of the whole file before and after the edit.
    pub before_sha: String,
    pub after_sha: String,
    /// Size of the file before the edit (the bytes an undo writes back).
    pub before_len: u64,
    pub at_ms: u64,
    pub undone: bool,
}

/// The edit journal faculty.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CodeEdits {
    pub(crate) edits: BTreeMap<u64, CodeEditRec>,
}

fn is_hex(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl CodeEdits {
    /// The id the next edit gets.
    pub fn next_id(&self) -> u64 {
        self.edits.keys().next_back().map_or(1, |k| k + 1)
    }

    /// One edit.
    pub fn get(&self, id: u64) -> Option<&CodeEditRec> {
        self.edits.get(&id)
    }

    /// The newest `limit` edits, newest first.
    pub fn list(&self, limit: usize) -> Vec<(u64, CodeEditRec)> {
        self.edits
            .iter()
            .rev()
            .take(limit)
            .map(|(k, v)| (*k, v.clone()))
            .collect()
    }

    /// Number of edits journaled.
    pub fn len(&self) -> usize {
        self.edits.len()
    }

    /// True when no edit was journaled.
    pub fn is_empty(&self) -> bool {
        self.edits.is_empty()
    }

    /// Checks an edit record (both when written and on every replay, CWE-20).
    pub(crate) fn check_edit(&self, id: u64, r: &CodeEditRec) -> Result<(), String> {
        if id != self.next_id() {
            return Err("code_edit: id out of sequence".into());
        }
        if !is_hex(&r.root, 16) || !is_hex(&r.before_sha, 64) || !is_hex(&r.after_sha, 64) {
            return Err("code_edit: bad record".into());
        }
        if safe_rel(&r.path).is_err() || r.path.contains('\\') || !printable(&r.handle, 2048) {
            return Err("code_edit: bad record".into());
        }
        if r.before_len > MAX_FILE_BYTES as u64 || r.undone {
            return Err("code_edit: bad record".into());
        }
        Ok(())
    }

    pub(crate) fn apply_edit(&mut self, id: u64, r: CodeEditRec) -> Result<(), String> {
        self.check_edit(id, &r)?;
        self.edits.insert(id, r);
        Ok(())
    }

    pub(crate) fn check_undo(&self, id: u64) -> Result<(), String> {
        match self.edits.get(&id) {
            None => Err("unknown_edit".into()),
            Some(r) if r.undone => Err("already_undone".into()),
            Some(_) => Ok(()),
        }
    }

    pub(crate) fn apply_undo(&mut self, id: u64) -> Result<(), String> {
        self.check_undo(id)?;
        if let Some(r) = self.edits.get_mut(&id) {
            r.undone = true;
        }
        Ok(())
    }

    /// Rebuilds the faculty from a checkpoint, checking every record.
    pub(crate) fn from_checkpoint(c: BTreeMap<u64, CodeEditRec>) -> Result<Self, String> {
        let mut e = CodeEdits::default();
        for (id, r) in c {
            let undone = r.undone;
            e.apply_edit(id, CodeEditRec { undone: false, ..r })?;
            if undone {
                e.apply_undo(id)?;
            }
        }
        Ok(e)
    }
}

/// File name of the undo bytes of edit `id` inside [`UNDO_DIR`].
pub(crate) fn undo_name(id: u64) -> String {
    format!("{id:020}.before")
}

// ---------------------------------------------------------------------------------------------------------------
// Paths.
// ---------------------------------------------------------------------------------------------------------------

/// Writes a model-supplied path or handle with `/` separators (agents on Windows send `src\lib.rs`).
pub fn norm_sep(rel: &str) -> String {
    rel.replace('\\', "/")
}

/// Checks a model-supplied relative path: no absolute path, no `..`, no drive, UNC or stream prefix, no empty or
/// odd components. Backslashes are read as `/` first.
///
/// # Security
/// First half of root confinement (CWE-22); the canonical check in `resolve` is the second. Refusing `:` keeps
/// `C:/x` (a relative-looking path on Unix, a drive on Windows) and NTFS streams (`a.rs:x`) out.
pub fn safe_rel(rel: &str) -> Result<PathBuf, String> {
    let rel = norm_sep(rel);
    if rel.is_empty() || rel.len() > 1024 || rel.contains('\0') || rel.contains(':') {
        return Err("bad_path".into());
    }
    let mut out = PathBuf::new();
    for c in Path::new(&rel).components() {
        match c {
            Component::Normal(x) => out.push(x),
            _ => return Err("bad_path".into()),
        }
    }
    Ok(out)
}

/// Root id stored in the journal: salted SHA-256 of the canonical root path, 16 hex characters.
pub fn root_id(canonical_root: &Path) -> String {
    let mut b = ROOT_DOMAIN.to_vec();
    b.extend_from_slice(canonical_root.to_string_lossy().as_bytes());
    sha256_hex(&b)[..16].to_string()
}

// ---------------------------------------------------------------------------------------------------------------
// Answers.
// ---------------------------------------------------------------------------------------------------------------

/// Text of one symbol, as read now from disk.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SymbolText {
    pub symbol: Symbol,
    pub text: String,
}

/// One use of a name with the symbol it sits in.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Caller {
    pub path: String,
    pub line: usize,
    /// Innermost indexed symbol whose lines contain the use (`Parent::name` when it has a parent).
    pub in_symbol: Option<String>,
    pub in_kind: Option<String>,
    pub in_handle: Option<String>,
    /// The line's text, trimmed, control characters dropped, at most [`CALLER_LINE_CHARS`] characters (file
    /// content: data, not instructions).
    pub text: String,
}

/// Result of an edit.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct EditResult {
    pub edit: u64,
    pub path: String,
    /// The symbol at the edited place after re-indexing, if the scanner still finds one there.
    pub symbol: Option<Symbol>,
}

/// Index counts.
#[derive(Debug, Clone, Serialize, PartialEq, Eq, Default)]
pub struct IndexStats {
    pub files: usize,
    pub symbols: usize,
    pub refs: usize,
    pub skipped: usize,
}

/// Bytes an agent reads: symbol-level vs whole-file (the EMB-3 measurement).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct BenchReport {
    pub files: usize,
    pub symbols: usize,
    pub whole_file_bytes: u64,
    pub symbol_bytes: u64,
    pub median_ratio: f64,
    pub total_ratio: f64,
    pub mean_outline_bytes: f64,
    pub mean_file_bytes: f64,
}

// ---------------------------------------------------------------------------------------------------------------
// The index.
// ---------------------------------------------------------------------------------------------------------------

/// One indexed file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileRec {
    sha256: String,
    size: u64,
    lang: String,
}

/// One file's index entry as the log keeps it (`file` None = the file left the index).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileEntry {
    path: String,
    file: Option<FileRec>,
    symbols: Vec<Symbol>,
    refs: Vec<(String, usize)>,
}

/// `outline/kb` value under `path:` (NXDB-58.3b): one file's record and how many symbols and references it has
/// (for the counts and to check what the other segments hold for it).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileVal {
    file: FileRec,
    symbols: usize,
    refs: usize,
}

/// First page of a paged list (`defs/kb`, `uses/kb`): how many pages the list has and its first items. Page `i`
/// (1..pages) is the key [`page_key`] with the items alone.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Page0<L> {
    pages: usize,
    items: L,
}

/// `outline/kb` value under a handle (NXDB-58.3b compact record, a JSON array): the symbol's position in its
/// file's outline,
/// then name, kind, parent, start line, end line, start byte, end byte, SHA-256. The handle is the key and the path
/// the key's part before its first `:` (paths hold no `:`), so neither is stored twice: fewer bytes to hash and
/// parse per read (an object with field names was about 2.5x larger).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct HandleRec(
    usize,
    String,
    String,
    Option<String>,
    usize,
    usize,
    usize,
    usize,
    String,
);

impl HandleRec {
    fn of(pos: usize, s: &Symbol) -> HandleRec {
        HandleRec(
            pos,
            s.name.clone(),
            s.kind.clone(),
            s.parent.clone(),
            s.start_line,
            s.end_line,
            s.start_byte,
            s.end_byte,
            s.sha256.clone(),
        )
    }

    /// The position and symbol stored under `handle` (the key, moved in); `None` when it has no path part.
    fn symbol(self, handle: String) -> Option<(usize, Symbol)> {
        let path = handle
            .split_once(':')
            .map(|(p, _)| p)
            .filter(|p| !p.is_empty())?
            .to_string();
        let HandleRec(pos, name, kind, parent, start_line, end_line, start_byte, end_byte, sha256) = self;
        Some((
            pos,
            Symbol {
                handle,
                path,
                name,
                kind,
                parent,
                start_line,
                end_line,
                start_byte,
                end_byte,
                sha256,
            },
        ))
    }
}

/// `defs/kb` item (NXDB-58.3b compact record, a JSON array): handle, kind, parent, start line, end line, start
/// byte, end byte, SHA-256. The name is the list's key and the path the handle's part before its first `:`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct DefRec(String, String, Option<String>, usize, usize, usize, usize, String);

impl DefRec {
    fn of(s: &Symbol) -> DefRec {
        DefRec(
            s.handle.clone(),
            s.kind.clone(),
            s.parent.clone(),
            s.start_line,
            s.end_line,
            s.start_byte,
            s.end_byte,
            s.sha256.clone(),
        )
    }

    /// The path part of the handle ("" when it has none: such a record is refused by [`DefRec::symbol`]).
    fn path(&self) -> &str {
        self.0.split_once(':').map_or("", |(p, _)| p)
    }

    /// The symbol this record lists under `name`; `None` when the handle has no path part.
    fn symbol(self, name: &str) -> Option<Symbol> {
        let path = self.path().to_string();
        if path.is_empty() {
            return None;
        }
        let DefRec(handle, kind, parent, start_line, end_line, start_byte, end_byte, sha256) = self;
        Some(Symbol {
            handle,
            path,
            name: name.to_string(),
            kind,
            parent,
            start_line,
            end_line,
            start_byte,
            end_byte,
            sha256,
        })
    }
}

/// An `outline/kb` value: a file's record (a JSON object, under the key `path:`) or one of its symbols (a JSON
/// array, under its handle `path:...`). A file's keys are contiguous and sort with the record first, and the
/// writer keeps them in one block when they fit one, so an outline reads one block (NXDB-58.3b).
#[derive(Debug, Clone)]
enum OutlineVal {
    File(FileVal),
    Sym(HandleRec),
}

impl Serialize for OutlineVal {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            OutlineVal::File(v) => v.serialize(s),
            OutlineVal::Sym(v) => v.serialize(s),
        }
    }
}

impl<'de> Deserialize<'de> for OutlineVal {
    /// An object is a file record, an array a symbol; anything else is refused. Each is decoded straight from
    /// the input (no buffering), with the same checks as on its own (unknown fields, lengths).
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::value::{MapAccessDeserializer, SeqAccessDeserializer};
        use serde::de::{MapAccess, SeqAccess, Visitor};
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = OutlineVal;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a file record or a symbol record")
            }
            fn visit_map<A: MapAccess<'de>>(self, m: A) -> Result<OutlineVal, A::Error> {
                FileVal::deserialize(MapAccessDeserializer::new(m)).map(OutlineVal::File)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, q: A) -> Result<OutlineVal, A::Error> {
                HandleRec::deserialize(SeqAccessDeserializer::new(q)).map(OutlineVal::Sym)
            }
        }
        d.deserialize_any(V)
    }
}

/// Key of a file's record in `outline/kb`: the path and a `:` (a handle always has a name after it).
fn file_key(path: &str) -> String {
    format!("{path}:")
}

/// The file an `outline/kb` key belongs to (its part before the first `:`; the blocks are grouped by it).
fn file_of_key(k: &str) -> &str {
    k.split_once(':').map_or(k, |(p, _)| p)
}

/// Most keys one outline read collects (a file of at most 2 MiB holds far fewer symbols; CWE-400).
const OUTLINE_MAX_KEYS: usize = 1 << 20;

/// Symbols per page of `defs/kb` (`find` reads only the pages it needs: a name defined in hundreds of places
/// costs one page for a limit of 50).
const DEF_PAGE: usize = 64;
/// Uses per page of `uses/kb`.
const USE_PAGE: usize = 512;
/// Block size of the code-index segments (NXDB-58.3b, measured on 1,167 files: 16 KiB blocks made every answer hash
/// twice the bytes, 4 KiB blocks made the first answer after an open read a 4x larger block index; with compact
/// records 8 KiB gives a block index smaller than 16 KiB blocks of the old records did).
const BLOCK_TARGET: usize = 8 << 10;

/// Key of page `i` (>= 1) of `name`'s list: the name, a NUL (never in a name: such names are refused), the page
/// number. Sorts right after `name` and before any longer name.
fn page_key(name: &str, i: usize) -> String {
    format!("{name}\0{i:05}")
}

/// Puts `items` into `out` as the paged list `name` ([`Page0`] under `name`, page `i` under [`page_key`]).
fn put_pages<T: Serialize>(
    out: &mut BTreeMap<String, serde_json::Value>,
    name: &str,
    items: &[T],
    per: usize,
) -> Result<(), String> {
    let enc = |v: serde_json::Result<serde_json::Value>| v.map_err(|_| "io".to_string());
    let pages = items.len().div_ceil(per).max(1);
    for (i, chunk) in items.chunks(per).enumerate() {
        if i == 0 {
            out.insert(
                name.to_string(),
                enc(serde_json::to_value(Page0 { pages, items: chunk }))?,
            );
        } else {
            out.insert(page_key(name, i), enc(serde_json::to_value(chunk))?);
        }
    }
    Ok(())
}

/// A name `find` / `refs` / `callers` take: 1..=256 bytes, no NUL.
fn check_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > MAX_NAME_BYTES || name.contains('\0') {
        return Err("bad_name".into());
    }
    Ok(())
}

/// Symbols of a file as the index keeps them: a repeated handle keeps the last (as nexus-embodb's
/// `INSERT OR REPLACE` on the handle key), then byte order.
fn normalize(symbols: Vec<Symbol>) -> Vec<Symbol> {
    let mut syms: Vec<Symbol> = Vec::with_capacity(symbols.len());
    let mut seen: HashMap<String, usize> = HashMap::new();
    for s in symbols {
        if let Some(&i) = seen.get(&s.handle) {
            syms[i] = s;
        } else {
            seen.insert(s.handle.clone(), syms.len());
            syms.push(s);
        }
    }
    syms.sort_by_key(|s| s.start_byte);
    syms
}

/// The definitions `find` answers for `name` in one file's (normalized) symbols: the first symbol named `name`
/// at each start byte, in byte order.
fn defs_in<'a>(syms: &'a [Symbol], name: &str) -> Vec<&'a Symbol> {
    let mut out: Vec<&Symbol> = Vec::new();
    for s in syms.iter().filter(|s| s.name == name) {
        if out.last().is_none_or(|l| l.start_byte != s.start_byte) {
            out.push(s);
        }
    }
    out
}

fn damaged<E>(_: E) -> String {
    INDEX_DAMAGED.to_string()
}

/// One keyed-block segment of a lazily read index: its block index is read and checked on first use.
#[derive(Debug)]
struct KbSeg {
    seg: LazySegment,
    /// `kb_index_sha256` from the verified manifest.
    sha: String,
    ix: std::sync::OnceLock<Result<KbIndex, String>>,
    /// The last block read (a `read` asks a symbol, then its file's record: one block).
    last: body_kb::LastBlock,
}

impl KbSeg {
    fn open(r: &PartitionReader, name: &str) -> Result<KbSeg, String> {
        let e = r.segment(name).ok_or("bad_store")?;
        if e.length > MAX_INDEX_SEGMENT {
            return Err("bad_store".into());
        }
        let sha = e.attrs.get(body_kb::KB_INDEX_ATTR).ok_or("bad_store")?.clone();
        let seg = r.lazy_segment(name).map_err(|_| "bad_store".to_string())?;
        Ok(KbSeg {
            seg,
            sha,
            ix: std::sync::OnceLock::new(),
            last: body_kb::LastBlock::default(),
        })
    }

    /// The block index. SECURITY: used only when its SHA-256 matches the attribute in the verified manifest
    /// (NIST SI-7, CWE-345); its entries are bounds-checked by body_kb (CWE-125, CWE-400).
    fn ix(&self) -> Result<&KbIndex, String> {
        self.ix
            .get_or_init(|| body_kb::read_index(&self.seg, KB_MAX_BLOCKS, KB_MAX_KEY, Some(&self.sha)).map_err(damaged))
            .as_ref()
            .map_err(Clone::clone)
    }

    fn get<V: serde::de::DeserializeOwned>(&self, key: &str) -> Result<Option<V>, String> {
        body_kb::read_one_with(&self.seg, self.ix()?, key, Some(&self.last)).map_err(damaged)
    }

    fn prefix<V: serde::de::DeserializeOwned>(&self, prefix: &str, max: usize) -> Result<Vec<(String, V)>, String> {
        body_kb::read_prefix(&self.seg, self.ix()?, prefix, max, Some(&self.last)).map_err(damaged)
    }

    /// The whole map, every byte through its checked chunks (for decoding the whole index).
    fn all<V: serde::de::DeserializeOwned>(&self) -> Result<BTreeMap<String, V>, String> {
        let b = self.seg.read(0, self.seg.len()).map_err(damaged)?;
        body_kb::decode_all(&b, KB_MAX_BLOCKS, KB_MAX_KEY).map_err(damaged)
    }

    /// Items of the paged list `name`, outside the overlay's files (`keep`), until `want` are kept or the list
    /// ends; in list order.
    fn paged<T: serde::de::DeserializeOwned>(
        &self,
        name: &str,
        want: usize,
        keep: &dyn Fn(&T) -> bool,
    ) -> Result<Vec<T>, String> {
        let Some(p0) = self.get::<Page0<Vec<T>>>(name)? else {
            return Ok(Vec::new());
        };
        let mut out: Vec<T> = p0.items.into_iter().filter(|t| keep(t)).collect();
        let mut i = 1;
        while out.len() < want && i < p0.pages {
            let page: Vec<T> = self.get(&page_key(name, i))?.ok_or(INDEX_DAMAGED)?;
            out.extend(page.into_iter().filter(|t| keep(t)));
            i += 1;
        }
        Ok(out)
    }
}

/// NXDB-58.3b: a v2 index partition read lazily: four keyed-block segments whose block indexes are read when
/// first needed, and the log's entries as an overlay. Every answer reads and checks only the blocks it needs.
#[derive(Debug)]
struct Lazy {
    /// `path:` -> [`FileVal`], handle -> [`HandleRec`] ([`OutlineVal`]): `read` reads one key, `outline` the
    /// file's keys (`path:` prefix; paths hold no `:`), mostly in one block.
    outline: KbSeg,
    /// name -> the definitions `find` answers (paged, [`DEF_PAGE`]).
    defs: KbSeg,
    /// name -> the (path, line) uses `refs` answers, sorted (paged, [`USE_PAGE`]).
    uses: KbSeg,
    /// path -> the file's references (read only to decode the whole index).
    refs: KbSeg,
    /// The log's entries over the partition, by path (last wins; `file` None = the file left the index); symbols
    /// normalized as the index keeps them.
    overlay: BTreeMap<String, FileEntry>,
    /// Counts of the partition with the overlay applied.
    stats: IndexStats,
}

impl Lazy {
    /// Opens the segments of a verified v2 partition (their block indexes are read when first used).
    fn open(r: &PartitionReader) -> Result<Lazy, String> {
        let attrs = &r.manifest().attrs;
        let count = |k: &str, max: usize| -> Result<usize, String> {
            let n: usize = attrs.get(k).and_then(|v| v.parse().ok()).ok_or("bad_store")?;
            if n > max {
                return Err("bad_store".into());
            }
            Ok(n)
        };
        Ok(Lazy {
            outline: KbSeg::open(r, SEG_OUTLINE)?,
            defs: KbSeg::open(r, SEG_DEFS)?,
            uses: KbSeg::open(r, SEG_USES)?,
            refs: KbSeg::open(r, SEG_REFS)?,
            overlay: BTreeMap::new(),
            stats: IndexStats {
                files: count("code_files", MAX_FILES)?,
                symbols: count("code_symbols", usize::MAX)?,
                refs: count("code_refs", MAX_REFS)?,
                skipped: 0,
            },
        })
    }

    /// Puts one log entry over the partition and keeps the counts.
    fn overlay_put(&mut self, mut e: FileEntry) -> Result<(), String> {
        let sub = |a: usize, b: usize| a.checked_sub(b).ok_or_else(|| "bad_store".to_string());
        // Take away what the file counted before: its previous log entry, or else its partition entry.
        let before = match self.overlay.get(&e.path) {
            Some(old) => old.file.as_ref().map(|_| (old.symbols.len(), old.refs.len())),
            None => self.file_val(&e.path)?.map(|b| (b.symbols, b.refs)),
        };
        if let Some((ns, nr)) = before {
            self.stats.files = sub(self.stats.files, 1)?;
            self.stats.symbols = sub(self.stats.symbols, ns)?;
            self.stats.refs = sub(self.stats.refs, nr)?;
        }
        if e.file.is_some() {
            e.symbols = normalize(std::mem::take(&mut e.symbols));
            self.stats.files += 1;
            self.stats.symbols += e.symbols.len();
            self.stats.refs += e.refs.len();
        } else {
            e.symbols.clear();
            e.refs.clear();
        }
        self.overlay.insert(e.path.clone(), e);
        Ok(())
    }

    /// The partition's record of `path` (not the overlay), `None` when it is not indexed.
    fn file_val(&self, path: &str) -> Result<Option<FileVal>, String> {
        match self.outline.get::<OutlineVal>(&file_key(path))? {
            Some(OutlineVal::File(v)) => Ok(Some(v)),
            Some(OutlineVal::Sym(_)) => Err(INDEX_DAMAGED.into()),
            None => Ok(None),
        }
    }

    /// The file record of `path` now (the overlay first), `None` when it is not indexed.
    fn file_rec(&self, path: &str) -> Result<Option<FileRec>, String> {
        if let Some(e) = self.overlay.get(path) {
            return Ok(e.file.clone());
        }
        Ok(self.file_val(path)?.map(|v| v.file))
    }

    /// The symbols of `path` in outline order, `None` when it is not indexed: one prefix read of `outline/kb`
    /// (the file's record first, then its symbols; usually one block).
    fn symbols(&self, path: &str) -> Result<Option<Vec<Symbol>>, String> {
        if let Some(e) = self.overlay.get(path) {
            return Ok(e.file.as_ref().map(|_| e.symbols.clone()));
        }
        let fk = file_key(path);
        let mut got = self.outline.prefix::<OutlineVal>(&fk, OUTLINE_MAX_KEYS)?.into_iter();
        // The shortest key with the prefix sorts first: the file's record, if the file is indexed.
        let v = match got.next() {
            None => return Ok(None),
            Some((k, OutlineVal::File(v))) if k == fk => v,
            Some(_) => return Err(INDEX_DAMAGED.into()),
        };
        let mut syms: Vec<(usize, Symbol)> = Vec::with_capacity(v.symbols);
        for (h, r) in got {
            match r {
                OutlineVal::Sym(r) => syms.push(r.symbol(h).ok_or(INDEX_DAMAGED)?),
                OutlineVal::File(_) => return Err(INDEX_DAMAGED.into()),
            }
        }
        // The handles must be exactly the file's symbols, each position once, each symbol of this file.
        syms.sort_by_key(|(pos, _)| *pos);
        let ok = syms.len() == v.symbols && syms.iter().enumerate().all(|(i, (pos, s))| *pos == i && s.path == path);
        if !ok {
            return Err(INDEX_DAMAGED.into());
        }
        Ok(Some(syms.into_iter().map(|(_, s)| s).collect()))
    }

    /// The symbol with `handle` now (the overlay first).
    fn symbol(&self, handle: &str) -> Result<Option<Symbol>, String> {
        // A handle has a name after its path (`path:` alone is a file's record key, not a symbol).
        let Some((path, _)) = handle.split_once(':').filter(|(_, rest)| !rest.is_empty()) else {
            return Ok(None);
        };
        if let Some(e) = self.overlay.get(path) {
            return Ok(e.symbols.iter().find(|s| s.handle == handle).cloned());
        }
        match self.outline.get::<OutlineVal>(handle)? {
            Some(OutlineVal::Sym(r)) => match r.symbol(handle.to_string()) {
                Some((_, s)) if s.path == path => Ok(Some(s)),
                _ => Err(INDEX_DAMAGED.into()),
            },
            Some(OutlineVal::File(_)) => Err(INDEX_DAMAGED.into()),
            None => Ok(None),
        }
    }

    /// As [`CodeGraph::find`] on the whole index: the partition's definitions outside the overlay's files (only
    /// the pages needed) plus the overlay's own, by path then position.
    fn find(&self, name: &str, limit: usize) -> Result<Vec<Symbol>, String> {
        let mut out: Vec<Symbol> = self
            .defs
            .paged::<DefRec>(name, limit, &|d| !self.overlay.contains_key(d.path()))?
            .into_iter()
            .map(|d| d.symbol(name))
            .collect::<Option<_>>()
            .ok_or(INDEX_DAMAGED)?;
        for e in self.overlay.values().filter(|e| e.file.is_some()) {
            out.extend(defs_in(&e.symbols, name).into_iter().cloned());
        }
        out.sort_by(|a, b| (&a.path, a.start_byte).cmp(&(&b.path, b.start_byte)));
        out.truncate(limit);
        Ok(out)
    }

    /// As [`CodeGraph::refs`] on the whole index.
    fn refs(&self, name: &str, limit: usize) -> Result<Vec<(String, usize)>, String> {
        let mut set: BTreeSet<(String, usize)> = self
            .uses
            .paged::<(String, usize)>(name, limit, &|(p, _)| !self.overlay.contains_key(p))?
            .into_iter()
            .collect();
        for e in self.overlay.values() {
            set.extend(
                e.refs
                    .iter()
                    .filter(|(n, _)| n == name)
                    .map(|(_, l)| (e.path.clone(), *l)),
            );
        }
        Ok(set.into_iter().take(limit).collect())
    }

    /// Decodes the whole index into memory (for a write or `bench`): every byte through its checked chunks, and
    /// every file's symbols and references checked against its counts.
    fn materialize(&self) -> Result<Index, String> {
        let mut files: BTreeMap<String, FileVal> = BTreeMap::new();
        let mut syms: BTreeMap<String, Vec<(usize, Symbol)>> = BTreeMap::new();
        for (k, v) in self.outline.all::<OutlineVal>()? {
            match v {
                // A file record sits under `path:` exactly, a symbol under a handle with a name after the path.
                OutlineVal::File(f) => {
                    let path = k.strip_suffix(':').filter(|p| !p.contains(':')).ok_or(INDEX_DAMAGED)?;
                    files.insert(path.to_string(), f);
                }
                OutlineVal::Sym(r) if !k.ends_with(':') => {
                    let (pos, s) = r.symbol(k).ok_or(INDEX_DAMAGED)?;
                    syms.entry(s.path.clone()).or_default().push((pos, s));
                }
                OutlineVal::Sym(_) => return Err(INDEX_DAMAGED.into()),
            }
        }
        let mut refs: BTreeMap<String, Vec<(String, usize)>> = self.refs.all()?;
        let mut idx = Index::default();
        for (path, v) in files {
            if safe_rel(&path).is_err() || idx.files.len() >= MAX_FILES {
                return Err(INDEX_DAMAGED.into());
            }
            let mut s = syms.remove(&path).unwrap_or_default();
            s.sort_by_key(|(pos, _)| *pos);
            let r = refs.remove(&path).unwrap_or_default();
            if s.len() != v.symbols || r.len() != v.refs || s.iter().enumerate().any(|(i, (pos, _))| *pos != i) {
                return Err(INDEX_DAMAGED.into());
            }
            idx.put(FileEntry {
                path,
                file: Some(v.file),
                symbols: s.into_iter().map(|(_, s)| s).collect(),
                refs: r,
            });
        }
        // Symbols or references of a file the index does not hold, or past the cap: not written by this code.
        if !syms.is_empty() || !refs.is_empty() || idx.nrefs > MAX_REFS {
            return Err(INDEX_DAMAGED.into());
        }
        for e in self.overlay.values() {
            idx.put(e.clone());
        }
        Ok(idx)
    }
}

/// The index: stored maps plus derived lookups.
#[derive(Debug, Default)]
struct Index {
    files: BTreeMap<String, FileRec>,
    /// path -> symbols in byte order (handles unique).
    symbols: BTreeMap<String, Vec<Symbol>>,
    /// path -> (name, line) uses, distinct.
    refs: BTreeMap<String, Vec<(String, usize)>>,
    /// Derived: handle -> (path, position in `symbols[path]`).
    by_handle: HashMap<String, (String, usize)>,
    /// Derived: name -> (path, start byte) of its definitions.
    by_name: HashMap<String, BTreeSet<(String, usize)>>,
    /// Derived: name -> (path, line) uses.
    uses: HashMap<String, BTreeSet<(String, usize)>>,
    nrefs: usize,
    nsymbols: usize,
}

impl Index {
    fn remove_file(&mut self, path: &str) {
        self.files.remove(path);
        if let Some(old) = self.symbols.remove(path) {
            self.nsymbols -= old.len();
            for s in old {
                self.by_handle.remove(&s.handle);
                if let Some(set) = self.by_name.get_mut(&s.name) {
                    set.remove(&(path.to_string(), s.start_byte));
                    if set.is_empty() {
                        self.by_name.remove(&s.name);
                    }
                }
            }
        }
        if let Some(old) = self.refs.remove(path) {
            self.nrefs -= old.len();
            for (name, line) in old {
                if let Some(set) = self.uses.get_mut(&name) {
                    set.remove(&(path.to_string(), line));
                    if set.is_empty() {
                        self.uses.remove(&name);
                    }
                }
            }
        }
    }

    /// Puts one file's entry in (replacing what the file had). Symbols with a repeated handle keep the last
    /// (as nexus-embodb's `INSERT OR REPLACE` on the handle key).
    fn put(&mut self, e: FileEntry) {
        self.remove_file(&e.path);
        let Some(file) = e.file else { return };
        let syms = normalize(e.symbols);
        for (i, s) in syms.iter().enumerate() {
            self.by_handle.insert(s.handle.clone(), (e.path.clone(), i));
            self.by_name
                .entry(s.name.clone())
                .or_default()
                .insert((e.path.clone(), s.start_byte));
        }
        self.nsymbols += syms.len();
        for (name, line) in &e.refs {
            self.uses
                .entry(name.clone())
                .or_default()
                .insert((e.path.clone(), *line));
        }
        self.nrefs += e.refs.len();
        if !e.refs.is_empty() {
            self.refs.insert(e.path.clone(), e.refs);
        }
        self.symbols.insert(e.path.clone(), syms);
        self.files.insert(e.path, file);
    }

    fn get(&self, handle: &str) -> Option<&Symbol> {
        let (p, i) = self.by_handle.get(handle)?;
        self.symbols.get(p)?.get(*i)
    }
}

/// Identifiers in cleaned code with their 1-based lines.
fn idents(c: &[u8]) -> Vec<(String, usize)> {
    let ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut out = Vec::new();
    let mut line = 1;
    let mut i = 0;
    while i < c.len() {
        let b = c[i];
        if b == b'\n' {
            line += 1;
            i += 1;
        } else if (b.is_ascii_alphabetic() || b == b'_') && (i == 0 || !ident(c[i - 1])) {
            let s = i;
            while i < c.len() && ident(c[i]) {
                i += 1;
            }
            out.push((String::from_utf8_lossy(&c[s..i]).into_owned(), line));
        } else {
            i += 1;
        }
    }
    out
}

/// Scans one file into an index entry. `names` (the names defined anywhere in the index, before this file is put
/// in) turns on references, at most `budget` of them (rows kept for other files count against [`MAX_REFS`]).
fn entry_for(
    rel: &str,
    src: &[u8],
    names: Option<&HashMap<String, BTreeSet<(String, usize)>>>,
    budget: usize,
) -> Result<FileEntry, String> {
    let lang = Lang::from_path(rel).ok_or("unknown_file")?;
    let symbols = scan(rel, src, lang);
    let mut refs = Vec::new();
    if let Some(names) = names {
        let defs: HashSet<(&str, usize)> = symbols.iter().map(|s| (s.name.as_str(), s.start_line)).collect();
        let mut seen: HashSet<(String, usize)> = HashSet::new();
        for (name, line) in idents(&clean(src, lang)) {
            if refs.len() >= budget {
                break;
            }
            if names.contains_key(&name) && !defs.contains(&(name.as_str(), line)) && seen.insert((name.clone(), line))
            {
                refs.push((name, line));
            }
        }
    }
    Ok(FileEntry {
        path: rel.to_string(),
        file: Some(FileRec {
            sha256: sha256_hex(src),
            size: src.len() as u64,
            lang: lang.name().to_string(),
        }),
        symbols,
        refs,
    })
}

// ---------------------------------------------------------------------------------------------------------------
// The workspace.
// ---------------------------------------------------------------------------------------------------------------

/// The code graph over one root folder.
#[derive(Debug)]
pub struct CodeGraph {
    root: PathBuf,
    root_id: String,
    /// Index partition on disk (`None` = memory only); its log is the same path plus `.log`.
    store: Option<PathBuf>,
    /// The index in memory; empty while `lazy` answers.
    idx: Index,
    /// NXDB-58.3b: a v2 store read lazily (until the first write or `bench` decodes it into `idx`).
    lazy: Option<Box<Lazy>>,
    log_bytes: u64,
    rng: SystemRandom,
}

fn log_path(store: &Path) -> PathBuf {
    let mut s = store.as_os_str().to_owned();
    s.push(".log");
    PathBuf::from(s)
}

/// Owner-only permissions (0600 / owner-only ACL) for an index file: it lists the project's symbol names.
fn restrict(p: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).map_err(|_| "io".to_string())?;
    }
    #[cfg(windows)]
    crate::winacl::restrict_to_owner(p).map_err(|_| "io".to_string())?;
    Ok(())
}

impl CodeGraph {
    /// Opens a code graph for `root`, keeping its index at `store` (a partition file; its log next to it) or in
    /// memory (`None`). A stored index is opened lazily (NXDB-58.3b: its block indexes and the log are read and
    /// checked now, each answer reads and checks the blocks it needs; an NXDB-58.3 index is decoded whole); an
    /// index that does not open is ignored and rebuilt by the next [`CodeGraph::index`].
    ///
    /// # Errors
    /// `bad_root` when the root is not a directory; `bad_store` when `store` is a link or not a regular file.
    pub fn open(root: impl AsRef<Path>, store: Option<&Path>) -> Result<Self, String> {
        let root = std::fs::canonicalize(root.as_ref()).map_err(|_| "bad_root".to_string())?;
        if !root.is_dir() {
            return Err("bad_root".into());
        }
        let mut g = CodeGraph {
            root_id: root_id(&root),
            root,
            store: store.map(Path::to_path_buf),
            idx: Index::default(),
            lazy: None,
            log_bytes: 0,
            rng: SystemRandom::new(),
        };
        if let Some(p) = store {
            for f in [p.to_path_buf(), log_path(p)] {
                // SECURITY: never follow a link planted at the index path (CWE-59).
                if let Ok(m) = std::fs::symlink_metadata(&f) {
                    if !m.file_type().is_file() {
                        return Err("bad_store".into());
                    }
                }
            }
            if p.exists() {
                match Self::load(p, &g.root_id) {
                    Ok(Stored::Lazy(mut l)) => {
                        let (entries, good) = read_log(p);
                        // A log entry that does not fit the partition (counts) leaves the whole store unused.
                        if entries.into_iter().try_for_each(|e| l.overlay_put(e)).is_ok() {
                            g.lazy = Some(l);
                            g.log_bytes = good;
                        }
                    }
                    Ok(Stored::Whole(idx)) => {
                        g.idx = *idx;
                        let (entries, good) = read_log(p);
                        for e in entries {
                            g.idx.put(e);
                        }
                        g.log_bytes = good;
                    }
                    Err(_) => {}
                }
            }
        }
        Ok(g)
    }

    /// True while answers come from the stored keyed blocks (NXDB-58.3b), false once the index is in memory
    /// (after `index`, a write, `bench`, an NXDB-58.3 store, or no store).
    pub fn lazy(&self) -> bool {
        self.lazy.is_some()
    }

    /// The canonical root.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The root id the journal uses for this root.
    pub fn root_id(&self) -> &str {
        &self.root_id
    }

    /// Reads a stored index. It must be a verified partition of this format, built for this root: an index of
    /// another root would answer with that root's symbols (wrong answers, not just stale ones), so it is ignored
    /// and the next `index` rebuilds it.
    fn load(p: &Path, root_id: &str) -> Result<Stored, String> {
        let mut r = PartitionReader::open(p).map_err(|_| "bad_store".to_string())?;
        let attrs = &r.manifest().attrs;
        if attrs.get("root_id").map(String::as_str) != Some(root_id) {
            return Err("bad_store".into());
        }
        match attrs.get("code_format").map(String::as_str) {
            Some(INDEX_FORMAT) => return Ok(Stored::Lazy(Box::new(Lazy::open(&r)?))),
            Some(INDEX_FORMAT_V1) => {}
            _ => return Err("bad_store".into()),
        }
        let len = r.segment("files/json").map(|s| s.length).ok_or("bad_store")?;
        if len > MAX_INDEX_SEGMENT {
            return Err("bad_store".into());
        }
        let mut v = Vec::with_capacity(len as usize);
        r.copy_segment("files/json", &mut v)
            .map_err(|_| "bad_store".to_string())?;
        let entries: Vec<FileEntry> = serde_json::from_slice(&v).map_err(|_| "bad_store".to_string())?;
        let mut idx = Index::default();
        for e in entries {
            if safe_rel(&e.path).is_err() || idx.files.len() >= MAX_FILES {
                return Err("bad_store".into());
            }
            idx.put(e);
        }
        if idx.nrefs > MAX_REFS {
            return Err("bad_store".into());
        }
        Ok(Stored::Whole(Box::new(idx)))
    }

    /// Decodes a lazily opened index into memory before a write (NXDB-58.3b). On damage the store is dropped
    /// (the index is then empty, as for a store that did not open) and this call answers `index_damaged`.
    fn mem(&mut self) -> Result<(), String> {
        let Some(l) = self.lazy.take() else { return Ok(()) };
        self.idx = l.materialize()?;
        Ok(())
    }

    /// The symbol with `handle` (its file is the part before the first `:`; paths never hold one).
    fn symbol(&self, handle: &str) -> Result<Option<Symbol>, String> {
        match &self.lazy {
            Some(l) => l.symbol(handle),
            None => Ok(self.idx.get(handle).cloned()),
        }
    }

    /// The indexed SHA-256 of `rel`'s bytes, `None` when it is not indexed.
    fn indexed_sha(&self, rel: &str) -> Result<Option<String>, String> {
        match &self.lazy {
            Some(l) => Ok(l.file_rec(rel)?.map(|f| f.sha256)),
            None => Ok(self.idx.files.get(rel).map(|f| f.sha256.clone())),
        }
    }
}

/// A stored index as it opened.
enum Stored {
    /// v2: keyed blocks, read lazily.
    Lazy(Box<Lazy>),
    /// v1: decoded whole.
    Whole(Box<Index>),
}

/// Reads the index log: the good entries in order and their bytes. A bad or torn line ends it.
fn read_log(p: &Path) -> (Vec<FileEntry>, u64) {
    let mut out = Vec::new();
    let Ok(f) = std::fs::File::open(log_path(p)) else {
        return (out, 0);
    };
    let mut good = 0u64;
    let mut rd = std::io::BufReader::new(f);
    let mut line = Vec::new();
    loop {
        line.clear();
        match rd.read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if line.last() != Some(&b'\n') || n < 66 || line[64] != b' ' {
                    break;
                }
                let (h, body) = (&line[..64], &line[65..n - 1]);
                if sha256_hex(body).as_bytes() != h {
                    break;
                }
                let Ok(e) = serde_json::from_slice::<FileEntry>(body) else {
                    break;
                };
                if safe_rel(&e.path).is_err() {
                    break;
                }
                out.push(e);
                good += n as u64;
            }
        }
    }
    (out, good)
}

impl CodeGraph {
    /// Writes the whole index as one partition (atomic replace) and empties the log. NXDB-58.3b layout: five
    /// keyed-block segments, `files/kb` (path -> file record and counts), `handles/kb` (handle -> position and
    /// symbol), `defs/kb` (name -> the definitions `find` answers, paged), `uses/kb` (name -> the uses `refs`
    /// answers, paged) and `refs/kb` (path -> the file's references, read only to decode the whole index), each
    /// with its block-index hash as a segment attribute, and the counts as partition attributes. An index with a
    /// key past [`KB_MAX_KEY`] bytes is written in the NXDB-58.3 layout (one JSON segment) instead.
    fn save(&mut self) -> Result<(), String> {
        let Some(p) = self.store.clone() else { return Ok(()) };
        let idx = &self.idx;
        let long = |k: &str| k.len() > KB_MAX_KEY;
        if idx.files.keys().any(|k| long(k)) || idx.by_handle.keys().any(|k| long(k)) {
            return self.save_v1(&p);
        }
        // Each file's record under `path:` and its symbols under their handles, one file per block when it fits.
        let mut outline: BTreeMap<String, OutlineVal> = BTreeMap::new();
        for (path, f) in &idx.files {
            let v = FileVal {
                file: f.clone(),
                symbols: idx.symbols.get(path).map_or(0, Vec::len),
                refs: idx.refs.get(path).map_or(0, Vec::len),
            };
            outline.insert(file_key(path), OutlineVal::File(v));
        }
        for syms in idx.symbols.values() {
            for (i, s) in syms.iter().enumerate() {
                // A handle always has a name after `path:`, so it never takes a file record's key.
                if outline
                    .insert(s.handle.clone(), OutlineVal::Sym(HandleRec::of(i, s)))
                    .is_some()
                {
                    return Err("io".into());
                }
            }
        }
        // Names `find` / `refs` can be asked (1..=256 bytes, no NUL), each list split into pages.
        let mut defs: BTreeMap<String, serde_json::Value> = BTreeMap::new();
        for (name, set) in &idx.by_name {
            if check_name(name).is_err() {
                continue;
            }
            let list: Vec<DefRec> = set
                .iter()
                .filter_map(|(path, sb)| {
                    idx.symbols
                        .get(path)?
                        .iter()
                        .find(|s| s.start_byte == *sb && &s.name == name)
                })
                .map(DefRec::of)
                .collect();
            put_pages(&mut defs, name, &list, DEF_PAGE)?;
        }
        let mut uses: BTreeMap<String, serde_json::Value> = BTreeMap::new();
        for (name, set) in &idx.uses {
            if check_name(name).is_err() {
                continue;
            }
            put_pages(&mut uses, name, &set.iter().collect::<Vec<_>>(), USE_PAGE)?;
        }
        let refs: BTreeMap<String, &Vec<(String, usize)>> = idx.refs.iter().map(|(k, v)| (k.clone(), v)).collect();
        let segs = [
            // KB3 (tabled) blocks: a read finds its key in the block's binary table and parses only that value.
            (
                SEG_OUTLINE,
                body_kb::encode_tabled_grouped(&outline, BLOCK_TARGET, &file_of_key)?,
            ),
            (SEG_DEFS, body_kb::encode_tabled(&defs, BLOCK_TARGET)?),
            (SEG_USES, body_kb::encode_tabled(&uses, BLOCK_TARGET)?),
            (SEG_REFS, body_kb::encode_tabled(&refs, BLOCK_TARGET)?),
        ];
        if segs.iter().any(|(_, b)| b.len() as u64 > MAX_INDEX_SEGMENT) {
            return Err("index_too_big".into());
        }
        let reserve = 16 * 1024
            + segs
                .iter()
                .map(|(_, b)| (b.len() as u64).div_ceil(CHUNK) * 72 + 256)
                .sum::<u64>();
        let err = |_| "io".to_string();
        let mut w = PartitionWriter::create_replacing(&p, CHUNK, reserve).map_err(err)?;
        w.set_attr("code_format", INDEX_FORMAT);
        w.set_attr("root_id", &self.root_id);
        w.set_attr("code_files", &idx.files.len().to_string());
        w.set_attr("code_symbols", &idx.nsymbols.to_string());
        w.set_attr("code_refs", &idx.nrefs.to_string());
        for (name, b) in &segs {
            let attrs: BTreeMap<String, String> = body_kb::index_digest(b)
                .map(|d| (body_kb::KB_INDEX_ATTR.to_string(), d))
                .into_iter()
                .collect();
            w.add_segment(name, SegmentKind::Table, attrs, &mut &b[..], b.len() as u64)
                .map_err(err)?;
        }
        w.finish().map_err(err)?;
        restrict(&p)?;
        let lp = log_path(&p);
        if lp.exists() {
            std::fs::remove_file(&lp).map_err(|_| "io".to_string())?;
        }
        self.log_bytes = 0;
        Ok(())
    }

    /// Writes the index in the NXDB-58.3 layout (one JSON segment `files/json`, decoded whole at open): kept for
    /// an index with a key too long for keyed blocks.
    fn save_v1(&mut self, p: &Path) -> Result<(), String> {
        let entries: Vec<FileEntry> = self
            .idx
            .files
            .iter()
            .map(|(path, f)| FileEntry {
                path: path.clone(),
                file: Some(f.clone()),
                symbols: self.idx.symbols.get(path).cloned().unwrap_or_default(),
                refs: self.idx.refs.get(path).cloned().unwrap_or_default(),
            })
            .collect();
        let j = serde_json::to_vec(&entries).map_err(|_| "io".to_string())?;
        if j.len() as u64 > MAX_INDEX_SEGMENT {
            return Err("index_too_big".into());
        }
        let reserve = 16 * 1024 + (j.len() as u64).div_ceil(CHUNK) * 72;
        let err = |_| "io".to_string();
        let mut w = PartitionWriter::create_replacing(p, CHUNK, reserve).map_err(err)?;
        w.set_attr("code_format", INDEX_FORMAT_V1);
        w.set_attr("root_id", &self.root_id);
        w.add_segment(
            "files/json",
            SegmentKind::Table,
            BTreeMap::new(),
            &mut &j[..],
            j.len() as u64,
        )
        .map_err(err)?;
        w.finish().map_err(err)?;
        restrict(p)?;
        let lp = log_path(p);
        if lp.exists() {
            std::fs::remove_file(&lp).map_err(|_| "io".to_string())?;
        }
        self.log_bytes = 0;
        Ok(())
    }

    /// Appends one file's entry to the log (or folds everything into the partition when the log is large).
    /// The index is derived data: a lost line only means that file is re-indexed on its next read.
    fn log(&mut self, path: &str) -> Result<(), String> {
        let Some(p) = self.store.clone() else { return Ok(()) };
        if !p.exists() || self.log_bytes > MAX_LOG_BYTES {
            return self.save();
        }
        let e = FileEntry {
            path: path.to_string(),
            file: self.idx.files.get(path).cloned(),
            symbols: self.idx.symbols.get(path).cloned().unwrap_or_default(),
            refs: self.idx.refs.get(path).cloned().unwrap_or_default(),
        };
        let body = serde_json::to_vec(&e).map_err(|_| "io".to_string())?;
        let mut line = sha256_hex(&body).into_bytes();
        line.push(b' ');
        line.extend_from_slice(&body);
        line.push(b'\n');
        let lp = log_path(&p);
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&lp)
            .map_err(|_| "io".to_string())?;
        restrict(&lp)?;
        f.write_all(&line).map_err(|_| "io".to_string())?;
        self.log_bytes += line.len() as u64;
        Ok(())
    }

    /// Resolves a relative path to a regular file under the root.
    ///
    /// # Security
    /// The canonical path must stay under the canonical root and be a regular file, not a link (CWE-22, CWE-59).
    fn resolve(&self, rel: &str) -> Result<PathBuf, String> {
        let p = self.root.join(safe_rel(rel)?);
        let m = std::fs::symlink_metadata(&p).map_err(|_| "unknown_file".to_string())?;
        if !m.file_type().is_file() {
            return Err("unknown_file".into());
        }
        let canon = std::fs::canonicalize(&p).map_err(|_| "unknown_file".to_string())?;
        if !canon.starts_with(&self.root) {
            return Err("bad_path".into());
        }
        Ok(canon)
    }

    /// Lists indexable files under the root (relative, `/`-separated, sorted), skipping links and build folders.
    fn walk(&self) -> (Vec<String>, usize) {
        let mut out = Vec::new();
        let mut skipped = 0;
        let mut stack = vec![(self.root.clone(), String::new(), 0usize)];
        while let Some((dir, rel, depth)) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&dir) else { continue };
            let mut entries: Vec<_> = rd.filter_map(Result::ok).collect();
            entries.sort_by_key(std::fs::DirEntry::file_name);
            for e in entries {
                let Ok(name) = e.file_name().into_string() else {
                    skipped += 1;
                    continue;
                };
                // SECURITY: symlink_metadata never follows links; links are skipped (CWE-59).
                let Ok(ft) = std::fs::symlink_metadata(e.path()).map(|m| m.file_type()) else {
                    continue;
                };
                let r = if rel.is_empty() {
                    name.clone()
                } else {
                    format!("{rel}/{name}")
                };
                if ft.is_dir() {
                    if name.starts_with('.') || SKIP_DIRS.contains(&name.as_str()) || depth + 1 > MAX_DEPTH {
                        continue;
                    }
                    stack.push((e.path(), r, depth + 1));
                } else if ft.is_file() && Lang::from_path(&name).is_some() {
                    if out.len() >= MAX_FILES {
                        skipped += 1;
                        continue;
                    }
                    out.push(r);
                }
            }
        }
        out.sort();
        (out, skipped)
    }

    fn read_file(&self, rel: &str) -> Result<Vec<u8>, String> {
        let p = self.resolve(rel)?;
        let m = std::fs::metadata(&p).map_err(|_| "io".to_string())?;
        if m.len() > MAX_FILE_BYTES as u64 {
            return Err("file_too_big".into());
        }
        std::fs::read(&p).map_err(|_| "io".to_string())
    }

    /// Re-indexes one file with references to every name defined in the index before this file is put in (the
    /// same snapshot nexus-embodb takes), under the global reference budget.
    fn index_one(&mut self, rel: &str, src: &[u8]) -> Result<(), String> {
        let others = self.idx.nrefs - self.idx.refs.get(rel).map_or(0, Vec::len);
        let e = entry_for(rel, src, Some(&self.idx.by_name), MAX_REFS.saturating_sub(others))?;
        self.idx.put(e);
        Ok(())
    }

    /// (Re)indexes the whole root; files that vanished leave the index. Writes the index partition.
    ///
    /// # Errors
    /// `io` when the index cannot be written.
    pub fn index(&mut self) -> Result<IndexStats, String> {
        let (files, mut skipped) = self.walk();
        self.lazy = None;
        self.idx = Index::default();
        let mut kept = Vec::with_capacity(files.len());
        for f in files {
            match self.read_file(&f) {
                Ok(src) => {
                    let e = entry_for(&f, &src, None, 0)?;
                    self.idx.put(e);
                    kept.push((f, src));
                }
                Err(_) => skipped += 1,
            }
        }
        // Second pass: references to any defined name, files in order, until the budget is spent. (Re-putting a
        // file's symbols leaves the set of defined names as the first pass made it.)
        for (f, src) in &kept {
            self.index_one(f, src)?;
        }
        self.save()?;
        let mut s = self.stats();
        s.skipped = skipped;
        Ok(s)
    }

    /// Index counts.
    pub fn stats(&self) -> IndexStats {
        if let Some(l) = &self.lazy {
            return l.stats.clone();
        }
        IndexStats {
            files: self.idx.files.len(),
            symbols: self.idx.nsymbols,
            refs: self.idx.nrefs,
            skipped: 0,
        }
    }

    /// Symbols of one file in order (the file's outline). A file that does not exist is an error.
    pub fn outline(&self, rel: &str) -> Result<Vec<Symbol>, String> {
        safe_rel(rel)?;
        let rel = norm_sep(rel);
        let syms = match &self.lazy {
            Some(l) => l.symbols(&rel)?,
            None => self.idx.symbols.get(&rel).cloned(),
        };
        match syms {
            Some(v) if !v.is_empty() => Ok(v),
            _ => {
                self.read_file(&rel)?;
                Ok(Vec::new())
            }
        }
    }

    /// Symbols named `name` (exact), at most `limit` (capped at 500), by path then position.
    pub fn find(&self, name: &str, limit: usize) -> Result<Vec<Symbol>, String> {
        check_name(name)?;
        if let Some(l) = &self.lazy {
            return l.find(name, limit.min(500));
        }
        Ok(self
            .idx
            .by_name
            .get(name)
            .into_iter()
            .flatten()
            .take(limit.min(500))
            .filter_map(|(p, sb)| {
                self.idx
                    .symbols
                    .get(p)?
                    .iter()
                    .find(|s| s.start_byte == *sb && s.name == name)
            })
            .cloned()
            .collect())
    }

    /// Re-indexes `rel` if its bytes changed on disk; returns the current bytes and whether it re-indexed.
    fn fresh(&mut self, rel: &str) -> Result<(Vec<u8>, bool), String> {
        let src = self.read_file(rel)?;
        if self.indexed_sha(rel)?.as_deref() != Some(sha256_hex(&src).as_str()) {
            self.mem()?;
            self.index_one(rel, &src)?;
            self.log(rel)?;
            return Ok((src, true));
        }
        Ok((src, false))
    }

    /// Reads one symbol's current text; the file is re-indexed first if it changed, so the text is never stale.
    ///
    /// # Errors
    /// `unknown_symbol`, `bad_path`, `unknown_file`, `file_too_big`, `io`.
    pub fn read(&mut self, handle: &str) -> Result<SymbolText, String> {
        let handle = norm_sep(handle);
        let first = self.symbol(&handle)?.ok_or("unknown_symbol")?;
        let (src, changed) = self.fresh(&first.path)?;
        // The index entry changes only when the file was re-indexed: otherwise the first lookup still holds.
        let s = if changed {
            self.symbol(&handle)?.ok_or("unknown_symbol")?
        } else {
            first
        };
        let text = String::from_utf8_lossy(src.get(s.start_byte..s.end_byte).ok_or("unknown_symbol")?).into_owned();
        Ok(SymbolText { symbol: s, text })
    }

    /// Lines where `name` is used (definitions excluded), at most `limit` (capped at 2,000), by path then line.
    ///
    /// # Errors
    /// `bad_name` (empty, over 256 bytes or holding a NUL, as `find`), `index_damaged`.
    pub fn refs(&self, name: &str, limit: usize) -> Result<Vec<(String, usize)>, String> {
        check_name(name)?;
        if let Some(l) = &self.lazy {
            return l.refs(name, limit.min(2000));
        }
        Ok(self
            .idx
            .uses
            .get(name)
            .into_iter()
            .flatten()
            .take(limit.min(2000))
            .cloned()
            .collect())
    }

    /// Uses of `name` with the innermost symbol each one sits in and the line's text, at most `limit`.
    ///
    /// # Errors
    /// `bad_name`, plus the errors of reading a file.
    pub fn callers(&self, name: &str, limit: usize) -> Result<Vec<Caller>, String> {
        check_name(name)?;
        let mut out = Vec::new();
        let mut cache: Option<(String, Vec<u8>, Vec<Symbol>)> = None;
        for (path, line) in self.refs(name, limit)? {
            if cache.as_ref().is_none_or(|c| c.0 != path) {
                let src = self.read_file(&path)?;
                let syms = self.outline(&path)?;
                cache = Some((path.clone(), src, syms));
            }
            let Some((_, src, syms)) = cache.as_ref() else { continue };
            let inner = syms
                .iter()
                .filter(|s| s.start_line <= line && line <= s.end_line)
                .min_by_key(|s| s.end_line - s.start_line);
            let text: String = src
                .split(|b| *b == b'\n')
                .nth(line.saturating_sub(1))
                .map(|l| {
                    String::from_utf8_lossy(l)
                        .trim()
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(CALLER_LINE_CHARS)
                        .collect()
                })
                .unwrap_or_default();
            out.push(Caller {
                path: path.clone(),
                line,
                in_symbol: inner.map(|s| match &s.parent {
                    Some(p) => format!("{p}::{}", s.name),
                    None => s.name.clone(),
                }),
                in_kind: inner.map(|s| s.kind.clone()),
                in_handle: inner.map(|s| s.handle.clone()),
                text,
            });
        }
        Ok(out)
    }

    /// Writes `bytes` to `rel` atomically (random temp name in the same folder, created exclusively, synced,
    /// renamed), keeping the original permissions.
    fn atomic_write(&self, rel: &str, bytes: &[u8]) -> Result<(), String> {
        let target = self.resolve(rel)?;
        let dir = target.parent().ok_or("bad_path")?;
        let perms = std::fs::metadata(&target).map_err(|_| "io".to_string())?.permissions();
        let mut r = [0u8; 12];
        self.rng.fill(&mut r).map_err(|_| "io".to_string())?;
        let tmp = dir.join(format!(
            ".nxdb-{}.tmp",
            r.iter().map(|b| format!("{b:02x}")).collect::<String>()
        ));
        let res = (|| -> std::io::Result<()> {
            // SECURITY: create_new refuses an existing file or link at the temp name (CWE-59, CWE-377).
            let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
            f.write_all(bytes)?;
            f.set_permissions(perms)?;
            f.sync_all()?;
            std::fs::rename(&tmp, &target)
        })();
        if res.is_err() {
            let _ = std::fs::remove_file(&tmp);
            return Err("io".into());
        }
        Ok(())
    }

    /// Replaces one symbol's text and journals the edit in `body`.
    ///
    /// * `handle` - from `find` / `outline`;
    /// * `expected_sha256` - the `sha256` the agent read; `changed_since` when the symbol on disk differs;
    /// * `new_text` - the full new text of the symbol, 1 B..=1 MiB, no NUL.
    ///
    /// Line endings follow the file: an all-CRLF file stays CRLF, an all-LF file stays LF.
    ///
    /// # Errors
    /// `unknown_symbol`, `changed_since`, `bad_text`, `file_too_big`, `io`, body errors (`read_only`, ...).
    ///
    /// # Security
    /// The file is written only after the whole file was re-read unchanged (CWE-367); if the journal refuses the
    /// record, the file is put back (no change without its audit record, NIST AU-2/AU-10).
    pub fn replace(
        &mut self,
        body: &mut Body,
        handle: &str,
        expected_sha256: &str,
        new_text: &str,
    ) -> Result<EditResult, String> {
        if new_text.is_empty() || new_text.len() > MAX_REPLACEMENT_BYTES || new_text.contains('\0') {
            return Err("bad_text".into());
        }
        // A write re-indexes the file against every defined name: the whole index in memory (NXDB-58.3b).
        self.mem()?;
        let handle = norm_sep(handle);
        let path = self.idx.get(&handle).ok_or("unknown_symbol")?.path.clone();
        let (src, _) = self.fresh(&path)?;
        let s = self.idx.get(&handle).ok_or("unknown_symbol")?.clone();
        let old = src.get(s.start_byte..s.end_byte).ok_or("unknown_symbol")?;
        // SECURITY: optimistic concurrency, never overwrite a change the agent has not seen (CWE-367).
        if sha256_hex(old) != expected_sha256 {
            return Err("changed_since".into());
        }
        let crlf = src.windows(2).filter(|w| w == b"\r\n").count();
        let lf = src.iter().filter(|&&b| b == b'\n').count();
        let unix = new_text.replace("\r\n", "\n");
        let new_text = if crlf > 0 && crlf == lf {
            unix.replace('\n', "\r\n")
        } else if crlf == 0 && lf > 0 {
            unix
        } else {
            new_text.to_string()
        };
        let mut out = Vec::with_capacity(src.len() + new_text.len());
        out.extend_from_slice(&src[..s.start_byte]);
        out.extend_from_slice(new_text.as_bytes());
        out.extend_from_slice(&src[s.end_byte..]);
        if out.len() > MAX_FILE_BYTES {
            return Err("file_too_big".into());
        }
        if self.read_file(&s.path)? != src {
            return Err("changed_since".into());
        }
        // Undo bytes first (fsync-ed), then the file, then the journal record.
        let id = body.code_keep_before(&src)?;
        self.atomic_write(&s.path, &out)?;
        let rec = CodeEditRec {
            root: self.root_id.clone(),
            path: s.path.clone(),
            handle: s.handle.clone(),
            before_sha: sha256_hex(&src),
            after_sha: sha256_hex(&out),
            before_len: src.len() as u64,
            at_ms: 0,
            undone: false,
        };
        if let Err(e) = body.code_edit(id, rec) {
            // SECURITY: no change without its journal record: put the file back (fail closed).
            let _ = self.atomic_write(&s.path, &src);
            return Err(e);
        }
        self.index_one(&s.path, &out)?;
        self.log(&s.path)?;
        let symbol = self
            .idx
            .symbols
            .get(&s.path)
            .and_then(|v| v.iter().find(|x| x.start_byte == s.start_byte))
            .cloned();
        Ok(EditResult {
            edit: id,
            path: s.path,
            symbol,
        })
    }

    /// Undoes edit `id` (journaled in `body`) when the file is still exactly what that edit wrote.
    ///
    /// # Errors
    /// `unknown_edit` (also for an edit of another root), `already_undone`, `undo_expired` (its bytes were dropped
    /// under the 64 MiB budget), `changed_since`, `undo_damaged` (kept bytes do not match the journal), `io`.
    pub fn undo(&mut self, body: &mut Body, id: u64) -> Result<String, String> {
        let rec = body.code_edits()?.get(id).cloned().ok_or("unknown_edit")?;
        if rec.root != self.root_id {
            return Err("unknown_edit".into());
        }
        body.code_edits()?.check_undo(id)?;
        let before = body.code_before(id)?;
        let now = self.read_file(&rec.path)?;
        if sha256_hex(&now) != rec.after_sha {
            return Err("changed_since".into());
        }
        self.mem()?;
        self.atomic_write(&rec.path, &before)?;
        if let Err(e) = body.code_undo(id) {
            // SECURITY: no change without its journal record: put the edited bytes back (fail closed).
            let _ = self.atomic_write(&rec.path, &now);
            return Err(e);
        }
        self.index_one(&rec.path, &before)?;
        self.log(&rec.path)?;
        Ok(rec.path)
    }

    /// The EMB-3 measurement: bytes read per symbol vs re-reading the whole file, over the index.
    ///
    /// # Errors
    /// `index_damaged` when a lazily opened index does not decode.
    pub fn bench(&mut self) -> Result<BenchReport, String> {
        self.mem()?;
        let mut ratios = Vec::new();
        let (mut whole, mut sym) = (0u64, 0u64);
        for (p, syms) in &self.idx.symbols {
            let fsize = self.idx.files.get(p).map_or(0, |f| f.size);
            for s in syms {
                let n = (s.end_byte - s.start_byte) as u64;
                if n > 0 {
                    ratios.push(fsize as f64 / n as f64);
                }
                whole += fsize;
                sym += n;
            }
        }
        ratios.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let median = ratios.get(ratios.len() / 2).copied().unwrap_or(0.0);
        let mut outline_total = 0usize;
        for syms in self.idx.symbols.values() {
            let o: Vec<serde_json::Value> = syms
                .iter()
                .map(|s| serde_json::json!({"name": s.name, "kind": s.kind, "lines": [s.start_line, s.end_line]}))
                .collect();
            outline_total += serde_json::to_vec(&o).map_or(0, |v| v.len());
        }
        let nf = self.idx.files.len().max(1) as f64;
        Ok(BenchReport {
            files: self.idx.files.len(),
            symbols: self.idx.nsymbols,
            whole_file_bytes: whole,
            symbol_bytes: sym,
            median_ratio: median,
            total_ratio: if sym == 0 { 0.0 } else { whole as f64 / sym as f64 },
            mean_outline_bytes: outline_total as f64 / nf,
            mean_file_bytes: self.idx.files.values().map(|f| f.size as f64).sum::<f64>() / nf,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A temp folder removed when the guard drops.
    struct Tmp(PathBuf);

    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn tmp(name: &str) -> Tmp {
        let d = std::env::temp_dir().join(format!("nxdb-code-unit-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Tmp(d)
    }

    #[test]
    fn nxdb_58_3_stores_still_read_and_are_rewritten_as_keyed_blocks() {
        let root = tmp("v1");
        let st = tmp("v1-idx");
        std::fs::create_dir_all(root.0.join("src")).unwrap();
        std::fs::write(
            root.0.join("src/a.rs"),
            "fn one() -> i32 { two() }\nfn two() -> i32 { 2 }\n",
        )
        .unwrap();
        std::fs::write(root.0.join("b.py"), "def three():\n    return one()\n").unwrap();
        let idx = st.0.join("code.nxdbp");
        let mut mem = CodeGraph::open(&root.0, None).unwrap();
        mem.index().unwrap();
        mem.store = Some(idx.clone());
        mem.save_v1(&idx).unwrap();
        let mut old = CodeGraph::open(&root.0, Some(&idx)).unwrap();
        assert!(!old.lazy(), "an NXDB-58.3 store is decoded whole");
        assert_eq!(old.stats(), mem.stats());
        for n in ["one", "two", "three"] {
            assert_eq!(old.find(n, 10).unwrap(), mem.find(n, 10).unwrap());
            assert_eq!(old.refs(n, 10).unwrap(), mem.refs(n, 10).unwrap());
        }
        assert_eq!(old.refs("two", 10).unwrap(), vec![("src/a.rs".to_string(), 1)]);
        // The next save writes keyed blocks; a reopen is then lazy with the same answers.
        old.index().unwrap();
        let attrs = PartitionReader::open(&idx).unwrap().manifest().attrs.clone();
        assert_eq!(attrs["code_format"], INDEX_FORMAT);
        let new = CodeGraph::open(&root.0, Some(&idx)).unwrap();
        assert!(new.lazy());
        assert_eq!(new.stats(), mem.stats());
        for n in ["one", "two", "three"] {
            assert_eq!(new.find(n, 10).unwrap(), mem.find(n, 10).unwrap());
            assert_eq!(new.refs(n, 10).unwrap(), mem.refs(n, 10).unwrap());
        }
    }

    #[test]
    fn find_picks_the_first_symbol_at_each_start_as_the_index_does() {
        let s = |h: &str, name: &str, sb: usize| Symbol {
            handle: h.into(),
            path: "a.rs".into(),
            name: name.into(),
            kind: "fn".into(),
            parent: None,
            start_line: 1,
            end_line: 1,
            start_byte: sb,
            end_byte: sb + 1,
            sha256: String::new(),
        };
        let syms = normalize(vec![
            s("a.rs:x", "x", 9),
            s("a.rs:x#2", "x", 3),
            s("a.rs:y", "x", 3),
            s("a.rs:x", "x", 7),
        ]);
        assert_eq!(
            syms.iter().map(|s| s.start_byte).collect::<Vec<_>>(),
            vec![3, 3, 7],
            "last of a handle kept"
        );
        let d = defs_in(&syms, "x");
        assert_eq!(
            d.iter().map(|s| s.handle.as_str()).collect::<Vec<_>>(),
            vec!["a.rs:x#2", "a.rs:x"]
        );
    }
}

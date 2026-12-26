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
//            (the last one per segment is kept for the next read); the log is an overlay of per-file entries.
//            NXDB-58.3c: a one-file write (replace, undo, a changed file re-read) stays lazy too: the file's new
//            references come from the name keys of `defs/kb` (key tables only, values unparsed) and the stored
//            counts, and its entry joins the overlay and the log. The whole index is decoded into memory only for
//            `bench`, a new base, or a file using a name past 256 bytes. The NXDB-58.3 layout (`nxdb-codegraph-v1`,
//            one JSON segment, decoded at open) is still read.
//            NXDB-58.3c delta: every open parses the whole log (12 MB took 65 ms), so once the log passes 512 KiB
//            it is folded into a second partition next to the base, `<index>.delta` (format
//            `nxdb-codegraph-delta-v1`): the changed files' outline/refs keys as in the base, their definitions and
//            uses keyed `name\0path` (one key per name and file, so a fold replaces a file's keys without reading a
//            list), `paths/json` (every path it holds; it hides the base's versions) and `hidden/kb` (the names
//            those base versions define, so a name check knows when the base's definitions may be hidden). A fold
//            writes back every delta block that keeps all its keys and gains none, as it is with its hash
//            (body_kb::merge_tabled), and regroups the rest from their stored bytes. A base carries a random
//            `code_gen`; a delta names the base it was written over (`base_gen`) and is ignored over any other.
//            Once the delta (plus the log) would pass a quarter of the base, a new base is needed (whole decode;
//            0.7 s on a 1,167-file tree). NXDB-58.3d: the log still goes into the delta and a background thread
//            builds the new base from the base and delta files (immutable meanwhile: the log is not folded while it
//            runs) into `<index>.next`; a later fold, `finish_background` or dropping the graph swaps it in (readers
//            closed, renamed over the base, delta removed, the log replayed over it). With the background off, or
//            no thread, the fold writes the new base itself as in 58.3c.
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
//     partition chunks. A block that fails answers `index_damaged` (fail closed; `index` rebuilds); an edit builds
//     the file's new index entry before it writes anything, so a damaged block stops it with the file untouched
//     (NXDB-58.3c). A fold checks every old delta block against its hash before copying or regrouping it, and a
//     block written back keeps its verified hash (damage cannot be re-hashed into a "good" block). Each log line
//     carries its SHA-256 (a bad or torn line ends the log; the files it names are re-indexed on their next
//     read). Undo bytes are checked against the journaled hash before they are written back.
//   - Delta binding and crash order (NXDB-58.3c, CWE-345, CWE-59): a delta is used only over the base whose
//     random generation (`code_gen`, 128 bits from the CSPRNG) it names, for the same root; a stale delta (a crash
//     after a new base, before the delta was removed) is ignored, a delta that fails to verify makes the store
//     unusable until `index` rebuilds it, and a link planted at the delta path is refused. The delta is written
//     atomically before the log is removed, so a crash in between replays log lines the delta already holds (the
//     same entries again: the same index).
//   - Background base (NXDB-58.3d, NIST SI-7, CWE-345, CWE-362): the build thread reads only the base and delta of
//     the generations it was started from, with its own verified readers, and writes only `<index>.next`; the swap
//     verifies that file and its `from_base_gen` / `from_delta_gen` against the base and delta still in use before
//     it replaces anything, and drops it otherwise. No file the thread reads is replaced while it runs (folds wait;
//     a full write joins the thread first). A `.next` left by a process that ended is removed at open; a link there
//     is refused. The thread never outlives the graph (joined on drop).
//   - Privacy (CWE-200, CWE-359): the journal names the root by a salted hash, never its absolute path (which
//     can hold a user name).
//   - Bounds (CWE-400, CWE-770): file <= 2 MiB, files <= 50,000, depth <= 32, replacement <= 1 MiB, undo bytes
//     <= 64 MiB per body (oldest dropped; their undo then answers `undo_expired`), refs <= 200,000, index log
//     <= 512 KiB before a fold (v1 stores: 64 MiB), delta path list <= 64 MiB, index segment <= 1 GiB, keyed blocks <= 2^20 per segment with keys <= 4,096 bytes (an index with
//     a longer key is written as v1), keys collected by one outline read <= 2^20, names asked 1..=256 bytes.
// Dependencies: serde / serde_json (pinned), sha2 via body_atlas::sha256_hex, ring (CSPRNG temp names, already a
//          dependency of the body), crate::partition (lazy segments), crate::body_kb (keyed blocks),
//          crate::codescan (copy of nexus-codescan).
// =============================================================================

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{BufRead, Read, Write};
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
/// Largest index log of an NXDB-58.3 (v1) store before it is folded into the partition.
const MAX_LOG_BYTES: u64 = 64 << 20;
/// NXDB-58.3c: log bytes past which a v2 store folds the log away (every open parses the whole log: 12 MB took
/// 65 ms, so the log is kept to about half a megabyte; the delta partition takes what it held).
pub const LOG_FOLD_BYTES: u64 = 512 << 10;
/// NXDB-58.3c: a fold writes a new base instead of the delta once the delta (plus the log) would pass
/// 1/DELTA_SHARE of the base.
const DELTA_SHARE: u64 = 4;
/// NXDB-58.3c: format of the delta partition (the index path plus `.delta`).
pub const DELTA_FORMAT: &str = "nxdb-codegraph-delta-v1";
/// NXDB-58.3d: while a new base is built in the background, the log may grow to this many times its fold size
/// before an edit waits for the build.
const BUILD_LOG_SLACK: u64 = 16;
/// NXDB-58.3c: the delta's path list (read whole at open, with the cap it is read with) and its keyed set of the
/// names hidden from the base (name -> `0`; only asked names are read).
const SEG_PATHS: &str = "paths/json";
const SEG_HIDDEN: &str = "hidden/kb";
const DELTA_LIST_MAX: u64 = 64 << 20;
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

    /// Which of `keys` (sorted, distinct) the segment holds, without parsing a value (NXDB-58.3c).
    fn has(&self, keys: &[&str]) -> Result<Vec<bool>, String> {
        body_kb::has_keys(&self.seg, self.ix()?, keys, Some(&self.last)).map_err(damaged)
    }

    /// NXDB-58.3c: this segment's pairs without the keys `drop` takes, plus `add` (encoded values), as a delta
    /// fold writes them: blocks that lose and gain no key are written back as they are ([`body_kb::merge_tabled`]).
    fn merge(
        &self,
        drop: &dyn Fn(&str) -> bool,
        add: &BTreeMap<String, Vec<u8>>,
        group: &dyn Fn(&str) -> &str,
    ) -> Result<Vec<u8>, String> {
        body_kb::merge_tabled(&self.seg, self.ix()?, drop, add, BLOCK_TARGET, group, KB_MAX_KEY).map_err(damaged)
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

/// One stored level of a lazily read index: the four keyed-block segments of the base partition (NXDB-58.3b) or of
/// the delta partition (NXDB-58.3c). `outline/kb` and `refs/kb` have the same keys in both. `defs/kb` and `uses/kb`
/// are keyed by name in the base (paged lists) and by `name\0path` in the delta (one key per name and file, so a
/// fold replaces a file's keys without reading any list).
#[derive(Debug)]
struct Level {
    /// `path:` -> [`FileVal`], handle -> [`HandleRec`] ([`OutlineVal`]): `read` reads one key, `outline` the
    /// file's keys (`path:` prefix; paths hold no `:`), mostly in one block.
    outline: KbSeg,
    /// Base: name -> the definitions `find` answers (paged, [`DEF_PAGE`]). Delta: `name\0path` -> that file's.
    defs: KbSeg,
    /// Base: name -> the (path, line) uses `refs` answers, sorted (paged, [`USE_PAGE`]). Delta: `name\0path` ->
    /// that file's lines, sorted.
    uses: KbSeg,
    /// path -> the file's references (read only to decode the whole level).
    refs: KbSeg,
}

impl Level {
    /// Opens the four segments of a verified partition (their block indexes are read when first used).
    fn open(r: &PartitionReader) -> Result<Level, String> {
        Ok(Level {
            outline: KbSeg::open(r, SEG_OUTLINE)?,
            defs: KbSeg::open(r, SEG_DEFS)?,
            uses: KbSeg::open(r, SEG_USES)?,
            refs: KbSeg::open(r, SEG_REFS)?,
        })
    }

    /// This level's record of `path`, `None` when it holds none.
    fn file_val(&self, path: &str) -> Result<Option<FileVal>, String> {
        match self.outline.get::<OutlineVal>(&file_key(path))? {
            Some(OutlineVal::File(v)) => Ok(Some(v)),
            Some(OutlineVal::Sym(_)) => Err(INDEX_DAMAGED.into()),
            None => Ok(None),
        }
    }

    /// This level's symbols of `path` in outline order, `None` when it holds no record of the file: one prefix
    /// read of `outline/kb` (the file's record first, then its symbols; usually one block).
    fn symbols(&self, path: &str) -> Result<Option<Vec<Symbol>>, String> {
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

    /// This level's symbol with `handle` (a symbol of file `path`).
    fn symbol(&self, handle: &str, path: &str) -> Result<Option<Symbol>, String> {
        match self.outline.get::<OutlineVal>(handle)? {
            Some(OutlineVal::Sym(r)) => match r.symbol(handle.to_string()) {
                Some((_, s)) if s.path == path => Ok(Some(s)),
                _ => Err(INDEX_DAMAGED.into()),
            },
            Some(OutlineVal::File(_)) => Err(INDEX_DAMAGED.into()),
            None => Ok(None),
        }
    }

    /// Every file entry of this level, decoded whole (every byte through its checked chunks), each file's symbols
    /// and references checked against its counts.
    fn entries(&self) -> Result<Vec<FileEntry>, String> {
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
        let mut out = Vec::with_capacity(files.len());
        for (path, v) in files {
            if safe_rel(&path).is_err() || out.len() >= MAX_FILES {
                return Err(INDEX_DAMAGED.into());
            }
            let mut s = syms.remove(&path).unwrap_or_default();
            s.sort_by_key(|(pos, _)| *pos);
            let r = refs.remove(&path).unwrap_or_default();
            if s.len() != v.symbols || r.len() != v.refs || s.iter().enumerate().any(|(i, (pos, _))| *pos != i) {
                return Err(INDEX_DAMAGED.into());
            }
            out.push(FileEntry {
                path,
                file: Some(v.file),
                symbols: s.into_iter().map(|(_, s)| s).collect(),
                refs: r,
            });
        }
        // Symbols or references of a file the level does not hold: not written by this code.
        if !syms.is_empty() || !refs.is_empty() {
            return Err(INDEX_DAMAGED.into());
        }
        Ok(out)
    }
}

/// Key of a delta `defs/kb` / `uses/kb` entry: the name, a NUL (never in a name or a path), the path.
fn delta_key(name: &str, path: &str) -> String {
    format!("{name}\0{path}")
}

/// The name of a delta `defs/kb` / `uses/kb` key (its blocks keep a name's keys together when they fit).
fn name_of_delta_key(k: &str) -> &str {
    k.split_once('\0').map_or(k, |(n, _)| n)
}

/// The path of a delta `defs/kb` / `uses/kb` key.
fn path_of_delta_key(k: &str) -> &str {
    k.split_once('\0').map_or("", |(_, p)| p)
}

/// NXDB-58.3c: the delta partition (the index path plus `.delta`): the files changed since the base was written,
/// folded there from the log, as a level over the base.
#[derive(Debug)]
struct Delta {
    level: Level,
    /// Every path the delta holds (one without a file record in `level` left the index): these paths hide the
    /// base's versions.
    paths: BTreeSet<String>,
    /// `hidden/kb`: the names the base's versions of `paths` define (their base `defs/kb` entries may be hidden),
    /// each a key (value `0`), read only for the names an answer asks.
    hidden: KbSeg,
}

impl Delta {
    /// Opens a verified delta partition: its path list is read whole now (checked through its chunks, sorted,
    /// distinct, each path safe), its keyed-block segments when first used.
    fn open(r: &PartitionReader) -> Result<Delta, String> {
        let e = r.segment(SEG_PATHS).ok_or("bad_store")?;
        // SECURITY: bounded before it is read (CWE-400).
        if e.length > DELTA_LIST_MAX {
            return Err("bad_store".into());
        }
        let seg = r.lazy_segment(SEG_PATHS).map_err(|_| "bad_store".to_string())?;
        let b = seg.read(0, seg.len()).map_err(|_| "bad_store".to_string())?;
        let paths: Vec<String> = serde_json::from_slice(&b).map_err(|_| "bad_store".to_string())?;
        // SECURITY: a delta names only safe relative paths (CWE-22), sorted and distinct, at most MAX_FILES.
        if paths.len() > MAX_FILES
            || paths.windows(2).any(|w| w[0] >= w[1])
            || paths.iter().any(|p| safe_rel(p).is_err())
        {
            return Err("bad_store".into());
        }
        Ok(Delta {
            level: Level::open(r)?,
            paths: paths.into_iter().collect(),
            hidden: KbSeg::open(r, SEG_HIDDEN)?,
        })
    }
}

/// NXDB-58.3b: a v2 index read lazily: the base partition's keyed-block segments (block indexes read when first
/// needed), NXDB-58.3c's delta partition over it when there is one, and the log's entries as an overlay over both.
/// Every answer reads and checks only the blocks it needs.
#[derive(Debug)]
struct Lazy {
    base: Level,
    /// NXDB-58.3c: the files changed since the base was written (folded from the log).
    delta: Option<Delta>,
    /// NXDB-58.3c: the base's generation (`code_gen`, 32 hex); a delta is written only over a base that has one.
    base_gen: Option<String>,
    /// NXDB-58.3d: the delta's generation (`delta_gen`, 32 hex; new at every fold), naming it to a background build.
    delta_gen: Option<String>,
    /// Bytes of the base and delta files (a fold rewrites the base once the delta would pass a quarter of it).
    base_bytes: u64,
    delta_bytes: u64,
    /// The log's entries over the stored levels, by path (last wins; `file` None = the file left the index);
    /// symbols normalized as the index keeps them.
    overlay: BTreeMap<String, FileEntry>,
    /// NXDB-58.3c: name -> how many symbols of the overlay's files carry it (the names the overlay defines).
    overlay_names: HashMap<String, usize>,
    /// NXDB-58.3c: the names the base's versions of the overlay's files outside the delta define (their base
    /// `defs/kb` entries may be hidden); filled when an edit first needs it, then kept as files join the overlay.
    replaced: Option<HashSet<String>>,
    /// Counts of the stored levels with the overlay applied.
    stats: IndexStats,
}

/// Adds (`add`) or takes away one count per symbol's name in `m` (a name leaves `m` at zero).
fn count_names(m: &mut HashMap<String, usize>, syms: &[Symbol], add: bool) {
    for s in syms {
        if add {
            *m.entry(s.name.clone()).or_default() += 1;
        } else if let Some(c) = m.get_mut(&s.name) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                m.remove(&s.name);
            }
        }
    }
}

/// A partition's segments to write: (name, bytes).
type Segments = Vec<(&'static str, Vec<u8>)>;

impl Lazy {
    /// Opens a verified v2 base and, when given, the verified delta written over it (counts then come from the
    /// delta: they are the counts of both).
    fn open(r: &PartitionReader, d: Option<&PartitionReader>) -> Result<Lazy, String> {
        let attrs = &d.unwrap_or(r).manifest().attrs;
        let count = |k: &str, max: usize| -> Result<usize, String> {
            let n: usize = attrs.get(k).and_then(|v| v.parse().ok()).ok_or("bad_store")?;
            if n > max {
                return Err("bad_store".into());
            }
            Ok(n)
        };
        Ok(Lazy {
            base: Level::open(r)?,
            delta: d.map(Delta::open).transpose()?,
            base_gen: r.manifest().attrs.get("code_gen").filter(|g| is_hex(g, 32)).cloned(),
            delta_gen: d
                .and_then(|d| d.manifest().attrs.get("delta_gen"))
                .filter(|g| is_hex(g, 32))
                .cloned(),
            base_bytes: r.file_len(),
            delta_bytes: d.map_or(0, PartitionReader::file_len),
            overlay: BTreeMap::new(),
            overlay_names: HashMap::new(),
            replaced: None,
            stats: IndexStats {
                files: count("code_files", MAX_FILES)?,
                symbols: count("code_symbols", usize::MAX)?,
                refs: count("code_refs", MAX_REFS)?,
                skipped: 0,
            },
        })
    }

    /// True when the delta holds `path`.
    fn in_delta(&self, path: &str) -> bool {
        self.delta.as_ref().is_some_and(|d| d.paths.contains(path))
    }

    /// True when the base's version of `path` is hidden (the delta or the overlay holds the file).
    fn over_base(&self, path: &str) -> bool {
        self.in_delta(path) || self.overlay.contains_key(path)
    }

    /// The stored level holding the current stored version of `path`: the delta when it holds the path.
    fn stored(&self, path: &str) -> &Level {
        match &self.delta {
            Some(d) if d.paths.contains(path) => &d.level,
            _ => &self.base,
        }
    }

    /// Puts one log entry over the stored levels and keeps the counts.
    fn overlay_put(&mut self, mut e: FileEntry) -> Result<(), String> {
        let sub = |a: usize, b: usize| a.checked_sub(b).ok_or_else(|| "bad_store".to_string());
        if !self.over_base(&e.path) && self.replaced.is_some() {
            // The file's base version is hidden from now on: its names join `replaced`.
            let names: Vec<String> = self
                .base
                .symbols(&e.path)?
                .unwrap_or_default()
                .into_iter()
                .map(|s| s.name)
                .collect();
            if let Some(r) = self.replaced.as_mut() {
                r.extend(names);
            }
        }
        // Take away what the file counted before: its previous log entry, or else its stored entry.
        let before = match self.overlay.get(&e.path) {
            Some(old) => {
                count_names(&mut self.overlay_names, &old.symbols, false);
                old.file.as_ref().map(|_| (old.symbols.len(), old.refs.len()))
            }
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
            count_names(&mut self.overlay_names, &e.symbols, true);
        } else {
            e.symbols.clear();
            e.refs.clear();
        }
        self.overlay.insert(e.path.clone(), e);
        Ok(())
    }

    /// Fills [`Lazy::replaced`] from the base's versions of the overlay's files outside the delta (once;
    /// `overlay_put` keeps it).
    fn fill_replaced(&mut self) -> Result<(), String> {
        if self.replaced.is_none() {
            let mut r = HashSet::new();
            for p in self.overlay.keys().filter(|p| !self.in_delta(p)) {
                r.extend(self.base.symbols(p)?.unwrap_or_default().into_iter().map(|s| s.name));
            }
            self.replaced = Some(r);
        }
        Ok(())
    }

    /// NXDB-58.3c: which of `names` (sorted, distinct) the index defines now, as the whole index's `by_name` would
    /// answer: a symbol of the overlay's files, a delta key `name\0path` of a file outside the overlay, or a base
    /// definition outside the delta's and overlay's files. Reads the name keys of the base `defs/kb` (values
    /// unparsed; names in one block share its read), the delta keys of each name, and, only for a name those
    /// files defined in the base, the base definitions until one outside them is found.
    ///
    /// # Security
    /// Every block read is hash-checked (NIST SI-7); damage answers `index_damaged` and nothing is written.
    fn defined<'n>(&mut self, names: &[&'n str]) -> Result<HashSet<&'n str>, String> {
        let mut out = HashSet::new();
        let mut ask = Vec::with_capacity(names.len());
        for &n in names {
            if self.overlay_names.contains_key(n) {
                out.insert(n);
            } else {
                ask.push(n);
            }
        }
        if let Some(d) = &self.delta {
            let mut rest = Vec::with_capacity(ask.len());
            for n in ask {
                let keys = d
                    .level
                    .defs
                    .prefix::<serde::de::IgnoredAny>(&delta_key(n, ""), MAX_FILES)?;
                if keys
                    .iter()
                    .any(|(k, _)| !self.overlay.contains_key(path_of_delta_key(k)))
                {
                    out.insert(n);
                } else {
                    rest.push(n);
                }
            }
            ask = rest;
        }
        // Names the base defines; of those, the ones the delta's or the overlay's files defined in the base need a
        // paged check for a definition outside those files.
        let stored = self.base.defs.has(&ask)?;
        let ask: Vec<&str> = ask
            .into_iter()
            .zip(stored)
            .filter(|(_, s)| *s)
            .map(|(n, _)| n)
            .collect();
        if ask.is_empty() {
            return Ok(out);
        }
        if !self.overlay.is_empty() {
            self.fill_replaced()?;
        }
        let in_hidden = match &self.delta {
            Some(d) => d.hidden.has(&ask)?,
            None => vec![false; ask.len()],
        };
        for (n, h) in ask.into_iter().zip(in_hidden) {
            let hidden = h || self.replaced.as_ref().is_some_and(|r| r.contains(n));
            if !hidden
                || !self
                    .base
                    .defs
                    .paged::<DefRec>(n, 1, &|d| !self.over_base(d.path()))?
                    .is_empty()
            {
                out.insert(n);
            }
        }
        Ok(out)
    }

    /// NXDB-58.3c: as [`CodeGraph::entry_now`] on the whole index, from the stored name keys and counts (no whole
    /// decode). `used` is the file's identifiers ([`used_idents`]), each at most [`MAX_NAME_BYTES`] (the longest
    /// name `defs/kb` holds).
    fn entry_now(&mut self, rel: &str, src: &[u8], used: &[(String, usize)]) -> Result<FileEntry, String> {
        let names: Vec<&str> = used
            .iter()
            .map(|(n, _)| n.as_str())
            .collect::<BTreeSet<&str>>()
            .into_iter()
            .collect();
        let set = self.defined(&names)?;
        // The global reference budget: every row but this file's current ones (as `CodeGraph::entry_now`).
        let mine = match self.overlay.get(rel) {
            Some(e) => e.refs.len(),
            None => self.file_val(rel)?.map_or(0, |v| v.refs),
        };
        let others = self.stats.refs.checked_sub(mine).ok_or(INDEX_DAMAGED)?;
        entry_for(
            rel,
            src,
            Some((used, &|n: &str| set.contains(n))),
            MAX_REFS.saturating_sub(others),
        )
    }

    /// The stored record of `path` (the delta's version when it holds the path, else the base's; not the
    /// overlay), `None` when it is not indexed.
    fn file_val(&self, path: &str) -> Result<Option<FileVal>, String> {
        self.stored(path).file_val(path)
    }

    /// The file record of `path` now (the overlay first), `None` when it is not indexed.
    fn file_rec(&self, path: &str) -> Result<Option<FileRec>, String> {
        if let Some(e) = self.overlay.get(path) {
            return Ok(e.file.clone());
        }
        Ok(self.file_val(path)?.map(|v| v.file))
    }

    /// The symbols of `path` now, in outline order, `None` when it is not indexed.
    fn symbols(&self, path: &str) -> Result<Option<Vec<Symbol>>, String> {
        if let Some(e) = self.overlay.get(path) {
            return Ok(e.file.as_ref().map(|_| e.symbols.clone()));
        }
        self.stored(path).symbols(path)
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
        self.stored(path).symbol(handle, path)
    }

    /// As [`CodeGraph::find`] on the whole index: the base's definitions outside the delta's and overlay's files
    /// (only the pages needed), the delta's outside the overlay's files, and the overlay's own; by path then
    /// position.
    fn find(&self, name: &str, limit: usize) -> Result<Vec<Symbol>, String> {
        let mut out: Vec<Symbol> = self
            .base
            .defs
            .paged::<DefRec>(name, limit, &|d| !self.over_base(d.path()))?
            .into_iter()
            .map(|d| d.symbol(name))
            .collect::<Option<_>>()
            .ok_or(INDEX_DAMAGED)?;
        if let Some(d) = &self.delta {
            for (k, list) in d.level.defs.prefix::<Vec<DefRec>>(&delta_key(name, ""), MAX_FILES)? {
                let path = path_of_delta_key(&k);
                if self.overlay.contains_key(path) {
                    continue;
                }
                for r in list {
                    // SECURITY: a record answers only for the file its key names (CWE-20).
                    if r.path() != path {
                        return Err(INDEX_DAMAGED.into());
                    }
                    out.push(r.symbol(name).ok_or(INDEX_DAMAGED)?);
                }
            }
        }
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
            .base
            .uses
            .paged::<(String, usize)>(name, limit, &|(p, _)| !self.over_base(p))?
            .into_iter()
            .collect();
        if let Some(d) = &self.delta {
            for (k, lines) in d.level.uses.prefix::<Vec<usize>>(&delta_key(name, ""), MAX_FILES)? {
                let path = path_of_delta_key(&k);
                if !self.overlay.contains_key(path) {
                    set.extend(lines.into_iter().map(|l| (path.to_string(), l)));
                }
            }
        }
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

    /// Decodes the whole index into memory (for `bench` or a fold into a new base): the base, then the delta's
    /// files, then the overlay, every byte through its checked chunks and every file checked against its counts.
    fn materialize(&self) -> Result<Index, String> {
        let mut idx = Index::default();
        for e in self.base.entries()? {
            idx.put(e);
        }
        // References past the cap: not written by this code.
        if idx.nrefs > MAX_REFS {
            return Err(INDEX_DAMAGED.into());
        }
        if let Some(d) = &self.delta {
            let mut left: BTreeSet<&str> = d.paths.iter().map(String::as_str).collect();
            for e in d.level.entries()? {
                // A delta file record must be one of the delta's paths.
                if !left.remove(e.path.as_str()) {
                    return Err(INDEX_DAMAGED.into());
                }
                idx.put(e);
            }
            // The delta's paths without a record: those files left the index.
            for p in left {
                idx.put(FileEntry {
                    path: p.to_string(),
                    file: None,
                    symbols: Vec::new(),
                    refs: Vec::new(),
                });
            }
        }
        for e in self.overlay.values() {
            idx.put(e.clone());
        }
        Ok(idx)
    }

    /// NXDB-58.3c: the segments of the delta a fold writes: the old delta's keys of files the overlay does not
    /// hold (blocks that keep all their keys and gain none written back as they are, the rest regrouped from their
    /// stored value bytes, never parsed), the overlay's files, every path of both (`paths/json`), and the names the
    /// base's versions of those paths define (`hidden/kb`). `None` when a new key would pass [`KB_MAX_KEY`] bytes
    /// (the caller writes a new base instead).
    fn fold_delta(&self) -> Result<Option<Segments>, String> {
        type Map = BTreeMap<String, Vec<u8>>;
        // The overlay's pairs (and new hidden names); the old delta's pairs stay in its blocks until the merge.
        let (mut outline, mut defs, mut uses, mut refs, mut hidden) =
            (Map::new(), Map::new(), Map::new(), Map::new(), Map::new());
        let mut paths: BTreeSet<String> = self.delta.as_ref().map(|d| d.paths.clone()).unwrap_or_default();
        // Values the fold encodes itself (the overlay's files), as the base writer encodes them.
        fn json<T: Serialize + ?Sized>(v: &T) -> Result<Vec<u8>, String> {
            serde_json::to_vec(v).map_err(|_| "io".to_string())
        }
        for (p, e) in &self.overlay {
            if !self.in_delta(p) {
                // The base's version of this file is hidden from now on.
                for s in self.base.symbols(p)?.unwrap_or_default() {
                    if check_name(&s.name).is_ok() {
                        hidden.insert(s.name, b"0".to_vec());
                    }
                }
            }
            paths.insert(p.clone());
            let Some(file) = &e.file else { continue };
            let fv = FileVal {
                file: file.clone(),
                symbols: e.symbols.len(),
                refs: e.refs.len(),
            };
            outline.insert(file_key(p), json(&OutlineVal::File(fv))?);
            for (i, s) in e.symbols.iter().enumerate() {
                // A handle always has a name after `path:`, so it never takes a file record's key.
                if outline
                    .insert(s.handle.clone(), json(&OutlineVal::Sym(HandleRec::of(i, s)))?)
                    .is_some()
                {
                    return Err("io".into());
                }
            }
            // Definitions as `find` answers them (the first symbol at each start), per name `find` takes.
            let names: BTreeSet<&str> = e
                .symbols
                .iter()
                .map(|s| s.name.as_str())
                .filter(|n| check_name(n).is_ok())
                .collect();
            for n in names {
                let list: Vec<DefRec> = defs_in(&e.symbols, n).into_iter().map(DefRec::of).collect();
                defs.insert(delta_key(n, p), json(&list)?);
            }
            let mut by: BTreeMap<&str, BTreeSet<usize>> = BTreeMap::new();
            for (n, l) in e.refs.iter().filter(|(n, _)| check_name(n).is_ok()) {
                by.entry(n.as_str()).or_default().insert(*l);
            }
            for (n, lines) in by {
                uses.insert(delta_key(n, p), json(&lines)?);
            }
            if !e.refs.is_empty() {
                refs.insert(p.clone(), json(&e.refs)?);
            }
        }
        let long = |m: &Map| m.keys().any(|k| k.len() > KB_MAX_KEY);
        if long(&outline) || long(&defs) || long(&uses) || long(&refs) || long(&hidden) {
            return Ok(None);
        }
        fn same(k: &str) -> &str {
            k
        }
        let ov = |p: &str| self.overlay.contains_key(p);
        // A segment of the new delta: the old one merged with the new pairs, or the new pairs alone.
        let seg = |old: Option<&KbSeg>, add: &Map, drop: &dyn Fn(&str) -> bool, group: &dyn Fn(&str) -> &str| match old
        {
            Some(s) => s.merge(drop, add, group),
            None => body_kb::encode_tabled_raw(add, BLOCK_TARGET, group),
        };
        let d = self.delta.as_ref();
        Ok(Some(vec![
            (
                SEG_OUTLINE,
                seg(
                    d.map(|d| &d.level.outline),
                    &outline,
                    &|k| ov(file_of_key(k)),
                    &file_of_key,
                )?,
            ),
            (
                SEG_DEFS,
                seg(
                    d.map(|d| &d.level.defs),
                    &defs,
                    &|k| ov(path_of_delta_key(k)),
                    &name_of_delta_key,
                )?,
            ),
            (
                SEG_USES,
                seg(
                    d.map(|d| &d.level.uses),
                    &uses,
                    &|k| ov(path_of_delta_key(k)),
                    &name_of_delta_key,
                )?,
            ),
            (SEG_REFS, seg(d.map(|d| &d.level.refs), &refs, &|k| ov(k), &same)?),
            // Hidden names only grow (a path stays in the delta until a new base is written).
            (SEG_HIDDEN, seg(d.map(|d| &d.hidden), &hidden, &|_| false, &same)?),
            (SEG_PATHS, json(&paths)?),
        ]))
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

/// The identifiers of `src` (a file of `rel`'s language) with their 1-based lines, outside comments and strings:
/// the candidates for its references.
fn used_idents(rel: &str, src: &[u8]) -> Result<Vec<(String, usize)>, String> {
    let lang = Lang::from_path(rel).ok_or("unknown_file")?;
    Ok(idents(&clean(src, lang)))
}

/// A defined-name test: true for a name defined anywhere in the index before the file is put in.
type Defined<'a> = &'a dyn Fn(&str) -> bool;

/// Scans one file into an index entry. With `refs` (the file's identifiers from [`used_idents`] and the
/// defined-name test), references are kept, at most `budget` of them (rows kept for other files count against
/// [`MAX_REFS`]).
fn entry_for(
    rel: &str,
    src: &[u8],
    refs_from: Option<(&[(String, usize)], Defined<'_>)>,
    budget: usize,
) -> Result<FileEntry, String> {
    let lang = Lang::from_path(rel).ok_or("unknown_file")?;
    let symbols = scan(rel, src, lang);
    let mut refs = Vec::new();
    if let Some((used, defined)) = refs_from {
        let defs: HashSet<(&str, usize)> = symbols.iter().map(|s| (s.name.as_str(), s.start_line)).collect();
        let mut seen: HashSet<(&str, usize)> = HashSet::new();
        for (name, line) in used {
            if refs.len() >= budget {
                break;
            }
            let at = (name.as_str(), *line);
            if defined(name) && !defs.contains(&at) && seen.insert(at) {
                refs.push((name.clone(), *line));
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
    /// NXDB-58.3b: a v2 store read lazily (`bench`, or a file using a name past 256 bytes, puts the index in
    /// `idx` until the next fold writes it back).
    lazy: Option<Box<Lazy>>,
    log_bytes: u64,
    /// NXDB-58.3c: log bytes past which the log is folded away ([`LOG_FOLD_BYTES`]; v1 stores [`MAX_LOG_BYTES`]).
    log_fold: u64,
    /// The store is in the NXDB-58.3 (v1) layout (an index with a key too long for keyed blocks).
    v1: bool,
    /// The index covers the whole root: a stored one of this root opened, or [`CodeGraph::index`] ran. Without it, single
    /// files that an edit or a read put into `idx` are neither an answer about the folder nor written to `store`.
    whole: bool,
    rng: SystemRandom,
    /// NXDB-58.3d: build a new base in the background once the delta passes a quarter of the base (default on).
    background: bool,
    /// NXDB-58.3d: the new base being built in the background, if any.
    build: Option<BaseBuild>,
}

/// NXDB-58.3d: a new base being built by a background thread from the base and delta files named by their
/// generations (both immutable while it runs: the log is not folded meanwhile), written to the index path plus
/// `.next` and swapped in by [`CodeGraph::swap_build`].
#[derive(Debug)]
struct BaseBuild {
    handle: std::thread::JoinHandle<Result<(), String>>,
    from_base_gen: String,
    from_delta_gen: String,
}

fn log_path(store: &Path) -> PathBuf {
    let mut s = store.as_os_str().to_owned();
    s.push(".log");
    PathBuf::from(s)
}

/// NXDB-58.3c: the delta partition next to the index partition.
fn delta_path(store: &Path) -> PathBuf {
    let mut s = store.as_os_str().to_owned();
    s.push(".delta");
    PathBuf::from(s)
}

/// NXDB-58.3d: where a background build writes the new base before it is swapped in.
fn next_path(store: &Path) -> PathBuf {
    let mut s = store.as_os_str().to_owned();
    s.push(".next");
    PathBuf::from(s)
}

/// 32 hex characters from 16 CSPRNG bytes: a base's or a delta's generation.
fn new_gen(rng: &SystemRandom) -> Result<String, String> {
    let mut g = [0u8; 16];
    rng.fill(&mut g).map_err(|_| "io".to_string())?;
    Ok(g.iter().map(|b| format!("{b:02x}")).collect())
}

/// Writes one code-index partition at `p` (atomic replace, then owner-only): `attrs`, then `segs`; a keyed-block
/// segment carries the SHA-256 of its block index as a segment attribute (covered by the partition root).
fn write_store(p: &Path, attrs: &[(&str, String)], segs: &[(&str, Vec<u8>)]) -> Result<(), String> {
    if segs.iter().any(|(_, b)| b.len() as u64 > MAX_INDEX_SEGMENT) {
        return Err("index_too_big".into());
    }
    let reserve = 16 * 1024
        + segs
            .iter()
            .map(|(_, b)| (b.len() as u64).div_ceil(CHUNK) * 72 + 256)
            .sum::<u64>();
    let err = |_| "io".to_string();
    let mut w = PartitionWriter::create_replacing(p, CHUNK, reserve).map_err(err)?;
    for (k, v) in attrs {
        w.set_attr(k, v);
    }
    for (name, b) in segs {
        let attrs: BTreeMap<String, String> = body_kb::index_digest(b)
            .map(|d| (body_kb::KB_INDEX_ATTR.to_string(), d))
            .into_iter()
            .collect();
        w.add_segment(name, SegmentKind::Table, attrs, &mut &b[..], b.len() as u64)
            .map_err(err)?;
    }
    w.finish().map_err(err)?;
    restrict(p)
}

/// How a code index and its helper files name themselves in their manifest (`nxdb-codegraph-v1`, `-v2`, `-delta-v1`).
const INDEX_MARK: &[u8] = b"\"code_format\":\"nxdb-codegraph-";

/// How an entry of the log goes on after its hash of 64 characters ([`FileEntry`] begins with its path).
const LOG_MARK: &[u8] = b" {\"path\":";

/// The first `max` bytes of the file at `p`; empty when there is no file, `None` when it cannot be read.
fn file_start(p: &Path, max: u64) -> Option<Vec<u8>> {
    let mut head = Vec::new();
    match std::fs::File::open(p) {
        Ok(f) => f.take(max).read_to_end(&mut head).ok().map(|_| head),
        Err(e) => (e.kind() == std::io::ErrorKind::NotFound).then_some(head),
    }
}

/// True when the file at `p` may be written over as part of a code index: there is none, it is empty, or it is an index
/// of this kind: a partition whose manifest names the format (also when the file is damaged, since `index` repairs
/// that).
///
/// Security: `--index FILE` names any path; a mistyped one must not cost the person a document or a store partition
/// (CWE-73, CWE-694). Only the manifest is searched, never the text a partition holds. At most 4 MiB are read (CWE-400).
fn may_replace(p: &Path) -> bool {
    file_start(p, 4 << 20).is_some_and(|head| head.is_empty() || is_index(&head))
}

/// [`may_replace`] for the log of the index at `store`: its first line must begin as an entry of the log does. A list of
/// checksums, as `sha256sum` writes it, begins with a hash too, so what follows the hash counts as well.
///
/// A shorter file is the torn first entry of a crash only when the index itself is there: nothing writes a log without one.
fn may_replace_log(store: &Path) -> bool {
    let Some(head) = file_start(&log_path(store), 64 + LOG_MARK.len() as u64) else {
        return false;
    };
    let (hash, rest) = head.split_at(head.len().min(64));
    head.is_empty()
        || hash.iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
            && LOG_MARK.starts_with(rest)
            && (rest == LOG_MARK || file_start(store, 4 << 20).is_some_and(|index| is_index(&index)))
}

/// True when `head` begins as a partition whose manifest names the index format.
fn is_index(head: &[u8]) -> bool {
    // The header: 8 bytes that name the format, version, flags, then the manifest's length at byte 16; JSON from byte 24.
    let Some(Ok(len)) = head.get(16..24).map(<[u8; 8]>::try_from) else {
        return false;
    };
    let end = usize::try_from(u64::from_le_bytes(len)).map_or(head.len(), |n| n.saturating_add(24).min(head.len()));
    head.starts_with(&crate::partition::MAGIC)
        && head[24..end].windows(INDEX_MARK.len()).any(|w| w == INDEX_MARK)
}

/// Removes `p` if it is there.
fn remove_if_there(p: &Path) -> Result<(), String> {
    match std::fs::remove_file(p) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err("io".into()),
    }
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
    /// `bad_root` when the root is not a directory; `bad_store` when `store` is a link or not a regular file;
    /// `not_a_code_index` when a file that is no code index stands at `store`, or at the name of its log, delta or next
    /// base: nothing of it is changed.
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
            log_fold: LOG_FOLD_BYTES,
            v1: false,
            whole: false,
            rng: SystemRandom::new(),
            background: true,
            build: None,
        };
        if let Some(p) = store {
            for f in [p.to_path_buf(), log_path(p), delta_path(p), next_path(p)] {
                // SECURITY: never follow a link planted at the index path (CWE-59).
                if let Ok(m) = std::fs::symlink_metadata(&f) {
                    if !m.file_type().is_file() {
                        return Err("bad_store".into());
                    }
                }
                // SECURITY: `index`, an edit and the removal below would replace or delete these files, so each of them
                // must be free or an index of ours (CWE-73, CWE-694).
                let ours = if f == log_path(p) {
                    may_replace_log(p)
                } else {
                    may_replace(&f)
                };
                if !ours {
                    return Err("not_a_code_index".into());
                }
            }
            // NXDB-58.3d: a new base left by a process that ended before swapping it in is dropped (the delta it
            // was built from is still there and answers; a later fold builds again).
            let _ = remove_if_there(&next_path(p));
            if p.exists() {
                match Self::load(p, &g.root_id) {
                    Ok(Stored::Lazy(mut l)) => {
                        let (entries, good) = read_log(p);
                        // A log entry that does not fit the partition (counts) leaves the whole store unused.
                        if entries.into_iter().try_for_each(|e| l.overlay_put(e)).is_ok() {
                            g.lazy = Some(l);
                            g.log_bytes = good;
                            g.whole = true;
                        }
                    }
                    Ok(Stored::Whole(idx)) => {
                        g.idx = *idx;
                        g.v1 = true;
                        g.whole = true;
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

    /// True while answers come from the stored keyed blocks (NXDB-58.3b; edits keep it, NXDB-58.3c), false once
    /// the index is in memory (after `index`, `bench`, a log fold, an NXDB-58.3 store, or no store).
    pub fn lazy(&self) -> bool {
        self.lazy.is_some()
    }

    /// True when there is an index to answer from: a stored one that opened (also one of an empty folder), or one made by
    /// [`CodeGraph::index`]. False means that an empty answer says nothing about the folder.
    pub fn indexed(&self) -> bool {
        self.whole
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
            Some(INDEX_FORMAT) => {
                let d = Self::load_delta(p, root_id, attrs.get("code_gen"))?;
                return Ok(Stored::Lazy(Box::new(Lazy::open(&r, d.as_ref())?)));
            }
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

    /// NXDB-58.3c: the delta partition next to a v2 base, when it was written over this very base (its `base_gen`
    /// is the base's `code_gen`) for this root. A delta of another base (left by a crash after a new base was
    /// written, before the delta was removed) is ignored: the new base already holds its files. A delta that does
    /// not open (damage) makes the whole store unusable, as a damaged base does (`index` rebuilds it).
    ///
    /// # Security
    /// A link planted at the delta path is refused (CWE-59); the partition is verified before use (NIST SI-7).
    fn load_delta(p: &Path, root_id: &str, gen: Option<&String>) -> Result<Option<PartitionReader>, String> {
        let dp = delta_path(p);
        match std::fs::symlink_metadata(&dp) {
            Err(_) => return Ok(None),
            Ok(m) if !m.file_type().is_file() => return Err("bad_store".into()),
            Ok(_) => {}
        }
        let r = PartitionReader::open(&dp).map_err(|_| "bad_store".to_string())?;
        let a = &r.manifest().attrs;
        let ours = a.get("code_format").map(String::as_str) == Some(DELTA_FORMAT)
            && a.get("root_id").map(String::as_str) == Some(root_id)
            && gen.is_some_and(|g| is_hex(g, 32) && a.get("base_gen") == Some(g));
        Ok(ours.then_some(r))
    }

    /// NXDB-58.3c: sets the log size past which the log is folded away (default [`LOG_FOLD_BYTES`]; at least 1
    /// byte). A runtime setting for tests and tuning; never stored.
    pub fn set_log_fold_bytes(&mut self, bytes: u64) {
        self.log_fold = bytes.max(1);
    }

    /// Decodes a lazily opened index into memory (NXDB-58.3b; `bench`, a log fold). On damage the store is dropped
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

/// NXDB-58.3d: a background build is waited for and swapped in when the graph goes, so no thread outlives it and
/// no half-written file is left behind.
impl Drop for CodeGraph {
    fn drop(&mut self) {
        let _ = self.swap_build();
    }
}

/// The four keyed-block segments of a v2 base holding `idx` (NXDB-58.3b layout); `None` when a path or handle is
/// too long for a keyed-block key (the caller writes v1).
fn base_parts(idx: &Index) -> Result<Option<Segments>, String> {
    let long = |k: &str| k.len() > KB_MAX_KEY;
    if idx.files.keys().any(|k| long(k)) || idx.by_handle.keys().any(|k| long(k)) {
        return Ok(None);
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
    // KB3 (tabled) blocks: a read finds its key in the block's binary table and parses only that value.
    Ok(Some(vec![
        (
            SEG_OUTLINE,
            body_kb::encode_tabled_grouped(&outline, BLOCK_TARGET, &file_of_key)?,
        ),
        (SEG_DEFS, body_kb::encode_tabled(&defs, BLOCK_TARGET)?),
        (SEG_USES, body_kb::encode_tabled(&uses, BLOCK_TARGET)?),
        (SEG_REFS, body_kb::encode_tabled(&refs, BLOCK_TARGET)?),
    ]))
}

/// NXDB-58.3d: the body of a background base build: reads the base generation `base_gen` at `p` and the delta
/// generation `delta_gen` next to it (both verified, both for `root_id`), decodes them into one index, and writes
/// it as a new v2 base (generation `gen`, naming the two it was built from) at the index path plus `.next`. Runs on
/// its own thread with its own readers; touches no other file.
///
/// # Security
/// Both partitions are verified before use and must be exactly the generations named (NIST SI-7, CWE-345); a link
/// at the delta path is refused (CWE-59); the new base is written atomically and owner-only (CWE-377, CWE-732).
fn build_base(p: &Path, root_id: &str, base_gen: &str, delta_gen: &str, gen: &str) -> Result<(), String> {
    let stale = || "stale".to_string();
    let r = PartitionReader::open(p).map_err(|_| stale())?;
    let a = &r.manifest().attrs;
    if a.get("code_format").map(String::as_str) != Some(INDEX_FORMAT)
        || a.get("root_id").map(String::as_str) != Some(root_id)
        || a.get("code_gen").map(String::as_str) != Some(base_gen)
    {
        return Err(stale());
    }
    let dp = delta_path(p);
    // SECURITY: never follow a link planted at the delta path (CWE-59).
    if !std::fs::symlink_metadata(&dp).is_ok_and(|m| m.file_type().is_file()) {
        return Err(stale());
    }
    let d = PartitionReader::open(&dp).map_err(|_| stale())?;
    let b = &d.manifest().attrs;
    if b.get("code_format").map(String::as_str) != Some(DELTA_FORMAT)
        || b.get("root_id").map(String::as_str) != Some(root_id)
        || b.get("base_gen").map(String::as_str) != Some(base_gen)
        || b.get("delta_gen").map(String::as_str) != Some(delta_gen)
    {
        return Err(stale());
    }
    let idx = Lazy::open(&r, Some(&d))?.materialize()?;
    drop((r, d));
    let segs = base_parts(&idx)?.ok_or_else(stale)?;
    let attrs = [
        ("code_format", INDEX_FORMAT.to_string()),
        ("root_id", root_id.to_string()),
        ("code_gen", gen.to_string()),
        ("code_files", idx.files.len().to_string()),
        ("code_symbols", idx.nsymbols.to_string()),
        ("code_refs", idx.nrefs.to_string()),
        ("from_base_gen", base_gen.to_string()),
        ("from_delta_gen", delta_gen.to_string()),
    ];
    write_store(&next_path(p), &attrs, &segs)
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
    /// Writes the whole index as the base partition (atomic replace), then removes the delta and the log, and
    /// answers from the stored blocks again (NXDB-58.3c). NXDB-58.3b layout: four KB3 keyed-block segments,
    /// `outline/kb` (`path:` -> file record and counts, handle -> compact symbol record), `defs/kb` (name -> the
    /// definitions `find` answers, paged), `uses/kb` (name -> the uses `refs` answers, paged) and `refs/kb` (path
    /// -> the file's references, read only to decode the whole index), each with its block-index hash as a segment
    /// attribute; the counts and a fresh random generation (`code_gen`, which a delta names to bind itself to this
    /// base) as partition attributes. An index with a key past [`KB_MAX_KEY`] bytes is written in the NXDB-58.3
    /// layout (one JSON segment) instead.
    ///
    /// # Security
    /// The generation comes from the system CSPRNG (ring `SystemRandom`), so a delta left over from an earlier
    /// base is never taken for one of this base (NIST SI-7 consistency; a stale delta would answer old symbols).
    fn save(&mut self) -> Result<(), String> {
        let Some(p) = self.store.clone() else { return Ok(()) };
        // NXDB-58.3d: a base being built in the background is overtaken by this one.
        self.cancel_build();
        // A lazily opened index (with its delta and overlay) is written whole: decode it first. This also closes
        // its readers before the files they read are replaced.
        self.mem()?;
        let Some(segs) = base_parts(&self.idx)? else {
            return self.save_v1(&p);
        };
        let idx = &self.idx;
        let attrs = [
            ("code_format", INDEX_FORMAT.to_string()),
            ("root_id", self.root_id.clone()),
            ("code_gen", new_gen(&self.rng)?),
            ("code_files", idx.files.len().to_string()),
            ("code_symbols", idx.nsymbols.to_string()),
            ("code_refs", idx.nrefs.to_string()),
        ];
        write_store(&p, &attrs, &segs)?;
        self.v1 = false;
        // The new base holds every file: the delta and the log go (a crash in between leaves a delta of another
        // generation, which is ignored, and log entries the base already holds, which replay to the same index).
        remove_if_there(&delta_path(&p))?;
        remove_if_there(&log_path(&p))?;
        self.log_bytes = 0;
        // NXDB-58.3c: answer from the stored blocks again (the in-memory index is dropped).
        if let Ok(Stored::Lazy(l)) = Self::load(&p, &self.root_id) {
            self.lazy = Some(l);
            self.idx = Index::default();
        }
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
        let attrs = [
            ("code_format", INDEX_FORMAT_V1.to_string()),
            ("root_id", self.root_id.clone()),
        ];
        write_store(p, &attrs, &[("files/json", j)])?;
        self.v1 = true;
        remove_if_there(&delta_path(p))?;
        remove_if_there(&log_path(p))?;
        self.log_bytes = 0;
        Ok(())
    }

    /// NXDB-58.3c: folds the log away, so an open (which parses the whole log) stays cheap after many edits: into
    /// the delta partition (the files changed since the base: the old delta's untouched blocks written back as
    /// they are, plus the log's files), or into a new base ([`CodeGraph::save`]) when there is no lazily opened v2
    /// base with a generation or a key is too long for keyed blocks.
    ///
    /// NXDB-58.3d: once the delta (plus the log) would pass a quarter of the base, the log still goes into the
    /// delta and a new base is built from the base and that delta by a background thread
    /// ([`CodeGraph::set_background_base`], on by default; off: the new base is written here, as in 58.3c). While it
    /// runs the log is kept (up to [`BUILD_LOG_SLACK`] times its fold size, then this waits); the next fold after it
    /// finished swaps it in.
    ///
    /// The delta is written whole (atomic replace) before the log is removed: a crash in between replays log
    /// entries the delta already holds (the same index). On a failure the store is read again as it is on disk.
    fn fold(&mut self) -> Result<(), String> {
        let Some(p) = self.store.clone() else { return Ok(()) };
        if let Some(b) = &self.build {
            if !b.handle.is_finished() && self.log_bytes <= self.log_fold.saturating_mul(BUILD_LOG_SLACK) {
                return Ok(());
            }
            self.swap_build()?;
        }
        let (past_quarter, parts) = match self.lazy.as_deref() {
            Some(l) if l.base_gen.is_some() => {
                let past = (l.delta_bytes + self.log_bytes).saturating_mul(DELTA_SHARE) > l.base_bytes;
                let parts = if past && !self.background {
                    None
                } else {
                    l.fold_delta()?
                        .map(|segs| (segs, l.base_gen.clone().unwrap_or_default(), l.stats.clone()))
                };
                (past, parts)
            }
            _ => (false, None),
        };
        let Some((segs, gen, st)) = parts else {
            return self.save();
        };
        let attrs = [
            ("code_format", DELTA_FORMAT.to_string()),
            ("root_id", self.root_id.clone()),
            ("base_gen", gen),
            ("delta_gen", new_gen(&self.rng)?),
            ("code_files", st.files.to_string()),
            ("code_symbols", st.symbols.to_string()),
            ("code_refs", st.refs.to_string()),
        ];
        // The old delta's readers are closed before its file is replaced (Windows refuses to replace an open file
        // that was not opened for sharing delete).
        self.lazy = None;
        let res = write_store(&delta_path(&p), &attrs, &segs).and_then(|()| remove_if_there(&log_path(&p)));
        // Read the store again: the new delta without the log, or (after a failure) the old delta and the log.
        self.reload(&p)?;
        res?;
        if past_quarter && self.start_build(&p).is_err() {
            // No thread: the new base is written here.
            return self.save();
        }
        Ok(())
    }

    /// Reads the store at `p` again lazily with the log over it. A store that does not open leaves the graph
    /// empty and answers `index_damaged` (`index` rebuilds it).
    fn reload(&mut self, p: &Path) -> Result<(), String> {
        match Self::load(p, &self.root_id) {
            Ok(Stored::Lazy(mut l)) => {
                let (entries, good) = read_log(p);
                for e in entries {
                    l.overlay_put(e)?;
                }
                self.lazy = Some(l);
                self.log_bytes = good;
                Ok(())
            }
            _ => {
                self.lazy = None;
                self.idx = Index::default();
                Err(INDEX_DAMAGED.into())
            }
        }
    }

    /// NXDB-58.3d: starts building a new base from the base and delta now on disk (named by their generations) on
    /// a background thread.
    fn start_build(&mut self, p: &Path) -> Result<(), String> {
        let l = self.lazy.as_deref().ok_or("io")?;
        let (Some(bg), Some(dg)) = (l.base_gen.clone(), l.delta_gen.clone()) else {
            return Err("io".into());
        };
        let gen = new_gen(&self.rng)?;
        let (p2, root, bg2, dg2) = (p.to_path_buf(), self.root_id.clone(), bg.clone(), dg.clone());
        let handle = std::thread::Builder::new()
            .name("nxdb-code-base".into())
            .spawn(move || build_base(&p2, &root, &bg2, &dg2, &gen))
            .map_err(|_| "io".to_string())?;
        self.build = Some(BaseBuild {
            handle,
            from_base_gen: bg,
            from_delta_gen: dg,
        });
        Ok(())
    }

    /// NXDB-58.3d: waits for the background build (if any) and swaps its base in when it was built from the base
    /// and delta still in use: the readers are closed, the new base is renamed over the old one, the delta is
    /// removed, and the store is read again with the log over it (the log's lines are newer than the delta). A
    /// build that failed, or is stale, is dropped (the delta still answers; a later fold builds again).
    ///
    /// # Security
    /// The new base is verified and must name the generations it was built from before it replaces anything
    /// (NIST SI-7, CWE-345). A crash after the rename leaves a delta of the old generation, which is ignored.
    fn swap_build(&mut self) -> Result<(), String> {
        let Some(b) = self.build.take() else { return Ok(()) };
        let Some(p) = self.store.clone() else { return Ok(()) };
        let next = next_path(&p);
        let built = b.handle.join().unwrap_or_else(|_| Err("io".into()));
        let current = self.lazy.as_deref().is_some_and(|l| {
            l.base_gen.as_deref() == Some(b.from_base_gen.as_str())
                && l.delta_gen.as_deref() == Some(b.from_delta_gen.as_str())
        });
        let checked = built.is_ok()
            && current
            && PartitionReader::open(&next).is_ok_and(|r| {
                let a = &r.manifest().attrs;
                a.get("code_format").map(String::as_str) == Some(INDEX_FORMAT)
                    && a.get("root_id") == Some(&self.root_id)
                    && a.get("from_base_gen") == Some(&b.from_base_gen)
                    && a.get("from_delta_gen") == Some(&b.from_delta_gen)
                    && a.get("code_gen").is_some_and(|g| is_hex(g, 32))
            });
        if !checked {
            return remove_if_there(&next);
        }
        // The readers of the old base and delta are closed before the base is replaced (Windows).
        self.lazy = None;
        if std::fs::rename(&next, &p).is_ok() {
            let _ = remove_if_there(&delta_path(&p));
        } else {
            let _ = remove_if_there(&next);
        }
        self.reload(&p)
    }

    /// NXDB-58.3d: waits for a background build and drops its result (a base written now overtakes it).
    fn cancel_build(&mut self) {
        if let Some(b) = self.build.take() {
            let _ = b.handle.join();
            if let Some(p) = &self.store {
                let _ = remove_if_there(&next_path(p));
            }
        }
    }

    /// NXDB-58.3d: whether a new base is built in the background once the delta passes a quarter of the base
    /// (default on; off: the edit that passes it writes the new base itself, as in NXDB-58.3c). A runtime
    /// setting, never stored.
    pub fn set_background_base(&mut self, on: bool) {
        self.background = on;
    }

    /// NXDB-58.3d: true while a new base is being built (or built and not yet swapped in).
    pub fn building(&self) -> bool {
        self.build.is_some()
    }

    /// NXDB-58.3d: waits for a background build and swaps its base in (also done by the next fold, and when the
    /// graph is dropped).
    ///
    /// # Errors
    /// `index_damaged` when the store does not open again afterwards.
    pub fn finish_background(&mut self) -> Result<(), String> {
        self.swap_build()
    }

    /// Appends one file's entry to the log, then folds the log away once it passes its size ([`CodeGraph::fold`]).
    /// The index is derived data: a lost line only means that file is re-indexed on its next read.
    fn log(&mut self, path: &str) -> Result<(), String> {
        let Some(p) = self.store.clone() else { return Ok(()) };
        // Correctness: an index of another folder, a damaged one or a file that is not there never gets the entry of one
        // file: later questions would take it for the index of the whole folder.
        if !self.whole {
            return Ok(());
        }
        if !p.exists() {
            return self.save();
        }
        // The file's entry as the index holds it now: the overlay of a lazily opened index (NXDB-58.3c, put there
        // just before), else the index in memory. Both keep symbols normalized, so the line is the same.
        let body = match &self.lazy {
            Some(l) => serde_json::to_vec(l.overlay.get(path).ok_or("io")?),
            None => serde_json::to_vec(&FileEntry {
                path: path.to_string(),
                file: self.idx.files.get(path).cloned(),
                symbols: self.idx.symbols.get(path).cloned().unwrap_or_default(),
                refs: self.idx.refs.get(path).cloned().unwrap_or_default(),
            }),
        }
        .map_err(|_| "io".to_string())?;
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
        drop(f);
        self.log_bytes += line.len() as u64;
        // A v1 store is decoded whole at every open anyway: its log folds at the old, larger size.
        let cap = if self.v1 { MAX_LOG_BYTES } else { self.log_fold };
        if self.log_bytes > cap {
            self.fold()?;
        }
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

    /// The index entry `src` gives file `rel` now: its symbols, and references to every name defined in the
    /// index before the entry is put in (the same snapshot nexus-embodb takes), under the global reference budget.
    /// NXDB-58.3c: a lazily opened index answers from its stored name keys and counts without decoding the whole
    /// index; only a file using a name longer than `defs/kb` keys hold ([`MAX_NAME_BYTES`]) decodes it first.
    ///
    /// # Errors
    /// `index_damaged` when a block it reads does not verify (nothing has been written then).
    fn entry_now(&mut self, rel: &str, src: &[u8]) -> Result<FileEntry, String> {
        let used = used_idents(rel, src)?;
        if let Some(l) = self.lazy.as_mut() {
            if used.iter().all(|(n, _)| n.len() <= MAX_NAME_BYTES) {
                return l.entry_now(rel, src, &used);
            }
            self.mem()?;
        }
        let others = self.idx.nrefs - self.idx.refs.get(rel).map_or(0, Vec::len);
        let names = &self.idx.by_name;
        entry_for(
            rel,
            src,
            Some((&used, &|n: &str| names.contains_key(n))),
            MAX_REFS.saturating_sub(others),
        )
    }

    /// Puts one file's entry into the index: the overlay of a lazily opened index, else the index in memory.
    fn put_entry(&mut self, e: FileEntry) -> Result<(), String> {
        match self.lazy.as_mut() {
            Some(l) => l.overlay_put(e),
            None => {
                self.idx.put(e);
                Ok(())
            }
        }
    }

    /// Re-indexes one file ([`CodeGraph::entry_now`], then [`CodeGraph::put_entry`]).
    fn index_one(&mut self, rel: &str, src: &[u8]) -> Result<(), String> {
        let e = self.entry_now(rel, src)?;
        self.put_entry(e)
    }

    /// The symbols of `path` as the index holds them now, `None` when it is not indexed.
    fn file_symbols(&self, path: &str) -> Result<Option<Vec<Symbol>>, String> {
        match &self.lazy {
            Some(l) => l.symbols(path),
            None => Ok(self.idx.symbols.get(path).cloned()),
        }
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
        self.whole = true;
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
        // NXDB-58.3c: a lazily opened index stays lazy: the edit reads the symbol and the stored names it needs.
        let handle = norm_sep(handle);
        let first = self.symbol(&handle)?.ok_or("unknown_symbol")?;
        let (src, changed) = self.fresh(&first.path)?;
        let s = if changed {
            self.symbol(&handle)?.ok_or("unknown_symbol")?
        } else {
            first
        };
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
        // The file's new index entry before anything is written: a damaged index stops the edit here.
        let entry = self.entry_now(&s.path, &out)?;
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
        self.put_entry(entry)?;
        self.log(&s.path)?;
        let symbol = self
            .file_symbols(&s.path)?
            .and_then(|v| v.into_iter().find(|x| x.start_byte == s.start_byte));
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
        // The file's index entry after the undo, before anything is written (a damaged index stops it here).
        let entry = self.entry_now(&rec.path, &before)?;
        self.atomic_write(&rec.path, &before)?;
        if let Err(e) = body.code_undo(id) {
            // SECURITY: no change without its journal record: put the edited bytes back (fail closed).
            let _ = self.atomic_write(&rec.path, &now);
            return Err(e);
        }
        self.put_entry(entry)?;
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

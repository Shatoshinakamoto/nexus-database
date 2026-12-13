// =============================================================================
// File: crates/nxdb/src/body_code.rs
// Purpose: NXDB-58.3 (EMB-3 carried into NXDB, plan section 2.16): the code graph of an embodied agent.
//          Programming without driving an editor and without re-reading whole files: a project root is indexed
//          into files, symbols (functions, types, classes, methods, modules) and references; an agent outlines a
//          file, finds a symbol, reads just that symbol, finds where its name is used, and replaces just that
//          symbol with a SHA-256 precondition, an atomic write and an undo journal. Same scanners, handles, error
//          codes and answers as nexus-embodb `codegraph.rs`.
//          What NXDB changes:
//          - The index lives in memory (maps) and is kept on disk as one chunk-verified partition plus a small
//            log of per-file re-indexes (folded into the partition when it grows), instead of a SQLite table
//            written row by row.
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
//   - Integrity (NIST SI-7): the index partition is chunk-verified on load; each log line carries its SHA-256
//     (a bad or torn line ends the log; the files it names are re-indexed on their next read). Undo bytes are
//     checked against the journaled hash before they are written back.
//   - Privacy (CWE-200, CWE-359): the journal names the root by a salted hash, never its absolute path (which
//     can hold a user name).
//   - Bounds (CWE-400, CWE-770): file <= 2 MiB, files <= 50,000, depth <= 32, replacement <= 1 MiB, undo bytes
//     <= 64 MiB per body (oldest dropped; their undo then answers `undo_expired`), refs <= 200,000, index log
//     <= 64 MiB.
// Dependencies: serde / serde_json (pinned), sha2 via body_atlas::sha256_hex, ring (CSPRNG temp names, already a
//          dependency of the body), crate::partition, crate::codescan (copy of nexus-codescan).
// =============================================================================

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{BufRead, Write};
use std::path::{Component, Path, PathBuf};

use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};

use crate::body::Body;
use crate::body_atlas::{printable, sha256_hex};
use crate::codescan::{clean, scan, Lang, Symbol};
use crate::partition::{PartitionReader, PartitionWriter, SegmentKind};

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
/// `code_format` attribute of an index partition.
pub const INDEX_FORMAT: &str = "nxdb-codegraph-v1";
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
        let mut syms: Vec<Symbol> = Vec::with_capacity(e.symbols.len());
        let mut seen: HashMap<String, usize> = HashMap::new();
        for s in e.symbols {
            if let Some(&i) = seen.get(&s.handle) {
                syms[i] = s;
            } else {
                seen.insert(s.handle.clone(), syms.len());
                syms.push(s);
            }
        }
        syms.sort_by_key(|s| s.start_byte);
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
    idx: Index,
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
    /// memory (`None`). A stored index is loaded (every chunk checked); an index that does not load is ignored and
    /// rebuilt by the next [`CodeGraph::index`].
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
                if let Ok(idx) = Self::load(p, &g.root_id) {
                    g.idx = idx;
                    g.log_bytes = g.replay_log(p);
                }
            }
        }
        Ok(g)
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
    fn load(p: &Path, root_id: &str) -> Result<Index, String> {
        let mut r = PartitionReader::open(p).map_err(|_| "bad_store".to_string())?;
        let attrs = &r.manifest().attrs;
        if attrs.get("code_format").map(String::as_str) != Some(INDEX_FORMAT)
            || attrs.get("root_id").map(String::as_str) != Some(root_id)
        {
            return Err("bad_store".into());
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
        Ok(idx)
    }

    /// Applies the log after the partition; returns the bytes of good lines. A bad or torn line ends it.
    fn replay_log(&mut self, p: &Path) -> u64 {
        let Ok(f) = std::fs::File::open(log_path(p)) else {
            return 0;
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
                    self.idx.put(e);
                    good += n as u64;
                }
            }
        }
        good
    }

    /// Writes the whole index as one partition (atomic replace) and empties the log.
    fn save(&mut self) -> Result<(), String> {
        let Some(p) = self.store.clone() else { return Ok(()) };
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
        let mut w = PartitionWriter::create_replacing(&p, CHUNK, reserve).map_err(err)?;
        w.set_attr("code_format", INDEX_FORMAT);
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
        restrict(&p)?;
        let lp = log_path(&p);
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
        match self.idx.symbols.get(&rel) {
            Some(v) if !v.is_empty() => Ok(v.clone()),
            _ => {
                self.read_file(&rel)?;
                Ok(Vec::new())
            }
        }
    }

    /// Symbols named `name` (exact), at most `limit` (capped at 500), by path then position.
    pub fn find(&self, name: &str, limit: usize) -> Result<Vec<Symbol>, String> {
        if name.is_empty() || name.len() > 256 {
            return Err("bad_name".into());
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

    /// Re-indexes `rel` if its bytes changed on disk; returns the current bytes.
    fn fresh(&mut self, rel: &str) -> Result<Vec<u8>, String> {
        let src = self.read_file(rel)?;
        if self.idx.files.get(rel).map(|f| f.sha256.as_str()) != Some(sha256_hex(&src).as_str()) {
            self.index_one(rel, &src)?;
            self.log(rel)?;
        }
        Ok(src)
    }

    /// Reads one symbol's current text; the file is re-indexed first if it changed, so the text is never stale.
    ///
    /// # Errors
    /// `unknown_symbol`, `bad_path`, `unknown_file`, `file_too_big`, `io`.
    pub fn read(&mut self, handle: &str) -> Result<SymbolText, String> {
        let handle = norm_sep(handle);
        let path = self.idx.get(&handle).ok_or("unknown_symbol")?.path.clone();
        let src = self.fresh(&path)?;
        let s = self.idx.get(&handle).ok_or("unknown_symbol")?.clone();
        let text = String::from_utf8_lossy(src.get(s.start_byte..s.end_byte).ok_or("unknown_symbol")?).into_owned();
        Ok(SymbolText { symbol: s, text })
    }

    /// Lines where `name` is used (definitions excluded), at most `limit` (capped at 2,000), by path then line.
    pub fn refs(&self, name: &str, limit: usize) -> Vec<(String, usize)> {
        self.idx
            .uses
            .get(name)
            .into_iter()
            .flatten()
            .take(limit.min(2000))
            .cloned()
            .collect()
    }

    /// Uses of `name` with the innermost symbol each one sits in and the line's text, at most `limit`.
    ///
    /// # Errors
    /// `bad_name`, plus the errors of reading a file.
    pub fn callers(&self, name: &str, limit: usize) -> Result<Vec<Caller>, String> {
        if name.is_empty() || name.len() > 256 {
            return Err("bad_name".into());
        }
        let mut out = Vec::new();
        let mut cache: Option<(String, Vec<u8>, Vec<Symbol>)> = None;
        for (path, line) in self.refs(name, limit) {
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
        let handle = norm_sep(handle);
        let path = self.idx.get(&handle).ok_or("unknown_symbol")?.path.clone();
        let src = self.fresh(&path)?;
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
    pub fn bench(&self) -> BenchReport {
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
        BenchReport {
            files: self.idx.files.len(),
            symbols: self.idx.nsymbols,
            whole_file_bytes: whole,
            symbol_bytes: sym,
            median_ratio: median,
            total_ratio: if sym == 0 { 0.0 } else { whole as f64 / sym as f64 },
            mean_outline_bytes: outline_total as f64 / nf,
            mean_file_bytes: self.idx.files.values().map(|f| f.size as f64).sum::<f64>() / nf,
        }
    }
}

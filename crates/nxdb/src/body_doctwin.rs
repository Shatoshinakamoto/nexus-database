// =============================================================================
// File: crates/nxdb/src/body_doctwin.rs
// Purpose: NXDB-58.25 (EMB-25 of nexus-embodb carried into NXDB, plan section 2.16): the document twin.
//          Spreadsheets (CSV / TSV cells and rows), JSON top-level keys, INI / CFG settings and Markdown sections and
//          `---` slides are indexed into small structural handles (`path:R2C3`, `path:key`, `path:[sec]key`,
//          `path:sec:Title`, `path:slide:2`): an agent outlines a file, reads one cell / key / section, and replaces
//          it under a SHA-256 precondition with an atomic write and an exact undo, instead of brittle GUI automation
//          or whole-file rewrites.
//          Same scanners (byte for byte), handles, checks, limits, error codes and answers as nexus-embodb
//          `doctwin.rs`. What NXDB changes: the index and the undo journal are records of the body's hash-chained
//          journal (verified with the body, readable as of a past moment) instead of a separate SQLite file. One
//          document is ONE record (`doctwin_doc`: hash, size, kind and its unit list as kept bytes), so a 10,000-cell
//          sheet does not become 10,000 records (the unit list lives in the record up to 12 KiB, else as kept bytes); edit "before" bytes are kept bytes too (`body_saga::keep`: inline
//          when small, else a content-addressed, SHA-256-checked file in `<body>/saga-files/`). The body folder is
//          never a document, even when it lies under the root.
// Inputs:  relative paths, handles, expected hashes and replacement text from an agent (UNTRUSTED); files under the
//          root (UNTRUSTED content, parsed by bounded scanners only).
// Outputs: units, unit text, edit results; files under the root (replace / undo).
// Store layout (records kinds):
//   - `doctwin_doc`  key `<path>` -> [`DocRec`] (sha256, size, kind, unit count, kept unit list JSON)
//   - `doctwin_edit` key `{id:020}` -> [`EditRec`] (path, kept before bytes, before / after sha, handle, time, undone)
//   - `doctwin_meta` key `edit_ids` -> last edit id (embodb's AUTOINCREMENT)
// Security controls:
//   - Root confinement (CWE-22, CWE-59): relative paths only (no `..`, absolute, prefix or empty component), the
//     target must be a regular file (links refused) whose canonical path is under the canonical root and outside
//     the body folder.
//   - Optimistic concurrency (CWE-367): `replace` checks `expected_sha256` against the live bytes and re-reads the
//     file right before the atomic write; `undo` restores only when the file still holds what the edit wrote.
//   - Atomic writes (CWE-377): temp file in the same folder with a CSPRNG name, `create_new`, synced, renamed; the
//     file keeps its permissions.
//   - Caps (CWE-400, CWE-770): documents <= 4 MiB, replacement text <= 1 MiB without NUL, index walk <= 20,000
//     files and depth 24, build folders skipped.
//   - Fail closed (CWE-703): damaged records or kept bytes are errors (`store`, `damaged_saga_file`).
// Dependencies: serde, serde_json, ring (CSPRNG temp names), all pinned already; crate::body, crate::body_records,
//          crate::body_saga (kept bytes), crate::body_atlas (`sha256_hex`), crate::body_receipts (`now_ms`).
// =============================================================================

use std::collections::HashMap;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};

use crate::body::Body;
use crate::body_atlas::sha256_hex;
use crate::body_receipts::now_ms;
use crate::body_records::{get_as, to_value, RecSet};
use crate::body_saga::{keep, kept_bytes, Kept};

/// Maximum indexed document size (4 MiB).
pub const MAX_DOC_BYTES: usize = 4 << 20;
/// Maximum replacement text size (1 MiB).
pub const MAX_REPLACEMENT_BYTES: usize = 1 << 20;
const MAX_FILES: usize = 20_000;
const MAX_DEPTH: usize = 24;
const SKIP_DIRS: &[&str] = &[".git", "target", "node_modules", "dist", "build"];

/// Document records (listed in `body_saga::SAGA_FILE_KINDS`: the unit lists are kept bytes).
pub const KIND_DOC: &str = "doctwin_doc";
/// Edit records (listed in `body_saga::SAGA_FILE_KINDS`: the before bytes are kept bytes).
pub const KIND_EDIT: &str = "doctwin_edit";
/// Counters.
pub const KIND_META: &str = "doctwin_meta";

/// Supported structured document kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocKind {
    Csv,
    Tsv,
    Json,
    Ini,
    Markdown,
}

impl DocKind {
    /// The kind of a path by its extension (`csv`, `tsv`, `json`, `ini` / `cfg`, `md` / `markdown`).
    pub fn from_path(p: &str) -> Option<Self> {
        let ext = p.rsplit_once('.')?.1.to_ascii_lowercase();
        Some(match ext.as_str() {
            "csv" => Self::Csv,
            "tsv" => Self::Tsv,
            "json" => Self::Json,
            "ini" | "cfg" => Self::Ini,
            "md" | "markdown" => Self::Markdown,
            _ => return None,
        })
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Csv => "csv",
            Self::Tsv => "tsv",
            Self::Json => "json",
            Self::Ini => "ini",
            Self::Markdown => "markdown",
        }
    }
}

/// One structural unit inside a document (cell, row, JSON property, INI setting, heading section, slide).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocUnit {
    pub handle: String,
    pub path: String,
    pub name: String,
    pub kind: String,
    pub start_line: usize,
    pub end_line: usize,
    pub start_byte: usize,
    pub end_byte: usize,
    pub sha256: String,
}

/// Unit text together with its unit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DocUnitText {
    pub unit: DocUnit,
    pub text: String,
}

/// Document count, unit count, indexed bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct DocStats {
    pub docs: i64,
    pub units: i64,
    pub total_doc_bytes: i64,
}

/// Outcome of [`DocTwin::replace`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DocEditResult {
    pub edit_id: i64,
    pub path: String,
    pub unit: Option<DocUnit>,
}

/// A stored document.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DocRec {
    pub sha256: String,
    pub size: i64,
    pub kind: String,
    pub units: i64,
    /// The units in embodb's table order (a replaced duplicate handle moves to the end), inline when their JSON is
    /// at most 12 KiB (no file read on a lookup) ...
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline: Option<Vec<DocUnit>>,
    /// ... else as kept bytes (JSON array).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub list: Option<Kept>,
}

/// The hash of a stored document, read without decoding its units.
#[derive(Deserialize)]
struct ShaOnly {
    sha256: String,
}

/// Unit lists up to this many JSON bytes live inside the document record (records hold at most 16 KiB).
const INLINE_UNITS: usize = 12 * 1024;

/// A stored edit.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditRec {
    pub path: String,
    pub before: Kept,
    pub before_sha: String,
    pub after_sha: String,
    pub handle: String,
    pub at_ms: i64,
    pub undone: bool,
}

fn norm_sep(p: &str) -> String {
    p.replace('\\', "/")
}

/// embodb's doc twin path check (512 bytes; `:` allowed, unlike the code graph's).
fn safe_rel(rel: &str) -> Result<PathBuf, String> {
    if rel.is_empty() || rel.len() > 512 || rel.contains('\0') {
        return Err("bad_path".into());
    }
    let norm = norm_sep(rel);
    let mut pb = PathBuf::new();
    for c in Path::new(&norm).components() {
        match c {
            Component::Normal(s) => pb.push(s),
            _ => return Err("bad_path".into()),
        }
    }
    if pb.as_os_str().is_empty() {
        return Err("bad_path".into());
    }
    Ok(pb)
}

// ----- scanners: copied from nexus-embodb `doctwin.rs` unchanged, so handles and spans are byte-equal -----------

fn line_starts(src: &[u8]) -> Vec<usize> {
    let mut v = vec![0];
    for (i, &b) in src.iter().enumerate() {
        if b == b'\n' && i + 1 < src.len() {
            v.push(i + 1);
        }
    }
    v
}

fn line_of(starts: &[usize], byte: usize) -> usize {
    match starts.binary_search(&byte) {
        Ok(i) => i + 1,
        Err(i) => i,
    }
}

/// Finds exact byte spans of each delimited CSV/TSV cell & row while respecting CSV double quotes.
fn scan_delimited(path: &str, src: &[u8], delim: u8) -> Vec<DocUnit> {
    let starts = line_starts(src);
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut row = 1usize;
    while i < src.len() {
        let row_start = i;
        let mut col = 1usize;
        let mut cell_start = i;
        let mut in_quotes = false;
        while i < src.len() {
            let b = src[i];
            if delim == b',' && b == b'"' {
                if in_quotes && i + 1 < src.len() && src[i + 1] == b'"' {
                    i += 2;
                    continue;
                }
                in_quotes = !in_quotes;
                i += 1;
                continue;
            }
            if !in_quotes && b == delim {
                let name = format!("R{row}C{col}");
                let sl = line_of(&starts, cell_start);
                let el = line_of(&starts, i.saturating_sub(1).max(cell_start));
                out.push(DocUnit {
                    handle: format!("{path}:{name}"),
                    path: path.into(),
                    name,
                    kind: "cell".into(),
                    start_line: sl,
                    end_line: el,
                    start_byte: cell_start,
                    end_byte: i,
                    sha256: sha256_hex(&src[cell_start..i]),
                });
                col += 1;
                i += 1;
                cell_start = i;
                continue;
            }
            if !in_quotes && (b == b'\n' || b == b'\r') {
                break;
            }
            i += 1;
        }
        let cell_end = i;
        let cname = format!("R{row}C{col}");
        out.push(DocUnit {
            handle: format!("{path}:{cname}"),
            path: path.into(),
            name: cname,
            kind: "cell".into(),
            start_line: line_of(&starts, cell_start),
            end_line: line_of(&starts, cell_end.saturating_sub(1).max(cell_start)),
            start_byte: cell_start,
            end_byte: cell_end,
            sha256: sha256_hex(&src[cell_start..cell_end]),
        });
        let rname = format!("row:{row}");
        out.push(DocUnit {
            handle: format!("{path}:{rname}"),
            path: path.into(),
            name: rname,
            kind: "row".into(),
            start_line: line_of(&starts, row_start),
            end_line: line_of(&starts, cell_end.saturating_sub(1).max(row_start)),
            start_byte: row_start,
            end_byte: cell_end,
            sha256: sha256_hex(&src[row_start..cell_end]),
        });
        if i < src.len() && src[i] == b'\r' {
            i += 1;
        }
        if i < src.len() && src[i] == b'\n' {
            i += 1;
        }
        row += 1;
    }
    out
}

/// Scans top-level INI/CFG keys preserving `[section]key` handles.
fn scan_ini(path: &str, src: &[u8]) -> Vec<DocUnit> {
    let starts = line_starts(src);
    let mut out = Vec::new();
    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut section = String::new();
    let mut pos = 0usize;
    for chunk in src.split_inclusive(|&b| b == b'\n') {
        let len = chunk.len();
        let line_bytes = if chunk.ends_with(b"\n") {
            let trimmed = chunk.strip_suffix(b"\n").unwrap_or(chunk);
            trimmed.strip_suffix(b"\r").unwrap_or(trimmed)
        } else {
            chunk
        };
        let s = String::from_utf8_lossy(line_bytes);
        let t = s.trim();
        if t.starts_with('[') && t.ends_with(']') && t.len() >= 2 {
            section = t[1..t.len() - 1].trim().into();
        } else if !t.is_empty() && !t.starts_with('#') && !t.starts_with(';') {
            if let Some((k, _)) = t.split_once('=') {
                let key = k.trim();
                if !key.is_empty() {
                    let base = if section.is_empty() {
                        key.to_string()
                    } else {
                        format!("[{section}]{key}")
                    };
                    let n = seen.entry(base.clone()).or_insert(0);
                    *n += 1;
                    let name = if *n == 1 { base } else { format!("{base}#{n}") };
                    let end = pos + line_bytes.len();
                    let lno = line_of(&starts, pos);
                    out.push(DocUnit {
                        handle: format!("{path}:{name}"),
                        path: path.into(),
                        name,
                        kind: "setting".into(),
                        start_line: lno,
                        end_line: lno,
                        start_byte: pos,
                        end_byte: end,
                        sha256: sha256_hex(&src[pos..end]),
                    });
                }
            }
        }
        pos += len;
    }
    out
}

/// Scans top-level JSON object properties with exact byte spans of `"key": value` entries.
fn scan_json(path: &str, src: &[u8]) -> Vec<DocUnit> {
    let starts = line_starts(src);
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < src.len() && src[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= src.len() || src[i] != b'{' {
        return out;
    }
    i += 1;
    loop {
        while i < src.len() && (src[i].is_ascii_whitespace() || src[i] == b',') {
            i += 1;
        }
        if i >= src.len() || src[i] == b'}' {
            break;
        }
        if src[i] != b'"' {
            break;
        }
        let prop_start = i;
        i += 1;
        let key_start = i;
        while i < src.len() {
            if src[i] == b'\\' {
                i += 2;
            } else if src[i] == b'"' {
                break;
            } else {
                i += 1;
            }
        }
        let key_end = i;
        if i >= src.len() {
            break;
        }
        let key = String::from_utf8_lossy(&src[key_start..key_end]).into_owned();
        i += 1;
        while i < src.len() && src[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= src.len() || src[i] != b':' {
            break;
        }
        i += 1;
        while i < src.len() && src[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= src.len() {
            break;
        }
        // Parse value span cleanly.
        let mut depth = 0usize;
        let mut in_str = false;
        while i < src.len() {
            let b = src[i];
            if in_str {
                if b == b'\\' {
                    i += 2;
                    continue;
                }
                if b == b'"' {
                    in_str = false;
                }
                i += 1;
                continue;
            }
            match b {
                b'"' => {
                    in_str = true;
                    i += 1;
                }
                b'{' | b'[' => {
                    depth += 1;
                    i += 1;
                }
                b'}' | b']' => {
                    if depth == 0 {
                        break;
                    }
                    depth -= 1;
                    i += 1;
                    if depth == 0 {
                        break;
                    }
                }
                b',' if depth == 0 => break,
                _ => i += 1,
            }
        }
        let mut prop_end = i;
        while prop_end > prop_start && src[prop_end - 1].is_ascii_whitespace() {
            prop_end -= 1;
        }
        out.push(DocUnit {
            handle: format!("{path}:{key}"),
            path: path.into(),
            name: key,
            kind: "json_key".into(),
            start_line: line_of(&starts, prop_start),
            end_line: line_of(&starts, prop_end.saturating_sub(1).max(prop_start)),
            start_byte: prop_start,
            end_byte: prop_end,
            sha256: sha256_hex(&src[prop_start..prop_end]),
        });
    }
    out
}

/// Scans Markdown sections (`#` headings) and slide frames split by `---`.
fn scan_markdown(path: &str, src: &[u8]) -> Vec<DocUnit> {
    let starts = line_starts(src);
    let mut out = Vec::new();
    let mut lines = Vec::new();
    let mut pos = 0usize;
    for chunk in src.split_inclusive(|&b| b == b'\n') {
        lines.push((pos, pos + chunk.len(), chunk));
        pos += chunk.len();
    }
    // Collect slide boundaries (`---`).
    let mut slide_starts = vec![0usize];
    let mut slide_ends = Vec::new();
    let mut in_fence = false;
    for &(ls, le, raw) in &lines {
        let s = String::from_utf8_lossy(raw);
        let t = s.trim();
        if t.starts_with("```") {
            in_fence = !in_fence;
        } else if !in_fence && t == "---" && ls > 0 {
            slide_ends.push(ls);
            slide_starts.push(le);
        }
    }
    slide_ends.push(src.len());
    if slide_starts.len() > 1 {
        for (idx, (&sb, &eb)) in slide_starts.iter().zip(slide_ends.iter()).enumerate() {
            if eb > sb {
                let name = format!("slide:{}", idx + 1);
                out.push(DocUnit {
                    handle: format!("{path}:{name}"),
                    path: path.into(),
                    name,
                    kind: "slide".into(),
                    start_line: line_of(&starts, sb),
                    end_line: line_of(&starts, eb.saturating_sub(1).max(sb)),
                    start_byte: sb,
                    end_byte: eb,
                    sha256: sha256_hex(&src[sb..eb]),
                });
            }
        }
    }
    // Collect Markdown heading sections.
    let mut heads: Vec<(usize, String, usize)> = Vec::new();
    in_fence = false;
    for &(ls, _, raw) in &lines {
        let s = String::from_utf8_lossy(raw);
        let t = s.trim();
        if t.starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if !in_fence && t.starts_with('#') {
            let lvl = t.bytes().take_while(|&b| b == b'#').count();
            if lvl <= 6 && t.as_bytes().get(lvl) == Some(&b' ') {
                heads.push((ls, t[lvl + 1..].trim().to_string(), lvl));
            }
        }
    }
    let mut seen: HashMap<String, usize> = HashMap::new();
    for i in 0..heads.len() {
        let (sb, ref title, lvl) = heads[i];
        let eb = heads[i + 1..].iter().find(|h| h.2 <= lvl).map_or(src.len(), |h| h.0);
        let base = format!("sec:{title}");
        let n = seen.entry(base.clone()).or_insert(0);
        *n += 1;
        let name = if *n == 1 { base } else { format!("{base}#{n}") };
        out.push(DocUnit {
            handle: format!("{path}:{name}"),
            path: path.into(),
            name,
            kind: "section".into(),
            start_line: line_of(&starts, sb),
            end_line: line_of(&starts, eb.saturating_sub(1).max(sb)),
            start_byte: sb,
            end_byte: eb,
            sha256: sha256_hex(&src[sb..eb]),
        });
    }
    out
}

/// Units of one document (pure; bounded by the document size).
pub fn scan_document(path: &str, src: &[u8], kind: DocKind) -> Vec<DocUnit> {
    match kind {
        DocKind::Csv => scan_delimited(path, src, b','),
        DocKind::Tsv => scan_delimited(path, src, b'\t'),
        DocKind::Json => scan_json(path, src),
        DocKind::Ini => scan_ini(path, src),
        DocKind::Markdown => scan_markdown(path, src),
    }
}

/// embodb's table order of a document's units: insertion order, and a repeated handle (`INSERT OR REPLACE` on the
/// primary key) drops the earlier row and goes to the end.
fn table_order(units: Vec<DocUnit>) -> Vec<DocUnit> {
    let mut pos: HashMap<String, usize> = HashMap::new();
    let mut out: Vec<Option<DocUnit>> = Vec::with_capacity(units.len());
    for u in units {
        if let Some(&i) = pos.get(&u.handle) {
            out[i] = None;
        }
        pos.insert(u.handle.clone(), out.len());
        out.push(Some(u));
    }
    out.into_iter().flatten().collect()
}

/// Root-confined structural index and atomic editor for spreadsheets, JSON, INI and Markdown, over a body.
#[derive(Debug, Clone)]
pub struct DocTwin {
    root: PathBuf,
    body_dir: PathBuf,
}

impl DocTwin {
    /// A document twin of the files under `root` for `body`.
    ///
    /// # Errors
    /// `bad_path` (root missing or not a folder), `io`.
    pub fn open(body: &Body, root: impl AsRef<Path>) -> Result<Self, String> {
        let root = std::fs::canonicalize(root.as_ref()).map_err(|_| "bad_path".to_string())?;
        if !root.is_dir() {
            return Err("bad_path".into());
        }
        let body_dir = std::fs::canonicalize(body.dir()).map_err(|_| "io".to_string())?;
        Ok(Self { root, body_dir })
    }

    /// The canonical path of an existing regular file under the root.
    ///
    /// # Security
    /// CWE-22 / CWE-59: relative only, links refused, canonical path under the root; the body folder is refused.
    fn resolve(&self, rel: &str) -> Result<PathBuf, String> {
        let p = self.root.join(safe_rel(rel)?);
        let m = std::fs::symlink_metadata(&p).map_err(|_| "unknown_file".to_string())?;
        if !m.file_type().is_file() {
            return Err("unknown_file".into());
        }
        let canon = std::fs::canonicalize(&p).map_err(|_| "unknown_file".to_string())?;
        if !canon.starts_with(&self.root) || canon.starts_with(&self.body_dir) {
            return Err("bad_path".into());
        }
        Ok(canon)
    }

    fn read_file(&self, rel: &str) -> Result<Vec<u8>, String> {
        let p = self.resolve(rel)?;
        let m = std::fs::metadata(&p).map_err(|_| "io".to_string())?;
        if m.len() > MAX_DOC_BYTES as u64 {
            return Err("file_too_big".into());
        }
        std::fs::read(&p).map_err(|_| "io".into())
    }

    fn atomic_write(&self, rel: &str, bytes: &[u8]) -> Result<(), String> {
        let target = self.resolve(rel)?;
        let dir = target.parent().ok_or("bad_path")?;
        let perms = std::fs::metadata(&target).map_err(|_| "io".to_string())?.permissions();
        let mut rnd = [0u8; 12];
        // SECURITY: unpredictable temp name from the system CSPRNG (CWE-377).
        SystemRandom::new().fill(&mut rnd).map_err(|_| "entropy".to_string())?;
        let name: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
        let tmp = dir.join(format!(".nxdb-doc-{name}.tmp"));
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

    /// Walks the root (links, hidden and build folders skipped; <= 20,000 files, depth 24) and indexes every
    /// supported document. Returns the stats.
    ///
    /// # Errors
    /// Journal and saga file errors (an unreadable file is skipped, as embodb).
    pub fn index(&self, body: &mut Body) -> Result<DocStats, String> {
        let mut paths = Vec::new();
        let mut stack = vec![(self.root.clone(), String::new(), 0usize)];
        while let Some((dir, rel, depth)) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&dir) else {
                continue;
            };
            let mut ents: Vec<_> = rd.filter_map(Result::ok).collect();
            ents.sort_by_key(std::fs::DirEntry::file_name);
            for e in ents {
                let Ok(name) = e.file_name().into_string() else {
                    continue;
                };
                let Ok(meta) = std::fs::symlink_metadata(e.path()) else {
                    continue;
                };
                // SECURITY: the body folder is never indexed (its journal is not a document of the agent's).
                if e.path().starts_with(&self.body_dir) {
                    continue;
                }
                let ft = meta.file_type();
                let r = if rel.is_empty() {
                    name.clone()
                } else {
                    format!("{rel}/{name}")
                };
                if ft.is_dir() {
                    if !name.starts_with('.') && !SKIP_DIRS.contains(&name.as_str()) && depth < MAX_DEPTH {
                        stack.push((e.path(), r, depth + 1));
                    }
                } else if ft.is_file() && DocKind::from_path(&name).is_some() && paths.len() < MAX_FILES {
                    paths.push(r);
                }
            }
        }
        paths.sort();
        for p in &paths {
            if let Ok(bytes) = self.read_file(p) {
                self.index_one(body, p, &bytes)?;
            }
        }
        self.stats(body)
    }

    /// Re-indexes one document from `src` (one journal record).
    fn index_one(&self, body: &mut Body, rel: &str, src: &[u8]) -> Result<(), String> {
        let kind = DocKind::from_path(rel).ok_or("unknown_file")?;
        let units = table_order(scan_document(rel, src, kind));
        let json = serde_json::to_vec(&units).map_err(|_| "store".to_string())?;
        let rec = DocRec {
            sha256: sha256_hex(src),
            size: src.len() as i64,
            kind: kind.as_str().to_string(),
            units: units.len() as i64,
            list: if json.len() > INLINE_UNITS {
                Some(keep(body, &json)?)
            } else {
                None
            },
            inline: if json.len() > INLINE_UNITS { None } else { Some(units) },
        };
        body.stores_write(vec![RecSet::put(KIND_DOC, rel, to_value(&rec)?)])
    }

    /// The document's current bytes; re-indexes it when they changed since it was indexed.
    fn fresh(&self, body: &mut Body, rel: &str) -> Result<Vec<u8>, String> {
        let src = self.read_file(rel)?;
        let known = match body.stores()?.get_text(KIND_DOC, rel) {
            Some(t) => Some(serde_json::from_str::<ShaOnly>(t).map_err(|_| "store")?.sha256),
            None => None,
        };
        if known.as_deref() != Some(&sha256_hex(&src)) {
            self.index_one(body, rel, &src)?;
        }
        Ok(src)
    }

    fn units_of(body: &Body, rel: &str) -> Result<Option<Vec<DocUnit>>, String> {
        let Some(t) = body.stores()?.get_text(KIND_DOC, rel) else {
            return Ok(None);
        };
        let d: DocRec = serde_json::from_str(t).map_err(|_| "store")?;
        match (d.inline, &d.list) {
            (Some(v), None) => Ok(Some(v)),
            (None, Some(k)) => {
                let v: Vec<DocUnit> = serde_json::from_slice(&kept_bytes(body, k)?).map_err(|_| "store".to_string())?;
                Ok(Some(v))
            }
            _ => Err("store".into()),
        }
    }

    /// The indexed unit of `handle` (`path:name`; the path is every prefix before a `:` that names a document).
    fn get_unit(body: &Body, handle: &str) -> Result<Option<DocUnit>, String> {
        let handle = norm_sep(handle);
        for (i, _) in handle.match_indices(':') {
            let path = &handle[..i];
            if path.is_empty() || body.stores()?.get_text(KIND_DOC, path).is_none() {
                continue;
            }
            if let Some(u) = Self::units_of(body, path)?
                .unwrap_or_default()
                .into_iter()
                .find(|u| u.handle == handle)
            {
                return Ok(Some(u));
            }
        }
        Ok(None)
    }

    /// Every structural unit of `rel`, by start then end byte, without the document's bytes.
    ///
    /// # Errors
    /// `bad_path`, `unknown_file`, `file_too_big`, `io`, journal errors.
    pub fn outline(&self, body: &mut Body, rel: &str) -> Result<Vec<DocUnit>, String> {
        let rel = norm_sep(safe_rel(rel)?.to_string_lossy().as_ref());
        self.fresh(body, &rel)?;
        let mut v = Self::units_of(body, &rel)?.unwrap_or_default();
        // Stable sort: equal spans keep table order (SQLite's ORDER BY start_byte, end_byte over the path index).
        v.sort_by_key(|u| (u.start_byte, u.end_byte));
        Ok(v)
    }

    /// The current text of one unit, after a freshness check.
    ///
    /// # Errors
    /// `unknown_handle`, file and journal errors.
    pub fn read_handle(&self, body: &mut Body, handle: &str) -> Result<DocUnitText, String> {
        let u0 = Self::get_unit(body, handle)?.ok_or("unknown_handle")?;
        let src = self.fresh(body, &u0.path)?;
        let u = Self::get_unit(body, handle)?.ok_or("unknown_handle")?;
        let text = String::from_utf8_lossy(&src[u.start_byte..u.end_byte]).into_owned();
        Ok(DocUnitText { unit: u, text })
    }

    /// Replaces one unit's bytes on disk (atomic) when they still hash to `expected_sha256`; journals the earlier
    /// bytes for [`DocTwin::undo`].
    ///
    /// # Errors
    /// `bad_text`, `unknown_handle`, `changed_since`, `file_too_big`, file, saga file and journal errors.
    pub fn replace(
        &self,
        body: &mut Body,
        handle: &str,
        expected_sha256: &str,
        new_text: &str,
    ) -> Result<DocEditResult, String> {
        if new_text.len() > MAX_REPLACEMENT_BYTES || new_text.contains('\0') {
            return Err("bad_text".into());
        }
        let u0 = Self::get_unit(body, handle)?.ok_or("unknown_handle")?;
        let src = self.fresh(body, &u0.path)?;
        let u = Self::get_unit(body, handle)?.ok_or("unknown_handle")?;
        // SECURITY: optimistic concurrency, the agent edits only what it read (CWE-367).
        if sha256_hex(&src[u.start_byte..u.end_byte]) != expected_sha256 {
            return Err("changed_since".into());
        }
        let mut out = Vec::with_capacity(src.len() + new_text.len());
        out.extend_from_slice(&src[..u.start_byte]);
        out.extend_from_slice(new_text.as_bytes());
        out.extend_from_slice(&src[u.end_byte..]);
        if out.len() > MAX_DOC_BYTES {
            return Err("file_too_big".into());
        }
        if self.read_file(&u.path)? != src {
            return Err("changed_since".into());
        }
        // The earlier bytes are kept (and synced) before the file is replaced.
        let before = keep(body, &src)?;
        self.atomic_write(&u.path, &out)?;
        let at_ms = now_ms();
        let (path, h) = (u.path.clone(), u.handle.clone());
        let edit_id = body.stores_change(|r| {
            let id = get_as::<i64>(r, KIND_META, "edit_ids")?
                .unwrap_or(0)
                .checked_add(1)
                .ok_or("store")?;
            let e = EditRec {
                path,
                before,
                before_sha: sha256_hex(&src),
                after_sha: sha256_hex(&out),
                handle: h,
                at_ms,
                undone: false,
            };
            Ok((
                id,
                vec![
                    RecSet::put(KIND_EDIT, &format!("{id:020}"), to_value(&e)?),
                    RecSet::put(KIND_META, "edit_ids", serde_json::json!(id)),
                ],
            ))
        })?;
        self.index_one(body, &u.path, &out)?;
        Ok(DocEditResult {
            edit_id,
            path: u.path.clone(),
            unit: Self::get_unit(body, handle)?,
        })
    }

    /// Restores a file's exact bytes from an edit when the file still holds what the edit wrote. Returns the path.
    ///
    /// # Errors
    /// `unknown_edit`, `already_undone`, `changed_since`, file, saga file and journal errors.
    pub fn undo(&self, body: &mut Body, edit_id: i64) -> Result<String, String> {
        let key = format!("{edit_id:020}");
        let mut e = get_as::<EditRec>(body.stores()?, KIND_EDIT, &key)?.ok_or("unknown_edit")?;
        if e.undone {
            return Err("already_undone".into());
        }
        let cur = self.read_file(&e.path)?;
        // SECURITY: never overwrite a change this edit did not make (CWE-367).
        if sha256_hex(&cur) != e.after_sha {
            return Err("changed_since".into());
        }
        let before = kept_bytes(body, &e.before)?;
        self.atomic_write(&e.path, &before)?;
        e.undone = true;
        body.stores_write(vec![RecSet::put(KIND_EDIT, &key, to_value(&e)?)])?;
        self.index_one(body, &e.path, &before)?;
        Ok(e.path)
    }

    /// Document count, unit count and indexed bytes.
    ///
    /// # Errors
    /// `store`.
    pub fn stats(&self, body: &Body) -> Result<DocStats, String> {
        let mut s = DocStats::default();
        for (_, text) in body.stores()?.scan_text(KIND_DOC, "") {
            let d: DocRec = serde_json::from_str(text).map_err(|_| "store")?;
            s.docs += 1;
            s.units += d.units;
            s.total_doc_bytes += d.size;
        }
        Ok(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Tmp(PathBuf);
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn tmp(name: &str) -> Tmp {
        let d = std::env::temp_dir().join(format!("nxdb-doct-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("root")).unwrap();
        Tmp(d)
    }

    /// nexus-embodb EMB-25 flow: index the four formats, read one unit, replace under a hash, undo, refuse stale.
    #[test]
    fn emb25_outline_read_replace_undo_and_reopen() {
        let t = tmp("flow");
        let root = t.0.join("root");
        std::fs::write(root.join("a.csv"), "name,qty\n\"x, y\",2\nz,3\n").unwrap();
        std::fs::write(root.join("c.json"), "{\n  \"a\": 1,\n  \"b\": {\"c\": [1, 2]}\n}\n").unwrap();
        std::fs::write(root.join("s.ini"), "top=1\n[db]\nhost = h\nport=5\n").unwrap();
        std::fs::write(root.join("d.md"), "# T\nintro\n## A\nx\n---\n# B\ny\n").unwrap();
        let mut b = Body::create(&t.0.join("body")).unwrap();
        let tw = DocTwin::open(&b, &root).unwrap();
        let st = tw.index(&mut b).unwrap();
        assert_eq!(st.docs, 4);
        let cell = tw.read_handle(&mut b, "a.csv:R2C1").unwrap();
        assert_eq!(cell.text, "\"x, y\"");
        assert_eq!(tw.read_handle(&mut b, "s.ini:[db]host").unwrap().text, "host = h");
        assert_eq!(
            tw.read_handle(&mut b, "c.json:b").unwrap().text,
            "\"b\": {\"c\": [1, 2]}"
        );
        assert!(tw.outline(&mut b, "d.md").unwrap().iter().any(|u| u.name == "slide:2"));
        assert_eq!(
            tw.replace(&mut b, "a.csv:R2C2", "nope", "9").unwrap_err(),
            "changed_since"
        );
        let sha = tw.read_handle(&mut b, "a.csv:R2C2").unwrap().unit.sha256;
        let ed = tw.replace(&mut b, "a.csv:R2C2", &sha, "42").unwrap();
        assert_eq!(
            std::fs::read_to_string(root.join("a.csv")).unwrap(),
            "name,qty\n\"x, y\",42\nz,3\n"
        );
        drop(b);
        let mut b = Body::open_rw(&t.0.join("body")).unwrap();
        assert_eq!(tw.undo(&mut b, ed.edit_id).unwrap(), "a.csv");
        assert_eq!(tw.undo(&mut b, ed.edit_id).unwrap_err(), "already_undone");
        assert_eq!(
            std::fs::read_to_string(root.join("a.csv")).unwrap(),
            "name,qty\n\"x, y\",2\nz,3\n"
        );
        assert_eq!(tw.read_handle(&mut b, "nope.csv:R1C1").unwrap_err(), "unknown_handle");
        assert_eq!(tw.outline(&mut b, "../x.csv").unwrap_err(), "bad_path");
    }

    #[test]
    fn body_folder_and_links_are_not_documents() {
        let t = tmp("paths");
        let mut b = Body::create(&t.0.join("body")).unwrap();
        std::fs::write(t.0.join("body").join("x.json"), "{\"a\":1}").unwrap();
        let tw = DocTwin::open(&b, &t.0).unwrap();
        assert_eq!(tw.index(&mut b).unwrap().docs, 0);
        assert_eq!(tw.outline(&mut b, "body/x.json").unwrap_err(), "bad_path");
        #[cfg(unix)]
        {
            std::fs::write(t.0.join("root").join("r.json"), "{\"a\":1}").unwrap();
            std::os::unix::fs::symlink(t.0.join("root").join("r.json"), t.0.join("l.json")).unwrap();
            assert_eq!(tw.outline(&mut b, "l.json").unwrap_err(), "unknown_file");
        }
    }
}

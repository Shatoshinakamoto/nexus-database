// =============================================================================
// File: crates/nxdb/src/store_import.rs   (module `store::import`)
// Purpose: NXDB-38, document import (catdb parity with NTI-71, plan row NXDB-38): an office file, PDF or e-book is
//          converted to Markdown by the isolated `nexus-docconv` program (nexus-engine), and the Markdown is taught
//          to a topic of the store as heading-aware parts, each with the file name (`name`, `name#part-N`) as its
//          source, so `compose` cites it. Markdown and plain-text files are read directly (no converter).
//          NXDB never parses office formats itself: the parser runs in nexus-docconv's own isolated helper (seccomp
//          CPU-parser profile, rlimits, no network; Linux x86_64), started here as a separate program.
//
// Inputs:  document bytes and names (untrusted); the converter path from the operator (`NEXUS_DOCCONV_BIN`,
//          absolute) or beside the running program; topic and part size from the caller.
// Outputs: Markdown (from the converter), taught documents, an import report.
// Security controls:
//   - CWE-78: the converter runs with a fixed argument vector (`-`, `--format LABEL`, `--timeout S`), no shell.
//   - CWE-426 / CWE-427: the program is an absolute operator-set path or this program's sibling; PATH is never
//     searched; a relative `NEXUS_DOCCONV_BIN` is ignored, not resolved.
//   - CWE-214: the converter's environment is cleared (no key or token of this process reaches it).
//   - CWE-400: input at most 32 MiB, Markdown at most 16 MiB (the converter is drained past the cap so it cannot
//     block), error text at most 4 KiB, a wall-clock limit with kill, at most 1,024 parts per document.
//   - CWE-209 / CWE-532: only a sanitised refusal code (`docconv-...`, `[a-z0-9:=,>_-]`, 96 characters) leaves a
//     failed conversion; the converter's other output (which may echo document text) is dropped.
//   - CWE-20: format labels are an allow-list (`DOC_LABELS`, the converter's own list, plus md / markdown / txt).
//   - CWE-200: a document is cited by its file name only (control characters removed, folders stripped, 512
//     characters), never by a local path.
//   - CWE-362: an import holds the store's edit lock across all its parts (no other writer interleaves).
// Dependencies: std only (plus store_edit.rs). `ExternalConverter` and `chunk_markdown` are ported from nexus-engine
//          crates/nexus-catdb/src/{docs,chunk}.rs (same owner, same licence MIT OR Apache-2.0) so both databases
//          split and cite a document the same way.
// =============================================================================

use super::edit::{lock_once, Edits, NewDoc};
use super::Store;
use crate::partition::{hex, PartitionReader, PartitionWriter, SegmentKind};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Formats the converter accepts (same list as nexus-engine `nexus_runtime::doc_convert::LABELS` and catdb).
pub const DOC_LABELS: &[&str] = &[
    "doc", "docx", "docm", "odt", "pdf", "ppt", "pps", "pot", "pptx", "pptm", "ppsx", "ppsm", "rtf", "epub", "xlsx",
    "xlsm", "xlsb", "xls", "ods", "odp", "csv",
];
/// Formats read directly as UTF-8 text (no converter).
pub const TEXT_LABELS: &[&str] = &["md", "markdown", "txt"];
/// Largest document handed to the converter (the converter's own input cap).
pub const MAX_DOC_INPUT_BYTES: usize = 32 * 1024 * 1024;
/// Largest Markdown accepted (from the converter or a text file).
pub const MAX_DOC_MARKDOWN_BYTES: usize = 16 * 1024 * 1024;
/// Environment variable naming the `nexus-docconv` program (absolute path).
pub const BIN_ENV: &str = "NEXUS_DOCCONV_BIN";
/// Default wall-clock limit for one conversion.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(120);
/// Default part size, in characters (catdb's default).
pub const DEFAULT_CHUNK_CHARS: usize = 4000;
/// Smallest part size, in characters.
pub const MIN_CHUNK_CHARS: usize = 500;
/// Largest part size, in characters: 12,000 characters (at most 48,000 bytes) plus the context lines stay under the
/// 64 KiB document cap, so no part is ever cut (catdb allows 64,000 characters and cuts parts at 256 KiB).
pub const MAX_CHUNK_CHARS: usize = 12_000;
/// Most parts taken from one document (the rest is dropped and reported as `truncated`).
pub const MAX_DOC_CHUNKS: usize = 1024;
/// Longest document name kept, in characters.
const MAX_NAME_CHARS: usize = 512;

/// The label for a file name by its extension (`Report.PDF` -> `pdf`), from `DOC_LABELS` or `TEXT_LABELS`.
pub fn label_for_name(name: &str) -> Option<&'static str> {
    let file = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let (_, ext) = file.rsplit_once('.')?;
    if ext.is_empty() || ext.len() > 8 || !ext.is_ascii() {
        return None;
    }
    let lower = ext.to_ascii_lowercase();
    DOC_LABELS.iter().chain(TEXT_LABELS).copied().find(|l| *l == lower)
}

/// True for a label read directly as text.
pub fn is_text_label(label: &str) -> bool {
    TEXT_LABELS.contains(&label)
}

/// Keeps a refusal code display-safe: `docconv-` then `[a-z0-9:=,>_-]`, at most 96 characters; anything else becomes
/// `docconv-failed` (CWE-209, CWE-117).
pub fn safe_code(code: &str) -> String {
    let c = code.trim();
    if c.is_empty()
        || c.len() > 96
        || !c.starts_with("docconv-")
        || !c
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b":=,>_-".contains(&b))
    {
        return "docconv-failed".into();
    }
    c.to_string()
}

/// A document's citation name: file name only (folders stripped), control characters removed, at most 512
/// characters; "document" when nothing is left (CWE-200: no local path is ever stored).
pub fn citation_name(name: &str) -> String {
    let file = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let n: String = file.chars().filter(|c| !c.is_control()).take(MAX_NAME_CHARS).collect();
    let n = n.trim();
    if n.is_empty() {
        "document".into()
    } else {
        n.to_string()
    }
}

/// Runs the `nexus-docconv` program (person mode, document on standard input) as the converter.
#[derive(Clone, Debug)]
pub struct ExternalConverter {
    bin: PathBuf,
    timeout: Duration,
}

impl ExternalConverter {
    /// Finds the program: `env` (the value of `NEXUS_DOCCONV_BIN`) when it is an absolute path to a file, else
    /// `nexus-docconv` (`.exe` on Windows) next to `exe`. Never searches PATH (CWE-426).
    pub fn locate(env: Option<&OsStr>, exe: Option<&Path>) -> Option<PathBuf> {
        if let Some(v) = env.filter(|v| !v.is_empty()) {
            let p = PathBuf::from(v);
            // SECURITY: only an absolute path the operator set; a relative value is ignored, not resolved.
            return (p.is_absolute() && p.is_file()).then_some(p);
        }
        let name = if cfg!(windows) {
            "nexus-docconv.exe"
        } else {
            "nexus-docconv"
        };
        let sib = exe?.parent()?.join(name);
        sib.is_file().then_some(sib)
    }

    /// `locate` with this process's environment and program path, and a wall-clock limit.
    pub fn from_env(timeout: Duration) -> Option<Self> {
        let env = std::env::var_os(BIN_ENV);
        let exe = std::env::current_exe().ok();
        Self::locate(env.as_deref(), exe.as_deref()).map(|bin| Self::new(bin, timeout))
    }

    /// A converter for program `bin` with a wall-clock limit (clamped to 1..=600 s).
    pub fn new(bin: PathBuf, timeout: Duration) -> Self {
        Self {
            bin,
            timeout: Duration::from_secs(timeout.as_secs().clamp(1, 600)),
        }
    }

    /// NXDB-38b: what identifies this converter for [`import_key`]: its path, size and modification time (a
    /// replaced program gives a new identity, so files are converted again). None when it cannot be read (then
    /// imports take no fast path). Only a hash of it is ever stored (no local path is kept, CWE-200).
    pub fn identity(&self) -> Option<String> {
        let m = std::fs::metadata(&self.bin).ok()?;
        let t = m.modified().ok()?.duration_since(std::time::UNIX_EPOCH).ok()?;
        Some(format!("{}|{}|{}", self.bin.display(), m.len(), t.as_nanos()))
    }

    /// Converts `bytes` of format `label` (one of `DOC_LABELS`) to Markdown.
    ///
    /// Errors: a display-safe code: `docconv-unsupported-format`, `docconv-empty-input`, `docconv-too-large`,
    /// `docconv-unavailable` (cannot start), `docconv-timeout`, `docconv-bad-output`, or the converter's own refusal
    /// code (for example `docconv-needs-ocr:pages=1-3` or `docconv-unavailable:platform`).
    ///
    /// Security: fixed argv, cleared environment, capped streams (drained past the caps), killed on timeout; only a
    /// sanitised code leaves a failure (see the file header).
    pub fn convert(&self, bytes: &[u8], label: &str) -> Result<String, String> {
        if !DOC_LABELS.contains(&label) {
            return Err("docconv-unsupported-format".into());
        }
        if bytes.is_empty() {
            return Err("docconv-empty-input".into());
        }
        if bytes.len() > MAX_DOC_INPUT_BYTES {
            return Err("docconv-too-large".into());
        }
        let mut cmd = Command::new(&self.bin);
        // SECURITY: fixed argument vector, no shell (CWE-78); the converter enforces the same limit itself.
        cmd.args(["-", "--format", label, "--timeout", &self.timeout.as_secs().to_string()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            // SECURITY: nothing from this process's environment (keys, tokens) reaches the converter (CWE-214).
            .env_clear();
        #[cfg(windows)]
        if let Some(root) = std::env::var_os("SystemRoot") {
            // Windows programs need SystemRoot to start; it carries no secret.
            cmd.env("SystemRoot", root);
        }
        let mut child = cmd.spawn().map_err(|_| "docconv-unavailable".to_string())?;
        let (Some(mut stdin), Some(mut stdout), Some(mut stderr)) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take())
        else {
            let _ = child.kill();
            let _ = child.wait();
            return Err("docconv-unavailable".into());
        };
        let input = bytes.to_vec();
        // Writer and readers run on their own threads so a full pipe can never dead-lock the conversion. They are
        // never joined: a program the converter started (a grandchild) can keep the pipes open after the converter
        // was killed, and the answer must not wait for it (the threads end when the last pipe end closes).
        std::thread::spawn(move || {
            let _ = stdin.write_all(&input);
            // Dropping stdin closes it: the converter sees the end of the input.
        });
        let (out_tx, out_rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            // SECURITY: capped read (CWE-400); one byte over the cap marks the answer as too large, and the rest is
            // drained so the converter never blocks on a full pipe.
            let _ = (&mut stdout)
                .take(MAX_DOC_MARKDOWN_BYTES as u64 + 1)
                .read_to_end(&mut buf);
            let _ = std::io::copy(&mut stdout, &mut std::io::sink());
            let _ = out_tx.send(buf);
        });
        let (err_tx, err_rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = (&mut stderr).take(4096).read_to_end(&mut buf);
            let _ = std::io::copy(&mut stderr, &mut std::io::sink());
            let _ = err_tx.send(buf);
        });
        // The grace period (up to 10 s, at most the limit itself) covers the converter's start-up and clean-up.
        let deadline = Instant::now() + self.timeout + Duration::from_secs(10).min(self.timeout);
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break Some(st),
                Ok(None) if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(20)),
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
            }
        };
        let Some(status) = status else {
            return Err("docconv-timeout".into());
        };
        // SECURITY: the streams are waited for only until the deadline (at least 1 s), so a pipe held open by a
        // leftover process cannot hang the caller (CWE-400).
        let left = deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_secs(1));
        let Ok(out) = out_rx.recv_timeout(left) else {
            return Err("docconv-timeout".into());
        };
        let err = err_rx.recv_timeout(Duration::from_secs(1)).unwrap_or_default();
        if status.success() {
            if out.len() > MAX_DOC_MARKDOWN_BYTES {
                return Err("docconv-bad-output".into());
            }
            return String::from_utf8(out).map_err(|_| "docconv-bad-output".to_string());
        }
        // The converter writes `nexus-docconv: refused: CODE` on a refusal; anything else is a generic failure.
        let text = String::from_utf8_lossy(&err);
        let code = text
            .lines()
            .find_map(|l| l.strip_prefix("nexus-docconv: refused: "))
            .map(|c| c.split_whitespace().next().unwrap_or(""))
            .unwrap_or("");
        Err(safe_code(code))
    }
}

/// Splits `text` into heading-aware parts of about `max_chars` characters (clamped to 500..=12,000), at most
/// `max_chunks` (clamped to 1..=1,024). Each part starts with a context line (`title › heading`) and a
/// `Source: <source>` line, so a part still says where it came from when shown alone, and two documents' parts never
/// share text (teach's duplicate rule then never merges two documents).
///
/// Rules (catdb's): a heading line starts a new part once the current one holds a quarter of `max_chars`; a part
/// that would exceed `max_chars` is closed at a line boundary; one over-long line is cut at character boundaries.
///
/// Security: one linear pass, bounded output (CWE-400); the text is inert data.
pub fn chunk_markdown(title: &str, source: &str, text: &str, max_chars: usize, max_chunks: usize) -> Vec<String> {
    split_parts(title, source, text, max_chars, max_chunks.clamp(1, MAX_DOC_CHUNKS))
}

/// [`chunk_markdown`] with `cap` as given (at least 1): the import asks for one part more than it keeps, to see
/// whether there is one.
fn split_parts(title: &str, source: &str, text: &str, max_chars: usize, cap: usize) -> Vec<String> {
    let max_chars = max_chars.clamp(MIN_CHUNK_CHARS, MAX_CHUNK_CHARS);
    let title: String = title.chars().filter(|c| !c.is_control()).take(MAX_NAME_CHARS).collect();
    let source: String = source.chars().filter(|c| !c.is_control()).collect();
    let mut out: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut cur_chars = 0usize;
    let mut heading = String::new();
    let mut cur_heading = String::new();
    let flush = |out: &mut Vec<String>, cur: &mut String, cur_chars: &mut usize, h: &str| {
        if cur.trim().is_empty() {
            cur.clear();
            *cur_chars = 0;
            return;
        }
        let ctx = match (title.is_empty(), h.is_empty()) {
            (false, false) if h != title => format!("{title} › {h}\n"),
            (false, _) => format!("{title}\n"),
            (true, false) => format!("{h}\n"),
            (true, true) => String::new(),
        };
        let src = if source.is_empty() {
            String::new()
        } else {
            format!("Source: {source}\n")
        };
        out.push(format!("{ctx}{src}{}", cur.trim_end()));
        cur.clear();
        *cur_chars = 0;
    };
    for line in text.lines() {
        if out.len() >= cap {
            break;
        }
        if line.starts_with('#') {
            if cur_chars >= max_chars / 4 {
                flush(&mut out, &mut cur, &mut cur_chars, &cur_heading);
            }
            heading = line
                .trim_start_matches('#')
                .trim()
                .chars()
                .filter(|c| !c.is_control())
                .take(200)
                .collect();
            if cur_chars == 0 {
                cur_heading = heading.clone();
            }
        }
        let n = line.chars().count();
        if cur_chars + n + 1 > max_chars && cur_chars > 0 {
            flush(&mut out, &mut cur, &mut cur_chars, &cur_heading);
            cur_heading = heading.clone();
        }
        if n > max_chars {
            // One huge line: cut it into pieces of `max_chars` characters.
            let chars: Vec<char> = line.chars().collect();
            for piece in chars.chunks(max_chars) {
                if out.len() >= cap {
                    break;
                }
                cur.extend(piece.iter());
                cur_chars = piece.len();
                flush(&mut out, &mut cur, &mut cur_chars, &cur_heading);
            }
            continue;
        }
        if cur_chars == 0 {
            cur_heading = heading.clone();
        }
        cur.push_str(line);
        cur.push('\n');
        cur_chars += n + 1;
    }
    if out.len() < cap {
        flush(&mut out, &mut cur, &mut cur_chars, &cur_heading);
    }
    out
}

/// NXDB-38b: file of the store's import records (re-import of an unchanged file without converting it).
pub const IMPORTS_FILE: &str = "imports.nxdbp";
/// Format label of [`IMPORTS_FILE`].
const IMPORTS_FORMAT: &str = "nxdb-imports-v1";
/// Most import records kept (the oldest are dropped first).
const MAX_IMPORTS: usize = 10_000;
/// Largest [`IMPORTS_FILE`] segment read (CWE-400).
const MAX_IMPORTS_BYTES: u64 = 64 << 20;

/// [`IMPORTS_FILE`]'s JSON: the router state its records belong to and the records by import key.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportsFile {
    format: String,
    /// Root of the router.nxdbp the records' ids belong to: a compaction or rebuild voids every record.
    router_root: String,
    entries: BTreeMap<String, ImportRecord>,
}

/// One import: what the report said, and which of its ids an edit added (the others were in the id index).
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportRecord {
    topic: String,
    source: String,
    parts: usize,
    truncated: bool,
    doc_ids: Vec<u64>,
    /// Ids of `doc_ids` the committed edits had added when the import finished.
    added: Vec<u64>,
    unix_ms: u64,
    /// Set together with `truncated` since 2026-12-26. Without it `truncated` is not to be trusted: before 2026-12-22 a
    /// document of exactly the cap was called cut as well. Written only for cut documents, because an nxdb from before the
    /// field does not read a file that has it (it then converts again, and starts the file anew).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    cut: bool,
}

/// NXDB-38b: the key of one import: SHA-256 over the topic, citation name, part size, format label, converter
/// identity and the SHA-256 of the file's bytes (length-prefixed fields, so no two inputs share an encoding). The
/// same key means the same parts, so an import with a key the store recorded can skip the conversion.
///
/// `converter` names what turns the bytes into Markdown: `text` for a text file, else [`ExternalConverter::identity`]
/// (a converter that changed on disk gives a new key, and the file is converted again).
pub fn import_key(topic: &str, name: &str, chunk_chars: usize, label: &str, converter: &str, bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b"nxdb-import-key-v1");
    let file = Sha256::digest(bytes);
    let chunk = chunk_chars.to_string();
    for f in [
        topic.as_bytes(),
        name.as_bytes(),
        chunk.as_bytes(),
        label.as_bytes(),
        converter.as_bytes(),
        &file[..],
    ] {
        h.update((f.len() as u64).to_le_bytes());
        h.update(f);
    }
    hex(&h.finalize())
}

/// Reads [`IMPORTS_FILE`] (None: absent, damaged, another format or another router state: callers then import the
/// slow way, which rewrites it). Security: every chunk verified, strict JSON, keys and topics allow-listed, id lists
/// capped (CWE-20, CWE-345, CWE-400).
fn read_imports(dir: &Path, router_root: &str) -> Option<ImportsFile> {
    let mut r = PartitionReader::open(&dir.join(IMPORTS_FILE)).ok()?;
    if r.manifest().attrs.get("imports_format").map(String::as_str) != Some(IMPORTS_FORMAT) {
        return None;
    }
    let len = r.segment("imports/entries")?.length;
    if len > MAX_IMPORTS_BYTES {
        return None;
    }
    let raw = r.read_range("imports/entries", 0, len, MAX_IMPORTS_BYTES).ok()?;
    let f: ImportsFile = serde_json::from_slice(&raw).ok()?;
    let ok = f.format == IMPORTS_FORMAT
        && f.router_root == router_root
        && f.entries.len() <= MAX_IMPORTS
        && f.entries.iter().all(|(k, e)| {
            k.len() == 64
                && k.bytes().all(|b| b.is_ascii_hexdigit())
                && crate::router::valid_topic(&e.topic)
                && e.doc_ids.len() <= MAX_DOC_CHUNKS
                && e.added.len() <= e.doc_ids.len()
                && e.parts <= MAX_DOC_CHUNKS
        });
    ok.then_some(f)
}

/// NXDB-38b: the report of importing a file with key `key` again, when the store recorded that import and every
/// document it named is still in the store; None otherwise (then import it the normal way). Reads the router's
/// manifest, the committed edits and [`IMPORTS_FILE`] only: no conversion, no partition, no word table. The answer
/// is the one a normal import would give (`new` 0, the same ids): the same key gives the same parts, a part's text
/// is in the topic while its document is, and a document only leaves by `forget`, which the edits record.
///
/// Errors: not a store, or edits that fail their checks. Security: read-only, no lock needed (each file read is a
/// committed state); `topic` and `name` in the report are the caller's, checked against the record, so the record
/// never supplies text that is shown (CWE-20).
pub fn import_unchanged(dir: &Path, key: &str, topic: &str, name: &str) -> Result<Option<ImportReport>, String> {
    let t0 = Instant::now();
    let rr = super::open_router(dir)?;
    let m = rr.manifest();
    if m.attrs.get("store_format").map(String::as_str) != Some(super::STORE_FORMAT) {
        return Err("not an nxdb store".into());
    }
    let root = m.root.clone();
    let folded = m.attrs.get("edits_generation").and_then(|g| g.parse::<u64>().ok());
    let Some(f) = read_imports(dir, &root) else {
        return Ok(None);
    };
    let name = citation_name(name);
    let Some(rec) = f.entries.get(key).filter(|r| r.topic == topic && r.source == name) else {
        return Ok(None);
    };
    // Splitting the document again is the only way to know whether an older record is right; it writes no document that
    // is there, and leaves a record that can be trusted.
    if rec.truncated && !rec.cut {
        return Ok(None);
    }
    let edits = Edits::load_for(dir, &root, folded)?;
    let added: std::collections::HashSet<u64> = rec.added.iter().copied().collect();
    // A document an edit added is there while the edits still name it; one from the id index is there unless an
    // edit forgot it (the router, and so the id index, are the ones the record was made with).
    let present = |id: &u64| match &edits {
        Some(e) if added.contains(id) => e.ids_added.contains_key(id),
        Some(e) => !e.ids_removed.contains(id),
        None => !added.contains(id),
    };
    if rec.doc_ids.is_empty() || !rec.doc_ids.iter().all(present) {
        return Ok(None);
    }
    Ok(Some(ImportReport {
        topic: topic.to_string(),
        source: name,
        doc_ids: rec.doc_ids.clone(),
        new: 0,
        parts: rec.parts,
        truncated: rec.truncated,
        bytes_written: 0,
        ms: t0.elapsed().as_secs_f64() * 1e3,
    }))
}

impl Store {
    /// NXDB-38b: records a finished import under `key` (called with the edit lock held, after the edits commit).
    /// The file is replaced atomically (synced temp file, rename, folder sync); a failure only costs the next
    /// re-import its fast path.
    fn record_import(&self, key: &str, rep: &ImportReport) -> Result<(), String> {
        let path = self.dir.join(IMPORTS_FILE);
        let mut f = read_imports(&self.dir, &self.router_root).unwrap_or_else(|| ImportsFile {
            format: IMPORTS_FORMAT.into(),
            router_root: self.router_root.clone(),
            entries: BTreeMap::new(),
        });
        let added = match &self.edits {
            Some(e) => rep
                .doc_ids
                .iter()
                .copied()
                .filter(|i| e.ids_added.contains_key(i))
                .collect(),
            None => Vec::new(),
        };
        let unix_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64);
        f.entries.insert(
            key.to_string(),
            ImportRecord {
                topic: rep.topic.clone(),
                source: rep.source.clone(),
                parts: rep.parts,
                truncated: rep.truncated,
                doc_ids: rep.doc_ids.clone(),
                added,
                unix_ms,
                cut: rep.truncated,
            },
        );
        // SECURITY: bounded file: the oldest records go first (CWE-400).
        while f.entries.len() > MAX_IMPORTS {
            let oldest = f
                .entries
                .iter()
                .min_by_key(|(k, e)| (e.unix_ms, (*k).clone()))
                .map(|(k, _)| k.clone())
                .expect("not empty");
            f.entries.remove(&oldest);
        }
        let json = serde_json::to_vec(&f).map_err(|_| "cannot encode the import records".to_string())?;
        if json.len() as u64 > MAX_IMPORTS_BYTES {
            return Err("the import records are full".into());
        }
        super::edit::clear_next(&path)?;
        let mut w = PartitionWriter::create_replacing(&path, 1 << 20, 16 * 1024 + (json.len() as u64 >> 20) * 80)
            .map_err(|e| e.to_string())?;
        w.set_attr("store_format", super::STORE_FORMAT);
        w.set_attr("imports_format", IMPORTS_FORMAT);
        w.add_segment(
            "imports/entries",
            SegmentKind::Meta,
            BTreeMap::new(),
            &mut &json[..],
            json.len() as u64,
        )
        .map_err(|e| e.to_string())?;
        w.finish().map_err(|e| e.to_string())?;
        self.count_file(&path);
        Ok(())
    }
}

/// What importing one document did.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ImportReport {
    pub topic: String,
    /// The citation name (file name only).
    pub source: String,
    /// Document ids of the parts, in order (an id repeats when two parts had the same text).
    pub doc_ids: Vec<u64>,
    /// Parts written (0 when the topic already held every part: the same document imported again).
    pub new: usize,
    /// Parts the document was split into.
    pub parts: usize,
    /// True when the document had more parts than the cap (the rest was dropped).
    pub truncated: bool,
    /// Document bytes of the partitions rewritten (NXDB-38b: each changed partition once; edits file and sketches
    /// not counted). A wear ledger is settled with [`Store::disk_bytes_written`], which counts whole files.
    pub bytes_written: u64,
    pub ms: f64,
}

impl Store {
    /// NXDB-38: teaches a document's Markdown to topic `topic` as heading-aware parts cited `name` and
    /// `name#part-N` (`chunk_chars`: part size, clamped to 500..=12,000 characters).
    ///
    /// Importing the same document again writes nothing (teach's duplicate rule, per part).
    ///
    /// Errors: a refused topic, Markdown over 16 MiB or with NUL, a name that is a link with a secret in it, a document
    /// without words, or any teach error (the parts taught before it stay: each is a whole, committed edit).
    pub fn import_document(
        &mut self,
        topic: &str,
        name: &str,
        markdown: &str,
        chunk_chars: usize,
    ) -> Result<ImportReport, String> {
        self.import_document_keyed(topic, name, markdown, chunk_chars, None)
    }

    /// NXDB-38b: [`Store::import_document`] that also records the import under `key` ([`import_key`] of the file
    /// the Markdown came from), so importing the same file again can skip its conversion ([`import_unchanged`]).
    pub fn import_document_keyed(
        &mut self,
        topic: &str,
        name: &str,
        markdown: &str,
        chunk_chars: usize,
        key: Option<&str>,
    ) -> Result<ImportReport, String> {
        let t0 = Instant::now();
        if markdown.len() > MAX_DOC_MARKDOWN_BYTES || markdown.contains('\0') {
            return Err("document text must be at most 16 MiB without NUL".into());
        }
        // SECURITY: a name that is a link with a secret in it would be shown with every answer (CWE-522, CWE-598).
        super::research::refuse_link_secret("source", name)?;
        let name = citation_name(name);
        // One part more than is kept, so that a document of exactly the cap is not called truncated.
        let mut parts = split_parts(&name, &name, markdown, chunk_chars, MAX_DOC_CHUNKS + 1);
        let truncated = parts.len() > MAX_DOC_CHUNKS;
        parts.truncate(MAX_DOC_CHUNKS);
        // SECURITY: one writer for the whole document (CWE-362).
        let _lock = lock_once(&self.dir)?;
        let mut out = ImportReport {
            topic: topic.to_string(),
            source: name.clone(),
            doc_ids: Vec::new(),
            new: 0,
            parts: parts.len(),
            truncated,
            bytes_written: 0,
            ms: 0.0,
        };
        // A part without words (a rule line, a table border) is skipped, as catdb does.
        let sources: Vec<(usize, String)> = parts
            .iter()
            .enumerate()
            .filter(|(_, t)| !crate::router::tokens(t).is_empty())
            .map(|(i, _)| {
                let source = if i == 0 {
                    name.clone()
                } else {
                    format!("{name}#part-{}", i + 1)
                };
                (i, source)
            })
            .collect();
        // NXDB-38b: the whole document is ONE edit: each changed partition written once, one log sync, one commit
        // (the same files and roots as teaching the parts one by one).
        let batch: Vec<NewDoc<'_>> = sources
            .iter()
            .map(|(i, src)| NewDoc {
                text: &parts[*i],
                source: Some(src),
                id: None,
            })
            .collect();
        let mut rewritten: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
        for r in self.teach_many(topic, &batch)? {
            if r.duplicate_of.is_none() {
                out.new += 1;
                let b = rewritten.entry(r.partition.clone()).or_insert(0);
                *b = (*b).max(r.partition_doc_bytes);
            }
            out.doc_ids.push(r.id);
        }
        out.bytes_written = rewritten.values().sum();
        if out.doc_ids.is_empty() {
            return Err("the document has no text".into());
        }
        if let Some(k) = key {
            // Best effort: the document is committed whatever happens here; a record that cannot be written only
            // means the next import of this file converts it again (and finds every part already there).
            let _ = self.record_import(k, &out);
        }
        out.ms = t0.elapsed().as_secs_f64() * 1e3;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_names_and_codes() {
        assert_eq!(label_for_name("Report.PDF"), Some("pdf"));
        assert_eq!(label_for_name("dir/notes.md"), Some("md"));
        assert_eq!(label_for_name("a.exe"), None);
        assert_eq!(label_for_name("noext"), None);
        assert_eq!(citation_name("/home/someone/secret/plan\n.docx"), "plan.docx");
        assert_eq!(citation_name("C:\\Users\\x\\a.pdf"), "a.pdf");
        assert_eq!(citation_name("\u{7}"), "document");
        assert_eq!(safe_code("docconv-needs-ocr:pages=1-3"), "docconv-needs-ocr:pages=1-3");
        assert_eq!(safe_code("docconv-x <script>"), "docconv-failed");
        assert_eq!(safe_code("secret text from the file"), "docconv-failed");
        assert_eq!(safe_code(&format!("docconv-{}", "a".repeat(100))), "docconv-failed");
    }

    #[test]
    fn chunker_matches_catdb_rules_and_stays_under_the_document_cap() {
        let body = "word ".repeat(150); // 750 characters
        let text = format!("# Intro\n{body}\n## Install\n{body}\n## Use\nshort\n");
        let c = chunk_markdown("Guide", "", &text, 1000, MAX_DOC_CHUNKS);
        assert_eq!(c.len(), 3, "{c:#?}");
        assert!(c[0].starts_with("Guide › Intro\n# Intro"));
        assert!(c[1].starts_with("Guide › Install\n## Install"));
        assert!(c[2].starts_with("Guide › Use\n## Use\nshort"));
        assert_eq!(
            chunk_markdown("G", "", "# A\nshort\n## B\nalso short\n", 1000, 64).len(),
            1
        );
        assert_eq!(
            chunk_markdown("T", "https://e.org/a", "one line", 4000, 64),
            vec!["T\nSource: https://e.org/a\none line".to_string()]
        );
        assert_eq!(chunk_markdown("", "", &"x".repeat(2500), 1000, 64).len(), 3);
        assert!(chunk_markdown("T", "", "", 4000, 64).is_empty());
        // Capped at 1,024 parts even when asked for more.
        let huge = "line of text\n".repeat(60_000);
        assert_eq!(chunk_markdown("D", "", &huge, 500, usize::MAX).len(), MAX_DOC_CHUNKS);
        // Worst case bytes: 4-byte characters at the largest part size, longest title, heading and source.
        let wide = "\u{1F600}".repeat(MAX_CHUNK_CHARS * 3);
        let long = "\u{1F600}".repeat(600);
        let src = "s".repeat(super::super::edit::MAX_SOURCE_BYTES);
        for p in chunk_markdown(&long, &src, &format!("# {long}\n{wide}"), usize::MAX, 8) {
            assert!(p.len() <= super::super::edit::MAX_TEXT_BYTES, "{}", p.len());
        }
    }

    #[test]
    fn truncated_is_exact_at_the_part_cap() {
        let dir = super::super::research::tests::small_store("import-cap");
        let mut st = crate::store::EditStore::open(&dir).unwrap();
        // Every line fills one part of 500 characters.
        let text = |lines: usize| -> String { (0..lines).map(|i| format!("{i:0499}\n")).collect() };
        for (lines, cut) in [(MAX_DOC_CHUNKS, false), (MAX_DOC_CHUNKS + 1, true)] {
            let (name, text) = (format!("{lines}.md"), text(lines));
            let key = import_key("docs/long", &name, 500, "md", "text", text.as_bytes());
            let r = st
                .import_document_keyed("docs/long", &name, &text, 500, Some(&key))
                .unwrap();
            assert_eq!((r.parts, r.truncated), (MAX_DOC_CHUNKS, cut), "{lines} lines");
            // Findings of 2026-12-26, 44: the record of a cut document is used too, so it is not converted each time.
            let again = import_unchanged(&dir, &key, "docs/long", &name).unwrap().unwrap();
            assert_eq!(
                (again.parts, again.truncated, again.new),
                (MAX_DOC_CHUNKS, cut, 0),
                "{lines} lines"
            );
        }
        // The record of an older nxdb does not have the mark, so its `truncated` still leads to a new look.
        let old = r#"{"topic":"a","source":"b","parts":1,"truncated":true,"doc_ids":[1],"added":[],"unix_ms":1}"#;
        let old: ImportRecord = serde_json::from_str(old).unwrap();
        assert!(old.truncated && !old.cut);
        assert!(!serde_json::to_string(&old).unwrap().contains("cut"));
    }

    /// Mirrors catdb's `converted_markdown_is_taught_with_citable_sources` (nexus-engine crates/nexus-catdb/src/
    /// docs.rs) on an NXDB store.
    #[test]
    fn converted_markdown_is_taught_with_citable_sources() {
        use crate::compose::{compose, render, ComposeCfg};
        let dir = super::super::research::tests::small_store("import");
        let mut st = Store::open(&dir, 64).unwrap();
        let section = "The quarterly budget for travel is 4200 euros. ".repeat(40);
        let md = format!("# Budget report\n\n## Travel\n\n{section}\n\n## Hardware\n\nNew laptops arrive in March.\n");
        let t = st
            .import_document("docs/finance", "/home/someone/report.docx", &md, 1000)
            .unwrap();
        assert_eq!((t.topic.as_str(), t.source.as_str()), ("docs/finance", "report.docx"));
        assert!(t.doc_ids.len() >= 2, "{t:?}");
        assert_eq!(t.new, t.doc_ids.len());
        assert!(!t.truncated);
        // Importing the same document again adds nothing.
        let again = st.import_document("docs/finance", "report.docx", &md, 1000).unwrap();
        assert_eq!(again.new, 0);
        assert_eq!(again.doc_ids, t.doc_ids);
        // Context for a question finds the part and cites the file (and part) it came from; no local path.
        let c = compose(&st, "When do the new laptops arrive?", &ComposeCfg::default()).unwrap();
        let s = render(&c);
        assert!(s.contains("New laptops arrive in March"), "{s}");
        assert!(s.contains("report.docx"), "{s}");
        assert!(!s.contains("/home/someone"), "{s}");
        // Nothing teachable: refused.
        assert!(st.import_document("docs/finance", "empty.pdf", "  \n\n", 1000).is_err());
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }

    #[test]
    fn reimport_of_an_unchanged_file_skips_the_conversion() {
        // NXDB-38b: an import recorded under its key answers a second import of the same file from the records,
        // exactly as a normal import would, until a part is forgotten or the store is compacted.
        let dir = super::super::research::tests::small_store("reimport");
        let md = format!(
            "# Guide\n\n## Install\n\n{}\n\n## Use\n\nRun the tool daily.\n",
            "Unpack the archive first. ".repeat(60)
        );
        let key = import_key("docs/guide", "guide.md", 1000, "md", "text", md.as_bytes());
        assert_eq!(import_unchanged(&dir, &key, "docs/guide", "guide.md").unwrap(), None);
        let mut st = super::super::EditStore::open(&dir).unwrap();
        let first = st
            .import_document_keyed("docs/guide", "guide.md", &md, 1000, Some(&key))
            .unwrap();
        assert!(first.new >= 2 && first.new == first.doc_ids.len(), "{first:?}");
        // Same key: the records answer (nothing converted, nothing written), with the normal import's report.
        let fast = import_unchanged(&dir, &key, "docs/guide", "/elsewhere/guide.md")
            .unwrap()
            .unwrap();
        let mut slow_store = Store::open(&dir, 64).unwrap();
        let slow = slow_store.import_document("docs/guide", "guide.md", &md, 1000).unwrap();
        assert_eq!((fast.new, &fast.doc_ids, fast.parts), (0, &slow.doc_ids, slow.parts));
        assert_eq!((fast.topic.as_str(), fast.source.as_str()), ("docs/guide", "guide.md"));
        // Another topic or name with that key, or another key: no answer (import normally).
        assert_eq!(import_unchanged(&dir, &key, "docs/other", "guide.md").unwrap(), None);
        assert_eq!(import_unchanged(&dir, &key, "docs/guide", "notes.md").unwrap(), None);
        let other = import_key("docs/guide", "guide.md", 1200, "md", "text", md.as_bytes());
        assert_eq!(import_unchanged(&dir, &other, "docs/guide", "guide.md").unwrap(), None);
        // Field boundaries are part of the key.
        assert_ne!(
            import_key("ab", "c", 1000, "md", "text", b"x"),
            import_key("a", "bc", 1000, "md", "text", b"x")
        );
        // A forgotten part: the records no longer answer; the normal import puts it back and records again.
        let mut st = Store::open(&dir, 64).unwrap();
        st.forget(first.doc_ids[1]).unwrap();
        assert_eq!(import_unchanged(&dir, &key, "docs/guide", "guide.md").unwrap(), None);
        let back = st
            .import_document_keyed("docs/guide", "guide.md", &md, 1000, Some(&key))
            .unwrap();
        assert_eq!(back.new, 1);
        let fast = import_unchanged(&dir, &key, "docs/guide", "guide.md").unwrap().unwrap();
        assert_eq!(fast.doc_ids, back.doc_ids);
        // A damaged records file is ignored (normal import), never an error.
        let f = dir.join(IMPORTS_FILE);
        let mut b = std::fs::read(&f).unwrap();
        let n = b.len();
        b[n - 2] ^= 0x01;
        std::fs::write(&f, &b).unwrap();
        assert_eq!(import_unchanged(&dir, &key, "docs/guide", "guide.md").unwrap(), None);
        // Compaction voids every record (ids now come from a new router state).
        let mut st = Store::open(&dir, 64).unwrap();
        st.import_document_keyed("docs/guide", "guide.md", &md, 1000, Some(&key))
            .unwrap();
        assert!(import_unchanged(&dir, &key, "docs/guide", "guide.md")
            .unwrap()
            .is_some());
        drop(st);
        super::super::compact(&dir, false).unwrap();
        assert_eq!(import_unchanged(&dir, &key, "docs/guide", "guide.md").unwrap(), None);
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }

    /// A fake converter program (shell script) for the process tests.
    #[cfg(unix)]
    fn fake(tag: &str, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("nxdb-docconv-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("nexus-docconv");
        std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
        p
    }

    #[cfg(unix)]
    #[test]
    fn external_converter_runs_isolated_with_fixed_args_and_safe_codes() {
        let t = Duration::from_secs(1);
        // Fixed argument vector, document on stdin, empty environment.
        let ok = ExternalConverter::new(
            fake(
                "ok",
                r#"printf '# Converted\nargs=%s|%s|%s|%s|%s home=%s\n' "$1" "$2" "$3" "$4" "$5" "$HOME"; cat"#,
            ),
            t,
        );
        let md = ok.convert(b"body bytes", "docx").unwrap();
        assert!(
            md.starts_with("# Converted\nargs=-|--format|docx|--timeout|1 home=\n"),
            "{md}"
        );
        assert!(md.ends_with("body bytes"));
        // The converter's refusal code passes; anything else (it may echo document text) becomes docconv-failed.
        let refuse = ExternalConverter::new(
            fake(
                "refuse",
                "echo 'nexus-docconv: refused: docconv-needs-ocr:pages=1-3' >&2; exit 2",
            ),
            t,
        );
        assert_eq!(refuse.convert(b"x", "pdf").unwrap_err(), "docconv-needs-ocr:pages=1-3");
        let leak = ExternalConverter::new(
            fake("leak", "echo 'nexus-docconv: refused: SECRET text' >&2; exit 2"),
            t,
        );
        assert_eq!(leak.convert(b"x", "pdf").unwrap_err(), "docconv-failed");
        // Killed at its limit (plus a grace period no longer than the limit).
        let slow = ExternalConverter::new(fake("slow", "sleep 30"), t);
        let t0 = Instant::now();
        assert_eq!(slow.convert(b"x", "pdf").unwrap_err(), "docconv-timeout");
        assert!(t0.elapsed() < Duration::from_secs(10));
        // A converter that exits but leaves a process holding its output open cannot hang the caller.
        let bg = ExternalConverter::new(fake("bg", "echo '# x'; sleep 30 &"), t);
        let t0 = Instant::now();
        assert_eq!(bg.convert(b"x", "pdf").unwrap_err(), "docconv-timeout");
        assert!(t0.elapsed() < Duration::from_secs(10));
        // Labels are an allow-list; empty and missing programs are refused.
        assert_eq!(ok.convert(b"x", "exe").unwrap_err(), "docconv-unsupported-format");
        assert_eq!(ok.convert(b"", "pdf").unwrap_err(), "docconv-empty-input");
        assert_eq!(
            ExternalConverter::new(PathBuf::from("/nonexistent/nexus-docconv"), t)
                .convert(b"x", "pdf")
                .unwrap_err(),
            "docconv-unavailable"
        );
        // Location: an absolute operator path, never a relative one, never PATH.
        let bin = ok.bin.clone();
        assert_eq!(
            ExternalConverter::locate(Some(bin.as_os_str()), None),
            Some(bin.clone())
        );
        assert_eq!(
            ExternalConverter::locate(Some(OsStr::new("nexus-docconv")), Some(&bin)),
            None
        );
        assert_eq!(
            ExternalConverter::locate(None, Some(&bin.parent().unwrap().join("nxdb"))),
            Some(bin.clone())
        );
        for tag in ["ok", "refuse", "leak", "slow", "bg"] {
            let _ = std::fs::remove_dir_all(
                std::env::temp_dir().join(format!("nxdb-docconv-{tag}-{}", std::process::id())),
            );
        }
    }
}

// =============================================================================
// File: crates/nxdb/src/store_edit.rs   (module `store::edit`)
// Purpose: Teach and forget one document in a routed store (plan row NXDB-35), the capability catdb had and NXDB
//          lacked (NXDB-34 head-to-head). Partitions stay immutable, signed-able files; an edit replaces ONE partition
//          copy-on-write and records the net change since the router was last written in `edits.nxdbp`:
//            * teach: append the document to the topic's smallest partition (or start a new one past 512 KiB),
//              rebuild that partition's sketch, add the words to the topic counts;
//            * forget: remove the document's line from its partition, rebuild the sketch, subtract the words;
//            * compact: fold the edits into router.nxdbp and the id index, delete edits.nxdbp, rebuild the sliced
//              sketch;
//            * index-ids: write the document id index for a store built before NXDB-35.
//          Exactness: the topic models are updated with integer counts (router.rs `apply_doc`), so teach + forget
//          of a document leaves every routing score bit-identical, and the partition it touched is rewritten to the
//          same bytes and Merkle root (same lines, same sketch, same writer).
//
//          Files (store folder):
//            edits.nxdbp   segment `router/edits` (meta, JSON, nxdb-edits-v1); attrs store_format, edits_format,
//                          generation, base_router_root
//            ids.nxdbp     segment `index/ids` (table): 12-byte records (id u64 LE, partition number u32 LE), sorted,
//                          unique; attrs store_format, ids_format, router_root, partitions
//            edit.lock     advisory lock file (one writer at a time)
//            edits-log.jsonl  append-only, hash-chained log of every edit and compaction (NXDB-35b audit trail)
//            parts/pNNNNNN.nxdbp.next, edits.nxdbp.next, router.nxdbp.next, ids.nxdbp.next: files being written
//
// Inputs:  document text and topic from the operator or an agent (untrusted), store files (untrusted: every read is
//          chunk-verified, the edits JSON is schema-checked with unknown keys refused).
// Outputs: replaced partition files, edits / ids / router files, edit reports (JSON-serialisable).
// Security controls:
//   - One writer at a time: an OS advisory lock on `edit.lock` (std File::try_lock); an editor also refuses to write
//     when the store changed since it opened it (router root or edits generation differ), so two processes never
//     overwrite each other's edits (CWE-362, CWE-367).
//   - Commit order: new partition written and synced as `.next`; new edits file written, synced and renamed into
//     place (the commit point); then the partition renamed over the old one and the folder synced. `open` checks
//     every edited partition's root against the committed edits: a crash after the commit is finished from the
//     `.next` file, anything else is refused, never guessed (NIST SI-7, CWE-345, CWE-662).
//   - NXDB-37: teach refuses to store the same text twice in one topic (catdb's rule): the candidates are the
//     topic's partitions whose word-pair sketch holds the text's first word pairs (no false negatives), and their
//     verified documents are compared byte for byte; a partition that fails its check stops the teach instead of
//     being skipped (fail closed, CWE-345).
//   - Caps before work: document text 64 KiB, topic names allow-listed with 1 to 6 levels (NXDB-37), edits file
//     256 MiB, id index 1 GiB, partition documents 1 GiB (CWE-20, CWE-400); integer counts are checked so a forget
//     can never drive a count below zero (CWE-191).
//   - File names come from the allow-listed `pNNNNNN.nxdbp` pattern only, never from file contents (CWE-22).
//   - Every teach, forget and compaction is appended to `edits-log.jsonl` before its commit, with a UTC time, the
//     text's SHA-256 (never the text) and a SHA-256 chain over the previous entry, so removals stay accountable and
//     a changed or deleted entry is detected by `nxdb store log` (NIST AU-2, AU-9, AU-10; CWE-117 n/a: JSON only).
//   - Forget removes the text from the live partition file at once (the old file is replaced). On SSDs and copy-on-
//     write file systems old blocks may survive until the device reuses them, as with any file deletion.
// Dependencies: partition.rs, router.rs, sliced.rs, std (File::try_lock, Rust >= 1.89); serde / serde_json (pinned).
// =============================================================================

use super::{
    is_part_file, list_parts, part_file, read_segment, write_part, DocLine, Store, MAX_DOCS_BYTES, STORE_FORMAT,
};
use crate::partition::{hex, PartitionReader, PartitionWriter, SegmentKind};
use crate::router::{self, bigram_bytes, tokens, valid_name, valid_topic, Index, PartitionInfo};
use crate::sliced::{self, SlicedUse};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Edits file name in the store folder.
pub const EDITS_FILE: &str = "edits.nxdbp";
/// Document id index file name.
pub const IDS_FILE: &str = "ids.nxdbp";
/// Advisory lock file name.
pub const LOCK_FILE: &str = "edit.lock";
/// Edits format label.
pub const EDITS_FORMAT: &str = "nxdb-edits-v1";
/// Id index format label.
pub const IDS_FORMAT: &str = "nxdb-ids-v1";
/// Largest document taught at once.
pub const MAX_TEXT_BYTES: usize = 64 * 1024;
/// NXDB-38: longest document source (citation label: a link up to 2,048 bytes plus `#part-N`, or a file name).
pub const MAX_SOURCE_BYTES: usize = 4096;
/// Teach appends to a topic's smallest partition while its documents are under this size, else starts a new one.
pub const MAX_APPEND_BYTES: u64 = 512 * 1024;
/// Largest edits file read (fold them with `store compact` long before this).
const MAX_EDITS_BYTES: u64 = 256 << 20;
/// Largest id index read (about 89 million documents).
const MAX_IDS_BYTES: u64 = 1 << 30;
/// How long an editor waits for another one to finish.
const LOCK_WAIT: Duration = Duration::from_secs(5);
/// Append-only edit log (NXDB-35b).
pub const LOG_FILE: &str = "edits-log.jsonl";
/// Longest log line accepted when reading.
const MAX_LOG_LINE: usize = 4096;
/// Largest log read by `read_log`.
const MAX_LOG_BYTES: u64 = 1 << 30;
/// `prev` of the first entry.
const LOG_GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

thread_local! {
    /// The store folder whose edit lock this thread holds, if any (so `open` inside compact, and a teach inside a
    /// research or import call, do not wait for themselves). NXDB-38: the folder is recorded, not just a flag, so a
    /// lock held on one store never lets this thread skip locking another.
    static HOLDS_LOCK: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
}

/// The held edit lock; released when dropped (the OS also releases it if the process dies).
pub(crate) struct EditLock {
    _file: File,
}

impl Drop for EditLock {
    fn drop(&mut self) {
        HOLDS_LOCK.with(|h| *h.borrow_mut() = None);
    }
}

/// True when this thread already holds the edit lock of store folder `dir`.
pub(crate) fn holds_lock(dir: &Path) -> bool {
    HOLDS_LOCK.with(|h| h.borrow().as_deref() == Some(dir))
}

/// The edit lock of `dir`, or None when this thread already holds it (the outer holder releases it).
pub(crate) fn lock_once(dir: &Path) -> Result<Option<EditLock>, String> {
    if holds_lock(dir) {
        Ok(None)
    } else {
        lock(dir).map(Some)
    }
}

/// Takes the store's edit lock, waiting up to 5 s for another editor.
///
/// Security: an advisory OS lock (flock / LockFileEx) is released by the OS when the holder dies, so a crash never
/// leaves the store locked (CWE-667); the lock file holds no data.
pub(crate) fn lock(dir: &Path) -> Result<EditLock, String> {
    let f = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join(LOCK_FILE))
        .map_err(|_| "cannot open the store's edit lock (is the folder writable?)".to_string())?;
    let t0 = Instant::now();
    loop {
        match f.try_lock() {
            Ok(()) => {
                HOLDS_LOCK.with(|h| *h.borrow_mut() = Some(dir.to_path_buf()));
                return Ok(EditLock { _file: f });
            }
            Err(TryLockError::WouldBlock) if t0.elapsed() < LOCK_WAIT => std::thread::sleep(Duration::from_millis(5)),
            Err(TryLockError::WouldBlock) => return Err("another process is editing this store; try again".into()),
            Err(TryLockError::Error(_)) => return Err("cannot lock the store for editing".into()),
        }
    }
}

/// Syncs a folder so renames inside it survive a crash (Unix; Windows has no folder handle sync in std).
fn sync_dir(dir: &Path) -> Result<(), String> {
    #[cfg(unix)]
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|_| "cannot sync the store folder".to_string())?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// `name.next` beside `path`.
pub(super) fn next_of(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".next");
    PathBuf::from(s)
}

/// Removes a leftover `.next` file (from an edit that crashed before its commit). Only called under the lock.
pub(super) fn clear_next(path: &Path) -> Result<(), String> {
    match std::fs::remove_file(next_of(path)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err("cannot remove a leftover .next file".into()),
    }
}

/// Moves `path.next` over `path` and syncs the folder.
pub(super) fn publish_next(path: &Path) -> Result<(), String> {
    // SECURITY: rename replaces the old file in one step (POSIX rename / MoveFileEx REPLACE_EXISTING), so a reader
    // sees either the old or the new partition, never a mix (CWE-367).
    std::fs::rename(next_of(path), path).map_err(|_| "cannot replace the file".to_string())?;
    sync_dir(path.parent().unwrap_or(Path::new(".")))
}

/// NXDB-35: finishes an edit a crash interrupted after its commit: partition `name` must have `root`; if it does
/// not but `name.next` does, the `.next` file is moved into place. Anything else is refused.
pub(crate) fn roll_forward(dir: &Path, name: &str, root: &str) -> Result<(), String> {
    let _lock = lock_once(dir)?;
    let path = dir.join("parts").join(name);
    let root_of = |p: &Path| PartitionReader::open(p).ok().map(|r| r.manifest().root.clone());
    if root_of(&path).as_deref() == Some(root) {
        return Ok(()); // another process finished it meanwhile
    }
    if root_of(&next_of(&path)).as_deref() == Some(root) {
        return publish_next(&path);
    }
    Err(format!(
        "{name} does not match the committed edit and no finished copy exists: the store is damaged (restore it \
         from a backup or rebuild it)"
    ))
}

/// One entry of the edit log (NXDB-35b). Holds no document text: only its SHA-256 and word count.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogEntry {
    /// 0, 1, 2, ... in file order.
    pub seq: u64,
    /// UTC milliseconds since 1970.
    pub unix_ms: u64,
    /// `teach`, `forget` or `compact`.
    pub op: String,
    /// Edits generation this entry commits (for compact: the generation folded).
    pub generation: u64,
    pub id: Option<u64>,
    pub leaf: Option<String>,
    pub partition: Option<String>,
    /// New partition root (teach / forget) or new router root (compact).
    pub root: String,
    pub text_sha256: Option<String>,
    pub words: u64,
    /// `hash` of the previous entry (64 zeros for the first).
    pub prev: String,
    /// SHA-256 of this entry's JSON with `hash` empty.
    pub hash: String,
}

fn log_hash(e: &LogEntry) -> String {
    let mut c = e.clone();
    c.hash.clear();
    hex(&Sha256::digest(serde_json::to_vec(&c).expect("plain struct encodes")))
}

/// Last entry of the log (reads at most the final 8 KiB), None for a missing or empty log.
fn log_tail(dir: &Path) -> Result<Option<LogEntry>, String> {
    let mut f = match File::open(dir.join(LOG_FILE)) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("cannot read the edit log".into()),
    };
    let len = f.metadata().map_err(|_| "cannot read the edit log".to_string())?.len();
    if len == 0 {
        return Ok(None);
    }
    let start = len.saturating_sub(8192);
    f.seek(SeekFrom::Start(start))
        .map_err(|_| "cannot read the edit log".to_string())?;
    let mut b = Vec::new();
    f.take(8192)
        .read_to_end(&mut b)
        .map_err(|_| "cannot read the edit log".to_string())?;
    let last = b
        .split(|c| *c == b'\n')
        .rev()
        .find(|l| !l.is_empty())
        .ok_or("the edit log is not valid")?;
    // SECURITY: a damaged tail stops edits instead of starting a new chain silently (NIST AU-9).
    let e: LogEntry = serde_json::from_slice(last)
        .map_err(|_| "the edit log's last line is not valid (damaged?): check it with `nxdb store log`".to_string())?;
    if log_hash(&e) != e.hash {
        return Err("the edit log's last entry does not match its hash: check it with `nxdb store log`".into());
    }
    Ok(Some(e))
}

/// Appends one entry (chained to the current last one) and syncs it. Called under the edit lock, before the commit.
#[allow(clippy::too_many_arguments)]
fn log_append(
    dir: &Path,
    op: &str,
    generation: u64,
    id: Option<u64>,
    leaf: Option<&str>,
    partition: Option<&str>,
    root: &str,
    text: Option<&str>,
    words: u64,
) -> Result<(), String> {
    let tail = log_tail(dir)?;
    let mut e = LogEntry {
        seq: tail.as_ref().map_or(0, |t| t.seq + 1),
        unix_ms: crate::sign::now_ms(),
        op: op.into(),
        generation,
        id,
        leaf: leaf.map(str::to_string),
        partition: partition.map(str::to_string),
        root: root.into(),
        text_sha256: text.map(|t| hex(&Sha256::digest(t.as_bytes()))),
        words,
        prev: tail.map_or_else(|| LOG_GENESIS.to_string(), |t| t.hash),
        hash: String::new(),
    };
    e.hash = log_hash(&e);
    let mut line = serde_json::to_vec(&e).map_err(|_| "cannot encode a log entry".to_string())?;
    line.push(b'\n');
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join(LOG_FILE))
        .map_err(|_| "cannot open the edit log for appending".to_string())?;
    f.write_all(&line)
        .and_then(|_| f.sync_data())
        .map_err(|_| "cannot write the edit log".to_string())
}

/// What `read_log` found.
#[derive(Debug, Clone, Serialize)]
pub struct LogReport {
    pub entries: u64,
    /// Every entry parses, `seq` counts up from 0, each `prev` is the previous `hash` and each `hash` matches.
    pub chain_ok: bool,
    /// First entry (line number from 1) that breaks the chain.
    pub first_bad_line: Option<u64>,
    /// Entries whose edit did not commit (a crash between log and commit): a later entry repeats its generation.
    pub uncommitted: u64,
    pub teach: u64,
    pub forget: u64,
    pub compact: u64,
    /// The last `last` entries.
    pub tail: Vec<LogEntry>,
}

/// NXDB-35b: reads and verifies the edit log (capped at 1 GiB, 4 KiB per line); returns the last `last` entries.
pub fn read_log(dir: &Path, last: usize) -> Result<LogReport, String> {
    use std::io::BufRead;
    let mut rep = LogReport {
        entries: 0,
        chain_ok: true,
        first_bad_line: None,
        uncommitted: 0,
        teach: 0,
        forget: 0,
        compact: 0,
        tail: Vec::new(),
    };
    let f = match File::open(dir.join(LOG_FILE)) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(rep),
        Err(_) => return Err("cannot read the edit log".into()),
    };
    if f.metadata().map_err(|_| "cannot read the edit log".to_string())?.len() > MAX_LOG_BYTES {
        return Err("the edit log is over 1 GiB".into());
    }
    let mut prev = LOG_GENESIS.to_string();
    let mut last_gen: Option<(u64, String)> = None;
    let mut tail = std::collections::VecDeque::new();
    for (i, line) in std::io::BufReader::new(f).lines().enumerate() {
        let line = line.map_err(|_| "the edit log is not valid UTF-8".to_string())?;
        let ok_entry = (line.len() <= MAX_LOG_LINE)
            .then(|| serde_json::from_str::<LogEntry>(&line).ok())
            .flatten()
            .filter(|e| e.seq == i as u64 && e.prev == prev && log_hash(e) == e.hash);
        let Some(e) = ok_entry else {
            rep.chain_ok = false;
            rep.first_bad_line = Some(i as u64 + 1);
            break;
        };
        if let Some((g, op)) = &last_gen {
            if *g == e.generation && op != "compact" && e.op != "compact" {
                rep.uncommitted += 1;
            }
        }
        match e.op.as_str() {
            "teach" => rep.teach += 1,
            "forget" => rep.forget += 1,
            _ => rep.compact += 1,
        }
        prev = e.hash.clone();
        last_gen = Some((e.generation, e.op.clone()));
        rep.entries += 1;
        tail.push_back(e);
        if tail.len() > last {
            tail.pop_front();
        }
    }
    rep.tail = tail.into();
    Ok(rep)
}

/// One edited partition.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PartEdit {
    /// Root before the first edit since the router was written; None for a partition teach created.
    pub base_root: Option<String>,
    /// Root the file must have now.
    pub root: String,
    pub shard: String,
    pub leaf: String,
}

/// Net edits since router.nxdbp was written (`nxdb-edits-v1`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Edits {
    pub format: String,
    /// Raised by one per edit; also continues after the router's `edits_generation` once compacted.
    pub generation: u64,
    /// Root of the router.nxdbp these edits apply to.
    pub base_router_root: String,
    pub parts: BTreeMap<String, PartEdit>,
    /// Net document count change per topic.
    pub leaf_docs: BTreeMap<String, i64>,
    /// Net word count change per topic.
    pub words: BTreeMap<String, BTreeMap<String, i64>>,
    /// Documents taught since the router was written: id -> partition file.
    pub ids_added: BTreeMap<u64, String>,
    /// Documents of the id index that were forgotten.
    pub ids_removed: BTreeSet<u64>,
    /// Smallest id a teach without an id may take.
    pub next_id: u64,
}

fn is_root(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Topic names: 1 to 6 allow-listed, non-empty levels (NXDB-37; three before, `l1/l2/l3`).
fn check_leaf(leaf: &str) -> Result<(), String> {
    if !valid_topic(leaf) {
        return Err("topic must be 1 to 6 levels like Place/Stream/River (letters, digits, _)".into());
    }
    Ok(())
}

/// Word pairs used to find duplicate candidates: a partition holding the whole text holds its first pairs too, so
/// this prefix finds every candidate while keeping sliced-sketch row reads bounded for long texts (NXDB-37).
const DEDUPE_PREFIX_WORDS: usize = 33;

impl Edits {
    fn new(router_root: &str, generation: u64) -> Edits {
        Edits {
            format: EDITS_FORMAT.into(),
            generation,
            base_router_root: router_root.into(),
            parts: BTreeMap::new(),
            leaf_docs: BTreeMap::new(),
            words: BTreeMap::new(),
            ids_added: BTreeMap::new(),
            ids_removed: BTreeSet::new(),
            next_id: 0,
        }
    }

    /// Schema checks on loaded edits (the file is untrusted input: CWE-20, CWE-22).
    fn validate(&self) -> Result<(), String> {
        let bad = |w: &str| Err(format!("{EDITS_FILE} is not valid: {w}"));
        if self.format != EDITS_FORMAT || !is_root(&self.base_router_root) {
            return bad("format or router root");
        }
        for (n, p) in &self.parts {
            if !is_part_file(n)
                || !is_root(&p.root)
                || p.base_root.as_deref().is_some_and(|b| !is_root(b))
                || check_leaf(&p.leaf).is_err()
                || !valid_name(&p.shard)
                || !p.shard.starts_with(&format!("{}/", p.leaf))
            {
                return bad("partition entry");
            }
        }
        for (l, d) in &self.leaf_docs {
            if check_leaf(l).is_err() || *d == 0 {
                return bad("topic document count");
            }
        }
        for (l, ws) in &self.words {
            if check_leaf(l).is_err() || ws.is_empty() {
                return bad("topic word counts");
            }
            for (w, d) in ws {
                if *d == 0 || w.len() > 1024 || tokens(w) != [w.clone()] {
                    return bad("word count");
                }
            }
        }
        if self.ids_added.values().any(|n| !is_part_file(n)) {
            return bad("id entry");
        }
        Ok(())
    }

    /// Loads the edits in force for a store whose router has `router_root` and (after a compaction)
    /// `edits_generation = folded`. None: no edits file, or its edits are already folded into the router.
    pub(crate) fn load_for(dir: &Path, router_root: &str, folded: Option<u64>) -> Result<Option<Edits>, String> {
        let path = dir.join(EDITS_FILE);
        if !path.exists() {
            return Ok(None);
        }
        let mut r = PartitionReader::open(&path).map_err(|e| format!("{EDITS_FILE}: {e}"))?;
        let a = &r.manifest().attrs;
        if a.get("edits_format").map(String::as_str) != Some(EDITS_FORMAT)
            || a.get("store_format").map(String::as_str) != Some(STORE_FORMAT)
        {
            return Err(format!("{EDITS_FILE} has an unknown format"));
        }
        let e: Edits = serde_json::from_slice(&read_segment(&mut r, "router/edits", MAX_EDITS_BYTES)?)
            .map_err(|_| format!("{EDITS_FILE} is not valid JSON of the expected shape"))?;
        e.validate()?;
        if folded.is_some_and(|g| g >= e.generation) {
            return Ok(None); // compacted: the router already holds these edits
        }
        if e.base_router_root != router_root {
            // SECURITY: edits made against another router state are never applied (NIST SI-7).
            return Err(format!(
                "{EDITS_FILE} belongs to another router state; the store is inconsistent"
            ));
        }
        Ok(Some(e))
    }

    /// Applies the net edits to the topic models read from router.nxdbp (open path). New topics (also those of
    /// partitions teach created) are appended in name order; a count that would go below zero refuses the store.
    pub(crate) fn apply_to(&self, ix: &mut Index) -> Result<(), String> {
        let names: BTreeSet<&String> = self
            .leaf_docs
            .keys()
            .chain(self.words.keys())
            .chain(self.parts.values().map(|p| &p.leaf))
            .collect();
        for n in names {
            ix.add_leaf(n)?;
        }
        let bad = || format!("{EDITS_FILE} removes more than the router holds; the store is inconsistent");
        for (l, d) in &self.leaf_docs {
            let i = ix.leaf_index(l).ok_or_else(bad)?;
            ix.shift_docs(i, *d).map_err(|_| bad())?;
        }
        for (l, ws) in &self.words {
            let i = ix.leaf_index(l).ok_or_else(bad)?;
            for (w, d) in ws {
                ix.shift_word(i, w, *d).map_err(|_| bad())?;
            }
        }
        ix.refresh_models();
        Ok(())
    }

    /// Writes the edits file: `edits.nxdbp.next`, synced, then renamed into place (the commit point of an edit).
    fn save(&self, dir: &Path) -> Result<(), String> {
        let path = dir.join(EDITS_FILE);
        clear_next(&path)?;
        let json = serde_json::to_vec(self).map_err(|_| "cannot encode the edits".to_string())?;
        if json.len() as u64 > MAX_EDITS_BYTES {
            return Err("too many edits since the last compaction: run `nxdb store compact`".into());
        }
        let mut w = PartitionWriter::create(&next_of(&path), 1 << 20, 16 * 1024 + (json.len() as u64 >> 20) * 80)
            .map_err(|e| e.to_string())?;
        w.set_attr("store_format", STORE_FORMAT);
        w.set_attr("edits_format", EDITS_FORMAT);
        w.set_attr("generation", &self.generation.to_string());
        w.set_attr("base_router_root", &self.base_router_root);
        w.add_segment(
            "router/edits",
            SegmentKind::Meta,
            BTreeMap::new(),
            &mut &json[..],
            json.len() as u64,
        )
        .map_err(|e| e.to_string())?;
        w.finish().map_err(|e| e.to_string())?;
        publish_next(&path)
    }

    fn add_doc(&mut self, leaf: &str, toks: &[String], sign: i64) {
        let d = self.leaf_docs.entry(leaf.to_string()).or_insert(0);
        *d += sign;
        if *d == 0 {
            self.leaf_docs.remove(leaf);
        }
        let ws = self.words.entry(leaf.to_string()).or_default();
        for t in toks {
            let c = ws.entry(t.clone()).or_insert(0);
            *c += sign;
            if *c == 0 {
                ws.remove(t);
            }
        }
        if ws.is_empty() {
            self.words.remove(leaf);
        }
    }

    /// Records partition `name`'s new root; drops the entry when an existing partition is back at its base root.
    fn set_part(&mut self, name: &str, current_root: Option<String>, root: String, shard: &str, leaf: &str) {
        let base_root = match self.parts.get(name) {
            Some(p) => p.base_root.clone(),
            None => current_root,
        };
        if base_root.as_deref() == Some(root.as_str()) {
            self.parts.remove(name);
        } else {
            self.parts.insert(
                name.to_string(),
                PartEdit {
                    base_root,
                    root,
                    shard: shard.to_string(),
                    leaf: leaf.to_string(),
                },
            );
        }
    }
}

/// Document id index: sorted (id, partition number) pairs.
pub(crate) struct IdIndex {
    ids: Vec<(u64, u32)>,
}

impl IdIndex {
    /// Loads `ids.nxdbp`, which must belong to router root `router_root`.
    fn load(dir: &Path, router_root: &str) -> Result<IdIndex, String> {
        let path = dir.join(IDS_FILE);
        if !path.exists() {
            return Err(format!(
                "no document id index: run `nxdb store index-ids {}` once (stores built before NXDB-35)",
                dir.display()
            ));
        }
        let mut r = PartitionReader::open(&path).map_err(|e| format!("{IDS_FILE}: {e}"))?;
        let a = &r.manifest().attrs;
        if a.get("ids_format").map(String::as_str) != Some(IDS_FORMAT) {
            return Err(format!("{IDS_FILE} has an unknown format"));
        }
        if a.get("router_root").map(String::as_str) != Some(router_root) {
            return Err(format!(
                "{IDS_FILE} belongs to another router state: run `nxdb store index-ids` (or `compact` again)"
            ));
        }
        let parts: u32 = a
            .get("partitions")
            .and_then(|p| p.parse().ok())
            .ok_or_else(|| format!("{IDS_FILE} is not valid"))?;
        let b = read_segment(&mut r, "index/ids", MAX_IDS_BYTES)?;
        if b.len() % 12 != 0 {
            return Err(format!("{IDS_FILE} is not valid"));
        }
        let ids: Vec<(u64, u32)> = b
            .chunks_exact(12)
            .map(|c| {
                (
                    u64::from_le_bytes(c[..8].try_into().expect("8 bytes")),
                    u32::from_le_bytes(c[8..].try_into().expect("4 bytes")),
                )
            })
            .collect();
        if ids.windows(2).any(|w| w[0].0 >= w[1].0) {
            return Err(format!("{IDS_FILE} is not sorted"));
        }
        // SECURITY: every record must name one of the partitions the index was written for (CWE-129); a record
        // past that count would make a document look absent and let a duplicate id be taught.
        if ids.iter().any(|(_, p)| *p >= parts) {
            return Err(format!("{IDS_FILE} names a partition the store does not have"));
        }
        Ok(IdIndex { ids })
    }

    fn get(&self, id: u64) -> Option<u32> {
        self.ids.binary_search_by_key(&id, |x| x.0).ok().map(|i| self.ids[i].1)
    }

    fn max_id(&self) -> Option<u64> {
        self.ids.last().map(|x| x.0)
    }
}

/// Writes `ids.nxdbp` (via `.next` + rename) for router root `router_root`; refuses duplicate ids. Returns the bytes
/// written.
pub(crate) fn write_ids(dir: &Path, ids: &mut [(u64, u32)], router_root: &str, parts: usize) -> Result<u64, String> {
    ids.sort_unstable();
    if let Some(w) = ids.windows(2).find(|w| w[0].0 == w[1].0) {
        return Err(format!("document id {} appears twice; ids must be unique", w[0].0));
    }
    let mut b = Vec::with_capacity(ids.len() * 12);
    for (id, p) in ids.iter() {
        b.extend_from_slice(&id.to_le_bytes());
        b.extend_from_slice(&p.to_le_bytes());
    }
    let path = dir.join(IDS_FILE);
    clear_next(&path)?;
    let mut w = PartitionWriter::create(&next_of(&path), 1 << 20, 16 * 1024 + (b.len() as u64 >> 20) * 80)
        .map_err(|e| e.to_string())?;
    w.set_attr("store_format", STORE_FORMAT);
    w.set_attr("ids_format", IDS_FORMAT);
    w.set_attr("router_root", router_root);
    w.set_attr("partitions", &parts.to_string());
    w.add_segment(
        "index/ids",
        SegmentKind::Table,
        BTreeMap::new(),
        &mut &b[..],
        b.len() as u64,
    )
    .map_err(|e| e.to_string())?;
    w.finish().map_err(|e| e.to_string())?;
    publish_next(&path)?;
    Ok(std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0))
}

/// A partition's raw `docs/jsonl` bytes and its root (chunk-verified).
fn read_raw(path: &Path) -> Result<(Vec<u8>, String), String> {
    let mut r = PartitionReader::open(path).map_err(|e| e.to_string())?;
    let root = r.manifest().root.clone();
    Ok((read_segment(&mut r, "docs/jsonl", MAX_DOCS_BYTES)?, root))
}

/// Word pairs of every document in `jsonl`, as `build` makes them (per document, in order).
fn grams_of(jsonl: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let mut g = Vec::new();
    for line in jsonl.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
        let d: DocLine = serde_json::from_slice(line).map_err(|_| "a partition line is not valid".to_string())?;
        let t = tokens(&d.text);
        g.extend(t.windows(2).map(|w| bigram_bytes(&w[0], &w[1])));
    }
    Ok(g)
}

/// What one teach or forget did.
#[derive(Debug, Clone, Serialize)]
pub struct EditReport {
    /// `teach` or `forget`.
    pub op: String,
    pub id: u64,
    pub leaf: String,
    pub shard: String,
    /// Partition file changed (`pNNNNNN.nxdbp`).
    pub partition: String,
    /// True when teach started a new partition.
    pub new_partition: bool,
    /// Merkle root of the partition after the edit.
    pub root: String,
    /// Edits generation after this edit.
    pub generation: u64,
    /// Bytes of the partition's documents after the edit.
    pub partition_doc_bytes: u64,
    /// Wall time of the whole edit (lock, read, write, sync, commit, model update).
    pub ms: f64,
    /// NXDB-37: set when teach found the same text already in the topic: the id of that document. Nothing was
    /// written (`id`, `partition`, `root` and `generation` describe the existing document and the store as it is).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duplicate_of: Option<u64>,
}

impl Store {
    /// Edits generation in force (0 when the store was never edited).
    pub fn generation(&self) -> u64 {
        self.edits.as_ref().map_or(self.edits_folded, |e| e.generation)
    }

    /// Takes the lock (unless this thread already holds it: NXDB-38 research and import calls hold it across several
    /// edits) and checks that the store is still the one this handle opened.
    fn begin_edit(&mut self) -> Result<Option<EditLock>, String> {
        let l = lock_once(&self.dir)?;
        let rr = PartitionReader::open(&self.dir.join("router.nxdbp")).map_err(|e| e.to_string())?;
        let now_gen = match PartitionReader::open(&self.dir.join(EDITS_FILE)) {
            Ok(r) => r.manifest().attrs.get("generation").and_then(|g| g.parse::<u64>().ok()),
            Err(_) => None,
        };
        let mine = self.edits.as_ref().map(|e| e.generation);
        // A folded edits file (generation <= router's edits_generation) counts as none.
        let now_gen = now_gen.filter(|g| *g > self.edits_folded);
        // SECURITY: optimistic concurrency: never write over another writer's edits (CWE-362).
        if rr.manifest().root != self.router_root || now_gen != mine {
            return Err("the store changed since it was opened (another writer or a compaction); open it again".into());
        }
        if self.edits.is_none() && self.dir.join(EDITS_FILE).exists() {
            std::fs::remove_file(self.dir.join(EDITS_FILE)).map_err(|_| "cannot remove folded edits".to_string())?;
        }
        if self.ids.is_none() {
            self.ids = Some(IdIndex::load(&self.dir, &self.router_root)?);
        }
        Ok(l)
    }

    /// Partition file holding document `id`, if any.
    fn doc_location(&self, id: u64) -> Option<String> {
        if let Some(e) = &self.edits {
            if let Some(n) = e.ids_added.get(&id) {
                return Some(n.clone());
            }
            if e.ids_removed.contains(&id) {
                return None;
            }
        }
        let p = self.ids.as_ref()?.get(id)? as usize;
        self.files.get(p)?.file_name()?.to_str().map(str::to_string)
    }

    pub(super) fn file_index(&self, name: &str) -> Option<usize> {
        self.files
            .iter()
            .position(|f| f.file_name().and_then(|n| n.to_str()) == Some(name))
    }

    /// Writes `pNNNNNN.nxdbp.next` with `jsonl`, returns its root and sketch.
    fn write_next(&self, name: &str, shard: &str, leaf: &str, jsonl: &[u8]) -> Result<(String, router::Bloom), String> {
        let path = self.dir.join("parts").join(name);
        clear_next(&path)?;
        write_part(&next_of(&path), shard, leaf, jsonl, &grams_of(jsonl)?, self.sketch_bits)
    }

    /// Updates the in-memory partition after its file was replaced.
    fn after_write(&mut self, p: usize, bytes: u64, root: &str, bloom: router::Bloom, sketches_ready: bool) {
        self.index.partitions[p].bytes = bytes;
        // NXDB-36: the root reads must now find (the edit recorded it as committed).
        self.metas[p] = super::PartMeta {
            root: root.to_string(),
            sketch_bytes: bloom.encoded_len(),
        };
        // Keep the sketch path exact: per-partition sketches in RAM get the new one; with a sliced sketch the new
        // one overrides the partition's stale rows (router.rs `sketch_pass`). Topics-only stores keep none.
        if sketches_ready {
            self.index.partitions[p].sketch = Some(bloom);
        }
        if let Some(c) = &self.cache {
            c.invalidate(p);
        }
    }

    /// NXDB-35: teaches one document to topic `leaf` (three levels; created if new) with `id` (or the next free id).
    /// The document is findable by the next query on this handle; other open handles see it after reopening.
    ///
    /// NXDB-37: when the topic already holds exactly this text, nothing is written and the report names the
    /// existing document in `duplicate_of` (catdb's rule: the same text twice in one category changes nothing).
    ///
    /// Errors: bad topic, empty / over 64 KiB / wordless text, an id already in the store, a missing id index, a
    /// store changed by another writer, a partition of the topic that fails its check while looking for a duplicate,
    /// or any file error (then nothing was committed, or the edit is finished on the next open).
    pub fn teach(&mut self, leaf: &str, text: &str, id: Option<u64>) -> Result<EditReport, String> {
        self.teach_with_source(leaf, text, id, None)
    }

    /// NXDB-38: [`Store::teach`] with the document's `source` (a normalised link, or a file name with `#part-N`),
    /// stored in the document's line and shown by `compose` as its citation. A duplicate keeps its own source.
    ///
    /// Errors: as for `teach`, plus a source that is empty, over [`MAX_SOURCE_BYTES`] or holds control characters.
    ///
    /// Security: the source is untrusted text: allow-listed by length and character class here, and neutralised like
    /// document text when `render` shows it (CWE-20, CWE-74).
    pub fn teach_with_source(
        &mut self,
        leaf: &str,
        text: &str,
        id: Option<u64>,
        source: Option<&str>,
    ) -> Result<EditReport, String> {
        let t0 = Instant::now();
        check_leaf(leaf)?;
        if text.is_empty() || text.len() > MAX_TEXT_BYTES || text.contains('\0') {
            return Err("text must be 1 byte to 64 KiB without NUL".into());
        }
        if let Some(s) = source {
            // SECURITY: a citation label is bounded and printable (CWE-20); it never names a file to open.
            if s.trim().is_empty() || s.len() > MAX_SOURCE_BYTES || s.chars().any(char::is_control) {
                return Err(format!(
                    "source must be 1 to {MAX_SOURCE_BYTES} bytes without control characters"
                ));
            }
        }
        let toks = tokens(text);
        if toks.is_empty() {
            return Err("text has no words".into());
        }
        let _lock = self.begin_edit()?;
        let mut e = self
            .edits
            .clone()
            .unwrap_or_else(|| Edits::new(&self.router_root, self.edits_folded));
        let id = match id {
            Some(i) if self.doc_location(i).is_some() => return Err(format!("document id {i} already exists")),
            Some(i) => i,
            None => {
                let base = self.ids.as_ref().and_then(IdIndex::max_id).map_or(0, |m| m + 1);
                e.next_id.max(base)
            }
        };
        if id == u64::MAX {
            return Err("document id out of range".into());
        }
        let li = self.index.leaf_index(leaf);
        // NXDB-37: the same text already in this topic is not stored twice.
        if let Some(l) = li {
            if let Some((dup, p)) = self.find_duplicate(l, text, &toks)? {
                return Ok(EditReport {
                    op: "teach".into(),
                    id: dup,
                    leaf: leaf.into(),
                    shard: self.index.partitions[p].name.clone(),
                    partition: self.files[p]
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or_default()
                        .to_string(),
                    new_partition: false,
                    root: self.metas[p].root.clone(),
                    generation: self.generation(),
                    partition_doc_bytes: self.index.partitions[p].bytes,
                    ms: t0.elapsed().as_secs_f64() * 1e3,
                    duplicate_of: Some(dup),
                });
            }
        }
        // The topic's smallest partition under the append cap (ties: lowest number), else a new partition.
        let target = li.and_then(|l| {
            self.index.by_leaf[l]
                .iter()
                .copied()
                .filter(|p| self.index.partitions[*p].bytes < MAX_APPEND_BYTES)
                .min_by_key(|p| (self.index.partitions[*p].bytes, *p))
        });
        let (name, shard, mut jsonl, current_root) = match target {
            Some(p) => {
                let (raw, root) = read_raw(&self.files[p])?;
                let name = self.files[p]
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or_default()
                    .to_string();
                (name, self.index.partitions[p].name.clone(), raw, Some(root))
            }
            None => {
                let next = list_parts(&self.dir)?
                    .last()
                    .and_then(|n| n[1..7].parse::<usize>().ok())
                    .map_or(0, |n| n + 1);
                if next > 999_999 {
                    return Err("the store has no free partition numbers".into());
                }
                (part_file(next), format!("{leaf}/n{next:06}"), Vec::new(), None)
            }
        };
        let line = match source {
            Some(s) => serde_json::json!({"id": id, "text": text, "source": s.trim()}),
            None => serde_json::json!({"id": id, "text": text}),
        };
        jsonl.extend_from_slice(line.to_string().as_bytes());
        jsonl.push(b'\n');
        let (root, bloom) = self.write_next(&name, &shard, leaf, &jsonl)?;
        e.generation += 1;
        e.set_part(&name, current_root, root.clone(), &shard, leaf);
        e.add_doc(leaf, &toks, 1);
        e.ids_added.insert(id, name.clone());
        e.next_id = e.next_id.max(id + 1);
        // SECURITY: audit entry first (synced), then the commit (NIST AU-2, AU-10).
        log_append(
            &self.dir,
            "teach",
            e.generation,
            Some(id),
            Some(leaf),
            Some(&name),
            &root,
            Some(text),
            toks.len() as u64,
        )?;
        e.save(&self.dir)?; // commit point
        let path = self.dir.join("parts").join(&name);
        publish_next(&path)?;
        // In memory, after the commit (a failure here leaves the files right; reopening picks them up).
        let ready = self.index.sketches_ready();
        let l = match li {
            Some(l) => l,
            None => self.index.add_leaf(leaf)?,
        };
        self.index.apply_doc(l, &toks, 1)?;
        let p = match target {
            Some(p) => p,
            None => {
                let p = self.index.push_partition(PartitionInfo {
                    name: shard.clone(),
                    leaf: l,
                    bytes: 0,
                    sketch: None,
                })?;
                self.files.push(path);
                self.metas.push(super::PartMeta::default());
                p
            }
        };
        self.after_write(p, jsonl.len() as u64, &root, bloom, ready);
        let generation = e.generation;
        self.edits = Some(e);
        Ok(EditReport {
            op: "teach".into(),
            id,
            leaf: leaf.into(),
            shard,
            partition: name,
            new_partition: target.is_none(),
            root,
            generation,
            partition_doc_bytes: jsonl.len() as u64,
            ms: t0.elapsed().as_secs_f64() * 1e3,
            duplicate_of: None,
        })
    }

    /// NXDB-37: a document of topic `l` whose text is exactly `text`, with its partition index.
    ///
    /// Candidates are the topic's partitions whose word-pair sketch holds the text's first word pairs (a sketch has
    /// no false negatives; a partition without a sketch in RAM is a candidate), then their verified documents are
    /// compared byte for byte, so the answer is exact.
    ///
    /// Security: a candidate that cannot be read or fails its Merkle root / chunk checks is an error, not a "no":
    /// a damaged partition could hide the duplicate (fail closed, CWE-345, NIST SI-7).
    fn find_duplicate(&self, l: usize, text: &str, toks: &[String]) -> Result<Option<(u64, usize)>, String> {
        let probe = toks[..toks.len().min(DEDUPE_PREFIX_WORDS)].join(" ");
        for p in self.index.sketch_pass(&probe, Some(&self.index.by_leaf[l])) {
            let Some((docs, _, _)) = self.read_docs(p) else {
                return Err(format!(
                    "partition {} of this topic failed its check; cannot look for a duplicate",
                    self.index.partitions[p].name
                ));
            };
            if let Some((id, _, _)) = docs.iter().find(|(_, t, _)| t == text) {
                return Ok(Some((*id, p)));
            }
        }
        Ok(None)
    }

    /// NXDB-35: forgets document `id`: its line leaves its partition file (replaced at once) and its words leave the
    /// topic counts. Errors as for `teach`, plus an unknown id.
    pub fn forget(&mut self, id: u64) -> Result<EditReport, String> {
        let t0 = Instant::now();
        let _lock = self.begin_edit()?;
        let name = self
            .doc_location(id)
            .ok_or_else(|| format!("no document with id {id}"))?;
        let p = self
            .file_index(&name)
            .ok_or("the id index names a partition that is not in the store")?;
        let (raw, current_root) = read_raw(&self.files[p])?;
        let mut kept = Vec::with_capacity(raw.len());
        let mut text = None;
        for line in raw.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
            let d: DocLine = serde_json::from_slice(line).map_err(|_| "a partition line is not valid".to_string())?;
            if d.id == id && text.is_none() {
                text = Some(d.text);
                continue;
            }
            kept.extend_from_slice(line);
            kept.push(b'\n');
        }
        let text = text.ok_or("the id index points at a partition without this document (damaged index)")?;
        let toks = tokens(&text);
        let leaf = self.index.leaves[self.index.partitions[p].leaf].clone();
        let shard = self.index.partitions[p].name.clone();
        let (root, bloom) = self.write_next(&name, &shard, &leaf, &kept)?;
        let mut e = self
            .edits
            .clone()
            .unwrap_or_else(|| Edits::new(&self.router_root, self.edits_folded));
        e.generation += 1;
        e.set_part(&name, Some(current_root), root.clone(), &shard, &leaf);
        e.add_doc(&leaf, &toks, -1);
        if e.ids_added.remove(&id).is_none() {
            e.ids_removed.insert(id);
        }
        // SECURITY: who removed what stays accountable: the text's hash (not the text) is logged (NIST AU-2).
        log_append(
            &self.dir,
            "forget",
            e.generation,
            Some(id),
            Some(&leaf),
            Some(&name),
            &root,
            Some(&text),
            toks.len() as u64,
        )?;
        e.save(&self.dir)?; // commit point
        publish_next(&self.dir.join("parts").join(&name))?;
        let ready = self.index.sketches_ready();
        let l = self.index.partitions[p].leaf;
        self.index.apply_doc(l, &toks, -1)?;
        self.after_write(p, kept.len() as u64, &root, bloom, ready);
        let generation = e.generation;
        self.edits = Some(e);
        Ok(EditReport {
            op: "forget".into(),
            id,
            leaf,
            shard,
            partition: name,
            new_partition: false,
            root,
            generation,
            partition_doc_bytes: kept.len() as u64,
            ms: t0.elapsed().as_secs_f64() * 1e3,
            duplicate_of: None,
        })
    }
}

/// What `compact` did.
#[derive(Debug, Clone, Serialize)]
pub struct CompactReport {
    /// False when there were no edits to fold.
    pub compacted: bool,
    pub generation: u64,
    pub topics: usize,
    pub documents: u64,
    pub router_root: String,
    /// Sliced sketch rebuilt (it existed before).
    pub resliced: bool,
    pub seconds: f64,
}

/// NXDB-35: folds the edits in force into router.nxdbp and the id index, removes edits.nxdbp, and rebuilds the
/// sliced sketch if the store had one (`reslice`).
///
/// Crash safety: the new router (with `edits_generation`) is the commit; before it, nothing changed; after it, the
/// old edits count as folded, and an interrupted id index or sliced rebuild is redone by `index-ids` / `slice`.
pub fn compact(dir: &Path, reslice: bool) -> Result<CompactReport, String> {
    let t0 = Instant::now();
    let _lock = lock(dir)?;
    let st = Store::open_with(dir, 0, SlicedUse::Off)?;
    // NXDB-36: a v1 router is rewritten as v2 (word-major) even when there are no edits: the upgrade path to the
    // fast open. A v2 router without edits has nothing to fold.
    let upgrade = st.router_format != super::ROUTER_FORMAT;
    let e = st.edits.clone();
    if e.is_none() && !upgrade {
        return Ok(CompactReport {
            compacted: false,
            generation: st.edits_folded,
            topics: st.index.leaves.len(),
            documents: 0,
            router_root: st.router_root.clone(),
            resliced: false,
            seconds: t0.elapsed().as_secs_f64(),
        });
    }
    let generation = e.as_ref().map_or(st.edits_folded, |e| e.generation);
    // Merged id index (needs the base index of the current router). A store built before NXDB-35 may have none:
    // an upgrade without edits then leaves it absent (`index-ids` writes it later).
    let ids_file = dir.join(IDS_FILE).exists();
    let mut ids: Option<Vec<(u64, u32)>> = None;
    if ids_file || e.is_some() {
        let base = IdIndex::load(dir, &st.router_root)?;
        let mut v: Vec<(u64, u32)> = base
            .ids
            .into_iter()
            .filter(|(id, _)| e.as_ref().is_none_or(|e| !e.ids_removed.contains(id)))
            .collect();
        for (id, name) in e.iter().flat_map(|e| e.ids_added.iter()) {
            let p = st
                .file_index(name)
                .ok_or("an edit names a partition that is not in the store")?;
            v.push((*id, p as u32));
        }
        ids = Some(v);
    }
    let table = st.index.merged_table()?;
    let documents = st.index.total_docs();
    // NXDB-36: the partition list with the roots this store expects (never the roots of files as found: a file
    // changed outside teach / forget stays unreadable after a compaction instead of being adopted).
    let mut records = Vec::with_capacity(st.files.len());
    for (i, f) in st.files.iter().enumerate() {
        let file = f
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| is_part_file(n))
            .ok_or("partition file name not allowed")?;
        let part = &st.index.partitions[i];
        records.push(super::PartRecord {
            file: file.to_string(),
            shard: part.name.clone(),
            leaf: part.leaf as u32,
            bytes: part.bytes,
            sketch_bytes: st.metas[i].sketch_bytes,
            root: st.metas[i].root.clone(),
        });
    }
    let rpath = dir.join("router.nxdbp");
    clear_next(&rpath)?;
    let new_root = super::write_router(
        &next_of(&rpath),
        &st.index.leaves,
        st.index.leaf_docs(),
        &table,
        st.sketch_bits,
        &records,
        Some(generation),
    )?;
    log_append(dir, "compact", generation, None, None, None, &new_root, None, 0)?;
    publish_next(&rpath)?; // commit
    if let Some(mut v) = ids {
        write_ids(dir, &mut v, &new_root, st.files.len())?;
    }
    if e.is_some() {
        std::fs::remove_file(dir.join(EDITS_FILE)).map_err(|_| "cannot remove the folded edits file".to_string())?;
    }
    sync_dir(dir)?;
    let sliced_path = dir.join(sliced::SLICED_FILE);
    // The sliced sketch is bound to partition roots, not to the router: only edits make it stale.
    let resliced = reslice && e.is_some() && sliced_path.exists();
    if resliced {
        std::fs::remove_file(&sliced_path).map_err(|_| "cannot remove the old sliced sketch".to_string())?;
        sliced::build(dir, sliced::DEFAULT_MAX_GROUPS)?;
    }
    Ok(CompactReport {
        compacted: true,
        generation,
        topics: st.index.leaves.len(),
        documents,
        router_root: new_root,
        resliced,
        seconds: t0.elapsed().as_secs_f64(),
    })
}

/// What `index_ids` wrote.
#[derive(Debug, Clone, Serialize)]
pub struct IdsReport {
    pub documents: usize,
    pub partitions: usize,
    pub bytes: u64,
    pub seconds: f64,
}

/// NXDB-35: writes the document id index for a store built before NXDB-35 (reads every partition, verified).
/// Refused while edits are in force (`compact` rewrites the index then).
pub fn index_ids(dir: &Path) -> Result<IdsReport, String> {
    let t0 = Instant::now();
    let _lock = lock(dir)?;
    let rr = PartitionReader::open(&dir.join("router.nxdbp")).map_err(|e| e.to_string())?;
    if rr.manifest().attrs.get("store_format").map(String::as_str) != Some(STORE_FORMAT) {
        return Err("not an nxdb store".into());
    }
    let root = rr.manifest().root.clone();
    let folded = rr
        .manifest()
        .attrs
        .get("edits_generation")
        .and_then(|g| g.parse::<u64>().ok());
    if Edits::load_for(dir, &root, folded)?.is_some() {
        return Err("edits are in force: run `nxdb store compact` (it rewrites the id index)".into());
    }
    let names = list_parts(dir)?;
    let mut ids = Vec::new();
    for (i, n) in names.iter().enumerate() {
        let (raw, _) = read_raw(&dir.join("parts").join(n)).map_err(|e| format!("{n}: {e}"))?;
        for line in raw.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
            let d: DocLine = serde_json::from_slice(line).map_err(|_| format!("{n}: a line is not valid"))?;
            ids.push((d.id, i as u32));
        }
    }
    let documents = ids.len();
    let bytes = write_ids(dir, &mut ids, &root, names.len())?;
    Ok(IdsReport {
        documents,
        partitions: names.len(),
        bytes,
        seconds: t0.elapsed().as_secs_f64(),
    })
}

/// What `edit_bench` measured (NXDB-34 / NXDB-35).
#[derive(Debug, Clone, Serialize)]
pub struct EditBench {
    pub edited: usize,
    pub forget_ms_p50: f64,
    pub forget_ms_p95: f64,
    pub forget_ms_max: f64,
    pub teach_ms_p50: f64,
    pub teach_ms_p95: f64,
    pub teach_ms_max: f64,
    /// The probe query (first words of the first edited document) returns the same documents after every edited
    /// document was forgotten and taught back.
    pub probe_same_documents: bool,
    /// Teaching a new document and forgetting it left every partition root and every routing score identical.
    pub teach_forget_exact: bool,
    pub generation: u64,
    pub edits_file_bytes: u64,
    pub open_seconds: f64,
    pub sliced: String,
}

fn pct(v: &mut [f64], p: f64) -> f64 {
    if v.is_empty() {
        return 0.0;
    }
    v.sort_by(|a, b| a.total_cmp(b));
    v[(((v.len() - 1) as f64) * p).round() as usize]
}

/// NXDB-34 / 35 benchmark, the NXDB side of catdb's `edit` run: picks `n` documents spread over the corpus file the
/// store was built from, forgets each and teaches it back (timing both, on one open handle), checks a probe query,
/// then teaches a new document and forgets it and checks that partition roots and routing scores are unchanged.
///
/// It EDITS the store: run it on a copy. Corpus lines are capped (64 KiB, 4 GiB, 1,000,000 lines).
pub fn edit_bench(
    dir: &Path,
    corpus: &Path,
    n: usize,
    sketch_ram_mb: u64,
    sliced_use: SlicedUse,
) -> Result<EditBench, String> {
    use std::io::BufRead;
    if !(1..=10_000).contains(&n) {
        return Err("n must be 1..=10000".into());
    }
    let mut st = Store::open_with(dir, sketch_ram_mb, sliced_use)?;
    let total: u64 = st.index.total_docs();
    let step = (total as usize / n).max(1);
    let f = File::open(corpus).map_err(|_| "cannot read the corpus".to_string())?;
    let r = std::io::BufReader::new(std::io::Read::take(f, 4 << 30));
    let mut picked: Vec<router::CorpusLine> = Vec::new();
    for (i, line) in r.lines().enumerate() {
        let line = line.map_err(|_| "corpus read error".to_string())?;
        if i >= 1_000_000 || line.len() > 64 * 1024 {
            return Err("corpus line or file over its cap".into());
        }
        if i % step == 0 && picked.len() < n {
            picked.push(serde_json::from_str(&line).map_err(|_| format!("corpus line {} is not valid", i + 1))?);
        }
    }
    if picked.is_empty() || picked.iter().any(|d| d.id.is_none()) {
        return Err("the corpus needs ids to edit by".into());
    }
    let probe: String = tokens(&picked[0].text)
        .into_iter()
        .take(8)
        .collect::<Vec<_>>()
        .join(" ");
    let ids_of = |st: &Store| -> Vec<u64> {
        let mut v: Vec<u64> = st
            .query(&probe, 64, 20, 64, true)
            .matches
            .iter()
            .map(|m| m.id)
            .collect();
        v.sort_unstable();
        v
    };
    let before = ids_of(&st);
    let (mut fl, mut tl) = (Vec::new(), Vec::new());
    for d in &picked {
        let id = d.id.expect("checked");
        let leaf = d.leaf().ok_or("corpus line has no topic")?;
        fl.push(st.forget(id)?.ms);
        tl.push(st.teach(&leaf, &d.text, Some(id))?.ms);
    }
    let probe_same_documents = ids_of(&st) == before;
    // Exactness cycle on a new document.
    let roots_now = |dir: &Path| -> Result<Vec<String>, String> {
        list_parts(dir)?
            .iter()
            .map(|n| PartitionReader::open(&dir.join("parts").join(n)).map(|r| r.manifest().root.clone()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())
    };
    let qs = [probe.as_str(), picked[picked.len() / 2].text.as_str()];
    let scores = |st: &Store| -> Vec<Vec<f64>> { qs.iter().map(|q| st.index.leaf_log_scores(q)).collect() };
    let (r0, s0) = (roots_now(dir)?, scores(&st));
    let leaf = picked[0].leaf().ok_or("corpus line has no topic")?;
    let t = st.teach(&leaf, "nxdb exactness probe zebra quartz violin", None)?;
    st.forget(t.id)?;
    let teach_forget_exact = roots_now(dir)? == r0 && scores(&st) == s0;
    Ok(EditBench {
        edited: picked.len(),
        forget_ms_p50: pct(&mut fl.clone(), 0.5),
        forget_ms_p95: pct(&mut fl.clone(), 0.95),
        forget_ms_max: pct(&mut fl, 1.0),
        teach_ms_p50: pct(&mut tl.clone(), 0.5),
        teach_ms_p95: pct(&mut tl.clone(), 0.95),
        teach_ms_max: pct(&mut tl, 1.0),
        probe_same_documents,
        teach_forget_exact,
        generation: st.generation(),
        edits_file_bytes: std::fs::metadata(dir.join(EDITS_FILE)).map(|m| m.len()).unwrap_or(0),
        open_seconds: st.open_seconds,
        sliced: st.sliced.clone(),
    })
}

/// True when the store has edits not yet folded into its router (the sliced sketch cannot be rebuilt then).
pub(crate) fn edits_in_force(dir: &Path) -> Result<bool, String> {
    let rr = PartitionReader::open(&dir.join("router.nxdbp")).map_err(|e| e.to_string())?;
    let folded = rr
        .manifest()
        .attrs
        .get("edits_generation")
        .and_then(|g| g.parse::<u64>().ok());
    Ok(Edits::load_for(dir, &rr.manifest().root, folded)?.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::build;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nxdb-edit-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// A small store: 7 documents, 5 topics, 6 partitions (ids 100..=106).
    fn store(tag: &str) -> PathBuf {
        let d = tmp(tag);
        let docs = [
            ("A", "X", "x1", "s000", "red apple fruit sweet orchard"),
            ("A", "X", "x1", "s001", "green apple fruit sour orchard"),
            ("A", "X", "x2", "s000", "banana yellow fruit tropical"),
            ("A", "Y", "y1", "s000", "carrot root vegetable orange"),
            ("B", "Z", "z1", "s000", "river flows into the sea delta"),
            ("B", "Z", "z1", "s000", "mountain river valley stream water"),
            ("B", "Z", "z2", "s000", "desert sand dune dry heat"),
        ];
        let mut s = String::new();
        for (i, (a, b, c, sh, t)) in docs.iter().enumerate() {
            let shard = format!("{a}/{b}/{c}/{sh}");
            s.push_str(
                &serde_json::json!({"id": 100 + i, "l1": a, "l2": b, "l3": c, "shard": shard, "text": t}).to_string(),
            );
            s.push('\n');
        }
        std::fs::write(d.join("corpus.jsonl"), s).unwrap();
        build(&d.join("corpus.jsonl"), &d.join("store"), 4).unwrap();
        d.join("store")
    }

    fn roots(dir: &Path) -> Vec<(String, String)> {
        list_parts(dir)
            .unwrap()
            .into_iter()
            .map(|n| {
                let r = PartitionReader::open(&dir.join("parts").join(&n))
                    .unwrap()
                    .manifest()
                    .root
                    .clone();
                (n, r)
            })
            .collect()
    }

    fn found(st: &Store, q: &str) -> Vec<u64> {
        st.query(q, 64, 3, 64, true).matches.iter().map(|m| m.id).collect()
    }

    #[test]
    fn edit_log_chains_and_detects_changes() {
        let dir = store("log");
        let mut st = Store::open(&dir, 64).unwrap();
        let t = st.teach("A/X/x1", "plum tree fruit", None).unwrap();
        st.forget(t.id).unwrap();
        st.forget(104).unwrap();
        drop(st);
        compact(&dir, false).unwrap();
        let r = read_log(&dir, 10).unwrap();
        assert!(r.chain_ok, "{r:?}");
        assert_eq!(
            (r.entries, r.teach, r.forget, r.compact, r.uncommitted),
            (4, 1, 2, 1, 0)
        );
        assert_eq!(r.tail[0].prev, LOG_GENESIS);
        assert_eq!(r.tail[1].text_sha256, Some(hex(&Sha256::digest(b"plum tree fruit"))));
        // No document text in the log, only hashes.
        let raw = std::fs::read_to_string(dir.join(LOG_FILE)).unwrap();
        assert!(!raw.contains("plum") && !raw.contains("river"));
        // A changed middle entry breaks the chain; the store still edits (the tail is intact) and says so on read.
        let changed = raw.replacen("\"op\":\"forget\"", "\"op\":\"teach\"", 1);
        std::fs::write(dir.join(LOG_FILE), &changed).unwrap();
        let r = read_log(&dir, 10).unwrap();
        assert_eq!((r.chain_ok, r.first_bad_line), (false, Some(2)));
        // A damaged last entry stops edits instead of starting a new chain.
        let mut lines: Vec<&str> = raw.lines().collect();
        let bad = lines[3].replace("\"words\":0", "\"words\":1");
        lines[3] = &bad;
        std::fs::write(dir.join(LOG_FILE), lines.join("\n") + "\n").unwrap();
        let mut st = Store::open(&dir, 64).unwrap();
        let e = st.teach("A/X/x1", "another plum", None).unwrap_err();
        assert!(e.contains("edit log"), "{e}");
    }

    const PROBES: [&str; 4] = ["apple orchard", "river delta water", "purple plum fruit", "sand heat"];

    fn scores(st: &Store) -> Vec<Vec<f64>> {
        PROBES.iter().map(|q| st.index.leaf_log_scores(q)).collect()
    }

    #[test]
    fn teach_then_forget_is_exact_and_survives_reopen() {
        let dir = store("exact");
        let before_roots = roots(&dir);
        let mut st = Store::open(&dir, 64).unwrap();
        let before = scores(&st);
        let t = st.teach("A/X/x1", "purple plum fruit juicy orchard", None).unwrap();
        assert_eq!((t.id, t.op.as_str(), t.new_partition), (107, "teach", false));
        assert_eq!(found(&st, "purple plum"), vec![107]);
        // Reopened from the files: same answers and bit-identical scores as the edited handle.
        let re = Store::open(&dir, 64).unwrap();
        assert_eq!(found(&re, "purple plum"), vec![107]);
        assert_eq!(scores(&re), scores(&st));
        assert_ne!(scores(&st), before);
        let f = st.forget(107).unwrap();
        assert_eq!((f.op.as_str(), f.generation), ("forget", 2));
        assert!(found(&st, "purple plum").is_empty());
        // Exact: same partition bytes (roots) and the same routing scores, in memory and after reopening.
        assert_eq!(roots(&dir), before_roots);
        assert_eq!(scores(&st), before);
        let re = Store::open(&dir, 64).unwrap();
        assert_eq!(scores(&re), before);
        assert!(found(&re, "purple plum").is_empty());
        assert_eq!(re.generation(), 2);
    }

    #[test]
    fn forget_base_new_topic_sliced_overrides_and_compact() {
        let dir = store("compact");
        crate::sliced::build(&dir, 4).unwrap();
        let mut st = Store::open(&dir, 64).unwrap();
        assert_eq!(st.sliced, "ram");
        assert_eq!(found(&st, "red apple"), vec![100]);
        st.forget(100).unwrap();
        assert!(found(&st, "red apple").is_empty());
        let t = st.teach("C/W/w1", "glacier ice cold north wind", Some(500)).unwrap();
        assert!(t.new_partition);
        assert_eq!(t.shard, "C/W/w1/n000006");
        assert_eq!(found(&st, "glacier ice"), vec![500]);
        // Reopen: the sliced file still matches the base state; edited and new partitions use their own sketch.
        let re = Store::open(&dir, 64).unwrap();
        assert_eq!(re.sliced, "ram");
        assert_eq!(found(&re, "glacier ice"), vec![500]);
        assert!(found(&re, "red apple").is_empty());
        assert_eq!(found(&re, "green apple"), vec![101]);
        // The sliced sketch cannot be rebuilt over edits; compact folds them and rebuilds it.
        std::fs::remove_file(dir.join(sliced::SLICED_FILE)).unwrap();
        assert!(crate::sliced::build(&dir, 4).unwrap_err().contains("compact"));
        crate::sliced::build(&dir, 4).unwrap_err();
        let before = scores(&re);
        let c = compact(&dir, true).unwrap();
        assert!(c.compacted && !c.resliced && c.documents == 7 && c.topics == 6);
        assert!(!dir.join(EDITS_FILE).exists());
        crate::sliced::build(&dir, 4).unwrap();
        let mut re = Store::open(&dir, 64).unwrap();
        assert_eq!(re.sliced, "ram");
        assert_eq!(found(&re, "glacier ice"), vec![500]);
        assert!(found(&re, "red apple").is_empty());
        assert_eq!(scores(&re), before);
        // Generations continue after compaction, and the rewritten id index knows the taught document.
        assert_eq!(re.generation(), 2);
        assert_eq!(re.forget(500).unwrap().generation, 3);
        assert_eq!(
            re.teach("A/X/x1", "red apple fruit sweet orchard", Some(100))
                .unwrap()
                .id,
            100
        );
        assert_eq!(compact(&dir, true).unwrap().generation, 4);
        assert!(index_ids(&dir).is_ok());
    }

    #[test]
    fn crash_after_commit_rolls_forward_and_damage_is_refused() {
        let dir = store("crash");
        let p = dir.join("parts").join("p000000.nxdbp");
        let old = std::fs::read(&p).unwrap();
        let mut st = Store::open(&dir, 64).unwrap();
        let t = st.teach("A/X/x1", "purple plum fruit juicy orchard", None).unwrap();
        assert_eq!(t.partition, "p000000.nxdbp");
        drop(st);
        // Crash after the commit, before the rename: the new file is still `.next`, the old one in place.
        std::fs::rename(&p, next_of(&p)).unwrap();
        std::fs::write(&p, &old).unwrap();
        let st = Store::open(&dir, 64).unwrap();
        assert_eq!(found(&st, "purple plum"), vec![107]);
        assert!(!next_of(&p).exists());
        // Damage: an edited partition with another root and no finished copy is refused, not guessed.
        std::fs::write(&p, &old).unwrap();
        assert!(Store::open(&dir, 64).err().unwrap().contains("damaged"));
    }

    #[test]
    fn duplicate_text_is_not_stored_twice_in_one_topic() {
        // NXDB-37: catdb's rule, the same text twice in one topic changes nothing; elsewhere it is a new document.
        let dir = store("dedupe");
        let mut st = Store::open(&dir, 64).unwrap();
        // A text already in the built store (id 100, topic A/X/x1), taught again: nothing written.
        let (r0, g0) = (roots(&dir), st.generation());
        let rep = st.teach("A/X/x1", "red apple fruit sweet orchard", Some(900)).unwrap();
        assert_eq!(rep.duplicate_of, Some(100));
        assert_eq!((rep.id, rep.generation, st.generation()), (100, g0, g0));
        assert_eq!(roots(&dir), r0);
        assert!(!dir.join(EDITS_FILE).exists() && read_log(&dir, 0).unwrap().entries == 0);
        assert_eq!(st.doc_location(900), None);
        // The same text in another topic is a new document; a near copy (one byte differs) is too.
        let other = st.teach("A/X/x2", "red apple fruit sweet orchard", None).unwrap();
        assert_eq!(other.duplicate_of, None);
        let near = st.teach("A/X/x1", "red apple fruit sweet orchard.", None).unwrap();
        assert_eq!(near.duplicate_of, None);
        // A new text taught twice (also a one-word text: every partition of the topic is a candidate), across a
        // reopen (sketches and edits come from the files).
        let first = st.teach("A/Y/y1", "parsnip winter root", None).unwrap();
        let one = st.teach("A/Y/y1", "kohlrabi", None).unwrap();
        let mut st = Store::open(&dir, 64).unwrap();
        let g = st.generation();
        assert_eq!(
            st.teach("A/Y/y1", "parsnip winter root", None).unwrap().duplicate_of,
            Some(first.id)
        );
        assert_eq!(st.teach("A/Y/y1", "kohlrabi", None).unwrap().duplicate_of, Some(one.id));
        assert_eq!(st.generation(), g);
        // After forgetting it, the text can be taught again.
        st.forget(first.id).unwrap();
        let again = st.teach("A/Y/y1", "parsnip winter root", None).unwrap();
        assert_eq!(again.duplicate_of, None);
        assert_ne!(again.id, first.id);
        // The same with the sketches over the RAM cap (topics-only routing): candidates come from the topic alone.
        let mut st0 = Store::open(&dir, 0).unwrap();
        assert_eq!(
            st0.teach("A/Y/y1", "parsnip winter root", None).unwrap().duplicate_of,
            Some(again.id)
        );
        // A damaged partition of the topic stops the teach instead of hiding a duplicate.
        let p = st0.index.by_leaf[st0.index.leaf_index("B/Z/z2").unwrap()][0];
        let f = st0.files[p].clone();
        let mut b = std::fs::read(&f).unwrap();
        let at = b.windows(6).position(|w| w == b"desert").unwrap();
        b[at] ^= 0x20;
        std::fs::write(&f, b).unwrap();
        assert!(st0
            .teach("B/Z/z2", "desert sand dune dry heat", None)
            .unwrap_err()
            .contains("failed its check"));
    }

    #[test]
    fn topics_from_one_to_six_levels() {
        // NXDB-37: topics of 1 to 6 levels in the corpus (`topic` field beside l1/l2/l3) and through teach.
        let d = tmp("depth");
        let docs = [
            (r#""topic":"Solo""#, "Solo/s000", "lonely lighthouse keeper tide"),
            (r#""topic":"Two/Levels""#, "Two/Levels/s000", "violin bow rosin string"),
            (
                r#""topic":"Deep/A/B/C/D/E""#,
                "Deep/A/B/C/D/E/s000",
                "quasar redshift telescope galaxy",
            ),
            (
                r#""topic":"Deep/A/B/C""#,
                "Deep/A/B/C/s000",
                "glacier moraine ice valley",
            ),
            (
                r#""l1":"Old","l2":"Three","l3":"Form""#,
                "Old/Three/Form/s000",
                "copper kettle stove tea",
            ),
        ];
        let mut s = String::new();
        for (i, (t, sh, x)) in docs.iter().enumerate() {
            s.push_str(&format!(
                "{{\"id\":{},{t},\"shard\":\"{sh}\",\"text\":\"{x}\"}}\n",
                10 + i
            ));
        }
        std::fs::write(d.join("corpus.jsonl"), &s).unwrap();
        build(&d.join("corpus.jsonl"), &d.join("store"), 4).unwrap();
        let dir = d.join("store");
        let mut st = Store::open(&dir, 64).unwrap();
        assert_eq!(found(&st, "quasar redshift telescope"), vec![12]);
        assert_eq!(found(&st, "lonely lighthouse keeper"), vec![10]);
        // Flat posterior picks the deep topic; the beam reaches it too.
        let deep = st.index.leaf_index("Deep/A/B/C/D/E").unwrap();
        let post = st.index.leaf_posterior("quasar galaxy");
        let best = (0..post.len()).max_by(|a, b| post[*a].total_cmp(&post[*b])).unwrap();
        assert_eq!(best, deep);
        assert!(st.index.beam("quasar galaxy", 0.5).iter().any(|(l, _)| *l == deep));
        assert!(st
            .index
            .beam("lonely lighthouse", 0.5)
            .iter()
            .any(|(l, _)| st.index.leaves[*l] == "Solo"));
        // Teach into a new five-level topic, found at once and after a reopen and a compaction.
        let t = st.teach("Deep/A/B/C/D", "nebula dust cloud stars", None).unwrap();
        assert!(t.shard.starts_with("Deep/A/B/C/D/n"));
        assert_eq!(found(&st, "nebula dust cloud"), vec![t.id]);
        compact(&dir, false).unwrap();
        let st = Store::open(&dir, 64).unwrap();
        assert_eq!(found(&st, "nebula dust cloud"), vec![t.id]);
        assert_eq!(st.index.leaves.len(), 6);
        // Corpus refusals: seven levels, an empty level, both topic forms, or a partial l1/l2/l3.
        for bad in [
            r#"{"topic":"A/B/C/D/E/F/G","shard":"A/B/C/D/E/F/G/s0","text":"x y"}"#,
            r#"{"topic":"A//B","shard":"A//B/s0","text":"x y"}"#,
            r#"{"topic":"A/B/C","l1":"A","l2":"B","l3":"C","shard":"A/B/C/s0","text":"x y"}"#,
            r#"{"l1":"A","l2":"B","shard":"A/B/s0","text":"x y"}"#,
        ] {
            std::fs::write(d.join("bad.jsonl"), format!("{bad}\n")).unwrap();
            let _ = std::fs::remove_dir_all(d.join("bad"));
            assert!(build(&d.join("bad.jsonl"), &d.join("bad"), 4).is_err(), "{bad}");
        }
    }

    #[test]
    fn refusals_and_two_writers() {
        let dir = store("refuse");
        let mut a = Store::open(&dir, 64).unwrap();
        let mut b = Store::open(&dir, 64).unwrap();
        // NXDB-37: 1 to 6 non-empty levels; a seventh level, an empty level or a dot is refused.
        assert!(a
            .teach("A/B/C/D/E/F/G", "seven levels", None)
            .unwrap_err()
            .contains("1 to 6 levels"));
        for bad in ["A//X", "/A/X", "A/X/", ""] {
            assert!(a.teach(bad, "empty level", None).is_err(), "{bad}");
        }
        assert!(a.teach("A/X/../y", "dots", None).is_err());
        assert!(a.teach("A/X/x1", "", None).is_err());
        assert!(a.teach("A/X/x1", "!!! ---", None).unwrap_err().contains("no words"));
        assert!(a.teach("A/X/x1", &"a ".repeat(40_000), None).is_err());
        assert!(a
            .teach("A/X/x1", "duplicate id", Some(103))
            .unwrap_err()
            .contains("already exists"));
        assert!(a.forget(999).unwrap_err().contains("no document"));
        a.teach("A/X/x1", "first writer wins", None).unwrap();
        // The second handle opened before that edit: it must not write over it.
        assert!(b
            .teach("A/X/x1", "second writer", None)
            .unwrap_err()
            .contains("changed since it was opened"));
        assert!(b.forget(101).is_err());
        assert!(index_ids(&dir).unwrap_err().contains("compact"));
        // Edits file damaged on disk: refused at open.
        let e = dir.join(EDITS_FILE);
        let mut bytes = std::fs::read(&e).unwrap();
        let n = bytes.windows(9).position(|w| w == b"\"next_id\"").unwrap();
        bytes[n + 1] ^= 1;
        std::fs::write(&e, bytes).unwrap();
        assert!(Store::open(&dir, 64).is_err());
    }

    #[test]
    fn stores_without_id_index_get_one() {
        let dir = store("ids");
        std::fs::remove_file(dir.join(IDS_FILE)).unwrap();
        let mut st = Store::open(&dir, 64).unwrap();
        assert!(st.forget(100).unwrap_err().contains("index-ids"));
        let r = index_ids(&dir).unwrap();
        assert_eq!((r.documents, r.partitions), (7, 6));
        let mut st = Store::open(&dir, 64).unwrap();
        st.forget(100).unwrap();
        assert!(found(&st, "red apple").is_empty());
    }
}

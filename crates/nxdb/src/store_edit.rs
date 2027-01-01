// =============================================================================
// File: crates/nxdb/src/store_edit.rs   (module `store::edit`)
// Purpose: Teach and forget one document in a routed store (plan row NXDB-35), the capability catdb had and NXDB
//          lacked (NXDB-34 head-to-head). Partitions stay immutable, signed-able files; an edit replaces ONE partition
//          copy-on-write and records the net change since the router was last written. NXDB-38e: the change is
//          appended to `edits.journal` (only what this commit changed), and the journal is folded into the
//          `edits.nxdbp` checkpoint once it outgrows it, so a commit no longer rewrites every earlier edit:
//            * teach: append the document to the topic's smallest partition (or start a new one past 64 KiB),
//              rebuild that partition's sketch, add the words to the topic counts;
//            * forget: remove the document's line from its partition, rebuild the sketch, subtract the words;
//            * compact: fold the edits into router.nxdbp and the id index, delete edits.nxdbp and edits.journal,
//              rebuild the sliced sketch;
//            * index-ids: write the document id index for a store built before NXDB-35.
//          Exactness: the topic models are updated with integer counts (router.rs `apply_doc`), so teach + forget
//          of a document leaves every routing score bit-identical, and the partition it touched is rewritten to the
//          same bytes and Merkle root (same lines, same sketch, same writer).
//
//          Files (store folder):
//            edits.nxdbp   checkpoint: segment `router/edits` (meta, JSON head) + the word count changes; attrs
//                          store_format, edits_format, generation, base_router_root. Written now: nxdb-edits-v4
//                          (NXDB-38j: segment `router/edit-table`, an `NXDBEWT2` edit word table with stored
//                          totals, 64 KiB chunks, read per block by a full open; each `parts` entry records its
//                          sketch's place and SHA-256). v1 (words in the JSON), v2 (`router/edit-words`) and v3
//                          (`NXDBEWT1` table) are still read and are folded into v4 by the next edit.
//            edits.journal NXDB-38e: hash-chained records of the edits made after the checkpoint (store_journal.rs)
//            ids.nxdbp     segment `index/ids` (table): 12-byte records (id u64 LE, partition number u32 LE), sorted,
//                          unique; attrs store_format, ids_format, router_root, partitions
//            edit.lock     advisory lock file (one writer at a time)
//            edits-log.jsonl  append-only, hash-chained log of every edit and compaction (NXDB-35b audit trail)
//            parts/pNNNNNN.nxdbp.next, edits.nxdbp.next, router.nxdbp.next, ids.nxdbp.next, .edits.journal.tmp-*:
//                          files being written
//
// Inputs:  document text and topic from the operator or an agent (untrusted), store files (untrusted: every read is
//          chunk-verified, the edits JSON is schema-checked with unknown keys refused).
// Outputs: replaced partition files, edits / ids / router files, edit reports (JSON-serialisable).
// Security controls:
//   - One writer at a time: an OS advisory lock on `edit.lock` (std File::try_lock); an editor also refuses to write
//     when the store changed since it opened it (router root or edits generation differ), so two processes never
//     overwrite each other's edits (CWE-362, CWE-367).
//   - Commit order: new partition written and synced as `.next`; the edit's record appended to `edits.journal` and
//     fdatasync'd (the commit point; each record carries the SHA-256 of its parts and a digest chained to the
//     record before it and to the checkpoint or router it extends); then the partition renamed over the old one
//     and the folder synced. A last record cut short by a crash is not committed and is cut by the next append; a
//     bad record with bytes after it, or a journal that does not extend the edits in force, is refused. A fold
//     writes the merged checkpoint through `create_replacing` (synced, renamed) before it removes the journal.
//     `open` checks every edited partition's root against the committed edits: a crash after the commit is
//     finished from the `.next` file, anything else is refused, never guessed (NIST SI-7, CWE-345, CWE-662).
//   - NXDB-37: teach refuses to store the same text twice in one topic (catdb's rule): the candidates are the
//     topic's partitions whose word-pair sketch holds the text's first word pairs (no false negatives), and their
//     verified documents are compared byte for byte; a partition that fails its check stops the teach instead of
//     being skipped (fail closed, CWE-345).
//   - Caps before work: document text 64 KiB, topic names allow-listed with 1 to 6 levels (NXDB-37), edits file
//     256 MiB, journal 64 MiB (record head 16 MiB, words 32 MiB), id index 1 GiB, partition documents 1 GiB
//     (CWE-20, CWE-400); integer counts are checked so a forget
//     can never drive a count below zero (CWE-191).
//   - File names come from the allow-listed `pNNNNNN.nxdbp` pattern only, never from file contents (CWE-22).
//   - Every teach, forget and compaction is appended to `edits-log.jsonl` before its commit, with a UTC time, the
//     text's SHA-256 (never the text) and a SHA-256 chain over the previous entry, so removals stay accountable and
//     a changed or deleted entry is detected by `nxdb store log` (NIST AU-2, AU-9, AU-10; CWE-117 n/a: JSON only).
//   - Forget removes the text from the live partition file at once (the old file is replaced) and removes an older
//     copy on the warm tier; sealed archives and an unreachable warm folder are named in the report (CWE-212). The
//     document's words, without order, stay in the edits files (and for a built document in the router) until
//     `store compact`. On SSDs and copy-on-write file systems old blocks may survive until the device reuses them,
//     as with any file deletion.
// Dependencies: partition.rs, router.rs, sliced.rs, store_journal.rs, std (File::try_lock, Rust >= 1.89);
//               serde / serde_json (pinned).
// =============================================================================

use super::journal;
use super::{
    is_part_file, list_parts, parse_hashes, part_file, push_hash, read_segment, text_key, write_part,
    write_part_sketched, DocLine, Store, HASHES_SCHEME, HASHES_SEGMENT, MAX_DOCS_BYTES, STORE_FORMAT,
};
use crate::edit_table::EditTable;
use crate::partition::{hex, PartitionReader, PartitionWriter, SegmentKind};
use crate::router::{self, bigram_bytes, tokens, valid_name, valid_topic, Index, PartitionInfo};
use crate::sliced::{self, SlicedUse};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap};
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
/// Edits checkpoint format written now (NXDB-38j: head JSON + word-major edit word table `NXDBEWT2`, with its
/// stored totals, in 64 KiB chunks so an open reads only the blocks its lookups need; the journal holds later
/// edits, also as `NXDBEWT2` tables).
pub const EDITS_FORMAT: &str = "nxdb-edits-v4";
/// NXDB-38h checkpoint format (table `NXDBEWT1`, 1 MiB chunks): still read (decoded whole), replaced by v4 at the
/// next edit.
pub const EDITS_FORMAT_V3: &str = "nxdb-edits-v3";
/// NXDB-38e checkpoint format (topic-major word count segment): still read, replaced by v3 at the next fold.
pub const EDITS_FORMAT_V2: &str = "nxdb-edits-v2";
/// Edits file format before NXDB-38e (word counts in the JSON): still read, replaced at the next edit.
pub const EDITS_FORMAT_V1: &str = "nxdb-edits-v1";
/// NXDB-38e: v2 checkpoint segment holding the merged word count changes, topic-major (read only).
const WORDS_SEGMENT: &str = "router/edit-words";
/// NXDB-38h: v3 / v4 checkpoint segment holding the merged word count changes as an edit word table (edit_table.rs).
const TABLE_SEGMENT: &str = "router/edit-table";
/// Scheme attribute of the table segment written now (NXDB-38j: `NXDBEWT2`; v3 files say `nxdb-ewt-v1`).
const TABLE_SCHEME: &str = "nxdb-ewt-v2";
/// NXDB-38e: the journal is folded into a new checkpoint once it holds more bytes than the checkpoint's word
/// segment and at least this many (small in tests, so folds happen there too).
#[cfg(not(test))]
const FOLD_MIN_BYTES: u64 = 256 * 1024;
#[cfg(test)]
const FOLD_MIN_BYTES: u64 = 4 * 1024;
/// Id index format label.
pub const IDS_FORMAT: &str = "nxdb-ids-v1";
/// Largest document taught at once.
pub const MAX_TEXT_BYTES: usize = 64 * 1024;
/// NXDB-38: longest document source (citation label: a link up to 2,048 bytes plus `#part-N`, or a file name).
pub const MAX_SOURCE_BYTES: usize = 4096;
/// Teach appends to a topic's smallest partition while its documents are under this size, else starts a new one.
/// NXDB-38e: 64 KiB (was 512 KiB). Every teach rewrites its partition whole (copy-on-write), and a one-shot compose
/// of a learned page reads and checks its whole partition, so small learned partitions are faster on both paths
/// (measured in docs/research/nxdb38e-commit-journal.md).
/// Built partitions (often larger than this) are no longer appended to; they keep their size.
pub const MAX_APPEND_BYTES: u64 = 64 * 1024;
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
    lock_once_within(dir, LOCK_WAIT)
}

/// [`lock_once`], waiting at most `wait` for another editor (zero: one try). For writes that can be left out or done
/// later, such as use counts: they must not hold up an answer.
pub(crate) fn lock_once_within(dir: &Path, wait: Duration) -> Result<Option<EditLock>, String> {
    if holds_lock(dir) {
        Ok(None)
    } else {
        lock_within(dir, wait).map(Some)
    }
}

/// What an edit answers when another program still holds the edit lock after the wait. Nothing was changed.
pub(crate) const STORE_BUSY: &str = "another process is editing this store; try again";

/// Takes the store's edit lock, waiting up to 5 s for another editor.
pub(crate) fn lock(dir: &Path) -> Result<EditLock, String> {
    lock_within(dir, LOCK_WAIT)
}

/// Takes the store's edit lock, waiting at most `wait` for another editor.
///
/// Security: an advisory OS lock (flock / LockFileEx) is released by the OS when the holder dies, so a crash never
/// leaves the store locked (CWE-667); the lock file holds no data.
fn lock_within(dir: &Path, wait: Duration) -> Result<EditLock, String> {
    let f = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join(LOCK_FILE))
        .map_err(|_| match dir.join("router.nxdbp").is_file() {
            true => "cannot open the store's edit lock (is the folder writable?)".to_string(),
            false => super::NO_STORE.to_string(),
        })?;
    let t0 = Instant::now();
    loop {
        match f.try_lock() {
            Ok(()) => {
                HOLDS_LOCK.with(|h| *h.borrow_mut() = Some(dir.to_path_buf()));
                return Ok(EditLock { _file: f });
            }
            Err(TryLockError::WouldBlock) if t0.elapsed() < wait => std::thread::sleep(Duration::from_millis(5)),
            Err(TryLockError::WouldBlock) => return Err(STORE_BUSY.into()),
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

pub(super) fn rename_replace(from: &Path, to: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        // On Windows, AV/indexer or a just-closed handle can briefly hold a newly written `.next` file,
        // causing `MoveFileExW` to return `PermissionDenied` or sharing violation (OS error 32/5).
        for attempt in 0..25 {
            match std::fs::rename(from, to) {
                Ok(()) => return Ok(()),
                Err(e)
                    if (e.kind() == std::io::ErrorKind::PermissionDenied
                        || matches!(e.raw_os_error(), Some(5) | Some(32)))
                        && attempt < 24 =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                Err(_) => return Err("cannot replace the file".to_string()),
            }
        }
        Err("cannot replace the file".to_string())
    }
    #[cfg(not(windows))]
    {
        std::fs::rename(from, to).map_err(|_| "cannot replace the file".to_string())
    }
}

/// NXDB-38b: moves `path.next` over `path` AFTER its edit committed, without syncing the folder: if a crash loses
/// the rename, the committed edits still name the new root and `open` (or the research lookup's slow path) finishes
/// it from the `.next` file (`roll_forward`), so the sync bought nothing but 0.3-0.5 ms per edit.
fn publish_committed(path: &Path) -> Result<(), String> {
    // SECURITY: atomic replace (CWE-367); durability comes from the commit, not from this rename (CWE-662).
    rename_replace(&next_of(path), path)
}

/// Moves `path.next` over `path` and syncs the folder.
pub(super) fn publish_next(path: &Path) -> Result<(), String> {
    // SECURITY: rename replaces the old file in one step (POSIX rename / MoveFileEx REPLACE_EXISTING), so a reader
    // sees either the old or the new partition, never a mix (CWE-367).
    rename_replace(&next_of(path), path)?;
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

/// One edit to log (NXDB-35b fields; NXDB-38b: a batch teach logs one item per document in one append).
struct LogItem<'a> {
    op: &'a str,
    generation: u64,
    id: Option<u64>,
    leaf: Option<&'a str>,
    partition: Option<&'a str>,
    /// Root of the partition (router for compact) after the edit; for a batch teach, after the whole batch.
    root: &'a str,
    text: Option<&'a str>,
    words: u64,
}

/// Appends one entry (chained to the current last one) and syncs it. Called under the edit lock, before the commit.
/// Returns the bytes written.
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
) -> Result<u64, String> {
    log_append_many(
        dir,
        &[LogItem {
            op,
            generation,
            id,
            leaf,
            partition,
            root,
            text,
            words,
        }],
    )
}

/// Appends entries in order, each chained to the one before, with ONE write and ONE sync (NXDB-38b: a 120-part
/// import costs one log sync, not 120). Called under the edit lock, before the commit. Returns the bytes written.
///
/// Security: same entries as one-at-a-time appends (hash chain, text SHA-256 only, NIST AU-2 / AU-10); a crash
/// mid-write leaves a torn last line, which `log_tail` refuses (edits stop until `nxdb store log` is checked). A last
/// line that is whole but lost its line end gets one, so that the next entry is not glued to it (NIST AU-9).
fn log_append_many(dir: &Path, items: &[LogItem<'_>]) -> Result<u64, String> {
    let mut tail = log_tail(dir)?;
    let mut line = Vec::new();
    for it in items {
        let mut e = LogEntry {
            seq: tail.as_ref().map_or(0, |t| t.seq + 1),
            unix_ms: crate::sign::now_ms(),
            op: it.op.into(),
            generation: it.generation,
            id: it.id,
            leaf: it.leaf.map(str::to_string),
            partition: it.partition.map(str::to_string),
            root: it.root.into(),
            text_sha256: it.text.map(|t| hex(&Sha256::digest(t.as_bytes()))),
            words: it.words,
            prev: tail.take().map_or_else(|| LOG_GENESIS.to_string(), |t| t.hash),
            hash: String::new(),
        };
        e.hash = log_hash(&e);
        line.extend(serde_json::to_vec(&e).map_err(|_| "cannot encode a log entry".to_string())?);
        line.push(b'\n');
        tail = Some(e);
    }
    let mut f = OpenOptions::new()
        .create(true)
        .read(true)
        .append(true)
        .open(dir.join(LOG_FILE))
        .map_err(|_| "cannot open the edit log for appending".to_string())?;
    if crate::audit_chain::lacks_line_end(&mut f).map_err(|_| "cannot read the edit log".to_string())? {
        line.insert(0, b'\n');
    }
    f.write_all(&line)
        .and_then(|_| f.sync_data())
        .map_err(|_| "cannot write the edit log".to_string())?;
    Ok(line.len() as u64)
}

/// True when the edit log shows that `text` first came into the store by a teach after the last compaction. False when
/// that is not certain: no log, a damaged one, or a text that was already in the store before (also when it was
/// forgotten and taught again since).
///
/// Cost: one pass over the log (a text search per line, one line parsed), only for a forget of a document that was
/// taught since the last compaction.
fn first_taught_since_compact(dir: &Path, text: &str) -> bool {
    use std::io::BufRead;
    let sha = hex(&Sha256::digest(text.as_bytes()));
    let Ok(f) = File::open(dir.join(LOG_FILE)) else {
        return false;
    };
    // SECURITY: same cap as `read_log` (CWE-400).
    if f.metadata().map_or(true, |m| m.len() > MAX_LOG_BYTES) {
        return false;
    }
    let mut seen = false;
    for line in std::io::BufReader::new(f).lines() {
        let Ok(line) = line else {
            return false;
        };
        // In a topic name the quotes would be escaped, so this text can only be the entry's own field.
        if line.contains(r#""op":"compact""#) {
            if seen {
                return false;
            }
        } else if !seen && line.contains(&sha) {
            let e = serde_json::from_str::<LogEntry>(&line).ok();
            if e.is_none_or(|e| e.op != "teach" || e.text_sha256.as_deref() != Some(&sha)) {
                return false;
            }
            seen = true;
        }
    }
    seen
}

/// The state of a store that its edit log is compared with.
struct InForce {
    /// Edits the store has had.
    generation: u64,
    /// Root of router.nxdbp.
    router_root: String,
    /// The generation the last compaction folded into the router. None: never compacted.
    folded: Option<u64>,
    /// New root of every partition that an edit since the last compaction changed.
    parts: BTreeMap<String, String>,
    stamp: Option<super::StateStamp>,
}

impl InForce {
    /// Reads the state of the store at `dir`. None: no store, or its state cannot be read.
    fn read(dir: &Path) -> Option<InForce> {
        let read = |stamp| {
            let r = PartitionReader::open(&dir.join("router.nxdbp")).ok()?;
            let folded = r
                .manifest()
                .attrs
                .get("edits_generation")
                .and_then(|g| g.parse::<u64>().ok());
            let router_root = r.manifest().root.clone();
            let edits = Edits::load_for(dir, &router_root, folded).ok()?;
            Some(InForce {
                generation: edits.as_ref().map_or(folded.unwrap_or(0), |e| e.generation),
                router_root,
                folded,
                parts: edits.map_or_else(BTreeMap::new, |e| {
                    e.parts.into_iter().map(|(name, p)| (name, p.root)).collect()
                }),
                stamp,
            })
        };
        // Several files make up one state: read again when another program changed them meanwhile (bounded, CWE-400).
        for _ in 0..3 {
            let before = super::state_stamp(dir);
            let state = read(before);
            if super::state_stamp(dir) == before {
                return state;
            }
        }
        None
    }
}

/// Follows the generations that the log's entries name. A teach or a forget names the one it makes, one more than
/// before; a compaction names the one it folded. So a jump shows edits without an entry, and a step back shows an edit
/// that never took effect: its number was used again.
///
/// Security: the hash chain covers only the lines that are there. The store knows how many edits it has had, which root
/// the last one gave its partition and which root the last compaction gave the router. That shows lines cut off the end, or
/// a deleted log (NIST AU-9, CWE-778).
#[derive(Default)]
struct Logged {
    /// The store, read BEFORE the log: an entry is written before its edit takes effect, so a program that edits meanwhile
    /// never looks like a missing entry. None: it could not be read.
    state: Option<InForce>,
    entries: u64,
    /// Generation that the last compaction named (0: none yet).
    folded: u64,
    /// Edits made before the first entry.
    before: u64,
    /// Edits after the first entry that no entry names.
    missing: u64,
    /// The teaches and forgets still in force: (place in the log, generation), the generations rising.
    live: Vec<(u64, u64)>,
    /// Places of the entries whose edit never took effect.
    dropped: Vec<u64>,
    /// Partition and root in the last entry that names the generation the store has now.
    newest: Option<(String, String)>,
    /// The log names the compaction that wrote the router in force.
    router_named: bool,
}

impl Logged {
    fn new(dir: &Path) -> Logged {
        Logged {
            state: InForce::read(dir),
            ..Default::default()
        }
    }

    /// Entries above generation `g` did not take effect.
    fn drop_above(&mut self, g: u64) {
        while let Some((at, _)) = self.live.pop_if(|(_, x)| *x > g) {
            self.dropped.push(at);
        }
    }

    /// The generation the entries read so far lead to.
    fn last(&self) -> u64 {
        self.live.last().map_or(0, |(_, g)| *g).max(self.folded)
    }

    fn entry(&mut self, e: &LogEntry) {
        let edit = e.op != "compact";
        // The store was at this generation when the entry was written: an entry that names a higher one was the entry of an
        // edit that a crash cut short.
        let at = e.generation.saturating_sub(u64::from(edit));
        self.drop_above(at);
        self.folded = self.folded.min(at);
        let jump = at - self.last();
        match self.entries {
            0 => self.before = jump,
            _ => self.missing = self.missing.saturating_add(jump),
        }
        if edit {
            self.live.push((self.entries, e.generation));
            if self.state.as_ref().is_some_and(|s| s.generation == e.generation) {
                self.newest = e.partition.clone().map(|p| (p, e.root.clone()));
            }
        } else {
            self.folded = e.generation;
            self.router_named |= self.state.as_ref().is_some_and(|s| s.router_root == e.root);
        }
        self.entries += 1;
    }

    /// (edits before the first entry, edits and compactions that should have an entry and have none), once the whole log
    /// is read. The second is None when the state of the store could not be read, so that there was nothing to compare.
    ///
    /// A store that came from a snapshot has no log of the edits made before: those are not missing.
    fn finish(&mut self, dir: &Path) -> (u64, Option<u64>) {
        let Some(s) = self.state.take() else {
            return (self.before, None);
        };
        // An edit that took effect while the log was read is no crash.
        let now = match super::state_stamp(dir) == s.stamp {
            true => s.generation,
            false => InForce::read(dir).map_or(u64::MAX, |n| n.generation),
        };
        self.drop_above(now);
        let origin = crate::snapshot::origin(dir);
        let mut missing = self.missing;
        if self.entries == 0 {
            self.before = s.generation;
        } else {
            let gap = s.generation.saturating_sub(self.last());
            missing = missing.saturating_add(gap);
            // The numbers fit, but the entry with the store's number is not the edit the store has: entries of a crash took
            // the place of lines that were cut off.
            let other = |(p, root): &(String, String)| s.parts.get(p) != Some(root);
            if gap == 0 && s.generation > s.folded.unwrap_or(0) && self.newest.as_ref().is_some_and(other) {
                missing = missing.saturating_add(1);
            }
            let from_snapshot = origin.as_ref().is_some_and(|o| o.router_root == s.router_root);
            if s.folded.is_some() && !self.router_named && !from_snapshot {
                missing = missing.saturating_add(1);
            }
        }
        // SECURITY: only what the snapshot itself vouches for is excused. A file of that name that does not open, or that is
        // of another state, excuses nothing (CWE-345).
        let excused = match origin {
            None => 0,
            Some(o) => match o.generation {
                Some(g) => g,
                // A snapshot made before 2026-12-26 does not name its generation. Its router does, while it is in force.
                None if o.router_root == s.router_root => s.folded.unwrap_or(0),
                None if self.entries == 0 => 0,
                None => self.before,
            },
        };
        (
            self.before,
            Some(missing.saturating_add(self.before.saturating_sub(excused))),
        )
    }
}

/// Opens the edit log; None when there is none.
///
/// # Errors
/// The log cannot be read, is over 1 GiB (CWE-400), or `dir` holds neither a store nor a log (so a mistyped folder is
/// not taken for a store without edits).
fn open_log(dir: &Path) -> Result<Option<File>, String> {
    let f = match File::open(dir.join(LOG_FILE)) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return if dir.join("router.nxdbp").is_file() {
                Ok(None)
            } else {
                Err(format!(
                    "no nxdb store: the folder holds no router.nxdbp and no {LOG_FILE}"
                ))
            };
        }
        Err(_) => return Err("cannot read the edit log".into()),
    };
    if f.metadata().map_err(|_| "cannot read the edit log".to_string())?.len() > MAX_LOG_BYTES {
        return Err("the edit log is over 1 GiB".into());
    }
    Ok(Some(f))
}

/// What is wrong with an edit log, from the fields of a [`LogReport`] or a [`HistoryAt`]; None when nothing is.
///
/// * `bad_line`: `first_bad_line`.
/// * `missing`: `missing_edits`.
pub fn log_fault(bad_line: Option<u64>, missing: Option<u64>) -> Option<String> {
    match (bad_line, missing) {
        (Some(l), _) => Some(format!("the edit log's hash chain breaks at line {l}")),
        (None, None) => Some(format!(
            "the state of the store cannot be read, so nobody can say if lines are missing from {LOG_FILE}"
        )),
        (None, Some(0)) => None,
        (None, Some(n)) => Some(format!(
            "{n} edit(s) or compaction(s) of this store have no entry in {LOG_FILE}: lines were cut off, or the log was \
             deleted, or the edits are older than the log; compare it with a backup"
        )),
    }
}

/// What `read_log` found.
#[derive(Debug, Clone, Serialize)]
pub struct LogReport {
    pub entries: u64,
    /// Every entry parses, `seq` counts up from 0, each `prev` is the previous `hash` and each `hash` matches.
    pub chain_ok: bool,
    /// First entry (line number from 1) that breaks the chain.
    pub first_bad_line: Option<u64>,
    /// Entries whose edit did not commit (a crash between log and commit): a later entry uses their generation again, or
    /// the store never reached it.
    pub uncommitted: u64,
    /// Edits the store has had (its generation). None: no store here, or its state cannot be read.
    pub store_generation: Option<u64>,
    /// Edits made before the first entry. A store pulled from a snapshot starts without a log.
    pub edits_before_log: u64,
    /// Edits and compactions of the store that should have an entry and have none (lines cut off, a deleted log). None
    /// when the chain breaks, because what comes after the break is not believed, and when the store cannot be read.
    pub missing_edits: Option<u64>,
    pub teach: u64,
    pub forget: u64,
    pub compact: u64,
    /// The last `last` entries.
    pub tail: Vec<LogEntry>,
}

/// NXDB-35b: reads and verifies the edit log (capped at 1 GiB, 4 KiB per line); returns the last `last` entries.
///
/// The chain shows a changed entry and one removed from the middle. What is missing at the end, or altogether, shows
/// against the store (`missing_edits`).
///
/// # Errors
/// As [`open_log`]; a log that is not UTF-8.
pub fn read_log(dir: &Path, last: usize) -> Result<LogReport, String> {
    use std::io::BufRead;
    let mut rep = LogReport {
        entries: 0,
        chain_ok: true,
        first_bad_line: None,
        uncommitted: 0,
        store_generation: None,
        edits_before_log: 0,
        missing_edits: None,
        teach: 0,
        forget: 0,
        compact: 0,
        tail: Vec::new(),
    };
    // The store first, then the log, see `Logged::state`.
    let mut logged = Logged::new(dir);
    rep.store_generation = logged.state.as_ref().map(|s| s.generation);
    let f = open_log(dir)?;
    let mut prev = LOG_GENESIS.to_string();
    let mut tail = std::collections::VecDeque::new();
    for (i, line) in f
        .into_iter()
        .flat_map(|f| std::io::BufReader::new(f).lines())
        .enumerate()
    {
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
        logged.entry(&e);
        match e.op.as_str() {
            "teach" => rep.teach += 1,
            "forget" => rep.forget += 1,
            _ => rep.compact += 1,
        }
        prev = e.hash.clone();
        rep.entries += 1;
        tail.push_back(e);
        if tail.len() > last {
            tail.pop_front();
        }
    }
    rep.tail = tail.into();
    let (before, missing) = logged.finish(dir);
    rep.uncommitted = logged.dropped.len() as u64;
    rep.edits_before_log = before;
    rep.missing_edits = missing.filter(|_| rep.chain_ok);
    Ok(rep)
}

/// NXDB-40b: what the store had learned at one moment, from the edit log (time travel over `edits-log.jsonl`).
///
/// Metadata only, like catdb's `knowledge_at`: the log keeps ids, topics, roots and text digests, never text, and
/// partitions are replaced copy-on-write, so the text of a moment that has passed is not kept anywhere.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct HistoryAt {
    /// The moment asked about (UTC milliseconds since 1970).
    pub at_unix_ms: u64,
    /// First entry's time (None: empty log). Edits made before the log existed (NXDB-35b) are not counted.
    pub log_started_unix_ms: Option<u64>,
    /// Every entry read checks out (see [`read_log`]); entries after a break are not counted.
    pub chain_ok: bool,
    pub first_bad_line: Option<u64>,
    /// Committed teaches, forgets and compactions at or before `at`.
    pub taught_until: u64,
    pub forgotten_until: u64,
    pub compactions_until: u64,
    /// Documents taught through the log and not forgotten by `at`, per topic (built documents are not counted).
    pub learned_live: BTreeMap<String, u64>,
    /// Documents from `store build` forgotten by `at`.
    pub built_forgotten: u64,
    /// Committed edits after `at`.
    pub taught_since: u64,
    pub forgotten_since: u64,
    pub compactions_since: u64,
    /// Entries skipped because their edit did not commit (as in [`LogReport`]).
    pub uncommitted: u64,
    /// As in [`LogReport`]: edits the store has had, edits before the first entry, and edits and compactions without an
    /// entry. With missing ones the counts above are wrong: too low for a lost teach, `learned_live` too high for a lost
    /// forget.
    pub store_generation: Option<u64>,
    pub edits_before_log: u64,
    pub missing_edits: Option<u64>,
}

/// Most log entries `history_at` folds (about 1 GiB of log lines; CWE-400).
const MAX_HISTORY_ENTRIES: usize = 4_000_000;

/// NXDB-40b: folds the edit log up to `at_unix_ms` (read-only).
///
/// # Errors
/// As [`read_log`], and a log of more than 4,000,000 entries.
///
/// # Security
/// Read-only; the same per-line and total caps and hash-chain checks as [`read_log`] (NIST AU-9, AU-10); a broken
/// chain stops the fold there and says so (fail closed: nothing after a changed entry is believed, CWE-345).
pub fn history_at(dir: &Path, at_unix_ms: u64) -> Result<HistoryAt, String> {
    use std::io::BufRead;
    let mut h = HistoryAt {
        at_unix_ms,
        log_started_unix_ms: None,
        chain_ok: true,
        first_bad_line: None,
        taught_until: 0,
        forgotten_until: 0,
        compactions_until: 0,
        learned_live: BTreeMap::new(),
        built_forgotten: 0,
        taught_since: 0,
        forgotten_since: 0,
        compactions_since: 0,
        uncommitted: 0,
        store_generation: None,
        edits_before_log: 0,
        missing_edits: None,
    };
    // The store first, then the log, see `Logged::state`.
    let mut logged = Logged::new(dir);
    h.store_generation = logged.state.as_ref().map(|s| s.generation);
    let f = open_log(dir)?;
    let mut entries: Vec<LogEntry> = Vec::new();
    let mut prev = LOG_GENESIS.to_string();
    for (i, line) in f
        .into_iter()
        .flat_map(|f| std::io::BufReader::new(f).lines())
        .enumerate()
    {
        let line = line.map_err(|_| "the edit log is not valid UTF-8".to_string())?;
        let ok_entry = (line.len() <= MAX_LOG_LINE)
            .then(|| serde_json::from_str::<LogEntry>(&line).ok())
            .flatten()
            .filter(|e| e.seq == i as u64 && e.prev == prev && log_hash(e) == e.hash);
        let Some(e) = ok_entry else {
            h.chain_ok = false;
            h.first_bad_line = Some(i as u64 + 1);
            break;
        };
        if entries.len() >= MAX_HISTORY_ENTRIES {
            return Err("the edit log holds more than 4,000,000 entries".into());
        }
        prev = e.hash.clone();
        logged.entry(&e);
        entries.push(e);
    }
    let (before, missing) = logged.finish(dir);
    h.edits_before_log = before;
    h.missing_edits = missing.filter(|_| h.chain_ok);
    h.log_started_unix_ms = entries.first().map(|e| e.unix_ms);
    // An edit that did not commit changed nothing and is skipped.
    let mut committed = vec![true; entries.len()];
    for at in &logged.dropped {
        committed[*at as usize] = false;
    }
    let mut live: HashMap<u64, String> = HashMap::new();
    for (e, ok) in entries.iter().zip(committed) {
        if !ok {
            h.uncommitted += 1;
            continue;
        }
        let before = e.unix_ms <= at_unix_ms;
        match (e.op.as_str(), before) {
            ("teach", true) => {
                h.taught_until += 1;
                if let (Some(id), Some(leaf)) = (e.id, &e.leaf) {
                    live.insert(id, leaf.clone());
                }
            }
            ("forget", true) => {
                h.forgotten_until += 1;
                match e.id.and_then(|id| live.remove(&id)) {
                    Some(_) => {}
                    None => h.built_forgotten += 1,
                }
            }
            ("teach", false) => h.taught_since += 1,
            ("forget", false) => h.forgotten_since += 1,
            (_, true) => h.compactions_until += 1,
            (_, false) => h.compactions_since += 1,
        }
    }
    for leaf in live.into_values() {
        *h.learned_live.entry(leaf).or_insert(0) += 1;
    }
    Ok(h)
}

/// NXDB-40b: parses a UTC moment for `store history --at`: `YYYY-MM-DDTHH:MM:SSZ` (or `...:SS.mmmZ`), years
/// 1970..=9999, or a whole number of milliseconds since 1970. None for anything else (CWE-20).
pub fn parse_moment(s: &str) -> Option<u64> {
    if !s.is_empty() && s.len() <= 16 && s.bytes().all(|b| b.is_ascii_digit()) {
        return s.parse().ok();
    }
    let b = s.as_bytes();
    let digits = |r: std::ops::Range<usize>| -> Option<u64> {
        let part = s.get(r)?;
        (!part.is_empty() && part.bytes().all(|c| c.is_ascii_digit())).then(|| part.parse().ok())?
    };
    let fixed = b.len() >= 20
        && b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b'T'
        && b[13] == b':'
        && b[16] == b':'
        && b[b.len() - 1] == b'Z';
    if !fixed {
        return None;
    }
    let (y, mo, d) = (digits(0..4)?, digits(5..7)?, digits(8..10)?);
    let (hh, mi, ss) = (digits(11..13)?, digits(14..16)?, digits(17..19)?);
    let ms = match b.len() {
        20 => 0,
        24 if b[19] == b'.' => digits(20..23)?,
        _ => return None,
    };
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let mdays = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if !(1970..=9999).contains(&y) || !(1..=12).contains(&mo) || d < 1 || d > mdays[(mo - 1) as usize] {
        return None;
    }
    if hh > 23 || mi > 59 || ss > 59 {
        return None;
    }
    // Days since 1970-01-01 (proleptic Gregorian).
    let days_before_year = (1970..y)
        .map(|yy| {
            if (yy % 4 == 0 && yy % 100 != 0) || yy % 400 == 0 {
                366
            } else {
                365
            }
        })
        .sum::<u64>();
    let days = days_before_year + mdays[..(mo - 1) as usize].iter().sum::<u64>() + (d - 1);
    Some(((days * 24 + hh) * 60 + mi) * 60_000 + ss * 1000 + ms)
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
    /// NXDB-38g: bytes of the partition's `docs/jsonl` and of its `router/sketch` at `root`, so an edit-only open
    /// takes its sizes from the committed edits instead of opening the file (None in edits written before 38g).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sketch_bytes: Option<u64>,
    /// NXDB-38j: where the partition's `router/sketch` bytes (`sketch_bytes` long) are in the file at `root`, and
    /// their SHA-256, so a full open reads and checks the sketch without parsing the file's manifest (None in edits
    /// written before 38j).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sketch: Option<SketchRef>,
}

/// What writing a partition gives: its root, its sketch, and (NXDB-38j) the sketch's place and hash.
type Written = (String, router::Bloom, SketchRef);

/// NXDB-38j: a partition sketch's place in its file and the SHA-256 (hex) of its bytes, as the writer recorded them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SketchRef {
    pub at: u64,
    pub sha256: String,
}

/// Net edits since router.nxdbp was written. On disk: the checkpoint `edits.nxdbp` (`nxdb-edits-v2`: this head as
/// JSON in segment `router/edits`, the merged word counts in segment `router/edit-words`; `nxdb-edits-v1` files, with
/// the word counts in the JSON, are still read) plus the records of `edits.journal` replayed over it (NXDB-38e).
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
    /// Net word count change per topic: in `nxdb-edits-v1` files only. In memory it is empty, except in the merged
    /// view a fold builds ([`Edits::load_merged`]); the counts live in the checkpoint's word segment and the journal.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub words: BTreeMap<String, BTreeMap<String, i64>>,
    /// NXDB-38e: topics whose word counts the checkpoint or the journal change (a superset of the topics with net
    /// changes until the next fold); `add_topics_to` adds them like the topics of `leaf_docs` and `parts`.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub words_topics: BTreeSet<String>,
    /// Documents taught since the router was written: id -> partition file.
    pub ids_added: BTreeMap<u64, String>,
    /// NXDB-38g: id -> 64-bit text key (`text_key`) of documents in `ids_added`, so an edit-only handle finds the
    /// edited partitions that may hold a duplicate without reading their sketches. Complete when every id of
    /// `ids_added` has one ([`Edits::keys_complete`]); edits written before 38g have none.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub text_keys: BTreeMap<u64, u64>,
    /// Documents of the id index that were forgotten.
    pub ids_removed: BTreeSet<u64>,
    /// Smallest id a teach without an id may take.
    pub next_id: u64,
    /// NXDB-38b: first id above every id in ids.nxdbp, kept as the edits file's `ids_base` attribute (not in the
    /// JSON, so the edits format is unchanged) once a teach read it; None = not known yet.
    #[serde(skip)]
    pub ids_base: Option<u64>,
    /// NXDB-38e: word count changes of the edit being made (written in its journal record, then cleared).
    #[serde(skip)]
    pub pending: journal::WordCounts,
    /// NXDB-38e: where these edits are stored (checkpoint, journal); not part of their meaning.
    #[serde(skip)]
    pub disk: DiskState,
}

/// Word counts of the checkpoint in force.
#[derive(Debug, Clone, Default)]
pub(crate) enum CheckpointWords {
    /// No checkpoint: the journal extends the router.
    #[default]
    None,
    /// An `nxdb-edits-v1` file: the counts were in its JSON (parsed at open).
    V1(std::sync::Arc<journal::WordCounts>),
    /// An `nxdb-edits-v2` file: segment `router/edit-words` (topic-major), read when needed (full open, fold).
    V2,
    /// NXDB-38h: an `nxdb-edits-v3` file: segment `router/edit-table` (`NXDBEWT1`), read whole when needed.
    V3,
    /// NXDB-38j: an `nxdb-edits-v4` file: segment `router/edit-table` (`NXDBEWT2`), read lazily by a full open.
    V4,
}

/// NXDB-38e: where an `Edits` state is stored: the base the journal extends and what this handle read of it.
#[derive(Debug, Clone, Default)]
pub(crate) struct DiskState {
    /// The checkpoint in force (generation and root), or the router when there is none.
    pub base: Option<journal::Base>,
    /// Root of the checkpoint file in force (None: no checkpoint).
    pub checkpoint_root: Option<String>,
    /// Bytes of the checkpoint's word segment (fold threshold).
    pub checkpoint_words_len: u64,
    pub checkpoint_words: CheckpointWords,
    pub journal: journal::Journal,
    /// NXDB-38g: partition files whose publish (rename of `.next`) a crash may have left unfinished: those the last
    /// journal record names. Every earlier record's partitions were published or rolled forward before the next
    /// record was appended (a writer opens the store, which finishes them, and the commit order is journal append
    /// then publish); a fold runs only after a publish. None (unknown: check every edited partition) for a v1
    /// checkpoint, whose commit point was the checkpoint itself.
    pub unpublished: Option<BTreeSet<String>>,
    /// NXDB-38j: per journal record read at load, whether its word blob is an edit word table (the heads are
    /// parsed once, by `load_for`; empty when unknown).
    pub record_tables: Vec<bool>,
    /// NXDB-38j: the v3 / v4 checkpoint's table segment, on the handle `load_for` verified (read on demand, so the
    /// open neither reopens the checkpoint nor reads the table whole).
    pub checkpoint_table: Option<std::sync::Arc<crate::partition::LazySegment>>,
}

/// Where edits are stored does not change what they are: two states with the same edits compare equal whatever
/// checkpoint and journal records hold them.
impl PartialEq for DiskState {
    fn eq(&self, _: &DiskState) -> bool {
        true
    }
}

/// NXDB-38e: one journal record's head: what one edit changed in the edits head (absolute new values, `None` =
/// removed), its generation, the next free id and the topics whose word counts it changes (the counts themselves
/// follow in the record's word blob).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct JournalHead {
    generation: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    parts: BTreeMap<String, Option<PartEdit>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    leaf_docs: BTreeMap<String, Option<i64>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    ids_added: BTreeMap<u64, Option<String>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    text_keys: BTreeMap<u64, Option<u64>>,
    /// id -> true: now forgotten from the id index; false: no longer listed as forgotten.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    ids_removed: BTreeMap<u64, bool>,
    next_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ids_base: Option<u64>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    words_topics: BTreeSet<String>,
    /// NXDB-38h: the record's word blob is an edit word table (word-major); absent = the 38e topic-major blob.
    /// (`deny_unknown_fields` makes an older nxdb refuse such a record instead of misreading its blob.)
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    word_table: bool,
}

/// NXDB-38h: only the word blob format flag of a journal head (the other fields are not needed to read words).
#[derive(Deserialize)]
struct WordTableFlag {
    #[serde(default)]
    word_table: bool,
}

/// Changes from `old` to `new` of a sorted map, as (key, Some(new value) | None = removed).
fn map_diff<K: Ord + Clone, V: PartialEq + Clone>(
    old: &BTreeMap<K, V>,
    new: &BTreeMap<K, V>,
) -> BTreeMap<K, Option<V>> {
    let mut out = BTreeMap::new();
    for (k, v) in new {
        if old.get(k) != Some(v) {
            out.insert(k.clone(), Some(v.clone()));
        }
    }
    for k in old.keys() {
        if !new.contains_key(k) {
            out.insert(k.clone(), None);
        }
    }
    out
}

/// NXDB-38h: calls `f(topic, word, change)` for every entry of an edit word table (the first error stops it).
fn for_each_in_table(t: &EditTable, f: &mut impl FnMut(&str, &str, i64) -> Result<(), String>) -> Result<(), String> {
    let mut res = Ok(());
    t.for_each(|topic, w, d| {
        if res.is_ok() {
            res = f(topic, w, d);
        }
    });
    res
}

/// Applies a `map_diff` result.
fn map_apply<K: Ord, V>(m: &mut BTreeMap<K, V>, d: BTreeMap<K, Option<V>>) {
    for (k, v) in d {
        match v {
            Some(v) => {
                m.insert(k, v);
            }
            None => {
                m.remove(&k);
            }
        }
    }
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

/// The checkpoint file's light facts (manifest only): format, generation, router root, `ids_base`, its root.
struct CheckpointInfo {
    format: String,
    generation: u64,
    base_router_root: String,
    ids_base: Option<u64>,
    root: String,
    words_len: u64,
}

/// Reads the checkpoint's manifest (None: no file). Errors: unreadable or foreign file.
fn checkpoint_info(dir: &Path) -> Result<Option<(CheckpointInfo, PartitionReader)>, String> {
    let path = dir.join(EDITS_FILE);
    let r = match PartitionReader::open(&path) {
        Ok(r) => r,
        Err(_) if !path.exists() => return Ok(None),
        Err(e) => return Err(format!("{EDITS_FILE}: {e}")),
    };
    let m = r.manifest();
    let a = &m.attrs;
    let format = a.get("edits_format").cloned().unwrap_or_default();
    if ![EDITS_FORMAT, EDITS_FORMAT_V3, EDITS_FORMAT_V2, EDITS_FORMAT_V1].contains(&format.as_str())
        || a.get("store_format").map(String::as_str) != Some(STORE_FORMAT)
    {
        return Err(format!("{EDITS_FILE} has an unknown format"));
    }
    let generation = a
        .get("generation")
        .and_then(|g| g.parse::<u64>().ok())
        .ok_or_else(|| format!("{EDITS_FILE} is not valid: generation"))?;
    let words_len = r
        .segment(if format == EDITS_FORMAT || format == EDITS_FORMAT_V3 {
            TABLE_SEGMENT
        } else {
            WORDS_SEGMENT
        })
        .map_or(0, |s| s.length);
    let info = CheckpointInfo {
        format,
        generation,
        base_router_root: a.get("base_router_root").cloned().unwrap_or_default(),
        // NXDB-38b: a hint only (an unparsable value is ignored: the id index is read instead).
        ids_base: a.get("ids_base").and_then(|b| b.parse::<u64>().ok()),
        root: m.root.clone(),
        words_len,
    };
    Ok(Some((info, r)))
}

/// NXDB-38e: the edits state in force read light (checkpoint manifest, journal record headers: no JSON parsed):
/// (checkpoint root, generation in force). For the optimistic concurrency check of an editor and the research
/// lookup's stamp. Errors as [`Edits::load_for`] for files that do not belong to this router state.
pub(crate) fn edits_state(dir: &Path, router_root: &str, folded: Option<u64>) -> Result<(Option<String>, u64), String> {
    let cp = checkpoint_info(dir)?
        .map(|(i, _)| i)
        .filter(|i| folded.is_none_or(|g| i.generation > g));
    if let Some(i) = &cp {
        if i.base_router_root != router_root {
            return Err(format!(
                "{EDITS_FILE} belongs to another router state; the store is inconsistent"
            ));
        }
    }
    let base = match &cp {
        Some(i) => journal::Base {
            generation: i.generation,
            root: i.root.clone(),
        },
        None => journal::Base {
            generation: folded.unwrap_or(0),
            root: router_root.to_string(),
        },
    };
    let j = journal::read(dir, &base, false)?;
    let generation = if j.active { j.last_generation } else { base.generation };
    Ok((cp.map(|i| i.root), generation))
}

impl Edits {
    fn new(router_root: &str, generation: u64) -> Edits {
        Edits {
            ids_base: None,
            format: EDITS_FORMAT.into(),
            generation,
            base_router_root: router_root.into(),
            parts: BTreeMap::new(),
            leaf_docs: BTreeMap::new(),
            words: BTreeMap::new(),
            words_topics: BTreeSet::new(),
            ids_added: BTreeMap::new(),
            text_keys: BTreeMap::new(),
            ids_removed: BTreeSet::new(),
            next_id: 0,
            pending: journal::WordCounts::new(),
            disk: DiskState {
                base: Some(journal::Base {
                    generation,
                    root: router_root.to_string(),
                }),
                ..DiskState::default()
            },
        }
    }

    /// Schema checks on loaded edits (the file is untrusted input: CWE-20, CWE-22).
    fn validate(&self) -> Result<(), String> {
        let bad = |w: &str| Err(format!("{EDITS_FILE} is not valid: {w}"));
        if ![EDITS_FORMAT, EDITS_FORMAT_V3, EDITS_FORMAT_V2, EDITS_FORMAT_V1].contains(&self.format.as_str())
            || !is_root(&self.base_router_root)
        {
            return bad("format or router root");
        }
        for (n, p) in &self.parts {
            if !is_part_file(n)
                || !is_root(&p.root)
                || p.base_root.as_deref().is_some_and(|b| !is_root(b))
                || check_leaf(&p.leaf).is_err()
                || !valid_name(&p.shard)
                || !p.shard.starts_with(&format!("{}/", p.leaf))
                // NXDB-38j: a sketch place needs the sketch size; the hash is 64 hex characters, the place aligned
                // as the partition format aligns segments (CWE-20).
                || p.sketch.as_ref().is_some_and(|r| {
                    p.sketch_bytes.is_none() || !is_root(&r.sha256) || r.at % crate::partition::ALIGN != 0
                })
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
                // NXDB-38e: `is_token` gives the answer `tokens(w) == [w]` gave, without allocating.
                if *d == 0 || w.len() > 1024 || !journal::is_token(w) {
                    return bad("word count");
                }
            }
        }
        if self.words_topics.iter().any(|t| check_leaf(t).is_err()) {
            return bad("word count topic");
        }
        if self.ids_added.values().any(|n| !is_part_file(n)) {
            return bad("id entry");
        }
        // NXDB-38g: a text key belongs to a taught document (keys and ids are added and removed together).
        if self.text_keys.keys().any(|id| !self.ids_added.contains_key(id)) {
            return bad("text key entry");
        }
        Ok(())
    }

    /// NXDB-38g: true when every document taught since the router has its text key (edits written before 38g, or
    /// by an older nxdb, do not): only then may an edit-only open skip the edited partitions' sketches.
    pub(crate) fn keys_complete(&self) -> bool {
        self.ids_added.len() == self.text_keys.len()
    }

    /// Loads the edits in force for a store whose router has `router_root` and (after a compaction)
    /// `edits_generation = folded`: the checkpoint's head and every journal record's head replayed over it. Word
    /// counts are not read (see [`Edits::apply_to`], [`Edits::load_merged`]). None: no edits in force.
    ///
    /// Security: both files are untrusted: the checkpoint is chunk-verified and schema-checked, journal records are
    /// chain-checked from the checkpoint's root and schema-checked; the merged head is validated again (NIST SI-7,
    /// CWE-20, CWE-345). Edits made against another router state are never applied.
    pub(crate) fn load_for(dir: &Path, router_root: &str, folded: Option<u64>) -> Result<Option<Edits>, String> {
        let mut cp: Option<Edits> = None;
        let mut disk = DiskState::default();
        if let Some((info, mut r)) = checkpoint_info(dir)? {
            if folded.is_none_or(|g| info.generation > g) {
                let mut e: Edits = serde_json::from_slice(&read_segment(&mut r, "router/edits", MAX_EDITS_BYTES)?)
                    .map_err(|_| format!("{EDITS_FILE} is not valid JSON of the expected shape"))?;
                if e.format != info.format || e.generation != info.generation {
                    return Err(format!("{EDITS_FILE} is not valid: header and contents differ"));
                }
                e.validate()?;
                if e.base_router_root != router_root || info.base_router_root != router_root {
                    // SECURITY: edits made against another router state are never applied (NIST SI-7).
                    return Err(format!(
                        "{EDITS_FILE} belongs to another router state; the store is inconsistent"
                    ));
                }
                e.ids_base = info.ids_base;
                disk.checkpoint_words = if info.format == EDITS_FORMAT_V1 {
                    // A v1 file carries its counts in the JSON: kept aside (the next edit folds them into v2).
                    e.words_topics = e.words.keys().cloned().collect();
                    CheckpointWords::V1(std::sync::Arc::new(std::mem::take(&mut e.words)))
                } else {
                    if !e.words.is_empty() {
                        return Err(format!("{EDITS_FILE} is not valid: word counts outside their segment"));
                    }
                    if info.format == EDITS_FORMAT || info.format == EDITS_FORMAT_V3 {
                        // NXDB-38j: the table is read later, from this verified handle, only by a full open (an
                        // edit-only open never reads it). No handle (a platform without positional reads): the
                        // table is read whole when needed, as before.
                        disk.checkpoint_table = r.lazy_segment(TABLE_SEGMENT).ok().map(std::sync::Arc::new);
                        if info.format == EDITS_FORMAT {
                            CheckpointWords::V4
                        } else {
                            CheckpointWords::V3
                        }
                    } else {
                        CheckpointWords::V2
                    }
                };
                e.format = EDITS_FORMAT.into();
                disk.checkpoint_root = Some(info.root.clone());
                disk.checkpoint_words_len = info.words_len;
                disk.base = Some(journal::Base {
                    generation: info.generation,
                    root: info.root,
                });
                cp = Some(e);
            }
        }
        let base = disk.base.clone().unwrap_or_else(|| journal::Base {
            generation: folded.unwrap_or(0),
            root: router_root.to_string(),
        });
        let j = journal::read(dir, &base, true)?;
        if cp.is_none() && j.records.is_empty() {
            return Ok(None);
        }
        let v1 = matches!(disk.checkpoint_words, CheckpointWords::V1(_));
        let mut e = cp.unwrap_or_else(|| Edits::new(router_root, base.generation));
        let mut last_parts = BTreeSet::new();
        let mut record_tables = Vec::with_capacity(j.records.len());
        for i in 0..j.records.len() {
            let h: JournalHead = serde_json::from_slice(j.head_of(i))
                .map_err(|_| format!("{} is not valid JSON of the expected shape", journal::JOURNAL_FILE))?;
            if h.generation != j.records[i].generation {
                return Err(format!("{} is not valid: generation", journal::JOURNAL_FILE));
            }
            last_parts = h.parts.keys().cloned().collect();
            record_tables.push(h.word_table);
            e.apply_head(h);
        }
        disk.record_tables = record_tables;
        e.validate()?;
        disk.unpublished = (!v1).then_some(last_parts);
        disk.base = Some(base);
        disk.journal = j;
        e.disk = disk;
        Ok(Some(e))
    }

    /// Replays one journal head (generations were checked to increase by `journal::read`).
    fn apply_head(&mut self, h: JournalHead) {
        self.generation = h.generation;
        map_apply(&mut self.parts, h.parts);
        map_apply(&mut self.leaf_docs, h.leaf_docs);
        map_apply(&mut self.ids_added, h.ids_added);
        map_apply(&mut self.text_keys, h.text_keys);
        for (id, now) in h.ids_removed {
            if now {
                self.ids_removed.insert(id);
            } else {
                self.ids_removed.remove(&id);
            }
        }
        self.next_id = h.next_id;
        if h.ids_base.is_some() {
            self.ids_base = h.ids_base;
        }
        self.words_topics.extend(h.words_topics);
    }

    /// The checkpoint's word segment, read from the checkpoint this state was loaded from.
    ///
    /// Errors: the checkpoint was replaced since (a fold or compaction by another process: open again), or damage.
    fn checkpoint_words_blob(&self, dir: &Path) -> Result<Vec<u8>, String> {
        let (_, mut r) = checkpoint_info(dir)?.ok_or_else(changed_while_open)?;
        if Some(&r.manifest().root) != self.disk.checkpoint_root.as_ref() {
            return Err(changed_while_open());
        }
        let seg = match self.disk.checkpoint_words {
            CheckpointWords::V3 | CheckpointWords::V4 => TABLE_SEGMENT,
            _ => WORDS_SEGMENT,
        };
        read_segment(&mut r, seg, journal::MAX_WORDS_BYTES as u64)
    }

    /// NXDB-38h: whether journal record `i`'s word blob is an edit word table (else the 38e topic-major blob).
    fn record_is_table(&self, i: usize) -> Result<bool, String> {
        // NXDB-38j: the flags `load_for` kept, while they describe this journal (records appended since are parsed).
        if self.disk.record_tables.len() == self.disk.journal.records.len() {
            if let Some(f) = self.disk.record_tables.get(i) {
                return Ok(*f);
            }
        }
        serde_json::from_slice::<WordTableFlag>(self.disk.journal.head_of(i))
            .map(|f| f.word_table)
            .map_err(|_| format!("{} is not valid JSON of the expected shape", journal::JOURNAL_FILE))
    }

    /// NXDB-38h: the edit word tables in force, in order: the checkpoint's, then one per journal record (records
    /// without word changes have none). Older formats (a v1 / v2 checkpoint, 38e records) are converted in memory;
    /// the next fold writes them as v3.
    ///
    /// Security: every table is fully validated by `EditTable::decode` (CWE-20); older blobs by `decode_words`.
    pub(crate) fn word_tables(&self, dir: &Path) -> Result<Vec<EditTable>, String> {
        /// One table to decode: a word-major blob, or a 38e topic-major blob / v1 map to convert.
        enum Job<'a> {
            Table(std::borrow::Cow<'a, [u8]>),
            /// NXDB-38j: the checkpoint's table, read on demand from its verified handle.
            Segment(std::sync::Arc<crate::partition::LazySegment>),
            Legacy(std::borrow::Cow<'a, [u8]>),
            Map(&'a journal::WordCounts),
        }
        impl Job<'_> {
            /// Whether the job decodes a whole table now (older formats); a v2 table is only indexed (NXDB-38j).
            fn heavy(&self) -> bool {
                match self {
                    Job::Table(b) => !b.starts_with(crate::edit_table::EWT_MAGIC),
                    Job::Segment(_) => false,
                    Job::Legacy(_) | Job::Map(_) => true,
                }
            }
        }
        fn run(job: Job<'_>) -> Result<EditTable, String> {
            let convert = |w: &journal::WordCounts| EditTable::encode(w).and_then(EditTable::decode);
            match job {
                // NXDB-38j: lazy (header and block index now, each block checked on first lookup); a v1 table is
                // decoded whole by the same call.
                Job::Table(b) => EditTable::decode_lazy(b.into_owned()),
                Job::Segment(seg) => EditTable::decode_lazy_segment(seg),
                Job::Map(m) => convert(m),
                Job::Legacy(b) => {
                    let mut w = journal::WordCounts::new();
                    journal::decode_words(&b, |t, word, d| {
                        let e = w.entry(t.to_string()).or_default().entry(word.to_string()).or_insert(0);
                        *e = e.checked_add(d).ok_or("word count overflow")?;
                        Ok(())
                    })?;
                    convert(&w)
                }
            }
        }
        let mut jobs: Vec<Job> = Vec::with_capacity(1 + self.disk.journal.records.len());
        match &self.disk.checkpoint_words {
            CheckpointWords::None => {}
            CheckpointWords::V1(m) => jobs.push(Job::Map(m)),
            CheckpointWords::V2 => jobs.push(Job::Legacy(self.checkpoint_words_blob(dir)?.into())),
            CheckpointWords::V3 | CheckpointWords::V4 => match &self.disk.checkpoint_table {
                Some(seg) => jobs.push(Job::Segment(seg.clone())),
                None => jobs.push(Job::Table(self.checkpoint_words_blob(dir)?.into())),
            },
        }
        let j = &self.disk.journal;
        for i in 0..j.records.len() {
            let b = j.words_of(i)?;
            if self.record_is_table(i)? {
                jobs.push(Job::Table(b.into()));
            } else if !b.is_empty() {
                jobs.push(Job::Legacy(b.into()));
            }
        }
        // NXDB-38h: tables are validated on a few threads (52 journal records took 2.3 ms on one); order is kept.
        // NXDB-38j: only tables decoded whole (older formats) are worth a thread; lazy ones take microseconds.
        let heavy = jobs.iter().filter(|j| j.heavy()).count();
        let threads = std::thread::available_parallelism()
            .map_or(1, |t| t.get())
            .clamp(1, 4)
            .min(heavy / 4)
            .max(1);
        if threads == 1 {
            return jobs.into_iter().map(run).collect();
        }
        let per = jobs.len().div_ceil(threads);
        let mut chunks: Vec<Vec<Job>> = Vec::new();
        let mut it = jobs.into_iter().peekable();
        while it.peek().is_some() {
            chunks.push(it.by_ref().take(per).collect());
        }
        std::thread::scope(|s| {
            let hs: Vec<_> = chunks
                .into_iter()
                .map(|c| s.spawn(move || c.into_iter().map(run).collect::<Result<Vec<_>, String>>()))
                .collect();
            let mut out = Vec::new();
            for h in hs {
                out.extend(h.join().map_err(|_| "an edit table check failed".to_string())??);
            }
            Ok(out)
        })
    }

    /// Calls `f(topic, word, change)` for every word count change in force: the checkpoint's, then each journal
    /// record's in order (each prefix is a state the store was in, so no count ever goes below zero on the way).
    fn for_each_word(
        &self,
        dir: &Path,
        mut f: impl FnMut(&str, &str, i64) -> Result<(), String>,
    ) -> Result<(), String> {
        match &self.disk.checkpoint_words {
            CheckpointWords::None => {}
            CheckpointWords::V1(m) => {
                for (t, ws) in m.iter() {
                    for (w, d) in ws {
                        f(t, w, *d)?;
                    }
                }
            }
            CheckpointWords::V2 => journal::decode_words(&self.checkpoint_words_blob(dir)?, &mut f)?,
            CheckpointWords::V3 | CheckpointWords::V4 => {
                for_each_in_table(&EditTable::decode(self.checkpoint_words_blob(dir)?)?, &mut f)?
            }
        }
        let j = &self.disk.journal;
        for i in 0..j.records.len() {
            if self.record_is_table(i)? {
                for_each_in_table(&EditTable::decode(j.words_of(i)?.to_vec())?, &mut f)?;
            } else {
                journal::decode_words(j.words_of(i)?, &mut f)?;
            }
        }
        Ok(())
    }

    /// NXDB-38e: these edits with `words` holding the merged word counts in force (fold, compaction, tests).
    /// Records this handle appended after loading are read back from the journal file (chain-checked).
    pub(crate) fn load_merged(&self, dir: &Path) -> Result<Edits, String> {
        let mut e = self.clone();
        if e.disk.journal.appended > 0 {
            // Re-read the journal: the records this handle appended are on disk, not in the bytes it read.
            let base = e.disk.base.clone().ok_or_else(changed_while_open)?;
            let j = journal::read(dir, &base, true)?;
            if j.last_digest != e.disk.journal.last_digest {
                return Err(changed_while_open());
            }
            e.disk.journal = j;
        }
        let mut words = journal::WordCounts::new();
        e.for_each_word(dir, |t, w, d| {
            let ws = words.entry(t.to_string()).or_default();
            let c = ws.entry(w.to_string()).or_insert(0);
            *c = c.checked_add(d).ok_or("word count overflow")?;
            if *c == 0 {
                ws.remove(w);
            }
            Ok(())
        })?;
        words.retain(|_, ws| !ws.is_empty());
        e.words_topics = words.keys().cloned().collect();
        e.words = words;
        e.pending.clear();
        Ok(e)
    }

    /// Applies the net edits to the topic models read from router.nxdbp (open path). New topics (also those of
    /// partitions teach created) are appended in name order; a document or class total that would go below zero
    /// refuses the store. NXDB-38h: the word changes are not replayed into the word table (63 ms of a 128 ms
    /// one-shot compose after 2,000 remembered pages): the edit word tables are handed to the index as they are and
    /// a word's changes are added when a query looks the word up (`Index::set_edit_words`).
    pub(crate) fn apply_to(&self, ix: &mut Index, dir: &Path) -> Result<(), String> {
        self.add_topics_to(ix)?;
        let bad = || format!("{EDITS_FILE} removes more than the router holds; the store is inconsistent");
        for (l, d) in &self.leaf_docs {
            let i = ix.leaf_index(l).ok_or_else(bad)?;
            ix.shift_docs(i, *d).map_err(|_| bad())?;
        }
        ix.set_edit_words(self.word_tables(dir)?)?;
        ix.refresh_models();
        Ok(())
    }

    /// NXDB-38b: adds the topics these edits name (created by teach) to `ix`, in name order: `apply_to` without the
    /// counts, for an edit-only open, so topic numbers are the same as in a full open.
    pub(crate) fn add_topics_to(&self, ix: &mut Index) -> Result<(), String> {
        let names: BTreeSet<&String> = self
            .leaf_docs
            .keys()
            .chain(self.words.keys())
            .chain(self.words_topics.iter())
            .chain(self.parts.values().map(|p| &p.leaf))
            .collect();
        for n in names {
            ix.add_leaf(n)?;
        }
        Ok(())
    }

    /// Writes a checkpoint (`nxdb-edits-v2`): this head as JSON and `words` (merged counts) as the word segment,
    /// to a synced temp file renamed over edits.nxdbp, folder synced. Returns the file's root and word bytes.
    fn write_checkpoint(&self, dir: &Path, words: &journal::WordCounts) -> Result<(String, u64), String> {
        let path = dir.join(EDITS_FILE);
        clear_next(&path)?;
        let mut head = self.clone();
        head.words.clear();
        head.words_topics = words.keys().cloned().collect();
        let json = serde_json::to_vec(&head).map_err(|_| "cannot encode the edits".to_string())?;
        // NXDB-38h: the merged changes as a word-major edit word table.
        let blob = EditTable::encode(words)?;
        if json.len() as u64 > MAX_EDITS_BYTES || blob.len() > journal::MAX_WORDS_BYTES {
            return Err("too many edits since the last compaction: run `nxdb store compact`".into());
        }
        let total = (json.len() + blob.len()) as u64;
        // NXDB-38j: 64 KiB chunks (the format's smallest), so a lazy lookup reads and hashes little of the table.
        let mut w = PartitionWriter::create_replacing(&path, 64 << 10, 16 * 1024 + ((total >> 16) + 4) * 80)
            .map_err(|e| e.to_string())?;
        w.set_attr("store_format", STORE_FORMAT);
        w.set_attr("edits_format", EDITS_FORMAT);
        w.set_attr("generation", &self.generation.to_string());
        w.set_attr("base_router_root", &self.base_router_root);
        // NXDB-38b: first id above ids.nxdbp (for this router state), so later teaches skip reading the id index.
        if let Some(b) = self.ids_base {
            w.set_attr("ids_base", &b.to_string());
        }
        w.add_segment(
            "router/edits",
            SegmentKind::Meta,
            BTreeMap::new(),
            &mut &json[..],
            json.len() as u64,
        )
        .map_err(|e| e.to_string())?;
        let mut attrs = BTreeMap::new();
        attrs.insert("scheme".to_string(), TABLE_SCHEME.to_string());
        w.add_segment(
            TABLE_SEGMENT,
            SegmentKind::Meta,
            attrs,
            &mut &blob[..],
            blob.len() as u64,
        )
        .map_err(|e| e.to_string())?;
        let m = w.finish().map_err(|e| e.to_string())?;
        Ok((m.root, blob.len() as u64))
    }

    /// NXDB-38e: commits this edit: appends one journal record (what changed since `before`, the state this edit
    /// started from, and the word count changes in `pending`) and syncs it. The append is the commit point. Returns
    /// the bytes written.
    ///
    /// Errors: I/O or caps; nothing is committed then.
    fn commit(&mut self, dir: &Path, before: Option<&Edits>) -> Result<u64, String> {
        let empty;
        let old = match before {
            Some(b) => b,
            None => {
                empty = Edits::new(&self.base_router_root, 0);
                &empty
            }
        };
        let topics: BTreeSet<String> = self.pending.keys().cloned().collect();
        let mut ids_removed = BTreeMap::new();
        for id in self.ids_removed.difference(&old.ids_removed) {
            ids_removed.insert(*id, true);
        }
        for id in old.ids_removed.difference(&self.ids_removed) {
            ids_removed.insert(*id, false);
        }
        let head = JournalHead {
            generation: self.generation,
            parts: map_diff(&old.parts, &self.parts),
            leaf_docs: map_diff(&old.leaf_docs, &self.leaf_docs),
            ids_added: map_diff(&old.ids_added, &self.ids_added),
            text_keys: map_diff(&old.text_keys, &self.text_keys),
            ids_removed,
            next_id: self.next_id,
            ids_base: self.ids_base.filter(|b| old.ids_base != Some(*b)),
            words_topics: topics.clone(),
            word_table: true,
        };
        let json = serde_json::to_vec(&head).map_err(|_| "cannot encode the edit".to_string())?;
        // NXDB-38h: this edit's word changes as a word-major edit word table (looked up per word by a query).
        let words = EditTable::encode(&self.pending)?;
        let base = self.disk.base.clone().ok_or("edits without a base state")?;
        let n = self.disk.journal.append(dir, &base, self.generation, &json, &words)?;
        self.words_topics.extend(topics);
        self.pending.clear();
        Ok(n)
    }

    /// NXDB-38e: folds the journal into a new checkpoint when it outgrew it (more bytes than the checkpoint's word
    /// segment and at least `FOLD_MIN_BYTES`), or when the checkpoint is a v1 file. Call after an edit committed and
    /// published, under the edit lock. Returns the bytes written (0: no fold).
    ///
    /// Crash safety: the new checkpoint (same generation as the last record) is published atomically, then the
    /// journal is removed; a journal left behind extends the old base with records all folded, which `read`
    /// recognises and the next writer replaces (CWE-662).
    fn maybe_fold(&mut self, dir: &Path) -> Result<u64, String> {
        // NXDB-38h: word changes in a format from before 38h (a v1 / v2 checkpoint, or 38e-38g journal records) are
        // converted at every full open (one-shot compose on a 2,000-page store 65.9 ms vs 45.5 ms in v3), so the
        // first edit by this version folds them. Records are appended in order and an older nxdb refuses a journal
        // holding table records (unknown head key), so only the first record can be the oldest format.
        // NXDB-38j: also a v3 checkpoint or a journal record whose table is `NXDBEWT1` (decoded whole at every full
        // open, where a v2 table is read lazily). An older nxdb may append such a record after newer ones, so every
        // record is checked (a magic comparison each).
        let mut old = matches!(
            self.disk.checkpoint_words,
            CheckpointWords::V1(_) | CheckpointWords::V2 | CheckpointWords::V3
        ) || (!self.disk.journal.records.is_empty() && !self.record_is_table(0)?);
        for i in 0..self.disk.journal.records.len() {
            if old {
                break;
            }
            old = self.record_is_table(i)?
                && self
                    .disk
                    .journal
                    .words_of(i)?
                    .starts_with(crate::edit_table::EWT_MAGIC_V1);
        }
        let j = self.disk.journal.len();
        if !old && (j < FOLD_MIN_BYTES || j <= self.disk.checkpoint_words_len) {
            return Ok(0);
        }
        let merged = self.load_merged(dir)?;
        // On Windows, an open file handle to `edits.nxdbp` prevents `publish_next` from renaming over it.
        // Drop the lazy segment handle now that `load_merged` has decoded what it needs.
        self.disk.checkpoint_table = None;
        let (root, words_len) = merged.write_checkpoint(dir, &merged.words)?;
        let written = file_len(&dir.join(EDITS_FILE));
        // The checkpoint is in force from here: this handle follows it even if removing the journal fails (a
        // journal left behind is recognised as folded and replaced by the next append).
        self.words_topics = merged.words_topics;
        self.disk = DiskState {
            base: Some(journal::Base {
                generation: self.generation,
                root: root.clone(),
            }),
            checkpoint_root: Some(root),
            checkpoint_words_len: words_len,
            checkpoint_words: CheckpointWords::V4,
            journal: journal::Journal::default(),
            unpublished: Some(BTreeSet::new()),
            record_tables: Vec::new(),
            // The new checkpoint is read again (whole) if this handle needs its table: `checkpoint_words_blob`.
            checkpoint_table: None,
        };
        journal::remove(dir)?;
        Ok(written)
    }

    fn add_doc(&mut self, leaf: &str, toks: &[String], sign: i64) {
        let d = self.leaf_docs.entry(leaf.to_string()).or_insert(0);
        *d += sign;
        if *d == 0 {
            self.leaf_docs.remove(leaf);
        }
        // NXDB-38e: this edit's word changes go to its journal record.
        journal::add_tokens(&mut self.pending, leaf, toks, sign);
    }

    /// Records partition `name`'s new root; drops the entry when an existing partition is back at its base root.
    /// `(shard, leaf)`: the partition's shard and topic. `sizes`: its `docs/jsonl` and `router/sketch` bytes at
    /// `root` (NXDB-38g). `sketch`: where its sketch is in the file written, with its SHA-256 (NXDB-38j).
    fn set_part(
        &mut self,
        name: &str,
        current_root: Option<String>,
        root: String,
        (shard, leaf): (&str, &str),
        sizes: (u64, u64),
        sketch: SketchRef,
    ) {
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
                    bytes: Some(sizes.0),
                    sketch_bytes: Some(sizes.1),
                    sketch: Some(sketch),
                },
            );
        }
    }
}

/// Error for a store whose edits files changed while a handle was using them.
fn changed_while_open() -> String {
    "the store changed since it was opened (another writer or a compaction); open it again".into()
}

/// Size of a file (0 when absent).
fn file_len(p: &Path) -> u64 {
    std::fs::metadata(p).map_or(0, |m| m.len())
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
            .as_chunks::<12>()
            .0
            .iter()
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

    /// NXDB-38b: the highest id in `ids.nxdbp` (None for an empty index) without loading the index: the file's
    /// `max_id` attribute, or the last record for a file written before NXDB-38b (one chunk read and verified).
    /// A teach with a new id needs only this (7 ms -> under 0.2 ms on the 241k bench store).
    ///
    /// Security: the attribute is covered by the file's Merkle root like its records; the file must belong to
    /// `router_root` (same checks as `load`, NIST SI-7); a value that does not parse is refused (CWE-20).
    fn max_id_light(dir: &Path, router_root: &str) -> Result<Option<u64>, String> {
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
        let len = r
            .segment("index/ids")
            .map(|s| s.length)
            .ok_or_else(|| format!("{IDS_FILE} is not valid"))?;
        if len % 12 != 0 {
            return Err(format!("{IDS_FILE} is not valid"));
        }
        if len == 0 {
            return Ok(None);
        }
        if let Some(m) = a.get("max_id") {
            return m
                .parse::<u64>()
                .map(Some)
                .map_err(|_| format!("{IDS_FILE} is not valid"));
        }
        let b = r.read_range("index/ids", len - 12, 12, 12).map_err(|e| e.to_string())?;
        Ok(Some(u64::from_le_bytes(b[..8].try_into().expect("8 bytes"))))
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
    // NXDB-38b: the highest id, so a teach finds the next free id without loading the index.
    if let Some((m, _)) = ids.last() {
        w.set_attr("max_id", &m.to_string());
    }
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

/// What `read_raw_sketch` read from a partition a teach appends to.
struct RawPart {
    jsonl: Vec<u8>,
    root: String,
    /// Its sketch and that sketch's item count, when the sketch can be extended.
    sketch: Option<(router::Bloom, u64)>,
    /// Its text hash records (NXDB-38b), when present and consistent with the documents.
    hashes: Option<Vec<u8>>,
}

/// NXDB-38b: `read_raw` plus the partition's sketch and its item count, when the sketch can be extended: written
/// with this store's bits per item and an `items` attribute (NXDB-38b and later), with the size `Bloom::with_bits`
/// gives that count; plus its text hash records when present, well formed and one per line. None for either
/// otherwise (an older partition: the next write rebuilds them from all documents).
///
/// Security: every chunk verified; attributes parsed strictly and cross-checked with the sketch's own header, so a
/// wrong count can only cause a full rebuild, never a sketch that misses a word pair (no false negatives: CWE-345);
/// hash records are checked against the documents' line count and length the same way.
fn read_raw_sketch(path: &Path, bits: u32) -> Result<RawPart, String> {
    let mut r = PartitionReader::open(path).map_err(|e| e.to_string())?;
    let root = r.manifest().root.clone();
    let jsonl = read_segment(&mut r, "docs/jsonl", MAX_DOCS_BYTES)?;
    let usable = r.segment("router/sketch").and_then(|s| {
        let a = &s.attrs;
        let ok = a.get("scheme").map(String::as_str) == Some(super::SKETCH_SCHEME)
            && a.get("bits_per_item").and_then(|b| b.parse::<u32>().ok()) == Some(bits);
        ok.then(|| a.get("items").and_then(|n| n.parse::<u64>().ok()))?
    });
    let sketch = match usable {
        Some(items) => {
            let b = router::Bloom::from_bytes(&read_segment(&mut r, "router/sketch", super::MAX_SKETCH_BYTES)?)?;
            let want = router::Bloom::with_bits(items as usize, bits);
            (b.m() == want.m() && b.k() == want.k()).then_some((b, items))
        }
        None => None,
    };
    let hashes = match read_hashes(&mut r, jsonl.len() as u64)? {
        Some((raw, recs)) if recs.len() == jsonl.iter().filter(|c| **c == b'\n').count() => Some(raw),
        _ => None,
    };
    Ok(RawPart {
        jsonl,
        root,
        sketch,
        hashes,
    })
}

/// A [`HASHES_SEGMENT`]'s raw bytes and its (key, line offset) records.
type HashSegment = (Vec<u8>, Vec<(u64, u64)>);

/// NXDB-38b: a partition's [`HASHES_SEGMENT`] (raw bytes and parsed records) when it has one with the known scheme
/// and well-formed records; None when it has none or it is malformed (callers read the documents instead). A chunk
/// that fails its check is an error.
fn read_hashes(r: &mut PartitionReader, jsonl_len: u64) -> Result<Option<HashSegment>, String> {
    let Some(seg) = r.segment(HASHES_SEGMENT) else {
        return Ok(None);
    };
    if seg.attrs.get("scheme").map(String::as_str) != Some(HASHES_SCHEME) {
        return Ok(None);
    }
    // SECURITY: a document line is at least 20 bytes, so a segment over one record per byte of documents is
    // malformed and is not read (CWE-400).
    if seg.length > jsonl_len.saturating_mul(super::HASH_RECORD as u64) {
        return Ok(None);
    }
    let raw = read_segment(r, HASHES_SEGMENT, MAX_DOCS_BYTES)?;
    Ok(parse_hashes(&raw, jsonl_len).map(|recs| (raw, recs)))
}

/// Calls `f(line_offset, line)` for every non-empty line of `jsonl`.
fn each_line(jsonl: &[u8], mut f: impl FnMut(u64, &[u8]) -> Result<(), String>) -> Result<(), String> {
    let mut off = 0usize;
    for line in jsonl.split(|b| *b == b'\n') {
        let start = off;
        off += line.len() + 1;
        if !line.is_empty() {
            f(start as u64, line)?;
        }
    }
    Ok(())
}

/// Word pairs of every document in `jsonl`, as `build` makes them (per document, in order), and the documents'
/// text hash records (NXDB-38b, [`HASHES_SEGMENT`]).
fn grams_and_hashes(jsonl: &[u8]) -> Result<(Vec<Vec<u8>>, Vec<u8>), String> {
    let mut g = Vec::new();
    let mut h = Vec::new();
    each_line(jsonl, |off, line| {
        let d: DocLine = serde_json::from_slice(line).map_err(|_| "a partition line is not valid".to_string())?;
        let t = tokens(&d.text);
        g.extend(t.windows(2).map(|w| bigram_bytes(&w[0], &w[1])));
        push_hash(&mut h, &d.text, off);
        Ok(())
    })?;
    Ok((g, h))
}

/// Text hash records of every document in `jsonl` (NXDB-38b).
fn hashes_of(jsonl: &[u8]) -> Result<Vec<u8>, String> {
    let mut h = Vec::new();
    each_line(jsonl, |off, line| {
        let d: DocLine = serde_json::from_slice(line).map_err(|_| "a partition line is not valid".to_string())?;
        push_hash(&mut h, &d.text, off);
        Ok(())
    })?;
    Ok(h)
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
    /// Set by forget when another copy of the partition may still hold the text: `aNNNNNN.nxar` (a sealed archive
    /// made from it; archives are never changed), `warm` (the older warm copy could not be removed, for example
    /// because its drive is not connected) or `tiers` (the tier state cannot be read). Left out when there is none.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub text_may_remain_in: Vec<String>,
    /// NXDB-38b: the existing document's source when `duplicate_of` is set (research remember uses it to tell its
    /// own documents from text taught by hand; not part of the JSON report).
    #[serde(skip)]
    pub(crate) duplicate_source: Option<String>,
    /// NXDB-38b: byte offset of the document's line in its partition's `docs/jsonl`, when known (new documents and
    /// duplicates of documents taught earlier in the same batch; not part of the JSON report).
    #[serde(skip)]
    pub(crate) offset: Option<u64>,
}

/// One document for a batch teach (NXDB-38b `teach_many`).
pub(crate) struct NewDoc<'a> {
    pub text: &'a str,
    pub source: Option<&'a str>,
    /// Explicit id (None: the next free id).
    pub id: Option<u64>,
}

/// Most documents in one batch teach (an import is already capped at 1,024 parts).
const MAX_BATCH_DOCS: usize = 4096;

/// NXDB-38b: topics with at most this many partitions are checked for duplicates through the partitions' own
/// sketches (one small read each, kept for the batch) instead of sliced rows read from disk for every document.
pub(super) const OWN_SKETCH_TOPIC_PARTS: usize = 64;

/// A partition a batch teach may append to, as successive teaches would see it.
struct Slot {
    /// Store partition index (None: created by this batch).
    p: Option<usize>,
    name: String,
    shard: String,
    /// `docs/jsonl` bytes after the documents planned so far.
    bytes: u64,
    /// The new `docs/jsonl` once the batch appends to this partition (read on the first append).
    jsonl: Option<Vec<u8>>,
    /// Root the partition had when read (None: new partition).
    base: Option<String>,
    /// NXDB-38b: its sketch before this batch and that sketch's item count (None: rebuild from every document).
    sketch: Option<(router::Bloom, u64)>,
    /// Word pairs of the documents this batch appends.
    added: Vec<Vec<u8>>,
    /// NXDB-38b: text hash records of every document planned so far (None: computed from the documents at write).
    hashes: Option<Vec<u8>>,
}

/// What a batch teach decided for one document.
struct Planned {
    id: u64,
    slot: usize,
    dup: bool,
    /// The document started a new partition.
    created: bool,
    /// Source of the existing document (duplicates only).
    source: Option<String>,
    bytes: u64,
    generation: u64,
    /// Line offset in the partition's documents, when known.
    offset: Option<u64>,
}

/// NXDB-38b: what a partition's hash records say about a text.
enum HashCheck {
    /// The first document with exactly this text: (id, source).
    Found(u64, Option<String>),
    /// The partition has records and no document with this text.
    Absent,
    /// The partition has no usable records (check it through its sketch and documents).
    NoRecords,
}

/// Sketches, hash records and documents read while looking for duplicates, kept for the rest of a batch.
#[derive(Default)]
struct DupCache {
    sketches: HashMap<usize, router::Bloom>,
    /// NXDB-38b: per partition: text key -> line offsets in line order (None: no usable hash records).
    keys: HashMap<usize, Option<HashMap<u64, Vec<u64>>>>,
    /// NXDB-38b: per partition: its verified `docs/jsonl`, read once a key matches (to compare the text).
    raw: HashMap<usize, Vec<u8>>,
    /// Per partition without hash records: text -> (first id with that text, its source).
    docs: HashMap<usize, HashMap<String, (u64, Option<String>)>>,
}

impl Store {
    /// Edits generation in force (0 when the store was never edited).
    pub fn generation(&self) -> u64 {
        self.edits.as_ref().map_or(self.edits_folded, |e| e.generation)
    }

    /// Takes the lock (unless this thread already holds it: NXDB-38 research and import calls hold it across several
    /// edits) and checks that the store is still the one this handle opened. NXDB-38b: the id index is no longer
    /// loaded here; a teach with a new id reads only its highest id (`ids_base`), an explicit id or a forget loads
    /// it (`locate`).
    /// NXDB-38e: after a committed edit, folds the journal into a new checkpoint when it is due. Best effort: the
    /// edit is committed either way; a failed fold leaves the journal in force (the next edit tries again).
    fn fold_if_due(&mut self) {
        if let Some(e) = self.edits.as_mut() {
            if let Ok(n) = e.maybe_fold(&self.dir) {
                self.edits_written = self.edits_written.saturating_add(n);
            }
        }
    }

    /// NXDB-38e: bytes this handle wrote to the edits journal and checkpoint so far (journal records, a new
    /// journal's header, folded checkpoints). Partition rewrites are reported by each edit; this is the rest, for
    /// the wear ledger (NXDB-25).
    pub fn edits_bytes_written(&self) -> u64 {
        self.edits_written
    }

    /// Every byte this handle wrote into the store so far: [`Store::edits_bytes_written`] plus the partition files, the
    /// research cache and the import record as whole files. The bytes of the documents are only a part of it: a
    /// partition file also holds its sketch, its text hashes and its alignment, and is rewritten whole. A wear ledger is
    /// settled with this number (NXDB-25, NIST SC-5).
    pub fn disk_bytes_written(&self) -> u64 {
        self.edits_written
            .saturating_add(self.files_written.load(std::sync::atomic::Ordering::Relaxed))
    }

    /// Adds the size of the file `path`, which this handle has just written, to [`Store::disk_bytes_written`].
    pub(super) fn count_file(&self, path: &Path) {
        let n = std::fs::metadata(path).map_or(0, |m| m.len());
        self.count_bytes(n);
    }

    /// Adds `n` bytes written to a file of the store to [`Store::disk_bytes_written`].
    pub(super) fn count_bytes(&self, n: u64) {
        self.files_written.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
    }

    fn begin_edit(&mut self) -> Result<Option<EditLock>, String> {
        let l = lock_once(&self.dir)?;
        let rr = PartitionReader::open(&self.dir.join("router.nxdbp")).map_err(|e| e.to_string())?;
        // SECURITY: optimistic concurrency: never write over another writer's edits (CWE-362). NXDB-38e: the state
        // is the router root, the checkpoint in force and the generation of the last journal record (every edit
        // raises it; a fold keeps it but replaces the checkpoint).
        if rr.manifest().root != self.router_root {
            return Err(changed_while_open());
        }
        let (now_cp, now_gen) = edits_state(&self.dir, &self.router_root, Some(self.edits_folded))?;
        let mine_cp = self.edits.as_ref().and_then(|e| e.disk.checkpoint_root.clone());
        if now_gen != self.generation() || now_cp != mine_cp {
            return Err(changed_while_open());
        }
        if self.edits.is_none() && self.dir.join(EDITS_FILE).exists() {
            std::fs::remove_file(self.dir.join(EDITS_FILE)).map_err(|_| "cannot remove folded edits".to_string())?;
        }
        Ok(l)
    }

    /// Loads the document id index if this handle has not yet (an explicit id or a forget needs it).
    fn ensure_ids(&mut self) -> Result<(), String> {
        if self.ids.is_none() {
            self.ids = Some(IdIndex::load(&self.dir, &self.router_root)?);
        }
        Ok(())
    }

    /// NXDB-38b: the first id above every id in ids.nxdbp: from the loaded index, else from the file's header.
    fn ids_base(&mut self) -> Result<u64, String> {
        if let Some(b) = self.edits.as_ref().and_then(|e| e.ids_base) {
            return Ok(b);
        }
        if let Some(ix) = &self.ids {
            return Ok(ix.max_id().map_or(0, |m| m + 1));
        }
        if self.ids_max.is_none() {
            self.ids_max = Some(IdIndex::max_id_light(&self.dir, &self.router_root)?);
        }
        Ok(self.ids_max.flatten().map_or(0, |m| m + 1))
    }

    /// Partition file holding document `id`, if any: the committed edits answer first; otherwise the id index (loaded
    /// on first use).
    fn locate(&mut self, id: u64) -> Result<Option<String>, String> {
        if let Some(e) = &self.edits {
            if let Some(n) = e.ids_added.get(&id) {
                return Ok(Some(n.clone()));
            }
            if e.ids_removed.contains(&id) {
                return Ok(None);
            }
        }
        self.ensure_ids()?;
        Ok(self.doc_location(id))
    }

    /// Partition file holding document `id`, if any (the id index must be loaded for ids the edits do not name).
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

    /// NXDB-38b: turns an edit-only handle (`EditStore`) into a full one by reading the topic word table: a forget
    /// checks the document's words against the topic counts before removing them (CWE-191). Called under the edit
    /// lock after `begin_edit`, so the state read is the state this handle checked. A full handle: nothing to do.
    fn load_models(&mut self) -> Result<(), String> {
        if self.models {
            return Ok(());
        }
        let mut full = Store::open_inner(&self.dir, 0, SlicedUse::OneShot, true)?;
        // SECURITY: never continue on a different store state than the one this edit checked (CWE-362).
        if full.router_root != self.router_root || full.generation() != self.generation() {
            return Err("the store changed since it was opened (another writer or a compaction); open it again".into());
        }
        full.ids = self.ids.take();
        full.ids_max = self.ids_max;
        full.edits_written = self.edits_written;
        full.files_written = std::mem::take(&mut self.files_written);
        *self = full;
        Ok(())
    }

    pub(super) fn file_index(&self, name: &str) -> Option<usize> {
        self.files
            .iter()
            .position(|f| f.file_name().and_then(|n| n.to_str()) == Some(name))
    }

    /// Writes `pNNNNNN.nxdbp.next` with `jsonl`, returns its root and sketch.
    fn write_next(&self, name: &str, shard: &str, leaf: &str, jsonl: &[u8]) -> Result<Written, String> {
        let path = self.dir.join("parts").join(name);
        clear_next(&path)?;
        let (grams, hashes) = grams_and_hashes(jsonl)?;
        let next = next_of(&path);
        let w = write_part(
            &next,
            shard,
            leaf,
            jsonl,
            &grams,
            &hashes,
            self.sketch_bits,
            self.docs_codec,
        )?;
        self.count_file(&next);
        Ok(w)
    }

    /// NXDB-38b: `write_next` for an append: `old` is the partition's sketch before the append with its item count,
    /// `added` the word pairs of the appended documents, `hashes` the text hash records of every document (old and
    /// appended; None: computed from `jsonl`). When the sketch size for the new count is the old one, the new sketch
    /// is the old one plus `added` (the same bits a rebuild sets: a Bloom filter is the OR of its items' bits);
    /// otherwise it is rebuilt from every document. Either way the file is the one `write_next` would write (same
    /// bytes, same root). Measured on a 0.5 MB partition: 14 ms -> under 2 ms.
    #[allow(clippy::too_many_arguments)]
    fn write_next_appended(
        &self,
        name: &str,
        shard: &str,
        leaf: &str,
        jsonl: &[u8],
        old: Option<(router::Bloom, u64)>,
        added: &[Vec<u8>],
        hashes: Option<Vec<u8>>,
    ) -> Result<Written, String> {
        let Some((mut bloom, items)) = old else {
            return self.write_next(name, shard, leaf, jsonl);
        };
        let total = items + added.len() as u64;
        let want = router::Bloom::with_bits(total as usize, self.sketch_bits);
        if want.m() != bloom.m() || want.k() != bloom.k() {
            return self.write_next(name, shard, leaf, jsonl);
        }
        for g in added {
            bloom.insert(g);
        }
        let hashes = match hashes {
            Some(h) => h,
            None => hashes_of(jsonl)?,
        };
        let path = self.dir.join("parts").join(name);
        clear_next(&path)?;
        let next = next_of(&path);
        let w = write_part_sketched(
            &next,
            shard,
            leaf,
            jsonl,
            bloom,
            total,
            &hashes,
            self.sketch_bits,
            self.docs_codec,
        )?;
        self.count_file(&next);
        Ok(w)
    }

    /// Updates the in-memory partition after its file was replaced.
    fn after_write(&mut self, p: usize, bytes: u64, root: &str, bloom: router::Bloom, sketches_ready: bool) {
        self.index.partitions[p].bytes = bytes;
        // NXDB-56: an edit always publishes in parts/ (hot), even for a partition read from the warm tier.
        if let Some(n) = self.files[p].file_name().map(|n| n.to_owned()) {
            self.files[p] = self.dir.join("parts").join(n);
        }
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
    /// Errors: as for `teach`, plus a source that is empty, over [`MAX_SOURCE_BYTES`], holds control characters or
    /// carries a secret (`user:password@`, a parameter such as `token`).
    ///
    /// Security: the source is untrusted text: allow-listed by length and character class here, and neutralised like
    /// document text when `render` shows it (CWE-20, CWE-74). It is shown with every answer, so a link that lets its
    /// holder in is refused (CWE-522, CWE-598).
    pub fn teach_with_source(
        &mut self,
        leaf: &str,
        text: &str,
        id: Option<u64>,
        source: Option<&str>,
    ) -> Result<EditReport, String> {
        if let Some(s) = source {
            super::research::refuse_link_secret("source", s)?;
        }
        let mut r = self.teach_many(leaf, &[NewDoc { text, source, id }])?;
        Ok(r.pop().expect("one document, one report"))
    }

    /// NXDB-38b: teaches several documents to topic `leaf` as ONE edit: the same documents, ids, partition files
    /// and Merkle roots, edits file and topic counts as teaching them one by one in order (same duplicate rule, same
    /// target partition choice, same new-partition numbers), but each changed partition is written once, the log is
    /// synced once and there is one commit. A 120-part import rewrote its partition 120 times before (each rewrite
    /// re-reading and re-sketching the whole partition); now once.
    ///
    /// Duplicates: a text already in the topic, or earlier in this batch, is not stored again; its report names
    /// the existing document (`duplicate_of`). Report fields `root` and `partition_doc_bytes` describe the
    /// partition after the whole batch and after that document, `generation` the edit generation after it.
    ///
    /// Errors: as for `teach` for any document (then nothing is written: a batch is all or nothing), or more than
    /// 4,096 documents.
    ///
    /// Security: every document is validated before the lock is taken (CWE-20); a partition appended to must have
    /// the root the store committed (NIST SI-7, CWE-345); crash safety is the single-teach protocol (every `.next`
    /// file synced, log synced, then the edits commit, then the renames), which `open` already finishes or refuses
    /// partition by partition (CWE-662).
    pub(crate) fn teach_many(&mut self, leaf: &str, docs: &[NewDoc<'_>]) -> Result<Vec<EditReport>, String> {
        let t0 = Instant::now();
        check_leaf(leaf)?;
        if docs.len() > MAX_BATCH_DOCS {
            return Err(format!("at most {MAX_BATCH_DOCS} documents in one teach"));
        }
        let mut toks_all = Vec::with_capacity(docs.len());
        for d in docs {
            if d.text.is_empty() || d.text.len() > MAX_TEXT_BYTES || d.text.contains('\0') {
                return Err("text must be 1 byte to 64 KiB without NUL".into());
            }
            if let Some(s) = d.source {
                // SECURITY: a citation label is bounded and printable (CWE-20); it never names a file to open.
                if s.trim().is_empty() || s.len() > MAX_SOURCE_BYTES || s.chars().any(char::is_control) {
                    return Err(format!(
                        "source must be 1 to {MAX_SOURCE_BYTES} bytes without control characters"
                    ));
                }
            }
            let toks = tokens(d.text);
            if toks.is_empty() {
                return Err("text has no words".into());
            }
            toks_all.push(toks);
        }
        if docs.is_empty() {
            return Ok(Vec::new());
        }
        let _lock = self.begin_edit()?;
        let mut e = self
            .edits
            .clone()
            .unwrap_or_else(|| Edits::new(&self.router_root, self.edits_folded));
        let li = self.index.leaf_index(leaf);
        // The topic's partitions as successive teaches would see them, in partition order (new ones last).
        let mut slots: Vec<Slot> = li.map_or_else(Vec::new, |l| {
            self.index.by_leaf[l]
                .iter()
                .map(|&p| Slot {
                    p: Some(p),
                    name: self.files[p]
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or_default()
                        .to_string(),
                    shard: self.index.partitions[p].name.clone(),
                    bytes: self.index.partitions[p].bytes,
                    jsonl: None,
                    base: None,
                    sketch: None,
                    added: Vec::new(),
                    hashes: None,
                })
                .collect()
        });
        let slot_of: HashMap<usize, usize> = slots.iter().enumerate().filter_map(|(k, s)| Some((s.p?, k))).collect();
        let mut cache = DupCache::default();
        // Texts taught earlier in this batch: (id, slot, line offset).
        let mut seen: HashMap<&str, (u64, usize, u64)> = HashMap::new();
        let mut next_num: Option<usize> = None;
        let mut plan: Vec<Planned> = Vec::with_capacity(docs.len());
        for (i, d) in docs.iter().enumerate() {
            // NXDB-37: the same text already in this topic (or earlier in this batch) is not stored twice.
            if let Some(&(id, k, off)) = seen.get(d.text) {
                plan.push(Planned {
                    id,
                    slot: k,
                    dup: true,
                    created: false,
                    source: docs
                        .iter()
                        .zip(&plan)
                        .find(|(_, pl)| !pl.dup && pl.id == id)
                        .and_then(|(x, _)| x.source.map(|s| s.trim().to_string())),
                    bytes: slots[k].bytes,
                    generation: e.generation,
                    offset: Some(off),
                });
                continue;
            }
            if let Some(l) = li {
                if let Some((id, p, source)) = self.find_duplicate(l, d.text, &toks_all[i], &mut cache)? {
                    let k = slot_of[&p];
                    plan.push(Planned {
                        id,
                        slot: k,
                        dup: true,
                        created: false,
                        source,
                        bytes: slots[k].bytes,
                        generation: e.generation,
                        offset: None,
                    });
                    continue;
                }
            }
            let id = match d.id {
                Some(i) if e.ids_added.contains_key(&i) || self.locate(i)?.is_some() => {
                    return Err(format!("document id {i} already exists"))
                }
                Some(i) => i,
                None => {
                    let base = self.ids_base()?;
                    e.ids_base = Some(base);
                    e.next_id.max(base)
                }
            };
            if id == u64::MAX {
                return Err("document id out of range".into());
            }
            // The topic's smallest partition under the append cap (ties: lowest number), else a new partition.
            let target = slots
                .iter()
                .enumerate()
                .filter(|(_, s)| s.bytes < MAX_APPEND_BYTES)
                .min_by_key(|(k, s)| (s.bytes, *k))
                .map(|(k, _)| k);
            let created = target.is_none();
            let k = match target {
                Some(k) => k,
                None => {
                    let n = match next_num {
                        Some(n) => n,
                        // NXDB-56: partitions on the warm / archive tier are not in parts/, so the store's own
                        // list counts too (a number is never given twice).
                        None => list_parts(&self.dir)?
                            .iter()
                            .map(String::as_str)
                            .chain(self.files.iter().filter_map(|f| f.file_name()?.to_str()))
                            .filter(|n| is_part_file(n))
                            .filter_map(|n| n[1..7].parse::<usize>().ok())
                            .max()
                            .map_or(0, |n| n + 1),
                    };
                    if n > 999_999 {
                        return Err("the store has no free partition numbers".into());
                    }
                    next_num = Some(n + 1);
                    slots.push(Slot {
                        p: None,
                        name: part_file(n),
                        shard: format!("{leaf}/n{n:06}"),
                        bytes: 0,
                        jsonl: Some(Vec::new()),
                        base: None,
                        sketch: None,
                        added: Vec::new(),
                        hashes: Some(Vec::new()),
                    });
                    slots.len() - 1
                }
            };
            if slots[k].jsonl.is_none() {
                let p = slots[k].p.expect("only existing partitions start unread");
                let rp = read_raw_sketch(&self.files[p], self.sketch_bits)
                    .map_err(|e| super::tiers::unreadable_hint(&self.dir, &slots[k].name).unwrap_or(e))?;

                // SECURITY: append only to the partition state the store committed (NIST SI-7, CWE-345).
                if rp.root != self.metas[p].root {
                    return Err(format!("partition {} failed its check", slots[k].name));
                }
                slots[k].jsonl = Some(rp.jsonl);
                slots[k].base = Some(rp.root);
                slots[k].sketch = rp.sketch;
                slots[k].hashes = rp.hashes;
            }
            let line = match d.source {
                Some(s) => serde_json::json!({"id": id, "text": d.text, "source": s.trim()}),
                None => serde_json::json!({"id": id, "text": d.text}),
            };
            let j = slots[k].jsonl.as_mut().expect("read above");
            let off = j.len() as u64;
            j.extend_from_slice(line.to_string().as_bytes());
            j.push(b'\n');
            slots[k].bytes = j.len() as u64;
            if let Some(h) = slots[k].hashes.as_mut() {
                push_hash(h, d.text, off);
            }
            let grams = toks_all[i].windows(2).map(|w| bigram_bytes(&w[0], &w[1]));
            slots[k].added.extend(grams);
            e.generation += 1;
            e.add_doc(leaf, &toks_all[i], 1);
            e.ids_added.insert(id, slots[k].name.clone());
            e.text_keys.insert(id, super::text_key(d.text));
            e.next_id = e.next_id.max(id + 1);
            seen.insert(d.text, (id, k, off));
            plan.push(Planned {
                id,
                slot: k,
                dup: false,
                created,
                source: None,
                bytes: slots[k].bytes,
                generation: e.generation,
                offset: Some(off),
            });
        }
        // Final root of every partition this batch names (written ones get their new root below).
        let mut roots: Vec<String> = slots
            .iter()
            .map(|s| s.p.map(|p| self.metas[p].root.clone()).unwrap_or_default())
            .collect();
        let touched: Vec<usize> = (0..slots.len()).filter(|&k| slots[k].jsonl.is_some()).collect();
        if !touched.is_empty() {
            let mut blooms = Vec::with_capacity(touched.len());
            for &k in &touched {
                let s = &mut slots[k];
                let (root, bloom, sref) = self.write_next_appended(
                    &s.name,
                    &s.shard,
                    leaf,
                    s.jsonl.as_deref().unwrap_or_default(),
                    s.sketch.take(),
                    &s.added,
                    s.hashes.take(),
                )?;
                roots[k] = root;
                blooms.push((bloom, sref));
            }
            for (&k, (bloom, sref)) in touched.iter().zip(&blooms) {
                let s = &slots[k];
                let sizes = (s.bytes, bloom.encoded_len());
                e.set_part(
                    &s.name,
                    s.base.clone(),
                    roots[k].clone(),
                    (&s.shard, leaf),
                    sizes,
                    sref.clone(),
                );
            }
            // SECURITY: audit entries first (synced), then the commit (NIST AU-2, AU-10).
            let items: Vec<LogItem<'_>> = plan
                .iter()
                .zip(docs)
                .zip(&toks_all)
                .filter(|((pl, _), _)| !pl.dup)
                .map(|((pl, d), t)| LogItem {
                    op: "teach",
                    generation: pl.generation,
                    id: Some(pl.id),
                    leaf: Some(leaf),
                    partition: Some(&slots[pl.slot].name),
                    root: &roots[pl.slot],
                    text: Some(d.text),
                    words: t.len() as u64,
                })
                .collect();
            self.count_bytes(log_append_many(&self.dir, &items)?);
            // NXDB-38e: one journal record appended and synced: the commit point.
            let n = e.commit(&self.dir, self.edits.as_ref())?;
            self.edits_written = self.edits_written.saturating_add(n);
            for &k in &touched {
                publish_committed(&self.dir.join("parts").join(&slots[k].name))?;
            }
            // In memory, after the commit (a failure here leaves the files right; reopening picks them up).
            let ready = self.index.sketches_ready();
            let l = match li {
                Some(l) => l,
                None => self.index.add_leaf(leaf)?,
            };
            if self.models {
                for (pl, t) in plan.iter().zip(&toks_all) {
                    if !pl.dup {
                        self.index.apply_doc(l, t, 1)?;
                    }
                }
            }
            for (&k, (bloom, _)) in touched.iter().zip(blooms) {
                let p = match slots[k].p {
                    Some(p) => p,
                    None => {
                        let p = self.index.push_partition(PartitionInfo {
                            name: slots[k].shard.clone(),
                            leaf: l,
                            bytes: 0,
                            sketch: None,
                        })?;
                        self.files.push(self.dir.join("parts").join(&slots[k].name));
                        self.metas.push(super::PartMeta::default());
                        slots[k].p = Some(p);
                        p
                    }
                };
                self.after_write(p, slots[k].bytes, &roots[k], bloom, ready);
            }
            self.edits = Some(e);
            self.fold_if_due();
            self.restamp();
        }
        let ms = t0.elapsed().as_secs_f64() * 1e3;
        Ok(plan
            .into_iter()
            .map(|pl| {
                let s = &slots[pl.slot];
                EditReport {
                    op: "teach".into(),
                    id: pl.id,
                    leaf: leaf.into(),
                    shard: s.shard.clone(),
                    partition: s.name.clone(),
                    new_partition: pl.created,
                    root: roots[pl.slot].clone(),
                    generation: pl.generation,
                    partition_doc_bytes: pl.bytes,
                    ms,
                    duplicate_of: pl.dup.then_some(pl.id),
                    text_may_remain_in: Vec::new(),
                    duplicate_source: if pl.dup { pl.source } else { None },
                    offset: pl.offset,
                }
            })
            .collect())
    }

    /// NXDB-37: a document of topic `l` whose text is exactly `text`: (id, partition index, its source).
    ///
    /// NXDB-38b: partitions with text hash records ([`HASHES_SEGMENT`]) are checked by key: the records are read
    /// (16 bytes a document), and only a matching key reads the documents, to compare the text byte for byte. Other
    /// partitions are candidates when their word-pair sketch holds the text's first word pairs (a sketch has no false
    /// negatives), then their verified documents are compared. Partitions are tried in topic order, so the answer is
    /// the first document with this text, as before. A topic of at most 64 partitions is checked through the
    /// partitions' own records or sketches (read once per batch); a larger one first through the sliced sketch.
    ///
    /// Security: a candidate (or, for a small topic, any partition of the topic) that cannot be read or fails its
    /// Merkle root / chunk checks is an error, not a "no": a damaged partition could hide the duplicate (fail closed,
    /// CWE-345, NIST SI-7). A key match is never trusted alone (a 64-bit key can collide).
    fn find_duplicate(
        &self,
        l: usize,
        text: &str,
        toks: &[String],
        c: &mut DupCache,
    ) -> Result<Option<(u64, usize, Option<String>)>, String> {
        let grams: Vec<Vec<u8>> = toks[..toks.len().min(DEDUPE_PREFIX_WORDS)]
            .windows(2)
            .map(|w| bigram_bytes(&w[0], &w[1]))
            .collect();
        let key = text_key(text);
        let parts = &self.index.by_leaf[l];
        let failed = |p: usize| {
            let name = &self.index.partitions[p].name;
            self.tier_hint(p).unwrap_or_else(|| {
                format!("partition {name} of this topic failed its check; cannot look for a duplicate")
            })
        };
        let small = parts.len() <= OWN_SKETCH_TOPIC_PARTS;
        let cands: Vec<usize> = if small {
            parts.clone()
        } else if self.dup_keys {
            // NXDB-38g: sliced rows describe every partition as the router wrote it (an edited partition's base
            // state; a new partition has none) and every document taught since has its text key in the edits, so a
            // partition holding this text passes one of the two. Merged in topic order (the first document wins).
            let mut c = self.index.sketch_pass_items(&grams, Some(parts));
            if let Some(e) = &self.edits {
                for (id, _) in e.text_keys.iter().filter(|(_, k)| **k == key) {
                    // SECURITY: a key naming a partition this handle does not know is an inconsistent store, not a
                    // "no" (a missed candidate could hide the duplicate; fail closed, NIST SI-7).
                    let p = e
                        .ids_added
                        .get(id)
                        .and_then(|n| self.file_index(n))
                        .ok_or("the edits name a partition that is not in the store")?;
                    if parts.contains(&p) && !c.contains(&p) {
                        c.push(p);
                    }
                }
                c.sort_by_key(|p| parts.iter().position(|x| x == p));
            }
            c
        } else {
            self.index.sketch_pass_items(&grams, Some(parts))
        };
        for p in cands {
            match self.hash_match(p, key, text, c).ok_or_else(|| failed(p))? {
                HashCheck::Found(id, s) => return Ok(Some((id, p, s))),
                HashCheck::Absent => continue,
                HashCheck::NoRecords => {}
            }
            // No hash records: the sketch (small topics; a large topic's candidates passed the sliced one), then the
            // documents.
            if small {
                let holds = match &self.index.partitions[p].sketch {
                    Some(b) => grams.iter().all(|g| b.contains(g)),
                    None => {
                        if let Entry::Vacant(v) = c.sketches.entry(p) {
                            v.insert(self.own_sketch(p).ok_or_else(|| failed(p))?);
                        }
                        grams.iter().all(|g| c.sketches[&p].contains(g))
                    }
                };
                if !holds {
                    continue;
                }
            }
            if let Entry::Vacant(v) = c.docs.entry(p) {
                let (docs, _, _) = self.read_docs(p).ok_or_else(|| failed(p))?;
                let mut by_text = HashMap::with_capacity(docs.len());
                for (id, t, s) in docs {
                    by_text.entry(t).or_insert((id, s));
                }
                v.insert(by_text);
            }
            if let Some((id, s)) = c.docs[&p].get(text) {
                return Ok(Some((*id, p, s.clone())));
            }
        }
        Ok(None)
    }

    /// NXDB-38b: looks for `text` (key `key`) in partition `p` through its hash records (read once per batch); a
    /// matching key reads the partition's verified documents once and compares the line's text. None when the
    /// partition cannot be read or fails a check (root, chunk, or a record naming a line that is not a document).
    fn hash_match(&self, p: usize, key: u64, text: &str, c: &mut DupCache) -> Option<HashCheck> {
        if let Entry::Vacant(v) = c.keys.entry(p) {
            let mut r = self.open_part(p)?;
            let len = r.segment("docs/jsonl")?.length;
            let map = read_hashes(&mut r, len).ok()?.map(|(_, recs)| {
                let mut m: HashMap<u64, Vec<u64>> = HashMap::with_capacity(recs.len());
                for (k, off) in recs {
                    m.entry(k).or_default().push(off);
                }
                m
            });
            v.insert(map);
        }
        let Some(map) = &c.keys[&p] else {
            return Some(HashCheck::NoRecords);
        };
        let Some(offs) = map.get(&key) else {
            return Some(HashCheck::Absent);
        };
        if let Entry::Vacant(v) = c.raw.entry(p) {
            let mut r = self.open_part(p)?;
            v.insert(read_segment(&mut r, "docs/jsonl", MAX_DOCS_BYTES).ok()?);
        }
        let raw = &c.raw[&p];
        for &off in offs {
            let rest = raw.get(off as usize..)?;
            let line = &rest[..rest.iter().position(|b| *b == b'\n')?];
            // SECURITY: a record must point at a whole document line; anything else fails the check (CWE-345).
            let d: DocLine = serde_json::from_slice(line).ok()?;
            if d.text == text {
                return Some(HashCheck::Found(d.id, d.source));
            }
        }
        Some(HashCheck::Absent)
    }

    /// NXDB-38b: partition `p`'s own word-pair sketch, read from its file (root must be the expected one, every
    /// chunk verified, scheme checked); None when it cannot be read or fails a check.
    fn own_sketch(&self, p: usize) -> Option<router::Bloom> {
        let mut r = self.open_part(p)?;
        let seg = r.segment("router/sketch")?;
        if seg.attrs.get("scheme").map(String::as_str) != Some(super::SKETCH_SCHEME) {
            return None;
        }
        let b = read_segment(&mut r, "router/sketch", super::MAX_SKETCH_BYTES).ok()?;
        router::Bloom::from_bytes(&b).ok()
    }

    /// NXDB-35: forgets document `id`: its line leaves its partition file (replaced at once) and its words leave the
    /// topic counts. Errors as for `teach`, plus an unknown id.
    ///
    /// Tiers (NXDB-56): an older copy of the partition on the warm tier is removed at once, so no program that opened
    /// the store before can answer from it. Copies this call cannot or must not touch are named in
    /// `text_may_remain_in`. The document's words (not its text) stay in the edits files until `store compact`.
    ///
    /// Security: CWE-212, CWE-459 (no forgotten text left behind without a word about it).
    pub fn forget(&mut self, id: u64) -> Result<EditReport, String> {
        self.forget_from(id, None)
    }

    /// [`Store::forget`], only when the document came from `source` (when one is given): taught with that very source, or
    /// as one of the parts `source#part-N` that a long document or page is stored in.
    ///
    /// Security: for a program part that forgets its own documents by a number it noted earlier. The number may be free
    /// or belong to another document since then (forgotten by hand, then compacted), and that one must stay (CWE-367,
    /// CWE-639).
    ///
    /// Errors: as for [`Store::forget`]; "no document with id ..." when it has another source.
    pub fn forget_from(&mut self, id: u64, source: Option<&str>) -> Result<EditReport, String> {
        let t0 = Instant::now();
        let _lock = self.begin_edit()?;
        // NXDB-38b: an edit-only handle reads the topic counts now (the forget checks the words against them).
        self.load_models()?;
        let name = self.locate(id)?.ok_or_else(|| format!("no document with id {id}"))?;
        let p = self
            .file_index(&name)
            .ok_or("the id index names a partition that is not in the store")?;
        let (raw, current_root) =
            read_raw(&self.files[p]).map_err(|e| super::tiers::unreadable_hint(&self.dir, &name).unwrap_or(e))?;
        // SECURITY: forget only from the partition state the store committed (NIST SI-7, CWE-345; NXDB-38g: an
        // edit-only open no longer opens edited partitions, so this read is where their root is checked).
        if current_root != self.metas[p].root {
            return Err(format!("partition {name} failed its check"));
        }
        let mut kept = Vec::with_capacity(raw.len());
        let mut text = None;
        for line in raw.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
            let d: DocLine = serde_json::from_slice(line).map_err(|_| "a partition line is not valid".to_string())?;
            if d.id == id && text.is_none() {
                if source.is_some_and(|s| !d.source.as_deref().is_some_and(|own| crate::notebook::is_doc(own, s))) {
                    return Err(format!("no document with id {id} from this source"));
                }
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
        let (root, bloom, sref) = self.write_next(&name, &shard, &leaf, &kept)?;
        let mut e = self
            .edits
            .clone()
            .unwrap_or_else(|| Edits::new(&self.router_root, self.edits_folded));
        e.generation += 1;
        let sizes = (kept.len() as u64, bloom.encoded_len());
        e.set_part(&name, Some(current_root), root.clone(), (&shard, &leaf), sizes, sref);
        e.add_doc(&leaf, &toks, -1);
        let taught = e.ids_added.remove(&id).is_some();
        if !taught {
            e.ids_removed.insert(id);
        }
        e.text_keys.remove(&id);
        // SECURITY: who removed what stays accountable: the text's hash (not the text) is logged (NIST AU-2).
        let logged = log_append(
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
        self.count_bytes(logged);
        let n = e.commit(&self.dir, self.edits.as_ref())?; // commit point (NXDB-38e: journal append)
        self.edits_written = self.edits_written.saturating_add(n);
        publish_committed(&self.dir.join("parts").join(&name))?;
        // SECURITY: the older warm copy still holds the text, and its root is the one a program that is already running
        // expects: remove it now, and name what stays (CWE-212, CWE-459).
        let text_may_remain_in = super::tiers::after_forget(&self.dir, &name, || {
            // Only compacted partitions are sealed, so a text that came in after the last compaction is in no archive.
            taught && first_taught_since_compact(&self.dir, &text)
        });
        let ready = self.index.sketches_ready();
        let l = self.index.partitions[p].leaf;
        self.index.apply_doc(l, &toks, -1)?;
        self.after_write(p, kept.len() as u64, &root, bloom, ready);
        let generation = e.generation;
        self.edits = Some(e);
        self.fold_if_due();
        self.restamp();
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
            text_may_remain_in,
            duplicate_source: None,
            offset: None,
        })
    }
}

/// NXDB-38b: a store opened to write only (teach, forget, research remember, document import), for a process that
/// makes one change and exits, like the CLI. It skips the topic word table (9.3 MB of the 241k bench store's
/// 9.7 MB router: the largest part of an open) and reads the id index's header instead of the index. It writes the
/// same files, roots and edits as a full [`Store`] would. It has no query or compose method, so a handle without
/// topic counts can never answer from them. A forget (also a research remember of a changed page) reads the word
/// table first, because a forget checks the document's words against the counts.
pub struct EditStore {
    st: Store,
}

impl EditStore {
    /// Opens store folder `dir` for editing: topic names, partition list, committed edits and the sliced sketch's
    /// header (rows are read from disk when a duplicate check needs them).
    ///
    /// Errors: as for [`Store::open`]. A store with a v1 router (before NXDB-36) is opened in full.
    pub fn open(dir: &Path) -> Result<EditStore, String> {
        Self::open_with(dir, SlicedUse::OneShot)
    }

    /// `open` with an explicit sliced-sketch choice (the CLI's `--sliced`; per-partition sketches are never loaded
    /// into RAM for an edit: a small topic's duplicate check reads its partitions' own sketches).
    pub fn open_with(dir: &Path, sliced_use: SlicedUse) -> Result<EditStore, String> {
        Ok(EditStore {
            st: Store::open_inner(dir, 0, sliced_use, false)?,
        })
    }

    /// [`Store::teach`].
    pub fn teach(&mut self, leaf: &str, text: &str, id: Option<u64>) -> Result<EditReport, String> {
        self.st.teach(leaf, text, id)
    }

    /// [`Store::edits_bytes_written`].
    pub fn edits_bytes_written(&self) -> u64 {
        self.st.edits_bytes_written()
    }

    /// [`Store::disk_bytes_written`].
    pub fn disk_bytes_written(&self) -> u64 {
        self.st.disk_bytes_written()
    }

    /// [`Store::teach_with_source`].
    pub fn teach_with_source(
        &mut self,
        leaf: &str,
        text: &str,
        id: Option<u64>,
        source: Option<&str>,
    ) -> Result<EditReport, String> {
        self.st.teach_with_source(leaf, text, id, source)
    }

    /// [`Store::forget`] (reads the topic word table first).
    pub fn forget(&mut self, id: u64) -> Result<EditReport, String> {
        self.st.forget(id)
    }

    /// [`Store::forget_from`]: for a program that forgets its own documents by a number it noted earlier.
    pub fn forget_from(&mut self, id: u64, source: Option<&str>) -> Result<EditReport, String> {
        self.st.forget_from(id, source)
    }

    /// [`Store::research_remember`].
    pub fn research_remember(
        &mut self,
        url: &str,
        title: &str,
        content: &str,
        topic: &str,
        ttl_days: Option<u32>,
    ) -> Result<super::ResearchReport, String> {
        self.st.research_remember(url, title, content, topic, ttl_days)
    }

    /// [`Store::import_document`].
    pub fn import_document(
        &mut self,
        topic: &str,
        name: &str,
        markdown: &str,
        chunk_chars: usize,
    ) -> Result<super::ImportReport, String> {
        self.st.import_document(topic, name, markdown, chunk_chars)
    }

    /// [`Store::import_document_keyed`].
    pub fn import_document_keyed(
        &mut self,
        topic: &str,
        name: &str,
        markdown: &str,
        chunk_chars: usize,
        key: Option<&str>,
    ) -> Result<super::ImportReport, String> {
        self.st.import_document_keyed(topic, name, markdown, chunk_chars, key)
    }

    /// Edits generation in force.
    pub fn generation(&self) -> u64 {
        self.st.generation()
    }

    /// True once the topic word table was read (after a forget, or for a store with a v1 router).
    pub fn models_loaded(&self) -> bool {
        self.st.models
    }

    /// The full store, reading the word table now if it was skipped (for a caller that edits, then asks).
    ///
    /// Errors: as for [`Store::open`], or the store changed since this handle's last edit.
    pub fn into_store(mut self) -> Result<Store, String> {
        let _lock = lock_once(&self.st.dir)?;
        self.st.load_models()?;
        Ok(self.st)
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
    // NXDB-56: compact reads every partition from parts/.
    super::tiers::refuse_if_tiered(dir)?;
    let mut st = Store::open_with(dir, 0, SlicedUse::Off)?;
    // NXDB-36: a v1 router is rewritten as v2 (word-major) even when there are no edits: the upgrade path to the
    // fast open. NXDB-38i: so is a v2 router without stored word totals (`router/word-sums`), the upgrade path to
    // the lazy open. A v2 router with totals and without edits has nothing to fold.
    let has_sums = st.router_format == super::ROUTER_FORMAT
        && PartitionReader::open(&dir.join("router.nxdbp"))
            .map_err(|e| e.to_string())?
            .segment(super::WORD_SUMS_SEGMENT)
            .is_some();
    let upgrade = !has_sums;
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
    // NXDB-38i: the fold walks every word, so the whole table is read and checked first, and its stored totals
    // compared with the computed ones (an inconsistent router is refused here, NIST SI-7).
    st.index.make_words_resident()?;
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
        st.docs_codec,
    )?;
    log_append(dir, "compact", generation, None, None, None, &new_root, None, 0)?;
    publish_next(&rpath)?; // commit
    if let Some(mut v) = ids {
        write_ids(dir, &mut v, &new_root, st.files.len())?;
    }
    if e.is_some() {
        // NXDB-38e: the edits may live in the checkpoint, the journal or both; both are folded now. A file left by
        // a crash here has a generation <= the router's `edits_generation` and counts as folded.
        match std::fs::remove_file(dir.join(EDITS_FILE)) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err("cannot remove the folded edits file".into()),
        }
        journal::remove(dir)?;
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
    // NXDB-56: index-ids reads every partition from parts/.
    super::tiers::refuse_if_tiered(dir)?;
    let rr = super::open_router(dir)?;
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
        // NXDB-38e: checkpoint plus journal.
        edits_file_bytes: file_len(&dir.join(EDITS_FILE)) + journal::file_len(dir),
        open_seconds: st.open_seconds,
        sliced: st.sliced.clone(),
    })
}

/// True when the store has edits not yet folded into its router (the sliced sketch cannot be rebuilt then).
pub(crate) fn edits_in_force(dir: &Path) -> Result<bool, String> {
    let rr = super::open_router(dir)?;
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

    /// Documents that hold all words of `q` in a row, not the ones that a query names for a shorter run of them.
    fn found(st: &Store, q: &str) -> Vec<u64> {
        let r = st.query(q, 64, 3, 64, true);
        let whole = r.path != "span" || r.span_words == q.split_whitespace().count();
        r.matches.iter().filter(|_| whole).map(|m| m.id).collect()
    }

    /// A reader takes no lock. While another program teaches, forgets and compacts, every open must give one whole
    /// state: never an error, and never a store without its latest edits.
    #[test]
    fn a_store_can_be_opened_while_it_is_edited() {
        let dir = store("busy");
        let stop = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|s| {
            let w = s.spawn(|| {
                let mut n = 0u32;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    // The handle is opened again after each compaction, as another program would.
                    let mut st = Store::open(&dir, 64).unwrap();
                    st.teach("A/X/x1", &format!("windmill number {n} grinds barley"), None)
                        .unwrap();
                    let id = st.teach("B/Z/z1", &format!("ferry number {n}"), None).unwrap().id;
                    st.forget(id).unwrap();
                    if n % 4 == 3 {
                        compact(&dir, false).unwrap();
                    }
                    n += 1;
                }
                n
            });
            let end = Instant::now() + Duration::from_secs(3);
            let mut most = 0;
            while Instant::now() < end {
                let st = Store::open(&dir, 64).unwrap_or_else(|e| {
                    stop.store(true, std::sync::atomic::Ordering::Relaxed);
                    panic!("open during an edit: {e}")
                });
                // Taught texts never become fewer: a state without the edits in force would show.
                let now = st.index.total_docs();
                assert!(now + 1 >= most, "{now} documents after {most}");
                most = most.max(now);
            }
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
            assert!(w.join().unwrap() > 4, "the writer did not get far enough");
        });
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }

    #[test]
    fn refresh_follows_other_writers_and_keeps_the_options() {
        let dir = store("refresh");
        let mut a = Store::open_with(&dir, 7, SlicedUse::Off).unwrap();
        a.set_cache_mb(8);
        assert!(!a.refresh().unwrap(), "nothing changed");
        // Its own edits are known to the handle.
        let own = a.teach("A/X/x1", "windmill grinds barley", None).unwrap().id;
        assert!(a.is_current() && !a.refresh().unwrap());
        a.forget(own).unwrap();
        assert!(a.is_current());
        // Another handle's are not, until refresh.
        let mut b = Store::open(&dir, 64).unwrap();
        let id = b.teach("A/X/x1", "ferry crosses the fjord", None).unwrap().id;
        assert!(!a.is_current() && a.refresh().unwrap());
        assert_eq!(found(&a, "ferry crosses the fjord"), [id]);
        assert_eq!(
            found(&a, "red apple fruit"),
            [100],
            "the other texts of the changed file"
        );
        assert!(a.cache_stats().is_some(), "the cache stays on");
        a.teach("B/Z/z2", "camel caravan", None).unwrap();
        compact(&dir, false).unwrap();
        assert!(a.refresh().unwrap() && !b.is_current());
        // An open that fails leaves the handle as it was, and the next call tries again.
        let router = dir.join("router.nxdbp");
        let good = std::fs::read(&router).unwrap();
        std::fs::write(&router, b"damaged").unwrap();
        assert!(a.refresh().is_err() && a.refresh().is_err());
        std::fs::write(&router, good).unwrap();
        assert!(a.refresh().unwrap());
        assert_eq!(found(&a, "camel caravan").len(), 1);
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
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

    /// C5 of the findings of 2026-12-22: lines cut off the end, or a deleted log, still read as a whole log.
    #[test]
    fn a_cut_or_deleted_log_is_reported() {
        let dir = store("log-cut");
        let (log, at_end) = (dir.join(LOG_FILE), |d: &Path| history_at(d, u64::MAX).unwrap());
        assert_eq!(read_log(&dir, 0).unwrap().missing_edits, Some(0), "no edits, no log");
        let mut st = Store::open(&dir, 64).unwrap();
        for i in 0..4 {
            st.teach("A/X/x1", &format!("plum number {i}"), None).unwrap();
        }
        drop(st);
        let whole = read_log(&dir, 9).unwrap();
        assert_eq!((whole.store_generation, whole.missing_edits), (Some(4), Some(0)));
        let raw = std::fs::read_to_string(&log).unwrap();
        let first_two: String = raw.split_inclusive('\n').take(2).collect();
        std::fs::write(&log, &first_two).unwrap();
        let cut = read_log(&dir, 9).unwrap();
        assert_eq!((cut.chain_ok, cut.entries, cut.missing_edits), (true, 2, Some(2)));
        assert_eq!((at_end(&dir).taught_until, at_end(&dir).missing_edits), (2, Some(2)));
        assert!(log_fault(None, cut.missing_edits).unwrap().starts_with("2 edit(s)"));
        // More edits do not hide the gap, and neither does a compaction.
        Store::open(&dir, 64)
            .unwrap()
            .teach("A/X/x1", "one more plum", None)
            .unwrap();
        compact(&dir, false).unwrap();
        let later = read_log(&dir, 9).unwrap();
        assert_eq!((later.store_generation, later.missing_edits), (Some(5), Some(2)));
        std::fs::remove_file(&log).unwrap();
        let gone = read_log(&dir, 9).unwrap();
        assert_eq!((gone.chain_ok, gone.entries, gone.missing_edits), (true, 0, Some(5)));
        // A file with the name of a snapshot's manifest excuses nothing.
        std::fs::write(dir.join(crate::snapshot::MANIFEST_FILE), b"").unwrap();
        let named = read_log(&dir, 9).unwrap();
        assert_eq!((named.edits_before_log, named.missing_edits), (5, Some(5)));
        // A folder that is no store is an error, not a store without edits.
        assert!(read_log(&dir.join("nothing"), 9).unwrap_err().contains("no nxdb store"));
        assert!(history_at(&dir.join("nothing"), 9).is_err());
    }

    /// A pulled store has no log of the edits before the pull. Only those are excused, whatever happens to the log later.
    #[test]
    fn a_pulled_store_excuses_only_the_edits_before_the_pull() {
        let dir = store("log-pulled");
        let mut st = Store::open(&dir, 64).unwrap();
        for i in 0..3 {
            st.teach("A/X/x1", &format!("plum number {i}"), None).unwrap();
        }
        drop(st);
        compact(&dir, false).unwrap();
        let snap = dir.with_extension("snap");
        let _ = std::fs::remove_dir_all(&snap);
        crate::snapshot::create(&dir, &snap, "", None).unwrap();
        let state = |n: usize| {
            let r = read_log(&snap, n).unwrap();
            (r.entries, r.edits_before_log, r.missing_edits)
        };
        assert_eq!(state(9), (0, 3, Some(0)));
        index_ids(&snap).unwrap();
        let mut st = Store::open(&snap, 64).unwrap();
        st.teach("A/X/x1", "a pear after the pull", None).unwrap();
        drop(st);
        assert_eq!(state(9), (1, 3, Some(0)));
        compact(&snap, false).unwrap();
        Store::open(&snap, 64)
            .unwrap()
            .teach("A/X/x1", "a second pear", None)
            .unwrap();
        assert_eq!(state(9), (3, 3, Some(0)));
        // The log of the edits made here is deleted: they are missing, also when edits go on.
        std::fs::remove_file(snap.join(LOG_FILE)).unwrap();
        assert_eq!(state(9), (0, 5, Some(2)));
        assert_eq!(history_at(&snap, u64::MAX).unwrap().missing_edits, Some(2));
        Store::open(&snap, 64)
            .unwrap()
            .teach("A/X/x1", "a third pear", None)
            .unwrap();
        assert_eq!(state(9), (1, 5, Some(3)), "two edits and the compaction");
        let _ = std::fs::remove_dir_all(&snap);
    }

    /// Nothing was compared when the store cannot be read, and that is not "nothing is missing".
    #[test]
    fn a_log_beside_a_damaged_store_is_not_called_whole() {
        let dir = store("log-damaged");
        Store::open(&dir, 64).unwrap().teach("A/X/x1", "a plum", None).unwrap();
        let router = dir.join("router.nxdbp");
        let whole = std::fs::read(&router).unwrap();
        std::fs::write(&router, &whole[..whole.len() / 2]).unwrap();
        let r = read_log(&dir, 9).unwrap();
        assert_eq!((r.chain_ok, r.store_generation, r.missing_edits), (true, None, None));
        assert_eq!(history_at(&dir, u64::MAX).unwrap().missing_edits, None);
        assert!(log_fault(None, None).unwrap().contains("cannot be read"));
        assert!(log_fault(Some(3), None).unwrap().contains("line 3"));
        assert_eq!(log_fault(None, Some(0)), None);
    }

    /// The entry of a compaction carries no new number, so its line is missed by the router's root.
    #[test]
    fn a_compaction_line_that_was_cut_off_is_missed() {
        let dir = store("log-compact-line");
        let log = dir.join(LOG_FILE);
        let teach = |t: &str| {
            Store::open(&dir, 64).unwrap().teach("A/X/x1", t, None).unwrap();
        };
        teach("first plum");
        teach("second plum");
        let short = std::fs::read(&log).unwrap();
        compact(&dir, false).unwrap();
        assert_eq!(read_log(&dir, 9).unwrap().missing_edits, Some(0));
        std::fs::write(&log, &short).unwrap();
        assert_eq!(read_log(&dir, 9).unwrap().missing_edits, Some(1));
        teach("third plum");
        assert_eq!(read_log(&dir, 9).unwrap().missing_edits, Some(1));
        // The next compaction writes the router again, and its entry is there.
        compact(&dir, false).unwrap();
        assert_eq!(read_log(&dir, 9).unwrap().missing_edits, Some(0));
    }

    /// The files of a store but for its log, to put an earlier state back under the log as a crash would leave it.
    fn state_files(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
        let list = |d: &Path| {
            std::fs::read_dir(d)
                .unwrap()
                .map(|e| e.unwrap().path())
                .collect::<Vec<_>>()
        };
        [list(dir), list(&dir.join("parts"))]
            .concat()
            .into_iter()
            .filter(|p| p.is_file() && !p.ends_with(LOG_FILE))
            .map(|p| (p.clone(), std::fs::read(&p).unwrap()))
            .collect()
    }

    /// Puts back what [`state_files`] read.
    fn put_back(dir: &Path, files: &[(PathBuf, Vec<u8>)]) {
        for (p, _) in state_files(dir) {
            std::fs::remove_file(p).unwrap();
        }
        for (p, bytes) in files {
            std::fs::write(p, bytes).unwrap();
        }
    }

    /// The end of a crash in an import, before anything was learned again: its entries are above the store's number. When
    /// the real edits made after it are cut off, the numbers of the crash hide the gap, but not the root of the last edit.
    #[test]
    fn entries_of_a_crash_do_not_count_and_do_not_hide_a_cut_end() {
        let dir = store("log-crash-end");
        let log = dir.join(LOG_FILE);
        Store::open(&dir, 64)
            .unwrap()
            .teach("A/X/x1", "first plum", None)
            .unwrap();
        let before = state_files(&dir);
        let mut st = Store::open(&dir, 64).unwrap();
        for i in 0..5 {
            st.teach("A/X/x1", &format!("lost plum {i}"), None).unwrap();
        }
        drop(st);
        put_back(&dir, &before);
        let r = read_log(&dir, 9).unwrap();
        assert_eq!((r.entries, r.uncommitted, r.missing_edits), (6, 5, Some(0)));
        let h = history_at(&dir, u64::MAX).unwrap();
        assert_eq!((h.taught_until, h.uncommitted, h.missing_edits), (1, 5, Some(0)));
        assert_eq!(h.learned_live, BTreeMap::from([("A/X/x1".to_string(), 1)]));
        let crash = std::fs::read(&log).unwrap();
        let mut st = Store::open(&dir, 64).unwrap();
        st.forget(104).unwrap();
        st.teach("B/Z/z1", "lake shore water", None).unwrap();
        drop(st);
        let r = read_log(&dir, 9).unwrap();
        assert_eq!((r.entries, r.uncommitted, r.missing_edits), (8, 5, Some(0)));
        std::fs::write(&log, &crash).unwrap();
        assert_eq!(read_log(&dir, 9).unwrap().missing_edits, Some(1));
        // The crash alone, then a compaction: the entries above its number never took effect.
        put_back(&dir, &before);
        compact(&dir, false).unwrap();
        let r = read_log(&dir, 9).unwrap();
        assert_eq!((r.uncommitted, r.missing_edits), (5, Some(0)), "{r:?}");
        assert_eq!(history_at(&dir, u64::MAX).unwrap().taught_until, 1);
    }

    /// A store put back to an earlier state under a log that was kept, as after a crash in the middle of an import.
    #[test]
    fn entries_of_edits_that_never_took_effect_are_counted_all() {
        let dir = store("log-crash");
        let before = state_files(&dir);
        let mut st = Store::open(&dir, 64).unwrap();
        for i in 0..3 {
            st.teach("A/X/x1", &format!("plum number {i}"), None).unwrap();
        }
        drop(st);
        put_back(&dir, &before);
        let mut st = Store::open(&dir, 64).unwrap();
        st.teach("A/X/x1", "the only plum that counts", None).unwrap();
        let r = read_log(&dir, 9).unwrap();
        assert_eq!(
            (r.entries, r.uncommitted, r.store_generation, r.missing_edits),
            (4, 3, Some(1), Some(0))
        );
        let h = history_at(&dir, u64::MAX).unwrap();
        assert_eq!((h.taught_until, h.uncommitted, h.missing_edits), (1, 3, Some(0)));
    }

    #[test]
    fn an_entry_after_a_lost_line_end_keeps_the_chain() {
        let dir = store("log-line-end");
        let mut st = Store::open(&dir, 64).unwrap();
        st.teach("A/X/x1", "first plum", None).unwrap();
        let log = dir.join(LOG_FILE);
        let raw = std::fs::read_to_string(&log).unwrap();
        std::fs::write(&log, raw.trim_end()).unwrap();
        st.teach("A/X/x1", "second plum", None).unwrap();
        let r = read_log(&dir, 9).unwrap();
        assert_eq!((r.entries, r.chain_ok, r.missing_edits), (2, true, Some(0)));
    }

    #[test]
    fn history_folds_the_log_up_to_a_moment() {
        // NXDB-40b: teach two, forget one of them and one built document, compact; then ask about moments.
        let dir = store("history");
        let mut st = Store::open(&dir, 64).unwrap();
        let a = st.teach("A/X/x1", "plum tree fruit", None).unwrap();
        let b = st.teach("B/Z/z1", "lake shore water", None).unwrap();
        st.forget(a.id).unwrap();
        st.forget(104).unwrap();
        drop(st);
        compact(&dir, false).unwrap();
        let all = history_at(&dir, u64::MAX).unwrap();
        assert!(all.chain_ok);
        assert_eq!(
            (
                all.taught_until,
                all.forgotten_until,
                all.compactions_until,
                all.built_forgotten,
                all.uncommitted
            ),
            (2, 2, 1, 1, 0)
        );
        assert_eq!(all.learned_live, BTreeMap::from([("B/Z/z1".to_string(), 1)]));
        assert_eq!(
            (all.taught_since, all.forgotten_since, all.compactions_since),
            (0, 0, 0)
        );
        let first = read_log(&dir, 10).unwrap().tail[0].unix_ms;
        assert_eq!(all.log_started_unix_ms, Some(first));
        // Before the first entry: nothing yet, everything since.
        let none = history_at(&dir, first - 1).unwrap();
        assert_eq!(
            (none.taught_until, none.forgotten_until, none.learned_live.len()),
            (0, 0, 0)
        );
        assert_eq!(
            (none.taught_since, none.forgotten_since, none.compactions_since),
            (2, 2, 1)
        );
        // Every moment splits the same five edits into "until" and "since".
        for e in read_log(&dir, 10).unwrap().tail {
            let h = history_at(&dir, e.unix_ms).unwrap();
            assert_eq!(h.taught_until + h.taught_since, 2);
            assert_eq!(h.forgotten_until + h.forgotten_since, 2);
            assert_eq!(h.compactions_until + h.compactions_since, 1);
        }
        assert!(b.id != a.id);
        // A changed entry stops the fold there (nothing after it is believed).
        let raw = std::fs::read_to_string(dir.join(LOG_FILE)).unwrap();
        std::fs::write(
            dir.join(LOG_FILE),
            raw.replacen("\"op\":\"forget\"", "\"op\":\"teach\"", 1),
        )
        .unwrap();
        let h = history_at(&dir, u64::MAX).unwrap();
        assert_eq!((h.chain_ok, h.first_bad_line, h.taught_until), (false, Some(3), 2));
        // A store without a log has no history.
        let empty = history_at(&store("history-empty"), 5).unwrap();
        assert_eq!((empty.log_started_unix_ms, empty.taught_until), (None, 0));
    }

    #[test]
    fn moments_parse_strictly() {
        assert_eq!(parse_moment("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_moment("2026-12-13T08:00:00Z"), Some(1_797_148_800_000));
        assert_eq!(parse_moment("2000-02-29T12:34:56.789Z"), Some(951_827_696_789));
        assert_eq!(parse_moment("1797148800000"), Some(1_797_148_800_000));
        for bad in [
            "",
            "abc",
            "2026-02-29T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-12-13 08:00:00Z",
            "2026-12-13T24:00:00Z",
            "2026-12-13T08:00:00",
            "2026-12-13T08:00:00.5Z",
            "1969-12-31T23:59:59Z",
            "12345678901234567",
            "-5",
        ] {
            assert_eq!(parse_moment(bad), None, "{bad}");
        }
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
        let mut edited = Store::open(&dir, 64).unwrap();
        let c = compact(&dir, true).unwrap();
        assert!(c.compacted && !c.resliced && c.documents == 7 && c.topics == 6);
        assert!(!dir.join(EDITS_FILE).exists());
        crate::sliced::build(&dir, 4).unwrap();
        let mut re = Store::open(&dir, 64).unwrap();
        assert_eq!(re.sliced, "ram");
        assert_eq!(found(&re, "glacier ice"), vec![500]);
        assert!(found(&re, "red apple").is_empty());
        // NXDB-38h: the compacted router has the edited counts and refreshes the vocabulary size (edits keep the
        // router's): with that size the edited store scores exactly like the compacted one.
        assert!(re.index.word_stats().0 > edited.index.word_stats().0);
        edited.index.set_vocab_size(re.index.word_stats().0 as usize);
        assert_eq!(scores(&re), scores(&edited));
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
    fn edit_only_open_skips_edited_partitions_and_finds_duplicates_by_key() {
        // NXDB-38g: an edit-only handle takes edited partitions from the edits (no file opened, no sketch read) and
        // finds a large topic's duplicates through the sliced rows plus the edits' text keys.
        let d = tmp("dupkeys");
        let mut s = String::new();
        for i in 0..70 {
            s.push_str(&format!(
                "{{\"id\":{i},\"l1\":\"Big\",\"l2\":\"T\",\"l3\":\"t\",\"shard\":\"Big/T/t/s{i:03}\",\
                 \"text\":\"base{i} alpha beta gamma delta\"}}\n"
            ));
        }
        s.push_str("{\"id\":1000,\"l1\":\"Small\",\"l2\":\"S\",\"l3\":\"s\",\"shard\":\"Small/S/s/s000\",\"text\":\"lonely small topic text\"}\n");
        std::fs::write(d.join("corpus.jsonl"), &s).unwrap();
        build(&d.join("corpus.jsonl"), &d.join("store"), 4).unwrap();
        let dir = d.join("store");
        crate::sliced::build(&dir, 4).unwrap();
        let ta = "zebra quokka unique taught text one";
        let tb = "okapi narwhal unique taught text two";
        let mut st = EditStore::open(&dir).unwrap();
        let a = st.teach("Big/T/t", ta, None).unwrap();
        let pb = dir
            .join("parts")
            .join(part_file(a.partition[1..7].parse::<usize>().unwrap() + 1));
        let before_b = std::fs::read(&pb).unwrap();
        let b = st.teach("Big/T/t", tb, None).unwrap();
        assert!(a.duplicate_of.is_none() && b.duplicate_of.is_none());
        assert_eq!(dir.join("parts").join(&b.partition), pb);
        drop(st);
        // A crash after b's commit, before its publish: the old file is back and the new one waits as `.next`. b's
        // partition is in the last journal record, so the edit-only open finishes it as a full open does.
        std::fs::rename(&pb, next_of(&pb)).unwrap();
        std::fs::write(&pb, &before_b).unwrap();
        let mut st = EditStore::open(&dir).unwrap();
        assert!(st.st.dup_keys);
        assert!(!next_of(&pb).exists());
        // The taught texts are found by key (their partitions' sliced rows predate them), base texts by rows.
        assert_eq!(st.teach("Big/T/t", ta, None).unwrap().duplicate_of, Some(a.id));
        assert_eq!(st.teach("Big/T/t", tb, None).unwrap().duplicate_of, Some(b.id));
        assert_eq!(
            st.teach("Big/T/t", "base7 alpha beta gamma delta", None)
                .unwrap()
                .duplicate_of,
            Some(7)
        );
        // A forgotten document's key goes with it: the text can be taught again.
        st.forget(a.id).unwrap();
        let again = st.teach("Big/T/t", ta, None).unwrap();
        assert_eq!(again.duplicate_of, None);
        drop(st);
        let mut st = EditStore::open(&dir).unwrap();
        assert_eq!(st.teach("Big/T/t", ta, None).unwrap().duplicate_of, Some(again.id));
        drop(st);
        // Damage to an edited partition that an earlier record names: the edit-only open does not read it, and the
        // duplicate check that needs it refuses (fail closed; a full open finds it when a query reads it).
        let pa = dir.join("parts").join(&again.partition);
        let mut bytes = std::fs::read(&pa).unwrap();
        let at = bytes.windows(5).position(|w| w == b"zebra").unwrap();
        bytes[at] ^= 0x20;
        std::fs::write(&pa, &bytes).unwrap();
        st = EditStore::open(&dir).unwrap();
        assert!(st.teach("Big/T/t", ta, None).unwrap_err().contains("failed its check"));
        let _ = std::fs::remove_dir_all(&d);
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
        // Edits checkpoint damaged on disk: refused at open (NXDB-38e: edits until a fold writes one).
        let mut i = 0;
        while !dir.join(EDITS_FILE).exists() {
            a.teach("A/X/x1", &format!("checkpoint filler {i}"), None).unwrap();
            i += 1;
        }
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

    /// Copies a built store folder (parts and all) to a new folder `tag`.
    fn copy_store(src: &Path, tag: &str) -> PathBuf {
        let d = tmp(tag).join("store");
        std::fs::create_dir_all(d.join("parts")).unwrap();
        for e in std::fs::read_dir(src).unwrap() {
            let e = e.unwrap();
            if e.file_type().unwrap().is_file() {
                std::fs::copy(e.path(), d.join(e.file_name())).unwrap();
            }
        }
        for e in std::fs::read_dir(src.join("parts")).unwrap() {
            let e = e.unwrap();
            std::fs::copy(e.path(), d.join("parts").join(e.file_name())).unwrap();
        }
        d
    }

    /// Documents for the batch tests: a copy of a built document, a new text twice, cited ones, and enough big ones
    /// (20 x 60,000 bytes, distinct words) to fill the topic's two partitions past the append cap and start a third.
    fn batch_docs() -> Vec<(String, Option<String>)> {
        let mut v = vec![
            ("red apple fruit sweet orchard".to_string(), None),
            (
                "pear tree in the walled garden".to_string(),
                Some("https://e.org/pear".to_string()),
            ),
            (
                "pear tree in the walled garden".to_string(),
                Some("https://e.org/other".to_string()),
            ),
            ("quince jelly recipe".to_string(), None),
        ];
        for i in 0..20 {
            let body: String = (0..8_000).map(|w| format!("w{i}x{w} ")).collect();
            v.push((
                body[..60_000].trim_end().to_string(),
                Some(format!("big.md#part-{}", i + 1)),
            ));
        }
        v.push(("quince jelly recipe".to_string(), None));
        v
    }

    /// The edits in force of store `dir`, with the merged word counts (NXDB-38e: however checkpoint and journal
    /// hold them).
    fn edits_of(dir: &Path) -> Edits {
        let rr = PartitionReader::open(&dir.join("router.nxdbp")).unwrap();
        let e = Edits::load_for(dir, &rr.manifest().root, None).unwrap().unwrap();
        e.load_merged(dir).unwrap()
    }

    /// Every topic count of a handle: topics, documents per topic, the merged word table (NXDB-38e checks).
    type Counts = (Vec<String>, Vec<u64>, Vec<(String, Vec<(u32, u32)>)>);
    fn counts(st: &Store) -> Counts {
        let mut words = Vec::new();
        st.index
            .merged_table()
            .unwrap()
            .for_each(|w, p| words.push((w.to_string(), p)));
        (st.index.leaves.clone(), st.index.leaf_docs().to_vec(), words)
    }

    /// NXDB-38h: rewrites store `dir`'s edits in the 38e / 38g formats (a v2 checkpoint with the topic-major word
    /// segment, the first `legacy` journal records with topic-major blobs and no `word_table` flag; later records
    /// stay edit word tables), keeping their meaning.
    fn rewrite_as_v2(dir: &Path, legacy: usize) {
        let rr = PartitionReader::open(&dir.join("router.nxdbp")).unwrap();
        let e = Edits::load_for(dir, &rr.manifest().root, None).unwrap().unwrap();
        let (info, mut r) = checkpoint_info(dir).unwrap().expect("a checkpoint");
        assert_eq!(info.format, EDITS_FORMAT);
        // The checkpoint: same head (format v2), word changes as the topic-major segment.
        let mut head: serde_json::Value =
            serde_json::from_slice(&read_segment(&mut r, "router/edits", MAX_EDITS_BYTES).unwrap()).unwrap();
        head["format"] = EDITS_FORMAT_V2.into();
        let head = serde_json::to_vec(&head).unwrap();
        let mut words = journal::WordCounts::new();
        EditTable::decode(read_segment(&mut r, TABLE_SEGMENT, 1 << 30).unwrap())
            .unwrap()
            .add_to(&mut words)
            .unwrap();
        let blob = journal::encode_words(&words);
        drop(r);
        let path = dir.join(EDITS_FILE);
        let mut w = PartitionWriter::create_replacing(&path, 1 << 20, 16 * 1024).unwrap();
        w.set_attr("store_format", STORE_FORMAT);
        w.set_attr("edits_format", EDITS_FORMAT_V2);
        w.set_attr("generation", &info.generation.to_string());
        w.set_attr("base_router_root", &info.base_router_root);
        w.add_segment(
            "router/edits",
            SegmentKind::Meta,
            BTreeMap::new(),
            &mut &head[..],
            head.len() as u64,
        )
        .unwrap();
        let mut attrs = BTreeMap::new();
        attrs.insert("scheme".to_string(), "nxdb-words-v1".to_string());
        w.add_segment(
            WORDS_SEGMENT,
            SegmentKind::Meta,
            attrs,
            &mut &blob[..],
            blob.len() as u64,
        )
        .unwrap();
        let root = w.finish().unwrap().root;
        // The journal: every record again, chained from the new checkpoint root, in the old record format.
        let j = &e.disk.journal;
        let old: Vec<(u64, Vec<u8>, Vec<u8>)> = (0..j.records.len())
            .map(|i| {
                if i >= legacy {
                    return (
                        j.records[i].generation,
                        j.head_of(i).to_vec(),
                        j.words_of(i).unwrap().to_vec(),
                    );
                }
                let mut h: serde_json::Value = serde_json::from_slice(j.head_of(i)).unwrap();
                assert_eq!(h["word_table"], true);
                h.as_object_mut().unwrap().remove("word_table");
                let mut wc = journal::WordCounts::new();
                EditTable::decode(j.words_of(i).unwrap().to_vec())
                    .unwrap()
                    .add_to(&mut wc)
                    .unwrap();
                (
                    j.records[i].generation,
                    serde_json::to_vec(&h).unwrap(),
                    journal::encode_words(&wc),
                )
            })
            .collect();
        assert!(!old.is_empty(), "the test needs journal records");
        journal::remove(dir).unwrap();
        let base = journal::Base {
            generation: info.generation,
            root,
        };
        let mut nj = journal::read(dir, &base, true).unwrap();
        for (g, h, b) in &old {
            nj.append(dir, &base, *g, h, b).unwrap();
        }
    }

    #[test]
    fn older_edit_formats_open_the_same_and_fold_to_v3() {
        // NXDB-38h: a store whose edits are in the 38e / 38g formats (v2 checkpoint, topic-major journal records,
        // here followed by one edit word table record) opens with the same counts and answers as in the v3 formats,
        // and the next edit folds everything to a v3 checkpoint.
        let dir = store("legacy-v2");
        let mut st = Store::open(&dir, 64).unwrap();
        let mut i = 0u64;
        // Teach until there is a checkpoint and at least two journal records after it.
        while !(dir.join(EDITS_FILE).exists()
            && journal::read(dir.as_path(), &edits_of_base(&dir), true)
                .unwrap()
                .records
                .len()
                >= 2)
        {
            st.teach(
                ["A/X/x1", "B/Z/z1"][i as usize % 2],
                &format!("legacy page {i} word{i} apple river"),
                None,
            )
            .unwrap();
            i += 1;
            assert!(i < 200, "no checkpoint with records");
        }
        let (want_counts, want_scores) = (counts(&st), scores(&st));
        let want_found = found(&st, "legacy page 3");
        let records = journal::read(dir.as_path(), &edits_of_base(&dir), true)
            .unwrap()
            .records
            .len();
        drop(st);
        rewrite_as_v2(&dir, records - 1);
        assert_eq!(
            PartitionReader::open(&dir.join(EDITS_FILE)).unwrap().manifest().attrs["edits_format"],
            EDITS_FORMAT_V2
        );
        let re = Store::open(&dir, 64).unwrap();
        assert_eq!(counts(&re), want_counts);
        assert_eq!(scores(&re), want_scores);
        assert_eq!(found(&re, "legacy page 3"), want_found);
        // The next edit folds the old formats: a v3 checkpoint and no journal.
        let mut st = re;
        st.teach("A/X/x1", "upgrade page fold", None).unwrap();
        assert_eq!(
            PartitionReader::open(&dir.join(EDITS_FILE)).unwrap().manifest().attrs["edits_format"],
            EDITS_FORMAT
        );
        assert!(!dir.join(journal::JOURNAL_FILE).exists());
        let re = Store::open(&dir, 64).unwrap();
        assert_eq!(counts(&re), counts(&st));
        assert_eq!(found(&re, "legacy page 3"), want_found);
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }

    /// NXDB-38j: rewrites store `dir`'s edits as NXDB-38h / 38i wrote them (a v3 checkpoint holding an `NXDBEWT1`
    /// table in 1 MiB chunks, journal records with `NXDBEWT1` tables), keeping their meaning.
    fn rewrite_as_v3(dir: &Path) {
        let rr = PartitionReader::open(&dir.join("router.nxdbp")).unwrap();
        let e = Edits::load_for(dir, &rr.manifest().root, None).unwrap().unwrap();
        let (info, mut r) = checkpoint_info(dir).unwrap().expect("a checkpoint");
        assert_eq!(info.format, EDITS_FORMAT);
        let mut head: serde_json::Value =
            serde_json::from_slice(&read_segment(&mut r, "router/edits", MAX_EDITS_BYTES).unwrap()).unwrap();
        head["format"] = EDITS_FORMAT_V3.into();
        let head = serde_json::to_vec(&head).unwrap();
        let blob = crate::edit_table::to_v1(&read_segment(&mut r, TABLE_SEGMENT, 1 << 30).unwrap());
        drop(r);
        let path = dir.join(EDITS_FILE);
        let mut w = PartitionWriter::create_replacing(&path, 1 << 20, 16 * 1024).unwrap();
        w.set_attr("store_format", STORE_FORMAT);
        w.set_attr("edits_format", EDITS_FORMAT_V3);
        w.set_attr("generation", &info.generation.to_string());
        w.set_attr("base_router_root", &info.base_router_root);
        for (name, scheme, b) in [
            ("router/edits", None, &head),
            (TABLE_SEGMENT, Some("nxdb-ewt-v1"), &blob),
        ] {
            let mut attrs = BTreeMap::new();
            if let Some(sc) = scheme {
                attrs.insert("scheme".to_string(), sc.to_string());
            }
            w.add_segment(name, SegmentKind::Meta, attrs, &mut &b[..], b.len() as u64)
                .unwrap();
        }
        let root = w.finish().unwrap().root;
        let j = &e.disk.journal;
        let old: Vec<(u64, Vec<u8>, Vec<u8>)> = (0..j.records.len())
            .map(|i| {
                let b = j.words_of(i).unwrap();
                let b = if b.is_empty() {
                    Vec::new()
                } else {
                    crate::edit_table::to_v1(b)
                };
                (j.records[i].generation, j.head_of(i).to_vec(), b)
            })
            .collect();
        assert!(!old.is_empty(), "the test needs journal records");
        journal::remove(dir).unwrap();
        let base = journal::Base {
            generation: info.generation,
            root,
        };
        let mut nj = journal::read(dir, &base, true).unwrap();
        for (g, h, b) in &old {
            nj.append(dir, &base, *g, h, b).unwrap();
        }
    }

    #[test]
    fn v3_edits_open_the_same_and_fold_to_v4() {
        // NXDB-38j: a store whose edits NXDB-38h / 38i wrote (v3 checkpoint, NXDBEWT1 tables, decoded whole) opens
        // with the same counts and answers as in v4 (tables read lazily), and the next edit folds it to v4.
        let dir = store("legacy-v3");
        let mut st = Store::open(&dir, 64).unwrap();
        let mut i = 0u64;
        while !(dir.join(EDITS_FILE).exists()
            && journal::read(dir.as_path(), &edits_of_base(&dir), true)
                .unwrap()
                .records
                .len()
                >= 2)
        {
            st.teach(
                ["A/X/x1", "B/Z/z1"][i as usize % 2],
                &format!("vthree page {i} word{i} apple river"),
                None,
            )
            .unwrap();
            i += 1;
            assert!(i < 200, "no checkpoint with records");
        }
        let (want_counts, want_scores) = (counts(&st), scores(&st));
        let want_found = found(&st, "vthree page 3");
        drop(st);
        let lazy = Store::open(&dir, 64).unwrap();
        assert!(lazy.index.edit_word_stats().0 >= 3);
        assert_eq!(
            (counts(&lazy), scores(&lazy)),
            (want_counts.clone(), want_scores.clone())
        );
        drop(lazy);
        rewrite_as_v3(&dir);
        let re = Store::open(&dir, 64).unwrap();
        assert_eq!(counts(&re), want_counts);
        assert_eq!(scores(&re), want_scores);
        assert_eq!(found(&re, "vthree page 3"), want_found);
        let mut st = re;
        st.teach("A/X/x1", "upgrade page fold", None).unwrap();
        let info = checkpoint_info(&dir).unwrap().unwrap().0;
        assert_eq!(info.format, EDITS_FORMAT);
        assert!(!dir.join(journal::JOURNAL_FILE).exists());
        let re = Store::open(&dir, 64).unwrap();
        assert_eq!(counts(&re), counts(&st));
        assert_eq!(found(&re, "vthree page 3"), want_found);
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }

    #[test]
    fn lazy_edit_tables_and_sketch_places_fail_closed() {
        // NXDB-38j: with a sliced sketch, a full open takes edited partitions' sketches from the places the edits
        // recorded (hash checked) and reads the checkpoint's edit word table block by block. Answers are the live
        // handle's; a changed table chunk fails the query that needs it (and compaction); a changed sketch falls
        // back to the file, whose root check refuses the open; a changed document byte is found when it is read.
        let dir = store("lazy-edits");
        crate::sliced::build(&dir, 4).unwrap();
        let mut st = Store::open(&dir, 64).unwrap();
        for i in 0..14u64 {
            let words: Vec<String> = (0..1400).map(|k| format!("zq{i:02}x{k:04}")).collect();
            st.teach("A/X/x1", &format!("lazy page {i} {}", words.join(" ")), None)
                .unwrap();
        }
        let (want_counts, want_scores) = (counts(&st), scores(&st));
        let want = found(&st, "lazy page 3 zq03x0000 zq03x0001");
        assert!(!want.is_empty());
        drop(st);
        let (_, mut r) = checkpoint_info(&dir).unwrap().expect("a checkpoint");
        let table = read_segment(&mut r, TABLE_SEGMENT, 1 << 30).unwrap();
        let seg = r.segment(TABLE_SEGMENT).unwrap().clone();
        drop(r);
        assert!(
            table.len() > 2 * (64 << 10),
            "the test needs a table over several chunks: {}",
            table.len()
        );
        let mut last = String::new();
        EditTable::decode(table)
            .unwrap()
            .for_each(|_, w, _| last = w.to_string());
        let re = Store::open(&dir, 64).unwrap();
        assert!(matches!(re.sliced.as_str(), "ram" | "disk"), "{}", re.sliced);
        assert_eq!((counts(&re), scores(&re)), (want_counts.clone(), want_scores.clone()));
        assert_eq!(found(&re, "lazy page 3 zq03x0000 zq03x0001"), want);
        assert_eq!(re.index.word_table_error(), None);
        drop(re);
        // A changed byte in the table's last chunk: the store opens; the query that reads that block fails.
        let ep = dir.join(EDITS_FILE);
        let good = std::fs::read(&ep).unwrap();
        let mut bad = good.clone();
        bad[(seg.offset + seg.length - 3) as usize] ^= 1;
        std::fs::write(&ep, &bad).unwrap();
        let re = Store::open(&dir, 64).unwrap();
        assert!(re.query("apple", 64, 3, 10, true).router_error.is_none());
        let q = re.query(&last, 64, 3, 10, true);
        let err = q.router_error.expect("the damaged block is reported");
        // SECURITY: the chunk hash (or, for a well-formed hostile chunk, the block check) refuses it (CWE-354).
        assert!(
            err.contains("does not match its hash") || err.contains("not valid"),
            "lookup of {last}: {err}"
        );
        assert!(crate::compose::compose(&re, &last, &crate::compose::ComposeCfg::default()).is_err());
        drop(re);
        assert!(compact(&dir, false).is_err());
        std::fs::write(&ep, &good).unwrap();
        // A changed byte in an edited partition's sketch: it no longer matches the recorded hash, so the sketch is
        // read from the file instead, whose chunk hash refuses it: the open is refused, as before 38j.
        let e = edits_of(&dir);
        let has_page0 = |n: &String| {
            std::fs::read(dir.join("parts").join(n))
                .unwrap()
                .windows(16)
                .any(|w| w == b"lazy page 0 zq00")
        };
        let (name, pe) = e.parts.iter().find(|(n, _)| has_page0(n)).unwrap();
        let sref = pe.sketch.clone().expect("38j edits record the sketch place");
        let pp = dir.join("parts").join(name);
        let part = std::fs::read(&pp).unwrap();
        let mut changed = part.clone();
        changed[sref.at as usize + 30] ^= 1;
        std::fs::write(&pp, &changed).unwrap();
        let err = Store::open(&dir, 64).err().expect("a changed sketch refuses the open");
        assert!(
            err.starts_with(&format!("{name}: ")) && err.contains("does not match its hash"),
            "{err}"
        );
        // A changed document byte: the sketch still matches, so the store opens; the read finds the damage.
        let doc_at = part.windows(16).position(|w| w == b"lazy page 0 zq00").unwrap();
        let mut docs = part.clone();
        docs[doc_at] ^= 0x20;
        std::fs::write(&pp, &docs).unwrap();
        let re = Store::open(&dir, 64).unwrap();
        let q = re.query("lazy page 0 zq00x0000 zq00x0001", 64, 3, 10, true);
        // SECURITY: the damaged partition is reported and none of its documents are served (NIST SI-7).
        assert_eq!(q.partitions_unreadable.len(), 1, "{:?}", q.partitions_unreadable);
        assert!(
            q.matches.iter().all(|m| m.shard != q.partitions_unreadable[0]),
            "damaged partition served"
        );
        drop(re);
        std::fs::write(&pp, &part).unwrap();
        let re = Store::open(&dir, 64).unwrap();
        assert_eq!(counts(&re), want_counts);
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }

    /// The journal base of store `dir` (its checkpoint, or the router).
    fn edits_of_base(dir: &Path) -> journal::Base {
        let rr = PartitionReader::open(&dir.join("router.nxdbp")).unwrap();
        let e = Edits::load_for(dir, &rr.manifest().root, None).unwrap().unwrap();
        e.disk.base.unwrap()
    }

    #[test]
    fn journal_commits_replay_and_fold_exactly() {
        // NXDB-38e: edits are journal records over a checkpoint; at every step a fresh full open (checkpoint +
        // journal replay) has the counts the live handle has, through folds, a reopen, an edit-only handle and a
        // compaction.
        let dir = store("journal");
        let mut st = Store::open(&dir, 64).unwrap();
        let (mut journal_only, mut folded) = (false, false);
        let mut taught = Vec::new();
        for i in 0..24u64 {
            let topic = ["A/X/x1", "B/Z/z1", "C/New/n1"][i as usize % 3];
            let r = st
                .teach(
                    topic,
                    &format!("journal page {i} word{i} shared river apple w{}", i % 5),
                    None,
                )
                .unwrap();
            taught.push(r.id);
            if i % 4 == 3 {
                st.forget(taught[i as usize - 2]).unwrap();
            }
            if i == 9 {
                st.forget(104).unwrap();
            }
            let jl = journal::file_len(&dir);
            journal_only |= jl > 0 && !dir.join(EDITS_FILE).exists();
            folded |= dir.join(EDITS_FILE).exists();
            let re = Store::open(&dir, 64).unwrap();
            assert_eq!(counts(&re), counts(&st), "step {i}");
            assert_eq!(re.generation(), st.generation());
            assert_eq!(re.edits, st.edits);
        }
        assert!(journal_only && folded);
        // An edit-only handle appends to the same journal; a full open sees its edit.
        let mut light = EditStore::open(&dir).unwrap();
        let (cp0, j0) = (file_len(&dir.join(EDITS_FILE)), journal::file_len(&dir));
        let t = light.teach("A/X/x1", "light handle quince", None).unwrap();
        // The wear count is exactly what this handle added to the edits files (a record, or a fold's checkpoint).
        let (cp1, j1) = (file_len(&dir.join(EDITS_FILE)), journal::file_len(&dir));
        if j1 > j0 && cp1 == cp0 {
            assert_eq!(light.edits_bytes_written(), j1 - j0);
        } else {
            assert!(light.edits_bytes_written() >= cp1);
        }
        let re = Store::open(&dir, 64).unwrap();
        assert_eq!(found(&re, "light handle quince"), vec![t.id]);
        // A crash after a fold wrote its checkpoint but before it removed the journal: the old journal is folded
        // already and ignored; the next edit replaces it.
        let mut st = Store::open(&dir, 64).unwrap();
        let mut i = 100;
        let old = loop {
            let before = std::fs::read(dir.join(journal::JOURNAL_FILE)).ok();
            let cp = std::fs::read(dir.join(EDITS_FILE)).ok();
            st.teach("B/Z/z2", &format!("fold crash filler {i}"), None).unwrap();
            i += 1;
            if std::fs::read(dir.join(EDITS_FILE)).ok() != cp && !dir.join(journal::JOURNAL_FILE).exists() {
                break before.unwrap();
            }
        };
        std::fs::write(dir.join(journal::JOURNAL_FILE), &old).unwrap();
        let re = Store::open(&dir, 64).unwrap();
        assert_eq!((counts(&re), re.generation()), (counts(&st), st.generation()));
        let mut st = re;
        st.teach("B/Z/z2", "after the crash", None).unwrap();
        let re = Store::open(&dir, 64).unwrap();
        assert_eq!(counts(&re), counts(&st));
        // A compaction folds checkpoint and journal into the router and removes both.
        let before = counts(&re);
        drop((st, re));
        compact(&dir, false).unwrap();
        assert!(!dir.join(EDITS_FILE).exists() && !dir.join(journal::JOURNAL_FILE).exists());
        let re = Store::open(&dir, 64).unwrap();
        assert_eq!(counts(&re), before);
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }

    #[test]
    fn torn_journal_tails_are_not_committed_and_damage_is_refused() {
        // NXDB-38e: an interrupted append (torn tail) is not an edit: the store opens at the last whole record and
        // the next edit cuts the tail; a damaged record with another after it refuses the store.
        let dir = store("torn");
        let mut st = Store::open(&dir, 64).unwrap();
        st.teach("A/X/x1", "first journal record", None).unwrap();
        st.teach("A/X/x1", "second journal record", None).unwrap();
        let (g, c) = (st.generation(), counts(&st));
        drop(st);
        let jp = dir.join(journal::JOURNAL_FILE);
        let good = std::fs::read(&jp).unwrap();
        let mut torn = good.clone();
        torn.extend_from_slice(&good[journal::HEADER_BYTES..journal::HEADER_BYTES + 40]);
        std::fs::write(&jp, &torn).unwrap();
        let mut st = Store::open(&dir, 64).unwrap();
        assert_eq!((st.generation(), counts(&st)), (g, c));
        st.teach("A/X/x1", "third journal record", None).unwrap();
        let re = Store::open(&dir, 64).unwrap();
        assert_eq!((re.generation(), counts(&re)), (g + 1, counts(&st)));
        // Damage in the first record (two follow it): refused.
        let mut bad = std::fs::read(&jp).unwrap();
        let n = bad.windows(9).position(|w| w == b"\"next_id\"").unwrap();
        bad[n + 1] ^= 1;
        std::fs::write(&jp, &bad).unwrap();
        assert!(Store::open(&dir, 64).err().unwrap().contains("damaged"));
        // A journal that extends another state with newer records (here: a checkpoint of generation 1 appeared
        // under a journal written over the router): refused.
        std::fs::write(&jp, &good).unwrap();
        let mut e = edits_of(&dir);
        e.generation = 1;
        write_v1(&dir, &e);
        assert!(Store::open(&dir, 64).err().unwrap().contains("does not extend"));
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }

    /// Writes `e` (merged view) as an `nxdb-edits-v1` file, as nxdb wrote before NXDB-38e.
    fn write_v1(dir: &Path, e: &Edits) {
        let mut v1 = e.clone();
        v1.format = EDITS_FORMAT_V1.into();
        v1.words_topics.clear();
        let json = serde_json::to_vec(&v1).unwrap();
        let path = dir.join(EDITS_FILE);
        let _ = std::fs::remove_file(&path);
        let mut w = PartitionWriter::create(&path, 1 << 20, 16 * 1024).unwrap();
        w.set_attr("store_format", STORE_FORMAT);
        w.set_attr("edits_format", EDITS_FORMAT_V1);
        w.set_attr("generation", &e.generation.to_string());
        w.set_attr("base_router_root", &e.base_router_root);
        if let Some(b) = e.ids_base {
            w.set_attr("ids_base", &b.to_string());
        }
        w.add_segment(
            "router/edits",
            SegmentKind::Meta,
            BTreeMap::new(),
            &mut &json[..],
            json.len() as u64,
        )
        .unwrap();
        w.finish().unwrap();
    }

    #[test]
    fn v1_edits_files_are_read_and_upgraded_by_the_next_edit() {
        // NXDB-38e: stores edited before the journal have a v1 edits file (word counts in its JSON): it opens with
        // the same counts, and the next edit folds it into a v2 checkpoint.
        let dir = store("v1");
        let mut st = Store::open(&dir, 64).unwrap();
        st.teach("A/X/x1", "plum tree fruit orchard", None).unwrap();
        st.teach("C/New/n1", "brand new topic words", None).unwrap();
        st.forget(104).unwrap();
        let c = counts(&st);
        let merged = edits_of(&dir);
        drop(st);
        write_v1(&dir, &merged);
        journal::remove(&dir).unwrap();
        let mut st = Store::open(&dir, 64).unwrap();
        assert_eq!(counts(&st), c);
        assert_eq!(edits_of(&dir), merged);
        assert!(matches!(
            st.edits.as_ref().unwrap().disk.checkpoint_words,
            CheckpointWords::V1(_)
        ));
        st.teach("A/X/x2", "after the upgrade", None).unwrap();
        let r = PartitionReader::open(&dir.join(EDITS_FILE)).unwrap();
        assert_eq!(r.manifest().attrs["edits_format"], EDITS_FORMAT);
        assert!(!dir.join(journal::JOURNAL_FILE).exists());
        let re = Store::open(&dir, 64).unwrap();
        assert_eq!(counts(&re), counts(&st));
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }

    #[test]
    fn batch_teach_equals_one_by_one_and_edit_only_equals_full() {
        // NXDB-38b: teach_many writes each partition once and commits once, yet leaves the same files, roots,
        // edits and ids as teaching the documents one by one; the edit-only handle (no word table, no id index)
        // gives the same result as a full one.
        let base = store("batch-base");
        let docs = batch_docs();
        let one = copy_store(&base, "batch-one");
        let many = copy_store(&base, "batch-many");
        let light = copy_store(&base, "batch-light");
        let mut a = Store::open(&one, 64).unwrap();
        let ra: Vec<EditReport> = docs
            .iter()
            .map(|(t, s)| a.teach_with_source("A/X/x1", t, None, s.as_deref()).unwrap())
            .collect();
        let mut b = Store::open(&many, 64).unwrap();
        let batch: Vec<NewDoc<'_>> = docs
            .iter()
            .map(|(t, s)| NewDoc {
                text: t,
                source: s.as_deref(),
                id: None,
            })
            .collect();
        let rb = b.teach_many("A/X/x1", &batch).unwrap();
        let mut c = EditStore::open(&light).unwrap();
        let rc: Vec<EditReport> = docs
            .iter()
            .map(|(t, s)| c.teach_with_source("A/X/x1", t, None, s.as_deref()).unwrap())
            .collect();
        assert!(!c.models_loaded());
        let key = |r: &EditReport| (r.id, r.duplicate_of, r.partition.clone(), r.new_partition);
        let ka: Vec<_> = ra.iter().map(key).collect();
        assert_eq!(ka, rb.iter().map(key).collect::<Vec<_>>());
        assert_eq!(ka, rc.iter().map(key).collect::<Vec<_>>());
        // The built copy, the in-batch copy and the second "quince" are duplicates; a new partition was started.
        assert_eq!(ra[0].duplicate_of, Some(100));
        assert_eq!(ra[2].duplicate_of, Some(ra[1].id));
        assert_eq!(ra[24].duplicate_of, Some(ra[3].id));
        assert!(ra.iter().any(|r| r.new_partition));
        // Same files and roots, same edits (ids, words, partitions, generation).
        assert_eq!(roots(&one), roots(&many));
        assert_eq!(roots(&one), roots(&light));
        assert_eq!(edits_of(&one), edits_of(&many));
        assert_eq!(edits_of(&one), edits_of(&light));
        // Every changed partition is the file a full rebuild of its documents gives (extended sketch and appended
        // hash records equal rebuilt ones).
        for (name, pe) in &edits_of(&many).parts {
            let path = many.join("parts").join(name);
            let (jsonl, root) = read_raw(&path).unwrap();
            let (grams, hashes) = grams_and_hashes(&jsonl).unwrap();
            assert_eq!(root, pe.root, "{name}");
            let check = tmp("batch-rebuild").join(name);
            let mut w = PartitionReader::open(&path).unwrap();
            let shard = w.manifest().attrs["shard"].clone();
            let leaf = w.manifest().attrs["leaf"].clone();
            let (rebuilt, _, _) = write_part(&check, &shard, &leaf, &jsonl, &grams, &hashes, 4, None).unwrap();
            assert_eq!(rebuilt, root, "{name}");
            let h = read_hashes(&mut w, jsonl.len() as u64).unwrap().unwrap();
            assert_eq!(h.1.len(), jsonl.iter().filter(|c| **c == b'\n').count());
        }
        // A full open of the batch copy finds the new documents; the light handle becomes a full one on request.
        let b = Store::open(&many, 64).unwrap();
        assert_eq!(found(&b, "walled garden"), vec![ra[1].id]);
        assert_eq!(found(&b, "w3x6999"), vec![ra[7].id]);
        let full = c.into_store().unwrap();
        assert_eq!(found(&full, "quince jelly"), vec![ra[3].id]);
        // A batch with one bad document writes nothing.
        let mut b = Store::open(&many, 64).unwrap();
        let g = b.generation();
        let bad = [
            NewDoc {
                text: "fine text",
                source: None,
                id: None,
            },
            NewDoc {
                text: "",
                source: None,
                id: None,
            },
        ];
        assert!(b.teach_many("A/X/x1", &bad).is_err());
        assert_eq!((b.generation(), roots(&many)), (g, roots(&one)));
        for d in [&base, &one, &many, &light] {
            let _ = std::fs::remove_dir_all(d.parent().unwrap());
        }
        let _ = std::fs::remove_dir_all(tmp("batch-rebuild"));
    }

    #[test]
    fn duplicate_check_by_hash_is_exact_and_falls_back_without_records() {
        // NXDB-38b: a topic's partitions carry one hash record per document; a teach finds a duplicate from them,
        // confirms it against the stored text, and checks partitions without usable records the old way.
        let dir = store("hashdup");
        let mut st = Store::open(&dir, 64).unwrap();
        let l = st.index.leaf_index("B/Z/z1").unwrap();
        let p = st.index.by_leaf[l][0];
        // Built partitions have records: one per line, in line order.
        let mut r = st.open_part(p).unwrap();
        let len = r.segment("docs/jsonl").unwrap().length;
        let (_, recs) = read_hashes(&mut r, len).unwrap().unwrap();
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0], (text_key("river flows into the sea delta"), 0));
        let text = "mountain river valley stream water";
        let toks = tokens(text);
        // Through the records ...
        let mut c = DupCache::default();
        assert_eq!(st.find_duplicate(l, text, &toks, &mut c).unwrap(), Some((105, p, None)));
        assert!(c.docs.is_empty() && c.raw.contains_key(&p));
        // ... and without them (sketch, then documents): the same answer.
        let mut c = DupCache::default();
        c.keys.insert(p, None);
        assert_eq!(st.find_duplicate(l, text, &toks, &mut c).unwrap(), Some((105, p, None)));
        assert!(c.docs.contains_key(&p));
        // A key match alone is never trusted: a record pointing into the middle of a line fails the check, and a
        // matching key whose line holds other text is no duplicate.
        let mut c = DupCache::default();
        let mut m = HashMap::new();
        m.insert(text_key(text), vec![3u64]);
        c.keys.insert(p, Some(m));
        assert!(st.hash_match(p, text_key(text), text, &mut c).is_none());
        let mut c = DupCache::default();
        let mut m = HashMap::new();
        m.insert(text_key(text), vec![0u64]);
        c.keys.insert(p, Some(m));
        assert!(matches!(
            st.hash_match(p, text_key(text), text, &mut c),
            Some(HashCheck::Absent)
        ));
        // Malformed record segments are not used.
        let rec = |k: u64, off: u64| [k.to_le_bytes(), off.to_le_bytes()].concat();
        assert!(parse_hashes(&[0u8; 15], 100).is_none());
        assert!(parse_hashes(&rec(1, 100), 100).is_none());
        assert!(parse_hashes(&[rec(1, 10), rec(2, 10)].concat(), 100).is_none());
        assert!(parse_hashes(&[rec(1, 10), rec(2, 5)].concat(), 100).is_none());
        assert_eq!(
            parse_hashes(&[rec(1, 0), rec(2, 5)].concat(), 100),
            Some(vec![(1, 0), (2, 5)])
        );
        // End to end: taught twice, stored once; the new partition state carries records for both lines.
        let first = st.teach("B/Z/z1", "glacier lake ice", None).unwrap();
        assert_eq!(
            st.teach("B/Z/z1", "glacier lake ice", None).unwrap().duplicate_of,
            Some(first.id)
        );
        let mut r = st.open_part(p).unwrap();
        let len = r.segment("docs/jsonl").unwrap().length;
        assert_eq!(read_hashes(&mut r, len).unwrap().unwrap().1.len(), 3);
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }

    #[test]
    fn nxdb38k_learned_open_vs_fresh_and_fail_closed() {
        // Security: verify learned-store open with v4 edits preserves fail-closed integrity.
        let store_dir = store("nxdb38k");
        {
            let mut es = EditStore::open(&store_dir).unwrap();
            for i in 0..64 {
                es.teach(&format!("A/B/t{i}"), &format!("learned document number {i}"), None)
                    .unwrap();
            }
        }
        let st = crate::store::Store::open(&store_dir, 64).unwrap();
        let report = st.query("learned document number 42", 8, 8, 8, true);
        assert!(report.router_error.is_none());
        assert!(report.partitions_read > 0);
        // Tamper a byte in edits.nxdbp and confirm fail-closed open.
        let edits_path = store_dir.join("edits.nxdbp");
        if edits_path.exists() {
            let mut bytes = std::fs::read(&edits_path).unwrap();
            let last = bytes.len() - 1;
            bytes[last] ^= 0xff;
            std::fs::write(&edits_path, bytes).unwrap();
            assert!(crate::store::Store::open(&store_dir, 64).is_err());
        }
        let _ = std::fs::remove_dir_all(store_dir.parent().unwrap());
    }
}

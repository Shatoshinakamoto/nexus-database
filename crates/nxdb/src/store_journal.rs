// =============================================================================
// File: crates/nxdb/src/store_journal.rs   (module `store::journal`)
// Purpose: NXDB-38e append-only commit journal for store edits. Before it, every teach, forget, research remember
//          and import rewrote the whole edits file (`edits.nxdbp`): the net word counts of every topic and every id
//          added since the router was written. After 400 remembered pages that file held 593 KB (98 % word counts)
//          and reading, copying and rewriting it took 26 of a remember's 38 ms, while catdb appends to SQLite pages.
//          Now an edit APPENDS one record (what this edit changed) to `edits.journal` and syncs it: that append is
//          the commit point. `edits.nxdbp` becomes a checkpoint, rewritten only when the journal outgrows it (a
//          fold) and by `compact`. An open reads the checkpoint and replays the journal over it.
//
//          File `edits.journal` (binary, little-endian):
//            header  "NXDBJ001" (8) | base generation u64 (8) | base root (32 raw bytes)
//                    The base is the state the journal extends: the checkpoint in force (its generation and Merkle
//                    root), or, with no checkpoint, the router (its edits generation and Merkle root).
//            record  "NXR1" (4) | head length u32 | words length u32 | generation u64 | SHA-256(head) (32)
//                    | SHA-256(words) (32) | digest (32) | head bytes | words bytes
//                    head  = JSON `JournalHead` (store_edit.rs): the partitions, document counts and ids this edit
//                            changed, the next free id, the topics whose word counts changed;
//                    words = this edit's word count changes (`encode_words`, below);
//                    digest = SHA-256(previous digest || the record's first 84 bytes), the first previous digest
//                            being SHA-256("nxdb-journal-v1" || header): a hash chain from the base, so a record
//                            that was changed, dropped or moved breaks every digest after it.
//
//          Word counts (journal records and the checkpoint's `router/edit-words` segment, scheme nxdb-words-v1):
//            varint topics | per topic: varint length, topic | varint words | per word: varint length, word,
//            varint zigzag(count change). Topics and words strictly increasing (byte order), changes never 0:
//            one canonical encoding per map, so a fold writes the same bytes for the same counts.
//
// Inputs:  store files (untrusted: every length is checked before use, every payload is hashed against its
//          record, the chain is checked from the base); edit deltas from store_edit.rs (trusted, built in process).
// Outputs: the journal file (append + data sync), decoded record views and word count maps.
// Security controls:
//   - Integrity (NIST SI-7, CWE-345): the hash chain starts from the base's Merkle root, so a journal can only be
//     replayed over the exact state it was written for; a record whose digest or payload hash fails stops the
//     open (fail closed) unless it is the torn tail of an interrupted append, which is not committed by definition
//     and is cut by the next writer (CWE-662). A torn tail is recognised by what such a write leaves: a record that
//     ends with the file, or parts that were never written and read as zeros. Every other record that does not check
//     is damage, also when its mark or its lengths are what changed.
//   - Bounded parsing (CWE-20, CWE-400, CWE-190): the file is read up to 64 MiB, each head up to 16 MiB, each word
//     blob up to 32 MiB; counts are checked against the bytes left before any loop; varints are at most 10 bytes;
//     words must be single tokens (what `router::tokens` produces) of 1 to 1,024 bytes, topics allow-listed.
//   - Durability (CWE-662): a new journal is written to a synced temp file renamed into place (folder synced on
//     Unix); an append is one write followed by a data sync, under the store's edit lock (CWE-362).
//   - No secrets or document text: records hold ids, partition names, roots, counts and words (as the edits file
//     did before), never document text.
// Dependencies: sha2 =0.10.9 (pinned, already used by the partition format); std only otherwise.
// =============================================================================

use crate::router::valid_topic;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

/// Journal file name in the store folder.
pub const JOURNAL_FILE: &str = "edits.journal";
/// NXDB-38g: research cache journal file name in the store folder.
pub const RESEARCH_JOURNAL_FILE: &str = "research.journal";

/// NXDB-38g: what a journal records. The record layout and chain are the same for every kind; the file name, the
/// file magic and the chain seed differ, so a journal of one kind can never be read as another.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Kind {
    /// File name in the store folder.
    pub file: &'static str,
    /// File magic and version (8 bytes).
    magic: &'static [u8; 8],
    /// Domain label hashed into the first "previous digest".
    seed: &'static [u8],
    /// What the journal extends, for error messages.
    base_name: &'static str,
}

/// The store edits journal (NXDB-38e).
pub(crate) static EDITS: Kind = Kind {
    file: JOURNAL_FILE,
    magic: b"NXDBJ001",
    seed: b"nxdb-journal-v1",
    base_name: "the edits in force",
};

/// The research cache journal (NXDB-38g): each record's head is the JSON of the cache entries it writes, its second
/// part the binary store stamp, cited partitions and 32-byte link keys of those entries (so an open finds a key
/// without parsing JSON; layout in store_research_view.rs).
pub(crate) static RESEARCH: Kind = Kind {
    file: RESEARCH_JOURNAL_FILE,
    magic: b"NXDBRJ01",
    seed: b"nxdb-research-journal-v1",
    base_name: "the research cache checkpoint",
};
/// Header bytes: magic, base generation, base root.
pub(crate) const HEADER_BYTES: usize = 8 + 8 + 32;
/// Record magic.
const RECORD_MAGIC: &[u8; 4] = b"NXR1";
/// Record bytes covered by the digest: magic, lengths, generation, payload hashes.
const RECORD_SIGNED: usize = 4 + 4 + 4 + 8 + 32 + 32;
/// Record header bytes (signed part + digest).
const RECORD_HEADER: usize = RECORD_SIGNED + 32;
/// Largest journal read (a fold keeps it far smaller; `compact` empties it).
const MAX_JOURNAL_BYTES: u64 = 64 << 20;
/// Largest record head.
const MAX_HEAD_BYTES: usize = 16 << 20;
/// Largest record word blob (also the checkpoint's word segment cap).
pub(crate) const MAX_WORDS_BYTES: usize = 32 << 20;
/// Longest word accepted in a word count blob (as in the edits file before).
const MAX_WORD_BYTES: usize = 1024;

/// Word count changes per topic: topic -> word -> change (never 0).
pub(crate) type WordCounts = BTreeMap<String, BTreeMap<String, i64>>;

/// The state a journal extends: the checkpoint in force, or the router when there is none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Base {
    /// Generation of the base (the checkpoint's, or the router's `edits_generation`, 0 if none).
    pub generation: u64,
    /// Merkle root of the base file (64 hex digits).
    pub root: String,
}

/// One committed record, as found in the journal bytes this handle read.
#[derive(Debug, Clone)]
pub(crate) struct Record {
    pub generation: u64,
    /// Head JSON range in `Journal::bytes`.
    pub head: std::ops::Range<usize>,
    /// Word blob range in `Journal::bytes`.
    pub words: std::ops::Range<usize>,
    /// SHA-256 of the word blob, as the (chain-checked) record header states it.
    pub words_sha: [u8; 32],
    /// NXDB-38g: SHA-256 of the head, as the record header states it (checked by `head_checked`).
    pub head_sha: [u8; 32],
}

/// The journal as one handle read it (or wrote it since).
#[derive(Debug, Clone)]
pub(crate) struct Journal {
    /// NXDB-38g: which journal this is (edits or research cache).
    pub kind: &'static Kind,
    /// The file existed and extends the base (records below are committed edits).
    pub active: bool,
    /// File bytes as read (header and valid records; a torn tail is not kept).
    pub bytes: std::sync::Arc<Vec<u8>>,
    /// Committed records in order (only those inside `bytes`: records this handle appended later are not listed).
    pub records: Vec<Record>,
    /// End of the last committed record: a writer cuts anything after it (a torn append) before appending.
    pub valid_len: u64,
    /// Digest of the last committed record (the next record chains from it).
    pub last_digest: [u8; 32],
    /// Generation of the last committed record.
    pub last_generation: u64,
    /// Records this handle appended after reading (a fold reads them back from the file).
    pub appended: usize,
}

impl Default for Journal {
    /// An edits journal that is not in force.
    fn default() -> Journal {
        Journal::inactive(&EDITS)
    }
}

impl Journal {
    /// A journal of `kind` that is not in force (no file, or a file whose records are all folded).
    pub(crate) fn inactive(kind: &'static Kind) -> Journal {
        Journal {
            kind,
            active: false,
            bytes: std::sync::Arc::new(Vec::new()),
            records: Vec::new(),
            valid_len: 0,
            last_digest: [0; 32],
            last_generation: 0,
            appended: 0,
        }
    }
}

/// SHA-256 helper.
fn sha(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// 64 hex digits -> 32 bytes (None for anything else).
pub(crate) fn unhex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

/// Header bytes of a `kind` journal for `base`.
fn header(kind: &Kind, base: &Base) -> Result<Vec<u8>, String> {
    let root = unhex32(&base.root).ok_or("journal base root is not 64 hex digits")?;
    let mut h = Vec::with_capacity(HEADER_BYTES);
    h.extend_from_slice(kind.magic);
    h.extend_from_slice(&base.generation.to_le_bytes());
    h.extend_from_slice(&root);
    Ok(h)
}

/// First "previous digest" of a `kind` journal with header bytes `h`.
fn seed(kind: &Kind, h: &[u8]) -> [u8; 32] {
    sha(&[kind.seed, h])
}

/// Reads the journal of store `dir` for the edits state `base`.
///
/// Returns an inactive journal when there is no file, or when the file extends an older base whose records are all
/// folded already (generation <= `base.generation`: a fold or compaction finished but the old journal was not yet
/// removed; the next writer replaces it). With `verify_heads`, every record head is hashed against its record
/// (callers that parse heads); word blobs are hashed when used ([`Journal::words_of`]). The last record is always checked
/// whole, because an interrupted append can only be there.
///
/// Errors (the store is refused, never guessed): a file that is not a journal, larger than 64 MiB, damaged, with generations that do not increase, or extending another state with newer records.
///
/// Security: every length is checked against the bytes left before slicing (CWE-20, CWE-125); the chain from the
/// base's root binds the records to that state (NIST SI-7, CWE-345).
pub(crate) fn read(dir: &Path, base: &Base, verify_heads: bool) -> Result<Journal, String> {
    read_kind(&EDITS, dir, base, verify_heads)
}

/// [`read`] for a journal of `kind` (NXDB-38g).
pub(crate) fn read_kind(kind: &'static Kind, dir: &Path, base: &Base, verify_heads: bool) -> Result<Journal, String> {
    match read_bytes(kind, dir)? {
        Some(b) => parse(kind, b, base, verify_heads),
        None => Ok(Journal::inactive(kind)),
    }
}

/// NXDB-38g: the raw bytes of the `kind` journal of `dir` (None when there is none), checked by [`parse`] later.
/// The research cache reads its journal BEFORE its checkpoint, so a fold that runs in between (new checkpoint,
/// journal removed) is seen as "journal already folded" instead of a checkpoint without its newest records.
///
/// Security: at most 64 MiB is read (CWE-400).
pub(crate) fn read_bytes(kind: &'static Kind, dir: &Path) -> Result<Option<Vec<u8>>, String> {
    let file = kind.file;
    let path = dir.join(file);
    let mut f = match File::open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(format!("cannot read {file}")),
    };
    let len = f.metadata().map_err(|_| format!("cannot read {file}"))?.len();
    if len > MAX_JOURNAL_BYTES {
        // Appends never pass the cap (`append`), so a larger file was not written by NXDB.
        return Err(format!("{file} is too large; the store is inconsistent"));
    }
    let mut b = Vec::with_capacity(len as usize);
    Read::by_ref(&mut f)
        .take(MAX_JOURNAL_BYTES + 1)
        .read_to_end(&mut b)
        .map_err(|_| format!("cannot read {file}"))?;
    if b.len() as u64 > MAX_JOURNAL_BYTES {
        return Err(format!("{file} is too large; the store is inconsistent"));
    }
    Ok(Some(b))
}

/// NXDB-38g: checks journal bytes `b` of `kind` against `base` (the rules of [`read`]).
pub(crate) fn parse(kind: &'static Kind, mut b: Vec<u8>, base: &Base, verify_heads: bool) -> Result<Journal, String> {
    let file = kind.file;
    // A journal is only ever published whole (temp file + rename), so a short or foreign header is damage.
    if b.len() < HEADER_BYTES || &b[..8] != kind.magic {
        return Err(format!(
            "{file} is damaged (no valid header); the store is inconsistent"
        ));
    }
    let file_base_gen = u64::from_le_bytes(b[8..16].try_into().expect("8 bytes"));
    let file_base_root = crate::partition::hex(&b[16..48]);
    let mut prev = seed(kind, &b[..HEADER_BYTES]);
    let mut last_gen = file_base_gen;
    let mut pos = HEADER_BYTES;
    let mut records = Vec::new();
    while pos < b.len() {
        let rest = b.len() - pos;
        // A record header that does not fit is a torn append (nothing can follow it: a writer cuts the tail before
        // appending).
        if rest < RECORD_HEADER {
            break;
        }
        let r = &b[pos..pos + RECORD_HEADER];
        let head_len = u32::from_le_bytes(r[4..8].try_into().expect("4 bytes")) as usize;
        let words_len = u32::from_le_bytes(r[8..12].try_into().expect("4 bytes")) as usize;
        let generation = u64::from_le_bytes(r[12..20].try_into().expect("8 bytes"));
        let head_sha: [u8; 32] = r[20..52].try_into().expect("32 bytes");
        let words_sha: [u8; 32] = r[52..84].try_into().expect("32 bytes");
        let digest: [u8; 32] = r[84..116].try_into().expect("32 bytes");
        let damaged = || Err(format!("{file} is damaged; the store is inconsistent"));
        // SECURITY: the header (mark, lengths, generation, hashes) is what was committed, or nothing in it is believed:
        // a changed mark or length must not pass as "the file ends here", which dropped every later edit without a word
        // (NIST SI-7, CWE-354).
        if &r[..4] != RECORD_MAGIC || sha(&[&prev, &r[..RECORD_SIGNED]]) != digest {
            if never_written(r, pos) && !whole_record_after(&b, pos) {
                break;
            }
            return damaged();
        }
        let total = RECORD_HEADER as u64 + head_len as u64 + words_len as u64;
        if head_len > MAX_HEAD_BYTES || words_len > MAX_WORDS_BYTES {
            return damaged(); // `append` writes no such record
        }
        if total > rest as u64 {
            break; // the file ends inside the record: torn
        }
        let end = pos + total as usize;
        let head = pos + RECORD_HEADER..pos + RECORD_HEADER + head_len;
        let last = end == b.len();
        let whole = (!(verify_heads || last) || sha(&[&b[head.clone()]]) == head_sha)
            && (!last || sha(&[&b[head.end..end]]) == words_sha);
        if !whole {
            // The last record, with a part that was never written: torn.
            if last && has_hole(&b, head.start..end) {
                break;
            }
            return damaged();
        }
        if generation <= last_gen {
            return Err(format!(
                "{file} has generations out of order; the store is inconsistent"
            ));
        }
        records.push(Record {
            generation,
            head,
            words: pos + RECORD_HEADER + head_len..end,
            words_sha,
            head_sha,
        });
        prev = digest;
        last_gen = generation;
        pos = end;
    }
    let valid_len = pos;
    b.truncate(valid_len);
    if file_base_gen != base.generation || file_base_root != base.root {
        // An older journal whose every record is already folded into the base: not in force.
        if last_gen <= base.generation {
            return Ok(Journal::inactive(kind));
        }
        return Err(format!(
            "{file} does not extend {}; the store is inconsistent",
            kind.base_name
        ));
    }
    Ok(Journal {
        kind,
        active: true,
        bytes: std::sync::Arc::new(b),
        records,
        valid_len: valid_len as u64,
        last_digest: prev,
        last_generation: last_gen,
        appended: 0,
    })
}

/// Whether the record header `r`, at byte `pos` of the file, looks like one that a crash kept from being written: the disk
/// gave the file its new length, but not all of its 512-byte sectors, so the bytes before or after a sector border are zero.
///
/// Security: damage changes bytes and seldom clears exactly such a part, so anything else is refused (NIST SI-7).
fn never_written(r: &[u8], pos: usize) -> bool {
    let zero = |b: &[u8]| b.iter().all(|x| *x == 0);
    if zero(r) {
        return true;
    }
    let border = pos.next_multiple_of(512);
    // A header that starts on a border has no part before it: an empty part is no sign of anything (CWE-754).
    border > pos && border < pos + r.len() && (zero(&r[border - pos..]) || zero(&r[..border - pos]))
}

/// Whether one of the 512-byte sectors that `range` of the file `b` touches holds only zeros there: a part of an append that
/// a crash kept from being written.
fn has_hole(b: &[u8], range: std::ops::Range<usize>) -> bool {
    let mut at = range.start;
    while at < range.end {
        let next = (at + 1).next_multiple_of(512).min(range.end);
        if b[at..next].iter().all(|x| *x == 0) {
            return true;
        }
        at = next;
    }
    false
}

/// Whether a whole record (its head and words have the hashes that its header states) lies somewhere after byte `pos`. An
/// interrupted append leaves nothing behind itself, so then the record at `pos` was committed and is damaged.
///
/// Security: at most four times the file's length is hashed; a file made to need more counts as damaged (CWE-400, CWE-407).
fn whole_record_after(b: &[u8], pos: usize) -> bool {
    let mut left = b.len().saturating_mul(4);
    let mut at = pos + 1;
    while at + RECORD_HEADER <= b.len() {
        let Some(skip) = b[at..].windows(4).position(|w| w == RECORD_MAGIC) else {
            return false;
        };
        at += skip;
        let Some(r) = b.get(at..at + RECORD_HEADER) else {
            return false;
        };
        let len = |i: usize| u32::from_le_bytes(r[i..i + 4].try_into().expect("4 bytes")) as usize;
        let (head, words) = (at + RECORD_HEADER, at + RECORD_HEADER + len(4));
        if let (Some(h), Some(w)) = (b.get(head..words), b.get(words..words + len(8))) {
            let Some(rest) = left.checked_sub(h.len() + w.len()) else {
                return true;
            };
            left = rest;
            if sha(&[h])[..] == r[20..52] && sha(&[w])[..] == r[52..84] {
                return true;
            }
        }
        at += 1;
    }
    false
}

impl Journal {
    /// The head JSON of record `i` (hashed by [`read`] with `verify_heads`).
    pub(crate) fn head_of(&self, i: usize) -> &[u8] {
        &self.bytes[self.records[i].head.clone()]
    }

    /// NXDB-38g: the head of record `i`, checked against the record's hash (for journals read without
    /// `verify_heads`, whose heads are parsed one at a time).
    ///
    /// Security: the hash comes from the chain-checked header, so a changed head is refused (NIST SI-7).
    pub(crate) fn head_checked(&self, i: usize) -> Result<&[u8], String> {
        let r = &self.records[i];
        let h = &self.bytes[r.head.clone()];
        if sha(&[h]) != r.head_sha {
            return Err(format!(
                "{} is damaged (record head); the store is inconsistent",
                self.kind.file
            ));
        }
        Ok(h)
    }

    /// The word blob of record `i`, checked against the record's hash.
    ///
    /// Security: the hash comes from the chain-checked header, so a changed blob is refused (NIST SI-7).
    pub(crate) fn words_of(&self, i: usize) -> Result<&[u8], String> {
        let r = &self.records[i];
        let w = &self.bytes[r.words.clone()];
        if sha(&[w]) != r.words_sha {
            return Err(format!(
                "{} is damaged (record data); the store is inconsistent",
                self.kind.file
            ));
        }
        Ok(w)
    }

    /// Bytes the journal file holds (0 when it is not in force).
    pub(crate) fn len(&self) -> u64 {
        if self.active {
            self.valid_len
        } else {
            0
        }
    }

    /// Appends one record (the commit point of an edit) and syncs it. A journal not in force (absent, or left by an
    /// older base) is replaced first by a new one for `base`, published atomically. Caller holds the edit lock and
    /// has checked that the store did not change since this journal was read.
    ///
    /// Returns the bytes written (the record, plus the header when a new journal was started).
    ///
    /// Errors: I/O, a record over the caps, a generation not above the last one.
    ///
    /// Security: a torn tail left by a crashed writer is cut before appending, so every record stays reachable
    /// through the chain (CWE-662); the data sync makes the commit durable before the caller publishes partitions.
    pub(crate) fn append(
        &mut self,
        dir: &Path,
        base: &Base,
        generation: u64,
        head: &[u8],
        words: &[u8],
    ) -> Result<u64, String> {
        let file = self.kind.file;
        let err = |_| format!("cannot write {file}");
        if head.len() > MAX_HEAD_BYTES || words.len() > MAX_WORDS_BYTES {
            return Err("this edit is too large for one journal record".into());
        }
        let path = dir.join(file);
        // Bytes this call writes (a new journal's header counts too): the caller's wear accounting.
        let mut written = 0u64;
        if !self.active {
            let h = header(self.kind, base)?;
            written += h.len() as u64;
            // SECURITY: a new journal appears whole or not at all (synced temp file, rename, folder sync).
            let mut w = NewFile::create(&path)?;
            w.write(&h)?;
            w.publish()?;
            *self = Journal {
                kind: self.kind,
                active: true,
                bytes: std::sync::Arc::new(h.clone()),
                records: Vec::new(),
                valid_len: h.len() as u64,
                last_digest: seed(self.kind, &h),
                last_generation: base.generation,
                appended: 0,
            };
        }
        if generation <= self.last_generation {
            return Err("journal generations must increase".into());
        }
        // SECURITY: never write a journal that `read` would refuse, so the store (and `compact`) can always open
        // it (CWE-400). A fold normally keeps the journal far below this; it can only be reached when folds fail
        // because the merged edits passed the checkpoint caps.
        let rec_len = (RECORD_HEADER + head.len() + words.len()) as u64;
        if self.valid_len.saturating_add(rec_len) > MAX_JOURNAL_BYTES {
            return Err("too many edits since the last compaction: run `nxdb store compact`".into());
        }
        let mut rec = Vec::with_capacity(RECORD_HEADER + head.len() + words.len());
        rec.extend_from_slice(RECORD_MAGIC);
        rec.extend_from_slice(&(head.len() as u32).to_le_bytes());
        rec.extend_from_slice(&(words.len() as u32).to_le_bytes());
        rec.extend_from_slice(&generation.to_le_bytes());
        rec.extend_from_slice(&sha(&[head]));
        rec.extend_from_slice(&sha(&[words]));
        let digest = sha(&[&self.last_digest, &rec[..RECORD_SIGNED]]);
        rec.extend_from_slice(&digest);
        rec.extend_from_slice(head);
        rec.extend_from_slice(words);
        let mut f = OpenOptions::new().write(true).open(&path).map_err(err)?;
        let on_disk = f.metadata().map_err(err)?.len();
        if on_disk < self.valid_len {
            return Err(format!("{file} shrank since it was read; open the store again"));
        }
        if on_disk > self.valid_len {
            // A torn append from a crashed writer: not committed, cut so the chain stays contiguous.
            f.set_len(self.valid_len).map_err(err)?;
        }
        use std::io::{Seek, SeekFrom};
        f.seek(SeekFrom::Start(self.valid_len)).map_err(err)?;
        f.write_all(&rec).map_err(err)?;
        // SECURITY: the commit point: the record is durable before any partition is published (CWE-662).
        f.sync_data().map_err(err)?;
        self.valid_len += rec.len() as u64;
        self.last_digest = digest;
        self.last_generation = generation;
        self.appended += 1;
        Ok(written + rec.len() as u64)
    }
}

/// A new file written whole: temp file in the same folder, synced, then renamed over `path` (folder synced on Unix).
///
/// NXDB-PC-22: a write or publish that fails removes its temp file (Drop), so a refused edit leaves no
/// `.edits.journal.tmp-*` with taught text behind (CWE-459).
struct NewFile {
    tmp: std::path::PathBuf,
    dest: std::path::PathBuf,
    /// `None` once `publish` took the handle.
    f: Option<File>,
    /// Set after the rename: the temp path no longer exists and must not be removed.
    published: bool,
}

impl Drop for NewFile {
    fn drop(&mut self) {
        if !self.published {
            // SECURITY: close the handle first (Windows cannot delete an open file), then remove the leftover temp
            // file; an error here only means it is already gone (CWE-459).
            self.f.take();
            let _ = std::fs::remove_file(&self.tmp);
        }
    }
}

impl NewFile {
    fn create(dest: &Path) -> Result<NewFile, String> {
        let tmp = crate::partition::temp_path_for(dest).map_err(|e| e.to_string())?;
        let _ = std::fs::remove_file(&tmp);
        // SECURITY: create_new never follows or reuses an existing path (CWE-59, CWE-367).
        let mut o = OpenOptions::new();
        o.write(true).create_new(true);
        // SECURITY: the journal holds taught text and edit history, so it is owner-only like lessons.journal
        // (CWE-732, NIST AC-3). PC run 2026-12-20 (NXDB-PC-18): edits.journal inherited the folder ACL
        // (Authenticated Users: Modify) on Windows. Unix: mode 0600 at creation, no window with wider rights.
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let f = o.open(&tmp).map_err(|_| format!("cannot write {}", name_of(dest)))?;
        // SECURITY: Windows: replace the inherited ACL with one owner-only ACE before any byte is written; the
        // rename in `publish` keeps this ACL. Fail closed: a journal that cannot be made private is not written.
        #[cfg(windows)]
        if crate::winacl::restrict_to_owner(&tmp).is_err() {
            drop(f);
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("cannot write {}", name_of(dest)));
        }
        Ok(NewFile {
            tmp,
            dest: dest.to_path_buf(),
            f: Some(f),
            published: false,
        })
    }

    fn write(&mut self, b: &[u8]) -> Result<(), String> {
        let name = name_of(&self.dest);
        match self.f.as_mut() {
            Some(f) => f.write_all(b).map_err(|_| format!("cannot write {name}")),
            None => Err(format!("cannot write {name}")),
        }
    }

    fn publish(mut self) -> Result<(), String> {
        let name = name_of(&self.dest);
        let err = |_| format!("cannot write {name}");
        let f = self.f.take().ok_or_else(|| format!("cannot write {name}"))?;
        f.sync_all().map_err(err)?;
        drop(f);
        // On failure `self` drops here and its Drop removes the temp file.
        crate::partition::rename_atomic(&self.tmp, &self.dest).map_err(err)?;
        self.published = true;
        #[cfg(unix)]
        if let Some(d) = self.dest.parent() {
            File::open(d).and_then(|d| d.sync_all()).map_err(err)?;
        }
        Ok(())
    }
}

/// File name of `p` for messages (never a full path: CWE-209).
fn name_of(p: &Path) -> String {
    p.file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned())
}

/// Removes the edits journal (after a fold or compaction). A crash before this leaves an old journal that [`read`]
/// then recognises as folded.
pub(crate) fn remove(dir: &Path) -> Result<(), String> {
    remove_kind(&EDITS, dir)
}

/// [`remove`] for a journal of `kind` (NXDB-38g).
pub(crate) fn remove_kind(kind: &Kind, dir: &Path) -> Result<(), String> {
    match std::fs::remove_file(dir.join(kind.file)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(format!("cannot remove {}", kind.file)),
    }
}

/// Size of the edits journal file (0 when absent), for reports and wear accounting.
pub(crate) fn file_len(dir: &Path) -> u64 {
    file_len_kind(&EDITS, dir)
}

/// [`file_len`] for a journal of `kind` (NXDB-38g).
pub(crate) fn file_len_kind(kind: &Kind, dir: &Path) -> u64 {
    std::fs::metadata(dir.join(kind.file)).map_or(0, |m| m.len())
}

// ----------------------------------------------------------------------------------------------------------------
// Word count blobs
// ----------------------------------------------------------------------------------------------------------------

#[cfg(test)]
fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

#[cfg(test)]
fn zigzag(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)) as u64
}

fn unzigzag(v: u64) -> i64 {
    ((v >> 1) as i64) ^ -((v & 1) as i64)
}

/// Encodes word count changes canonically (sorted maps, zero changes skipped). NXDB-38h: records and checkpoints
/// are written as edit word tables now; this 38e encoder stays for tests of reading older stores.
#[cfg(test)]
pub(crate) fn encode_words(w: &WordCounts) -> Vec<u8> {
    let mut out = Vec::new();
    let topics: Vec<(&String, &BTreeMap<String, i64>)> =
        w.iter().filter(|(_, ws)| ws.values().any(|d| *d != 0)).collect();
    put_varint(&mut out, topics.len() as u64);
    for (t, ws) in topics {
        put_varint(&mut out, t.len() as u64);
        out.extend_from_slice(t.as_bytes());
        put_varint(&mut out, ws.values().filter(|d| **d != 0).count() as u64);
        for (word, d) in ws.iter().filter(|(_, d)| **d != 0) {
            put_varint(&mut out, word.len() as u64);
            out.extend_from_slice(word.as_bytes());
            put_varint(&mut out, zigzag(*d));
        }
    }
    out
}

/// A cursor over a word count blob.
struct Cursor<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn varint(&mut self) -> Result<u64, String> {
        let mut v = 0u64;
        for i in 0..10 {
            let byte = *self.b.get(self.pos).ok_or_else(bad_words)?;
            self.pos += 1;
            // SECURITY: the 10th byte may only carry the top bit of a u64 (CWE-190).
            if i == 9 && byte > 1 {
                return Err(bad_words());
            }
            v |= u64::from(byte & 0x7f) << (7 * i);
            if byte & 0x80 == 0 {
                return Ok(v);
            }
        }
        Err(bad_words())
    }

    fn str(&mut self, max: usize) -> Result<&'a str, String> {
        let n = self.varint()?;
        if n == 0 || n > max as u64 || n > (self.b.len() - self.pos) as u64 {
            return Err(bad_words());
        }
        let s = &self.b[self.pos..self.pos + n as usize];
        self.pos += n as usize;
        std::str::from_utf8(s).map_err(|_| bad_words())
    }

    fn left(&self) -> u64 {
        (self.b.len() - self.pos) as u64
    }
}

fn bad_words() -> String {
    "edit word counts are not valid; the store is inconsistent".into()
}

/// True when `w` is a single token as `router::tokens` produces it: alphanumeric characters, already lower case.
/// Same answer as `tokens(w) == [w]` without allocating (the edits file checked words that way before).
pub(crate) fn is_token(w: &str) -> bool {
    if w.is_empty() {
        return false;
    }
    if w.is_ascii() {
        return w.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    }
    w.chars().all(char::is_alphanumeric) && w.chars().flat_map(char::to_lowercase).eq(w.chars())
}

/// Decodes a word count blob, calling `f(topic, word, change)` for every entry in order.
///
/// Security: the blob is untrusted even after its hash matched (it could be a well-formed hostile file): counts are
/// checked against the bytes left (CWE-400), topics against the allow-list, words must be single tokens of at most
/// 1,024 bytes, strictly increasing (no duplicates), changes non-zero; trailing bytes are refused (CWE-20).
pub(crate) fn decode_words(b: &[u8], mut f: impl FnMut(&str, &str, i64) -> Result<(), String>) -> Result<(), String> {
    let mut c = Cursor { b, pos: 0 };
    let topics = c.varint()?;
    // Each topic takes at least 4 bytes (length, one character, word count, one word needs more).
    if topics > c.left() / 4 + 1 {
        return Err(bad_words());
    }
    let mut last_topic: Option<&str> = None;
    for _ in 0..topics {
        let t = c.str(256)?;
        if !valid_topic(t) || last_topic.is_some_and(|l| l >= t) {
            return Err(bad_words());
        }
        last_topic = Some(t);
        let n = c.varint()?;
        // Each word takes at least 3 bytes (length, one byte, change).
        if n == 0 || n > c.left() / 3 {
            return Err(bad_words());
        }
        let mut last: Option<&str> = None;
        for _ in 0..n {
            let w = c.str(MAX_WORD_BYTES)?;
            if !is_token(w) || last.is_some_and(|l| l >= w) {
                return Err(bad_words());
            }
            last = Some(w);
            let d = unzigzag(c.varint()?);
            if d == 0 {
                return Err(bad_words());
            }
            f(t, w, d)?;
        }
    }
    if c.pos != b.len() {
        return Err(bad_words());
    }
    Ok(())
}

/// Adds the changes of blob `b` to `into` (entries that reach 0 are removed).
///
/// Errors: as [`decode_words`], or a count that overflows (CWE-190).
#[cfg(test)]
pub(crate) fn merge_words(into: &mut WordCounts, b: &[u8]) -> Result<(), String> {
    decode_words(b, |t, w, d| {
        let ws = into.entry(t.to_string()).or_default();
        let e = ws.entry(w.to_string()).or_insert(0);
        *e = e.checked_add(d).ok_or_else(bad_words)?;
        if *e == 0 {
            ws.remove(w);
        }
        Ok(())
    })?;
    into.retain(|_, ws| !ws.is_empty());
    Ok(())
}

/// Adds `d` to `into[topic][word]` for every token (in-process deltas; entries at 0 are removed).
pub(crate) fn add_tokens(into: &mut WordCounts, topic: &str, toks: &[String], d: i64) {
    let ws = into.entry(topic.to_string()).or_default();
    for t in toks {
        let c = ws.entry(t.clone()).or_insert(0);
        *c += d;
        if *c == 0 {
            ws.remove(t);
        }
    }
    if ws.is_empty() {
        into.remove(topic);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("nxdb-journal-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// NXDB-PC-22: a publish that cannot rename leaves no temp file with journal bytes behind (CWE-459).
    #[test]
    fn a_failed_publish_removes_its_temp_file() {
        let d = tmp("leftover");
        let dest = d.join("edits.journal");
        // A non-empty folder at the destination makes the rename fail on every OS.
        std::fs::create_dir_all(dest.join("x")).unwrap();
        let mut w = NewFile::create(&dest).unwrap();
        w.write(b"taught text").unwrap();
        assert!(w.publish().is_err());
        let left: Vec<_> = std::fs::read_dir(&d).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(left, vec![std::ffi::OsString::from("edits.journal")], "{left:?}");
        // A dropped, never-published file is removed too.
        let other = d.join("other.journal");
        let mut w = NewFile::create(&other).unwrap();
        w.write(b"x").unwrap();
        drop(w);
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 1);
        let _ = std::fs::remove_dir_all(&d);
    }

    fn base(g: u64) -> Base {
        Base {
            generation: g,
            root: "ab".repeat(32),
        }
    }

    #[test]
    fn words_round_trip_canonically_and_refuse_bad_blobs() {
        let mut w = WordCounts::new();
        add_tokens(&mut w, "A/X/x1", &["river".into(), "delta".into(), "river".into()], 1);
        add_tokens(&mut w, "B/Y", &["ünïcode".into(), "42".into()], -1);
        let b = encode_words(&w);
        let mut back = WordCounts::new();
        merge_words(&mut back, &b).unwrap();
        assert_eq!(back, w);
        assert_eq!(encode_words(&back), b);
        merge_words(&mut back, &encode_words(&w)).unwrap();
        assert_eq!(back["A/X/x1"]["river"], 4);
        // Refusals: trailing byte, a non-token word, unsorted words, a zero change, a huge count.
        let mut t = b.clone();
        t.push(0);
        assert!(merge_words(&mut WordCounts::new(), &t).is_err());
        for bad in [
            vec![1, 1, b'A', 1, 2, b'R', b'x', 2],
            vec![1, 1, b'A', 2, 1, b'b', 2, 1, b'a', 2],
            vec![1, 1, b'A', 1, 1, b'a', 0],
            vec![1, 1, b'A', 0xff, 0xff, 0xff, 0xff, 0x0f],
            vec![0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f],
        ] {
            assert!(merge_words(&mut WordCounts::new(), &bad).is_err(), "{bad:?}");
        }
        assert!(is_token("abc1") && is_token("ünïcode") && !is_token("Abc") && !is_token("a-b") && !is_token(""));
        for w in ["İ", "ǅ", "ﬀ", "x\u{0307}"] {
            assert_eq!(is_token(w), crate::router::tokens(w) == [w.to_string()], "{w}");
        }
    }

    #[test]
    fn appends_chain_from_the_base_and_torn_tails_are_cut() {
        let d = tmp("chain");
        let b = base(5);
        let mut j = read(&d, &b, true).unwrap();
        assert!(!j.active);
        j.append(&d, &b, 6, b"{\"a\":1}", b"\x00").unwrap();
        j.append(&d, &b, 7, b"{\"b\":2}", b"\x00").unwrap();
        let r = read(&d, &b, true).unwrap();
        assert_eq!((r.records.len(), r.last_generation), (2, 7));
        assert_eq!(r.head_of(1), b"{\"b\":2}");
        assert_eq!(r.words_of(0).unwrap(), b"\x00");
        // SECURITY: the journal is owner-only (NXDB-PC-18 finding a, CWE-732).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(d.join(JOURNAL_FILE)).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // Another base: newer records refuse it, folded ones are ignored.
        assert!(read(&d, &base(6), true).is_err());
        assert!(!read(&d, &base(7), true).unwrap().active);
        // A torn tail is not committed and is cut by the next append.
        let p = d.join(JOURNAL_FILE);
        let full = std::fs::read(&p).unwrap();
        let mut f = OpenOptions::new().append(true).open(&p).unwrap();
        f.write_all(&full[HEADER_BYTES..HEADER_BYTES + 30]).unwrap();
        drop(f);
        let mut r = read(&d, &b, true).unwrap();
        assert_eq!(r.records.len(), 2);
        r.append(&d, &b, 8, b"{}", b"\x00").unwrap();
        let r = read(&d, &b, true).unwrap();
        assert_eq!((r.records.len(), r.last_generation), (3, 8));
        // Damage inside (a changed head byte with records after it) is refused; a changed word blob is found
        // when the words are used.
        let mut bad = std::fs::read(&p).unwrap();
        let at = HEADER_BYTES + RECORD_HEADER + 2;
        bad[at] ^= 1;
        std::fs::write(&p, &bad).unwrap();
        assert!(read(&d, &b, true).unwrap_err().contains("damaged"));
        let mut bad = full.clone();
        let w0 = HEADER_BYTES + RECORD_HEADER + 7;
        bad[w0] ^= 1;
        std::fs::write(&p, &bad).unwrap();
        assert!(read(&d, &b, true).unwrap().words_of(0).is_err());
        // Generations must increase; a short file is damage.
        std::fs::write(&p, &full[..HEADER_BYTES - 1]).unwrap();
        assert!(read(&d, &b, true).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Whatever byte of a committed record changes, the journal is refused or the record's own use fails; no later record
    /// disappears without a word. An interrupted append, in every form a crash leaves, still opens.
    #[test]
    fn a_changed_byte_never_hides_a_later_record() {
        let d = tmp("hidden");
        let b = base(5);
        let mut j = read(&d, &b, true).unwrap();
        j.append(&d, &b, 6, b"{\"a\":1}", b"\x00").unwrap();
        let first = j.len() as usize;
        j.append(&d, &b, 7, b"{\"b\":2}", b"\x00").unwrap();
        let second = j.len() as usize;
        j.append(&d, &b, 8, b"{\"c\":3}", b"\x00").unwrap();
        let p = d.join(JOURNAL_FILE);
        let good = std::fs::read(&p).unwrap();
        for keep in [first, good.len()] {
            for at in HEADER_BYTES..keep {
                for flip in [1u8, 0x80, 0xff] {
                    let mut bad = good[..keep].to_vec();
                    bad[at] ^= flip;
                    std::fs::write(&p, &bad).unwrap();
                    match read(&d, &b, true) {
                        Err(e) => assert!(e.contains("damaged"), "byte {at}: {e}"),
                        Ok(r) => {
                            // Only the words are checked later, when they are used.
                            assert!(
                                (0..r.records.len()).any(|i| r.words_of(i).is_err()),
                                "byte {at} went unnoticed"
                            );
                        }
                    }
                }
            }
        }
        // A crash while the third record was written: the file ends early, or the end was never written.
        for cut in second..good.len() {
            std::fs::write(&p, &good[..cut]).unwrap();
            assert_eq!(read(&d, &b, true).unwrap().records.len(), 2, "cut at {cut}");
        }
        let mut bad = good.clone();
        bad[second..].fill(0);
        std::fs::write(&p, &bad).unwrap();
        assert_eq!(read(&d, &b, true).unwrap().records.len(), 2);
        // A longer record that crosses borders of 512 bytes, each border in turn being the last or the first written.
        let long = format!("{{\"c\":\"{}\"}}", "x".repeat(2000));
        std::fs::write(&p, &good[..second]).unwrap();
        let mut j = read(&d, &b, true).unwrap();
        j.append(&d, &b, 8, long.as_bytes(), b"\x00").unwrap();
        let good = std::fs::read(&p).unwrap();
        for border in (second.next_multiple_of(512)..good.len()).step_by(512) {
            for lost in [border..good.len(), second..border] {
                let mut bad = good.clone();
                bad[lost.clone()].fill(0);
                std::fs::write(&p, &bad).unwrap();
                for heads in [true, false] {
                    assert_eq!(read(&d, &b, heads).unwrap().records.len(), 2, "never written: {lost:?}");
                }
            }
        }
        // A last record that starts exactly on such a border: a changed header is damage there, too, and only a header that
        // was never written is not.
        let fill = 1024 - (first + RECORD_HEADER + b"{\"b\":\"\"}".len() + 1);
        std::fs::write(&p, &good[..first]).unwrap();
        let mut j = read(&d, &b, true).unwrap();
        j.append(
            &d,
            &b,
            7,
            format!("{{\"b\":\"{}\"}}", "x".repeat(fill)).as_bytes(),
            b"\x00",
        )
        .unwrap();
        assert_eq!(j.len(), 1024);
        j.append(&d, &b, 8, b"{\"c\":3}", b"\x00").unwrap();
        let mut bad = std::fs::read(&p).unwrap();
        for at in 1024..1024 + RECORD_HEADER {
            bad[at] ^= 1;
            std::fs::write(&p, &bad).unwrap();
            assert!(read(&d, &b, true).is_err_and(|e| e.contains("damaged")), "byte {at}");
            bad[at] ^= 1;
        }
        bad[1024..].fill(0);
        std::fs::write(&p, &bad).unwrap();
        assert_eq!(read(&d, &b, true).unwrap().records.len(), 2);
        // The same hole in a committed record, with another one after it, is damage.
        let mut j = {
            std::fs::write(&p, &good).unwrap();
            read(&d, &b, true).unwrap()
        };
        j.append(&d, &b, 9, b"{}", b"\x00").unwrap();
        let mut bad = std::fs::read(&p).unwrap();
        bad[second..good.len()].fill(0);
        std::fs::write(&p, &bad).unwrap();
        assert!(read(&d, &b, true).unwrap_err().contains("damaged"));
        let _ = std::fs::remove_dir_all(&d);
    }
}

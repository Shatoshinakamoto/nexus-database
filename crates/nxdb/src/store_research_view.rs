// =============================================================================
// File: crates/nxdb/src/store_research_view.rs   (module `store::research::view`)
// Purpose: NXDB-38g, the keyed research cache. Before 38g every remember read, checked and rewrote the whole
//          research.nxdbp (all links as one JSON segment): at 2,000 remembered pages that was 13 ms of a 38 ms
//          remember, and the cost grew with every link (catdb's SQLite row update stays flat). Now:
//            * research.nxdbp (`nxdb-research-v3`) is a checkpoint with a sorted binary index, so a lookup reads
//              one block of the index and one entry line instead of every link;
//            * research.journal holds the writes since the checkpoint: one hash-chained record per remember (the
//              journal format of store_journal.rs, its own magic and chain seed), appended and synced;
//            * a fold writes a new checkpoint when the journal passes 256 KiB, or the hit log its cap.
//
//          research.nxdbp v3 (one partition file: chunk SHA-256 + Merkle root, 64 KiB chunks):
//            attrs    store_format, research_format = nxdb-research-v3, entries, epoch, seq
//            research/index    entries x 44 bytes: link key (32) | entry offset (u64 LE) | entry length (u32 LE),
//                              keys strictly increasing
//            research/entries  one JSON entry per line (the `Entry` shape), in key order
//            research/state    the store stamp (`StateRec` encoding below, Clear or Full)
//            research/cited    u32 LE count, then the partition numbers any entry names (u32 LE, increasing)
//          research.journal record: head = {"entries":[Entry...]} (deny_unknown_fields); second part (the "words"
//          slot of the shared layout) = entries after this write (u64) | state length (u32) | state |
//          cited count (u32) | cited partition numbers (u32 each, increasing) | key count (u32) | keys (32 each, in
//          head order). Base of the journal = (seq, checkpoint Merkle root), or (0, 64 zeros) with no checkpoint.
//          StateRec: flag u8 (0 clear, 1 full, 2 delta) then, unless clear, router root (32) | from (u64) |
//          generation (u64) | count (u32) | count x (partition number u32 increasing | root 32).
//
// Inputs:  research.nxdbp, research.journal and research-hits.bin of a store folder (untrusted).
// Outputs: cache entries (each re-validated), the store stamp in force, new journal records and checkpoints.
// Security controls:
//   - NIST SI-7 / CWE-345: every checkpoint byte comes from a chunk whose SHA-256 matches the manifest; journal
//     records are chain-checked from the checkpoint's root, heads and second parts hashed before use; an entry is
//     returned only after `check_entry` and only when its key is the key looked up (a wrong index points nowhere).
//   - CWE-20 / CWE-125: every length and offset is checked against the bytes present before slicing; partition
//     numbers below 1,000,000 and strictly increasing; at most 100,000 links; entries at most 1 MiB each.
//   - CWE-362 / CWE-367: writers (remember, counted lookups, folds) hold the store's edit lock; an unlocked reader
//     reads the journal BEFORE the checkpoint, so a fold in between is seen as an already-folded journal.
//   - Crash safety: a record is committed when its append is synced (a torn append is cut by the next writer); a
//     checkpoint appears whole (synced temp file renamed); a crash after a fold publishes its checkpoint but before
//     the journal is removed leaves a journal whose records are all folded (ignored, replaced by the next write).
// Dependencies: serde / serde_json (pinned), sha2 via store_journal.rs and partition.rs.
// =============================================================================

use super::super::edit::clear_next;
use super::super::journal::{self, unhex32, Base, Journal, RESEARCH};
use super::super::{is_part_file, part_file, read_segment, MAX_PARTITIONS, STORE_FORMAT};
use super::{
    check_entry, drop_hits, load_legacy, read_hits, Cache, Entry, Stamp, MAX_ENTRIES, MAX_FILE_BYTES, RESEARCH_FILE,
    RESEARCH_FORMAT, RESEARCH_FORMAT_V1, RESEARCH_FORMAT_V2,
};
use crate::partition::{hex, PartitionReader, PartitionWriter, SegmentKind, MIN_CHUNK};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

/// Bytes of one index record: link key (32), entry offset (u64 LE), entry length (u32 LE).
const INDEX_RECORD: usize = 44;
/// Index records per binary-search block (45,056 bytes: one or two 64 KiB chunks per read).
const BLOCK: usize = 1024;
/// Longest entry line (a page of 1,024 parts names 1,024 documents of about 200 bytes each) (CWE-400).
const MAX_ENTRY_BYTES: u64 = 1 << 20;
/// Journal size that starts a fold into a new checkpoint (small under test, so tests fold often).
#[cfg(not(test))]
pub(super) const FOLD_BYTES: u64 = 256 << 10;
#[cfg(test)]
pub(super) const FOLD_BYTES: u64 = 2 << 10;
/// Largest stamp: flag, root, two generations, count and 1,000,000 partitions of 36 bytes.
const MAX_STATE_BYTES: u64 = 1 + 32 + 16 + 4 + MAX_PARTITIONS as u64 * 36;
/// Largest cited list: count and 1,000,000 partition numbers.
const MAX_CITED_BYTES: u64 = 4 + MAX_PARTITIONS as u64 * 4;

const STATE_CLEAR: u8 = 0;
const STATE_FULL: u8 = 1;
const STATE_DELTA: u8 = 2;

/// A store stamp change carried by a journal record (or, Clear / Full only, by a checkpoint).
#[derive(Debug, Clone, PartialEq)]
pub(super) enum StateRec {
    /// No stamp: lookups take the slow path until one re-stamps the cache.
    Clear,
    /// The whole stamp.
    Full(Stamp),
    /// Roots of the partitions one remember changed or cites. When the stamp in force was taken at generation
    /// `from` of the same router root, they extend it (the remember changed nothing else); otherwise they replace
    /// it (a partial stamp: every root it names is still a committed root, the rest take the slow path).
    Delta { from: u64, stamp: Stamp },
}

/// Partition number of file name `pNNNNNN.nxdbp` (None for any other name).
fn part_num(name: &str) -> Option<u32> {
    if !is_part_file(name) {
        return None;
    }
    name[1..7].parse().ok()
}

fn damaged(what: &str) -> String {
    format!("the research cache is damaged ({what}); the store is inconsistent")
}

/// Bounds-checked reader over untrusted bytes (CWE-125).
struct Rd<'a> {
    b: &'a [u8],
    what: &'static str,
}

impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        if self.b.len() < n {
            return Err(damaged(self.what));
        }
        let (a, rest) = self.b.split_at(n);
        self.b = rest;
        Ok(a)
    }
    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().expect("4 bytes")))
    }
    fn u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().expect("8 bytes")))
    }
    /// A count of `each`-byte items that must fit in what is left (CWE-400: no allocation from a forged count).
    fn count(&mut self, each: usize, max: usize) -> Result<usize, String> {
        let n = self.u32()? as usize;
        if n > max || n.saturating_mul(each) > self.b.len() {
            return Err(damaged(self.what));
        }
        Ok(n)
    }
    /// Partition numbers: a count, then numbers strictly increasing and below 1,000,000.
    fn parts(&mut self) -> Result<Vec<u32>, String> {
        let n = self.count(4, MAX_PARTITIONS)?;
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            let p = self.u32()?;
            if p as usize >= MAX_PARTITIONS || out.last().is_some_and(|l| p <= *l) {
                return Err(damaged(self.what));
            }
            out.push(p);
        }
        Ok(out)
    }
    fn end(&self) -> Result<(), String> {
        if self.b.is_empty() {
            Ok(())
        } else {
            Err(damaged(self.what))
        }
    }
}

/// Binary form of a stamp change (layout in the file header).
fn encode_state(s: &StateRec) -> Result<Vec<u8>, String> {
    let (flag, from, st) = match s {
        StateRec::Clear => return Ok(vec![STATE_CLEAR]),
        StateRec::Full(st) => (STATE_FULL, 0, st),
        StateRec::Delta { from, stamp } => (STATE_DELTA, *from, stamp),
    };
    let bad = || "cannot encode the research cache stamp".to_string();
    let mut out = Vec::with_capacity(53 + st.roots.len() * 36);
    out.push(flag);
    out.extend_from_slice(&unhex32(&st.router_root).ok_or_else(bad)?);
    out.extend_from_slice(&from.to_le_bytes());
    out.extend_from_slice(&st.generation.to_le_bytes());
    out.extend_from_slice(&(st.roots.len() as u32).to_le_bytes());
    // BTreeMap order of fixed-width names is numeric order: the numbers come out increasing.
    for (name, root) in &st.roots {
        out.extend_from_slice(&part_num(name).ok_or_else(bad)?.to_le_bytes());
        out.extend_from_slice(&unhex32(root).ok_or_else(bad)?);
    }
    Ok(out)
}

/// Reads a stamp change (untrusted bytes; every count and number checked).
fn decode_state(rd: &mut Rd) -> Result<StateRec, String> {
    let flag = rd.take(1)?[0];
    if flag == STATE_CLEAR {
        return Ok(StateRec::Clear);
    }
    if flag != STATE_FULL && flag != STATE_DELTA {
        return Err(damaged(rd.what));
    }
    let router_root = hex(rd.take(32)?);
    let from = rd.u64()?;
    let generation = rd.u64()?;
    let n = rd.count(36, MAX_PARTITIONS)?;
    let mut roots = BTreeMap::new();
    let mut last: Option<u32> = None;
    for _ in 0..n {
        let p = rd.u32()?;
        if p as usize >= MAX_PARTITIONS || last.is_some_and(|l| p <= l) {
            return Err(damaged(rd.what));
        }
        last = Some(p);
        roots.insert(part_file(p as usize), hex(rd.take(32)?));
    }
    let stamp = Stamp {
        router_root,
        generation,
        roots,
    };
    Ok(if flag == STATE_FULL {
        StateRec::Full(stamp)
    } else {
        StateRec::Delta { from, stamp }
    })
}

/// Applies one stamp change to the stamp in force (rule in [`StateRec::Delta`]).
fn apply(stamp: &mut Option<Stamp>, rec: StateRec) {
    match rec {
        StateRec::Clear => *stamp = None,
        StateRec::Full(s) => *stamp = Some(s),
        StateRec::Delta { from, stamp: d } => match stamp {
            Some(s) if s.router_root == d.router_root && s.generation == from => {
                s.generation = d.generation;
                s.roots.extend(d.roots);
            }
            _ => *stamp = Some(d),
        },
    }
}

/// The second part of a journal record.
struct Tail {
    count: u64,
    state: StateRec,
    cited: Vec<u32>,
    keys: Vec<[u8; 32]>,
}

fn encode_tail(count: u64, state: &StateRec, cited: &BTreeSet<u32>, keys: &[[u8; 32]]) -> Result<Vec<u8>, String> {
    let st = encode_state(state)?;
    let mut out = Vec::with_capacity(20 + st.len() + cited.len() * 4 + keys.len() * 32);
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&(st.len() as u32).to_le_bytes());
    out.extend_from_slice(&st);
    out.extend_from_slice(&(cited.len() as u32).to_le_bytes());
    for p in cited {
        out.extend_from_slice(&p.to_le_bytes());
    }
    out.extend_from_slice(&(keys.len() as u32).to_le_bytes());
    for k in keys {
        out.extend_from_slice(k);
    }
    Ok(out)
}

fn decode_tail(b: &[u8]) -> Result<Tail, String> {
    let mut rd = Rd {
        b,
        what: "journal record",
    };
    let count = rd.u64()?;
    if count > MAX_ENTRIES as u64 {
        return Err(damaged(rd.what));
    }
    let st_len = rd.u32()? as usize;
    let mut srd = Rd {
        b: rd.take(st_len)?,
        what: "journal stamp",
    };
    let state = decode_state(&mut srd)?;
    srd.end()?;
    let cited = rd.parts()?;
    let n = rd.count(32, MAX_ENTRIES)?;
    let mut keys = Vec::with_capacity(n);
    for _ in 0..n {
        keys.push(rd.take(32)?.try_into().expect("32 bytes"));
    }
    rd.end()?;
    Ok(Tail {
        count,
        state,
        cited,
        keys,
    })
}

/// A journal record head (parsed only when one of its entries is needed).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Head {
    entries: Vec<Entry>,
}

#[derive(Serialize)]
struct HeadOut<'a> {
    entries: &'a [Entry],
}

/// The v3 checkpoint as opened.
struct Checkpoint {
    r: PartitionReader,
    /// Index records (= links in the checkpoint).
    n: usize,
    /// Bytes of `research/entries`.
    entries_len: u64,
}

impl Checkpoint {
    /// Index records `from .. from + n` (verified chunks).
    fn index(&mut self, from: usize, n: usize) -> Result<Vec<u8>, String> {
        self.r
            .read_range(
                "research/index",
                (from * INDEX_RECORD) as u64,
                (n * INDEX_RECORD) as u64,
                (BLOCK * INDEX_RECORD) as u64,
            )
            .map_err(|e| format!("{RESEARCH_FILE}: {e}"))
    }

    /// Offset and length of link `k`'s entry: the block whose first key is the last one <= k is found by a binary
    /// search over block heads (one small read each), then searched in memory.
    fn find(&mut self, k: &[u8; 32]) -> Result<Option<(u64, u64)>, String> {
        if self.n == 0 {
            return Ok(None);
        }
        let (mut lo, mut hi) = (0usize, self.n.div_ceil(BLOCK));
        while hi - lo > 1 {
            let mid = lo + (hi - lo) / 2;
            if self.index(mid * BLOCK, 1)?[..32] <= k[..] {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        let start = lo * BLOCK;
        let b = self.index(start, BLOCK.min(self.n - start))?;
        let recs: Vec<&[u8]> = b.chunks_exact(INDEX_RECORD).collect();
        // SECURITY: a binary search needs sorted keys; an unsorted block is damage, not a miss (NIST SI-7).
        if recs.windows(2).any(|w| w[0][..32] >= w[1][..32]) {
            return Err(damaged("index order"));
        }
        Ok(match recs.binary_search_by(|r| r[..32].cmp(&k[..])) {
            Ok(i) => {
                let r = recs[i];
                let off = u64::from_le_bytes(r[32..40].try_into().expect("8 bytes"));
                let len = u32::from_le_bytes(r[40..44].try_into().expect("4 bytes")) as u64;
                Some((off, len))
            }
            Err(_) => None,
        })
    }

    /// The entry line at `off`, `len` bytes (bounds checked, verified chunks, fixed-shape JSON).
    fn entry(&mut self, off: u64, len: u64) -> Result<Entry, String> {
        if len == 0 || len > MAX_ENTRY_BYTES || off.checked_add(len).is_none_or(|e| e > self.entries_len) {
            return Err(damaged("index entry"));
        }
        let b = self
            .r
            .read_range("research/entries", off, len, MAX_ENTRY_BYTES)
            .map_err(|e| format!("{RESEARCH_FILE}: {e}"))?;
        serde_json::from_slice(&b).map_err(|_| format!("{RESEARCH_FILE} has an invalid entry"))
    }
}

/// The research cache as one handle sees it: checkpoint (v3, or a v1 / v2 file read whole) plus journal.
pub(super) struct View {
    cp: Option<Checkpoint>,
    legacy: Option<Cache>,
    base: Base,
    seq: u64,
    /// Hit-log epoch: hits logged under it are not yet in the entries' `hits`.
    pub(super) epoch: u64,
    /// The store stamp in force (checkpoint stamp with every record's change applied).
    pub(super) stamp: Option<Stamp>,
    /// Partition files that cache entries name (may hold a few no entry names any more: a superset is harmless).
    pub(super) cited: BTreeSet<String>,
    journal: Journal,
    /// Link key -> (record, position in its head), for links the journal wrote (the last write wins).
    jkeys: HashMap<[u8; 32], (usize, usize)>,
    /// Keys of each record, in head order.
    rkeys: Vec<Vec<[u8; 32]>>,
    count: usize,
}

impl View {
    /// Opens the research cache of store `dir` (an empty cache when there is none).
    ///
    /// Errors: an unknown or damaged checkpoint, a damaged journal, or a journal that extends another checkpoint
    /// with records not in this one (files restored separately): the store is refused, never guessed.
    pub(super) fn open(dir: &Path) -> Result<View, String> {
        // SECURITY: journal first, then checkpoint (CWE-367; see the file header).
        let raw = journal::read_bytes(&RESEARCH, dir)?;
        let mut v = View {
            cp: None,
            legacy: None,
            base: Base {
                generation: 0,
                root: "0".repeat(64),
            },
            seq: 0,
            epoch: 0,
            stamp: None,
            cited: BTreeSet::new(),
            journal: Journal::inactive(&RESEARCH),
            jkeys: HashMap::new(),
            rkeys: Vec::new(),
            count: 0,
        };
        let path = dir.join(RESEARCH_FILE);
        if path.exists() {
            let mut r = PartitionReader::open(&path).map_err(|e| format!("{RESEARCH_FILE}: {e}"))?;
            let a = r.manifest().attrs.clone();
            if a.get("store_format").map(String::as_str) != Some(STORE_FORMAT) {
                return Err(format!("{RESEARCH_FILE} has an unknown format"));
            }
            match a.get("research_format").map(String::as_str) {
                Some(RESEARCH_FORMAT) => {
                    let num = |k: &str| {
                        a.get(k)
                            .and_then(|x| x.parse::<u64>().ok())
                            .ok_or_else(|| format!("{RESEARCH_FILE} has an invalid {k}"))
                    };
                    let entries = num("entries")?;
                    v.epoch = num("epoch")?;
                    v.seq = num("seq")?;
                    let ilen = r.segment("research/index").map(|s| s.length);
                    let elen = r.segment("research/entries").map(|s| s.length);
                    let (Some(ilen), Some(elen)) = (ilen, elen) else {
                        return Err(format!("{RESEARCH_FILE} is missing a segment"));
                    };
                    // SECURITY: counts agree and stay under the caps before anything is read (CWE-20, CWE-400).
                    if ilen % INDEX_RECORD as u64 != 0
                        || ilen / INDEX_RECORD as u64 != entries
                        || entries > MAX_ENTRIES as u64
                        || elen > MAX_FILE_BYTES
                    {
                        return Err(format!("{RESEARCH_FILE} holds an invalid index"));
                    }
                    let st = read_segment(&mut r, "research/state", MAX_STATE_BYTES)?;
                    let mut rd = Rd {
                        b: &st,
                        what: "checkpoint stamp",
                    };
                    v.stamp = match decode_state(&mut rd)? {
                        StateRec::Clear => None,
                        StateRec::Full(s) => Some(s),
                        StateRec::Delta { .. } => return Err(damaged("checkpoint stamp")),
                    };
                    rd.end()?;
                    let cb = read_segment(&mut r, "research/cited", MAX_CITED_BYTES)?;
                    let mut rd = Rd {
                        b: &cb,
                        what: "checkpoint partitions",
                    };
                    v.cited = rd.parts()?.into_iter().map(|p| part_file(p as usize)).collect();
                    rd.end()?;
                    v.base = Base {
                        generation: v.seq,
                        root: r.manifest().root.clone(),
                    };
                    v.count = entries as usize;
                    v.cp = Some(Checkpoint {
                        r,
                        n: entries as usize,
                        entries_len: elen,
                    });
                }
                Some(f @ (RESEARCH_FORMAT_V2 | RESEARCH_FORMAT_V1)) => {
                    // A v1 / v2 file (before NXDB-38g) is read whole; the next write folds it into v3.
                    let c = load_legacy(&mut r, f == RESEARCH_FORMAT_V1)?;
                    v.base = Base {
                        generation: 0,
                        root: r.manifest().root.clone(),
                    };
                    v.epoch = c.epoch;
                    v.stamp = c.state.clone();
                    v.cited = c
                        .entries
                        .values()
                        .flat_map(|e| &e.docs)
                        .map(|d| d.partition.clone())
                        .collect();
                    v.count = c.entries.len();
                    v.legacy = Some(c);
                }
                _ => return Err(format!("{RESEARCH_FILE} has an unknown format")),
            }
        }
        if let Some(b) = raw {
            let j = journal::parse(&RESEARCH, b, &v.base, false)?;
            for i in 0..j.records.len() {
                let t = decode_tail(j.words_of(i)?)?;
                apply(&mut v.stamp, t.state);
                v.cited.extend(t.cited.iter().map(|p| part_file(*p as usize)));
                for (pos, k) in t.keys.iter().enumerate() {
                    v.jkeys.insert(*k, (i, pos));
                }
                v.count = t.count as usize;
                v.rkeys.push(t.keys);
            }
            v.journal = j;
        }
        Ok(v)
    }

    /// True for a v1 / v2 checkpoint (folded into v3 before the first write).
    pub(super) fn is_legacy(&self) -> bool {
        self.legacy.is_some()
    }

    /// Links in the cache.
    pub(super) fn len(&self) -> usize {
        self.count
    }

    /// True when the journal is due to be folded into a new checkpoint.
    pub(super) fn fold_due(&self) -> bool {
        self.legacy.is_some() || self.journal.len() >= FOLD_BYTES
    }

    /// The entries record `i` wrote (head hashed, keys matched to the record's key list).
    fn record_entries(&self, i: usize) -> Result<Vec<Entry>, String> {
        let h: Head =
            serde_json::from_slice(self.journal.head_checked(i)?).map_err(|_| damaged("journal record entries"))?;
        let keys = &self.rkeys[i];
        if h.entries.len() != keys.len()
            || h.entries
                .iter()
                .zip(keys)
                .any(|(e, k)| unhex32(&e.key).as_ref() != Some(k))
        {
            return Err(damaged("journal record keys"));
        }
        Ok(h.entries)
    }

    /// The entry of link `key` (64 hex), checked, or None.
    ///
    /// Security: the entry is re-validated (`check_entry`) and must carry the key asked for, so a damaged or forged
    /// index can never return another link's pages (NIST SI-7, CWE-345).
    pub(super) fn get(&mut self, key: &str) -> Result<Option<Entry>, String> {
        let k = unhex32(key).ok_or("bad link key")?;
        let e = if let Some(&(i, pos)) = self.jkeys.get(&k) {
            Some(self.record_entries(i)?.swap_remove(pos))
        } else if let Some(c) = &self.legacy {
            c.entries.get(key).cloned()
        } else if let Some(cp) = &mut self.cp {
            match cp.find(&k)? {
                Some((off, len)) => Some(cp.entry(off, len)?),
                None => None,
            }
        } else {
            None
        };
        if let Some(e) = &e {
            check_entry(e)?;
            if e.key != key {
                return Err(damaged("index key"));
            }
        }
        Ok(e)
    }

    /// Every entry, checked, by key (a changed page, a fold, tests: reads the whole cache).
    pub(super) fn all(&mut self) -> Result<BTreeMap<String, Entry>, String> {
        let mut out = BTreeMap::new();
        if let Some(c) = &self.legacy {
            for (k, e) in &c.entries {
                check_entry(e)?;
                out.insert(k.clone(), e.clone());
            }
        }
        if let Some(cp) = &mut self.cp {
            let ib = read_segment(&mut cp.r, "research/index", MAX_FILE_BYTES)?;
            let eb = read_segment(&mut cp.r, "research/entries", MAX_FILE_BYTES)?;
            let mut prev: Option<&[u8]> = None;
            for rec in ib.chunks_exact(INDEX_RECORD) {
                if prev.is_some_and(|p| p >= &rec[..32]) {
                    return Err(damaged("index order"));
                }
                prev = Some(&rec[..32]);
                let off = u64::from_le_bytes(rec[32..40].try_into().expect("8 bytes"));
                let len = u32::from_le_bytes(rec[40..44].try_into().expect("4 bytes")) as u64;
                let line = off
                    .checked_add(len)
                    .filter(|end| len > 0 && len <= MAX_ENTRY_BYTES && *end <= eb.len() as u64)
                    .map(|end| &eb[off as usize..end as usize])
                    .ok_or_else(|| damaged("index entry"))?;
                let e: Entry =
                    serde_json::from_slice(line).map_err(|_| format!("{RESEARCH_FILE} has an invalid entry"))?;
                check_entry(&e)?;
                if unhex32(&e.key).as_ref().map(|k| &k[..]) != Some(&rec[..32]) {
                    return Err(damaged("index key"));
                }
                out.insert(e.key.clone(), e);
            }
        }
        for i in 0..self.journal.records.len() {
            for e in self.record_entries(i)? {
                check_entry(&e)?;
                out.insert(e.key.clone(), e);
            }
        }
        if out.len() > MAX_ENTRIES {
            return Err(format!("{RESEARCH_FILE} holds too many links"));
        }
        Ok(out)
    }

    /// Appends one record: `entries` (new or changed links), the stamp change, and the link count after it.
    /// Returns the bytes written. Caller holds the edit lock and opened this view under it.
    pub(super) fn append(
        &mut self,
        dir: &Path,
        entries: &[Entry],
        state: &StateRec,
        count: usize,
    ) -> Result<u64, String> {
        if self.legacy.is_some() {
            return Err("internal: fold a v1 / v2 research cache before writing".into());
        }
        let head =
            serde_json::to_vec(&HeadOut { entries }).map_err(|_| "cannot encode the research cache".to_string())?;
        let keys = entries
            .iter()
            .map(|e| unhex32(&e.key).ok_or_else(|| "bad link key".to_string()))
            .collect::<Result<Vec<_>, _>>()?;
        let cited: BTreeSet<u32> = entries
            .iter()
            .flat_map(|e| &e.docs)
            .filter_map(|d| part_num(&d.partition))
            .collect();
        let tail = encode_tail(count as u64, state, &cited, &keys)?;
        let last = if self.journal.active {
            self.journal.last_generation
        } else {
            0
        };
        let generation = last.max(self.seq) + 1;
        self.journal.append(dir, &self.base, generation, &head, &tail)
    }
}

/// Writes research.nxdbp v3 for `all` (copy-on-write). Returns its size. Caller holds the edit lock.
fn write_checkpoint(
    dir: &Path,
    all: &BTreeMap<String, Entry>,
    stamp: Option<&Stamp>,
    epoch: u64,
    seq: u64,
) -> Result<u64, String> {
    let full = || "the research cache is full".to_string();
    let mut index = Vec::with_capacity(all.len() * INDEX_RECORD);
    let mut entries = Vec::new();
    let mut cited = BTreeSet::new();
    for (k, e) in all {
        let line = serde_json::to_vec(e).map_err(|_| "cannot encode the research cache".to_string())?;
        if line.len() as u64 > MAX_ENTRY_BYTES {
            return Err("a research cache entry is too large".into());
        }
        index.extend_from_slice(&unhex32(k).ok_or("bad link key")?);
        index.extend_from_slice(&(entries.len() as u64).to_le_bytes());
        index.extend_from_slice(&(line.len() as u32).to_le_bytes());
        entries.extend_from_slice(&line);
        entries.push(b'\n');
        cited.extend(e.docs.iter().filter_map(|d| part_num(&d.partition)));
    }
    if entries.len() as u64 > MAX_FILE_BYTES {
        return Err(full());
    }
    let state = encode_state(&stamp.map_or(StateRec::Clear, |s| StateRec::Full(s.clone())))?;
    let mut cb = Vec::with_capacity(4 + cited.len() * 4);
    cb.extend_from_slice(&(cited.len() as u32).to_le_bytes());
    for p in &cited {
        cb.extend_from_slice(&p.to_le_bytes());
    }
    let path = dir.join(RESEARCH_FILE);
    clear_next(&path)?;
    let total = (index.len() + entries.len() + state.len() + cb.len()) as u64;
    // Synced temp file renamed over research.nxdbp, folder synced (the checkpoint appears whole or not at all).
    let mut w = PartitionWriter::create_replacing(&path, MIN_CHUNK, 16 * 1024 + ((total >> 16) + 8) * 80)
        .map_err(|e| e.to_string())?;
    w.set_attr("store_format", STORE_FORMAT);
    w.set_attr("research_format", RESEARCH_FORMAT);
    w.set_attr("entries", &all.len().to_string());
    w.set_attr("epoch", &epoch.to_string());
    w.set_attr("seq", &seq.to_string());
    for (name, kind, b) in [
        ("research/index", SegmentKind::Table, &index),
        ("research/entries", SegmentKind::Table, &entries),
        ("research/state", SegmentKind::Meta, &state),
        ("research/cited", SegmentKind::Meta, &cb),
    ] {
        w.add_segment(name, kind, BTreeMap::new(), &mut &b[..], b.len() as u64)
            .map_err(|e| e.to_string())?;
    }
    w.finish().map_err(|e| e.to_string())?;
    Ok(std::fs::metadata(&path).map_or(total, |m| m.len()))
}

/// Folds the journal and the hit log into a new v3 checkpoint (also converts a v1 / v2 file). Returns the bytes
/// written. Caller holds the edit lock.
///
/// Crash safety: the checkpoint is published before the journal and hit log are removed; a leftover journal's
/// records are all folded (its base is the old checkpoint, generations <= the new `seq`), leftover hits carry the
/// old epoch: both are ignored.
pub(super) fn fold(dir: &Path) -> Result<u64, String> {
    let mut v = View::open(dir)?;
    let mut all = v.all()?;
    for (k, n) in read_hits(dir, v.epoch)? {
        if let Some(e) = all.get_mut(&k) {
            e.hits = e.hits.saturating_add(n);
        }
    }
    let seq = if v.journal.active {
        v.journal.last_generation.max(v.seq)
    } else {
        v.seq
    };
    let written = write_checkpoint(dir, &all, v.stamp.as_ref(), v.epoch.wrapping_add(1), seq)?;
    journal::remove_kind(&RESEARCH, dir)?;
    drop_hits(dir);
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stamp(gen: u64, roots: &[(usize, char)]) -> Stamp {
        Stamp {
            router_root: "ab".repeat(32),
            generation: gen,
            roots: roots
                .iter()
                .map(|(p, c)| (part_file(*p), c.to_string().repeat(64)))
                .collect(),
        }
    }

    #[test]
    fn state_and_tail_round_trip_and_refuse_damage() {
        for s in [
            StateRec::Clear,
            StateRec::Full(stamp(7, &[(1, 'a'), (42, 'b')])),
            StateRec::Delta {
                from: 3,
                stamp: stamp(9, &[(5, 'c')]),
            },
        ] {
            let cited: BTreeSet<u32> = [1, 42].into_iter().collect();
            let t = encode_tail(12, &s, &cited, &[[7u8; 32], [9u8; 32]]).unwrap();
            let d = decode_tail(&t).unwrap();
            assert_eq!((d.count, &d.state, d.cited, d.keys.len()), (12, &s, vec![1, 42], 2));
            // Any cut, and any extra byte, is refused (never read past the end, never ignored).
            for cut in 0..t.len() {
                assert!(decode_tail(&t[..cut]).is_err(), "cut at {cut}");
            }
            let mut long = t.clone();
            long.push(0);
            assert!(decode_tail(&long).is_err());
        }
        // Partition numbers out of order or out of range are refused.
        let mut b = vec![STATE_FULL];
        b.extend([0u8; 32 + 16]);
        b.extend(2u32.to_le_bytes());
        b.extend(5u32.to_le_bytes());
        b.extend([1u8; 32]);
        b.extend(5u32.to_le_bytes());
        b.extend([1u8; 32]);
        assert!(decode_state(&mut Rd { b: &b, what: "t" }).is_err());
        // A forged count larger than the bytes present allocates nothing and is refused.
        let mut b = vec![STATE_FULL];
        b.extend([0u8; 32 + 16]);
        b.extend(u32::MAX.to_le_bytes());
        assert!(decode_state(&mut Rd { b: &b, what: "t" }).is_err());
    }

    #[test]
    fn deltas_extend_a_matching_stamp_and_replace_any_other() {
        let mut s = Some(stamp(4, &[(1, 'a'), (2, 'b')]));
        apply(
            &mut s,
            StateRec::Delta {
                from: 4,
                stamp: stamp(6, &[(2, 'c'), (3, 'd')]),
            },
        );
        assert_eq!(s, Some(stamp(6, &[(1, 'a'), (2, 'c'), (3, 'd')])));
        // The store moved on without this cache (generation 6 -> 9 elsewhere): the delta alone replaces it.
        apply(
            &mut s,
            StateRec::Delta {
                from: 8,
                stamp: stamp(9, &[(7, 'e')]),
            },
        );
        assert_eq!(s, Some(stamp(9, &[(7, 'e')])));
        apply(&mut s, StateRec::Clear);
        assert_eq!(s, None);
    }
}

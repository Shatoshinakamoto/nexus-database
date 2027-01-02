// =============================================================================
// File: crates/nxdb/src/words.rs
// Purpose: Word-major topic counts for the router (plan row NXDB-36, "open in milliseconds"). The v1 router file kept
//          counts per topic (`router/topics`, leaf-major) and every open parsed all of them into hash maps: 0.4 s of
//          the 0.52 s it took to open the 240,942-document bench store, while catdb opens lazily (NXDB-34). The v2
//          router keeps the same counts per WORD, sorted, in blocks with a small block index, so a store opens by
//          reading and checking bytes, and a query looks up only its own words:
//            router/word-index  magic NXDBWRD2, u32 block count, u64 data length, then per block: u64 offset of its
//                               first entry, u16 length (0 = 65,536, the longest word) + bytes of its first word
//                               (blocks of 64 entries);
//            router/words       entries sorted by word bytes: varint word length, word bytes, varint posting count,
//                               then per posting varint leaf delta (first: the leaf), varint count (>= 1).
//          Counts and therefore every routing score are the same integers as in v1, so routing is unchanged
//          (store.rs parity test, route-bench before / after: docs/research/nxdb36-fast-open.md).
// Inputs:  segment bytes from a chunk-verified router file (still untrusted: a signed file can be hostile).
// Outputs: postings (leaf, count) per word; encoders for writers.
// Security: `load` validates the whole table before use (varint bounds, lengths against the remaining input, UTF-8,
//          strictly increasing words and leaves, counts >= 1, leaves below the topic count, block offsets equal to
//          entry starts, caps on words / postings / sizes) so lookups never read out of bounds or loop (CWE-20,
//          CWE-125, CWE-190, CWE-400, CWE-835); no unsafe code.
//          NXDB-38i: a router that also stores the table's totals (`router/word-sums`) is opened LAZILY: the data
//          segment's chunks are read and SHA-256 checked when a lookup first needs them, and each block gets the
//          same checks as `load` when first used (`load_lazy`, `block`); a failure is kept and makes the caller
//          refuse the query (`error`). `make_resident` reads and checks everything (compaction).
//          NXDB-38j: the same lazy checks for SIGNED tables (edit word tables, edit_table.rs) whose data is in
//          memory (a hash-chained journal record) or in a checkpoint segment at an offset (`LazySrc`).
// Dependencies: std only (and partition.rs for checked lazy reads).
// =============================================================================

use std::borrow::Cow;
use std::cmp::Ordering;
use std::sync::{Arc, OnceLock};

use crate::partition::LazySegment;

/// Magic of the block index segment.
pub(crate) const WORDS_MAGIC: &[u8; 8] = b"NXDBWRD2";
/// Entries per block (a lookup decodes at most this many entries).
const BLOCK_ENTRIES: usize = 64;
/// Caps checked by `load` (same scale as the v1 topic counts: 16 Mi words, 64 KiB per word).
const MAX_WORDS: u64 = 16 << 20;
const MAX_WORD_BYTES: usize = 64 * 1024;
const MAX_POSTINGS_PER_WORD: u64 = 1 << 20;
/// Most threads `load` checks blocks on.
const MAX_CHECK_THREADS: usize = 4;

/// NXDB-31: Count-Min sketch for partition/catalog frequency estimation.
/// Always over-estimates (never under-estimates) true counts using 4 independent
/// FNV-1a-seeded rows over a bounded `u32` counter matrix (CWE-400).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CountMinSketch {
    width: usize,
    rows: [Vec<u32>; 4],
}

impl CountMinSketch {
    const MAGIC: &'static [u8; 8] = b"NXDBCMS1";
    const MAX_WIDTH: usize = 1 << 20;

    /// Creates a new 4-row Count-Min sketch with `width` counters per row (clamped to `[1, MAX_WIDTH]`).
    pub fn new(width: usize) -> Self {
        let width = width.clamp(1, Self::MAX_WIDTH);
        Self {
            width,
            rows: [vec![0; width], vec![0; width], vec![0; width], vec![0; width]],
        }
    }

    fn hash_row(row: usize, key: &[u8]) -> u64 {
        const SEEDS: [u64; 4] = [
            0xcbf2_9ce4_8422_2325,
            0x9e37_79b9_7f4a_7c15,
            0xbf58_476d_1ce4_e5b9,
            0x94d0_49bb_1331_11eb,
        ];
        let mut h = SEEDS[row];
        for &b in key {
            h ^= b as u64;
            h = h.wrapping_mul(0x1000_0000_01b3);
        }
        h ^ (h >> 33)
    }

    /// Adds `count` to `key` across all 4 rows (saturating on overflow).
    pub fn observe(&mut self, key: &[u8], count: u32) {
        for r in 0..4 {
            let idx = (Self::hash_row(r, key) as usize) % self.width;
            self.rows[r][idx] = self.rows[r][idx].saturating_add(count);
        }
    }

    /// Returns the Count-Min frequency estimate (minimum across the 4 rows).
    pub fn estimate(&self, key: &[u8]) -> u32 {
        (0..4)
            .map(|r| self.rows[r][(Self::hash_row(r, key) as usize) % self.width])
            .min()
            .unwrap_or(0)
    }

    /// Serializes the sketch with `NXDBCMS1` magic + width + row counters.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(12 + 16 * self.width);
        out.extend_from_slice(Self::MAGIC);
        out.extend_from_slice(&(self.width as u32).to_le_bytes());
        for r in 0..4 {
            for &c in &self.rows[r] {
                out.extend_from_slice(&c.to_le_bytes());
            }
        }
        out
    }

    /// Decodes a serialized Count-Min sketch, validating magic, width cap, and exact byte length (CWE-20, CWE-400).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() < 12 || &bytes[..8] != Self::MAGIC {
            return Err("invalid CountMinSketch magic".into());
        }
        let width = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
        if width == 0 || width > Self::MAX_WIDTH {
            return Err("CountMinSketch width out of range".into());
        }
        let expected = 12usize
            .checked_add(width.checked_mul(16).ok_or("CountMinSketch size overflow")?)
            .ok_or("CountMinSketch size overflow")?;
        if bytes.len() != expected {
            return Err("CountMinSketch truncated or trailing bytes".into());
        }
        let mut rows = [vec![0; width], vec![0; width], vec![0; width], vec![0; width]];
        let mut off = 12;
        for row in rows.iter_mut() {
            for c in row.iter_mut() {
                *c = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
                off += 4;
            }
        }
        Ok(Self { width, rows })
    }
}

/// Appends `v` as LEB128.
fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

/// Reads one LEB128 value at `*pos`; None when it runs past the end or past 64 bits.
fn get_varint(b: &[u8], pos: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for shift in (0..64).step_by(7) {
        let byte = *b.get(*pos)?;
        *pos += 1;
        let part = (byte & 0x7f) as u64;
        if shift == 63 && part > 1 {
            return None;
        }
        v |= part << shift;
        if byte & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

/// One decoded entry: the word and where its postings start.
struct Entry<'a> {
    word: &'a [u8],
    n: u64,
    /// Offset of the first posting.
    at: usize,
}

/// Decodes the entry header at `*pos` (word and posting count) and skips its postings, leaving `*pos` at the next
/// entry. Only called on validated data, still bounds-checked.
fn entry_at<'a>(data: &'a [u8], pos: &mut usize) -> Option<Entry<'a>> {
    let wl = get_varint(data, pos)? as usize;
    let word = data.get(*pos..pos.checked_add(wl)?)?;
    *pos += wl;
    let n = get_varint(data, pos)?;
    let at = *pos;
    for _ in 0..n {
        get_varint(data, pos)?;
        get_varint(data, pos)?;
    }
    Some(Entry { word, n, at })
}

/// Postings of an entry: (leaf, count), leaves increasing.
fn postings_at(data: &[u8], mut at: usize, n: u64) -> Option<Vec<(u32, u32)>> {
    let mut out = Vec::with_capacity(n.min(4096) as usize);
    let mut leaf = 0u64;
    for i in 0..n {
        let d = get_varint(data, &mut at)?;
        leaf = if i == 0 { d } else { leaf.checked_add(d)? };
        let c = get_varint(data, &mut at)?;
        out.push((u32::try_from(leaf).ok()?, u32::try_from(c).ok()?));
    }
    Some(out)
}

/// Totals of a run of checked blocks.
struct BlockSums {
    words: u64,
    pairs: u64,
    leaf_total: Vec<u64>,
    /// NXDB-38h: for a signed table (edit word changes, counts are zigzag-coded), the signed sum per leaf.
    signed_total: Vec<i64>,
}

/// NXDB-38h: zigzag code of a signed change (0 never occurs in a table: changes are non-zero).
pub(crate) fn zigzag(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)) as u64
}

/// NXDB-38h: inverse of [`zigzag`].
pub(crate) fn unzigzag(v: u64) -> i64 {
    ((v >> 1) as i64) ^ -((v & 1) as i64)
}

/// Checks blocks `from..to` of a table: each block's entries lie inside the block, decode, have UTF-8 words in
/// strictly increasing order starting with the block's index word, hold 1..=64 entries (exactly 64 except the
/// last block), postings with leaves increasing and below `leaves` and counts in 1..=u32::MAX; the block's last
/// word sorts before the next block's first word. Returns word, pair and per-leaf totals.
///
/// `signed` (NXDB-38h): counts are zigzag-coded signed changes; their signed sums per leaf are returned in
/// `signed_total` (an overflow is refused) instead of `leaf_total`.
///
/// Security: every read is bounds-checked against the block's end (CWE-125); counts and loops are bounded by the
/// block size (CWE-400, CWE-835); totals saturate, signed totals are checked (CWE-190).
fn check_blocks(
    data: &[u8],
    blocks: &[(usize, Box<[u8]>)],
    from: usize,
    to: usize,
    leaves: usize,
    signed: bool,
) -> Result<BlockSums, &'static str> {
    let mut out = BlockSums {
        words: 0,
        pairs: 0,
        leaf_total: if signed { Vec::new() } else { vec![0; leaves] },
        signed_total: if signed { vec![0; leaves] } else { Vec::new() },
    };
    for b in from..to {
        let start = blocks[b].0;
        let end = blocks.get(b + 1).map_or(data.len(), |x| x.0);
        let next = blocks.get(b + 1).map(|x| &*x.1);
        // Entries must not run past the block: the block is checked on its own bytes only.
        check_block(&data[start..end], &blocks[b].1, next, leaves, signed, &mut out)?;
    }
    Ok(out)
}

/// Checks ONE block given as its own bytes `d` (NXDB-38i: a lazily read block is checked like this when it is
/// first used; `check_blocks` runs the same function over a resident table). `first` is the block's index word,
/// `next` the next block's index word (None for the last block). Adds the block's words, pairs and per-leaf sums
/// to `out`.
///
/// Security: see `check_blocks`.
fn check_block(
    d: &[u8],
    first: &[u8],
    next: Option<&[u8]>,
    leaves: usize,
    signed: bool,
    out: &mut BlockSums,
) -> Result<(), &'static str> {
    {
        let end = d.len();
        let mut pos = 0usize;
        let mut prev: Option<&[u8]> = None;
        let mut k = 0usize;
        while pos < end {
            let wl = get_varint(d, &mut pos).ok_or("word length")? as usize;
            if wl == 0 || wl > MAX_WORD_BYTES {
                return Err("word length");
            }
            let word = pos
                .checked_add(wl)
                .and_then(|e| d.get(pos..e))
                .ok_or("word truncated")?;
            pos += wl;
            if std::str::from_utf8(word).is_err() || prev.is_some_and(|q| q >= word) {
                return Err("words not UTF-8 or not sorted");
            }
            if k == 0 && first != word {
                return Err("block index does not match the entries");
            }
            let n = get_varint(d, &mut pos).ok_or("posting count")?;
            if n == 0 || n > MAX_POSTINGS_PER_WORD || n > leaves as u64 {
                return Err("posting count");
            }
            let mut leaf = 0u64;
            for i in 0..n {
                let (Some(dl), Some(c)) = (get_varint(d, &mut pos), get_varint(d, &mut pos)) else {
                    return Err("posting truncated");
                };
                if i > 0 && dl == 0 {
                    return Err("leaves not increasing");
                }
                leaf = match leaf.checked_add(dl) {
                    Some(l) if (l as usize) < leaves => l,
                    _ => return Err("leaf out of range"),
                };
                if c == 0 || c > u32::MAX as u64 {
                    return Err("count");
                }
                if signed {
                    let t = &mut out.signed_total[leaf as usize];
                    *t = t.checked_add(unzigzag(c)).ok_or("count")?;
                } else {
                    out.leaf_total[leaf as usize] = out.leaf_total[leaf as usize].saturating_add(c);
                }
                out.pairs += 1;
            }
            k += 1;
            if k > BLOCK_ENTRIES {
                return Err("block size");
            }
            prev = Some(word);
        }
        if k == 0 || (next.is_some() && k != BLOCK_ENTRIES) {
            return Err("block size");
        }
        if let (Some(last), Some(next)) = (prev, next) {
            if last >= next {
                return Err("words not UTF-8 or not sorted");
            }
        }
        out.words += k as u64;
    }
    Ok(())
}

/// NXDB-38i: the totals a v2 router stores beside its word table (`router/word-sums`), so a store can open without
/// reading the table: its word count (the vocabulary size), its (leaf, word) pairs and the sum of counts per leaf.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Sums {
    pub words: u64,
    pub pairs: u64,
    pub leaf_total: Vec<u64>,
}

/// NXDB-38i / 38j: where a lazily checked table's data is.
#[derive(Debug)]
pub(crate) enum LazySrc {
    /// `len` bytes from `base` in a partition segment, read on demand (chunks SHA-256 checked on first read).
    Segment { seg: Arc<LazySegment>, base: u64, len: u64 },
    /// In memory, already integrity checked as a whole by its source (a hash-chained journal record): only the
    /// block checks are deferred.
    Bytes(Vec<u8>),
}

impl LazySrc {
    /// The router's whole `router/words` segment.
    pub(crate) fn segment(seg: LazySegment) -> LazySrc {
        let len = seg.len();
        LazySrc::Segment {
            seg: Arc::new(seg),
            base: 0,
            len,
        }
    }

    /// Data length in bytes.
    fn len(&self) -> u64 {
        match self {
            LazySrc::Segment { len, .. } => *len,
            LazySrc::Bytes(b) => b.len() as u64,
        }
    }

    /// Bytes `start..end` of the data (checked chunks for a segment; borrowed for memory).
    fn read(&self, start: u64, end: u64) -> Result<Cow<'_, [u8]>, String> {
        match self {
            LazySrc::Segment { seg, base, len } => {
                if start > end || end > *len {
                    return Err("range past the end of the table".into());
                }
                let at = |x: u64| {
                    base.checked_add(x)
                        .ok_or_else(|| "range past the end of the table".to_string())
                };
                seg.read(at(start)?, at(end)?).map(Cow::Owned)
            }
            LazySrc::Bytes(b) => usize::try_from(start)
                .ok()
                .zip(usize::try_from(end).ok())
                .and_then(|(a, z)| b.get(a..z))
                .map(Cow::Borrowed)
                .ok_or_else(|| "range past the end of the table".into()),
        }
    }

    /// RAM held for the data so far.
    fn loaded_bytes(&self) -> usize {
        match self {
            LazySrc::Segment { seg, .. } => seg.loaded_bytes(),
            LazySrc::Bytes(b) => b.len(),
        }
    }
}

/// NXDB-38i: the data of a table read on demand: the segment (chunks read and SHA-256 checked on first use) and
/// one check result per block (decided on first use, then kept).
#[derive(Debug)]
struct LazyWords {
    src: LazySrc,
    /// NXDB-38j: counts are zigzag(change) (an edit word table), checked as in `load_signed`.
    signed: bool,
    leaves: usize,
    /// The totals as the router stores them (compared with the computed ones by `make_resident`).
    stored: Sums,
    checked: Vec<OnceLock<Result<(), &'static str>>>,
    /// The first failure (read, chunk hash or block check). Callers that route must check `WordTable::error` after
    /// their lookups and fail (a failed lookup reads as "word absent").
    error: OnceLock<String>,
}

/// A table's block index: (offset of the block's first entry, first word) per block of 64 entries.
type Blocks = Vec<(usize, Box<[u8]>)>;

/// Word-major counts: validated bytes plus the block index.
#[derive(Debug, Clone, Default)]
pub(crate) struct WordTable {
    /// Resident data (empty for a lazy table).
    data: Vec<u8>,
    /// NXDB-38i: set when the data is read on demand instead (a store opened from a router with stored totals).
    lazy: Option<Arc<LazyWords>>,
    /// (offset of the block's first entry, first word).
    blocks: Blocks,
    /// Words in the table.
    pub words: u64,
    /// (leaf, word) pairs in the table.
    pub pairs: u64,
    /// Sum of counts per leaf (computed while validating).
    pub leaf_total: Vec<u64>,
}

impl WordTable {
    /// Builds the table from (word, postings) items already sorted by word bytes, with postings sorted by leaf and
    /// counts >= 1. `leaves` is the topic count (for `leaf_total`).
    pub(crate) fn from_sorted<'a, I>(items: I, leaves: usize) -> Result<WordTable, String>
    where
        I: IntoIterator<Item = (&'a [u8], &'a [(u32, u32)])>,
    {
        let mut b = WordTableBuilder::new(leaves);
        for (w, post) in items {
            b.push(w, post)?;
        }
        Ok(b.finish())
    }

    /// Length of the data (`router/words`) in bytes, resident or not.
    fn data_len(&self) -> usize {
        match &self.lazy {
            Some(l) => usize::try_from(l.src.len()).unwrap_or(usize::MAX),
            None => self.data.len(),
        }
    }

    /// The `router/word-index` segment bytes.
    pub(crate) fn index_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(16 + self.blocks.len() * 16);
        v.extend_from_slice(WORDS_MAGIC);
        v.extend_from_slice(&(self.blocks.len() as u32).to_le_bytes());
        v.extend_from_slice(&(self.data_len() as u64).to_le_bytes());
        for (off, w) in &self.blocks {
            v.extend_from_slice(&(*off as u64).to_le_bytes());
            // SECURITY (CWE-190): the longest word (65,536 bytes) does not fit the 16-bit field and is stored as 0, which no
            // word has; the reader knows it (`parse_index`).
            debug_assert!((1..=MAX_WORD_BYTES).contains(&w.len()), "`push` checks every word");
            v.extend_from_slice(&((w.len() % MAX_WORD_BYTES) as u16).to_le_bytes());
            v.extend_from_slice(w);
        }
        v
    }

    /// The `router/words` segment bytes of a RESIDENT table (writers only ever hold resident tables; a lazy table
    /// has none and must be made resident first: `make_resident`).
    pub(crate) fn data_bytes(&self) -> &[u8] {
        debug_assert!(self.lazy.is_none(), "data_bytes on a lazy word table");
        &self.data
    }

    /// NXDB-38i: whether the data is read on demand.
    pub(crate) fn is_lazy(&self) -> bool {
        self.lazy.is_some()
    }

    /// NXDB-38i: the table's totals (what a router stores in `router/word-sums`).
    pub(crate) fn sums(&self) -> Sums {
        Sums {
            words: self.words,
            pairs: self.pairs,
            leaf_total: self.leaf_total.clone(),
        }
    }

    /// NXDB-38i: the first read, hash or block check failure of a lazy table (None: none so far, or resident).
    pub(crate) fn error(&self) -> Option<String> {
        self.lazy.as_ref().and_then(|l| l.error.get().cloned())
    }

    /// Loads and validates a table from its two segments; `leaves` is the topic count.
    ///
    /// Security: everything a lookup relies on is checked here, once (see the file header).
    pub(crate) fn load(index: &[u8], data: Vec<u8>, leaves: usize) -> Result<WordTable, String> {
        Self::load_with(index, data, leaves, false).map(|(t, _)| t)
    }

    /// NXDB-38h: loads a SIGNED table (edit word changes: each count is `zigzag(change)`): the same checks as
    /// [`WordTable::load`], and the signed sum of the changes per leaf (an overflowing sum is refused, CWE-190).
    /// `leaf_total` of the returned table is left empty.
    pub(crate) fn load_signed(index: &[u8], data: Vec<u8>, leaves: usize) -> Result<(WordTable, Vec<i64>), String> {
        Self::load_with(index, data, leaves, true)
    }

    fn load_with(index: &[u8], data: Vec<u8>, leaves: usize, signed: bool) -> Result<(WordTable, Vec<i64>), String> {
        let bad = |w: &str| Err(format!("router word table is not valid: {w}"));
        let blocks = parse_index(index, data.len() as u64)?;
        // Every block is checked on its own (entries, order, UTF-8, postings, size, the boundary with the next
        // block), so the blocks are split over a few threads (NXDB-36: open time). Same checks on one thread for
        // small tables.
        let nb = blocks.len();
        let threads = std::thread::available_parallelism()
            .map_or(1, |t| t.get())
            .clamp(1, MAX_CHECK_THREADS)
            .min(nb / 64)
            .max(1);
        let per = nb.div_ceil(threads.max(1)).max(1);
        let ranges: Vec<(usize, usize)> = (0..threads).map(|t| (t * per, ((t + 1) * per).min(nb))).collect();
        let results: Vec<Result<BlockSums, &'static str>> = if threads == 1 {
            vec![check_blocks(&data, &blocks, 0, nb, leaves, signed)]
        } else {
            std::thread::scope(|s| {
                let hs: Vec<_> = ranges
                    .iter()
                    .map(|&(a, b)| {
                        let (d, bl) = (&data, &blocks);
                        s.spawn(move || check_blocks(d, bl, a, b, leaves, signed))
                    })
                    .collect();
                hs.into_iter()
                    .map(|h| h.join().unwrap_or(Err("check thread failed")))
                    .collect()
            })
        };
        let mut t = WordTable {
            data,
            lazy: None,
            blocks,
            words: 0,
            pairs: 0,
            leaf_total: if signed { Vec::new() } else { vec![0; leaves] },
        };
        let mut signed_total = if signed { vec![0i64; leaves] } else { Vec::new() };
        for r in results {
            let sums = match r {
                Ok(x) => x,
                Err(w) => return bad(w),
            };
            t.words += sums.words;
            t.pairs += sums.pairs;
            for (a, b) in t.leaf_total.iter_mut().zip(&sums.leaf_total) {
                *a = a.saturating_add(*b);
            }
            for (a, b) in signed_total.iter_mut().zip(&sums.signed_total) {
                *a = match a.checked_add(*b) {
                    Some(v) => v,
                    None => return bad("count"),
                };
            }
        }
        if t.words > MAX_WORDS {
            return bad("too many words");
        }
        Ok((t, signed_total))
    }

    /// NXDB-38i: loads a table whose data is read ON DEMAND from `seg` (the router's `router/words` segment), with
    /// the totals the router stores (`sums`), so an open reads neither the data nor every block.
    ///
    /// Security: the index is parsed with the same checks as `load` (header, sizes, offsets) and its block words
    /// must be strictly increasing (the binary search relies on it); the stored totals must fit the index (every
    /// block but the last holds exactly 64 words) and the topic count. Every chunk is SHA-256 checked when first read
    /// and every block passes the `load` checks when first used (`block`), so a lookup never uses unchecked bytes
    /// (CWE-20, CWE-125, CWE-345, CWE-400). Totals that are well formed but disagree with the table (only a hostile
    /// writer can make that, as it can make any count) are caught by `make_resident` (compaction).
    ///
    /// NXDB-38j: `signed` loads an edit word table (counts are zigzag(change), checked like `load_signed`); its
    /// per-topic totals are signed and kept by the caller, so `sums.leaf_total` must then be empty.
    pub(crate) fn load_lazy(
        index: &[u8],
        src: LazySrc,
        leaves: usize,
        sums: Sums,
        signed: bool,
    ) -> Result<WordTable, String> {
        let bad = |w: &str| Err(format!("router word table is not valid: {w}"));
        let blocks = parse_index(index, src.len())?;
        if !blocks.windows(2).all(|w| w[0].1 < w[1].1) {
            return bad("index words not sorted");
        }
        let nb = blocks.len() as u64;
        let words_fit = match nb {
            0 => sums.words == 0,
            _ => sums.words > (nb - 1) * BLOCK_ENTRIES as u64 && sums.words <= nb * BLOCK_ENTRIES as u64,
        };
        if !words_fit
            || sums.words > MAX_WORDS
            || sums.leaf_total.len() != if signed { 0 } else { leaves }
            || sums.pairs < sums.words
            || sums.pairs > sums.words.saturating_mul(leaves as u64)
        {
            return bad("stored totals do not fit the table");
        }
        let checked = (0..blocks.len()).map(|_| OnceLock::new()).collect();
        Ok(WordTable {
            data: Vec::new(),
            lazy: Some(Arc::new(LazyWords {
                src,
                signed,
                leaves,
                stored: sums.clone(),
                checked,
                error: OnceLock::new(),
            })),
            blocks,
            words: sums.words,
            pairs: sums.pairs,
            leaf_total: sums.leaf_total,
        })
    }

    /// NXDB-38i: reads all of a lazy table's data (every chunk checked), runs the full `load` validation and checks
    /// the stored totals against the computed ones, then keeps the data resident. Used before anything walks the
    /// whole table (compaction). A resident table is left as it is.
    ///
    /// Errors: a failed read, chunk hash or block check, or stored totals that differ from the table's ("the
    /// store is inconsistent": fail closed, NIST SI-7).
    pub(crate) fn make_resident(&mut self) -> Result<(), String> {
        let Some(lz) = self.lazy.clone() else {
            return Ok(());
        };
        if let Some(e) = lz.error.get() {
            return Err(e.clone());
        }
        let data = lz.src.read(0, lz.src.len())?.into_owned();
        let (full, _) = WordTable::load_with(&self.index_bytes(), data, lz.leaves, lz.signed)?;
        if (full.words, full.pairs) != (lz.stored.words, lz.stored.pairs)
            || (!lz.signed && full.leaf_total != lz.stored.leaf_total)
        {
            return Err("router word totals do not match its word table; the store is inconsistent".into());
        }
        *self = full;
        Ok(())
    }

    /// Bytes of block `bi`, checked: borrowed from a resident table; for a lazy table read (chunks hashed on first
    /// read) and checked on first use. A failure is recorded (`error`) and returns None.
    fn block(&self, bi: usize) -> Option<Cow<'_, [u8]>> {
        let start = self.blocks.get(bi)?.0;
        let Some(lz) = &self.lazy else {
            let end = self.blocks.get(bi + 1).map_or(self.data.len(), |b| b.0);
            return self.data.get(start..end).map(Cow::Borrowed);
        };
        let end = self.blocks.get(bi + 1).map_or(self.data_len(), |b| b.0);
        let got = lz.src.read(start as u64, end as u64).and_then(|d| {
            lz.checked[bi]
                .get_or_init(|| {
                    let mut sums = BlockSums {
                        words: 0,
                        pairs: 0,
                        leaf_total: if lz.signed { Vec::new() } else { vec![0; lz.leaves] },
                        signed_total: if lz.signed { vec![0; lz.leaves] } else { Vec::new() },
                    };
                    let next = self.blocks.get(bi + 1).map(|b| &*b.1);
                    check_block(&d, &self.blocks[bi].1, next, lz.leaves, lz.signed, &mut sums)
                })
                .map_err(|w| format!("router word table is not valid: {w}"))?;
            Ok(d)
        });
        match got {
            Ok(d) => Some(d),
            Err(e) => {
                // SECURITY: fail closed: the failure is kept so the query that needed this block is refused by its
                // caller (`Index::word_table_error`), and every later use of the block fails too (NIST SI-7).
                let _ = lz.error.set(e);
                None
            }
        }
    }

    /// Postings (leaf, count) of `word`, or None when it is not in the table (or, for a lazy table, when its block
    /// could not be read or checked: see `error`).
    pub(crate) fn get(&self, word: &str) -> Option<Vec<(u32, u32)>> {
        let w = word.as_bytes();
        // Last block whose first word is <= w.
        let bi = self.blocks.partition_point(|(_, first)| **first <= *w);
        if bi == 0 {
            return None;
        }
        let d = self.block(bi - 1)?;
        let mut pos = 0usize;
        while pos < d.len() {
            let e = entry_at(&d, &mut pos)?;
            match e.word.cmp(w) {
                Ordering::Less => continue,
                Ordering::Equal => return postings_at(&d, e.at, e.n),
                Ordering::Greater => return None,
            }
        }
        None
    }

    /// Calls `f` on every (word, postings) in word order (a lazy table stops at the first block it cannot read or
    /// check, recording the failure: `error`).
    pub(crate) fn for_each(&self, mut f: impl FnMut(&str, Vec<(u32, u32)>)) {
        for bi in 0..self.blocks.len() {
            let Some(d) = self.block(bi) else {
                return;
            };
            let mut pos = 0usize;
            while pos < d.len() {
                let Some(e) = entry_at(&d, &mut pos) else {
                    return; // checked block: not reached
                };
                if let (Ok(w), Some(p)) = (std::str::from_utf8(e.word), postings_at(&d, e.at, e.n)) {
                    f(w, p);
                }
            }
        }
    }

    /// RAM held by the table, bytes (a lazy table counts the chunks read so far).
    pub(crate) fn bytes(&self) -> usize {
        let data = match &self.lazy {
            Some(l) => l.src.loaded_bytes(),
            None => self.data.len(),
        };
        data + self.blocks.iter().map(|(_, w)| w.len() + 24).sum::<usize>()
    }
}

/// Parses a `router/word-index` blob for a data segment of `data_len` bytes: header, block count against the
/// word cap, then each block's offset and first word; offsets start at 0, strictly increase and lie inside the
/// data (an empty table has no blocks).
///
/// Security: every read is bounds-checked; the block count is capped before allocation (CWE-125, CWE-400).
fn parse_index(index: &[u8], data_len: u64) -> Result<Blocks, String> {
    let bad = |w: &str| Err(format!("router word table is not valid: {w}"));
    if index.len() < 20 || &index[..8] != WORDS_MAGIC {
        return bad("index header");
    }
    let nb = u32::from_le_bytes(index[8..12].try_into().expect("4 bytes")) as usize;
    let dl = u64::from_le_bytes(index[12..20].try_into().expect("8 bytes"));
    if dl != data_len || nb as u64 > MAX_WORDS / BLOCK_ENTRIES as u64 + 1 {
        return bad("index sizes");
    }
    let mut blocks = Vec::with_capacity(nb);
    let mut p = 20usize;
    for _ in 0..nb {
        let Some(h) = index.get(p..p + 10) else {
            return bad("index truncated");
        };
        let off = u64::from_le_bytes(h[..8].try_into().expect("8 bytes"));
        // A word is never empty, so 0 is the length that does not fit the field. Stores that were unreadable because of such
        // a word can be read again.
        let wl = match u16::from_le_bytes(h[8..10].try_into().expect("2 bytes")) {
            0 => MAX_WORD_BYTES,
            n => n as usize,
        };
        p += 10;
        let Some(w) = index.get(p..p + wl) else {
            return bad("index truncated");
        };
        p += wl;
        let off = usize::try_from(off).map_err(|_| "router word table is not valid: offset".to_string())?;
        blocks.push((off, Box::<[u8]>::from(w)));
    }
    if p != index.len() {
        return bad("index trailing bytes");
    }
    // Block starts: the first at 0, strictly increasing, inside the data (an empty table has no blocks).
    let offsets_ok = match blocks.first() {
        None => data_len == 0,
        Some(b0) => {
            b0.0 == 0
                && blocks.windows(2).all(|w| w[0].0 < w[1].0)
                && blocks.last().is_some_and(|b| (b.0 as u64) < data_len)
        }
    };
    if !offsets_ok {
        return bad("block offsets");
    }
    Ok(blocks)
}

/// Builds a table entry by entry (words strictly increasing by bytes, postings sorted by leaf, counts >= 1).
/// NXDB-38h: used for every edit's journal record, so it keeps no per-word allocation (the previous word is
/// compared in place in the encoded bytes).
pub(crate) struct WordTableBuilder {
    t: WordTable,
    leaves: usize,
    /// Byte range of the previous word in `t.data`.
    last: Option<(usize, usize)>,
}

impl WordTableBuilder {
    pub(crate) fn new(leaves: usize) -> WordTableBuilder {
        WordTableBuilder {
            t: WordTable {
                leaf_total: vec![0; leaves],
                ..Default::default()
            },
            leaves,
            last: None,
        }
    }

    /// Appends one word; an empty posting list is skipped. Errors: unsorted or bad input (nothing appended).
    pub(crate) fn push(&mut self, w: &[u8], post: &[(u32, u32)]) -> Result<(), String> {
        if post.is_empty() {
            return Ok(());
        }
        let t = &mut self.t;
        if w.len() > MAX_WORD_BYTES {
            return Err("a word of the text is longer than 64 KiB".into());
        }
        if self.last.is_some_and(|(a, n)| t.data[a..a + n] >= *w) || w.is_empty() {
            return Err("word table input is not sorted or has a bad word".into());
        }
        let mut prev: Option<u32> = None;
        for &(leaf, c) in post {
            if prev.is_some_and(|p| leaf <= p) || c == 0 || leaf as usize >= self.leaves {
                return Err("word table postings are not valid".into());
            }
            prev = Some(leaf);
        }
        if (t.words as usize).is_multiple_of(BLOCK_ENTRIES) {
            t.blocks.push((t.data.len(), w.into()));
        }
        put_varint(&mut t.data, w.len() as u64);
        self.last = Some((t.data.len(), w.len()));
        t.data.extend_from_slice(w);
        put_varint(&mut t.data, post.len() as u64);
        let mut prev: Option<u32> = None;
        for &(leaf, c) in post {
            put_varint(&mut t.data, (leaf - prev.unwrap_or(0)) as u64);
            put_varint(&mut t.data, c as u64);
            t.leaf_total[leaf as usize] += c as u64;
            t.pairs += 1;
            prev = Some(leaf);
        }
        t.words += 1;
        Ok(())
    }

    pub(crate) fn finish(self) -> WordTable {
        self.t
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// (word, postings) as the writer takes it.
    type Owned<'a> = (&'a [u8], Vec<(u32, u32)>);
    type Item<'a> = (&'a [u8], &'a [(u32, u32)]);

    fn table() -> WordTable {
        let items: Vec<Owned> = (0..200u32)
            .map(|i| {
                let w: &'static [u8] = Box::leak(format!("w{i:04}").into_bytes().into_boxed_slice());
                (w, vec![(i % 3, i + 1), (3 + i % 2, 2)])
            })
            .collect();
        WordTable::from_sorted(items.iter().map(|(w, p)| (*w, &p[..])), 5).unwrap()
    }

    #[test]
    fn varints_round_trip_and_refuse_overflow() {
        for v in [0u64, 1, 127, 128, 300, u32::MAX as u64, u64::MAX] {
            let mut b = Vec::new();
            put_varint(&mut b, v);
            let mut p = 0;
            assert_eq!(get_varint(&b, &mut p), Some(v));
            assert_eq!(p, b.len());
        }
        let mut p = 0;
        assert_eq!(get_varint(&[0xff; 11], &mut p), None);
        let mut p = 0;
        assert_eq!(get_varint(&[0x80], &mut p), None);
    }

    #[test]
    fn lookup_load_and_totals() {
        let t = table();
        assert_eq!((t.words, t.pairs, t.blocks.len()), (200, 400, 4));
        let t2 = WordTable::load(&t.index_bytes(), t.data_bytes().to_vec(), 5).unwrap();
        for i in [0u32, 63, 64, 65, 127, 128, 199] {
            assert_eq!(t2.get(&format!("w{i:04}")), Some(vec![(i % 3, i + 1), (3 + i % 2, 2)]));
        }
        assert_eq!(t2.get("a"), None);
        assert_eq!(t2.get("w0063x"), None);
        assert_eq!(t2.get("z"), None);
        assert_eq!(t2.leaf_total, t.leaf_total);
        let mut n = 0;
        t2.for_each(|_, _| n += 1);
        assert_eq!(n, 200);
    }

    /// The longest word fits the 16-bit length of the block index only as 0 (CWE-190). Before 2026-12-26 such a table was
    /// written like this too, and no reader took it.
    #[test]
    fn the_longest_word_can_open_a_block() {
        let long = "a".repeat(MAX_WORD_BYTES);
        let mut b = WordTableBuilder::new(1);
        b.push(long.as_bytes(), &[(0, 7)]).unwrap();
        b.push(b"b", &[(0, 1)]).unwrap();
        let t = b.finish();
        let index = t.index_bytes();
        let back = WordTable::load(&index, t.data_bytes().to_vec(), 1).unwrap();
        assert_eq!(back.get(&long), Some(vec![(0, 7)]));
        assert_eq!(back.get("b"), Some(vec![(0, 1)]));
        // An index that says 0 for a shorter first word does not match its entries.
        let mut b = WordTableBuilder::new(1);
        b.push(b"ab", &[(0, 1)]).unwrap();
        let t = b.finish();
        let mut index = t.index_bytes();
        let at = index.len() - 4;
        index[at] = 0;
        assert!(WordTable::load(&index, t.data_bytes().to_vec(), 1).is_err());
        let mut b = WordTableBuilder::new(1);
        let e = b.push("a".repeat(MAX_WORD_BYTES + 1).as_bytes(), &[(0, 1)]);
        assert!(e.unwrap_err().contains("longer than 64 KiB"));
    }

    #[test]
    fn hostile_tables_are_refused() {
        let t = table();
        let (ix, data) = (t.index_bytes(), t.data_bytes().to_vec());
        // Leaf out of range for fewer topics.
        assert!(WordTable::load(&ix, data.clone(), 4).is_err());
        // Any single-byte change in the data is refused or still decodes to a valid table, never panics.
        for i in (0..data.len()).step_by(7) {
            let mut d = data.clone();
            d[i] ^= 0x55;
            let _ = WordTable::load(&ix, d, 5);
        }
        // A big table (several check threads) loads, and a changed byte anywhere is refused or decodes to a
        // valid table, never panics.
        let big: Vec<(String, Vec<(u32, u32)>)> = (0..20_000u32)
            .map(|i| (format!("w{i:06}"), vec![(i % 7, 1 + i % 5), (7 + i % 3, 2)]))
            .collect();
        let bt = WordTable::from_sorted(big.iter().map(|(w, p)| (w.as_bytes(), &p[..])), 10).unwrap();
        let bl = WordTable::load(&bt.index_bytes(), bt.data_bytes().to_vec(), 10).unwrap();
        assert_eq!((bl.words, bl.pairs, &bl.leaf_total), (20_000, 40_000, &bt.leaf_total));
        assert_eq!(bl.get("w012345"), Some(vec![(4, 1), (7, 2)]));
        for i in (0..bt.data_bytes().len()).step_by(4099) {
            let mut d = bt.data_bytes().to_vec();
            d[i] ^= 0x20;
            let _ = WordTable::load(&bt.index_bytes(), d, 10);
        }
        // Block offsets that are not increasing are refused.
        let mut bad_ix = bt.index_bytes();
        bad_ix[20..28].copy_from_slice(&5u64.to_le_bytes());
        assert!(WordTable::load(&bad_ix, bt.data_bytes().to_vec(), 10).is_err());
        // Truncated data, wrong length, wrong magic.
        assert!(WordTable::load(&ix, data[..data.len() - 1].to_vec(), 5).is_err());
        let mut bad = ix.clone();
        bad[0] = b'X';
        assert!(WordTable::load(&bad, data.clone(), 5).is_err());
        // Unsorted input to the writer.
        let items: [Item; 2] = [(b"b", &[(0, 1)]), (b"a", &[(0, 1)])];
        assert!(WordTable::from_sorted(items, 1).is_err());
        // Leaf out of range or a zero count in the writer.
        assert!(WordTable::from_sorted([(&b"a"[..], &[(1u32, 1u32)][..])], 1).is_err());
        assert!(WordTable::from_sorted([(&b"a"[..], &[(0u32, 0u32)][..])], 1).is_err());
    }

    /// An owned (word, postings) item.
    type OwnedItem = (Vec<u8>, Vec<(u32, u32)>);

    /// NXDB-38i: a table of `n` words over `leaves` topics, large enough to span several 64 KiB chunks.
    fn big(n: u32, leaves: u32) -> WordTable {
        let items: Vec<OwnedItem> = (0..n)
            .map(|i| {
                let post: Vec<(u32, u32)> = (0..1 + i % 3).map(|k| ((i + k * 7) % leaves, 1 + i % 50)).collect();
                let mut post = post;
                post.sort_unstable();
                post.dedup_by_key(|p| p.0);
                (format!("word{i:06}-padding").into_bytes(), post)
            })
            .collect();
        WordTable::from_sorted(items.iter().map(|(w, p)| (&w[..], &p[..])), leaves as usize).unwrap()
    }

    /// Writes `t` as a partition with the router's two word segments (64 KiB chunks) and returns its path.
    fn write_file(t: &WordTable, tag: &str) -> std::path::PathBuf {
        use crate::partition::{PartitionWriter, SegmentKind};
        let d = std::env::temp_dir().join(format!("nxdb-words-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("t.nxdbp");
        let mut w = PartitionWriter::create(&p, 64 << 10, 64 << 10).unwrap();
        let (ix, data) = (t.index_bytes(), t.data_bytes().to_vec());
        for (name, b) in [("router/word-index", &ix[..]), ("router/words", &data[..])] {
            w.add_segment(name, SegmentKind::Meta, Default::default(), &mut &b[..], b.len() as u64)
                .unwrap();
        }
        w.finish().unwrap();
        p
    }

    fn open_lazy(p: &std::path::Path, leaves: usize, sums: Sums) -> Result<WordTable, String> {
        let mut r = crate::partition::PartitionReader::open(p).unwrap();
        let ix = r.read_range(
            "router/word-index",
            0,
            r.segment("router/word-index").unwrap().length,
            1 << 30,
        );
        let seg = r.lazy_segment("router/words").unwrap();
        WordTable::load_lazy(&ix.unwrap(), LazySrc::segment(seg), leaves, sums, false)
    }

    #[test]
    fn lazy_tables_answer_like_resident_ones_and_fail_closed() {
        let t = big(20_000, 7);
        assert!(t.data_bytes().len() > 4 * (64 << 10), "the test needs several chunks");
        let p = write_file(&t, "lazy");
        let lz = open_lazy(&p, 7, t.sums()).unwrap();
        assert!(lz.is_lazy());
        assert!(
            lz.bytes() < t.bytes() / 4,
            "nothing read yet: {} of {}",
            lz.bytes(),
            t.bytes()
        );
        // One lookup reads at most the two chunks its block spans.
        assert_eq!(lz.get("word010000-padding"), t.get("word010000-padding"));
        let index_ram = t.bytes() - t.data_bytes().len();
        assert!(lz.bytes() <= index_ram + 2 * (64 << 10), "{}", lz.bytes());
        // Same postings for present and absent words.
        for i in (0..20_000).step_by(997) {
            let w = format!("word{i:06}-padding");
            assert_eq!(lz.get(&w), t.get(&w), "{w}");
        }
        for w in ["", "a", "word", "word000000", "word019999-paddingz", "zzz"] {
            assert_eq!(lz.get(w), t.get(w), "{w}");
        }
        let mut all = Vec::new();
        lz.for_each(|w, p| all.push((w.to_string(), p)));
        let mut want = Vec::new();
        t.for_each(|w, p| want.push((w.to_string(), p)));
        assert_eq!(all, want);
        assert_eq!(lz.error(), None);
        let mut res = open_lazy(&p, 7, t.sums()).unwrap();
        res.make_resident().unwrap();
        assert!(!res.is_lazy());
        assert_eq!((res.data_bytes(), res.sums()), (t.data_bytes(), t.sums()));

        // Totals that do not fit the index or the topics are refused at load; well-formed totals that disagree with
        // the table are refused by make_resident (compaction).
        let mut s = t.sums();
        s.words += 64;
        assert!(open_lazy(&p, 7, s).is_err());
        let mut s = t.sums();
        s.leaf_total.pop();
        assert!(open_lazy(&p, 7, s).is_err());
        let mut s = t.sums();
        s.pairs = s.words - 1;
        assert!(open_lazy(&p, 7, s).is_err());
        let mut s = t.sums();
        s.leaf_total[0] += 1;
        let mut off = open_lazy(&p, 7, s).unwrap();
        assert!(off.make_resident().unwrap_err().contains("do not match"));

        // A changed byte in one chunk: lookups in that chunk fail and the failure is kept; others still answer.
        let seg = crate::partition::PartitionReader::open(&p)
            .unwrap()
            .segment("router/words")
            .unwrap()
            .clone();
        let mut bytes = std::fs::read(&p).unwrap();
        let at = (seg.offset + 2 * (64 << 10) + 10) as usize;
        bytes[at] ^= 0x01;
        std::fs::write(&p, &bytes).unwrap();
        let dmg = open_lazy(&p, 7, t.sums()).unwrap();
        assert_eq!(dmg.get("word000000-padding"), t.get("word000000-padding"));
        assert_eq!(dmg.error(), None);
        let hit = (0..20_000)
            .map(|i| format!("word{i:06}-padding"))
            .find(|w| dmg.get(w).is_none())
            .expect("a word in the damaged chunk");
        assert!(t.get(&hit).is_some());
        assert!(
            dmg.error().unwrap().contains("does not match its hash"),
            "{:?}",
            dmg.error()
        );
        let mut dmg2 = open_lazy(&p, 7, t.sums()).unwrap();
        assert!(dmg2.make_resident().is_err());

        // A hostile table with valid hashes: a block names a topic past the router's (it was written for 9 topics,
        // the router has 7). Load succeeds (index and totals fit); the block is refused when first used.
        let h = big(3_000, 9);
        let hp = write_file(&h, "hostile");
        let mut s = h.sums();
        s.leaf_total.truncate(7);
        let hl = open_lazy(&hp, 7, s).unwrap();
        let bad = (0..3_000)
            .map(|i| format!("word{i:06}-padding"))
            .find(|w| hl.get(w).is_none())
            .expect("a block with an out-of-range topic");
        assert!(h.get(&bad).is_some());
        assert!(hl.error().unwrap().contains("leaf out of range"), "{:?}", hl.error());
        let _ = std::fs::remove_dir_all(p.parent().unwrap());
        let _ = std::fs::remove_dir_all(hp.parent().unwrap());
    }

    #[test]
    fn count_min_sketch_never_underestimates_and_round_trips() {
        let mut cms = CountMinSketch::new(256);
        cms.observe(b"alpha", 7);
        cms.observe(b"beta", 3);
        cms.observe(b"alpha", 5);
        assert!(cms.estimate(b"alpha") >= 12);
        assert!(cms.estimate(b"beta") >= 3);
        assert!(cms.estimate(b"unseen-key-xyz") <= 15);
        let raw = cms.to_bytes();
        let dec = CountMinSketch::from_bytes(&raw).unwrap();
        assert_eq!(dec, cms);
        assert!(CountMinSketch::from_bytes(b"bad").is_err());
        assert!(CountMinSketch::from_bytes(&raw[..raw.len() - 1]).is_err());
    }
}

// =============================================================================
// File: crates/nxdb/src/words.rs
// Purpose: Word-major topic counts for the router (plan row NXDB-36, "open in milliseconds"). The v1 router file kept
//          counts per topic (`router/topics`, leaf-major) and every open parsed all of them into hash maps: 0.4 s of
//          the 0.52 s it took to open the 240,942-document bench store, while catdb opens lazily (NXDB-34). The v2
//          router keeps the same counts per WORD, sorted, in blocks with a small block index, so a store opens by
//          reading and checking bytes, and a query looks up only its own words:
//            router/word-index  magic NXDBWRD2, u32 block count, u64 data length, then per block: u64 offset of its
//                               first entry, u16 length + bytes of its first word (blocks of 64 entries);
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
// Dependencies: std only.
// =============================================================================

use std::cmp::Ordering;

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
        // Entries must not run past the block: decode within this slice only.
        let d = &data[..end];
        let mut pos = start;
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
            if k == 0 && *blocks[b].1 != *word {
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
        if k == 0 || (b + 1 < blocks.len() && k != BLOCK_ENTRIES) {
            return Err("block size");
        }
        if let (Some(last), Some(next)) = (prev, blocks.get(b + 1)) {
            if last >= &*next.1 {
                return Err("words not UTF-8 or not sorted");
            }
        }
        out.words += k as u64;
    }
    Ok(out)
}

/// Word-major counts: validated bytes plus the block index.
#[derive(Debug, Clone, Default)]
pub(crate) struct WordTable {
    data: Vec<u8>,
    /// (offset of the block's first entry, first word).
    blocks: Vec<(usize, Box<[u8]>)>,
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

    /// The `router/word-index` segment bytes.
    pub(crate) fn index_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(16 + self.blocks.len() * 16);
        v.extend_from_slice(WORDS_MAGIC);
        v.extend_from_slice(&(self.blocks.len() as u32).to_le_bytes());
        v.extend_from_slice(&(self.data.len() as u64).to_le_bytes());
        for (off, w) in &self.blocks {
            v.extend_from_slice(&(*off as u64).to_le_bytes());
            v.extend_from_slice(&(w.len() as u16).to_le_bytes());
            v.extend_from_slice(w);
        }
        v
    }

    /// The `router/words` segment bytes.
    pub(crate) fn data_bytes(&self) -> &[u8] {
        &self.data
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
        if index.len() < 20 || &index[..8] != WORDS_MAGIC {
            return bad("index header");
        }
        let nb = u32::from_le_bytes(index[8..12].try_into().expect("4 bytes")) as usize;
        let dl = u64::from_le_bytes(index[12..20].try_into().expect("8 bytes"));
        if dl != data.len() as u64 || nb as u64 > MAX_WORDS / BLOCK_ENTRIES as u64 + 1 {
            return bad("index sizes");
        }
        let mut blocks = Vec::with_capacity(nb);
        let mut p = 20usize;
        for _ in 0..nb {
            let Some(h) = index.get(p..p + 10) else {
                return bad("index truncated");
            };
            let off = u64::from_le_bytes(h[..8].try_into().expect("8 bytes"));
            let wl = u16::from_le_bytes(h[8..10].try_into().expect("2 bytes")) as usize;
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
            None => data.is_empty(),
            Some(b0) => {
                b0.0 == 0
                    && blocks.windows(2).all(|w| w[0].0 < w[1].0)
                    && blocks.last().is_some_and(|b| b.0 < data.len())
            }
        };
        if !offsets_ok {
            return bad("block offsets");
        }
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

    /// Postings (leaf, count) of `word`, or None when it is not in the table.
    pub(crate) fn get(&self, word: &str) -> Option<Vec<(u32, u32)>> {
        let w = word.as_bytes();
        // Last block whose first word is <= w.
        let bi = self.blocks.partition_point(|(_, first)| **first <= *w);
        if bi == 0 {
            return None;
        }
        let mut pos = self.blocks[bi - 1].0;
        let end = self.blocks.get(bi).map_or(self.data.len(), |b| b.0);
        while pos < end {
            let e = entry_at(&self.data, &mut pos)?;
            match e.word.cmp(w) {
                Ordering::Less => continue,
                Ordering::Equal => return postings_at(&self.data, e.at, e.n),
                Ordering::Greater => return None,
            }
        }
        None
    }

    /// Calls `f` on every (word, postings) in word order.
    pub(crate) fn for_each(&self, mut f: impl FnMut(&str, Vec<(u32, u32)>)) {
        let mut pos = 0usize;
        while pos < self.data.len() {
            let Some(e) = entry_at(&self.data, &mut pos) else {
                return; // validated at load: not reached
            };
            if let (Ok(w), Some(p)) = (std::str::from_utf8(e.word), postings_at(&self.data, e.at, e.n)) {
                f(w, p);
            }
        }
    }

    /// RAM held by the table, bytes.
    pub(crate) fn bytes(&self) -> usize {
        self.data.len() + self.blocks.iter().map(|(_, w)| w.len() + 24).sum::<usize>()
    }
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
        if self.last.is_some_and(|(a, n)| t.data[a..a + n] >= *w) || w.is_empty() || w.len() > MAX_WORD_BYTES {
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
}

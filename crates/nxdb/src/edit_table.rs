// =============================================================================
// File: crates/nxdb/src/edit_table.rs
// Purpose: NXDB-38h word-major edit word table ("EWT"): the word count changes of an edit (one journal record) or of
//          all edits up to a checkpoint (`edits.nxdbp` v3), sorted by WORD so a query looks up only its own words.
//          Before 38h the changes were stored topic-major and a full store open replayed every one of them into the
//          router's word table: 63 ms of a 128 ms one-shot compose after 2,000 remembered pages (catdb: 46 ms).
//          Now an open keeps the tables as they are and `router::Index::postings` adds a word's changes when the
//          word is asked for (docs/research/nxdb38h-lazy-edit-words.md).
//
//          Layout (little-endian), NXDB-38j `NXDBEWT2` (written now):
//            magic "NXDBEWT2" | u32 topic count T | T x (u16 length, UTF-8 topic name), names sorted and unique |
//            u64 words | u64 (topic, word) pairs | T x i64 signed sum of the changes per topic |
//            u32 index length | `router/word-index` bytes (words.rs format) | `router/words` bytes (words.rs format)
//          `NXDBEWT1` (NXDB-38h / 38i, still read) is the same without the words, pairs and totals fields.
//          The word entries are words.rs entries whose "leaf" is an index into this table's own topic list and whose
//          count is zigzag(change), so a change of -3 is stored as 5 and 0 never occurs.
//          NXDB-38j: with the totals stored, a full store open reads a v2 table LAZILY (`decode_lazy`,
//          `decode_lazy_segment`): header and block index only; each block is checked when a lookup first needs it
//          (4.2 of the 13.7 ms open of a store with 2,000 learned pages went to decoding 53 tables whole).
// Inputs:  blobs from a chunk-verified checkpoint segment or a hash-chained journal record (still untrusted: a
//          well-formed file can be hostile).
// Outputs: per-word changes (topic index, signed change), per-topic signed totals, iteration for folds.
// Security: `decode` validates everything before use: magic, topic count against the bytes left and MAX_LEAVES,
//           topic names against the topic allow-list (`router::valid_topic`) in strictly increasing order, the index
//           length, and the whole word table through `WordTable::load_signed` (bounds, UTF-8, order, leaf range,
//           non-zero counts, checked signed sums) (CWE-20, CWE-125, CWE-190, CWE-400); a v2 table's stored words,
//           pairs and totals must equal the computed ones (fold and compaction use `decode`). The lazy decoders
//           check the same header and index, check that the stored counts fit the index (`WordTable::load_lazy`),
//           and give a block to a lookup only after the block passed the same checks (a failure is kept: `error`).
//           `encode` refuses changes whose size does not fit the 32-bit zigzag count (CWE-190). No unsafe code.
// Dependencies: std only (words.rs, router.rs helpers, partition.rs lazy segments).
// =============================================================================

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::partition::LazySegment;
use crate::router::{valid_topic, MAX_LEAVES};
use crate::words::{unzigzag, zigzag, LazySrc, Sums, WordTable, WordTableBuilder};

/// Magic of an edit word table blob written now (NXDB-38j: with stored words, pairs and totals).
pub(crate) const EWT_MAGIC: &[u8; 8] = b"NXDBEWT2";
/// Magic of an NXDB-38h edit word table blob (no stored totals): still read, always decoded whole.
pub(crate) const EWT_MAGIC_V1: &[u8; 8] = b"NXDBEWT1";
/// Longest topic name in bytes (same cap as the topic-major word blobs).
const MAX_TOPIC_BYTES: usize = 256;
/// Largest change magnitude one entry may carry: zigzag(change) must fit the table's 32-bit counts.
const MAX_CHANGE: i64 = i32::MAX as i64;

/// Topic-major word count changes (topic -> word -> change), as edits collect them.
pub(crate) type WordCounts = BTreeMap<String, BTreeMap<String, i64>>;

/// A decoded, validated edit word table.
#[derive(Debug, Clone, Default)]
pub(crate) struct EditTable {
    /// This table's topics; entries name them by position.
    topics: Vec<String>,
    /// Word -> (topic position, zigzag(change)).
    table: WordTable,
    /// Signed sum of the changes per topic (computed while validating).
    totals: Vec<i64>,
}

fn bad() -> String {
    "edit word table is not valid; the store is inconsistent".into()
}

/// A parsed blob header (both versions).
struct Head {
    /// `NXDBEWT2`: the stored (words, pairs, totals per topic).
    stored: Option<(u64, u64, Vec<i64>)>,
    topics: Vec<String>,
    /// The `router/word-index` bytes.
    index: Vec<u8>,
    /// Offset of the `router/words` bytes in the blob.
    data_off: usize,
}

/// Why a header could not be parsed from a prefix of the blob.
enum HeadErr {
    /// The prefix ends inside the header: read more (or, with the whole blob, it is truncated).
    Short,
    Bad,
}

/// Parses the header and block index from `b`, a prefix of a blob of `len` bytes.
///
/// Security: every length is checked against the bytes present (Short) and against the whole blob before any
/// allocation that depends on it (topic count against `len` and MAX_LEAVES) (CWE-20, CWE-125, CWE-400).
fn parse_head(b: &[u8], len: usize) -> Result<Head, HeadErr> {
    fn take<'a>(b: &'a [u8], p: &mut usize, n: usize) -> Result<&'a [u8], HeadErr> {
        let e = p.checked_add(n).ok_or(HeadErr::Bad)?;
        let x = b.get(*p..e).ok_or(HeadErr::Short)?;
        *p = e;
        Ok(x)
    }
    let u32_of = |x: &[u8]| u32::from_le_bytes(x.try_into().expect("4 bytes")) as usize;
    let u64_of = |x: &[u8]| u64::from_le_bytes(x.try_into().expect("8 bytes"));
    let mut p = 0usize;
    let v2 = match take(b, &mut p, 8)? {
        m if m == EWT_MAGIC => true,
        m if m == EWT_MAGIC_V1 => false,
        _ => return Err(HeadErr::Bad),
    };
    let n = u32_of(take(b, &mut p, 4)?);
    // Each topic takes at least 3 bytes (length and one character), and 8 more for its total in v2.
    if len < 12 || n > MAX_LEAVES || n > (len - 12) / if v2 { 11 } else { 3 } {
        return Err(HeadErr::Bad);
    }
    let mut topics: Vec<String> = Vec::with_capacity(n);
    for _ in 0..n {
        let l = take(b, &mut p, 2)?;
        let l = u16::from_le_bytes(l.try_into().expect("2 bytes")) as usize;
        if l == 0 || l > MAX_TOPIC_BYTES {
            return Err(HeadErr::Bad);
        }
        let name = std::str::from_utf8(take(b, &mut p, l)?).map_err(|_| HeadErr::Bad)?;
        // SECURITY: topic allow-list and strict order (no duplicates) (CWE-20).
        if !valid_topic(name) || topics.last().is_some_and(|x| x.as_str() >= name) {
            return Err(HeadErr::Bad);
        }
        topics.push(name.to_string());
    }
    let stored = if v2 {
        let words = u64_of(take(b, &mut p, 8)?);
        let pairs = u64_of(take(b, &mut p, 8)?);
        let mut totals = Vec::with_capacity(n);
        for _ in 0..n {
            totals.push(u64_of(take(b, &mut p, 8)?) as i64);
        }
        Some((words, pairs, totals))
    } else {
        None
    };
    let il = u32_of(take(b, &mut p, 4)?);
    if il > len - p.min(len) {
        return Err(HeadErr::Bad);
    }
    let index = take(b, &mut p, il)?.to_vec();
    Ok(Head {
        stored,
        topics,
        index,
        data_off: p,
    })
}

impl EditTable {
    /// Encodes `w` word-major. Zero changes and topics without changes are skipped, so equal counts always give
    /// equal bytes (a fold's result does not depend on map history).
    ///
    /// Errors: a change larger than 2^31 - 1 in size ("run `nxdb store compact`"), a topic name that is not
    /// allowed, more topics than MAX_LEAVES, or a word the table refuses (empty or longer than its cap).
    pub(crate) fn encode(w: &WordCounts) -> Result<Vec<u8>, String> {
        let topics: Vec<&String> = w
            .iter()
            .filter(|(_, ws)| ws.values().any(|d| *d != 0))
            .map(|(t, _)| t)
            .collect();
        if topics.len() > MAX_LEAVES {
            return Err("too many topics in one edit".into());
        }
        for t in &topics {
            if !valid_topic(t) || t.len() > MAX_TOPIC_BYTES {
                return Err("topic not allowed".into());
            }
        }
        // SECURITY: the stored count is zigzag(change) as u32; anything larger is refused, never wrapped (CWE-190).
        let code = |d: i64| -> Result<u32, String> {
            if d.unsigned_abs() > MAX_CHANGE as u64 {
                return Err("a word count change is too large: run `nxdb store compact`".into());
            }
            Ok(zigzag(d) as u32)
        };
        let mut b = WordTableBuilder::new(topics.len());
        if let [t] = topics[..] {
            // One topic (every remember and most teaches): its words are already in byte order.
            for (word, d) in w[t].iter().filter(|(_, d)| **d != 0) {
                b.push(word.as_bytes(), &[(0, code(*d)?)])?;
            }
        } else {
            // Transpose: topics are visited in order, so each word's postings come out sorted by topic position.
            let mut by_word: BTreeMap<&str, Vec<(u32, u32)>> = BTreeMap::new();
            for (ti, t) in topics.iter().enumerate() {
                for (word, d) in w[*t].iter().filter(|(_, d)| **d != 0) {
                    by_word.entry(word.as_str()).or_default().push((ti as u32, code(*d)?));
                }
            }
            for (word, p) in &by_word {
                b.push(word.as_bytes(), p)?;
            }
        }
        let table = b.finish();
        let index = table.index_bytes();
        // NXDB-38j: the signed sum per topic, stored so an open can use the table without reading it whole.
        let mut totals = Vec::with_capacity(topics.len());
        for t in &topics {
            let mut sum = 0i64;
            for d in w[*t].values() {
                sum = sum.checked_add(*d).ok_or("word count overflow")?;
            }
            totals.push(sum);
        }
        let names: usize = topics.iter().map(|t| 10 + t.len()).sum();
        let mut out = Vec::with_capacity(32 + names + index.len() + table.data_bytes().len());
        out.extend_from_slice(EWT_MAGIC);
        out.extend_from_slice(&(topics.len() as u32).to_le_bytes());
        for t in &topics {
            out.extend_from_slice(&(t.len() as u16).to_le_bytes());
            out.extend_from_slice(t.as_bytes());
        }
        out.extend_from_slice(&table.words.to_le_bytes());
        out.extend_from_slice(&table.pairs.to_le_bytes());
        for t in &totals {
            out.extend_from_slice(&t.to_le_bytes());
        }
        out.extend_from_slice(&(index.len() as u32).to_le_bytes());
        out.extend_from_slice(&index);
        out.extend_from_slice(table.data_bytes());
        Ok(out)
    }

    /// Decodes and validates a blob written by [`EditTable::encode`] (either version), reading every entry. A v2
    /// blob's stored words, pairs and totals must equal the computed ones.
    ///
    /// Security: see the file header; every length is checked against the bytes left before it is used.
    pub(crate) fn decode(mut b: Vec<u8>) -> Result<EditTable, String> {
        let h = parse_head(&b, b.len()).map_err(|_| bad())?;
        let data = b.split_off(h.data_off);
        let (table, totals) = WordTable::load_signed(&h.index, data, h.topics.len()).map_err(|_| bad())?;
        if let Some((words, pairs, stored)) = h.stored {
            // SECURITY: a stored count that disagrees with the entries refuses the table (NIST SI-7, CWE-345).
            if (words, pairs) != (table.words, table.pairs) || stored != totals {
                return Err(bad());
            }
        }
        Ok(EditTable {
            topics: h.topics,
            table,
            totals,
        })
    }

    /// NXDB-38j: decodes a blob held in memory (a journal record, integrity checked by its hash chain) LAZILY: a
    /// v2 blob's header and block index are parsed and its stored counts checked against the index; each block is
    /// checked when a lookup first needs it. A v1 blob is decoded whole (`decode`).
    pub(crate) fn decode_lazy(mut b: Vec<u8>) -> Result<EditTable, String> {
        let h = parse_head(&b, b.len()).map_err(|_| bad())?;
        let Some((words, pairs, totals)) = h.stored else {
            return EditTable::decode(b);
        };
        let data = b.split_off(h.data_off);
        let sums = Sums {
            words,
            pairs,
            leaf_total: Vec::new(),
        };
        let table =
            WordTable::load_lazy(&h.index, LazySrc::Bytes(data), h.topics.len(), sums, true).map_err(|_| bad())?;
        Ok(EditTable {
            topics: h.topics,
            table,
            totals,
        })
    }

    /// NXDB-38j: decodes the blob that is the whole of `seg` (a checkpoint segment) LAZILY: only the header and
    /// block index are read now (chunks SHA-256 checked as they are read); entries are read and checked when a
    /// lookup first needs their block. A v1 blob is read and decoded whole.
    pub(crate) fn decode_lazy_segment(seg: Arc<LazySegment>) -> Result<EditTable, String> {
        let len = usize::try_from(seg.len()).map_err(|_| bad())?;
        // The header and index are at the start: read a growing prefix until they are complete.
        let mut want = len.min(64 << 10);
        let h = loop {
            let prefix = seg.read(0, want as u64)?;
            match parse_head(&prefix, len) {
                Ok(h) => break h,
                Err(HeadErr::Short) if want < len => want = len.min(want.saturating_mul(4)),
                Err(_) => return Err(bad()),
            }
        };
        let Some((words, pairs, totals)) = h.stored else {
            return EditTable::decode(seg.read(0, len as u64)?);
        };
        let src = LazySrc::Segment {
            seg,
            base: h.data_off as u64,
            len: (len - h.data_off) as u64,
        };
        let sums = Sums {
            words,
            pairs,
            leaf_total: Vec::new(),
        };
        let table = WordTable::load_lazy(&h.index, src, h.topics.len(), sums, true).map_err(|_| bad())?;
        Ok(EditTable {
            topics: h.topics,
            table,
            totals,
        })
    }

    /// NXDB-38j: the first read, hash or block check failure of a lazily decoded table (None: none so far).
    pub(crate) fn error(&self) -> Option<String> {
        self.table.error()
    }

    /// NXDB-38j: reads and checks a lazily decoded table whole and compares its stored words, pairs and totals
    /// with the computed ones (compaction, before the tables are merged into a new router). No-op for a table that
    /// was decoded whole.
    ///
    /// Errors: a failed read, hash or block check, or stored counts that differ ("the store is inconsistent").
    pub(crate) fn make_resident(&mut self) -> Result<(), String> {
        if !self.table.is_lazy() {
            return Ok(());
        }
        self.table.make_resident().map_err(|_| bad())?;
        let mut sums = vec![0i64; self.topics.len()];
        let mut ok = true;
        self.table.for_each(|_, p| {
            for (t, c) in p {
                match sums.get_mut(t as usize).and_then(|x| x.checked_add(unzigzag(c as u64))) {
                    Some(v) => sums[t as usize] = v,
                    None => ok = false,
                }
            }
        });
        // SECURITY: the totals the open trusted must be the table's (NIST SI-7, CWE-345).
        if !ok || sums != self.totals {
            return Err(bad());
        }
        Ok(())
    }

    /// The table's topics (entries name them by position).
    pub(crate) fn topics(&self) -> &[String] {
        &self.topics
    }

    /// Signed sum of the changes per topic position.
    pub(crate) fn totals(&self) -> &[i64] {
        &self.totals
    }

    /// Words in the table.
    pub(crate) fn words(&self) -> u64 {
        self.table.words
    }

    /// `word`'s changes as (topic position, change), topic positions increasing; None when the word has none.
    pub(crate) fn get(&self, word: &str) -> Option<Vec<(usize, i64)>> {
        self.table
            .get(word)
            .map(|p| p.into_iter().map(|(t, c)| (t as usize, unzigzag(c as u64))).collect())
    }

    /// Calls `f(topic, word, change)` for every entry, in word order.
    pub(crate) fn for_each(&self, mut f: impl FnMut(&str, &str, i64)) {
        self.table.for_each(|w, p| {
            for (t, c) in p {
                if let Some(name) = self.topics.get(t as usize) {
                    f(name, w, unzigzag(c as u64));
                }
            }
        });
    }

    /// Calls `f(word, topic position, change)` for every entry, in word order.
    pub(crate) fn for_each_pos(&self, mut f: impl FnMut(&str, usize, i64)) {
        self.table.for_each(|w, p| {
            for (t, c) in p {
                f(w, t as usize, unzigzag(c as u64));
            }
        });
    }

    /// Adds every entry to `into` (entries that reach 0 are removed). Errors: an overflowing sum (CWE-190).
    #[cfg(test)]
    pub(crate) fn add_to(&self, into: &mut WordCounts) -> Result<(), String> {
        let mut err = false;
        self.for_each(|t, w, d| {
            let ws = into.entry(t.to_string()).or_default();
            let e = ws.entry(w.to_string()).or_insert(0);
            match e.checked_add(d) {
                Some(v) => *e = v,
                None => err = true,
            }
            if *e == 0 {
                ws.remove(w);
            }
        });
        into.retain(|_, ws| !ws.is_empty());
        if err {
            return Err("word count overflow".into());
        }
        Ok(())
    }
}

/// NXDB-38j test helper: an `NXDBEWT2` blob as NXDB-38h wrote it (`NXDBEWT1`: no stored words, pairs or totals).
#[cfg(test)]
pub(crate) fn to_v1(b: &[u8]) -> Vec<u8> {
    let Ok(h) = parse_head(b, b.len()) else {
        panic!("not a table blob");
    };
    assert!(h.stored.is_some(), "already v1");
    let names: usize = h.topics.iter().map(|t| 2 + t.len()).sum();
    let mut out = Vec::with_capacity(b.len());
    out.extend_from_slice(EWT_MAGIC_V1);
    out.extend_from_slice(&b[8..12 + names]);
    out.extend_from_slice(&b[12 + names + 16 + 8 * h.topics.len()..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counts() -> WordCounts {
        let mut w = WordCounts::new();
        for (t, word, d) in [
            ("a/x", "apple", 3i64),
            ("a/x", "pear", -2),
            ("b/y", "apple", 1),
            ("b/y", "zebra", 7),
            ("c/z", "gone", 0),
        ] {
            w.entry(t.to_string()).or_default().insert(word.to_string(), d);
        }
        w
    }

    #[test]
    fn round_trip_lookups_totals_and_canonical_bytes() {
        let w = counts();
        let b = EditTable::encode(&w).unwrap();
        let t = EditTable::decode(b.clone()).unwrap();
        // The topic without changes is not stored.
        assert_eq!(t.topics(), &["a/x".to_string(), "b/y".to_string()]);
        assert_eq!(t.totals(), &[1, 8]);
        assert_eq!(t.words(), 3);
        assert_eq!(t.get("apple"), Some(vec![(0, 3), (1, 1)]));
        assert_eq!(t.get("pear"), Some(vec![(0, -2)]));
        assert_eq!(t.get("gone"), None);
        assert_eq!(t.get("aardvark"), None);
        let mut back = WordCounts::new();
        t.add_to(&mut back).unwrap();
        let mut want = w.clone();
        want.remove("c/z");
        assert_eq!(back, want);
        // Same counts, same bytes.
        assert_eq!(EditTable::encode(&back).unwrap(), b);
        // Empty input is a valid empty table.
        let e = EditTable::decode(EditTable::encode(&WordCounts::new()).unwrap()).unwrap();
        assert_eq!((e.words(), e.topics().len()), (0, 0));
    }

    #[test]
    fn hostile_blobs_are_refused_and_never_panic() {
        let b = EditTable::encode(&counts()).unwrap();
        // Any truncation is refused.
        for cut in 0..b.len() {
            assert!(EditTable::decode(b[..cut].to_vec()).is_err(), "cut {cut}");
        }
        // Any single-byte change is refused or decodes to a valid table; never panics.
        for i in 0..b.len() {
            let mut d = b.clone();
            d[i] ^= 0x41;
            let _ = EditTable::decode(d);
        }
        // Wrong magic; topics out of order; a topic that is not allowed.
        let mut m = b.clone();
        m[0] = b'X';
        assert!(EditTable::decode(m).is_err());
        let mut swapped = b.clone();
        swapped[14..17].copy_from_slice(b"b/y");
        swapped[19..22].copy_from_slice(b"a/x");
        assert!(EditTable::decode(swapped).is_err());
        let mut bad_topic = b.clone();
        bad_topic[14] = b'/';
        assert!(EditTable::decode(bad_topic).is_err());
        // A change too large for the 32-bit zigzag count is refused by the writer (CWE-190).
        let mut big = WordCounts::new();
        big.entry("a/x".into())
            .or_default()
            .insert("w".into(), i64::from(i32::MAX) + 1);
        assert!(EditTable::encode(&big).is_err());
        big.entry("a/x".into())
            .or_default()
            .insert("w".into(), -i64::from(i32::MAX));
        let t = EditTable::decode(EditTable::encode(&big).unwrap()).unwrap();
        assert_eq!(t.get("w"), Some(vec![(0, -i64::from(i32::MAX))]));
    }

    /// Many words over two topics, positive and negative changes.
    fn many(n: usize) -> WordCounts {
        let mut w = WordCounts::new();
        for k in 0..n {
            let d = (k as i64 % 7) - 3;
            if d != 0 {
                w.entry("a/x".into()).or_default().insert(format!("w{k:05}"), d);
            }
            if k % 3 == 0 {
                w.entry("b/y".into())
                    .or_default()
                    .insert(format!("w{k:05}"), k as i64 + 1);
            }
        }
        w
    }

    /// Every lookup of `a` equals `b`'s, for every word of `w` and a few absent ones.
    fn same_lookups(a: &EditTable, b: &EditTable, n: usize) {
        for k in 0..n {
            let word = format!("w{k:05}");
            assert_eq!(a.get(&word), b.get(&word), "{word}");
        }
        for word in ["", "a", "w", "zzz", "w99999"] {
            assert_eq!(a.get(word), b.get(word), "{word}");
        }
    }

    #[test]
    fn v2_lazy_tables_match_whole_ones_and_fail_closed() {
        let n = 3000;
        let b = EditTable::encode(&many(n)).unwrap();
        assert_eq!(&b[..8], EWT_MAGIC);
        let full = EditTable::decode(b.clone()).unwrap();
        let lazy = EditTable::decode_lazy(b.clone()).unwrap();
        assert!(lazy.table.is_lazy() && !full.table.is_lazy());
        assert_eq!(
            (lazy.topics(), lazy.totals(), lazy.words()),
            (full.topics(), full.totals(), full.words())
        );
        same_lookups(&lazy, &full, n);
        assert_eq!(lazy.error(), None);
        // A v1 blob (NXDB-38h) is still read, whole, with the same answers and computed totals.
        let v1 = to_v1(&b);
        for t in [
            EditTable::decode(v1.clone()).unwrap(),
            EditTable::decode_lazy(v1.clone()).unwrap(),
        ] {
            assert!(!t.table.is_lazy());
            assert_eq!(t.totals(), full.totals());
            same_lookups(&t, &full, n);
        }
        // Stored totals that disagree with the entries: the whole decode refuses; the lazy one trusts them until
        // the table is made resident (compaction), which refuses.
        let at = 12 + 2 * (2 + 3) + 16;
        let mut wrong = b.clone();
        wrong[at] ^= 1;
        assert!(EditTable::decode(wrong.clone()).is_err());
        let mut lz = EditTable::decode_lazy(wrong).unwrap();
        assert!(lz.make_resident().is_err());
        let mut ok = EditTable::decode_lazy(b.clone()).unwrap();
        ok.make_resident().unwrap();
        assert!(!ok.table.is_lazy());
        same_lookups(&ok, &full, n);
        // A stored word count that does not fit the block index is refused at once.
        let mut words = b.clone();
        words[12 + 10] ^= 0x40;
        assert!(EditTable::decode_lazy(words).is_err());
        // Any truncation is refused, lazily too.
        for cut in (0..b.len()).step_by(37) {
            assert!(EditTable::decode_lazy(b[..cut].to_vec()).is_err(), "cut {cut}");
        }
        // A damaged last block: the open is fine, a lookup there fails closed and the failure stays.
        let mut bad_block = b.clone();
        let l = bad_block.len();
        bad_block[l - 40..].fill(0xff);
        assert!(EditTable::decode(bad_block.clone()).is_err());
        let lz = EditTable::decode_lazy(bad_block).unwrap();
        assert_eq!(lz.get("w00000"), full.get("w00000"));
        assert_eq!(lz.error(), None);
        let last = format!("w{:05}", n - 1);
        assert_eq!(lz.get(&last), None);
        let e = lz.error().expect("a failed block is reported");
        assert_eq!(lz.get(&last), None);
        assert_eq!(lz.error(), Some(e));
    }

    #[test]
    fn v2_tables_read_from_a_segment_on_demand() {
        use crate::partition::{PartitionReader, PartitionWriter, SegmentKind};
        let n = 40_000;
        let b = EditTable::encode(&many(n)).unwrap();
        assert!(b.len() > 4 * (64 << 10), "the test needs several chunks: {}", b.len());
        let d = std::env::temp_dir().join(format!("nxdb-ewt-seg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let write = |name: &str, blob: &[u8]| {
            let p = d.join(name);
            let mut w = PartitionWriter::create(&p, 64 << 10, 64 << 10).unwrap();
            w.add_segment(
                "t",
                SegmentKind::Meta,
                Default::default(),
                &mut &blob[..],
                blob.len() as u64,
            )
            .unwrap();
            w.finish().unwrap();
            p
        };
        let open = |p: &std::path::Path| {
            let r = PartitionReader::open(p).unwrap();
            Arc::new(r.lazy_segment("t").unwrap())
        };
        let full = EditTable::decode(b.clone()).unwrap();
        let p = write("v2.nxdbp", &b);
        let seg = open(&p);
        let lz = EditTable::decode_lazy_segment(seg.clone()).unwrap();
        assert!(lz.table.is_lazy());
        assert!(
            seg.loaded_bytes() < b.len() / 2,
            "header and index only: {}",
            seg.loaded_bytes()
        );
        same_lookups(&lz, &full, n);
        assert_eq!(lz.totals(), full.totals());
        // A v1 blob in a segment is read whole.
        let v1 = EditTable::decode_lazy_segment(open(&write("v1.nxdbp", &to_v1(&b)))).unwrap();
        assert!(!v1.table.is_lazy());
        same_lookups(&v1, &full, 200);
        // A changed byte in a later chunk of the file: the open is fine, the lookup that reads it fails closed.
        let seg_at = PartitionReader::open(&p).unwrap().segment("t").unwrap().offset;
        let mut raw = std::fs::read(&p).unwrap();
        let at = (seg_at as usize) + b.len() - 10;
        raw[at] ^= 0x01;
        std::fs::write(&p, &raw).unwrap();
        let lz = EditTable::decode_lazy_segment(open(&p)).unwrap();
        assert_eq!(lz.get("w00001"), full.get("w00001"));
        assert_eq!(lz.get(&format!("w{:05}", n - 1)), None);
        assert!(lz.error().unwrap().contains("does not match its hash"));
        let _ = std::fs::remove_dir_all(&d);
    }
}

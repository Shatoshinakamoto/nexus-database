// =============================================================================
// File: crates/nxdb/src/edit_table.rs
// Purpose: NXDB-38h word-major edit word table ("EWT"): the word count changes of an edit (one journal record) or of
//          all edits up to a checkpoint (`edits.nxdbp` v3), sorted by WORD so a query looks up only its own words.
//          Before 38h the changes were stored topic-major and a full store open replayed every one of them into the
//          router's word table: 63 ms of a 128 ms one-shot compose after 2,000 remembered pages (catdb: 46 ms).
//          Now an open keeps the tables as they are and `router::Index::postings` adds a word's changes when the
//          word is asked for (docs/research/nxdb38h-lazy-edit-words.md).
//
//          Layout (little-endian):
//            magic "NXDBEWT1" | u32 topic count T | T x (u16 length, UTF-8 topic name), names sorted and unique |
//            u32 index length | `router/word-index` bytes (words.rs format) | `router/words` bytes (words.rs format)
//          The word entries are words.rs entries whose "leaf" is an index into this table's own topic list and whose
//          count is zigzag(change), so a change of -3 is stored as 5 and 0 never occurs.
// Inputs:  blobs from a chunk-verified checkpoint segment or a hash-chained journal record (still untrusted: a
//          well-formed file can be hostile).
// Outputs: per-word changes (topic index, signed change), per-topic signed totals, iteration for folds.
// Security: `decode` validates everything before use: magic, topic count against the bytes left and MAX_LEAVES,
//           topic names against the topic allow-list (`router::valid_topic`) in strictly increasing order, the index
//           length, and the whole word table through `WordTable::load_signed` (bounds, UTF-8, order, leaf range,
//           non-zero counts, checked signed sums) (CWE-20, CWE-125, CWE-190, CWE-400). `encode` refuses changes whose
//           size does not fit the 32-bit zigzag count (CWE-190). No unsafe code.
// Dependencies: std only (words.rs, router.rs helpers).
// =============================================================================

use std::collections::BTreeMap;

use crate::router::{valid_topic, MAX_LEAVES};
use crate::words::{unzigzag, zigzag, WordTable, WordTableBuilder};

/// Magic of an edit word table blob.
pub(crate) const EWT_MAGIC: &[u8; 8] = b"NXDBEWT1";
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
        let names: usize = topics.iter().map(|t| 2 + t.len()).sum();
        let mut out = Vec::with_capacity(16 + names + index.len() + table.data_bytes().len());
        out.extend_from_slice(EWT_MAGIC);
        out.extend_from_slice(&(topics.len() as u32).to_le_bytes());
        for t in &topics {
            out.extend_from_slice(&(t.len() as u16).to_le_bytes());
            out.extend_from_slice(t.as_bytes());
        }
        out.extend_from_slice(&(index.len() as u32).to_le_bytes());
        out.extend_from_slice(&index);
        out.extend_from_slice(table.data_bytes());
        Ok(out)
    }

    /// Decodes and validates a blob written by [`EditTable::encode`].
    ///
    /// Security: see the file header; every length is checked against the bytes left before it is used.
    pub(crate) fn decode(mut b: Vec<u8>) -> Result<EditTable, String> {
        if b.len() < 16 || &b[..8] != EWT_MAGIC {
            return Err(bad());
        }
        let u32_at = |b: &[u8], p: usize| -> Option<usize> {
            b.get(p..p + 4)
                .map(|x| u32::from_le_bytes(x.try_into().expect("4 bytes")) as usize)
        };
        let n = u32_at(&b, 8).ok_or_else(bad)?;
        // Each topic takes at least 3 bytes (length and one character).
        if n > MAX_LEAVES || n > (b.len() - 12) / 3 {
            return Err(bad());
        }
        let mut p = 12usize;
        let mut topics: Vec<String> = Vec::with_capacity(n);
        for _ in 0..n {
            let len = b
                .get(p..p + 2)
                .map(|x| u16::from_le_bytes(x.try_into().expect("2 bytes")) as usize)
                .ok_or_else(bad)?;
            p += 2;
            if len == 0 || len > MAX_TOPIC_BYTES {
                return Err(bad());
            }
            let name = b.get(p..p + len).ok_or_else(bad)?;
            p += len;
            let name = std::str::from_utf8(name).map_err(|_| bad())?;
            // SECURITY: topic allow-list and strict order (no duplicates) (CWE-20).
            if !valid_topic(name) || topics.last().is_some_and(|l| l.as_str() >= name) {
                return Err(bad());
            }
            topics.push(name.to_string());
        }
        let il = u32_at(&b, p).ok_or_else(bad)?;
        p += 4;
        if il > b.len() - p {
            return Err(bad());
        }
        let data = b.split_off(p + il);
        let (table, totals) = WordTable::load_signed(&b[p..], data, topics.len()).map_err(|_| bad())?;
        Ok(EditTable { topics, table, totals })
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
}

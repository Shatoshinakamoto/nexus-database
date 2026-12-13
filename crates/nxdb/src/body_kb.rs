// =============================================================================
// File: crates/nxdb/src/body_kb.rs
// Purpose: NXDB-58.5c keyed blocks ("KB"): a sorted string-keyed map stored as small JSON blocks behind a block
//          index, in ONE checkpoint segment, so a body opened again can answer one key by reading and checking one
//          block instead of decoding every key (one competence domain after a reopen: 2.0 ms -> see
//          docs/research/nxdb58-keyed-blocks.md; nexus-embodb's SQLite reads one domain's rows through its index).
//          Used by the competence faculty (segment `competence/kb`, body format `nxdb-embodied-v5`); written so the
//          other faculties can use it when a bench shows they need it.
//
//          Layout (little-endian):
//            magic "NXDBKB2\n" | u32 block count N | u32 key bytes K |
//            N x (u64 start, u64 end, u32 key offset, u32 key length, 32-byte SHA-256 of the block)
//                                                    -- block spans relative to the blocks area,
//                                                    -- first key of each block in the key area
//            K bytes: the first keys, back to back, UTF-8 |
//            blocks area: N JSON objects `{"key":value,...}` (compact serde_json, keys ascending), back to back.
//          NXDB-58.11 (KB2): each index entry carries its block's SHA-256, and the writer puts the SHA-256 of the
//          header + index + keys in the segment's manifest attributes (`kb_index_sha256`, covered by the partition
//          root), so a keyed read hashes the index (a few KiB) and one block (about 4 KiB) instead of the 64 KiB
//          chunks holding them. KB1 ("NXDBKB1\n", NXDB-58.5c: 24-byte entries without block hashes, every byte
//          checked through its chunk) is still read.
//          Blocks are filled in key order until the next pair would pass KB_BLOCK_TARGET bytes (a block always holds
//          at least one pair), so the same map always gives the same bytes.
// Inputs:  segment bytes from a chunk-verified checkpoint (still untrusted: a well-formed file can be hostile).
// Outputs: the whole map, or one key's value.
// Security: the header and index are validated before use: magic, counts against caps and the bytes present,
//           spans contiguous from 0 to the end of the blocks area, key offsets contiguous, keys UTF-8, 1..=max_key
//           bytes and strictly increasing (CWE-20, CWE-125, CWE-190 via checked arithmetic, CWE-400). Every byte
//           used is checked by SHA-256 against a hash from the verified manifest (NIST SI-7, CWE-345): through its
//           partition chunk, or (KB2) the index against the manifest attribute and each block against its index
//           entry; a whole-segment decode also checks every KB2 block hash. A block must start with its index key
//           and hold only keys below the next block's first key, so a lookup can never be answered by another
//           block. The caller re-checks every value (faculty rules). No unsafe code.
// Dependencies: serde / serde_json, sha2 (pinned); partition.rs lazy segments.
// =============================================================================

use crate::partition::LazySegment;
use serde::de::DeserializeOwned;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Magic of a keyed-blocks segment written now (KB2: block hashes in the index).
pub(crate) const KB_MAGIC: &[u8; 8] = b"NXDBKB2\n";
/// Magic of the NXDB-58.5c keyed blocks (no block hashes), still read.
pub(crate) const KB_MAGIC_V1: &[u8; 8] = b"NXDBKB1\n";
/// Segment attribute holding the hex SHA-256 of a KB2 segment's header + index + keys.
pub(crate) const KB_INDEX_ATTR: &str = "kb_index_sha256";
/// Bytes a block is filled to before the next one starts (one pair may make a block larger).
pub(crate) const KB_BLOCK_TARGET: usize = 4096;
/// Header bytes: magic, block count, key bytes.
const HEADER: usize = 16;
/// Index entry bytes: KB1, KB2.
const ENTRY_V1: usize = 24;
const ENTRY: usize = 56;

fn bad() -> String {
    "keyed blocks malformed".to_string()
}

/// Encodes `map` as keyed blocks.
///
/// # Errors
/// A value that does not encode, or sizes past the 32-bit index fields.
pub(crate) fn encode<V: Serialize>(map: &BTreeMap<String, V>) -> Result<Vec<u8>, String> {
    encode_version(map, 2, &|_| false)
}

/// As [`encode`], with the entries whose key `alone` names each in a block of its own (NXDB-58.11: the trails
/// counts are read on every keyed recall after a waiting touch, and a block of one small entry checks and parses in
/// about a microsecond instead of a 4 KiB block's ~7). Readers need nothing new: a block is a block.
pub(crate) fn encode_split<V: Serialize>(
    map: &BTreeMap<String, V>,
    alone: &dyn Fn(&str) -> bool,
) -> Result<Vec<u8>, String> {
    encode_version(map, 2, alone)
}

/// Encodes `map` as KB2 (`version` 2) or KB1 (1, only to test that old segments still read).
fn encode_version<V: Serialize>(
    map: &BTreeMap<String, V>,
    version: u8,
    alone: &dyn Fn(&str) -> bool,
) -> Result<Vec<u8>, String> {
    let enc = |r: serde_json::Result<Vec<u8>>| r.map_err(|_| "cannot encode keyed blocks".to_string());
    // (first key, block bytes)
    let mut blocks: Vec<(&str, Vec<u8>)> = Vec::new();
    // The last block holds one entry that must stay alone.
    let mut closed = false;
    for (k, v) in map {
        let mut pair = enc(serde_json::to_vec(k))?;
        pair.push(b':');
        pair.extend(enc(serde_json::to_vec(v))?);
        let solo = alone(k);
        match blocks.last_mut() {
            // `,` + pair + `}` must still fit the target.
            Some((_, b)) if !solo && !closed && b.len() + pair.len() + 2 <= KB_BLOCK_TARGET => {
                b.push(b',');
                b.extend(pair);
            }
            _ => {
                let mut b = Vec::with_capacity(KB_BLOCK_TARGET);
                b.push(b'{');
                b.extend(pair);
                blocks.push((k.as_str(), b));
            }
        }
        closed = solo;
    }
    for (_, b) in &mut blocks {
        b.push(b'}');
    }
    let v2 = version == 2;
    let n = u32::try_from(blocks.len()).map_err(|_| bad())?;
    let key_bytes: usize = blocks.iter().map(|(k, _)| k.len()).sum();
    let entry = if v2 { ENTRY } else { ENTRY_V1 };
    let mut out = Vec::with_capacity(HEADER + blocks.len() * entry + key_bytes);
    out.extend_from_slice(if v2 { KB_MAGIC } else { KB_MAGIC_V1 });
    out.extend_from_slice(&n.to_le_bytes());
    out.extend_from_slice(&u32::try_from(key_bytes).map_err(|_| bad())?.to_le_bytes());
    let (mut start, mut koff) = (0u64, 0u32);
    for (k, b) in &blocks {
        let end = start + b.len() as u64;
        let klen = u32::try_from(k.len()).map_err(|_| bad())?;
        out.extend_from_slice(&start.to_le_bytes());
        out.extend_from_slice(&end.to_le_bytes());
        out.extend_from_slice(&koff.to_le_bytes());
        out.extend_from_slice(&klen.to_le_bytes());
        if v2 {
            out.extend_from_slice(&Sha256::digest(b));
        }
        start = end;
        koff = koff.checked_add(klen).ok_or_else(bad)?;
    }
    for (k, _) in &blocks {
        out.extend_from_slice(k.as_bytes());
    }
    for (_, b) in blocks {
        out.extend(b);
    }
    Ok(out)
}

/// The hex SHA-256 of a KB2 segment's header + index + keys (the writer stores it as the segment's
/// [`KB_INDEX_ATTR`]); `None` for anything else.
pub(crate) fn index_digest(b: &[u8]) -> Option<String> {
    if b.get(..8) != Some(&KB_MAGIC[..]) {
        return None;
    }
    let need = Index::needed(b, usize::MAX, usize::MAX).ok()?;
    Some(crate::partition::hex(&Sha256::digest(b.get(..need)?)))
}

/// A validated block index.
#[derive(Debug, Clone)]
pub(crate) struct Index {
    /// First key of each block, strictly increasing.
    keys: Vec<String>,
    /// Block spans in the segment (absolute offsets).
    spans: Vec<(u64, u64)>,
    /// KB2: each block's SHA-256 (KB1: none; its blocks are checked through their chunks).
    hashes: Option<Vec<[u8; 32]>>,
}

impl Index {
    /// Parses and validates the header and index from the segment's first bytes (`head` must hold at least
    /// [`Index::needed`] bytes); `seg_len` is the whole segment's length.
    fn parse(head: &[u8], seg_len: u64, max_blocks: usize, max_key: usize) -> Result<Index, String> {
        let (n, k, v2) = header(head, max_blocks, max_key)?;
        let entry = if v2 { ENTRY } else { ENTRY_V1 };
        let idx_end = HEADER + n * entry;
        let keys_end = idx_end + k;
        if head.len() < keys_end {
            return Err(bad());
        }
        let blocks_at = keys_end as u64;
        let (mut keys, mut spans) = (Vec::with_capacity(n), Vec::with_capacity(n));
        let mut hashes = v2.then(|| Vec::with_capacity(n));
        let (mut want_start, mut want_koff) = (0u64, 0usize);
        for i in 0..n {
            let e = &head[HEADER + i * entry..HEADER + (i + 1) * entry];
            let start = u64::from_le_bytes(e[0..8].try_into().map_err(|_| bad())?);
            let end = u64::from_le_bytes(e[8..16].try_into().map_err(|_| bad())?);
            let koff = u32::from_le_bytes(e[16..20].try_into().map_err(|_| bad())?) as usize;
            let klen = u32::from_le_bytes(e[20..24].try_into().map_err(|_| bad())?) as usize;
            // SECURITY: spans and key offsets must be contiguous and inside the segment (CWE-125, CWE-190).
            if start != want_start || end <= start || koff != want_koff || klen == 0 || klen > max_key {
                return Err(bad());
            }
            let kend = koff.checked_add(klen).ok_or_else(bad)?;
            if kend > k {
                return Err(bad());
            }
            let key = std::str::from_utf8(&head[idx_end + koff..idx_end + kend]).map_err(|_| bad())?;
            if keys.last().is_some_and(|p: &String| p.as_str() >= key) {
                return Err(bad());
            }
            let abs = (
                blocks_at.checked_add(start).ok_or_else(bad)?,
                blocks_at.checked_add(end).ok_or_else(bad)?,
            );
            keys.push(key.to_string());
            spans.push(abs);
            if let Some(h) = hashes.as_mut() {
                h.push(e[24..56].try_into().map_err(|_| bad())?);
            }
            want_start = end;
            want_koff = kend;
        }
        if want_koff != k || blocks_at.checked_add(want_start) != Some(seg_len) {
            return Err(bad());
        }
        Ok(Index { keys, spans, hashes })
    }

    /// Bytes of header + index + keys, from the header's first 16 bytes.
    fn needed(head16: &[u8], max_blocks: usize, max_key: usize) -> Result<usize, String> {
        let (n, k, v2) = header(head16, max_blocks, max_key)?;
        let entry = if v2 { ENTRY } else { ENTRY_V1 };
        n.checked_mul(entry)
            .and_then(|x| x.checked_add(HEADER + k))
            .ok_or_else(bad)
    }

    /// Checks block `i`'s bytes against its KB2 hash (KB1: nothing to check here; its chunk was checked).
    fn check_block(&self, i: usize, bytes: &[u8]) -> Result<(), String> {
        match &self.hashes {
            // SECURITY: a block is used only when its SHA-256 matches the verified index (NIST SI-7, CWE-345).
            Some(h) if Sha256::digest(bytes)[..] != h[i][..] => Err(bad()),
            _ => Ok(()),
        }
    }

    /// The block that would hold `key` (the last block whose first key is <= `key`).
    fn block_of(&self, key: &str) -> Option<usize> {
        match self.keys.binary_search_by(|k| k.as_str().cmp(key)) {
            Ok(i) => Some(i),
            Err(0) => None,
            Err(i) => Some(i - 1),
        }
    }

    #[cfg(test)]
    pub(crate) fn blocks(&self) -> usize {
        self.keys.len()
    }
}

/// Checks the magic and returns (block count, key bytes, KB2), counts capped.
fn header(b: &[u8], max_blocks: usize, max_key: usize) -> Result<(usize, usize, bool), String> {
    if b.len() < HEADER {
        return Err(bad());
    }
    let v2 = match &b[..8] {
        m if m == KB_MAGIC => true,
        m if m == KB_MAGIC_V1 => false,
        _ => return Err(bad()),
    };
    let n = u32::from_le_bytes(b[8..12].try_into().map_err(|_| bad())?) as usize;
    let k = u32::from_le_bytes(b[12..16].try_into().map_err(|_| bad())?) as usize;
    // SECURITY: counts are capped before any allocation sized by them (CWE-400, CWE-770).
    if n > max_blocks || k > n.saturating_mul(max_key) {
        return Err(bad());
    }
    Ok((n, k, v2))
}

/// Parses block `i` and checks its keys lie in [first key of i, first key of i + 1).
fn parse_block<V: DeserializeOwned>(ix: &Index, i: usize, bytes: &[u8]) -> Result<BTreeMap<String, V>, String> {
    let m: BTreeMap<String, V> = serde_json::from_slice(bytes).map_err(|_| bad())?;
    let first_ok = m.keys().next().is_some_and(|k| *k == ix.keys[i]);
    let last_ok = match (m.keys().next_back(), ix.keys.get(i + 1)) {
        (Some(last), Some(next)) => last < next,
        (Some(_), None) => true,
        (None, _) => false,
    };
    if !(first_ok && last_ok) {
        return Err(bad());
    }
    Ok(m)
}

/// The value of `key` in block `i` (NXDB-58.11): only that value is decoded; every other value is skipped without
/// building it. The block's keys are still checked: strictly increasing (as `encode` writes them, so no duplicate
/// can hide a value), the first equal to the index key, all below the next block's first key.
fn parse_one<V: DeserializeOwned>(ix: &Index, i: usize, bytes: &[u8], key: &str) -> Result<Option<V>, String> {
    use serde::de::{Deserializer, IgnoredAny, MapAccess, Visitor};
    struct One<'a, V> {
        key: &'a str,
        first: &'a str,
        next: Option<&'a str>,
        out: std::marker::PhantomData<V>,
    }
    impl<'de, V: DeserializeOwned> Visitor<'de> for One<'_, V> {
        type Value = Option<V>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a keyed block")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Option<V>, A::Error> {
            use serde::de::Error;
            let (mut prev, mut found): (Option<std::borrow::Cow<'de, str>>, Option<V>) = (None, None);
            while let Some(k) = m.next_key::<std::borrow::Cow<'de, str>>()? {
                // SECURITY: block keys in order and inside this block's range (no value read from a key that the
                // index would send to another block; no duplicate key, CWE-20).
                let in_order = match &prev {
                    None => k == self.first,
                    Some(p) => **p < *k,
                };
                if !in_order || self.next.is_some_and(|n| *k >= *n) {
                    return Err(A::Error::custom("block keys out of order"));
                }
                if k == self.key {
                    found = Some(m.next_value::<V>()?);
                } else {
                    m.next_value::<IgnoredAny>()?;
                }
                prev = Some(k);
            }
            if prev.is_none() {
                return Err(A::Error::custom("empty block"));
            }
            Ok(found)
        }
    }
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let v = (&mut de)
        .deserialize_map(One::<V> {
            key,
            first: &ix.keys[i],
            next: ix.keys.get(i + 1).map(String::as_str),
            out: std::marker::PhantomData,
        })
        .map_err(|_| bad())?;
    de.end().map_err(|_| bad())?;
    Ok(v)
}

/// Decodes a whole keyed-blocks segment (`b` = all its bytes).
///
/// # Errors
/// Any malformed header, index or block.
pub(crate) fn decode_all<V: DeserializeOwned>(
    b: &[u8],
    max_blocks: usize,
    max_key: usize,
) -> Result<BTreeMap<String, V>, String> {
    let ix = Index::parse(b, b.len() as u64, max_blocks, max_key)?;
    let mut out = BTreeMap::new();
    for (i, &(s, e)) in ix.spans.iter().enumerate() {
        let (s, e) = (
            usize::try_from(s).map_err(|_| bad())?,
            usize::try_from(e).map_err(|_| bad())?,
        );
        let block = b.get(s..e).ok_or_else(bad)?;
        ix.check_block(i, block)?;
        out.extend(parse_block::<V>(&ix, i, block)?);
    }
    Ok(out)
}

/// Reads and validates the index of a keyed-blocks segment (only the chunks holding it are read and checked).
///
/// # Errors
/// A chunk that does not match its hash, or a malformed header / index.
///
/// With `index_sha` (the segment's [`KB_INDEX_ATTR`] from the verified manifest; KB2 only), the header, index and keys
/// are read without their chunks and checked against it instead (a few KiB hashed rather than 64 KiB chunks).
pub(crate) fn read_index(
    seg: &LazySegment,
    max_blocks: usize,
    max_key: usize,
    index_sha: Option<&str>,
) -> Result<Index, String> {
    let head_len = HEADER.min(seg.len() as usize) as u64;
    let Some(want) = index_sha else {
        let head16 = seg.read(0, head_len)?;
        let need = Index::needed(&head16, max_blocks, max_key)? as u64;
        if need > seg.len() {
            return Err(bad());
        }
        return Index::parse(&seg.read(0, need)?, seg.len(), max_blocks, max_key);
    };
    // SECURITY: these bytes are used only after the SHA-256 of all of them matches the manifest attribute (NIST
    // SI-7); the 16 header bytes read first only size the read (capped, CWE-400) and are part of what is hashed.
    let head16 = seg.read_unverified(0, head_len)?;
    let need = Index::needed(&head16, max_blocks, max_key)? as u64;
    if need > seg.len() || head16.get(..8) != Some(&KB_MAGIC[..]) {
        return Err(bad());
    }
    let head = seg.read_unverified(0, need)?;
    if crate::partition::hex(&Sha256::digest(&head)) != want {
        return Err("keyed blocks index does not match its hash".into());
    }
    Index::parse(&head, seg.len(), max_blocks, max_key)
}

/// The value of `key`, reading and checking only the block that would hold it.
///
/// # Errors
/// A chunk that does not match its hash, or a malformed block.
pub(crate) fn read_one<V: DeserializeOwned>(seg: &LazySegment, ix: &Index, key: &str) -> Result<Option<V>, String> {
    let Some(i) = ix.block_of(key) else {
        return Ok(None);
    };
    let (s, e) = ix.spans[i];
    let block = if ix.hashes.is_some() {
        // KB2: the block alone, checked against its hash in the (verified) index.
        let b = seg.read_unverified(s, e)?;
        ix.check_block(i, &b)?;
        b
    } else {
        seg.read(s, e)?
    };
    parse_one::<V>(ix, i, &block, key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(n: usize, len: usize) -> BTreeMap<String, Vec<u32>> {
        (0..n).map(|i| (format!("app:{i:05}"), vec![i as u32; len])).collect()
    }

    #[test]
    fn round_trip_and_same_bytes() {
        for (n, len) in [(0, 0), (1, 1), (7, 3), (300, 40), (5, 3000)] {
            let m = map(n, len);
            let b = encode(&m).unwrap();
            assert_eq!(decode_all::<Vec<u32>>(&b, 10_000, 128).unwrap(), m, "{n} x {len}");
            assert_eq!(encode(&m).unwrap(), b, "deterministic");
            let ix = Index::parse(&b, b.len() as u64, 10_000, 128).unwrap();
            assert!(n == 0 || ix.blocks() >= 1);
            if len == 40 {
                assert!(ix.blocks() > 1, "small blocks");
            }
        }
    }

    #[test]
    fn kb1_segments_still_decode() {
        let m = map(300, 20);
        let v1 = encode_version(&m, 1, &|_| false).unwrap();
        assert_eq!(&v1[..8], KB_MAGIC_V1);
        assert_eq!(decode_all::<Vec<u32>>(&v1, 10_000, 128).unwrap(), m);
        assert!(index_digest(&v1).is_none(), "KB1 has no index attribute");
        let v2 = encode(&m).unwrap();
        assert_eq!(decode_all::<Vec<u32>>(&v2, 10_000, 128).unwrap(), m);
        assert_eq!(index_digest(&v2).unwrap().len(), 64);
    }

    #[test]
    fn split_entries_sit_alone_and_decode_the_same() {
        let m = map(300, 5);
        let alone = |k: &str| k == "app:00000" || k == "app:00150" || k == "app:00299";
        let b = encode_split(&m, &alone).unwrap();
        assert_eq!(decode_all::<Vec<u32>>(&b, 10_000, 128).unwrap(), m);
        let ix = Index::parse(&b, b.len() as u64, 10_000, 128).unwrap();
        for k in ["app:00000", "app:00150", "app:00299"] {
            let i = ix.block_of(k).unwrap();
            assert_eq!(ix.keys[i], k, "{k} starts its block");
            let block = &b[ix.spans[i].0 as usize..ix.spans[i].1 as usize];
            assert_eq!(block.iter().filter(|&&c| c == b'[').count(), 1, "{k} is alone");
            assert_eq!(parse_one::<Vec<u32>>(&ix, i, block, k).unwrap(), m.get(k).cloned());
        }
        let plain = encode(&m).unwrap();
        let ixp = Index::parse(&plain, plain.len() as u64, 10_000, 128).unwrap();
        assert!(ix.blocks() > ixp.blocks());
    }

    #[test]
    fn one_key_reads_equal_the_whole_map() {
        let m = map(300, 5);
        let b = encode(&m).unwrap();
        let ix = Index::parse(&b, b.len() as u64, 10_000, 128).unwrap();
        let block = |i: usize| &b[ix.spans[i].0 as usize..ix.spans[i].1 as usize];
        for (k, v) in &m {
            let i = ix.block_of(k).unwrap();
            assert_eq!(
                parse_one::<Vec<u32>>(&ix, i, block(i), k).unwrap().as_ref(),
                Some(v),
                "{k}"
            );
        }
        // A key that is not there: None from the block that would hold it.
        let i = ix.block_of("app:00007x").unwrap();
        assert_eq!(parse_one::<Vec<u32>>(&ix, i, block(i), "app:00007x").unwrap(), None);
        // Keys repeated or out of order inside a block, a first key other than the index's, an empty block or
        // trailing bytes are refused (a duplicate could otherwise hide a value).
        let ix1 = Index {
            keys: vec!["a".into()],
            spans: vec![(0, 0)],
            hashes: None,
        };
        for bad_block in [
            r#"{"a":[1],"a":[2]}"#,
            r#"{"a":[1],"0":[2]}"#,
            r#"{"b":[1]}"#,
            "{}",
            r#"{"a":[1]} x"#,
        ] {
            assert!(
                parse_one::<Vec<u32>>(&ix1, 0, bad_block.as_bytes(), "a").is_err(),
                "{bad_block}"
            );
        }
        assert_eq!(
            parse_one::<Vec<u32>>(&ix1, 0, br#"{"a":[1],"b":[2]}"#, "b").unwrap(),
            Some(vec![2])
        );
        // A wrong value is an error only for the key read (others are skipped unparsed, as their faculty re-checks
        // every value it uses).
        assert!(parse_one::<Vec<u32>>(&ix1, 0, br#"{"a":"x","b":[2]}"#, "a").is_err());
    }

    #[test]
    fn hostile_bytes_are_refused() {
        let m = map(200, 20);
        let b = encode(&m).unwrap();
        let blocks = Index::parse(&b, b.len() as u64, 10_000, 128).unwrap().blocks();
        assert!(blocks >= 2);
        // Every truncation, and every single-byte change of the header and index, is refused or (for a change
        // inside a block's JSON) gives an error or a different map, never a panic.
        for cut in 0..b.len() {
            assert!(decode_all::<Vec<u32>>(&b[..cut], 10_000, 128).is_err(), "cut {cut}");
        }
        let idx_end = 16 + blocks * ENTRY;
        // KB2: a changed block byte breaks its hash.
        let mut c = b.clone();
        let last = c.len() - 2;
        c[last] ^= 0x01;
        assert!(decode_all::<Vec<u32>>(&c, 10_000, 128).is_err(), "block hash");
        for i in 0..idx_end {
            let mut c = b.clone();
            c[i] ^= 0x01;
            assert!(decode_all::<Vec<u32>>(&c, 10_000, 128).is_err(), "byte {i}");
        }
        // Caps: block count and key bytes.
        assert!(decode_all::<Vec<u32>>(&b, blocks - 1, 128).is_err());
        assert!(decode_all::<Vec<u32>>(&b, 10_000, 4).is_err());
        // A block whose keys belong to the next block is refused.
        let two: BTreeMap<String, Vec<u32>> =
            [("a:1".to_string(), vec![1; 2000]), ("a:2".to_string(), vec![2; 2000])].into();
        let mut t = encode(&two).unwrap();
        // The second block's JSON key (quoted; the index holds it unquoted) now claims to be below the first block.
        let at = t.windows(5).position(|w| w == b"\"a:2\"").unwrap();
        t[at + 3] = b'0';
        assert!(decode_all::<Vec<u32>>(&t, 10, 128).is_err());
    }
}

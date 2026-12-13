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
//            magic "NXDBKB1\n" | u32 block count N | u32 key bytes K |
//            N x (u64 start, u64 end, u32 key offset, u32 key length)  -- block spans relative to the blocks area,
//                                                                       -- first key of each block in the key area
//            K bytes: the first keys, back to back, UTF-8 |
//            blocks area: N JSON objects `{"key":value,...}` (compact serde_json, keys ascending), back to back.
//          Blocks are filled in key order until the next pair would pass KB_BLOCK_TARGET bytes (a block always holds
//          at least one pair), so the same map always gives the same bytes.
// Inputs:  segment bytes from a chunk-verified checkpoint (still untrusted: a well-formed file can be hostile).
// Outputs: the whole map, or one key's value.
// Security: the header and index are validated before use: magic, counts against caps and the bytes present,
//           spans contiguous from 0 to the end of the blocks area, key offsets contiguous, keys UTF-8, 1..=max_key
//           bytes and strictly increasing (CWE-20, CWE-125, CWE-190 via checked arithmetic, CWE-400). Every block
//           read goes through the partition's chunk SHA-256 check (NIST SI-7). A block must start with its index
//           key and hold only keys below the next block's first key, so a lookup can never be answered by another
//           block. The caller re-checks every value (faculty rules). No unsafe code.
// Dependencies: serde / serde_json (pinned); partition.rs lazy segments.
// =============================================================================

use crate::partition::LazySegment;
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::collections::BTreeMap;

/// Magic of a keyed-blocks segment.
pub(crate) const KB_MAGIC: &[u8; 8] = b"NXDBKB1\n";
/// Bytes a block is filled to before the next one starts (one pair may make a block larger).
pub(crate) const KB_BLOCK_TARGET: usize = 4096;
/// Header bytes: magic, block count, key bytes.
const HEADER: usize = 16;
/// Index entry bytes.
const ENTRY: usize = 24;

fn bad() -> String {
    "keyed blocks malformed".to_string()
}

/// Encodes `map` as keyed blocks.
///
/// # Errors
/// A value that does not encode, or sizes past the 32-bit index fields.
pub(crate) fn encode<V: Serialize>(map: &BTreeMap<String, V>) -> Result<Vec<u8>, String> {
    let enc = |r: serde_json::Result<Vec<u8>>| r.map_err(|_| "cannot encode keyed blocks".to_string());
    // (first key, block bytes)
    let mut blocks: Vec<(&str, Vec<u8>)> = Vec::new();
    for (k, v) in map {
        let mut pair = enc(serde_json::to_vec(k))?;
        pair.push(b':');
        pair.extend(enc(serde_json::to_vec(v))?);
        match blocks.last_mut() {
            // `,` + pair + `}` must still fit the target.
            Some((_, b)) if b.len() + pair.len() + 2 <= KB_BLOCK_TARGET => {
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
    }
    let n = u32::try_from(blocks.len()).map_err(|_| bad())?;
    let key_bytes: usize = blocks.iter().map(|(k, _)| k.len()).sum();
    let mut out = Vec::with_capacity(HEADER + blocks.len() * ENTRY + key_bytes);
    out.extend_from_slice(KB_MAGIC);
    out.extend_from_slice(&n.to_le_bytes());
    out.extend_from_slice(&u32::try_from(key_bytes).map_err(|_| bad())?.to_le_bytes());
    let (mut start, mut koff) = (0u64, 0u32);
    for (k, b) in &blocks {
        let end = start + b.len() as u64 + 1;
        let klen = u32::try_from(k.len()).map_err(|_| bad())?;
        out.extend_from_slice(&start.to_le_bytes());
        out.extend_from_slice(&end.to_le_bytes());
        out.extend_from_slice(&koff.to_le_bytes());
        out.extend_from_slice(&klen.to_le_bytes());
        start = end;
        koff = koff.checked_add(klen).ok_or_else(bad)?;
    }
    for (k, _) in &blocks {
        out.extend_from_slice(k.as_bytes());
    }
    for (_, b) in blocks {
        out.extend(b);
        out.push(b'}');
    }
    Ok(out)
}

/// A validated block index.
#[derive(Debug, Clone)]
pub(crate) struct Index {
    /// First key of each block, strictly increasing.
    keys: Vec<String>,
    /// Block spans in the segment (absolute offsets).
    spans: Vec<(u64, u64)>,
}

impl Index {
    /// Parses and validates the header and index from the segment's first bytes (`head` must hold at least
    /// [`Index::needed`] bytes); `seg_len` is the whole segment's length.
    fn parse(head: &[u8], seg_len: u64, max_blocks: usize, max_key: usize) -> Result<Index, String> {
        let (n, k) = header(head, max_blocks, max_key)?;
        let idx_end = HEADER + n * ENTRY;
        let keys_end = idx_end + k;
        if head.len() < keys_end {
            return Err(bad());
        }
        let blocks_at = keys_end as u64;
        let (mut keys, mut spans) = (Vec::with_capacity(n), Vec::with_capacity(n));
        let (mut want_start, mut want_koff) = (0u64, 0usize);
        for i in 0..n {
            let e = &head[HEADER + i * ENTRY..HEADER + (i + 1) * ENTRY];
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
            want_start = end;
            want_koff = kend;
        }
        if want_koff != k || blocks_at.checked_add(want_start) != Some(seg_len) {
            return Err(bad());
        }
        Ok(Index { keys, spans })
    }

    /// Bytes of header + index + keys, from the header's first 16 bytes.
    fn needed(head16: &[u8], max_blocks: usize, max_key: usize) -> Result<usize, String> {
        let (n, k) = header(head16, max_blocks, max_key)?;
        Ok(HEADER + n * ENTRY + k)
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

/// Checks the magic and returns (block count, key bytes), both capped.
fn header(b: &[u8], max_blocks: usize, max_key: usize) -> Result<(usize, usize), String> {
    if b.len() < HEADER || &b[..8] != KB_MAGIC {
        return Err(bad());
    }
    let n = u32::from_le_bytes(b[8..12].try_into().map_err(|_| bad())?) as usize;
    let k = u32::from_le_bytes(b[12..16].try_into().map_err(|_| bad())?) as usize;
    // SECURITY: counts are capped before any allocation sized by them (CWE-400, CWE-770).
    if n > max_blocks || k > n.saturating_mul(max_key) {
        return Err(bad());
    }
    Ok((n, k))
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
        out.extend(parse_block::<V>(&ix, i, b.get(s..e).ok_or_else(bad)?)?);
    }
    Ok(out)
}

/// Reads and validates the index of a keyed-blocks segment (only the chunks holding it are read and checked).
///
/// # Errors
/// A chunk that does not match its hash, or a malformed header / index.
pub(crate) fn read_index(seg: &LazySegment, max_blocks: usize, max_key: usize) -> Result<Index, String> {
    let head16 = seg.read(0, HEADER.min(seg.len() as usize) as u64)?;
    let need = Index::needed(&head16, max_blocks, max_key)? as u64;
    if need > seg.len() {
        return Err(bad());
    }
    Index::parse(&seg.read(0, need)?, seg.len(), max_blocks, max_key)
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
    let mut m = parse_block::<V>(ix, i, &seg.read(s, e)?)?;
    Ok(m.remove(key))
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

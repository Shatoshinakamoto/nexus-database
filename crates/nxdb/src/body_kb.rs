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
//          NXDB-58.3b (KB3, "NXDBKB3\n", used by the code index): the KB2 header, index and hashes, with each block
//            u32 n | n x (u32 key length, u32 value length) | the n keys back to back | the n JSON values
//          so a keyed read finds its key by binary search in the block's table and parses only that value (a KB2
//          read skims every value of its block: 16 KiB blocks made each code-index read 2x slower than SQLite's).
//          Blocks are filled in key order until the next pair would pass the target (KB_BLOCK_TARGET bytes, or the
//          caller's for KB3; a block always holds at least one pair), so the same map always gives the same bytes.
//          NXDB-58.3c: `has_keys` answers which of many keys a segment holds from the key tables alone, and
//          `merge_tabled` writes a KB3 segment's pairs minus dropped keys plus added ones, writing every old block
//          that loses and gains nothing back as it is with its hash (the code index delta fold), so a fold that
//          changes a few files rewrites a few blocks.
// Inputs:  segment bytes from a chunk-verified checkpoint (still untrusted: a well-formed file can be hostile).
// Outputs: the whole map, or one key's value.
// Security: the header and index are validated before use: magic, counts against caps and the bytes present,
//           spans contiguous from 0 to the end of the blocks area, key offsets contiguous, keys UTF-8, 1..=max_key
//           bytes and strictly increasing (CWE-20, CWE-125, CWE-190 via checked arithmetic, CWE-400). Every byte
//           used is checked by SHA-256 against a hash from the verified manifest (NIST SI-7, CWE-345): through its
//           partition chunk, or (KB2) the index against the manifest attribute and each block against its index
//           entry; a whole-segment decode also checks every KB2 block hash. A block must start with its index key
//           and hold only keys below the next block's first key, so a lookup can never be answered by another
//           block. KB3 key tables must tile their block exactly (no hidden or overlapping bytes) with the same key
//           order rules. The caller re-checks every value (faculty rules). No unsafe code.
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
/// Magic of KB3 (NXDB-58.3b): the KB2 index, with blocks that carry a binary key table, so a keyed read checks the
/// block's hash and then parses only the one value it needs (KB2 skims every value of the block).
pub(crate) const KB_MAGIC_V3: &[u8; 8] = b"NXDBKB3\n";
/// Magic of KB4 (NXDB-58.11b): KB3 blocks behind a two-level index (a top index of pages, each page the index of
/// up to [`PAGE_BLOCKS`] blocks), so a keyed read after a fresh open hashes the top, one page and one block instead of
/// the whole block index.
pub(crate) const KB_MAGIC_V4: &[u8; 8] = b"NXDBKB4\n";
/// KB4: blocks per index page written.
const PAGE_BLOCKS: usize = 32;
/// KB4: most blocks a page may list when read (a sanity cap above what this code writes; CWE-400).
const MAX_PAGE_BLOCKS: usize = 1024;
/// KB4: bytes a block is filled to before the next one starts (one pair may make a block larger). Smaller than
/// KB2's: with a key table, a keyed read's cost is the bytes it hashes.
pub(crate) const KB4_BLOCK_TARGET: usize = 2048;
/// Segment attribute holding the hex SHA-256 of a KB2 or KB3 segment's header + index + keys.
pub(crate) const KB_INDEX_ATTR: &str = "kb_index_sha256";
/// Bytes a block is filled to before the next one starts (one pair may make a block larger).
#[cfg(test)]
pub(crate) const KB_BLOCK_TARGET: usize = 4096;
/// Header bytes: magic, block count, key bytes.
const HEADER: usize = 16;
/// Index entry bytes: KB1, KB2.
const ENTRY_V1: usize = 24;
const ENTRY: usize = 56;

fn bad() -> String {
    "keyed blocks malformed".to_string()
}

/// NXDB-58.5e: most keys a keyed faculty tracks as changed between two checkpoints (as the trails' `MAX_DIRTY`).
/// Past this nothing is tracked until the next fold, so the faculty is left out of the tail index (memory and the
/// size of one index write stay bounded, CWE-400).
pub(crate) const MAX_CHANGED: usize = 1 << 15;

/// NXDB-58.5e: the keys of a keyed faculty (competence, waits, done criteria) changed since the checkpoint it was
/// decoded from (or the last fold), each with how many values were appended to it (saturating), for the tail
/// index of `body.tail`. Two faculties with the same state are equal whatever their history, so equality ignores
/// it.
#[derive(Debug, Default, Clone)]
pub(crate) struct Changed {
    keys: BTreeMap<String, usize>,
    /// More than [`MAX_CHANGED`] keys: nothing is held until [`Changed::reset`].
    over: bool,
}

impl PartialEq for Changed {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Changed {
    /// One value was appended to (or set at) `key`.
    pub(crate) fn note(&mut self, key: &str) {
        if self.over {
            return;
        }
        if let Some(n) = self.keys.get_mut(key) {
            *n = n.saturating_add(1);
            return;
        }
        if self.keys.len() >= MAX_CHANGED {
            *self = Changed {
                over: true,
                ..Changed::default()
            };
            return;
        }
        self.keys.insert(key.to_string(), 1);
    }

    /// The changed keys with their appended counts; `None` when more than [`MAX_CHANGED`] changed.
    pub(crate) fn keys(&self) -> Option<&BTreeMap<String, usize>> {
        (!self.over).then_some(&self.keys)
    }

    /// Nothing changed (after a fold: the checkpoint now holds the state).
    pub(crate) fn reset(&mut self) {
        *self = Changed::default();
    }
}

/// Encodes `map` as keyed blocks.
///
/// # Errors
/// A value that does not encode, or sizes past the 32-bit index fields.
#[cfg(test)]
pub(crate) fn encode<V: Serialize>(map: &BTreeMap<String, V>) -> Result<Vec<u8>, String> {
    encode_version(map, 2, &|_| false, KB_BLOCK_TARGET)
}

/// As [`encode`], with the entries whose key `alone` names each in a block of its own (NXDB-58.11: the trails
/// counts are read on every keyed recall after a waiting touch, and a block of one small entry checks and parses in
/// about a microsecond instead of a 4 KiB block's ~7). Readers need nothing new: a block is a block.
#[cfg(test)]
pub(crate) fn encode_split<V: Serialize>(
    map: &BTreeMap<String, V>,
    alone: &dyn Fn(&str) -> bool,
) -> Result<Vec<u8>, String> {
    encode_version(map, 2, alone, KB_BLOCK_TARGET)
}

/// Encodes `map` as KB3 (NXDB-58.3b): KB2's header and index, blocks filled to `target` bytes (a large map read one
/// key at a time after a fresh open pays for its whole block index first, so bigger blocks mean a smaller index to
/// read and check; the code index uses 16 KiB), each block
///
/// ```text
/// u32 n | n x (u32 key length, u32 value length) | the n keys back to back | the n JSON values back to back
/// ```
///
/// (little-endian; keys ascending, the first the block's index key).
///
/// # Errors
/// A value that does not encode, or sizes past the 32-bit fields.
pub(crate) fn encode_tabled<V: Serialize>(map: &BTreeMap<String, V>, target: usize) -> Result<Vec<u8>, String> {
    encode_tabled_grouped(map, target, &|k| k)
}

/// As [`encode_tabled`], keeping each run of keys that share a `group` (contiguous in key order) in one block when
/// it fits a block: a run that would not fit what is left of the current block starts a new one, and a run larger
/// than a block starts a new block and is split as usual (NXDB-58.3b: the code index keeps a file's record and all
/// its symbols in one block, so an outline reads one block). Readers need nothing new: a block is a block.
///
/// # Errors
/// As [`encode_tabled`].
pub(crate) fn encode_tabled_grouped<V: Serialize>(
    map: &BTreeMap<String, V>,
    target: usize,
    group: &dyn Fn(&str) -> &str,
) -> Result<Vec<u8>, String> {
    let enc = |r: serde_json::Result<Vec<u8>>| r.map_err(|_| "cannot encode keyed blocks".to_string());
    let keys: Vec<&str> = map.keys().map(String::as_str).collect();
    let mut vals: Vec<Vec<u8>> = Vec::with_capacity(map.len());
    for v in map.values() {
        vals.push(enc(serde_json::to_vec(v))?);
    }
    tabled_blocks(&keys, vals, target, group)
}

/// NXDB-58.3c: as [`encode_tabled_grouped`], for values already encoded as JSON: each value's bytes are written as
/// they are (the code index delta fold passes values it encoded with `serde_json::to_vec`, or copied from a block
/// that passed its hash check, so a fold never parses or rebuilds the values it keeps).
///
/// # Errors
/// Sizes past the 32-bit fields.
pub(crate) fn encode_tabled_raw(
    map: &BTreeMap<String, Vec<u8>>,
    target: usize,
    group: &dyn Fn(&str) -> &str,
) -> Result<Vec<u8>, String> {
    let keys: Vec<&str> = map.keys().map(String::as_str).collect();
    let vals: Vec<&[u8]> = map.values().map(Vec::as_slice).collect();
    tabled_blocks(&keys, vals, target, group)
}

/// KB3 segment of `keys` (ascending) and their encoded values, grouped as [`encode_tabled_grouped`] says.
fn tabled_blocks<B: AsRef<[u8]>>(
    keys: &[&str],
    vals: Vec<B>,
    target: usize,
    group: &dyn Fn(&str) -> &str,
) -> Result<Vec<u8>, String> {
    write_segment(tabled_fill(keys, vals, target, group)?, 3)
}

/// KB3 blocks (first key, block bytes) of `keys` (ascending) and their encoded values, grouped as
/// [`encode_tabled_grouped`] says.
fn tabled_fill<'k, B: AsRef<[u8]>>(
    keys: &[&'k str],
    vals: Vec<B>,
    target: usize,
    group: &dyn Fn(&str) -> &str,
) -> Result<Vec<(&'k str, Vec<u8>)>, String> {
    let target = target.max(64);
    let starts = |i: usize| i == 0 || group(keys[i - 1]) != group(keys[i]);
    // Bytes of entry i and the rest of its run after it (computed from the end).
    let mut run = vec![0usize; keys.len()];
    for i in (0..keys.len()).rev() {
        let rest = if i + 1 < keys.len() && !starts(i + 1) {
            run[i + 1]
        } else {
            0
        };
        run[i] = 8 + keys[i].len() + vals[i].as_ref().len() + rest;
    }
    // One block being filled: (first key, entries (key, value bytes), bytes so far).
    type Fill<'a, B> = (&'a str, Vec<(&'a str, B)>, usize);
    let mut blocks: Vec<Fill<'k, B>> = Vec::new();
    for (i, (k, val)) in keys.iter().copied().zip(vals).enumerate() {
        let add = 8 + k.len() + val.as_ref().len();
        let fits = |size: usize| size + add <= target && !(starts(i) && size + run[i] > target);
        match blocks.last_mut() {
            Some((_, e, size)) if fits(*size) => {
                e.push((k, val));
                *size += add;
            }
            _ => blocks.push((k, vec![(k, val)], 4 + add)),
        }
    }
    blocks
        .into_iter()
        .map(|(first, entries, _)| Ok((first, tabled_block(&entries)?)))
        .collect()
}

/// NXDB-58.3c: the KB3 segment holding the pairs of `seg` whose keys `drop` does not take, plus `add` (an added key
/// replaces a kept one), as a code index delta fold needs it: an old block that loses no key and gains none is
/// written back as it is, with its hash from the verified index (neither parsed into values nor hashed again);
/// the pairs of the other old blocks and the added pairs between them are grouped into new blocks as
/// [`encode_tabled_raw`] groups them. A fold that changes a few files then rewrites a few blocks, not every value.
///
/// # Errors
/// A segment that is not KB3 with block hashes; an old block that does not verify or whose table is malformed; a
/// new block's first key longer than `max_key` (the reader would refuse the index); sizes past the 32-bit fields.
///
/// # Security
/// Every old block is checked against its SHA-256 in the verified index before any byte of it is used, copied or
/// parsed (NIST SI-7, CWE-345), and its key table is validated as for a keyed read (CWE-20, CWE-125); a block
/// written back keeps that same hash, and every new block gets the SHA-256 of its new bytes.
pub(crate) fn merge_tabled(
    seg: &LazySegment,
    ix: &Index,
    drop: &dyn Fn(&str) -> bool,
    add: &BTreeMap<String, Vec<u8>>,
    target: usize,
    group: &dyn Fn(&str) -> &str,
    max_key: usize,
) -> Result<Vec<u8>, String> {
    let hashes = ix.hashes.as_ref().filter(|_| ix.tabled).ok_or_else(bad)?;
    let n = ix.len();
    // The whole blocks area in one read (one system call); each block is checked against its own hash below.
    let (from, to) = (ix.spans.first().map_or(0, |s| s.0), ix.spans.last().map_or(0, |s| s.1));
    let area = if n == 0 {
        Vec::new()
    } else {
        seg.read_unverified(from, to)?
    };
    let mut out: Vec<OutBlock> = Vec::new();
    // Pairs waiting to be grouped into new blocks (keys ascending).
    let mut keys: Vec<&str> = Vec::new();
    let mut vals: Vec<&[u8]> = Vec::new();
    // Groups the waiting pairs into new blocks, each hashed.
    let flush = |keys: &mut Vec<&str>, vals: &mut Vec<&[u8]>, out: &mut Vec<OutBlock>| -> Result<(), String> {
        for (k, b) in tabled_fill(keys, std::mem::take(vals), target, group)? {
            if k.len() > max_key {
                return Err(bad());
            }
            let h: [u8; 32] = Sha256::digest(&b).into();
            out.push((k.to_string().into(), std::borrow::Cow::Owned(b), h));
        }
        keys.clear();
        Ok(())
    };
    let mut adds = add.iter().peekable();
    for (i, &(s, e)) in ix.spans.iter().enumerate() {
        let b = area.get((s - from) as usize..(e - from) as usize).ok_or_else(bad)?;
        ix.check_block(i, b)?;
        let t = table(ix, i, b)?;
        // Added keys in this block's range: below the next block's first key (block 0 also takes any before it).
        let next = ix.key_get(i + 1);
        let mut new_here: Vec<(&str, &[u8])> = Vec::new();
        while let Some((k, v)) = adds.next_if(|(k, _)| next.is_none_or(|nx| k.as_str() < nx)) {
            new_here.push((k.as_str(), v.as_slice()));
        }
        // Keys are UTF-8 (checked by `table`).
        let old: Vec<(&str, &[u8])> = t
            .into_iter()
            .map(|(k, v)| (std::str::from_utf8(&b[k]).unwrap_or_default(), &b[v]))
            .collect();
        if new_here.is_empty() && !old.iter().any(|(k, _)| drop(k)) {
            flush(&mut keys, &mut vals, &mut out)?;
            out.push((ix.key(i).into(), std::borrow::Cow::Borrowed(b), hashes[i]));
            continue;
        }
        // Merge the kept old pairs with the added ones (both ascending; an added key wins over an equal old one).
        let mut kept = old.into_iter().filter(|(k, _)| !drop(k)).peekable();
        let mut added = new_here.into_iter().peekable();
        loop {
            let take_added = match (kept.peek(), added.peek()) {
                (None, None) => break,
                (Some(_), None) => false,
                (None, Some(_)) => true,
                (Some((ko, _)), Some((ka, _))) => ka <= ko,
            };
            let (k, v) = if take_added {
                let p = added.next().ok_or_else(bad)?;
                kept.next_if(|(ko, _)| *ko == p.0);
                p
            } else {
                kept.next().ok_or_else(bad)?
            };
            keys.push(k);
            vals.push(v);
        }
    }
    for (k, v) in adds {
        keys.push(k.as_str());
        vals.push(v.as_slice());
    }
    flush(&mut keys, &mut vals, &mut out)?;
    assemble(out, 3)
}

/// Encodes `map` as KB2 (`version` 2) or KB1 (1); since NXDB-58.11b only tests write them (old segments still read).
#[cfg(test)]
fn encode_version<V: Serialize>(
    map: &BTreeMap<String, V>,
    version: u8,
    alone: &dyn Fn(&str) -> bool,
    target: usize,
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
            Some((_, b)) if !solo && !closed && b.len() + pair.len() + 2 <= target => {
                b.push(b',');
                b.extend(pair);
            }
            _ => {
                let mut b = Vec::with_capacity(target);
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
    write_segment(blocks, version)
}

/// Header, index (with block hashes from KB2 on), first keys and blocks of a keyed-blocks segment.
fn write_segment(blocks: Vec<(&str, Vec<u8>)>, version: u8) -> Result<Vec<u8>, String> {
    let blocks = blocks
        .into_iter()
        .map(|(k, b)| {
            let h: [u8; 32] = Sha256::digest(&b).into();
            (std::borrow::Cow::Borrowed(k), std::borrow::Cow::Owned(b), h)
        })
        .collect();
    assemble(blocks, version)
}

/// A block to write: first key, bytes, SHA-256 of the bytes.
type OutBlock<'a> = (std::borrow::Cow<'a, str>, std::borrow::Cow<'a, [u8]>, [u8; 32]);

/// [`write_segment`] with each block's SHA-256 given (KB1 writes none).
fn assemble(blocks: Vec<OutBlock>, version: u8) -> Result<Vec<u8>, String> {
    let v2 = version >= 2;
    let n = u32::try_from(blocks.len()).map_err(|_| bad())?;
    let key_bytes: usize = blocks.iter().map(|(k, _, _)| k.len()).sum();
    let entry = if v2 { ENTRY } else { ENTRY_V1 };
    let mut out = Vec::with_capacity(HEADER + blocks.len() * entry + key_bytes);
    out.extend_from_slice(match version {
        4 => KB_MAGIC_V4,
        3 => KB_MAGIC_V3,
        2 => KB_MAGIC,
        _ => KB_MAGIC_V1,
    });
    out.extend_from_slice(&n.to_le_bytes());
    out.extend_from_slice(&u32::try_from(key_bytes).map_err(|_| bad())?.to_le_bytes());
    let (mut start, mut koff) = (0u64, 0u32);
    for (k, b, h) in &blocks {
        let end = start + b.len() as u64;
        let klen = u32::try_from(k.len()).map_err(|_| bad())?;
        out.extend_from_slice(&start.to_le_bytes());
        out.extend_from_slice(&end.to_le_bytes());
        out.extend_from_slice(&koff.to_le_bytes());
        out.extend_from_slice(&klen.to_le_bytes());
        if v2 {
            out.extend_from_slice(h);
        }
        start = end;
        koff = koff.checked_add(klen).ok_or_else(bad)?;
    }
    for (k, _, _) in &blocks {
        out.extend_from_slice(k.as_bytes());
    }
    for (_, b, _) in &blocks {
        out.extend_from_slice(b);
    }
    Ok(out)
}

/// The hex SHA-256 of a KB2 or KB3 segment's header + index + keys, or of a KB4 segment's header + top index + top
/// keys (the writer stores it as the segment's [`KB_INDEX_ATTR`]); `None` for anything else.
pub(crate) fn index_digest(b: &[u8]) -> Option<String> {
    let m = b.get(..8)?;
    if m != &KB_MAGIC[..] && m != &KB_MAGIC_V3[..] && m != &KB_MAGIC_V4[..] {
        return None;
    }
    let need = Index::needed(b, usize::MAX, usize::MAX).ok()?;
    Some(crate::partition::hex(&Sha256::digest(b.get(..need)?)))
}

/// A validated block index.
#[derive(Debug, Clone)]
pub(crate) struct Index {
    /// The first keys of the blocks, back to back (the segment's key area, validated UTF-8): one allocation for
    /// all of them instead of one per block (NXDB-58.3b: a code index has hundreds of blocks per segment).
    key_area: String,
    /// Byte range of each block's first key in `key_area`; keys strictly increasing.
    key_at: Vec<(u32, u32)>,
    /// Block spans in the segment (absolute offsets).
    spans: Vec<(u64, u64)>,
    /// KB2: each block's SHA-256 (KB1: none; its blocks are checked through their chunks).
    hashes: Option<Vec<[u8; 32]>>,
    /// KB3: blocks carry a binary key table.
    tabled: bool,
    /// KB4 page: the first key of the block after this page's last (the next page's first key), so the last block's
    /// keys are bounded as every other block's are. `None` elsewhere.
    after: Option<String>,
    /// KB4 top index: these "blocks" are pages; the pages are read and checked on first use.
    paged: Option<Paged>,
}

/// KB4: what a top index needs to read its pages (NXDB-58.11b).
#[derive(Debug, Clone)]
struct Paged {
    /// Absolute offset of the blocks area (block spans in pages are relative to it).
    blocks_at: u64,
    /// Segment length (the blocks area ends there).
    seg_len: u64,
    /// Longest key allowed.
    max_key: usize,
    /// Each page, read, checked and parsed on first use (a failure stays a failure).
    pages: Vec<std::sync::OnceLock<Result<std::sync::Arc<Index>, String>>>,
}

impl Index {
    /// Parses and validates the header and index from the segment's first bytes (`head` must hold at least
    /// [`Index::needed`] bytes); `seg_len` is the whole segment's length.
    fn parse(head: &[u8], seg_len: u64, max_blocks: usize, max_key: usize) -> Result<Index, String> {
        let (n, k, version) = header(head, max_blocks, max_key)?;
        let v2 = version >= 2;
        let entry = if v2 { ENTRY } else { ENTRY_V1 };
        let idx_end = HEADER + n * entry;
        let keys_end = idx_end + k;
        if head.len() < keys_end {
            return Err(bad());
        }
        let blocks_at = keys_end as u64;
        // SECURITY: the key area is validated as UTF-8 once; each key must also start and end on a character
        // boundary (checked by `str::get` below), so every key is valid UTF-8 on its own (CWE-20).
        let key_area = std::str::from_utf8(&head[idx_end..keys_end]).map_err(|_| bad())?;
        let (mut key_at, mut spans) = (Vec::with_capacity(n), Vec::with_capacity(n));
        let mut prev: Option<&str> = None;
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
            let key = key_area.get(koff..kend).ok_or_else(bad)?;
            if prev.is_some_and(|p| p >= key) {
                return Err(bad());
            }
            prev = Some(key);
            let abs = (
                blocks_at.checked_add(start).ok_or_else(bad)?,
                blocks_at.checked_add(end).ok_or_else(bad)?,
            );
            // kend <= k, a u32 header field, so both offsets fit in u32.
            key_at.push((koff as u32, kend as u32));
            spans.push(abs);
            if let Some(h) = hashes.as_mut() {
                h.push(e[24..56].try_into().map_err(|_| bad())?);
            }
            want_start = end;
            want_koff = kend;
        }
        let end = blocks_at.checked_add(want_start).ok_or_else(bad)?;
        // KB4: the spans tile the pages area, which the blocks area follows; elsewhere they tile to the segment end.
        if want_koff != k || (version == 4 && end > seg_len) || (version != 4 && end != seg_len) {
            return Err(bad());
        }
        let paged = (version == 4).then(|| Paged {
            blocks_at: end,
            seg_len,
            max_key,
            pages: (0..n).map(|_| std::sync::OnceLock::new()).collect(),
        });
        Ok(Index {
            key_area: key_area.to_string(),
            key_at,
            spans,
            hashes,
            tabled: version >= 3,
            after: None,
            paged,
        })
    }

    /// KB4: page `p` of this top index (the index of its blocks), read, checked and parsed on first use.
    ///
    /// # Security
    /// The page's bytes are used only when their SHA-256 matches this verified top index (NIST SI-7, CWE-345); the
    /// page is validated by [`parse_page`] before use.
    fn page(&self, seg: &LazySegment, p: usize) -> Result<std::sync::Arc<Index>, String> {
        let pg = self.paged.as_ref().ok_or_else(bad)?;
        let cell = pg.pages.get(p).ok_or_else(bad)?;
        cell.get_or_init(|| {
            let b = read_block(seg, self, p)?;
            parse_page(&b, pg, self.key(p), self.key_get(p + 1)).map(std::sync::Arc::new)
        })
        .clone()
    }

    /// Bytes of header + index + keys, from the header's first 16 bytes.
    fn needed(head16: &[u8], max_blocks: usize, max_key: usize) -> Result<usize, String> {
        let (n, k, version) = header(head16, max_blocks, max_key)?;
        let entry = if version >= 2 { ENTRY } else { ENTRY_V1 };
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

    /// The first key of block `i` (`i` < number of blocks).
    fn key(&self, i: usize) -> &str {
        let (a, b) = self.key_at[i];
        &self.key_area[a as usize..b as usize]
    }

    /// The first key of block `i`, `None` past the last block (a KB4 page: the next page's first key just past its
    /// last block).
    fn key_get(&self, i: usize) -> Option<&str> {
        match i.cmp(&self.key_at.len()) {
            std::cmp::Ordering::Less => Some(self.key(i)),
            std::cmp::Ordering::Equal => self.after.as_deref(),
            std::cmp::Ordering::Greater => None,
        }
    }

    /// Number of blocks.
    fn len(&self) -> usize {
        self.key_at.len()
    }

    /// An index over first keys `keys` with no spans (unit tests of the block parsers).
    #[cfg(test)]
    fn for_test(keys: &[&str], tabled: bool) -> Index {
        let mut key_area = String::new();
        let mut key_at = Vec::new();
        for k in keys {
            let a = key_area.len() as u32;
            key_area.push_str(k);
            key_at.push((a, key_area.len() as u32));
        }
        Index {
            key_area,
            key_at,
            spans: vec![(0, 0); keys.len()],
            hashes: None,
            tabled,
            after: None,
            paged: None,
        }
    }

    /// The block that would hold `key` (the last block whose first key is <= `key`).
    fn block_of(&self, key: &str) -> Option<usize> {
        match self
            .key_at
            .binary_search_by(|&(a, b)| self.key_area[a as usize..b as usize].cmp(key))
        {
            Ok(i) => Some(i),
            Err(0) => None,
            Err(i) => Some(i - 1),
        }
    }

    #[cfg(test)]
    pub(crate) fn blocks(&self) -> usize {
        self.len()
    }
}

/// Checks the magic and returns (block count, key bytes, version 1..=4; KB4: page count, top key bytes), counts
/// capped.
fn header(b: &[u8], max_blocks: usize, max_key: usize) -> Result<(usize, usize, u8), String> {
    if b.len() < HEADER {
        return Err(bad());
    }
    let version = match &b[..8] {
        m if m == KB_MAGIC_V4 => 4,
        m if m == KB_MAGIC_V3 => 3,
        m if m == KB_MAGIC => 2,
        m if m == KB_MAGIC_V1 => 1,
        _ => return Err(bad()),
    };
    let n = u32::from_le_bytes(b[8..12].try_into().map_err(|_| bad())?) as usize;
    let k = u32::from_le_bytes(b[12..16].try_into().map_err(|_| bad())?) as usize;
    // SECURITY: counts are capped before any allocation sized by them (CWE-400, CWE-770).
    if n > max_blocks || k > n.saturating_mul(max_key) {
        return Err(bad());
    }
    Ok((n, k, version))
}

/// KB3: the validated key table of block `i`: each entry's key and value byte ranges in `bytes`.
///
/// # Security
/// The table must tile the block exactly (count, then n length pairs, then the keys, then the values, ending at the
/// block's end: no hidden or overlapping bytes), with checked arithmetic (CWE-125, CWE-190); keys UTF-8, strictly
/// increasing, the first equal to the index key and all below the next block's first key, so a lookup can never be
/// answered by another block (CWE-20). The block's hash was checked before (NIST SI-7).
#[allow(clippy::type_complexity)]
fn table(ix: &Index, i: usize, bytes: &[u8]) -> Result<Vec<(std::ops::Range<usize>, std::ops::Range<usize>)>, String> {
    let rd = |at: usize| -> Result<usize, String> {
        let b = bytes.get(at..at.checked_add(4).ok_or_else(bad)?).ok_or_else(bad)?;
        Ok(u32::from_le_bytes(b.try_into().map_err(|_| bad())?) as usize)
    };
    let n = rd(0)?;
    // SECURITY: the count is bounded by the bytes present before any allocation (CWE-400, CWE-770).
    if n == 0 || n > (bytes.len() - 4) / 8 {
        return Err(bad());
    }
    let mut lens = Vec::with_capacity(n);
    let (mut kt, mut vt) = (0usize, 0usize);
    for j in 0..n {
        let (kl, vl) = (rd(4 + 8 * j)?, rd(8 + 8 * j)?);
        if kl == 0 {
            return Err(bad());
        }
        kt = kt.checked_add(kl).ok_or_else(bad)?;
        vt = vt.checked_add(vl).ok_or_else(bad)?;
        lens.push((kl, vl));
    }
    let keys_at = 4 + 8 * n;
    let vals_at = keys_at.checked_add(kt).ok_or_else(bad)?;
    if vals_at.checked_add(vt) != Some(bytes.len()) {
        return Err(bad());
    }
    let (mut ko, mut vo) = (keys_at, vals_at);
    let mut out = Vec::with_capacity(n);
    let mut prev: Option<&[u8]> = None;
    for (kl, vl) in lens {
        let key = &bytes[ko..ko + kl];
        std::str::from_utf8(key).map_err(|_| bad())?;
        let in_order = match prev {
            None => key == ix.key(i).as_bytes(),
            Some(p) => p < key,
        };
        if !in_order || ix.key_get(i + 1).is_some_and(|nx| key >= nx.as_bytes()) {
            return Err(bad());
        }
        prev = Some(key);
        out.push((ko..ko + kl, vo..vo + vl));
        ko += kl;
        vo += vl;
    }
    Ok(out)
}

/// KB3: the value of `key` in block `i`, only that value parsed.
fn tabled_one<V: DeserializeOwned>(ix: &Index, i: usize, bytes: &[u8], key: &str) -> Result<Option<V>, String> {
    let t = table(ix, i, bytes)?;
    match t.binary_search_by(|(k, _)| bytes[k.clone()].cmp(key.as_bytes())) {
        Ok(j) => Ok(Some(serde_json::from_slice(&bytes[t[j].1.clone()]).map_err(|_| bad())?)),
        Err(_) => Ok(None),
    }
}

/// KB3: the pairs of block `i` whose key starts with `prefix`, and whether a key past them was seen.
#[allow(clippy::type_complexity)]
fn tabled_prefix<V: DeserializeOwned>(
    ix: &Index,
    i: usize,
    bytes: &[u8],
    prefix: &str,
) -> Result<(Vec<(String, V)>, bool), String> {
    let (mut found, mut past) = (Vec::new(), false);
    for (k, v) in table(ix, i, bytes)? {
        let key = std::str::from_utf8(&bytes[k]).map_err(|_| bad())?;
        if key.starts_with(prefix) {
            found.push((key.to_string(), serde_json::from_slice(&bytes[v]).map_err(|_| bad())?));
        } else if key > prefix {
            past = true;
        }
    }
    Ok((found, past))
}

/// Parses block `i` and checks its keys lie in [first key of i, first key of i + 1).
fn parse_block<V: DeserializeOwned>(ix: &Index, i: usize, bytes: &[u8]) -> Result<BTreeMap<String, V>, String> {
    if ix.tabled {
        let mut m = BTreeMap::new();
        for (k, v) in table(ix, i, bytes)? {
            let key = std::str::from_utf8(&bytes[k]).map_err(|_| bad())?.to_string();
            m.insert(key, serde_json::from_slice(&bytes[v]).map_err(|_| bad())?);
        }
        return Ok(m);
    }
    let m: BTreeMap<String, V> = serde_json::from_slice(bytes).map_err(|_| bad())?;
    let first_ok = m.keys().next().is_some_and(|k| k == ix.key(i));
    let last_ok = match (m.keys().next_back(), ix.key_get(i + 1)) {
        (Some(last), Some(next)) => last.as_str() < next,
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
    if ix.tabled {
        return tabled_one(ix, i, bytes, key);
    }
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
            first: ix.key(i),
            next: ix.key_get(i + 1),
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
    if let Some(pg) = &ix.paged {
        // KB4: every page checked and parsed, every block of every page; the blocks must tile the blocks area in
        // page order (a keyed read relies on each page alone, a whole decode on all of them; CWE-20).
        let (mut want, mut total) = (pg.blocks_at, 0usize);
        for (p, &(s, e)) in ix.spans.iter().enumerate() {
            let bytes = b.get(to_usize(s)?..to_usize(e)?).ok_or_else(bad)?;
            ix.check_block(p, bytes)?;
            let page = parse_page(bytes, pg, ix.key(p), ix.key_get(p + 1))?;
            total = total.checked_add(page.len()).ok_or_else(bad)?;
            if total > max_blocks {
                return Err(bad());
            }
            for (i, &(s, e)) in page.spans.iter().enumerate() {
                if s != want {
                    return Err(bad());
                }
                want = e;
                let block = b.get(to_usize(s)?..to_usize(e)?).ok_or_else(bad)?;
                page.check_block(i, block)?;
                out.extend(parse_block::<V>(&page, i, block)?);
            }
        }
        if want != b.len() as u64 {
            return Err(bad());
        }
        return Ok(out);
    }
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

fn to_usize(x: u64) -> Result<usize, String> {
    usize::try_from(x).map_err(|_| bad())
}

/// KB4 (NXDB-58.11b): validates one index page, read from the top entry whose first key is `first` and whose
/// successor's first key is `after`.
///
/// Page layout: `u32 n | u32 k | n x (u64 start, u64 end, u32 key offset, u32 key length, 32-byte SHA-256) | k key
/// bytes`, block spans relative to the blocks area, key offsets into the page's key bytes.
///
/// # Security
/// The page must be exactly that long; n is 1..=[`MAX_PAGE_BLOCKS`] and the key bytes capped before any allocation
/// (CWE-400, CWE-770); spans contiguous, non-empty and inside the blocks area, key offsets contiguous, keys UTF-8 of
/// 1..=max_key bytes, strictly increasing, the first equal to the top entry's key and the last below the next
/// page's first key, all with checked arithmetic (CWE-20, CWE-125, CWE-190). The page's hash was checked before
/// (NIST SI-7).
fn parse_page(b: &[u8], pg: &Paged, first: &str, after: Option<&str>) -> Result<Index, String> {
    let rd = |at: usize| -> Result<usize, String> {
        let x = b.get(at..at + 4).ok_or_else(bad)?;
        Ok(u32::from_le_bytes(x.try_into().map_err(|_| bad())?) as usize)
    };
    let (n, k) = (rd(0)?, rd(4)?);
    if n == 0 || n > MAX_PAGE_BLOCKS || k > n.saturating_mul(pg.max_key) {
        return Err(bad());
    }
    let idx_end = 8 + n * ENTRY;
    if b.len() != idx_end + k {
        return Err(bad());
    }
    let key_area = std::str::from_utf8(&b[idx_end..]).map_err(|_| bad())?;
    let area = pg.seg_len.checked_sub(pg.blocks_at).ok_or_else(bad)?;
    let (mut key_at, mut spans, mut hashes) = (Vec::with_capacity(n), Vec::with_capacity(n), Vec::with_capacity(n));
    let mut prev: Option<&str> = None;
    let (mut want_start, mut want_koff) = (None::<u64>, 0usize);
    for i in 0..n {
        let e = &b[8 + i * ENTRY..8 + (i + 1) * ENTRY];
        let start = u64::from_le_bytes(e[0..8].try_into().map_err(|_| bad())?);
        let end = u64::from_le_bytes(e[8..16].try_into().map_err(|_| bad())?);
        let koff = u32::from_le_bytes(e[16..20].try_into().map_err(|_| bad())?) as usize;
        let klen = u32::from_le_bytes(e[20..24].try_into().map_err(|_| bad())?) as usize;
        if want_start.is_some_and(|w| w != start) || end <= start || end > area {
            return Err(bad());
        }
        if koff != want_koff || klen == 0 || klen > pg.max_key {
            return Err(bad());
        }
        let kend = koff.checked_add(klen).ok_or_else(bad)?;
        let key = key_area.get(koff..kend).ok_or_else(bad)?;
        let in_order = match prev {
            None => key == first,
            Some(p) => p < key,
        };
        if !in_order {
            return Err(bad());
        }
        prev = Some(key);
        key_at.push((koff as u32, kend as u32));
        spans.push((pg.blocks_at + start, pg.blocks_at + end));
        hashes.push(e[24..56].try_into().map_err(|_| bad())?);
        want_start = Some(end);
        want_koff = kend;
    }
    if want_koff != k || after.is_some_and(|a| prev.is_some_and(|p| p >= a)) {
        return Err(bad());
    }
    Ok(Index {
        key_area: key_area.to_string(),
        key_at,
        spans,
        hashes: Some(hashes),
        tabled: true,
        after: after.map(str::to_string),
        paged: None,
    })
}

/// Encodes `map` as KB4 (NXDB-58.11b): KB3 blocks of about [`KB4_BLOCK_TARGET`] bytes (a key for which `alone` is
/// true sits in a block of its own) behind a two-level index of [`PAGE_BLOCKS`] blocks per page. The same map always
/// gives the same bytes.
///
/// # Errors
/// A value that does not encode, or sizes past the 32-bit fields.
pub(crate) fn encode_paged<V: Serialize>(
    map: &BTreeMap<String, V>,
    alone: &dyn Fn(&str) -> bool,
) -> Result<Vec<u8>, String> {
    let enc = |r: serde_json::Result<Vec<u8>>| r.map_err(|_| "cannot encode keyed blocks".to_string());
    /// A block being filled: its pairs (key, value bytes; the first key is the block's), its bytes so far, and
    /// whether it is closed (it holds a key that sits alone).
    struct Fill<'a> {
        pairs: Vec<(&'a str, Vec<u8>)>,
        size: usize,
        closed: bool,
    }
    let mut fill: Vec<Fill<'_>> = Vec::new();
    for (k, v) in map {
        let v = enc(serde_json::to_vec(v))?;
        let add = 8 + k.len() + v.len();
        let solo = alone(k);
        match fill.last_mut() {
            Some(b) if !solo && !b.closed && b.size + add <= KB4_BLOCK_TARGET => {
                b.pairs.push((k.as_str(), v));
                b.size += add;
            }
            _ => fill.push(Fill {
                pairs: vec![(k.as_str(), v)],
                size: 4 + add,
                closed: solo,
            }),
        }
    }
    let blocks = fill
        .into_iter()
        .map(|b| Ok((b.pairs[0].0, tabled_block(&b.pairs)?)))
        .collect::<Result<Vec<_>, String>>()?;
    assemble_paged(blocks)
}

/// KB3 block bytes of `entries` (keys ascending): `u32 n | n x (u32 key length, u32 value length) | keys | values`.
fn tabled_block<B: AsRef<[u8]>>(entries: &[(&str, B)]) -> Result<Vec<u8>, String> {
    let size = 4 + entries
        .iter()
        .map(|(k, v)| 8 + k.len() + v.as_ref().len())
        .sum::<usize>();
    let mut b = Vec::with_capacity(size);
    b.extend_from_slice(&u32::try_from(entries.len()).map_err(|_| bad())?.to_le_bytes());
    for (k, v) in entries {
        b.extend_from_slice(&u32::try_from(k.len()).map_err(|_| bad())?.to_le_bytes());
        b.extend_from_slice(&u32::try_from(v.as_ref().len()).map_err(|_| bad())?.to_le_bytes());
    }
    for (k, _) in entries {
        b.extend_from_slice(k.as_bytes());
    }
    for (_, v) in entries {
        b.extend_from_slice(v.as_ref());
    }
    Ok(b)
}

/// KB4 segment of `blocks` (first key, KB3 block bytes; keys ascending): header, top index over the pages, top
/// keys, the pages, then the blocks.
fn assemble_paged(blocks: Vec<(&str, Vec<u8>)>) -> Result<Vec<u8>, String> {
    let u32_of = |x: usize| u32::try_from(x).map_err(|_| bad());
    let mut pages: Vec<(&str, Vec<u8>)> = Vec::with_capacity(blocks.len().div_ceil(PAGE_BLOCKS));
    let mut at = 0u64;
    for group in blocks.chunks(PAGE_BLOCKS) {
        let k: usize = group.iter().map(|(key, _)| key.len()).sum();
        let mut pb = Vec::with_capacity(8 + group.len() * ENTRY + k);
        pb.extend_from_slice(&u32_of(group.len())?.to_le_bytes());
        pb.extend_from_slice(&u32_of(k)?.to_le_bytes());
        let mut koff = 0usize;
        for (key, b) in group {
            let end = at + b.len() as u64;
            pb.extend_from_slice(&at.to_le_bytes());
            pb.extend_from_slice(&end.to_le_bytes());
            pb.extend_from_slice(&u32_of(koff)?.to_le_bytes());
            pb.extend_from_slice(&u32_of(key.len())?.to_le_bytes());
            pb.extend_from_slice(&Sha256::digest(b));
            at = end;
            koff += key.len();
        }
        for (key, _) in group {
            pb.extend_from_slice(key.as_bytes());
        }
        pages.push((group[0].0, pb));
    }
    let mut top = assemble(
        pages
            .iter()
            .map(|(k, b)| {
                let h: [u8; 32] = Sha256::digest(b).into();
                (std::borrow::Cow::Borrowed(*k), std::borrow::Cow::Borrowed(&b[..]), h)
            })
            .collect(),
        4,
    )?;
    top.reserve(blocks.iter().map(|(_, b)| b.len()).sum());
    for (_, b) in &blocks {
        top.extend_from_slice(b);
    }
    Ok(top)
}

/// Reads and validates the index of a keyed-blocks segment (only the chunks holding it are read and checked).
///
/// # Errors
/// A chunk that does not match its hash, or a malformed header / index.
///
/// With `index_sha` (the segment's [`KB_INDEX_ATTR`] from the verified manifest; KB2 and KB3), the header, index and keys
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
    let magic = head16.get(..8).ok_or_else(bad)?;
    if need > seg.len() || (magic != &KB_MAGIC[..] && magic != &KB_MAGIC_V3[..] && magic != &KB_MAGIC_V4[..]) {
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
    read_one_with(seg, ix, key, None)
}

/// NXDB-58.3b: the last block a segment's reader checked, kept to answer the next read of the same block without
/// reading and hashing it again (a code `read` asks a symbol and then its file's record, which sit in one block).
/// Holds at most one block per segment.
#[derive(Debug, Default)]
pub(crate) struct LastBlock(std::sync::Mutex<Option<(usize, std::sync::Arc<Vec<u8>>)>>);

/// As [`read_one`], served from (and remembered in) `last`.
pub(crate) fn read_one_with<V: DeserializeOwned>(
    seg: &LazySegment,
    ix: &Index,
    key: &str,
    last: Option<&LastBlock>,
) -> Result<Option<V>, String> {
    let Some(i) = ix.block_of(key) else {
        return Ok(None);
    };
    if ix.paged.is_some() {
        // KB4: `i` is a page; the key's block is found in it (its first key is the page's, so one always is).
        let page = ix.page(seg, i)?;
        let Some(j) = page.block_of(key) else {
            return Ok(None);
        };
        return parse_one::<V>(&page, j, &read_block(seg, &page, j)?, key);
    }
    parse_one::<V>(ix, i, &block(seg, ix, i, last)?, key)
}

/// NXDB-58.3c: which of `keys` the segment holds, without parsing a value: each block that could hold one of
/// them is read and checked once (keys that fall in one block share it), then KB3 answers from the block's key
/// table (KB1 / KB2 skim the block as [`parse_one`] does). `keys` must be sorted ascending and distinct.
///
/// # Errors
/// Unsorted or repeated `keys`; a block that does not verify or parse.
///
/// # Security
/// Every block used passes the same hash and key-order checks as a keyed read (NIST SI-7, CWE-345, CWE-20).
pub(crate) fn has_keys(
    seg: &LazySegment,
    ix: &Index,
    keys: &[&str],
    last: Option<&LastBlock>,
) -> Result<Vec<bool>, String> {
    // KB4 pages are not blocks: no faculty asks for keys of a paged segment, so such a call fails closed.
    if keys.windows(2).any(|w| w[0] >= w[1]) || ix.paged.is_some() {
        return Err(bad());
    }
    let mut out = vec![false; keys.len()];
    let mut j = 0;
    while j < keys.len() {
        let Some(i) = ix.block_of(keys[j]) else {
            j += 1;
            continue;
        };
        // The keys from j on that sort below the next block's first key all belong to block i (at least keys[j]).
        let end = match ix.key_get(i + 1) {
            Some(nx) => j + keys[j..].partition_point(|k| *k < nx),
            None => keys.len(),
        };
        let b = block(seg, ix, i, last)?;
        if ix.tabled {
            let t = table(ix, i, &b)?;
            for (o, k) in out[j..end].iter_mut().zip(&keys[j..end]) {
                *o = t.binary_search_by(|(r, _)| b[r.clone()].cmp(k.as_bytes())).is_ok();
            }
        } else {
            for (o, k) in out[j..end].iter_mut().zip(&keys[j..end]) {
                *o = parse_one::<serde::de::IgnoredAny>(ix, i, &b, k)?.is_some();
            }
        }
        j = end;
    }
    Ok(out)
}

/// Block `i`, from `last` when it holds that block, else read and checked (and then kept in `last`).
///
/// # Security
/// Only bytes that passed [`read_block`]'s hash check are kept, and they are kept in memory (never re-read from
/// the file unchecked), keyed by the block's number in this segment's verified, immutable index (NIST SI-7).
fn block(seg: &LazySegment, ix: &Index, i: usize, last: Option<&LastBlock>) -> Result<std::sync::Arc<Vec<u8>>, String> {
    if let Some(Ok(g)) = last.map(|l| l.0.lock()) {
        if let Some((j, b)) = g.as_ref() {
            if *j == i {
                return Ok(b.clone());
            }
        }
    }
    let b = std::sync::Arc::new(read_block(seg, ix, i)?);
    if let Some(Ok(mut g)) = last.map(|l| l.0.lock()) {
        *g = Some((i, b.clone()));
    }
    Ok(b)
}

/// Block `i`'s bytes, checked: KB2 against its hash in the (verified) index, KB1 through its chunks.
fn read_block(seg: &LazySegment, ix: &Index, i: usize) -> Result<Vec<u8>, String> {
    let (s, e) = ix.spans[i];
    if ix.hashes.is_some() {
        let b = seg.read_unverified(s, e)?;
        ix.check_block(i, &b)?;
        Ok(b)
    } else {
        seg.read(s, e)
    }
}

/// NXDB-58.3b: every key that starts with `prefix` and its value, in key order, reading the blocks that can hold
/// them one by one (each checked as in [`read_one`]); values of other keys are skipped without being built. The
/// scan stops once `max` keys are found (a caller that knows how many to expect passes that count, so the block
/// after them is not read only to see a key past them).
///
/// # Errors
/// A block that does not verify or parse, or more than `max` matching keys (CWE-400).
///
/// With `last`, a block it holds is served from it and the last block read is kept in it ([`LastBlock`]).
pub(crate) fn read_prefix<V: DeserializeOwned>(
    seg: &LazySegment,
    ix: &Index,
    prefix: &str,
    max: usize,
    last: Option<&LastBlock>,
) -> Result<Vec<(String, V)>, String> {
    // KB4 pages are not blocks: no faculty reads a prefix of a paged segment, so such a call fails closed.
    if ix.paged.is_some() {
        return Err(bad());
    }
    let mut out = Vec::new();
    let mut i = ix.block_of(prefix).unwrap_or(0);
    while i < ix.len() {
        // Keys are sorted, so the matching keys are contiguous: a block that starts past them ends the scan.
        let first = ix.key(i);
        if first > prefix && !first.starts_with(prefix) {
            break;
        }
        let (got, past) = parse_prefix::<V>(ix, i, &block(seg, ix, i, last)?, prefix)?;
        out.extend(got);
        if out.len() > max {
            return Err(bad());
        }
        if past || out.len() == max {
            break;
        }
        i += 1;
    }
    Ok(out)
}

/// The pairs of block `i` whose key starts with `prefix`, and whether a key past them was seen. Keys are checked
/// as in [`parse_one`].
#[allow(clippy::type_complexity)]
fn parse_prefix<V: DeserializeOwned>(
    ix: &Index,
    i: usize,
    bytes: &[u8],
    prefix: &str,
) -> Result<(Vec<(String, V)>, bool), String> {
    if ix.tabled {
        return tabled_prefix(ix, i, bytes, prefix);
    }
    use serde::de::{Deserializer, IgnoredAny, MapAccess, Visitor};
    struct Pre<'a, V> {
        prefix: &'a str,
        first: &'a str,
        next: Option<&'a str>,
        out: std::marker::PhantomData<V>,
    }
    impl<'de, V: DeserializeOwned> Visitor<'de> for Pre<'_, V> {
        type Value = (Vec<(String, V)>, bool);
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a keyed block")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Self::Value, A::Error> {
            use serde::de::Error;
            let mut prev: Option<std::borrow::Cow<'de, str>> = None;
            let (mut found, mut past) = (Vec::new(), false);
            while let Some(k) = m.next_key::<std::borrow::Cow<'de, str>>()? {
                // SECURITY: block keys in order and inside this block's range (CWE-20), as parse_one.
                let in_order = match &prev {
                    None => k == self.first,
                    Some(p) => **p < *k,
                };
                if !in_order || self.next.is_some_and(|n| *k >= *n) {
                    return Err(A::Error::custom("block keys out of order"));
                }
                if k.starts_with(self.prefix) {
                    let v = m.next_value::<V>()?;
                    found.push((k.to_string(), v));
                } else {
                    m.next_value::<IgnoredAny>()?;
                    past |= *k > *self.prefix;
                }
                prev = Some(k);
            }
            if prev.is_none() {
                return Err(A::Error::custom("empty block"));
            }
            Ok((found, past))
        }
    }
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let v = (&mut de)
        .deserialize_map(Pre::<V> {
            prefix,
            first: ix.key(i),
            next: ix.key_get(i + 1),
            out: std::marker::PhantomData,
        })
        .map_err(|_| bad())?;
    de.end().map_err(|_| bad())?;
    Ok(v)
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

    /// NXDB-58.3b: bigger blocks give fewer index entries; a prefix read returns exactly the keys with the
    /// prefix, across blocks, from a real partition segment; a damaged block is refused.
    #[test]
    fn prefix_reads_over_bigger_blocks() {
        let m: BTreeMap<String, Vec<u32>> = (0..400)
            .map(|i| (format!("f{:02}.rs:sym{:03}", i / 20, i % 20), vec![i as u32; 30]))
            .collect();
        let small = encode(&m).unwrap();
        let kb2 = encode_version(&m, 2, &|_| false, 16 << 10).unwrap();
        let kb3 = encode_tabled(&m, 16 << 10).unwrap();
        assert_eq!(&kb3[..8], KB_MAGIC_V3);
        for (n, big) in [kb2, kb3].into_iter().enumerate() {
            prefix_reads(&m, &small, big, n);
        }
    }

    fn prefix_reads(m: &BTreeMap<String, Vec<u32>>, small: &[u8], big: Vec<u8>, n: usize) {
        use crate::partition::{PartitionReader, PartitionWriter, SegmentKind};
        let blocks = |b: &[u8]| Index::parse(b, b.len() as u64, 10_000, 128).unwrap().blocks();
        assert!(
            blocks(&big) * 3 < blocks(small),
            "{} vs {}",
            blocks(&big),
            blocks(small)
        );
        assert_eq!(&decode_all::<Vec<u32>>(&big, 10_000, 128).unwrap(), m);
        let dir = std::env::temp_dir().join(format!("nxdb-kb-prefix-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("p.nxdbp");
        let write = |b: &[u8]| {
            let mut w = PartitionWriter::create_replacing(&p, 64 * 1024, 64 * 1024).unwrap();
            let attrs = BTreeMap::from([(KB_INDEX_ATTR.to_string(), index_digest(b).unwrap())]);
            w.add_segment("t/kb", SegmentKind::Table, attrs, &mut &b[..], b.len() as u64)
                .unwrap();
            w.finish().unwrap();
        };
        write(&big);
        let r = PartitionReader::open(&p).unwrap();
        let seg = r.lazy_segment("t/kb").unwrap();
        let sha = r.segment("t/kb").unwrap().attrs[KB_INDEX_ATTR].clone();
        let ix = read_index(&seg, 10_000, 128, Some(&sha)).unwrap();
        for f in [0, 7, 19] {
            let pre = format!("f{f:02}.rs:");
            let got: Vec<(String, Vec<u32>)> = read_prefix(&seg, &ix, &pre, 1000, None).unwrap();
            let want: Vec<(String, Vec<u32>)> = m
                .iter()
                .filter(|(k, _)| k.starts_with(&pre))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            assert_eq!(got, want, "{pre}");
        }
        assert!(
            read_prefix::<Vec<u32>>(&seg, &ix, "f05.rs:", 19, None).is_err(),
            "more than max"
        );
        assert_eq!(
            read_prefix::<Vec<u32>>(&seg, &ix, "f05.rs:", 20, None).unwrap().len(),
            20,
            "stops at max"
        );
        assert!(read_prefix::<Vec<u32>>(&seg, &ix, "zz:", 10, None).unwrap().is_empty());
        assert!(read_prefix::<Vec<u32>>(&seg, &ix, "a:", 10, None).unwrap().is_empty());
        // A flipped byte inside a block: the read that meets it fails.
        let mut bad_big = big.clone();
        let at = bad_big.windows(9).position(|w| w == b"f10.rs:sy").unwrap() + 20;
        bad_big[at] ^= 0x01;
        drop((seg, r));
        write(&bad_big);
        let r = PartitionReader::open(&p).unwrap();
        let seg = r.lazy_segment("t/kb").unwrap();
        let ix = read_index(&seg, 10_000, 128, Some(&index_digest(&bad_big).unwrap())).unwrap();
        assert!(read_prefix::<Vec<u32>>(&seg, &ix, "f10.rs:", 1000, None).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// NXDB-58.3b: KB3 round-trips, answers every key (and absent keys) as the map does, keeps KB2's index and
    /// digest, and refuses key tables that do not tile their block, keys out of order or outside the block's range.
    #[test]
    fn kb3_reads_one_value_and_refuses_bad_tables() {
        for (n, len, target) in [(1, 1, 64), (300, 5, 4096), (2000, 3, 16 << 10)] {
            let m = map(n, len);
            let b = encode_tabled(&m, target).unwrap();
            assert_eq!(&b[..8], KB_MAGIC_V3);
            assert_eq!(b, encode_tabled(&m, target).unwrap(), "same map, same bytes");
            assert_eq!(decode_all::<Vec<u32>>(&b, 10_000, 128).unwrap(), m);
            assert_eq!(index_digest(&b).unwrap().len(), 64);
            let ix = Index::parse(&b, b.len() as u64, 10_000, 128).unwrap();
            assert!(ix.tabled);
            let block = |i: usize| &b[ix.spans[i].0 as usize..ix.spans[i].1 as usize];
            for (k, v) in &m {
                let i = ix.block_of(k).unwrap();
                ix.check_block(i, block(i)).unwrap();
                assert_eq!(
                    parse_one::<Vec<u32>>(&ix, i, block(i), k).unwrap().as_ref(),
                    Some(v),
                    "{k}"
                );
            }
            let i = ix.block_of("app:00000x").unwrap();
            assert_eq!(parse_one::<Vec<u32>>(&ix, i, block(i), "app:00000x").unwrap(), None);
        }
        // Hand-built blocks against a one-block index whose key is "b" and a next block at "d".
        let ix = Index::for_test(&["b", "d"], true);
        let block = |pairs: &[(&str, &str)]| {
            let mut out = (pairs.len() as u32).to_le_bytes().to_vec();
            for (k, v) in pairs {
                out.extend((k.len() as u32).to_le_bytes());
                out.extend((v.len() as u32).to_le_bytes());
            }
            for (k, _) in pairs {
                out.extend(k.as_bytes());
            }
            for (_, v) in pairs {
                out.extend(v.as_bytes());
            }
            out
        };
        let good = block(&[("b", "[1]"), ("c", "[2]")]);
        assert_eq!(parse_one::<Vec<u32>>(&ix, 0, &good, "c").unwrap(), Some(vec![2]));
        let mut trailing = good.clone();
        trailing.push(b' ');
        let mut short = good.clone();
        short.pop();
        let mut huge_count = good.clone();
        huge_count[..4].copy_from_slice(&u32::MAX.to_le_bytes());
        let mut zero_count = good.clone();
        zero_count[..4].copy_from_slice(&0u32.to_le_bytes());
        let mut long_value = good.clone();
        long_value[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
        for (why, bad_block) in [
            ("trailing byte", trailing),
            ("short", short),
            ("count past the bytes", huge_count),
            ("no entries", zero_count),
            ("length overflow", long_value),
            ("first key not the index key", block(&[("a", "[1]")])),
            ("duplicate key", block(&[("b", "[1]"), ("b", "[2]")])),
            (
                "keys out of order",
                block(&[("b", "[1]"), ("bb", "[2]"), ("ba", "[3]")]),
            ),
            ("key in the next block", block(&[("b", "[1]"), ("d", "[2]")])),
            ("empty key", block(&[("b", "[1]"), ("", "[2]")])),
            ("not UTF-8", {
                let mut x = block(&[("b", "[1]"), ("c", "[2]")]);
                let at = 4 + 2 * 8 + 1;
                x[at] = 0xff;
                x
            }),
            ("bad JSON", block(&[("b", "[1")])),
            ("empty", Vec::new()),
        ] {
            assert!(parse_one::<Vec<u32>>(&ix, 0, &bad_block, "b").is_err(), "{why}");
            assert!(parse_block::<Vec<u32>>(&ix, 0, &bad_block).is_err(), "{why}");
        }
    }

    /// NXDB-58.3b: grouped KB3 keeps each group (here: a file's keys) in one block when it fits, splits a group
    /// larger than a block, gives the same bytes as plain KB3 when every key is its own group, and decodes the same.
    #[test]
    fn grouped_blocks_keep_a_group_together() {
        let mut m: BTreeMap<String, Vec<u32>> = BTreeMap::new();
        for f in 0..60 {
            // Files of 1..=12 keys; file 30 is larger than a block.
            let n = if f == 30 { 200 } else { 1 + f % 12 };
            m.insert(format!("f{f:02}.rs:"), vec![f]);
            for i in 0..n {
                m.insert(format!("f{f:02}.rs:sym{i:03}"), vec![f; 20]);
            }
        }
        fn group(k: &str) -> &str {
            k.split_once(':').map_or(k, |(p, _)| p)
        }
        let target = 4096;
        let b = encode_tabled_grouped(&m, target, &group).unwrap();
        assert_eq!(decode_all::<Vec<u32>>(&b, 10_000, 128).unwrap(), m);
        assert_eq!(
            encode_tabled_grouped(&m, target, &|k| k).unwrap(),
            encode_tabled(&m, target).unwrap()
        );
        let ix = Index::parse(&b, b.len() as u64, 10_000, 128).unwrap();
        for f in 0..60 {
            let first = ix.block_of(&format!("f{f:02}.rs:")).unwrap();
            let last = ix
                .block_of(&format!("f{f:02}.rs:sym{:03}", if f == 30 { 199 } else { f % 12 }))
                .unwrap();
            if f == 30 {
                assert!(last > first, "a group larger than a block is split");
            } else {
                assert_eq!(first, last, "f{f:02} sits in one block");
            }
        }
        for i in 0..ix.blocks() {
            let (s, e) = ix.spans[i];
            assert!(e - s <= target as u64, "block {i} within the target");
            // Every block starts at a group's first key, except inside the split large group.
            assert!(
                ix.key(i).ends_with(':') || ix.key(i).starts_with("f30.rs:"),
                "block {i}: {}",
                ix.key(i)
            );
        }
        assert!(ix.blocks() < 60, "small groups share blocks");
    }

    /// NXDB-58.3b: a [`LastBlock`] answers the next read of the same block from memory (the same bytes) and moves
    /// to the next block read; reads through it answer as reads without it.
    #[test]
    fn last_block_serves_the_same_block_again() {
        use crate::partition::{PartitionReader, PartitionWriter, SegmentKind};
        let m = map(400, 30);
        let b = encode_tabled(&m, 8192).unwrap();
        let dir = std::env::temp_dir().join(format!("nxdb-kb-last-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("p.nxdbp");
        let mut w = PartitionWriter::create_replacing(&p, 64 * 1024, 64 * 1024).unwrap();
        let attrs = BTreeMap::from([(KB_INDEX_ATTR.to_string(), index_digest(&b).unwrap())]);
        w.add_segment("t/kb", SegmentKind::Table, attrs, &mut &b[..], b.len() as u64)
            .unwrap();
        w.finish().unwrap();
        let r = PartitionReader::open(&p).unwrap();
        let seg = r.lazy_segment("t/kb").unwrap();
        let sha = r.segment("t/kb").unwrap().attrs[KB_INDEX_ATTR].clone();
        let ix = read_index(&seg, 10_000, 128, Some(&sha)).unwrap();
        let last = LastBlock::default();
        for k in ["app:00000", "app:00001", "app:00399", "app:00001", "app:00200x"] {
            let with: Option<Vec<u32>> = read_one_with(&seg, &ix, k, Some(&last)).unwrap();
            assert_eq!(with, read_one(&seg, &ix, k).unwrap(), "{k}");
            assert_eq!(with, m.get(k).cloned(), "{k}");
            let held = last.0.lock().unwrap().as_ref().map(|(i, _)| *i);
            assert_eq!(held, ix.block_of(k), "{k}: the block just read is kept");
        }
        let a = block(&seg, &ix, 0, Some(&last)).unwrap();
        let again = block(&seg, &ix, 0, Some(&last)).unwrap();
        assert!(std::sync::Arc::ptr_eq(&a, &again), "served from memory");
        let got: Vec<(String, Vec<u32>)> = read_prefix(&seg, &ix, "app:001", 1000, Some(&last)).unwrap();
        assert_eq!(got.len(), 100);
        drop((seg, r));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// NXDB-58.3c: raw values encode to the same bytes as typed ones; `merge_tabled` gives the map with the dropped
    /// keys gone and the added ones in (an added key replacing an equal old one; keys before the first block, between
    /// blocks and after the last), writes untouched blocks back byte for byte with their hashes, reads back as a
    /// keyed segment, and refuses a damaged block and a KB2 segment.
    #[test]
    fn raw_encoding_and_block_reusing_merge() {
        use crate::partition::{PartitionReader, PartitionWriter, SegmentKind};
        fn group(k: &str) -> &str {
            k.get(..7).unwrap_or(k)
        }
        let m = map(400, 30);
        let raw: BTreeMap<String, Vec<u8>> = m
            .iter()
            .map(|(k, v)| (k.clone(), serde_json::to_vec(v).unwrap()))
            .collect();
        let b = encode_tabled_grouped(&m, 2048, &group).unwrap();
        assert_eq!(encode_tabled_raw(&raw, 2048, &group).unwrap(), b, "same bytes");
        let dir = std::env::temp_dir().join(format!("nxdb-kb-merge-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let write = |name: &str, bytes: &[u8]| {
            let p = dir.join(format!("{name}.nxdbp"));
            let mut w = PartitionWriter::create_replacing(&p, 64 * 1024, 64 * 1024).unwrap();
            let attrs: BTreeMap<String, String> = index_digest(bytes)
                .map(|d| (KB_INDEX_ATTR.to_string(), d))
                .into_iter()
                .collect();
            w.add_segment("t/kb", SegmentKind::Table, attrs, &mut &bytes[..], bytes.len() as u64)
                .unwrap();
            w.finish().unwrap();
            p
        };
        let open = |p: &std::path::Path| {
            let r = PartitionReader::open(p).unwrap();
            let seg = r.lazy_segment("t/kb").unwrap();
            let sha = r.segment("t/kb").unwrap().attrs[KB_INDEX_ATTR].clone();
            let ix = read_index(&seg, 10_000, 128, Some(&sha)).unwrap();
            (r, seg, ix)
        };
        let p = write("kb3", &b);
        let (_r, seg, ix) = open(&p);
        // Drop keys 100..=104 and 300; add one before every key, one between blocks' keys, one past the last, and
        // replace key 200.
        let drop_key = |k: &str| ("app:00100"..="app:00104").contains(&k) || k == "app:00300";
        let mut add: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for k in ["aaa", "app:00150x", "app:00200", "zzz"] {
            add.insert(k.to_string(), serde_json::to_vec(&vec![7u32; 3]).unwrap());
        }
        let merged = merge_tabled(&seg, &ix, &drop_key, &add, 2048, &group, 128).unwrap();
        let mut want: BTreeMap<String, Vec<u32>> = m
            .iter()
            .filter(|(k, _)| !drop_key(k))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for k in add.keys() {
            want.insert(k.clone(), vec![7; 3]);
        }
        assert_eq!(decode_all::<Vec<u32>>(&merged, 10_000, 128).unwrap(), want);
        // Untouched blocks are written back as they were (same bytes, same hash).
        let mix = Index::parse(&merged, merged.len() as u64, 10_000, 128).unwrap();
        let old: std::collections::HashSet<[u8; 32]> = ix.hashes.clone().unwrap().into_iter().collect();
        let reused = mix.hashes.clone().unwrap().iter().filter(|h| old.contains(*h)).count();
        assert!(
            reused >= ix.blocks() - 6 && reused < ix.blocks(),
            "{reused} of {}",
            ix.blocks()
        );
        let p2 = write("merged", &merged);
        let (_r2, seg2, ix2) = open(&p2);
        for (k, v) in &want {
            assert_eq!(read_one::<Vec<u32>>(&seg2, &ix2, k).unwrap().as_ref(), Some(v), "{k}");
        }
        assert_eq!(read_one::<Vec<u32>>(&seg2, &ix2, "app:00102").unwrap(), None);
        // An empty old segment: the merge is the added map.
        let p0 = write("empty", &encode_tabled_raw(&BTreeMap::new(), 2048, &group).unwrap());
        let (_r0, seg0, ix0) = open(&p0);
        let m0 = merge_tabled(&seg0, &ix0, &|_| false, &raw, 2048, &group, 128).unwrap();
        assert_eq!(m0, b, "merging into nothing encodes as a fresh segment");
        // A key too long for the reader's index is refused once it would start a block (its value fills one).
        let long = BTreeMap::from([("y".repeat(200), serde_json::to_vec(&vec![7u32; 1000]).unwrap())]);
        assert!(merge_tabled(&seg, &ix, &|_| false, &long, 2048, &group, 128).is_err());
        // A KB2 segment has no key tables.
        let p1 = write("kb2", &encode(&m).unwrap());
        let (_r1, seg1, ix1) = open(&p1);
        assert!(merge_tabled(&seg1, &ix1, &|_| false, &add, 2048, &group, 128).is_err());
        // A damaged block (one byte flipped in the middle of the blocks area) is refused, wherever the merge
        // would have copied it.
        let mut bad_bytes = b.clone();
        let at = bad_bytes.len() - 3000;
        bad_bytes[at] ^= 1;
        let p3 = write("bad", &bad_bytes);
        let r3 = PartitionReader::open(&p3).unwrap();
        let seg3 = r3.lazy_segment("t/kb").unwrap();
        // The index is unchanged, so the manifest digest of the good index still matches it.
        let ix3 = read_index(&seg3, 10_000, 128, Some(&index_digest(&b).unwrap())).unwrap();
        assert!(merge_tabled(&seg3, &ix3, &|_| false, &BTreeMap::new(), 2048, &group, 128).is_err());
        drop((seg, seg0, seg1, seg2, seg3, r3));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// NXDB-58.3c: `has_keys` answers as `read_one(..).is_some()` for KB2 and KB3, sharing a block between keys.
    #[test]
    fn has_keys_answers_as_keyed_reads() {
        use crate::partition::{PartitionReader, PartitionWriter, SegmentKind};
        let m = map(400, 30);
        let dir = std::env::temp_dir().join(format!("nxdb-kb-has-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for (n, b) in [("kb2", encode(&m).unwrap()), ("kb3", encode_tabled(&m, 2048).unwrap())] {
            let p = dir.join(format!("{n}.nxdbp"));
            let mut w = PartitionWriter::create_replacing(&p, 64 * 1024, 64 * 1024).unwrap();
            let attrs = BTreeMap::from([(KB_INDEX_ATTR.to_string(), index_digest(&b).unwrap())]);
            w.add_segment("t/kb", SegmentKind::Table, attrs, &mut &b[..], b.len() as u64)
                .unwrap();
            w.finish().unwrap();
            let r = PartitionReader::open(&p).unwrap();
            let seg = r.lazy_segment("t/kb").unwrap();
            let sha = r.segment("t/kb").unwrap().attrs[KB_INDEX_ATTR].clone();
            let ix = read_index(&seg, 10_000, 128, Some(&sha)).unwrap();
            assert!(ix.blocks() > 3, "{n}: keys span blocks");
            let keys = [
                "a",
                "app:00000",
                "app:00000x",
                "app:00001",
                "app:00150",
                "app:00150a",
                "app:00151",
                "app:00399",
                "app:00400",
                "zzz",
            ];
            let last = LastBlock::default();
            let got = has_keys(&seg, &ix, &keys, Some(&last)).unwrap();
            let want: Vec<bool> = keys.iter().map(|k| m.contains_key(*k)).collect();
            assert_eq!(got, want, "{n}");
            assert_eq!(
                has_keys(&seg, &ix, &keys, None).unwrap(),
                want,
                "{n} without a kept block"
            );
            assert!(has_keys(&seg, &ix, &[], None).unwrap().is_empty());
            assert!(
                has_keys(&seg, &ix, &["app:00002", "app:00001"], None).is_err(),
                "unsorted"
            );
            assert!(
                has_keys(&seg, &ix, &["app:00001", "app:00001"], None).is_err(),
                "repeated"
            );
            drop((seg, r));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn kb1_segments_still_decode() {
        let m = map(300, 20);
        let v1 = encode_version(&m, 1, &|_| false, KB_BLOCK_TARGET).unwrap();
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
            assert_eq!(ix.key(i), k, "{k} starts its block");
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
        let ix1 = Index::for_test(&["a"], false);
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

    /// A KB4 segment written to a real partition with its index attribute, read back lazily.
    fn kb4_partition(b: &[u8], name: &str) -> (std::path::PathBuf, crate::partition::PartitionReader) {
        use crate::partition::{PartitionReader, PartitionWriter, SegmentKind};
        let dir = std::env::temp_dir().join(format!("nxdb-kb4-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("p.nxdbp");
        let mut w = PartitionWriter::create_replacing(&p, 64 * 1024, 64 * 1024).unwrap();
        let attrs = BTreeMap::from([(KB_INDEX_ATTR.to_string(), index_digest(b).unwrap())]);
        w.add_segment("t/kb", SegmentKind::Table, attrs, &mut &b[..], b.len() as u64)
            .unwrap();
        w.finish().unwrap();
        (dir, PartitionReader::open(&p).unwrap())
    }

    /// NXDB-58.11b: KB4 round-trips, is deterministic, pages its blocks 32 to a page, and a keyed read through
    /// the top index, one page and one block equals the whole map for every key (and None for keys between,
    /// before and after them), from a real partition segment.
    #[test]
    fn paged_blocks_round_trip_and_read_one_key() {
        for (n, len) in [(1, 1), (7, 3), (300, 40), (5, 3000), (3000, 5)] {
            let m = map(n, len);
            let b = encode_paged(&m, &|_| false).unwrap();
            assert_eq!(&b[..8], KB_MAGIC_V4);
            assert_eq!(decode_all::<Vec<u32>>(&b, 10_000, 128).unwrap(), m, "{n} x {len}");
            assert_eq!(encode_paged(&m, &|_| false).unwrap(), b, "deterministic");
            let top = Index::parse(&b, b.len() as u64, 10_000, 128).unwrap();
            let (dir, r) = kb4_partition(&b, &format!("rt{n}"));
            let seg = r.lazy_segment("t/kb").unwrap();
            let sha = r.segment("t/kb").unwrap().attrs[KB_INDEX_ATTR].clone();
            let ix = read_index(&seg, 10_000, 128, Some(&sha)).unwrap();
            assert_eq!(ix.blocks(), top.blocks());
            let mut blocks = 0;
            for p in 0..ix.blocks() {
                let page = ix.page(&seg, p).unwrap();
                assert!(page.blocks() >= 1 && page.blocks() <= PAGE_BLOCKS);
                assert!(
                    p + 1 == ix.blocks() || page.blocks() == PAGE_BLOCKS,
                    "full pages but the last"
                );
                blocks += page.blocks();
            }
            if n == 3000 {
                assert!(ix.blocks() > 1 && blocks > PAGE_BLOCKS, "several pages");
            }
            for (k, v) in &m {
                assert_eq!(read_one::<Vec<u32>>(&seg, &ix, k).unwrap().as_ref(), Some(v), "{k}");
                let between = format!("{k}x");
                assert_eq!(read_one::<Vec<u32>>(&seg, &ix, &between).unwrap(), None, "{between}");
            }
            for k in ["", "a", "app:", "zzz"] {
                assert_eq!(read_one::<Vec<u32>>(&seg, &ix, k).unwrap(), None, "{k}");
            }
            // A wrong index attribute is refused before any page is read.
            assert!(read_index(&seg, 10_000, 128, Some(&"0".repeat(64))).is_err());
            drop(r);
            let _ = std::fs::remove_dir_all(&dir);
        }
        // An empty map (a faculty with no entries yet) is a KB4 segment with no page; every key reads None.
        let b = encode_paged(&BTreeMap::<String, u32>::new(), &|_| false).unwrap();
        assert!(decode_all::<u32>(&b, 10, 128).unwrap().is_empty());
        let (dir, r) = kb4_partition(&b, "empty");
        let seg = r.lazy_segment("t/kb").unwrap();
        let ix = read_index(&seg, 10, 128, Some(&r.segment("t/kb").unwrap().attrs[KB_INDEX_ATTR])).unwrap();
        assert_eq!((ix.blocks(), read_one::<u32>(&seg, &ix, "a").unwrap()), (0, None));
        drop(r);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// NXDB-58.11b: a key named `alone` sits in a block of its own, and reads as every other key.
    #[test]
    fn paged_alone_keys_sit_alone() {
        let m = map(300, 5);
        let alone = |k: &str| k == "app:00000" || k == "app:00150";
        let b = encode_paged(&m, &alone).unwrap();
        assert_eq!(decode_all::<Vec<u32>>(&b, 10_000, 128).unwrap(), m);
        let (dir, r) = kb4_partition(&b, "alone");
        let seg = r.lazy_segment("t/kb").unwrap();
        let ix = read_index(&seg, 10_000, 128, None).unwrap();
        for k in ["app:00000", "app:00150"] {
            let page = ix.page(&seg, ix.block_of(k).unwrap()).unwrap();
            let j = page.block_of(k).unwrap();
            assert_eq!(page.key(j), k, "{k} starts its block");
            let block = read_block(&seg, &page, j).unwrap();
            assert_eq!(table(&page, j, &block).unwrap().len(), 1, "{k} is alone");
            assert_eq!(read_one::<Vec<u32>>(&seg, &ix, k).unwrap(), m.get(k).cloned());
        }
        drop(r);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// NXDB-58.11b: every truncation and every single-byte change of a KB4 segment is refused by a whole decode
    /// (each page and block is covered by a hash, the top by the tiling and key checks), never a panic; the block
    /// and key caps hold; a damaged page or block in a file fails the keyed reads that use it and no other.
    #[test]
    fn paged_hostile_bytes_are_refused() {
        let m = map(3000, 3);
        let b = encode_paged(&m, &|_| false).unwrap();
        let top = Index::parse(&b, b.len() as u64, 10_000, 128).unwrap();
        assert!(top.blocks() >= 2, "two pages at least");
        // Every byte of the header, top index, top keys and pages; a spread of block bytes and cut points.
        let blocks_at = top.paged.as_ref().unwrap().blocks_at as usize;
        let sample = (0..blocks_at)
            .chain((blocks_at..b.len()).step_by(61))
            .chain([b.len() - 1]);
        for i in sample {
            let mut c = b.clone();
            c[i] ^= 0x01;
            assert!(decode_all::<Vec<u32>>(&c, 10_000, 128).is_err(), "byte {i}");
            assert!(decode_all::<Vec<u32>>(&b[..i], 10_000, 128).is_err(), "cut {i}");
        }
        let blocks: usize = decode_all_pages(&b).iter().map(Index::blocks).sum();
        assert!(decode_all::<Vec<u32>>(&b, blocks - 1, 128).is_err(), "block cap");
        assert!(decode_all::<Vec<u32>>(&b, blocks, 128).is_ok());
        assert!(decode_all::<Vec<u32>>(&b, 10_000, 4).is_err(), "key cap");
        // Damage in a file: one byte of the second page, then one byte of a block of the first page.
        let pages = decode_all_pages(&b);
        let (dir, r) = kb4_partition(&b, "hostile");
        let file = dir.join("p.nxdbp");
        let seg_at = r.segment("t/kb").unwrap().offset;
        drop(r);
        let flip = |at: u64| {
            use std::io::{Read, Seek, SeekFrom, Write};
            let mut f = std::fs::OpenOptions::new().read(true).write(true).open(&file).unwrap();
            let mut x = [0u8; 1];
            f.seek(SeekFrom::Start(seg_at + at)).unwrap();
            f.read_exact(&mut x).unwrap();
            x[0] ^= 0x01;
            f.seek(SeekFrom::Start(seg_at + at)).unwrap();
            f.write_all(&x).unwrap();
        };
        let first_of_page2 = top.key(1).to_string();
        let first_key = top.key(0).to_string();
        flip(top.spans[1].0 + 3);
        let r = crate::partition::PartitionReader::open(&file).unwrap();
        let seg = r.lazy_segment("t/kb").unwrap();
        let sha = r.segment("t/kb").unwrap().attrs[KB_INDEX_ATTR].clone();
        let ix = read_index(&seg, 10_000, 128, Some(&sha)).unwrap();
        assert!(
            read_one::<Vec<u32>>(&seg, &ix, &first_of_page2).is_err(),
            "damaged page"
        );
        assert!(
            read_one::<Vec<u32>>(&seg, &ix, &first_key).unwrap().is_some(),
            "other pages still read"
        );
        drop(r);
        flip(pages[0].spans[0].0 + 5);
        let r = crate::partition::PartitionReader::open(&file).unwrap();
        let seg = r.lazy_segment("t/kb").unwrap();
        let ix = read_index(&seg, 10_000, 128, Some(&sha)).unwrap();
        assert!(read_one::<Vec<u32>>(&seg, &ix, &first_key).is_err(), "damaged block");
        let in_block_2 = pages[0].key(1).to_string();
        assert!(
            read_one::<Vec<u32>>(&seg, &ix, &in_block_2).unwrap().is_some(),
            "other blocks still read"
        );
        drop(r);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Every page of a KB4 segment, parsed (the segment must be valid).
    fn decode_all_pages(b: &[u8]) -> Vec<Index> {
        let top = Index::parse(b, b.len() as u64, 10_000, 128).unwrap();
        let pg = top.paged.as_ref().unwrap();
        (0..top.blocks())
            .map(|p| {
                let (s, e) = top.spans[p];
                parse_page(&b[s as usize..e as usize], pg, top.key(p), top.key_get(p + 1)).unwrap()
            })
            .collect()
    }

    /// NXDB-58.11b: hand-made pages that break each rule of `parse_page` are refused.
    #[test]
    fn malformed_pages_are_refused() {
        let pg = Paged {
            blocks_at: 100,
            seg_len: 1100,
            max_key: 8,
            pages: Vec::new(),
        };
        // entries: (start, end, key); keys packed in order.
        let page = |n_field: Option<u32>, entries: &[(u64, u64, &[u8])], extra: &[u8]| -> Vec<u8> {
            let k: usize = entries.iter().map(|e| e.2.len()).sum();
            let mut b = Vec::new();
            b.extend_from_slice(&n_field.unwrap_or(entries.len() as u32).to_le_bytes());
            b.extend_from_slice(&(k as u32).to_le_bytes());
            let mut koff = 0u32;
            for (s, e, key) in entries {
                b.extend_from_slice(&s.to_le_bytes());
                b.extend_from_slice(&e.to_le_bytes());
                b.extend_from_slice(&koff.to_le_bytes());
                b.extend_from_slice(&(key.len() as u32).to_le_bytes());
                b.extend_from_slice(&[0u8; 32]);
                koff += key.len() as u32;
            }
            for (_, _, key) in entries {
                b.extend_from_slice(key);
            }
            b.extend_from_slice(extra);
            b
        };
        let ok = page(None, &[(0, 10, b"b"), (10, 20, b"c")], b"");
        let p = parse_page(&ok, &pg, "b", Some("d")).unwrap();
        assert_eq!((p.blocks(), p.spans[1]), (2, (110, 120)));
        assert!(parse_page(&ok, &pg, "b", None).is_ok(), "the last page has no bound");
        let cases: Vec<(&str, Vec<u8>, &str, Option<&str>)> = vec![
            ("no blocks", page(None, &[], b""), "b", None),
            (
                "count past the cap",
                page(Some(MAX_PAGE_BLOCKS as u32 + 1), &[(0, 10, b"b")], b""),
                "b",
                None,
            ),
            (
                "count past the bytes",
                page(Some(3), &[(0, 10, b"b"), (10, 20, b"c")], b""),
                "b",
                None,
            ),
            ("trailing bytes", page(None, &[(0, 10, b"b")], b"x"), "b", None),
            ("first key is not the top key", ok.clone(), "a", None),
            (
                "keys out of order",
                page(None, &[(0, 10, b"c"), (10, 20, b"b")], b""),
                "c",
                None,
            ),
            (
                "repeated key",
                page(None, &[(0, 10, b"b"), (10, 20, b"b")], b""),
                "b",
                None,
            ),
            ("last key past the next page", ok.clone(), "b", Some("c")),
            (
                "gap between spans",
                page(None, &[(0, 10, b"b"), (11, 20, b"c")], b""),
                "b",
                None,
            ),
            ("empty span", page(None, &[(0, 0, b"b")], b""), "b", None),
            (
                "span past the blocks area",
                page(None, &[(0, 1001, b"b")], b""),
                "b",
                None,
            ),
            ("empty key", page(None, &[(0, 10, b"")], b""), "", None),
            (
                "key past the cap",
                page(None, &[(0, 10, b"bbbbbbbbb")], b""),
                "bbbbbbbbb",
                None,
            ),
            ("key not UTF-8", page(None, &[(0, 10, b"\xff")], b""), "b", None),
        ];
        for (what, bytes, first, after) in cases {
            assert!(parse_page(&bytes, &pg, first, after).is_err(), "{what}");
        }
        // A key offset that does not follow the previous key.
        let mut skew = ok.clone();
        skew[8 + ENTRY + 16] = 5;
        assert!(parse_page(&skew, &pg, "b", None).is_err(), "key offsets skewed");
    }
}

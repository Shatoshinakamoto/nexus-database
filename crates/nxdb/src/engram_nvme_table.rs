//! Engram tables (NXDB-103): many small records in one file, each kept under a number (video `26oVpZpUFmg`).
//!
//! The file (`NXENGM01`) holds every record on pages of its own (4 KiB) and a sorted index at the end, so one record is
//! found with a binary search and read without loading the others. Behind `nxdb engram put | get | inspect`; no model
//! runtime of this project reads such a table (docs/features/engram-table.md).
//!
//! Security Controls:
//! - NIST SP 800-53 SI-7 / CWE-345 (Insufficient Verification of Data Authenticity):
//!   every record carries a 32-byte SHA-256 digest over `(key_hash_le || payload_bytes)`,
//!   and the 4 KiB header page carries a SHA-256 digest over header metadata.
//!   Corrupted or tampered bytes fail closed on read.
//! - CWE-22 (Path Traversal): paths containing `..` parent traversal segments are refused.
//! - CWE-367 / CWE-459 (TOCTOU & Incomplete Cleanup): `save_to_path` writes to a sibling
//!   unique `.nxengm.tmp.<pid>.<nanos>` file, calls `sync_all()`, and atomically renames.
//! - CWE-400 (Uncontrolled Resource Consumption): enforces `MAX_RECORDS` (`1,000,000`),
//!   `MAX_PAYLOAD_BYTES` (`16 MiB` per record), and `MAX_FILE_BYTES` (`512 MiB`). Loading a whole table takes no more
//!   memory than the file is large: records must follow each other, so many of them cannot name the same bytes.

use serde::Serialize;
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path};

pub const ENGRAM_MAGIC: [u8; 8] = *b"NXENGM01";
pub const ENGRAM_VERSION: u32 = 1;
/// HWOPT-18: v2 packs sub-4 KiB records contiguously inside the 4 KiB-aligned payload
/// region while keeping header, index start, and file tail 4 KiB-aligned.
pub const ENGRAM_VERSION_PACKED: u32 = 2;
pub const PAGE_ALIGN_BYTES: usize = 4096;
const ZERO_PAGE: [u8; PAGE_ALIGN_BYTES] = [0u8; PAGE_ALIGN_BYTES];
pub const INDEX_ENTRY_BYTES: usize = 56; // key(8) + offset(8) + len(8) + sha256(32)
pub const MAX_RECORDS: usize = 1_000_000;
pub const MAX_PAYLOAD_BYTES: usize = 16 << 20;
pub const MAX_FILE_BYTES: u64 = 512 << 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngramRecord {
    pub key_hash: u64,
    pub payload_bytes: Vec<u8>,
    pub sha256: [u8; 32],
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct EngramStoreInspection {
    pub format: String,
    pub version: u32,
    pub page_align_bytes: usize,
    pub record_count: u64,
    pub index_offset: u64,
    pub file_bytes: u64,
    /// Digest of the first 40 bytes of the header only (record count, place and length of the index). It does not identify
    /// the content: a changed text that needs no more pages than before leaves it as it was.
    pub header_sha256_hex: String,
}

#[derive(Debug)]
pub struct ColdNvmeEngramStore {
    pub page_align_bytes: usize,
    entries: BTreeMap<u64, EngramRecord>,
}

impl Default for ColdNvmeEngramStore {
    fn default() -> Self {
        Self::new()
    }
}

fn validate_store_path(path: &Path) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err("engram store path cannot be empty (CWE-20)".into());
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("refused engram store path containing '..' traversal (CWE-22)".into());
    }
    Ok(())
}

fn compute_record_digest(key_hash: u64, payload: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(key_hash.to_le_bytes());
    h.update(payload);
    h.finalize().into()
}

fn compute_header_digest(meta40: &[u8; 40]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"nxdb-engram-header-v1:");
    h.update(meta40);
    h.finalize().into()
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{:02x}", b);
    }
    out
}

fn align_up(val: u64, align: u64) -> Result<u64, String> {
    let rem = val % align;
    if rem == 0 {
        Ok(val)
    } else {
        val.checked_add(align - rem)
            .ok_or_else(|| "engram offset overflow".to_string())
    }
}

/// Parse a `u64` key from either `0x...` hex or decimal ASCII (CWE-20).
pub fn parse_engram_key(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).map_err(|_| "invalid hex engram key".into())
    } else {
        s.parse::<u64>()
            .map_err(|_| "invalid engram key (expected u64 or 0xHEX)".into())
    }
}

impl ColdNvmeEngramStore {
    pub fn new() -> Self {
        Self {
            page_align_bytes: PAGE_ALIGN_BYTES,
            entries: BTreeMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn put_checked(&mut self, key_hash: u64, payload_bytes: Vec<u8>) -> Result<[u8; 32], String> {
        if payload_bytes.len() > MAX_PAYLOAD_BYTES {
            return Err("engram payload exceeds 16 MiB cap (CWE-400)".into());
        }
        if !self.entries.contains_key(&key_hash) && self.entries.len() >= MAX_RECORDS {
            return Err("engram store reached 1,000,000 record cap (CWE-400)".into());
        }
        let digest = compute_record_digest(key_hash, &payload_bytes);
        self.entries.insert(
            key_hash,
            EngramRecord {
                key_hash,
                payload_bytes,
                sha256: digest,
            },
        );
        Ok(digest)
    }

    pub fn put(&mut self, key_hash: u64, payload_bytes: Vec<u8>) {
        let _ = self.put_checked(key_hash, payload_bytes);
    }

    pub fn get_verified(&self, key_hash: u64) -> Option<&[u8]> {
        let rec = self.entries.get(&key_hash)?;
        let check = compute_record_digest(rec.key_hash, &rec.payload_bytes);
        if check == rec.sha256 {
            Some(&rec.payload_bytes)
        } else {
            None
        }
    }

    /// Persist the entire Engram table as a 4 KiB page-aligned binary `NXENGM01` file on disk.
    /// Every payload begins at an exact `4096`-byte boundary (`O_DIRECT` / NVMe block friendly),
    /// followed by a 4 KiB-aligned sorted index, in which a key is found with a binary search on disk.
    pub fn save_to_path(&self, path: &Path) -> Result<EngramStoreInspection, String> {
        self.save_with_version(path, ENGRAM_VERSION)
    }

    /// Persist using `NXENGM01` v2 packed slab layout (`HWOPT-18`): eliminates per-record
    /// 4 KiB rounding waste (~16-20x smaller for 128-256 B records) while keeping Page 0,
    /// index start, and file end 4 KiB-aligned.
    pub fn save_to_path_packed(&self, path: &Path) -> Result<EngramStoreInspection, String> {
        self.save_with_version(path, ENGRAM_VERSION_PACKED)
    }

    fn save_with_version(&self, path: &Path, version: u32) -> Result<EngramStoreInspection, String> {
        validate_store_path(path)?;
        if self.entries.len() > MAX_RECORDS {
            return Err("too many engram records (CWE-400)".into());
        }
        let packed = version == ENGRAM_VERSION_PACKED;

        let align = PAGE_ALIGN_BYTES as u64;
        let mut cursor = align; // Page 0 reserved for header
        let mut layout: Vec<(u64, u64, u64, [u8; 32])> = Vec::with_capacity(self.entries.len());

        for rec in self.entries.values() {
            if rec.payload_bytes.len() > MAX_PAYLOAD_BYTES {
                return Err("record payload exceeds 16 MiB cap (CWE-400)".into());
            }
            let check = compute_record_digest(rec.key_hash, &rec.payload_bytes);
            if check != rec.sha256 {
                return Err("in-memory engram record failed SHA-256 self-check (CWE-345)".into());
            }
            let len = rec.payload_bytes.len() as u64;
            layout.push((rec.key_hash, cursor, len, rec.sha256));
            if packed {
                cursor = cursor
                    .checked_add(len)
                    .ok_or_else(|| "engram layout overflow".to_string())?;
            } else {
                let next = cursor
                    .checked_add(len.max(1))
                    .ok_or_else(|| "engram layout overflow".to_string())?;
                cursor = align_up(next, align)?;
            }
        }

        let index_offset = if packed { align_up(cursor, align)? } else { cursor };
        let index_len = (layout.len() as u64)
            .checked_mul(INDEX_ENTRY_BYTES as u64)
            .ok_or_else(|| "engram index overflow".to_string())?;
        let total_unaligned = index_offset
            .checked_add(index_len)
            .ok_or_else(|| "engram file length overflow".to_string())?;
        let total_bytes = align_up(total_unaligned.max(align), align)?;
        if total_bytes > MAX_FILE_BYTES {
            return Err("engram store exceeds 512 MiB cap (CWE-400)".into());
        }

        let mut meta40 = [0u8; 40];
        meta40[0..8].copy_from_slice(&ENGRAM_MAGIC);
        meta40[8..12].copy_from_slice(&version.to_le_bytes());
        meta40[12..16].copy_from_slice(&(PAGE_ALIGN_BYTES as u32).to_le_bytes());
        meta40[16..24].copy_from_slice(&(layout.len() as u64).to_le_bytes());
        meta40[24..32].copy_from_slice(&index_offset.to_le_bytes());
        meta40[32..40].copy_from_slice(&index_len.to_le_bytes());
        let header_sha = compute_header_digest(&meta40);

        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent).map_err(|_| "cannot create parent folder for engram store".to_string())?;

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("engram.nxengm");
        let tmp_path = parent.join(format!(".{fname}.tmp.{}.{nanos}", std::process::id()));

        let write_res = (|| -> Result<(), String> {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)
                .map_err(|_| "cannot create temporary engram file".to_string())?;

            // Page 0: 4 KiB header page
            let mut page0 = vec![0u8; PAGE_ALIGN_BYTES];
            page0[0..40].copy_from_slice(&meta40);
            page0[40..72].copy_from_slice(&header_sha);
            f.write_all(&page0)
                .map_err(|_| "failed writing engram header page".to_string())?;

            // Payload region (per-record 4 KiB-aligned for v1; contiguous slab for v2).
            let mut end_written = align;
            for (idx, rec) in self.entries.values().enumerate() {
                let (_, off, len, _) = layout[idx];
                if !packed {
                    debug_assert_eq!(off % align, 0);
                }
                if !rec.payload_bytes.is_empty() {
                    f.write_all(&rec.payload_bytes)
                        .map_err(|_| "failed writing engram payload".to_string())?;
                }
                end_written = off + len;
                if !packed {
                    let next = align_up(off + len.max(1), align)?;
                    let pad = (next - end_written) as usize;
                    if pad > 0 {
                        f.write_all(&ZERO_PAGE[..pad])
                            .map_err(|_| "failed padding engram page".to_string())?;
                    }
                    end_written = next;
                }
            }
            if end_written < index_offset {
                let pad = (index_offset - end_written) as usize;
                f.write_all(&ZERO_PAGE[..pad])
                    .map_err(|_| "failed padding engram slab tail".to_string())?;
            }

            // Sorted index pages
            let mut idx_buf = Vec::with_capacity(index_len as usize);
            for (k, off, len, sha) in &layout {
                idx_buf.extend_from_slice(&k.to_le_bytes());
                idx_buf.extend_from_slice(&off.to_le_bytes());
                idx_buf.extend_from_slice(&len.to_le_bytes());
                idx_buf.extend_from_slice(sha);
            }
            if !idx_buf.is_empty() {
                f.write_all(&idx_buf)
                    .map_err(|_| "failed writing engram index".to_string())?;
            }
            let tail_pad = (total_bytes - (index_offset + index_len)) as usize;
            if tail_pad > 0 {
                f.write_all(&ZERO_PAGE[..tail_pad])
                    .map_err(|_| "failed padding engram index page".to_string())?;
            }

            f.sync_all().map_err(|_| "failed fsync on engram store".to_string())?;
            Ok(())
        })();

        if let Err(e) = write_res {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }

        if std::fs::rename(&tmp_path, path).is_err() {
            let _ = std::fs::remove_file(&tmp_path);
            return Err("failed atomic rename of engram store".into());
        }

        Ok(EngramStoreInspection {
            format: "NXENGM01".into(),
            version,
            page_align_bytes: PAGE_ALIGN_BYTES,
            record_count: layout.len() as u64,
            index_offset,
            file_bytes: total_bytes,
            header_sha256_hex: hex_encode(&header_sha),
        })
    }

    fn read_and_verify_header(f: &mut File, file_len: u64) -> Result<(u32, u64, u64, u64, [u8; 32]), String> {
        if file_len < PAGE_ALIGN_BYTES as u64
            || file_len > MAX_FILE_BYTES
            || !file_len.is_multiple_of(PAGE_ALIGN_BYTES as u64)
        {
            return Err("invalid engram file size or 4 KiB page alignment (CWE-20)".into());
        }
        f.seek(SeekFrom::Start(0)).map_err(|_| "seek failed".to_string())?;
        let mut head = [0u8; 72];
        f.read_exact(&mut head).map_err(|_| "short engram header".to_string())?;
        if head[0..8] != ENGRAM_MAGIC {
            return Err("bad engram magic (expected NXENGM01)".into());
        }
        let ver = u32::from_le_bytes(head[8..12].try_into().expect("4b"));
        let align = u32::from_le_bytes(head[12..16].try_into().expect("4b")) as usize;
        if (ver != ENGRAM_VERSION && ver != ENGRAM_VERSION_PACKED) || align != PAGE_ALIGN_BYTES {
            return Err("unsupported engram version or page alignment".into());
        }
        let mut meta40 = [0u8; 40];
        meta40.copy_from_slice(&head[0..40]);
        let mut want_sha = [0u8; 32];
        want_sha.copy_from_slice(&head[40..72]);
        if compute_header_digest(&meta40) != want_sha {
            return Err("engram header SHA-256 mismatch (CWE-345)".into());
        }
        let count = u64::from_le_bytes(head[16..24].try_into().expect("8b"));
        let index_offset = u64::from_le_bytes(head[24..32].try_into().expect("8b"));
        let index_len = u64::from_le_bytes(head[32..40].try_into().expect("8b"));

        if count as usize > MAX_RECORDS {
            return Err("engram record count exceeds cap (CWE-400)".into());
        }
        let expected_idx_len = count
            .checked_mul(INDEX_ENTRY_BYTES as u64)
            .ok_or_else(|| "engram index length overflow".to_string())?;
        if index_len != expected_idx_len
            || index_offset < PAGE_ALIGN_BYTES as u64
            || index_offset % (PAGE_ALIGN_BYTES as u64) != 0
            || index_offset.saturating_add(index_len) > file_len
        {
            return Err("engram index bounds invalid".into());
        }
        Ok((ver, count, index_offset, index_len, want_sha))
    }

    /// Inspect header metadata of an on-disk `NXENGM01` store (v1 or v2) without loading payloads.
    pub fn inspect_path(path: &Path) -> Result<EngramStoreInspection, String> {
        validate_store_path(path)?;
        let mut f = File::open(path).map_err(|_| "cannot open engram store".to_string())?;
        let file_len = f.metadata().map_err(|_| "cannot stat engram store".to_string())?.len();
        let (ver, count, index_offset, _index_len, header_sha) = Self::read_and_verify_header(&mut f, file_len)?;
        Ok(EngramStoreInspection {
            format: "NXENGM01".into(),
            version: ver,
            page_align_bytes: PAGE_ALIGN_BYTES,
            record_count: count,
            index_offset,
            file_bytes: file_len,
            header_sha256_hex: hex_encode(&header_sha),
        })
    }

    /// Reads entry `i` of the index: key, offset, length, digest.
    fn index_entry(f: &mut File, index_offset: u64, i: u64) -> Result<(u64, u64, u64, [u8; 32]), String> {
        let mut e = [0u8; INDEX_ENTRY_BYTES];
        f.seek(SeekFrom::Start(index_offset + i * (INDEX_ENTRY_BYTES as u64)))
            .map_err(|_| "index seek failed".to_string())?;
        f.read_exact(&mut e).map_err(|_| "index read failed".to_string())?;
        let n = |at: usize| u64::from_le_bytes(e[at..at + 8].try_into().expect("8b"));
        let mut sha = [0u8; 32];
        sha.copy_from_slice(&e[24..56]);
        Ok((n(0), n(8), n(16), sha))
    }

    /// Reads the record of an index entry and checks it against its digest, which covers the key too.
    ///
    /// Security: place and length are checked before memory is taken (CWE-125, CWE-770).
    fn checked_record(
        f: &mut File,
        ver: u32,
        index_offset: u64,
        entry: (u64, u64, u64, [u8; 32]),
    ) -> Result<Vec<u8>, String> {
        let (key, data_off, data_len, want_sha) = entry;
        let bad_align = ver == ENGRAM_VERSION && data_off % (PAGE_ALIGN_BYTES as u64) != 0;
        if bad_align
            || data_off < PAGE_ALIGN_BYTES as u64
            || data_len as usize > MAX_PAYLOAD_BYTES
            || data_off.saturating_add(data_len) > index_offset
        {
            return Err("corrupt engram data extent bounds".into());
        }
        let mut payload = vec![0u8; data_len as usize];
        if data_len > 0 {
            f.seek(SeekFrom::Start(data_off))
                .map_err(|_| "payload seek failed".to_string())?;
            f.read_exact(&mut payload)
                .map_err(|_| "payload read failed".to_string())?;
        }
        if compute_record_digest(key, &payload) != want_sha {
            return Err("engram payload failed SHA-256 verification on disk (CWE-345)".into());
        }
        Ok(payload)
    }

    /// Finds one record on disk with a binary search in the sorted index and reads only that record, checked against its
    /// digest. `None`: the table does not hold the key.
    ///
    /// # Errors
    /// An unreadable or damaged file; also when a damaged entry of the index may have hidden the key.
    ///
    /// # Security
    /// The header's digest does not cover the index, so a damaged key could lead the search astray, and "not found" would
    /// then be a wrong answer (CWE-345, CWE-354). A search that finds nothing ends between two neighbouring entries, and
    /// an entry that sent it the wrong way is always one of those two. Both are therefore checked with their records,
    /// whose digests cover the keys, before "not found" is answered: two records are read at most.
    pub fn lookup_on_disk(path: &Path, target_key: u64) -> Result<Option<Vec<u8>>, String> {
        validate_store_path(path)?;
        let mut f = File::open(path).map_err(|_| "cannot open engram store".to_string())?;
        let file_len = f.metadata().map_err(|_| "cannot stat engram store".to_string())?.len();
        let (ver, count, index_offset, _index_len, _) = Self::read_and_verify_header(&mut f, file_len)?;

        // The entries around the place where the key would be: the last one below it and the last one above it.
        let (mut below, mut above) = (None, None);
        let (mut lo, mut hi) = (0u64, count);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let entry = Self::index_entry(&mut f, index_offset, mid)?;
            match entry.0.cmp(&target_key) {
                Ordering::Equal => return Self::checked_record(&mut f, ver, index_offset, entry).map(Some),
                Ordering::Less => (lo, below) = (mid + 1, Some(entry)),
                Ordering::Greater => (hi, above) = (mid, Some(entry)),
            }
        }
        for entry in [below, above].into_iter().flatten() {
            Self::checked_record(&mut f, ver, index_offset, entry)
                .map_err(|e| format!("the key was not found beside a damaged record, so it may be there: {e}"))?;
        }
        Ok(None)
    }

    /// Load and verify an entire `NXENGM01` store from disk into memory (for editing / appending records).
    ///
    /// # Errors
    /// An unreadable or damaged file; an index whose keys do not rise or whose records overlap.
    ///
    /// # Security
    /// The hashes have no key, so a made-up index can be consistent in itself. The records must stand in the order of the
    /// index and may not overlap, as [`Self::save_to_path`] writes them: a small file cannot ask for the memory of many
    /// large records (CWE-770), and no key can stand twice (CWE-694).
    pub fn load_from_path(path: &Path) -> Result<Self, String> {
        validate_store_path(path)?;
        let mut f = File::open(path).map_err(|_| "cannot open engram store".to_string())?;
        let file_len = f.metadata().map_err(|_| "cannot stat engram store".to_string())?.len();
        let (ver, count, index_offset, index_len, _) = Self::read_and_verify_header(&mut f, file_len)?;

        let mut idx_bytes = vec![0u8; index_len as usize];
        if index_len > 0 {
            f.seek(SeekFrom::Start(index_offset))
                .map_err(|_| "index seek failed".to_string())?;
            f.read_exact(&mut idx_bytes)
                .map_err(|_| "index read failed".to_string())?;
        }

        let mut store = Self::new();
        // The first byte that the next record may use, and the key it must be above.
        let mut free = PAGE_ALIGN_BYTES as u64;
        let mut last_key = None;
        for i in 0..(count as usize) {
            let base = i * INDEX_ENTRY_BYTES;
            let k = u64::from_le_bytes(idx_bytes[base..base + 8].try_into().expect("8b"));
            let off = u64::from_le_bytes(idx_bytes[base + 8..base + 16].try_into().expect("8b"));
            let len = u64::from_le_bytes(idx_bytes[base + 16..base + 24].try_into().expect("8b"));
            let mut want_sha = [0u8; 32];
            want_sha.copy_from_slice(&idx_bytes[base + 24..base + 56]);

            let bad_align = ver == ENGRAM_VERSION && off % (PAGE_ALIGN_BYTES as u64) != 0;
            if bad_align
                || len as usize > MAX_PAYLOAD_BYTES
                || off < free
                || off.saturating_add(len) > index_offset
                || last_key.is_some_and(|l| l >= k)
            {
                return Err("corrupt engram record bounds".into());
            }
            free = off + len;
            last_key = Some(k);
            let mut payload = vec![0u8; len as usize];
            if len > 0 {
                f.seek(SeekFrom::Start(off))
                    .map_err(|_| "payload seek failed".to_string())?;
                f.read_exact(&mut payload)
                    .map_err(|_| "payload read failed".to_string())?;
            }
            if compute_record_digest(k, &payload) != want_sha {
                return Err("engram record SHA-256 mismatch on load (CWE-345)".into());
            }
            store.entries.insert(
                k,
                EngramRecord {
                    key_hash: k,
                    payload_bytes: payload,
                    sha256: want_sha,
                },
            );
        }
        Ok(store)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engram_nvme_store_roundtrips_and_verifies_sha256() {
        let mut st = ColdNvmeEngramStore::new();
        st.put(0xDEAD_BEEF, vec![1, 2, 3, 4]);
        assert_eq!(st.get_verified(0xDEAD_BEEF), Some(&[1u8, 2, 3, 4][..]));
        assert_eq!(st.get_verified(0x1234), None);
    }

    #[test]
    fn engram_nvme_store_4kib_disk_persistence_positional_lookup_and_tamper_detection() {
        let dir = std::env::temp_dir().join(format!("nxdb_engram_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file_path = dir.join("cold_table.nxengm");

        let mut st = ColdNvmeEngramStore::new();
        st.put_checked(0x1001, b"static fact: speed of light = 299792458 m/s".to_vec())
            .unwrap();
        st.put_checked(0x9999_AAAA, vec![42u8; 5000]).unwrap(); // spans 2x 4KiB pages
        st.put_checked(0x0042, b"engram vector zero-vram tier".to_vec())
            .unwrap();

        let info = st.save_to_path(&file_path).unwrap();
        assert_eq!(info.record_count, 3);
        assert_eq!(info.file_bytes % 4096, 0);

        // A lookup on disk, without loading the table
        assert_eq!(
            ColdNvmeEngramStore::lookup_on_disk(&file_path, 0x1001)
                .unwrap()
                .as_deref(),
            Some(&b"static fact: speed of light = 299792458 m/s"[..])
        );
        assert_eq!(
            ColdNvmeEngramStore::lookup_on_disk(&file_path, 0x9999_AAAA)
                .unwrap()
                .unwrap()
                .len(),
            5000
        );
        assert_eq!(ColdNvmeEngramStore::lookup_on_disk(&file_path, 0x7777).unwrap(), None);

        // Full reload round-trip
        let loaded = ColdNvmeEngramStore::load_from_path(&file_path).unwrap();
        assert_eq!(loaded.len(), 3);
        assert_eq!(loaded.get_verified(0x0042), Some(&b"engram vector zero-vram tier"[..]));

        // Tamper one payload byte at page 1 (offset 4096) -> must fail closed (CWE-345)!
        let mut raw = std::fs::read(&file_path).unwrap();
        raw[4096] ^= 0xFF;
        std::fs::write(&file_path, &raw).unwrap();
        assert!(ColdNvmeEngramStore::lookup_on_disk(&file_path, 0x0042).is_err());
        assert!(ColdNvmeEngramStore::load_from_path(&file_path).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Whatever key of the index is damaged, a key that is in the table is never answered as "not found", and a table
    /// that is whole says "not found" without a complaint (CWE-345).
    #[test]
    fn a_damaged_index_key_is_never_answered_as_not_found() {
        const N: u64 = 23;
        let dir = std::env::temp_dir().join(format!("nxdb_engram_index_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let file = dir.join("t.nxengm");
        let mut st = ColdNvmeEngramStore::new();
        let text = |k: u64| format!("record {k}").into_bytes();
        for k in 1..=N {
            st.put_checked(k * 10, text(k * 10)).unwrap();
        }
        let at = st.save_to_path(&file).unwrap().index_offset as usize;
        let good = std::fs::read(&file).unwrap();
        for k in 0..=N * 10 + 5 {
            let want = (k % 10 == 0 && k > 0 && k <= N * 10).then(|| text(k));
            assert_eq!(ColdNvmeEngramStore::lookup_on_disk(&file, k).unwrap(), want);
        }
        let mut refused = 0;
        for i in 0..N {
            let own = (i + 1) * 10;
            for wrong in [0, 1, own - 9, own + 1, own + 10, 115, u64::MAX] {
                let mut raw = good.clone();
                let e = at + i as usize * INDEX_ENTRY_BYTES;
                raw[e..e + 8].copy_from_slice(&wrong.to_le_bytes());
                std::fs::write(&file, &raw).unwrap();
                for k in 1..=N {
                    match ColdNvmeEngramStore::lookup_on_disk(&file, k * 10) {
                        Ok(got) => assert_eq!(got, Some(text(k * 10)), "entry {i} says {wrong}, asked {}", k * 10),
                        Err(_) => refused += 1,
                    }
                }
                // Nor does the wrong key bring out a record.
                if wrong % 10 != 0 {
                    assert!(!matches!(
                        ColdNvmeEngramStore::lookup_on_disk(&file, wrong),
                        Ok(Some(_))
                    ));
                }
            }
        }
        assert!(
            refused >= N,
            "the damaged entry's own key is always an error: {refused}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A made-up index with right hashes: records that share bytes, and a key that stands twice. Loading refuses both,
    /// so a small file cannot fill the memory (CWE-770).
    #[test]
    fn records_that_share_bytes_or_a_key_are_refused() {
        let dir = std::env::temp_dir().join(format!("nxdb_engram_overlap_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let file = dir.join("t.nxengm");
        let mut st = ColdNvmeEngramStore::new();
        st.put_checked(1, b"same".to_vec()).unwrap();
        st.put_checked(2, b"same".to_vec()).unwrap();
        let at = st.save_to_path(&file).unwrap().index_offset as usize;
        let good = std::fs::read(&file).unwrap();

        // The second record names the bytes of the first; its hash is still right.
        let mut raw = good.clone();
        raw.copy_within(at + 8..at + 16, at + INDEX_ENTRY_BYTES + 8);
        std::fs::write(&file, &raw).unwrap();
        assert_eq!(ColdNvmeEngramStore::lookup_on_disk(&file, 2).unwrap().unwrap(), b"same");
        assert!(ColdNvmeEngramStore::load_from_path(&file)
            .unwrap_err()
            .contains("bounds"));

        // The second record has the key (and the hash) of the first.
        let mut raw = good.clone();
        let second = at + INDEX_ENTRY_BYTES;
        raw.copy_within(at..at + 8, second);
        raw.copy_within(at + 24..at + 56, second + 24);
        std::fs::write(&file, &raw).unwrap();
        assert!(ColdNvmeEngramStore::load_from_path(&file)
            .unwrap_err()
            .contains("bounds"));

        std::fs::write(&file, &good).unwrap();
        assert_eq!(ColdNvmeEngramStore::load_from_path(&file).unwrap().len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn packed_v2_cuts_small_record_bloat_and_roundtrips() {
        let dir = std::env::temp_dir().join(format!("nxdb_engram_v2_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let v1 = dir.join("v1.nxengm");
        let v2 = dir.join("v2.nxengm");
        let mut st = ColdNvmeEngramStore::new();
        for i in 0..100u64 {
            st.put_checked(i + 1, vec![(i % 251) as u8; 128]).unwrap();
        }
        let info1 = st.save_to_path(&v1).unwrap();
        let info2 = st.save_to_path_packed(&v2).unwrap();
        assert_eq!(info1.version, ENGRAM_VERSION);
        assert_eq!(info2.version, ENGRAM_VERSION_PACKED);
        // 100 x 128 B: v1 takes > 400 KiB; v2 packs into ~28 KiB (>14x smaller!).
        assert!(
            info2.file_bytes * 10 < info1.file_bytes,
            "v2={} v1={}",
            info2.file_bytes,
            info1.file_bytes
        );
        assert_eq!(ColdNvmeEngramStore::inspect_path(&v2).unwrap().version, 2);
        assert_eq!(
            ColdNvmeEngramStore::lookup_on_disk(&v2, 42).unwrap().unwrap(),
            vec![41u8; 128]
        );
        assert_eq!(ColdNvmeEngramStore::lookup_on_disk(&v2, 999).unwrap(), None);
        assert_eq!(ColdNvmeEngramStore::load_from_path(&v2).unwrap().len(), 100);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

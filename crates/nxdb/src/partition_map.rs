// =============================================================================
// File: crates/nxdb/src/partition_map.rs
// Purpose: Audit 2026-12-19 item 15 (zero-copy memory-mapped segment slices). `VerifiedMap` maps a partition file
//          read-only and hands out `&[u8]` slices of its segments straight from the page cache, with NO copy, while
//          keeping NXDB's integrity rule: every chunk a slice touches has had its SHA-256 checked against the manifest
//          (the first time it is touched; a per-chunk bit remembers it). This is the verified counterpart of the
//          unchecked memory map the runtime uses for GGUF / .nexus files (plan section 2.12: "a map reads unverified
//          bytes"), and of lookup.rs's verified-chunk cache, which copies chunks into RAM.
// Inputs:  a partition path (operator / caller); segment names, offsets and lengths (caller; bounds-checked).
// Outputs: borrowed byte slices tied to the map's lifetime.
// Trust boundary: the partition's bytes are UNTRUSTED until their chunk hash matched; the manifest is parsed and
//          checked by `PartitionReader::open` (caps, layout, roots) before anything is mapped.
// Security controls:
//   - NIST SI-7 / CWE-345: no byte is returned from a chunk whose hash has not matched; a mismatch is an error and the
//     chunk stays unverified (checked again next time).
//   - CWE-125 / CWE-190: every range is checked against the segment with overflow-checked arithmetic; the mapping
//     length equals the file length the manifest was checked against.
//   - Read-only mapping (PROT_READ / PAGE_READONLY + FILE_MAP_READ): the process cannot write through it.
//   - SECURITY-WARNING (accepted risk, documented in docs/features/partitions.md): a map shows later changes to the
//     file. Partitions are immutable by design (written to a temp file, published with no-clobber, never edited in
//     place), but another process with write access could change a chunk AFTER it was verified, or truncate the file
//     (SIGBUS on Unix, an access violation on Windows). Use `VerifiedMap` only for partition folders that no other
//     principal can write (the caller's own model / store folders, owner-only); use `PartitionReader::read_range`
//     (copies, verifies on every read) for anything shared or remote. `recheck` re-verifies every touched chunk.
// Dependencies: libc =0.2.191 (unix mmap / munmap), windows-sys =0.61.2 (`Win32_System_Memory`), both pinned already;
//          sha2 via partition.rs.
// =============================================================================

use std::fs::File;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::partition::{leaf_hash_pub, PartitionError, PartitionReader};
type Result<T> = std::result::Result<T, PartitionError>;

fn invalid(msg: &str) -> PartitionError {
    PartitionError::Invalid(msg.to_string())
}

/// The OS mapping (read-only, whole file).
struct Mapping {
    ptr: *const u8,
    len: usize,
    #[cfg(windows)]
    handle: windows_sys::Win32::Foundation::HANDLE,
}

// SAFETY: the mapping is read-only and never mutated through this process; sharing `&[u8]` views across threads is
// as safe as sharing any immutable byte slice.
unsafe impl Send for Mapping {}
// SAFETY: as above (read-only memory).
unsafe impl Sync for Mapping {}

impl Mapping {
    #[cfg(unix)]
    fn new(file: &File, len: usize) -> Result<Mapping> {
        use std::os::unix::io::AsRawFd;
        // SAFETY: read-only shared map of an open file descriptor; the length is the file length; the result is
        // checked; the fd may be closed afterwards (the map keeps its own reference).
        let p = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if p == libc::MAP_FAILED {
            return Err(PartitionError::Io(std::io::Error::last_os_error()));
        }
        Ok(Mapping {
            ptr: p as *const u8,
            len,
        })
    }

    #[cfg(windows)]
    fn new(file: &File, len: usize) -> Result<Mapping> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Memory::{CreateFileMappingW, MapViewOfFile, FILE_MAP_READ, PAGE_READONLY};
        // SAFETY: a read-only, unnamed mapping object of an open file handle; size 0/0 = the whole file.
        let h = unsafe {
            CreateFileMappingW(
                file.as_raw_handle() as _,
                std::ptr::null(),
                PAGE_READONLY,
                0,
                0,
                std::ptr::null(),
            )
        };
        if h.is_null() {
            return Err(PartitionError::Io(std::io::Error::last_os_error()));
        }
        // SAFETY: maps the whole file read-only from offset 0.
        let v = unsafe { MapViewOfFile(h, FILE_MAP_READ, 0, 0, 0) };
        if v.Value.is_null() {
            let e = std::io::Error::last_os_error();
            // SAFETY: closes the handle created above exactly once.
            unsafe { CloseHandle(h) };
            return Err(PartitionError::Io(e));
        }
        Ok(Mapping {
            ptr: v.Value as *const u8,
            len,
            handle: h,
        })
    }

    fn bytes(&self) -> &[u8] {
        // SAFETY: ptr..ptr+len is a live read-only mapping owned by self.
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        #[cfg(unix)]
        // SAFETY: unmaps exactly the mapping created in `new`.
        unsafe {
            libc::munmap(self.ptr as *mut libc::c_void, self.len);
        }
        #[cfg(windows)]
        // SAFETY: unmaps the view and closes the mapping handle created in `new`, once each.
        unsafe {
            use windows_sys::Win32::System::Memory::{UnmapViewOfFile, MEMORY_MAPPED_VIEW_ADDRESS};
            UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
                Value: self.ptr as *mut _,
            });
            windows_sys::Win32::Foundation::CloseHandle(self.handle);
        }
    }
}

/// One segment's layout and verification state.
struct Seg {
    name: String,
    offset: u64,
    length: u64,
    /// Stored through a codec: never sliced.
    compressed: bool,
    /// Decoded chunk hashes (decoded once, compared as bytes).
    hashes: Vec<[u8; 32]>,
    /// Bit i set = chunk i matched its hash.
    verified: Vec<AtomicU64>,
}

/// A read-only, verify-on-first-touch memory map of one partition file.
pub struct VerifiedMap {
    map: Mapping,
    chunk_bytes: u64,
    segs: Vec<Seg>,
}

fn unhex32(s: &str) -> Option<[u8; 32]> {
    crate::sign::unhex::<32>(s)
}

impl VerifiedMap {
    /// Opens and maps `path`. The manifest is parsed and checked first (`PartitionReader::open`); no data chunk is
    /// read here. An empty file or a file that changed length since the manifest check is refused.
    pub fn open(path: &Path) -> Result<VerifiedMap> {
        let reader = PartitionReader::open(path)?;
        let file = File::open(path)?;
        let len = file.metadata()?.len();
        if len != reader.file_len() || len == 0 {
            return Err(invalid("partition changed while it was opened"));
        }
        let len = usize::try_from(len).map_err(|_| invalid("partition larger than the address space"))?;
        let map = Mapping::new(&file, len)?;
        let m = reader.manifest();
        let mut segs = Vec::with_capacity(m.segments.len());
        for s in &m.segments {
            let hashes = s
                .chunks
                .iter()
                .map(|h| unhex32(h).ok_or_else(|| invalid("bad chunk hash in manifest")))
                .collect::<Result<Vec<_>>>()?;
            let words = hashes.len().div_ceil(64);
            segs.push(Seg {
                name: s.name.clone(),
                offset: s.offset,
                length: s.length,
                compressed: s.is_compressed(),
                hashes,
                verified: (0..words).map(|_| AtomicU64::new(0)).collect(),
            });
        }
        Ok(VerifiedMap {
            map,
            chunk_bytes: m.chunk_bytes,
            segs,
        })
    }

    fn seg(&self, name: &str) -> Result<&Seg> {
        self.segs
            .iter()
            .find(|s| s.name == name)
            .ok_or_else(|| invalid("no such segment"))
            // SECURITY: a compressed segment's file bytes are frames, not the chunks the hashes describe; it is read
            // only through PartitionReader (decode + verify), never sliced from the map.
            .and_then(|s| {
                if s.compressed {
                    Err(invalid("compressed segments cannot be mapped"))
                } else {
                    Ok(s)
                }
            })
    }

    /// Checks chunk `ci` of `s` if it has not matched yet.
    fn ensure(&self, s: &Seg, ci: u64) -> Result<()> {
        let (w, b) = ((ci / 64) as usize, 1u64 << (ci % 64));
        if s.verified[w].load(Ordering::Acquire) & b != 0 {
            return Ok(());
        }
        let start = s.offset + ci * self.chunk_bytes;
        let len = self.chunk_bytes.min(s.length - ci * self.chunk_bytes);
        let bytes = &self.map.bytes()[start as usize..(start + len) as usize];
        // SECURITY: the bit is set only after the hash matched (NIST SI-7).
        if leaf_hash_pub(bytes) != s.hashes[ci as usize] {
            return Err(PartitionError::Integrity(format!(
                "segment chunk {ci} does not match its hash"
            )));
        }
        s.verified[w].fetch_or(b, Ordering::AcqRel);
        Ok(())
    }

    /// `len` bytes at `offset` of segment `name`, borrowed from the map with no copy. Every chunk the range touches
    /// is verified (once) before the slice is returned.
    ///
    /// # Errors
    /// `Invalid` (unknown segment, range past the end or overflowing), `Integrity` (a chunk does not match).
    pub fn slice(&self, name: &str, offset: u64, len: u64) -> Result<&[u8]> {
        let s = self.seg(name)?;
        let end = offset.checked_add(len).ok_or_else(|| invalid("range overflow"))?;
        if end > s.length {
            return Err(invalid("range past the end of the segment"));
        }
        if len == 0 {
            return Ok(&[]);
        }
        let (first, last) = (offset / self.chunk_bytes, (end - 1) / self.chunk_bytes);
        for ci in first..=last {
            self.ensure(s, ci)?;
        }
        let a = (s.offset + offset) as usize;
        Ok(&self.map.bytes()[a..a + len as usize])
    }

    /// Length of segment `name`, if the partition has it.
    pub fn segment_len(&self, name: &str) -> Option<u64> {
        self.seg(name).ok().map(|s| s.length)
    }

    /// Re-hashes every chunk verified so far and returns how many there were; a mismatch clears that chunk's bit and
    /// is reported (detects a file changed after it was verified, see the file header).
    pub fn recheck(&self) -> Result<u64> {
        let mut n = 0u64;
        for s in &self.segs {
            for ci in 0..s.hashes.len() as u64 {
                let (w, b) = ((ci / 64) as usize, 1u64 << (ci % 64));
                if s.verified[w].load(Ordering::Acquire) & b == 0 {
                    continue;
                }
                s.verified[w].fetch_and(!b, Ordering::AcqRel);
                self.ensure(s, ci)?;
                n += 1;
            }
        }
        Ok(n)
    }

    /// Chunks verified so far (all segments).
    pub fn verified_chunks(&self) -> u64 {
        self.segs
            .iter()
            .flat_map(|s| s.verified.iter())
            .map(|w| u64::from(w.load(Ordering::Relaxed).count_ones()))
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::partition::{PartitionWriter, SegmentKind};
    use std::collections::BTreeMap;
    use std::io::{Cursor, Seek, SeekFrom, Write};

    fn build(p: &Path, data: &[u8]) {
        let mut w = PartitionWriter::create(p, 64 * 1024, 65_536).unwrap();
        w.add_segment(
            "rows",
            SegmentKind::Extent,
            BTreeMap::new(),
            &mut Cursor::new(data),
            data.len() as u64,
        )
        .unwrap();
        w.finish().unwrap();
    }

    #[test]
    fn slices_equal_verified_reads_and_tampering_is_refused() {
        let d = std::env::temp_dir().join(format!("nxdb-pmap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("t.nxdbp");
        let data: Vec<u8> = (0..300_000u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
            .collect();
        build(&p, &data);
        let m = VerifiedMap::open(&p).unwrap();
        let mut r = PartitionReader::open(&p).unwrap();
        for (off, len) in [
            (0u64, 1u64),
            (65_530, 20),
            (0, 300_000),
            (299_999, 1),
            (131_072, 65_536),
            (5, 0),
        ] {
            let a = m.slice("rows", off, len).unwrap();
            assert_eq!(a, &data[off as usize..(off + len) as usize]);
            assert_eq!(a, &r.read_range("rows", off, len, u64::MAX).unwrap()[..]);
        }
        assert_eq!(
            m.verified_chunks(),
            5,
            "300,000 bytes = 5 chunks of 64 KiB, each verified once"
        );
        assert!(m.slice("rows", 299_999, 2).is_err());
        assert!(m.slice("rows", u64::MAX, 2).is_err());
        assert!(m.slice("nope", 0, 1).is_err());
        assert_eq!(m.recheck().unwrap(), 5);
        drop(m);
        // A changed byte in chunk 2: chunks 0-1 still serve, chunk 2 is refused, before and after mapping.
        let p2 = d.join("t2.nxdbp");
        build(&p2, &data);
        let seg_off = PartitionReader::open(&p2).unwrap().segment("rows").unwrap().offset;
        let m2 = VerifiedMap::open(&p2).unwrap();
        assert!(m2.slice("rows", 0, 1000).is_ok());
        let mut f = std::fs::OpenOptions::new().write(true).open(&p2).unwrap();
        f.seek(SeekFrom::Start(seg_off + 2 * 65_536 + 7)).unwrap();
        f.write_all(&[data[2 * 65_536 + 7] ^ 0xff]).unwrap();
        f.sync_all().unwrap();
        assert!(matches!(
            m2.slice("rows", 2 * 65_536, 10),
            Err(PartitionError::Integrity(_))
        ));
        assert!(m2.slice("rows", 0, 1000).is_ok());
        assert!(matches!(
            VerifiedMap::open(&p2).unwrap().slice("rows", 2 * 65_536, 10),
            Err(PartitionError::Integrity(_))
        ));
        // A change AFTER verification is caught by recheck (the documented risk of a map).
        let m3 = VerifiedMap::open(&p).unwrap();
        m3.slice("rows", 0, 10).unwrap();
        let seg_off1 = PartitionReader::open(&p).unwrap().segment("rows").unwrap().offset;
        let mut f = std::fs::OpenOptions::new().write(true).open(&p).unwrap();
        f.seek(SeekFrom::Start(seg_off1 + 3)).unwrap();
        f.write_all(&[data[3] ^ 1]).unwrap();
        f.sync_all().unwrap();
        assert!(matches!(m3.recheck(), Err(PartitionError::Integrity(_))));
        assert!(
            m3.slice("rows", 0, 10).is_err(),
            "the bit was cleared: the chunk is checked again"
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}

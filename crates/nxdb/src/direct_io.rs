// =============================================================================
// File: crates/nxdb/src/direct_io.rs
// Purpose: Opt-in sector-aligned async overlapped direct I/O wave reader
//          (`FLM-06`, clean-room adaptation of Apache-2.0 `ferrous-llm`
//          `src/tiered.rs` / `src/direct_io_unix.rs` patterns for NXDB cold
//          partitions). Bypasses the OS page cache (`FILE_FLAG_NO_BUFFERING |
//          FILE_FLAG_OVERLAPPED` on Windows; `O_DIRECT` positional wave pool on
//          Linux/Unix) with automatic `BufferedFallback` when disabled or
//          unsupported by the filesystem (tmpfs/exFAT/CoW/virtual mounts).
//
// Security controls:
//   - Default OFF (`DirectIoConfig::default().enabled == false`).
//   - Read-only opens only; refuses symlinks/reparse points (`CWE-59`).
//   - Strict bounds checks: `queue_depth` clamped `1..=32`, power-of-two
//     `sector_bytes >= 512`, `MAX_WAVE_REQUESTS = 256`,
//     `MAX_WAVE_BYTES = 256 MiB`, checked offset/length rounding (`CWE-190`,
//     `CWE-400`).
//   - Every Win32 HANDLE and aligned allocation is wrapped in RAII `Drop`.
//   - Zero new external Cargo dependencies.
// =============================================================================

use crate::colibri_northpole_tiering::DirectIoPlan;
use serde::{Deserialize, Serialize};
use std::alloc::{alloc, dealloc, Layout};
use std::fmt;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;
use std::ptr::NonNull;

/// Maximum concurrent in-flight direct reads in one wave (`QD <= 32`).
pub const MAX_QUEUE_DEPTH: usize = 32;
/// Maximum number of read descriptors admitted per wave call (`CWE-400`).
pub const MAX_WAVE_REQUESTS: usize = 256;
/// Maximum total requested bytes admitted per wave call (`256 MiB`, `CWE-400`).
pub const MAX_WAVE_BYTES: usize = 256 * 1024 * 1024;
/// Default physical/logical sector alignment assumed for direct I/O.
pub const DEFAULT_SECTOR_BYTES: usize = 4096;

/// Configuration for [`read_wave`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectIoConfig {
    /// Must be explicitly enabled (`default_enabled: false`).
    pub enabled: bool,
    /// Target in-flight queue depth, validated in `1..=MAX_QUEUE_DEPTH`.
    pub queue_depth: usize,
    /// Logical sector alignment, must be a power of two `>= 512`.
    pub sector_bytes: usize,
}

impl Default for DirectIoConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            queue_depth: 4,
            sector_bytes: DEFAULT_SECTOR_BYTES,
        }
    }
}

impl DirectIoConfig {
    /// Build a validated configuration directly from an `FLM-04` [`DirectIoPlan`].
    pub fn from_plan(plan: &DirectIoPlan, enabled: bool) -> Result<Self, DirectIoError> {
        let cfg = Self {
            enabled: enabled && plan.os_page_cache_bypass,
            queue_depth: (plan.recommended_queue_depth as usize).clamp(1, MAX_QUEUE_DEPTH),
            sector_bytes: usize::try_from(plan.sector_align_bytes)
                .map_err(|_| DirectIoError::InvalidConfig("sector_align_bytes exceeds usize"))?,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), DirectIoError> {
        if self.queue_depth == 0 || self.queue_depth > MAX_QUEUE_DEPTH {
            return Err(DirectIoError::InvalidConfig("queue_depth must be within 1..=32"));
        }
        if self.sector_bytes < 512 || self.sector_bytes > 1024 * 1024 || !self.sector_bytes.is_power_of_two() {
            return Err(DirectIoError::InvalidConfig(
                "sector_bytes must be a power of two within 512..=1048576",
            ));
        }
        Ok(())
    }
}

/// One byte-range read descriptor inside a wave.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadRequest {
    pub offset: u64,
    pub len: usize,
}

/// Backend that actually served a [`read_wave`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DirectIoBackend {
    DirectNoBuffer,
    BufferedFallback,
}

/// Result of a completed wave read, including honest backend attribution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectIoWaveResult {
    pub backend: DirectIoBackend,
    pub fallback_reason: Option<String>,
    pub chunks: Vec<Vec<u8>>,
    pub total_bytes_read: usize,
    pub aligned_bytes_read: u64,
}

#[derive(Debug)]
pub enum DirectIoError {
    InvalidConfig(&'static str),
    InvalidRequest(&'static str),
    SymlinkRefused,
    Io(io::Error),
}

impl fmt::Display for DirectIoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid direct I/O config: {msg}"),
            Self::InvalidRequest(msg) => write!(f, "invalid direct I/O request: {msg}"),
            Self::SymlinkRefused => write!(f, "direct I/O refuses symlink/reparse targets"),
            Self::Io(err) => write!(f, "direct I/O error: {err}"),
        }
    }
}

impl std::error::Error for DirectIoError {}

impl From<io::Error> for DirectIoError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

/// Sector-aligned range computed for one [`ReadRequest`] (`CWE-190` checked).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlignedWindow {
    pub aligned_offset: u64,
    pub aligned_len: usize,
    pub head_skip: usize,
    pub payload_len: usize,
}

/// Compute sector-aligned `(offset, len)` covering `[req.offset, req.offset + req.len)`.
pub fn align_window(req: ReadRequest, sector_bytes: usize) -> Result<AlignedWindow, DirectIoError> {
    if sector_bytes < 512 || !sector_bytes.is_power_of_two() {
        return Err(DirectIoError::InvalidConfig(
            "sector_bytes must be a power of two >= 512",
        ));
    }
    let len_u64 = u64::try_from(req.len).map_err(|_| DirectIoError::InvalidRequest("request length overflows u64"))?;
    let end = req
        .offset
        .checked_add(len_u64)
        .ok_or(DirectIoError::InvalidRequest("offset + len overflows u64"))?;
    let sector_u64 = sector_bytes as u64;
    let mask = sector_u64 - 1;
    let aligned_offset = req.offset & !mask;
    let head_skip = usize::try_from(req.offset - aligned_offset)
        .map_err(|_| DirectIoError::InvalidRequest("head_skip overflows usize"))?;
    let aligned_end = end
        .checked_add(mask)
        .ok_or(DirectIoError::InvalidRequest("aligned_end overflows u64"))?
        & !mask;
    let aligned_len_u64 = aligned_end
        .checked_sub(aligned_offset)
        .ok_or(DirectIoError::InvalidRequest("aligned_len underflow"))?;
    let aligned_len =
        usize::try_from(aligned_len_u64).map_err(|_| DirectIoError::InvalidRequest("aligned_len overflows usize"))?;
    if aligned_len > MAX_WAVE_BYTES {
        return Err(DirectIoError::InvalidRequest(
            "single aligned read exceeds MAX_WAVE_BYTES",
        ));
    }
    Ok(AlignedWindow {
        aligned_offset,
        aligned_len,
        head_skip,
        payload_len: req.len,
    })
}

/// RAII sector-aligned byte buffer for `FILE_FLAG_NO_BUFFERING` / `O_DIRECT`.
struct AlignedBuffer {
    ptr: NonNull<u8>,
    layout: Layout,
}

impl AlignedBuffer {
    fn new(size: usize, align: usize) -> Result<Self, DirectIoError> {
        if size == 0 {
            return Err(DirectIoError::InvalidRequest(
                "cannot allocate zero-length aligned buffer",
            ));
        }
        let layout = Layout::from_size_align(size, align)
            .map_err(|_| DirectIoError::InvalidConfig("invalid aligned buffer layout"))?;
        // SAFETY: `size > 0` and `layout` passed `Layout::from_size_align`.
        let raw = unsafe { alloc(layout) };
        let ptr = NonNull::new(raw).ok_or_else(|| {
            DirectIoError::Io(io::Error::new(
                io::ErrorKind::OutOfMemory,
                "aligned buffer allocation failed",
            ))
        })?;
        Ok(Self { ptr, layout })
    }

    fn as_mut_ptr(&mut self) -> *mut u8 {
        self.ptr.as_ptr()
    }

    fn as_slice(&self, valid_len: usize) -> &[u8] {
        let clamped = valid_len.min(self.layout.size());
        // SAFETY: `ptr` is valid for `self.layout.size()` bytes; callers only
        // read up to the byte count actually written by the OS read syscall.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), clamped) }
    }
}

impl Drop for AlignedBuffer {
    fn drop(&mut self) {
        // SAFETY: `ptr` was allocated with `self.layout` by `std::alloc::alloc`.
        unsafe { dealloc(self.ptr.as_ptr(), self.layout) };
    }
}

fn validate_requests(requests: &[ReadRequest], sector_bytes: usize) -> Result<Vec<AlignedWindow>, DirectIoError> {
    if requests.len() > MAX_WAVE_REQUESTS {
        return Err(DirectIoError::InvalidRequest("wave exceeds MAX_WAVE_REQUESTS (256)"));
    }
    let mut total_req: usize = 0;
    let mut total_aligned: usize = 0;
    let mut windows = Vec::with_capacity(requests.len());
    for &req in requests {
        total_req = total_req
            .checked_add(req.len)
            .ok_or(DirectIoError::InvalidRequest("total request bytes overflow"))?;
        if total_req > MAX_WAVE_BYTES {
            return Err(DirectIoError::InvalidRequest(
                "total requested bytes exceed MAX_WAVE_BYTES",
            ));
        }
        let w = align_window(req, sector_bytes)?;
        total_aligned = total_aligned
            .checked_add(w.aligned_len)
            .ok_or(DirectIoError::InvalidRequest("total aligned bytes overflow"))?;
        if total_aligned > MAX_WAVE_BYTES.saturating_mul(2) {
            return Err(DirectIoError::InvalidRequest(
                "total sector-aligned wave footprint too large",
            ));
        }
        windows.push(w);
    }
    Ok(windows)
}

fn reject_symlink(path: &Path) -> Result<(), DirectIoError> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(DirectIoError::SymlinkRefused);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(DirectIoError::SymlinkRefused);
        }
    }
    Ok(())
}

fn read_wave_buffered(
    path: &Path,
    requests: &[ReadRequest],
    fallback_reason: Option<String>,
) -> Result<DirectIoWaveResult, DirectIoError> {
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();
    let mut chunks = Vec::with_capacity(requests.len());
    let mut total_bytes_read = 0usize;
    for &req in requests {
        if req.len == 0 || req.offset >= file_len {
            chunks.push(Vec::new());
            continue;
        }
        let avail = usize::try_from(file_len - req.offset).unwrap_or(req.len);
        let take = req.len.min(avail);
        let mut buf = vec![0u8; take];
        file.seek(SeekFrom::Start(req.offset))?;
        file.read_exact(&mut buf)?;
        total_bytes_read += buf.len();
        chunks.push(buf);
    }
    Ok(DirectIoWaveResult {
        backend: DirectIoBackend::BufferedFallback,
        fallback_reason,
        chunks,
        total_bytes_read,
        aligned_bytes_read: total_bytes_read as u64,
    })
}

fn slice_aligned_window(buf: &AlignedBuffer, bytes_read: usize, win: AlignedWindow) -> Vec<u8> {
    if bytes_read <= win.head_skip || win.payload_len == 0 {
        return Vec::new();
    }
    let avail = bytes_read - win.head_skip;
    let take = avail.min(win.payload_len);
    let end = win.head_skip + take;
    buf.as_slice(end)[win.head_skip..end].to_vec()
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_HANDLE_EOF, ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER, ERROR_IO_PENDING,
        GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetFileAttributesW, ReadFile, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_NO_BUFFERING,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_OVERLAPPED, FILE_FLAG_RANDOM_ACCESS, FILE_SHARE_READ,
        INVALID_FILE_ATTRIBUTES, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Threading::CreateEventW;
    use windows_sys::Win32::System::IO::{GetOverlappedResult, OVERLAPPED};

    struct OwnedHandle(HANDLE);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: handle is owned exclusively by this wrapper.
                unsafe { CloseHandle(self.0) };
            }
        }
    }

    pub fn try_read_wave_direct(
        path: &Path,
        windows: &[AlignedWindow],
        cfg: DirectIoConfig,
    ) -> Result<DirectIoWaveResult, DirectIoError> {
        let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        wide.push(0);

        // SAFETY: `wide` is NUL-terminated UTF-16 and lives across the call.
        let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
        if attrs == INVALID_FILE_ATTRIBUTES {
            return Err(DirectIoError::Io(io::Error::last_os_error()));
        }
        if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(DirectIoError::SymlinkRefused);
        }

        let flags =
            FILE_FLAG_NO_BUFFERING | FILE_FLAG_OVERLAPPED | FILE_FLAG_RANDOM_ACCESS | FILE_FLAG_OPEN_REPARSE_POINT;
        // SAFETY: read-only open with NUL-terminated UTF-16 path.
        let raw_file = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ,
                std::ptr::null(),
                OPEN_EXISTING,
                flags,
                std::ptr::null_mut(),
            )
        };
        if raw_file == INVALID_HANDLE_VALUE {
            return Err(DirectIoError::Io(io::Error::last_os_error()));
        }
        let file = OwnedHandle(raw_file);

        let mut chunks = vec![Vec::new(); windows.len()];
        let mut total_bytes_read = 0usize;
        let mut aligned_bytes_read = 0u64;

        let batch_size = cfg.queue_depth.min(MAX_QUEUE_DEPTH);
        let mut start = 0usize;
        while start < windows.len() {
            let end = (start + batch_size).min(windows.len());
            let mut active: Vec<(usize, AlignedWindow, AlignedBuffer, Box<OVERLAPPED>, OwnedHandle, bool)> =
                Vec::with_capacity(end - start);

            for (idx, &win) in windows.iter().enumerate().take(end).skip(start) {
                if win.payload_len == 0 {
                    continue;
                }
                let mut buf = AlignedBuffer::new(win.aligned_len, cfg.sector_bytes)?;
                // SAFETY: creates a manual-reset unsignaled event owned by `OwnedHandle`.
                let raw_evt = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
                if raw_evt.is_null() {
                    return Err(DirectIoError::Io(io::Error::last_os_error()));
                }
                let evt = OwnedHandle(raw_evt);
                let mut ov = Box::new(OVERLAPPED::default());
                ov.Anonymous.Anonymous.Offset = win.aligned_offset as u32;
                ov.Anonymous.Anonymous.OffsetHigh = (win.aligned_offset >> 32) as u32;
                ov.hEvent = evt.0;

                let len_u32 = u32::try_from(win.aligned_len)
                    .map_err(|_| DirectIoError::InvalidRequest("aligned_len exceeds u32"))?;
                let mut got: u32 = 0;
                // SAFETY: `buf`, `ov`, and `evt` remain heap/pinned until after
                // `GetOverlappedResult(..., TRUE)` completes below before `active` drops.
                let ok = unsafe { ReadFile(file.0, buf.as_mut_ptr(), len_u32, &mut got, ov.as_mut()) };
                if ok != 0 {
                    chunks[idx] = slice_aligned_window(&buf, got as usize, win);
                    total_bytes_read += chunks[idx].len();
                    aligned_bytes_read += got as u64;
                } else {
                    let err = unsafe { GetLastError() };
                    if err == ERROR_HANDLE_EOF {
                        chunks[idx] = Vec::new();
                    } else if err == ERROR_IO_PENDING {
                        active.push((idx, win, buf, ov, evt, true));
                    } else {
                        // Drain any earlier pending I/Os before propagating the error.
                        for (_, _, _, ref mut pend_ov, _, _) in active.iter_mut() {
                            let mut ignored = 0u32;
                            unsafe {
                                GetOverlappedResult(file.0, pend_ov.as_mut(), &mut ignored, 1);
                            }
                        }
                        return Err(DirectIoError::Io(io::Error::from_raw_os_error(err as i32)));
                    }
                }
            }

            let mut first_err: Option<io::Error> = None;
            for (idx, win, buf, mut ov, _evt, _) in active.into_iter() {
                let mut got: u32 = 0;
                // SAFETY: blocks until kernel finishes writing into `buf` before drop.
                let ok = unsafe { GetOverlappedResult(file.0, ov.as_mut(), &mut got, 1) };
                if ok != 0 {
                    if first_err.is_none() {
                        chunks[idx] = slice_aligned_window(&buf, got as usize, win);
                        total_bytes_read += chunks[idx].len();
                        aligned_bytes_read += got as u64;
                    }
                } else {
                    let err = unsafe { GetLastError() };
                    if err != ERROR_HANDLE_EOF && first_err.is_none() {
                        first_err = Some(io::Error::from_raw_os_error(err as i32));
                    }
                }
            }
            if let Some(err) = first_err {
                return Err(DirectIoError::Io(err));
            }
            start = end;
        }

        Ok(DirectIoWaveResult {
            backend: DirectIoBackend::DirectNoBuffer,
            fallback_reason: None,
            chunks,
            total_bytes_read,
            aligned_bytes_read,
        })
    }

    pub fn is_fallback_error(err: &DirectIoError) -> bool {
        match err {
            DirectIoError::Io(io_err) => matches!(
                io_err.raw_os_error().map(|c| c as u32),
                Some(ERROR_INVALID_PARAMETER | ERROR_INVALID_FUNCTION)
            ),
            _ => false,
        }
    }
}

#[cfg(unix)]
mod platform {
    use super::*;
    use std::os::unix::fs::{FileExt, OpenOptionsExt};

    pub fn try_read_wave_direct(
        path: &Path,
        windows: &[AlignedWindow],
        cfg: DirectIoConfig,
    ) -> Result<DirectIoWaveResult, DirectIoError> {
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(target_os = "linux")]
        let flags = libc::O_NOFOLLOW | libc::O_DIRECT;
        #[cfg(not(target_os = "linux"))]
        let flags = libc::O_NOFOLLOW;
        opts.custom_flags(flags);
        let file = opts.open(path)?;

        let mut chunks = vec![Vec::new(); windows.len()];
        let mut total_bytes_read = 0usize;
        let mut aligned_bytes_read = 0u64;

        let batch_size = cfg.queue_depth.min(MAX_QUEUE_DEPTH);
        for (batch_idx, batch) in windows.chunks(batch_size).enumerate() {
            let base = batch_idx * batch_size;
            let results: Vec<Result<(Vec<u8>, u64), DirectIoError>> = std::thread::scope(|s| {
                let handles: Vec<_> = batch
                    .iter()
                    .copied()
                    .map(|win| {
                        let f = &file;
                        s.spawn(move || -> Result<(Vec<u8>, u64), DirectIoError> {
                            if win.payload_len == 0 {
                                return Ok((Vec::new(), 0));
                            }
                            let mut buf = AlignedBuffer::new(win.aligned_len, cfg.sector_bytes)?;
                            // SAFETY: `buf.as_mut_ptr()` points to `win.aligned_len` writable bytes.
                            let slice = unsafe { std::slice::from_raw_parts_mut(buf.as_mut_ptr(), win.aligned_len) };
                            let mut filled = 0usize;
                            while filled < win.aligned_len {
                                let n = f.read_at(&mut slice[filled..], win.aligned_offset + filled as u64)?;
                                if n == 0 {
                                    break;
                                }
                                filled += n;
                                // Partial sector read indicates EOF under O_DIRECT; stop cleanly.
                                if !filled.is_multiple_of(cfg.sector_bytes) {
                                    break;
                                }
                            }
                            Ok((slice_aligned_window(&buf, filled, win), filled as u64))
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|h| {
                        h.join()
                            .unwrap_or_else(|_| Err(DirectIoError::Io(io::Error::other("direct I/O worker panicked"))))
                    })
                    .collect()
            });
            for (offset_i, item) in results.into_iter().enumerate() {
                let (data, got) = item?;
                total_bytes_read += data.len();
                aligned_bytes_read += got;
                chunks[base + offset_i] = data;
            }
        }

        #[cfg(target_os = "linux")]
        let backend = DirectIoBackend::DirectNoBuffer;
        #[cfg(not(target_os = "linux"))]
        let backend = DirectIoBackend::BufferedFallback;
        Ok(DirectIoWaveResult {
            backend,
            fallback_reason: if cfg!(target_os = "linux") {
                None
            } else {
                Some("O_DIRECT is Linux-only on Unix targets".to_string())
            },
            chunks,
            total_bytes_read,
            aligned_bytes_read,
        })
    }

    pub fn is_fallback_error(err: &DirectIoError) -> bool {
        match err {
            DirectIoError::Io(io_err) => matches!(io_err.raw_os_error(), Some(libc::EINVAL | libc::EOPNOTSUPP)),
            _ => false,
        }
    }
}

/// Execute a bounded wave of read requests, bypassing OS page cache when
/// `cfg.enabled` is true and supported by the underlying drive/filesystem.
pub fn read_wave(
    path: &Path,
    requests: &[ReadRequest],
    cfg: DirectIoConfig,
) -> Result<DirectIoWaveResult, DirectIoError> {
    cfg.validate()?;
    let windows = validate_requests(requests, cfg.sector_bytes)?;
    reject_symlink(path)?;

    if !cfg.enabled {
        return read_wave_buffered(path, requests, None);
    }

    match platform::try_read_wave_direct(path, &windows, cfg) {
        Ok(res) => Ok(res),
        Err(err) if platform::is_fallback_error(&err) => read_wave_buffered(path, requests, Some(err.to_string())),
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::colibri_northpole_tiering::plan_direct_io_bypass;
    use std::io::Write;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_file(name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let path = std::env::temp_dir().join(format!("nxdb_direct_io_{name}_{}_{}.bin", std::process::id(), nanos));
        let mut f = File::create(&path).unwrap();
        f.write_all(bytes).unwrap();
        f.sync_all().unwrap();
        path
    }

    #[test]
    fn default_is_disabled_and_config_guards_reject_bad_values() {
        let def = DirectIoConfig::default();
        assert!(!def.enabled);
        assert!(def.validate().is_ok());

        let mut bad = def;
        bad.queue_depth = 0;
        assert!(bad.validate().is_err());
        bad.queue_depth = MAX_QUEUE_DEPTH + 1;
        assert!(bad.validate().is_err());

        bad.queue_depth = 4;
        bad.sector_bytes = 3000;
        assert!(bad.validate().is_err());
        bad.sector_bytes = 256;
        assert!(bad.validate().is_err());

        let plan = plan_direct_io_bypass(25_000_000_000, 10_000_000_000, 8_000_000_000, 4096).unwrap();
        let cfg = DirectIoConfig::from_plan(&plan, true).unwrap();
        assert!(cfg.enabled);
        assert_eq!(cfg.queue_depth, 8);
        assert_eq!(cfg.sector_bytes, 4096);
    }

    #[test]
    fn align_window_rounds_safely_and_catches_overflow() {
        let w = align_window(
            ReadRequest {
                offset: 5000,
                len: 1000,
            },
            4096,
        )
        .unwrap();
        assert_eq!(w.aligned_offset, 4096);
        assert_eq!(w.head_skip, 904);
        assert_eq!(w.aligned_len, 4096);
        assert_eq!(w.payload_len, 1000);

        assert!(align_window(
            ReadRequest {
                offset: u64::MAX - 10,
                len: 32,
            },
            4096,
        )
        .is_err());

        let too_many = vec![ReadRequest { offset: 0, len: 1 }; MAX_WAVE_REQUESTS + 1];
        assert!(validate_requests(&too_many, 4096).is_err());
    }

    #[test]
    fn direct_wave_matches_buffered_across_unaligned_and_eof_reads() {
        let data: Vec<u8> = (0..(13 * 1024 + 317)).map(|i| (i * 37 % 251) as u8).collect();
        let path = make_temp_file("parity", &data);
        let reqs = [
            ReadRequest { offset: 0, len: 17 },
            ReadRequest { offset: 4090, len: 100 },
            ReadRequest {
                offset: 8192,
                len: 4096,
            },
            ReadRequest {
                offset: (data.len() - 55) as u64,
                len: 500, // crosses EOF intentionally
            },
            ReadRequest {
                offset: (data.len() + 100) as u64,
                len: 64, // completely past EOF
            },
            ReadRequest { offset: 1024, len: 0 },
        ];

        let buffered = read_wave(&path, &reqs, DirectIoConfig::default()).unwrap();
        assert_eq!(buffered.backend, DirectIoBackend::BufferedFallback);

        let direct = read_wave(
            &path,
            &reqs,
            DirectIoConfig {
                enabled: true,
                queue_depth: 4,
                sector_bytes: 4096,
            },
        )
        .unwrap();

        let _ = std::fs::remove_file(&path);

        assert_eq!(direct.chunks, buffered.chunks);
        assert_eq!(direct.total_bytes_read, buffered.total_bytes_read);
        assert_eq!(direct.chunks[0], &data[0..17]);
        assert_eq!(direct.chunks[1], &data[4090..4190]);
        assert_eq!(direct.chunks[2], &data[8192..12288]);
        assert_eq!(direct.chunks[3], &data[data.len() - 55..]);
        assert!(direct.chunks[4].is_empty());
        assert!(direct.chunks[5].is_empty());
        if cfg!(any(windows, target_os = "linux")) {
            // Note: on tmpfs/virtual FS direct I/O may gracefully fall back.
            assert!(direct.backend == DirectIoBackend::DirectNoBuffer || direct.fallback_reason.is_some());
        }
    }
}

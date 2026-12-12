// =============================================================================
// File: crates/nxdb/src/write_probe.rs
// Purpose: Bounded write probe (plan row NXDB-26). The read probe (storage.rs) measures how fast a drive reads;
//          NXDB also writes (journals, caches, partitions), and the right tier for a writer depends on durable write
//          speed and on how long one fsync takes. This probe measures both on a scratch file the operator names:
//          a sequential pass (time until the OS accepts the bytes, then until they are durable) and small appends
//          each followed by fdatasync (latency p50 / p95 / max).
//
// Inputs:  a NEW scratch-file path chosen by the operator (CLI argument) and limits.
// Outputs: WriteProbeResult (JSON-serialisable); the scratch file is always removed.
// Security controls:
//   - Writes wear the drive, so the probe is never run automatically, writes at most 64 MiB plus at most 256
//     appends of 4 KiB, and stops at a wall-clock cap (default 10 s, at most 60 s) (CWE-400, NIST SC-5).
//   - The scratch file is created with create_new (O_CREAT|O_EXCL): an existing file or symlink at the path is
//     refused, so the probe can never overwrite or follow into someone else's file (CWE-59, CWE-367); mode 0600
//     on Unix.
//   - The file is removed on every exit path, including errors and panics (a guard's Drop).
//   - The payload is pseudo-random (xorshift64*) only so that compressing or deduplicating drives and
//     filesystems cannot fake speed; it is NOT used for anything secret.
// Dependencies: std only.
// =============================================================================

use serde::Serialize;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Most bytes the sequential pass may write.
pub const MAX_WRITE_PROBE_BYTES: u64 = 64 << 20;
/// Most fsync'd appends.
pub const MAX_APPENDS: u32 = 256;
/// Longest wall-clock time allowed.
pub const MAX_WRITE_PROBE_TIME: Duration = Duration::from_secs(60);
/// Size of one append.
pub const APPEND_BYTES: usize = 4096;
/// Size of one sequential write call.
const BLOCK: usize = 1 << 20;

/// Limits for one write probe.
#[derive(Debug, Clone, Copy)]
pub struct WriteProbeLimits {
    /// Bytes for the sequential pass (rounded down to whole 1 MiB blocks, at least one block).
    pub max_bytes: u64,
    /// Number of 4 KiB appends, each followed by fdatasync.
    pub appends: u32,
    /// Wall-clock cap for the whole probe.
    pub max_time: Duration,
}

impl Default for WriteProbeLimits {
    /// 16 MiB sequential, 32 appends, 10 s.
    fn default() -> Self {
        WriteProbeLimits {
            max_bytes: 16 << 20,
            appends: 32,
            max_time: Duration::from_secs(10),
        }
    }
}

/// What one write probe measured.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct WriteProbeResult {
    /// Bytes written by the sequential pass.
    pub seq_bytes: u64,
    /// MB/s until the OS accepted the bytes (page cache; an upper bound, not the drive's speed).
    pub seq_buffered_mb_s: f64,
    /// MB/s until fsync returned: the bytes are on stable storage. Short runs fit in a drive's fast write cache,
    /// so this is a burst figure, not sustained speed.
    pub seq_durable_mb_s: f64,
    /// Time the final fsync of the sequential pass took, ms.
    pub seq_fsync_ms: f64,
    /// Appends done (fewer than asked when the time cap hit).
    pub appends_done: u32,
    /// Latency of one 4 KiB append + fdatasync, microseconds.
    pub append_fsync_us_p50: f64,
    pub append_fsync_us_p95: f64,
    pub append_fsync_us_max: f64,
    /// All bytes written (sequential + appends), for the wear ledger.
    pub bytes_total: u64,
    pub elapsed_ms: f64,
    /// True when the time cap ended the probe early.
    pub stopped_early: bool,
    /// True when the scratch file was removed.
    pub removed: bool,
}

/// Removes the scratch file when dropped (every exit path).
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// xorshift64* step. NOT cryptographic: only makes the payload incompressible.
fn next(state: &mut u64) -> u64 {
    *state ^= *state >> 12;
    *state ^= *state << 25;
    *state ^= *state >> 27;
    state.wrapping_mul(0x2545_f491_4f6c_dd1d)
}

/// Fills `buf` with pseudo-random bytes.
fn fill(buf: &mut [u8], state: &mut u64) {
    for c in buf.chunks_mut(8) {
        let v = next(state).to_le_bytes();
        c.copy_from_slice(&v[..c.len()]);
    }
}

/// Percentile (nearest rank) of sorted values; 0 when empty.
fn pct(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let i = ((p * sorted.len() as f64).ceil() as usize).clamp(1, sorted.len()) - 1;
    sorted[i]
}

/// Runs one bounded write probe on a NEW file at `path`, then removes it.
///
/// * `path` - must not exist; its folder must exist. The probe measures the drive that holds this folder.
/// * `lim` - must satisfy the module caps (`MAX_WRITE_PROBE_BYTES`, `MAX_APPENDS`, `MAX_WRITE_PROBE_TIME`).
///
/// Errors: `InvalidInput` for limits over the caps; `AlreadyExists` when the path exists (file, folder or symlink);
/// any I/O error from the drive. The scratch file is removed in every case.
pub fn probe_writes(path: &Path, lim: WriteProbeLimits) -> std::io::Result<WriteProbeResult> {
    use std::io::{Error, ErrorKind};
    if lim.max_bytes > MAX_WRITE_PROBE_BYTES || lim.appends > MAX_APPENDS || lim.max_time > MAX_WRITE_PROBE_TIME {
        return Err(Error::new(ErrorKind::InvalidInput, "write probe limits over the caps"));
    }
    let mut opts = OpenOptions::new();
    // SECURITY: O_CREAT|O_EXCL refuses an existing file or symlink at the path (CWE-59, CWE-367).
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    let guard = Scratch(path.to_path_buf());
    let start = Instant::now();
    let deadline = start + lim.max_time;
    let mut state = 0x9e37_79b9_7f4a_7c15u64 ^ u64::from(std::process::id());
    let mut buf = vec![0u8; BLOCK];
    let blocks = (lim.max_bytes / BLOCK as u64).max(1);
    let mut stopped_early = false;

    // Pass 1: sequential writes, then one fsync. The payload is generated once, before timing (generating it
    // inside the loop capped results near the generator's ~2 GB/s); each block then stamps its number into the
    // first 8 bytes of every 4 KiB page, so no page repeats and dedup cannot skip writes.
    fill(&mut buf, &mut state);
    let t0 = Instant::now();
    let mut seq_bytes = 0u64;
    for b in 0..blocks {
        if Instant::now() >= deadline {
            stopped_early = true;
            break;
        }
        for page in buf.chunks_mut(4096) {
            page[..8].copy_from_slice(&b.to_le_bytes());
        }
        f.write_all(&buf)?;
        seq_bytes += BLOCK as u64;
    }
    let buffered = t0.elapsed();
    let ts = Instant::now();
    f.sync_all()?;
    let sync = ts.elapsed();
    let durable = t0.elapsed();

    // Pass 2: small appends, each made durable with fdatasync (what a journal commit costs).
    let mut lat = Vec::with_capacity(lim.appends as usize);
    let mut small = [0u8; APPEND_BYTES];
    for _ in 0..lim.appends {
        if Instant::now() >= deadline {
            stopped_early = true;
            break;
        }
        fill(&mut small, &mut state);
        let t = Instant::now();
        f.write_all(&small)?;
        f.sync_data()?;
        lat.push(t.elapsed().as_secs_f64() * 1e6);
    }
    drop(f);
    lat.sort_by(f64::total_cmp);
    let appends_done = lat.len() as u32;
    let mb = |b: u64, d: Duration| {
        if d.as_secs_f64() > 0.0 {
            b as f64 / 1e6 / d.as_secs_f64()
        } else {
            0.0
        }
    };
    let removed = std::fs::remove_file(&guard.0).is_ok();
    Ok(WriteProbeResult {
        seq_bytes,
        seq_buffered_mb_s: mb(seq_bytes, buffered),
        seq_durable_mb_s: mb(seq_bytes, durable),
        seq_fsync_ms: sync.as_secs_f64() * 1e3,
        appends_done,
        append_fsync_us_p50: pct(&lat, 0.50),
        append_fsync_us_p95: pct(&lat, 0.95),
        append_fsync_us_max: lat.last().copied().unwrap_or(0.0),
        bytes_total: seq_bytes + u64::from(appends_done) * APPEND_BYTES as u64,
        elapsed_ms: start.elapsed().as_secs_f64() * 1e3,
        stopped_early,
        removed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probes_and_cleans_up() {
        let d = std::env::temp_dir().join(format!("nxdb-wprobe-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("scratch.bin");
        let lim = WriteProbeLimits {
            max_bytes: 2 << 20,
            appends: 8,
            max_time: Duration::from_secs(20),
        };
        let r = probe_writes(&p, lim).unwrap();
        assert_eq!(r.seq_bytes, 2 << 20);
        assert_eq!(r.appends_done, 8);
        assert_eq!(r.bytes_total, (2 << 20) + 8 * 4096);
        assert!(r.seq_durable_mb_s > 0.0 && r.seq_durable_mb_s <= r.seq_buffered_mb_s);
        assert!(r.append_fsync_us_p50 > 0.0 && r.append_fsync_us_p50 <= r.append_fsync_us_max);
        assert!(r.removed && !p.exists() && !r.stopped_early);
        // Less than one block still writes one block.
        let r = probe_writes(
            &p,
            WriteProbeLimits {
                max_bytes: 10,
                appends: 0,
                ..lim
            },
        )
        .unwrap();
        assert_eq!((r.seq_bytes, r.appends_done, r.append_fsync_us_p50), (1 << 20, 0, 0.0));

        // An existing file is never touched.
        std::fs::write(&p, b"keep").unwrap();
        assert_eq!(
            probe_writes(&p, lim).unwrap_err().kind(),
            std::io::ErrorKind::AlreadyExists
        );
        assert_eq!(std::fs::read(&p).unwrap(), b"keep");
        // A symlink is not followed, and its target is left alone.
        #[cfg(unix)]
        {
            let l = d.join("link.bin");
            std::os::unix::fs::symlink(&p, &l).unwrap();
            assert_eq!(
                probe_writes(&l, lim).unwrap_err().kind(),
                std::io::ErrorKind::AlreadyExists
            );
            assert_eq!(std::fs::read(&p).unwrap(), b"keep");
            // A dangling symlink is refused too (O_EXCL).
            let dangling = d.join("dangling.bin");
            std::os::unix::fs::symlink(d.join("nowhere"), &dangling).unwrap();
            assert_eq!(
                probe_writes(&dangling, lim).unwrap_err().kind(),
                std::io::ErrorKind::AlreadyExists
            );
            assert!(!d.join("nowhere").exists());
        }
        // Over the caps: refused before anything is created.
        let q = d.join("big.bin");
        for bad in [
            WriteProbeLimits {
                max_bytes: MAX_WRITE_PROBE_BYTES + 1,
                ..lim
            },
            WriteProbeLimits {
                appends: MAX_APPENDS + 1,
                ..lim
            },
            WriteProbeLimits {
                max_time: MAX_WRITE_PROBE_TIME + Duration::from_secs(1),
                ..lim
            },
        ] {
            assert_eq!(
                probe_writes(&q, bad).unwrap_err().kind(),
                std::io::ErrorKind::InvalidInput
            );
            assert!(!q.exists());
        }
        // A zero time cap stops at once and still removes the file.
        let r = probe_writes(
            &q,
            WriteProbeLimits {
                max_time: Duration::ZERO,
                ..lim
            },
        )
        .unwrap();
        assert!(r.stopped_early && r.removed && !q.exists());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn percentiles_and_payload() {
        let v: Vec<f64> = (1..=100).map(f64::from).collect();
        assert_eq!((pct(&v, 0.5), pct(&v, 0.95), pct(&[], 0.5)), (50.0, 95.0, 0.0));
        // Payload does not repeat between blocks (no dedup / compression shortcut).
        let mut s = 1u64;
        let (mut a, mut b) = (vec![0u8; 4096], vec![0u8; 4096]);
        fill(&mut a, &mut s);
        fill(&mut b, &mut s);
        assert_ne!(a, b);
    }
}

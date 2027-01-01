// =============================================================================
// File: crates/nxdb/src/storage.rs
// Purpose: Storage-class detection and bounded read probes for the NXDB
//          storage-aware router (plan row NXDB-2). The router needs to know,
//          per partition file, whether it sits on NVMe, SATA SSD, HDD or a
//          network/unknown mount, and how fast that device really reads
//          (sequential MB/s, random-read latency), so it can place hot
//          partitions on fast tiers and avoid random reads on spinning disks.
// Inputs:  a filesystem path chosen by the local operator (CLI argument).
// Outputs: `DeviceProfile` (class + measured or typical numbers).
// Trust boundaries: the path is operator input; /sys files are kernel data.
// Security controls:
//   - Read-only: probes open files read-only and never write, truncate or
//     delete (NIST AC-6 least privilege). The write probe lives in
//     write_probe.rs (NXDB-26), behind its own command and caps.
//   - Bounded work: every probe has a byte cap and a wall-clock cap so a slow
//     or failing disk cannot hang the caller (CWE-400, NIST SC-5) - this is
//     the "reduce strain" rule from the drive safeguards (DRV rows).
//   - /sys reads are size-capped and parsed with allow-listed characters
//     (CWE-20); device names are checked before being joined into a path
//     (CWE-22).
//   - Capacity, bytes written since boot and uptime (for the wear budget,
//     NXDB-25) come from /sys/class/block and /proc/uptime: read-only,
//     unprivileged, names allow-listed, reads capped.
// Dependencies: std only.
// =============================================================================

use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::time::{Duration, Instant};

/// Broad storage class of the device that holds a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceClass {
    /// RAM-backed filesystem (tmpfs / ramfs).
    Ram,
    /// NVMe solid-state drive.
    Nvme,
    /// SATA/SAS solid-state drive (non-rotational, not NVMe).
    Ssd,
    /// Rotational hard disk.
    Hdd,
    /// Network or virtual block device whose medium is not visible to us.
    Network,
    /// Could not tell (non-Linux host, container overlay, permissions).
    Unknown,
}

/// Typical, *not measured*, figures for a device class. Used only when no
/// probe was run. Sources: vendor datasheets and common review figures for
/// 2024-2026 consumer drives; they are planning defaults, not promises.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct TypicalFigures {
    /// Sequential read throughput, MB/s (10^6 bytes per second).
    pub seq_read_mb_s: f64,
    /// Latency of one small random read, microseconds (queue depth 1).
    pub random_read_us: f64,
    /// Whether random reads should be avoided (seek-bound media).
    pub avoid_random: bool,
}

impl DeviceClass {
    /// Planning defaults for this class (see `TypicalFigures`).
    ///
    /// The numbers are deliberately conservative mid-range values:
    /// PCIe 4.0 NVMe ~5,000 MB/s and ~80 us QD1 4K; SATA SSD ~500 MB/s and
    /// ~100 us; 7,200 rpm HDD ~150 MB/s and ~8,000 us (seek + half rotation).
    pub fn typical(self) -> TypicalFigures {
        match self {
            DeviceClass::Ram => TypicalFigures {
                seq_read_mb_s: 20_000.0,
                random_read_us: 1.0,
                avoid_random: false,
            },
            DeviceClass::Nvme => TypicalFigures {
                seq_read_mb_s: 5_000.0,
                random_read_us: 80.0,
                avoid_random: false,
            },
            DeviceClass::Ssd => TypicalFigures {
                seq_read_mb_s: 500.0,
                random_read_us: 100.0,
                avoid_random: false,
            },
            DeviceClass::Hdd => TypicalFigures {
                seq_read_mb_s: 150.0,
                random_read_us: 8_000.0,
                avoid_random: true,
            },
            // Network/unknown: assume a slow SATA-class link and seek-like latency.
            DeviceClass::Network => TypicalFigures {
                seq_read_mb_s: 100.0,
                random_read_us: 2_000.0,
                avoid_random: true,
            },
            DeviceClass::Unknown => TypicalFigures {
                seq_read_mb_s: 200.0,
                random_read_us: 1_000.0,
                avoid_random: true,
            },
        }
    }
}

/// Where the numbers in a `DeviceProfile` came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FigureSource {
    /// Class defaults from `DeviceClass::typical`.
    Typical,
    /// Measured by `probe_reads` with uncached (O_DIRECT) reads.
    MeasuredDirect,
    /// Measured with buffered reads; may include page-cache hits, so it is an
    /// upper bound on device speed, not the device speed.
    MeasuredBuffered,
}

/// Everything the planner needs to know about one storage tier.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceProfile {
    pub class: DeviceClass,
    pub seq_read_mb_s: f64,
    pub random_read_us: f64,
    pub avoid_random: bool,
    pub source: FigureSource,
    /// Kernel block-device name when known (e.g. "nvme0n1"), for reports only.
    pub device: Option<String>,
    /// Filesystem type from /proc/mounts when known (e.g. "ext4", "btrfs", "ntfs3").
    #[serde(default)]
    pub fs_type: Option<String>,
}

/// What a filesystem type means for NXDB partitions (write path, O_DIRECT, wear).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsTraits {
    /// Copy-on-write (btrfs, zfs, bcachefs, apfs): random in-place writes fragment files
    /// and amplify writes; append-only partition files suit it best.
    pub copy_on_write: bool,
    /// Metadata journaling or CoW consistency; false for exFAT/FAT (power loss can
    /// corrupt a partition being written, so NXDB writes there via temp file + rename only).
    pub crash_consistent: bool,
    /// Whether O_DIRECT is normally accepted (tmpfs and many FUSE mounts refuse it).
    pub direct_io: bool,
    /// Largest single file the filesystem allows, bytes (FAT32: 4 GiB - 1).
    pub max_file_bytes: u64,
    /// Short operator note.
    pub note: String,
}

/// Traits of a filesystem type name (Linux /proc/mounts names, plus Windows names
/// for profiles produced on the PC). Unknown types get the careful defaults.
pub fn fs_traits(fs_type: &str) -> FsTraits {
    let t = |cow, cc, dio, max, note: &str| FsTraits {
        copy_on_write: cow,
        crash_consistent: cc,
        direct_io: dio,
        max_file_bytes: max,
        note: note.to_string(),
    };
    match fs_type {
        "ext4" | "ext3" => t(false, true, true, 16 << 40, "journaling; in-place writes fine"),
        "xfs" => t(false, true, true, u64::MAX >> 1, "journaling; good for large sequential partition files"),
        "btrfs" | "zfs" | "bcachefs" | "apfs" => t(true, true, false, u64::MAX >> 1, "copy-on-write: write partitions append-only, seal, then read; set nodatacow only for scratch, never for sealed data"),
        "ntfs" | "ntfs3" | "fuseblk" => t(false, true, true, 16 << 40, "NTFS journaling; avoid NTFS compression on partition files (slow random reads)"),
        "exfat" | "vfat" | "msdos" => t(false, false, false, (4u64 << 30) - 1, "no journal (and FAT32 4 GiB file cap): removable media, read-mostly archives only"),
        "tmpfs" | "ramfs" => t(false, false, false, u64::MAX >> 1, "RAM: lost on reboot; hot tier only"),
        "f2fs" => t(false, true, true, 16 << 40, "flash-friendly log-structured fs; fine for SSDs"),
        _ => t(false, false, false, 4u64 << 30, "unknown filesystem: careful defaults"),
    }
}

impl DeviceProfile {
    /// Profile built from class defaults only.
    pub fn typical(class: DeviceClass) -> Self {
        let t = class.typical();
        DeviceProfile {
            class,
            seq_read_mb_s: t.seq_read_mb_s,
            random_read_us: t.random_read_us,
            avoid_random: t.avoid_random,
            source: FigureSource::Typical,
            device: None,
            fs_type: None,
        }
    }
}

/// Max bytes read from any single /sys attribute file.
const SYSFS_READ_CAP: u64 = 256;

/// Reads a small sysfs attribute, trimmed. Returns None on any error.
///
/// Security: size-capped read (CWE-400); content is treated as data only.
fn read_sys_attr(path: &Path) -> Option<String> {
    let f = File::open(path).ok()?;
    let mut s = String::new();
    // SECURITY: cap the read so a hostile/odd file cannot exhaust memory.
    f.take(SYSFS_READ_CAP).read_to_string(&mut s).ok()?;
    Some(s.trim().to_string())
}

/// Max bytes read from a /sys `stat` line (17 counters on current kernels, each up to 20 digits).
const SYSFS_STAT_CAP: u64 = 1024;

/// Capacity of a block device or partition in bytes, from `/sys/class/block/<dev>/size` (512-byte units).
/// On Windows, `dev` is a physical-disk key from [`windows_disk_key`] (`pd<N>`, one disk) and the size comes
/// from a query-only IOCTL (windisk.rs).
///
/// Read-only and unprivileged. Returns None on other platforms, for unsafe names, or when unreadable.
/// Security: the name is allow-listed before it is joined into a /sys path (CWE-22); the read is capped (CWE-400).
pub fn device_capacity_bytes(dev: &str) -> Option<u64> {
    #[cfg(windows)]
    {
        parse_disk_key(dev).and_then(crate::windisk::disk_size)
    }
    #[cfg(not(windows))]
    {
        if !cfg!(target_os = "linux") || !is_safe_dev_name(dev) {
            return None;
        }
        let s = read_sys_attr(Path::new(&format!("/sys/class/block/{dev}/size")))?;
        s.parse::<u64>().ok()?.checked_mul(512)
    }
}

/// Bytes the whole system wrote to a device since boot (all programs, not only NXDB), from field 7 ("sectors
/// written", 512-byte units) of `/sys/class/block/<dev>/stat`.
///
/// Read-only and unprivileged; used only to show NXDB's wear budget next to what the machine writes anyway.
/// Security: allow-listed name (CWE-22), capped read (CWE-400), digits only parsed (CWE-20).
pub fn os_bytes_written(dev: &str) -> Option<u64> {
    if !cfg!(target_os = "linux") || !is_safe_dev_name(dev) {
        return None;
    }
    let f = File::open(format!("/sys/class/block/{dev}/stat")).ok()?;
    let mut s = String::new();
    // SECURITY: capped read.
    f.take(SYSFS_STAT_CAP).read_to_string(&mut s).ok()?;
    s.split_whitespace().nth(6)?.parse::<u64>().ok()?.checked_mul(512)
}

/// Seconds since boot from `/proc/uptime` (Linux), for turning `os_bytes_written` into a daily rate.
pub fn uptime_secs() -> Option<f64> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let s = read_sys_attr(Path::new("/proc/uptime"))?;
    let v = s.split_whitespace().next()?.parse::<f64>().ok()?;
    (v.is_finite() && v > 0.0).then_some(v)
}

/// Accepts only kernel-style block device names (letters, digits, '-', '_').
///
/// Security: allow-list before the name is joined into a /sys path, so a
/// crafted symlink target cannot walk out of /sys/block (CWE-22).
fn is_safe_dev_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Classifies a block device from its kernel name and rotational flag.
///
/// Pure function so it is unit-testable without real hardware.
///
/// * `name` - kernel device name, e.g. "nvme0n1", "sda", "vda", "dm-0".
/// * `rotational` - contents of `queue/rotational` ("1" or "0") if readable.
pub fn classify_block_device(name: &str, rotational: Option<&str>) -> DeviceClass {
    if name.starts_with("nvme") {
        return DeviceClass::Nvme;
    }
    if name.starts_with("zram") || name.starts_with("ram") {
        return DeviceClass::Ram;
    }
    // Virtio, Xen and network block devices hide the real medium.
    if name.starts_with("vd") || name.starts_with("xvd") || name.starts_with("nbd") || name.starts_with("rbd") {
        return DeviceClass::Network;
    }
    match rotational {
        Some("1") => DeviceClass::Hdd,
        Some("0") => DeviceClass::Ssd,
        _ => DeviceClass::Unknown,
    }
}

/// Device class of a Windows disk from its `STORAGE_BUS_TYPE` value and its seek-penalty answer (NXDB-PC-8).
///
/// Pure function so it is unit-testable on every platform. Bus numbers are the winioctl.h enum: 17 NVMe; 9 iSCSI
/// (network); 12 SD and 13 MMC (removable flash, endurance unknown); 14/15 virtual disks (medium hidden). For
/// every other bus (SATA 11, ATA 3, SAS 10, SCSI 1, RAID 8, Storage Spaces 16, USB 7, ...) the seek-penalty
/// answer decides: a seek penalty means a spinning disk, none means solid state.
pub fn class_from_windows_bus(bus_type: Option<i32>, incurs_seek_penalty: Option<bool>) -> DeviceClass {
    match (bus_type, incurs_seek_penalty) {
        (Some(17), _) => DeviceClass::Nvme,
        (Some(9), _) => DeviceClass::Network,
        (Some(12..=15), _) => DeviceClass::Unknown,
        (_, Some(true)) => DeviceClass::Hdd,
        (_, Some(false)) => DeviceClass::Ssd,
        _ => DeviceClass::Unknown,
    }
}

/// Wear-ledger key for the physical disk(s) under a Windows volume: `pd<N>`, or `pd<A>_<B>` for a volume that
/// spans disks (sorted, deduplicated). None for no disks or more than 8 (the key would be too long to be useful).
///
/// Keying on the physical disk, not the drive letter, gives every volume on one SSD a single shared budget.
pub fn windows_disk_key(disks: &[u32]) -> Option<String> {
    let mut d = disks.to_vec();
    d.sort_unstable();
    d.dedup();
    if d.is_empty() || d.len() > 8 {
        return None;
    }
    Some(format!(
        "pd{}",
        d.iter().map(u32::to_string).collect::<Vec<_>>().join("_")
    ))
}

/// Disk number of a single-disk key `pd<N>` (inverse of [`windows_disk_key`] for one disk), or None.
pub fn parse_disk_key(key: &str) -> Option<u32> {
    let n = key.strip_prefix("pd")?;
    // SECURITY: digits only, at most 4 (disk numbers < 10,000), so nothing else reaches a device name (CWE-20).
    if n.is_empty() || n.len() > 4 || !n.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    n.parse().ok()
}

/// Classifies a filesystem type name from /proc/mounts.
pub fn classify_fs_type(fs_type: &str) -> Option<DeviceClass> {
    match fs_type {
        "tmpfs" | "ramfs" => Some(DeviceClass::Ram),
        "nfs" | "nfs4" | "cifs" | "smb3" | "sshfs" | "fuse.sshfs" | "9p" | "virtiofs" | "ceph" => {
            Some(DeviceClass::Network)
        }
        _ => None,
    }
}

/// Detects the device class of the storage that holds `path`.
///
/// Linux: walks st_dev -> /sys/dev/block/MAJ:MIN -> whole-disk device and
/// reads `queue/rotational`; network/RAM filesystems are found via
/// /proc/mounts. Windows: the volume's physical disk(s), bus type and seek
/// penalty through query-only IOCTLs (windisk.rs); the device key is `pd<N>`.
/// Other platforms return `Unknown`.
///
/// Errors: none; anything unreadable yields `Unknown` (fail closed to the
/// slowest-safe assumptions, which avoid random reads).
pub fn detect_class(path: &Path) -> DeviceProfile {
    #[cfg(target_os = "linux")]
    {
        if let Some(p) = linux::detect(path) {
            return p;
        }
    }
    #[cfg(windows)]
    {
        if let Some(p) = crate::windisk::profile(path) {
            return p;
        }
    }
    let _ = path;
    DeviceProfile::typical(DeviceClass::Unknown)
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::os::unix::fs::MetadataExt;
    use std::path::PathBuf;

    /// Longest-prefix match of `path` against /proc/mounts mount points.
    fn fs_type_for(path: &Path) -> Option<String> {
        let canon = std::fs::canonicalize(path).ok()?;
        let mounts = std::fs::read_to_string("/proc/mounts").ok()?;
        let mut best: Option<(usize, String)> = None;
        for line in mounts.lines().take(10_000) {
            let mut it = line.split_whitespace();
            let (_src, mnt, fstype) = (it.next()?, it.next()?, it.next()?);
            // /proc/mounts escapes spaces as \040; good enough for prefix match.
            let mnt = mnt.replace("\\040", " ");
            if canon.starts_with(&mnt) {
                let len = mnt.len();
                if best.as_ref().is_none_or(|(l, _)| len > *l) {
                    best = Some((len, fstype.to_string()));
                }
            }
        }
        best.map(|(_, t)| t)
    }

    pub(super) fn detect(path: &Path) -> Option<DeviceProfile> {
        let fs = fs_type_for(path);
        let fs_clean = fs
            .as_deref()
            .filter(|f| f.len() <= 32 && f.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_'))
            .map(str::to_string);
        if let Some(f) = &fs_clean {
            if let Some(class) = classify_fs_type(f) {
                let mut p = DeviceProfile::typical(class);
                p.fs_type = fs_clean.clone();
                return Some(p);
            }
        }
        let meta = std::fs::metadata(path).ok()?;
        let dev = meta.dev();
        // glibc encoding of dev_t major/minor.
        let major = ((dev >> 32) & 0xffff_f000) | ((dev >> 8) & 0x0000_0fff);
        let minor = ((dev >> 12) & 0xffff_ff00) | (dev & 0x0000_00ff);
        let link = PathBuf::from(format!("/sys/dev/block/{major}:{minor}"));
        let real = std::fs::canonicalize(&link).ok()?;
        // A partition (has a `partition` file) - its parent dir is the disk.
        let disk_dir = if real.join("partition").exists() {
            real.parent()?.to_path_buf()
        } else {
            real
        };
        let name = disk_dir.file_name()?.to_str()?.to_string();
        if !is_safe_dev_name(&name) {
            return None;
        }
        // Device-mapper / md: look at the first slave to find the medium.
        let mut medium = name.clone();
        if name.starts_with("dm-") || name.starts_with("md") {
            if let Ok(rd) = std::fs::read_dir(disk_dir.join("slaves")) {
                if let Some(Ok(e)) = rd.into_iter().next() {
                    if let Some(s) = e.file_name().to_str() {
                        if is_safe_dev_name(s) {
                            medium = s.to_string();
                        }
                    }
                }
            }
        }
        // SECURITY: `medium` passed the allow-list, so this stays under /sys/block.
        let rot = read_sys_attr(&PathBuf::from(format!("/sys/block/{medium}/queue/rotational")));
        let base = medium.trim_end_matches(|c: char| c.is_ascii_digit() || c == 'p');
        let rot = rot.or_else(|| {
            if is_safe_dev_name(base) {
                read_sys_attr(&PathBuf::from(format!("/sys/block/{base}/queue/rotational")))
            } else {
                None
            }
        });
        let class = classify_block_device(&medium, rot.as_deref());
        let mut p = DeviceProfile::typical(class);
        p.device = Some(medium);
        p.fs_type = fs_clean;
        Some(p)
    }
}

/// Limits for one read probe.
#[derive(Debug, Clone, Copy)]
pub struct ProbeLimits {
    /// Max bytes read by the sequential pass.
    pub max_seq_bytes: u64,
    /// Max number of random reads.
    pub max_random_reads: u32,
    /// Size of each random read (bytes). 4096 matches a page / NVMe LBA.
    pub random_read_bytes: usize,
    /// Wall-clock cap for the whole probe.
    pub max_time: Duration,
}

impl Default for ProbeLimits {
    fn default() -> Self {
        ProbeLimits {
            max_seq_bytes: 256 * 1024 * 1024,
            max_random_reads: 512,
            random_read_bytes: 4096,
            max_time: Duration::from_secs(10),
        }
    }
}

/// Result of `probe_reads`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProbeResult {
    pub seq_read_mb_s: f64,
    pub random_read_us_p50: f64,
    pub random_read_us_p95: f64,
    pub bytes_read: u64,
    pub random_reads: u32,
    pub direct_io: bool,
    pub elapsed_ms: f64,
}

/// Page-aligned heap buffer (O_DIRECT needs aligned memory).
struct AlignedBuf {
    ptr: *mut u8,
    layout: std::alloc::Layout,
}

impl AlignedBuf {
    fn new(len: usize) -> Option<Self> {
        let layout = std::alloc::Layout::from_size_align(len, 4096).ok()?;
        // SAFETY: layout has non-zero size (callers pass >= 4096).
        let ptr = unsafe { std::alloc::alloc_zeroed(layout) };
        if ptr.is_null() {
            None
        } else {
            Some(AlignedBuf { ptr, layout })
        }
    }
    fn as_mut(&mut self) -> &mut [u8] {
        // SAFETY: ptr is a live allocation of layout.size() bytes owned by self.
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.layout.size()) }
    }
}

impl Drop for AlignedBuf {
    fn drop(&mut self) {
        // SAFETY: allocated in `new` with the same layout.
        unsafe { std::alloc::dealloc(self.ptr, self.layout) }
    }
}

/// Opens `path` read-only, preferring unbuffered direct I/O (`O_DIRECT` on Linux,
/// `FILE_FLAG_NO_BUFFERING` on Windows) so the OS page cache does not inflate
/// measured drive speeds (`HWOPT-09`). Returns `(file, used_direct)`.
fn open_for_probe(path: &Path) -> std::io::Result<(File, bool)> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_DIRECT value on Linux x86_64 / aarch64 generic ABI.
        #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
        const O_DIRECT: i32 = 0o40000;
        #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
        const O_DIRECT: i32 = 0o200000;
        if let Ok(f) = std::fs::OpenOptions::new().read(true).custom_flags(O_DIRECT).open(path) {
            return Ok((f, true));
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_NO_BUFFERING: u32 = 0x2000_0000;
        const FILE_FLAG_RANDOM_ACCESS: u32 = 0x1000_0000;
        if let Ok(f) = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_NO_BUFFERING | FILE_FLAG_RANDOM_ACCESS)
            .open(path)
        {
            return Ok((f, true));
        }
    }
    // SECURITY: read-only open; never create or truncate (NIST AC-6).
    Ok((File::open(path)?, false))
}

/// Deterministic xorshift for random offsets (not for security: this only
/// spreads probe reads over the file).
fn xorshift(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

/// Measures sequential throughput and random small-read latency on an
/// existing file, within `limits`.
///
/// * `path` - an existing, readable file on the device to measure. Bigger
///   than RAM gives the most honest numbers when O_DIRECT is unavailable.
///
/// Errors: I/O errors opening or reading the file; files smaller than one
/// random-read block are refused.
///
/// Security: read-only, byte- and time-capped (CWE-400); the file content is
/// never interpreted.
pub fn probe_reads(path: &Path, limits: ProbeLimits) -> std::io::Result<ProbeResult> {
    let block = limits.random_read_bytes.max(4096);
    let block = block - (block % 4096); // keep O_DIRECT alignment
    let len = std::fs::metadata(path)?.len();
    if len < block as u64 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "file smaller than one probe block",
        ));
    }
    let (mut f, mut direct) = open_for_probe(path)?;
    let start = Instant::now();
    let chunk = 1024 * 1024;
    let mut buf = AlignedBuf::new(chunk).ok_or_else(|| std::io::Error::other("alloc failed"))?;

    // --- sequential pass ---
    let seq_cap = limits.max_seq_bytes.min(len - (len % 4096));
    let mut seq_bytes: u64 = 0;
    let seq_start = Instant::now();
    while seq_bytes < seq_cap && start.elapsed() < limits.max_time / 2 {
        let n = match f.read(buf.as_mut()) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if direct && matches!(e.raw_os_error(), Some(22 | 87)) => {
                // EINVAL (Linux) / ERROR_INVALID_PARAMETER (Windows): fall back to buffered.
                let (nf, _) = (File::open(path)?, false);
                f = nf;
                direct = false;
                f.seek(SeekFrom::Start(seq_bytes))?;
                continue;
            }
            Err(e) => return Err(e),
        };
        seq_bytes += n as u64;
    }
    let seq_secs = seq_start.elapsed().as_secs_f64().max(1e-9);

    // --- random pass ---
    let mut rbuf = AlignedBuf::new(block).ok_or_else(|| std::io::Error::other("alloc failed"))?;
    let blocks = (len / block as u64).max(1);
    let mut state = 0x9E37_79B9_7F4A_7C15u64 ^ len;
    let mut lat = Vec::with_capacity(limits.max_random_reads as usize);
    while (lat.len() as u32) < limits.max_random_reads && start.elapsed() < limits.max_time {
        let off = (xorshift(&mut state) % blocks) * block as u64;
        let t = Instant::now();
        f.seek(SeekFrom::Start(off))?;
        let mut got = 0;
        while got < block {
            match f.read(&mut rbuf.as_mut()[got..]) {
                Ok(0) => break,
                Ok(n) => got += n,
                Err(e) => return Err(e),
            }
        }
        lat.push(t.elapsed().as_secs_f64() * 1e6);
    }
    lat.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let pct = |p: f64| -> f64 {
        if lat.is_empty() {
            return 0.0;
        }
        let i = ((lat.len() as f64 - 1.0) * p).round() as usize;
        lat[i.min(lat.len() - 1)]
    };
    Ok(ProbeResult {
        seq_read_mb_s: seq_bytes as f64 / seq_secs / 1e6,
        random_read_us_p50: pct(0.5),
        random_read_us_p95: pct(0.95),
        bytes_read: seq_bytes + (lat.len() as u64 * block as u64),
        random_reads: lat.len() as u32,
        direct_io: direct,
        elapsed_ms: start.elapsed().as_secs_f64() * 1e3,
    })
}

/// Combines a detected class with a probe result into a measured profile.
pub fn profile_from_probe(mut base: DeviceProfile, r: &ProbeResult) -> DeviceProfile {
    base.seq_read_mb_s = r.seq_read_mb_s;
    base.random_read_us = r.random_read_us_p50;
    base.source = if r.direct_io {
        FigureSource::MeasuredDirect
    } else {
        FigureSource::MeasuredBuffered
    };
    // Uncached (O_DIRECT) numbers are the device's real behaviour, so they
    // replace the class guess: seek-like latency (> 1 ms at QD1) means random
    // reads hurt. Buffered numbers may be page-cache hits, so they can only
    // make the profile MORE careful, never less (fail safe).
    let seek_bound = r.random_read_us_p50 > 1_000.0;
    base.avoid_random = if r.direct_io {
        seek_bound
    } else {
        base.avoid_random || seek_bound
    };
    base
}

/// NXDB-4: One bounded read request in a batched async/parallel I/O pass.
pub struct BatchReadReq<'a> {
    pub path: &'a Path,
    pub offset: u64,
    pub len: usize,
}

const MAX_BATCH_ITEM_BYTES: u64 = 16 << 20;
const MAX_BATCH_ITEMS: usize = 4096;
/// Bounded worker count for `read_batch` (`HWOPT-09`, avoids spawning up to 4,096 OS threads).
const MAX_BATCH_WORKERS: usize = 8;

/// NXDB-4 / HWOPT-09: Executes up to `MAX_BATCH_ITEMS` positional reads using a bounded
/// worker pool (`<= 8` threads) with per-worker file-handle caching, enforcing
/// `MAX_BATCH_ITEM_BYTES` per read (`CWE-400`) and returning exact byte slices.
pub fn read_batch(reqs: &[BatchReadReq<'_>]) -> Vec<Result<Vec<u8>, String>> {
    if reqs.is_empty() {
        return Vec::new();
    }
    if reqs.len() > MAX_BATCH_ITEMS {
        return vec![Err("batch too large".into()); reqs.len()];
    }
    let workers = reqs.len().min(MAX_BATCH_WORKERS);
    let next_idx = std::sync::atomic::AtomicUsize::new(0);
    type BatchItem = Result<Vec<u8>, String>;
    type WorkerBatch = Vec<(usize, BatchItem)>;
    let mut results: Vec<Option<BatchItem>> = vec![None; reqs.len()];
    let slices: Vec<WorkerBatch> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                let next_ref = &next_idx;
                s.spawn(move || {
                    let mut handles_cache: std::collections::HashMap<&Path, File> = std::collections::HashMap::new();
                    let mut local = Vec::new();
                    loop {
                        let idx = next_ref.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if idx >= reqs.len() {
                            break;
                        }
                        let req = &reqs[idx];
                        let out = (|| -> Result<Vec<u8>, String> {
                            if (req.len as u64) > MAX_BATCH_ITEM_BYTES {
                                return Err("read length exceeds 16 MiB cap".into());
                            }
                            let f = match handles_cache.get_mut(req.path) {
                                Some(existing) => existing,
                                None => {
                                    let opened = File::open(req.path)
                                        .map_err(|e| format!("open {}: {e}", req.path.display()))?;
                                    handles_cache.entry(req.path).or_insert(opened)
                                }
                            };
                            let mut buf = vec![0u8; req.len];
                            #[cfg(windows)]
                            {
                                use std::os::windows::fs::FileExt;
                                let mut got = 0usize;
                                while got < req.len {
                                    let n = f
                                        .seek_read(&mut buf[got..], req.offset + got as u64)
                                        .map_err(|e| format!("seek_read: {e}"))?;
                                    if n == 0 {
                                        return Err("unexpected EOF".into());
                                    }
                                    got += n;
                                }
                            }
                            #[cfg(unix)]
                            {
                                use std::os::unix::fs::FileExt;
                                let mut got = 0usize;
                                while got < req.len {
                                    let n = f
                                        .read_at(&mut buf[got..], req.offset + got as u64)
                                        .map_err(|e| format!("read_at: {e}"))?;
                                    if n == 0 {
                                        return Err("unexpected EOF".into());
                                    }
                                    got += n;
                                }
                            }
                            #[cfg(not(any(windows, unix)))]
                            {
                                use std::io::{Read, Seek, SeekFrom};
                                f.seek(SeekFrom::Start(req.offset)).map_err(|e| format!("seek: {e}"))?;
                                f.read_exact(&mut buf).map_err(|e| format!("read_exact: {e}"))?;
                            }
                            Ok(buf)
                        })();
                        local.push((idx, out));
                    }
                    local
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap_or_default()).collect()
    });
    for worker_out in slices {
        for (idx, val) in worker_out {
            results[idx] = Some(val);
        }
    }
    results
        .into_iter()
        .map(|slot| slot.unwrap_or_else(|| Err("batch reader worker panicked".into())))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_bus_classes_and_disk_keys() {
        // NXDB-PC-8: a 4 TB NVMe was rated as a SATA SSD; NVMe bus wins whatever the seek answer.
        assert_eq!(class_from_windows_bus(Some(17), None), DeviceClass::Nvme);
        assert_eq!(class_from_windows_bus(Some(17), Some(true)), DeviceClass::Nvme);
        assert_eq!(class_from_windows_bus(Some(11), Some(false)), DeviceClass::Ssd);
        assert_eq!(class_from_windows_bus(Some(11), Some(true)), DeviceClass::Hdd);
        assert_eq!(class_from_windows_bus(Some(7), Some(false)), DeviceClass::Ssd);
        assert_eq!(class_from_windows_bus(Some(9), Some(false)), DeviceClass::Network);
        assert_eq!(class_from_windows_bus(Some(12), Some(false)), DeviceClass::Unknown);
        assert_eq!(class_from_windows_bus(Some(15), None), DeviceClass::Unknown);
        assert_eq!(class_from_windows_bus(None, None), DeviceClass::Unknown);
        // NXDB-PC-8: A: and C: on one SSD share one key.
        assert_eq!(windows_disk_key(&[1]).as_deref(), Some("pd1"));
        assert_eq!(windows_disk_key(&[2, 0, 2]).as_deref(), Some("pd0_2"));
        assert_eq!(windows_disk_key(&[]), None);
        assert_eq!(windows_disk_key(&[0, 1, 2, 3, 4, 5, 6, 7, 8]), None);
        assert_eq!(parse_disk_key("pd1"), Some(1));
        for bad in ["pd", "pd0_2", "pd-1", "pd12345", "vol-A", "pd1/../x"] {
            assert_eq!(parse_disk_key(bad), None, "{bad}");
        }
        // The keys pass the wear ledger's key allow-list.
        let k = windows_disk_key(&[3, 1]).unwrap();
        assert!(k.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)));
    }

    #[test]
    fn classifies_common_names() {
        assert_eq!(classify_block_device("nvme0n1", Some("0")), DeviceClass::Nvme);
        assert_eq!(classify_block_device("sda", Some("1")), DeviceClass::Hdd);
        assert_eq!(classify_block_device("sdb", Some("0")), DeviceClass::Ssd);
        assert_eq!(classify_block_device("vda", Some("1")), DeviceClass::Network);
        assert_eq!(classify_block_device("sdc", None), DeviceClass::Unknown);
        assert_eq!(classify_block_device("zram0", Some("0")), DeviceClass::Ram);
    }

    #[test]
    fn rejects_unsafe_dev_names() {
        assert!(is_safe_dev_name("nvme0n1"));
        assert!(is_safe_dev_name("dm-0"));
        assert!(!is_safe_dev_name("../etc"));
        assert!(!is_safe_dev_name("a/b"));
        assert!(!is_safe_dev_name(""));
    }

    #[test]
    fn fs_traits_mark_cow_and_fat_limits() {
        assert!(fs_traits("btrfs").copy_on_write);
        assert!(!fs_traits("ext4").copy_on_write);
        assert!(!fs_traits("exfat").crash_consistent);
        assert_eq!(fs_traits("vfat").max_file_bytes, (4u64 << 30) - 1);
        assert!(!fs_traits("something-new").crash_consistent, "unknown fails careful");
    }

    #[test]
    fn hdd_defaults_avoid_random() {
        assert!(DeviceClass::Hdd.typical().avoid_random);
        assert!(!DeviceClass::Nvme.typical().avoid_random);
        assert!(
            DeviceClass::Unknown.typical().avoid_random,
            "unknown fails closed to careful"
        );
    }

    #[test]
    fn direct_probe_overrides_class_guess_buffered_only_tightens() {
        let r = |us: f64, direct: bool| ProbeResult {
            seq_read_mb_s: 1000.0,
            random_read_us_p50: us,
            random_read_us_p95: us,
            bytes_read: 1,
            random_reads: 1,
            direct_io: direct,
            elapsed_ms: 1.0,
        };
        let net = DeviceProfile::typical(DeviceClass::Network);
        assert!(!profile_from_probe(net.clone(), &r(40.0, true)).avoid_random);
        assert!(profile_from_probe(net, &r(40.0, false)).avoid_random);
        let nvme = DeviceProfile::typical(DeviceClass::Nvme);
        assert!(profile_from_probe(nvme, &r(5_000.0, false)).avoid_random);
    }

    #[test]
    fn probe_refuses_tiny_file_and_measures_small_file() {
        let dir = std::env::temp_dir().join(format!("nxdb-probe-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let tiny = dir.join("tiny.bin");
        std::fs::write(&tiny, b"abc").unwrap();
        assert!(probe_reads(&tiny, ProbeLimits::default()).is_err());
        let f = dir.join("f.bin");
        std::fs::write(&f, vec![7u8; 4 * 1024 * 1024]).unwrap();
        let lim = ProbeLimits {
            max_random_reads: 32,
            ..Default::default()
        };
        let r = probe_reads(&f, lim).unwrap();
        assert!(r.bytes_read >= 4 * 1024 * 1024);
        assert_eq!(r.random_reads, 32);
        assert!(r.seq_read_mb_s > 0.0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn batched_reads_match_exact_offsets_and_enforce_caps() {
        let dir = std::env::temp_dir().join(format!("nxdb-batch-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("batch.bin");
        let payload: Vec<u8> = (0..8192u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&f, &payload).unwrap();
        let reqs = vec![
            BatchReadReq {
                path: &f,
                offset: 0,
                len: 128,
            },
            BatchReadReq {
                path: &f,
                offset: 1024,
                len: 512,
            },
            BatchReadReq {
                path: &f,
                offset: 4096,
                len: 256,
            },
            BatchReadReq {
                path: &f,
                offset: 0,
                len: (MAX_BATCH_ITEM_BYTES + 1) as usize,
            },
        ];
        let res = read_batch(&reqs);
        assert_eq!(res[0].as_ref().unwrap(), &payload[0..128]);
        assert_eq!(res[1].as_ref().unwrap(), &payload[1024..1536]);
        assert_eq!(res[2].as_ref().unwrap(), &payload[4096..4352]);
        assert!(res[3].is_err());
        std::fs::remove_dir_all(&dir).ok();
    }
}

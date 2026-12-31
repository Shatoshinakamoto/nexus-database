// =============================================================================
// File: crates/nxdb/src/wear.rs
// Purpose: Write-wear budget per drive (plan row NXDB-25). Flash drives wear out by bytes written (rated in TBW)
//          and hard disks have a yearly workload rating. NXDB writes partitions, imports, stores and (later) caches;
//          this module keeps those writes to a small share of each drive's rated daily endurance so NXDB never
//          becomes the main wear source. Background writers (caches, compaction) are refused once the day's budget
//          is used; jobs the operator starts by hand are counted and warned about, and refused only with
//          `--enforce-wear`.
//
// Inputs:  a ledger file path chosen by the operator (CLI flag), a DeviceProfile from storage::detect_class, byte
//          counts from NXDB's own writers. The ledger file is local state: it may have been edited by hand, so it is
//          parsed as untrusted input.
// Outputs: Decision records (allowed / over budget); the ledger file (JSON, nxdb-wear-ledger-v1).
// Security controls:
//   - Fail safe: background writes over budget are refused; a job that is killed keeps its planned bytes charged
//     (pessimistic), so wear is over- rather than under-counted (NIST SC-5 resource protection). A job that ends with
//     an error is settled to the bytes it had sent to the drive ([`bytes_sent`]), so refused commands cannot use up the
//     day's budget (CWE-400).
//   - Ledger parsing: size cap 1 MiB, strict JSON (unknown keys refused), drive keys and day keys allow-listed,
//     ratings finite and in range, at most 256 drives and 31 days kept (CWE-20, CWE-400).
//   - Ledger writes: a lock file created with create_new (stale after 10 minutes), new temp file (0600 on Unix),
//     fsync, then rename over the old ledger, so a crash never leaves a half-written ledger (CWE-362, CWE-367).
//   - Counters saturate instead of wrapping (CWE-190).
// Dependencies: serde, serde_json (pinned); storage.rs for the drive profile. No new dependency.
// Sources for typical ratings (checked 2026-12-12): Samsung 990 PRO datasheet (1 TB: 600 TBW, 5-year warranty);
//          Seagate BarraCuda 3.5 datasheet (4/8 TB: workload rate limit 55 TB/year, 2-year warranty).
// =============================================================================

use crate::storage::{DeviceClass, DeviceProfile};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Ledger format tag.
pub const LEDGER_FORMAT: &str = "nxdb-wear-ledger-v1";
/// Default share of a drive's rated daily endurance NXDB may use (plan: 10 %).
pub const DEFAULT_SHARE_PCT: f64 = 10.0;
/// Largest ledger file read.
const MAX_LEDGER_BYTES: u64 = 1 << 20;
/// Most drives kept in one ledger.
const MAX_DRIVES: usize = 256;
/// Days of history kept (older days are pruned on every save).
const KEEP_DAYS: i64 = 31;
/// A lock file older than this is treated as left behind by a crashed process.
const LOCK_STALE: Duration = Duration::from_secs(600);
/// How long `lock` waits for another nxdb process to finish with the ledger.
const LOCK_WAIT: Duration = Duration::from_secs(5);

/// A fixed error code (no paths or file contents, CWE-209).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WearError(pub &'static str);

impl std::fmt::Display for WearError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

/// Where a rating came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RatingSource {
    /// Class default (see `Rating::typical`); replace it with the drive's datasheet value.
    Typical,
    /// Set by the operator with `nxdb wear set` (from the drive's datasheet).
    Operator,
}

/// Rated endurance of a drive: `endurance_tb` terabytes (10^12 bytes) written over `over_years` years.
///
/// For an SSD this is the TBW rating over its warranty; for a hard disk, the yearly workload rating times the
/// warranty years.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rating {
    pub endurance_tb: f64,
    pub over_years: f64,
    pub source: RatingSource,
    /// Short human note on where the number comes from.
    pub basis: String,
}

impl Rating {
    /// Class default rating for a drive of `capacity_bytes` (None if unknown), or None for RAM (no wear).
    ///
    /// * NVMe: 600 TB per TB of capacity over 5 years (Samsung 990 PRO 1 TB datasheet).
    /// * SATA SSD: 300 TB per TB over 5 years. ASSUMPTION, half the NVMe figure, because QLC SATA drives endure
    ///   less; set the datasheet value.
    /// * HDD: 55 TB per year over 2 years (Seagate BarraCuda 4/8 TB datasheet); not scaled by capacity.
    /// * Network / unknown medium: the SATA SSD assumption (the medium is hidden, so be careful).
    ///
    /// Unknown capacity counts as 1 TB; known capacity is clamped to 32 GB .. 1 PB before scaling.
    pub fn typical(class: DeviceClass, capacity_bytes: Option<u64>) -> Option<Rating> {
        let tb = capacity_bytes.map_or(1.0, |b| (b as f64 / 1e12).clamp(0.032, 1000.0));
        let r = |endurance_tb: f64, over_years: f64, basis: &str| Rating {
            endurance_tb,
            over_years,
            source: RatingSource::Typical,
            basis: basis.to_string(),
        };
        match class {
            DeviceClass::Ram => None,
            DeviceClass::Nvme => Some(r(600.0 * tb, 5.0, "typical NVMe TLC: 600 TBW per TB, 5 years")),
            DeviceClass::Ssd => Some(r(300.0 * tb, 5.0, "assumed SATA SSD: 300 TBW per TB, 5 years")),
            DeviceClass::Hdd => Some(r(110.0, 2.0, "typical desktop HDD: 55 TB/year workload, 2 years")),
            DeviceClass::Network | DeviceClass::Unknown => Some(r(
                300.0 * tb,
                5.0,
                "medium hidden: SATA SSD assumption, 300 TBW per TB, 5 years",
            )),
        }
    }

    /// Rated bytes per day: endurance spread evenly over the rated years.
    pub fn daily_bytes(&self) -> f64 {
        self.endurance_tb * 1e12 / (self.over_years * 365.25)
    }

    /// Checks the rating is finite and in range (endurance 0.001..1e6 TB, years 0.1..50, basis <= 200 chars).
    fn valid(&self) -> bool {
        self.endurance_tb.is_finite()
            && (0.001..=1e6).contains(&self.endurance_tb)
            && self.over_years.is_finite()
            && (0.1..=50.0).contains(&self.over_years)
            && self.basis.len() <= 200
    }
}

/// Bytes NXDB wrote to one drive on one UTC day.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DayUse {
    /// Caches, compaction and other writes nobody asked for at that moment.
    #[serde(default)]
    pub background: u64,
    /// Jobs started by the operator (pack, import, export, store build, write probe).
    #[serde(default)]
    pub operator: u64,
}

impl DayUse {
    /// Both kinds together (saturating, CWE-190).
    pub fn total(&self) -> u64 {
        self.background.saturating_add(self.operator)
    }
}

/// One drive's rating, share and history.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriveWear {
    pub class: DeviceClass,
    pub capacity_bytes: Option<u64>,
    /// None means no wear limit (RAM).
    pub rating: Option<Rating>,
    /// Share of the rated daily endurance NXDB may use, percent (0.1..100).
    pub share_pct: f64,
    /// UTC day (`YYYY-MM-DD`) -> bytes written.
    pub days: BTreeMap<String, DayUse>,
}

impl DriveWear {
    /// NXDB's daily byte budget on this drive, or None for no limit.
    pub fn budget(&self) -> Option<u64> {
        self.rating
            .as_ref()
            .map(|r| (r.daily_bytes() * self.share_pct / 100.0) as u64)
    }
}

/// Which kind of writer asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WriteKind {
    Background,
    Operator,
}

/// The answer to one charge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Decision {
    pub drive: String,
    pub day: String,
    pub kind: WriteKind,
    pub asked: u64,
    /// NXDB bytes on this drive today before this charge.
    pub used_before: u64,
    /// Daily budget (None = no limit).
    pub budget: Option<u64>,
    /// Whether the write may go ahead (and was charged).
    pub allowed: bool,
    /// Whether today's total is (or would be) over the budget.
    pub over_budget: bool,
}

/// Which drive a charge is for: ledger key, class and capacity (from `drive_key` and storage.rs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriveRef {
    pub key: String,
    pub class: DeviceClass,
    pub capacity_bytes: Option<u64>,
}

impl DriveRef {
    /// The drive that holds `path` (whose profile is `profile`), with its capacity when /sys shows it.
    ///
    /// On Windows the profile's device is the physical disk (`pd<N>`, storage.rs/windisk.rs), so every volume on
    /// one SSD shares one budget (NXDB-PC-8 finding: A: and C: on one SSD had two budgets). Only when Windows
    /// does not answer (no device and no filesystem in the profile) is the volume letter of the canonical path
    /// used (`vol-A` for `A:\...`), so drives still keep separate budgets instead of all sharing `unknown`.
    pub fn of(profile: &DeviceProfile, path: &Path) -> DriveRef {
        let mut key = drive_key(profile);
        if key == "unknown" {
            let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
            if let Some(v) = volume_key(&canon.to_string_lossy()) {
                key = v;
            }
        }
        DriveRef {
            key,
            class: profile.class,
            capacity_bytes: profile
                .device
                .as_deref()
                .and_then(crate::storage::device_capacity_bytes),
        }
    }
}

/// `vol-X` for a Windows path that starts with a drive letter (`X:` or the verbatim `\\?\X:` form), else None.
///
/// Pure string check so it is testable on every platform; only an ASCII letter is accepted (CWE-20).
pub fn volume_key(path: &str) -> Option<String> {
    let rest = path.strip_prefix(r"\\?\").unwrap_or(path);
    let b = rest.as_bytes();
    (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
        .then(|| format!("vol-{}", (b[0] as char).to_ascii_uppercase()))
}

/// The whole ledger file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ledger {
    pub format: String,
    pub drives: BTreeMap<String, DriveWear>,
}

impl Default for Ledger {
    fn default() -> Self {
        Ledger {
            format: LEDGER_FORMAT.to_string(),
            drives: BTreeMap::new(),
        }
    }
}

/// Drive keys: 1..64 of letters, digits, `-`, `_`, `.`.
fn valid_key(k: &str) -> bool {
    !k.is_empty() && k.len() <= 64 && k.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

/// The ledger key for the drive in `profile`: the kernel device name, else `fs-<type>`, else `unknown`.
pub fn drive_key(profile: &DeviceProfile) -> String {
    let k = match (&profile.device, &profile.fs_type) {
        (Some(d), _) => d.clone(),
        (None, Some(f)) => format!("fs-{f}"),
        (None, None) => "unknown".to_string(),
    };
    // SECURITY: names come from /sys and /proc/mounts and were allow-listed there; re-check here (CWE-20).
    if valid_key(&k) {
        k
    } else {
        "unknown".to_string()
    }
}

/// Days since 1970-01-01 for a civil date (proleptic Gregorian; H. Hinnant's algorithm).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Civil date for days since 1970-01-01 (inverse of `days_from_civil`).
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// UTC day `YYYY-MM-DD` for a Unix time in milliseconds.
pub fn utc_day(ms: u64) -> String {
    let (y, m, d) = civil_from_days((ms / 86_400_000) as i64);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Parses a strict `YYYY-MM-DD` day key into days since 1970-01-01; None if malformed or not a real date.
fn day_number(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let digits = |r: std::ops::Range<usize>| -> Option<i64> {
        let part = &s[r];
        part.bytes().all(|c| c.is_ascii_digit()).then(|| part.parse().ok())?
    };
    let (y, m, d) = (digits(0..4)?, digits(5..7)?, digits(8..10)?);
    let n = days_from_civil(y, m, d);
    // Round trip rejects impossible dates such as 2026-02-30.
    (civil_from_days(n) == (y, m, d)).then_some(n)
}

/// Current Unix time in milliseconds.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

impl Ledger {
    /// Checks a parsed ledger (format, counts, keys, ratings, shares).
    fn validate(&self) -> Result<(), WearError> {
        if self.format != LEDGER_FORMAT {
            return Err(WearError("bad_ledger_format"));
        }
        if self.drives.len() > MAX_DRIVES {
            return Err(WearError("too_many_drives"));
        }
        for (k, d) in &self.drives {
            if !valid_key(k) || !(0.1..=100.0).contains(&d.share_pct) || d.days.len() > (KEEP_DAYS as usize) + 1 {
                return Err(WearError("bad_ledger_entry"));
            }
            if d.rating.as_ref().is_some_and(|r| !r.valid()) || d.days.keys().any(|day| day_number(day).is_none()) {
                return Err(WearError("bad_ledger_entry"));
            }
        }
        Ok(())
    }

    /// Loads a ledger; a missing file gives an empty ledger.
    ///
    /// Security: size cap before parsing, strict JSON, then `validate` (CWE-20, CWE-400).
    pub fn load(path: &Path) -> Result<Ledger, WearError> {
        let f = match File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Ledger::default()),
            Err(_) => return Err(WearError("cannot_read_ledger")),
        };
        let mut s = String::new();
        f.take(MAX_LEDGER_BYTES + 1)
            .read_to_string(&mut s)
            .map_err(|_| WearError("cannot_read_ledger"))?;
        if s.len() as u64 > MAX_LEDGER_BYTES {
            return Err(WearError("ledger_too_large"));
        }
        let l: Ledger = serde_json::from_str(&s).map_err(|_| WearError("bad_ledger_json"))?;
        l.validate()?;
        Ok(l)
    }

    /// Writes the ledger atomically: new temp file (0600 on Unix) in the same folder, fsync, rename.
    pub fn save(&self, path: &Path) -> Result<(), WearError> {
        self.validate()?;
        let dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let name = path.file_name().ok_or(WearError("bad_ledger_path"))?;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let tmp = dir.join(format!(
            ".{}.tmp-{}-{nanos}",
            name.to_string_lossy(),
            std::process::id()
        ));
        let text = serde_json::to_string_pretty(self).map_err(|_| WearError("internal"))?;
        let mut opts = OpenOptions::new();
        // SECURITY: create_new never follows or reuses an existing file at the temp name (CWE-367).
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let write = || -> std::io::Result<()> {
            let mut f = opts.open(&tmp)?;
            f.write_all(text.as_bytes())?;
            f.write_all(b"\n")?;
            f.sync_all()?;
            std::fs::rename(&tmp, path)
        };
        write().map_err(|_| {
            let _ = std::fs::remove_file(&tmp);
            WearError("cannot_write_ledger")
        })
    }

    /// The drive entry for `key`, created with the class default rating and share when missing.
    pub fn drive_mut(&mut self, key: &str, class: DeviceClass, capacity_bytes: Option<u64>) -> &mut DriveWear {
        self.drives.entry(key.to_string()).or_insert_with(|| DriveWear {
            class,
            capacity_bytes,
            rating: Rating::typical(class, capacity_bytes),
            share_pct: DEFAULT_SHARE_PCT,
            days: BTreeMap::new(),
        })
    }

    /// Asks to write `bytes` to drive `key` today and charges them when allowed.
    ///
    /// Background writes are allowed only while today's total plus `bytes` stays within the budget. Operator
    /// writes are always allowed (and flagged `over_budget`) unless `enforce` is set. A drive with no rating
    /// (RAM) has no limit. Refused writes are not charged.
    pub fn charge(&mut self, drive: &DriveRef, kind: WriteKind, bytes: u64, now_ms: u64, enforce: bool) -> Decision {
        let day = utc_day(now_ms);
        let key = drive.key.as_str();
        let drive = self.drive_mut(key, drive.class, drive.capacity_bytes);
        let budget = drive.budget();
        let used_before = drive.days.get(&day).map_or(0, DayUse::total);
        let over_budget = budget.is_some_and(|b| used_before.saturating_add(bytes) > b);
        let allowed = !over_budget || (kind == WriteKind::Operator && !enforce);
        if allowed {
            let e = drive.days.entry(day.clone()).or_default();
            match kind {
                WriteKind::Background => e.background = e.background.saturating_add(bytes),
                WriteKind::Operator => e.operator = e.operator.saturating_add(bytes),
            }
        }
        Decision {
            drive: key.to_string(),
            day,
            kind,
            asked: bytes,
            used_before,
            budget,
            allowed,
            over_budget,
        }
    }

    /// Folds legacy drive-letter entries (`vol-X`) that belong to `drive` into its physical-disk entry and returns
    /// the keys it folded (empty when there were none).
    ///
    /// Why: until 2026-12-12 Windows drives were keyed by letter; now they are keyed by physical disk (`pd<N>`). The
    /// NXDB-PC-8 rerun found that an older ledger then showed `in_ledger: false` under the new key, silently
    /// dropping the operator's datasheet rating and the bytes already counted that day. `resolve` maps a `vol-X`
    /// key to the physical-disk key its letter is on now (the CLI asks Windows; it returns None elsewhere), so
    /// every letter on one SSD (A: and C:) is folded into the same entry.
    ///
    /// Merge rules (fail safe: never lose counted wear, NIST SC-5): day counters are added (saturating); an
    /// operator-set rating wins over a class default, the entry's own operator rating wins over a legacy one, and
    /// the share percent travels with the rating that is kept; class and capacity come from today's detection.
    pub fn adopt_legacy(&mut self, drive: &DriveRef, resolve: impl Fn(&str) -> Option<String>) -> Vec<String> {
        let olds: Vec<String> = self
            .drives
            .keys()
            .filter(|k| k.starts_with("vol-") && **k != drive.key)
            .filter(|k| resolve(k).as_deref() == Some(drive.key.as_str()))
            .cloned()
            .collect();
        if olds.is_empty() {
            return olds;
        }
        let removed: Vec<DriveWear> = olds.iter().filter_map(|k| self.drives.remove(k)).collect();
        let entry = self.drive_mut(&drive.key, drive.class, drive.capacity_bytes);
        // Detection now knows the class and size; keep what it says.
        entry.class = drive.class;
        if drive.capacity_bytes.is_some() {
            entry.capacity_bytes = drive.capacity_bytes;
        }
        let operator = |w: &DriveWear| w.rating.as_ref().is_some_and(|r| r.source == RatingSource::Operator);
        for old in removed {
            if !operator(entry) && operator(&old) {
                entry.rating = old.rating.clone();
                entry.share_pct = old.share_pct;
            }
            for (day, u) in old.days {
                let e = entry.days.entry(day).or_default();
                e.background = e.background.saturating_add(u.background);
                e.operator = e.operator.saturating_add(u.operator);
            }
        }
        if !operator(entry) {
            // A class default from the old (wrong) guess is replaced by today's class default.
            entry.rating = Rating::typical(drive.class, drive.capacity_bytes);
        }
        olds
    }

    /// Replaces a planned charge with the bytes actually written (both directions, saturating).
    pub fn settle(&mut self, d: &Decision, actual: u64) {
        if !d.allowed {
            return;
        }
        if let Some(e) = self.drives.get_mut(&d.drive).and_then(|w| w.days.get_mut(&d.day)) {
            let slot = match d.kind {
                WriteKind::Background => &mut e.background,
                WriteKind::Operator => &mut e.operator,
            };
            *slot = slot.saturating_sub(d.asked).saturating_add(actual);
        }
    }

    /// Drops days older than `KEEP_DAYS` before `today_ms`.
    pub fn prune(&mut self, today_ms: u64) {
        let today = (today_ms / 86_400_000) as i64;
        for d in self.drives.values_mut() {
            d.days
                .retain(|k, _| day_number(k).is_some_and(|n| today - n < KEEP_DAYS));
        }
    }
}

/// Bytes this process has handed to the drive through NXDB's writers of large files ([`count_sent`]).
static SENT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Adds `n` bytes to [`bytes_sent`]. Called before the write, so a write that fails half-way is counted whole.
pub(crate) fn count_sent(n: usize) {
    SENT.fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
}

/// Bytes this process has written so far as partitions and exported model files, also of files that were given up later.
/// Small records (journals, the ledger itself) are not in it. The difference between two calls is what a job that failed
/// in between had written.
pub fn bytes_sent() -> u64 {
    SENT.load(std::sync::atomic::Ordering::Relaxed)
}

/// A writer that adds what goes through it to [`bytes_sent`].
pub(crate) struct Counted<W>(pub(crate) W);

impl<W: Write> Write for Counted<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        count_sent(buf.len());
        self.0.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

/// `b` bytes in the unit that shows it: a small budget or edit must not read as "0.00 GB".
pub fn human_bytes(b: u64) -> String {
    match b {
        0..=999 => format!("{b} bytes"),
        1_000..=999_999 => format!("{:.1} KB", b as f64 / 1e3),
        1_000_000..=999_999_999 => format!("{:.2} MB", b as f64 / 1e6),
        _ => format!("{:.2} GB", b as f64 / 1e9),
    }
}

/// Holds the ledger lock file; removing it on drop.
pub struct LedgerLock {
    path: PathBuf,
}

impl Drop for LedgerLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Takes `<ledger>.lock` with create_new, waiting up to 5 s; a regular lock file older than 10 minutes is removed
/// as stale first.
///
/// Security: create_new is atomic, so two processes cannot both hold the lock (CWE-362); only a regular file is
/// ever removed as stale, never a symlink target (CWE-59).
pub fn lock(ledger: &Path) -> Result<LedgerLock, WearError> {
    let mut name = ledger.file_name().ok_or(WearError("bad_ledger_path"))?.to_os_string();
    name.push(".lock");
    let path = ledger.with_file_name(name);
    let start = std::time::Instant::now();
    loop {
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(_) => return Ok(LedgerLock { path }),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let stale = std::fs::symlink_metadata(&path).ok().is_some_and(|m| {
                    m.file_type().is_file()
                        && m.modified()
                            .ok()
                            .and_then(|t| t.elapsed().ok())
                            .is_some_and(|a| a > LOCK_STALE)
                });
                if stale {
                    let _ = std::fs::remove_file(&path);
                    continue;
                }
                if start.elapsed() > LOCK_WAIT {
                    return Err(WearError("ledger_locked"));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => return Err(WearError("cannot_lock_ledger")),
        }
    }
}

/// Locks, loads, runs `f`, prunes old days and saves the ledger.
pub fn with_ledger<T>(path: &Path, f: impl FnOnce(&mut Ledger) -> T) -> Result<T, WearError> {
    let _lock = lock(path)?;
    let mut l = Ledger::load(path)?;
    let out = f(&mut l);
    l.prune(now_ms());
    l.save(path)?;
    Ok(out)
}

/// Default remaining-life threshold below which RS-coupled TBW projection emits a warning (years).
pub const WEAR_WARN_YEARS: f64 = 2.0;
/// Default remaining-life threshold at or below which RS-coupled TBW projection signals halt (years).
pub const WEAR_HALT_YEARS: f64 = 0.5;
const DAYS_PER_YEAR: f64 = 365.25;
const MAX_RS_SHARDS: u32 = 64;
const MAX_SSD_WAF: f64 = 20.0;

/// Health status for projected SSD TBW life under baseline plus `RS(k, m)` repair writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WearStatus {
    Healthy,
    Warning,
    Halt,
}

/// Parameters coupling `RS(k, m)` shard-repair load to SSD NAND write wear (Whitepaper v5/v6 §§2.13, 2.16).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RsWearInput {
    /// Data shards `k` in `1..=64`.
    pub data_shards: u32,
    /// Parity shards `m` in `0..=64`.
    pub parity_shards: u32,
    /// Failed shards batched per stripe before rebuilding (`1` = eager, `2..=m` = lazy).
    pub batch_loss_threshold: u32,
    /// Size of one shard in bytes (`> 0`).
    pub shard_bytes: f64,
    /// Expected number of failed shards rebuilt onto this drive per day (`>= 0`).
    pub daily_failed_shards: f64,
    /// SSD write-amplification factor (`1.0..=20.0`, typically `2.0..=3.0` on TLC/QLC).
    pub ssd_waf: f64,
}

/// Projected SSD TBW wear report separating network read amplification from NAND write wear.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct WearProjection {
    /// Network read amplification `α_rep = k / t` (or `1.0` when `m == 0`).
    pub repair_amplification_alpha: f64,
    /// Surviving shard bytes read across the network per reconstructed shard (`shard_bytes * α_rep`).
    pub network_read_bytes_per_failed_shard: f64,
    /// NAND bytes written per reconstructed shard (`shard_bytes * ssd_waf`, assuming in-RAM decode).
    pub write_bytes_per_failed_shard: f64,
    pub daily_repair_read_bytes: f64,
    pub daily_repair_write_bytes: f64,
    pub daily_base_nand_write_bytes: f64,
    pub total_daily_write_bytes: f64,
    pub remaining_tbw_bytes: f64,
    /// `None` when remaining endurance is positive and total daily write rate is `0`.
    pub projected_days_remaining: Option<f64>,
    /// `None` when remaining endurance is positive and total daily write rate is `0`.
    pub projected_years_remaining: Option<f64>,
    pub status: WearStatus,
}

/// Compute `RS(k, m)` repair amplification `α_rep` (Whitepaper v5 §2.13):
/// `α_rep = 1.0` without parity (`m == 0, t == 1`), else `k / t` (`1 <= t <= m`).
pub fn repair_amplification_alpha(
    data_shards: u32,
    parity_shards: u32,
    batch_loss_threshold: u32,
) -> Result<f64, WearError> {
    if data_shards == 0 || data_shards > MAX_RS_SHARDS || parity_shards > MAX_RS_SHARDS || batch_loss_threshold == 0 {
        return Err(WearError("invalid_rs_params"));
    }
    if parity_shards == 0 {
        return if batch_loss_threshold == 1 {
            Ok(1.0)
        } else {
            Err(WearError("invalid_rs_params"))
        };
    }
    if batch_loss_threshold > parity_shards {
        return Err(WearError("invalid_rs_params"));
    }
    Ok(f64::from(data_shards) / f64::from(batch_loss_threshold))
}

/// Project remaining SSD TBW days/years and warning/halt status under baseline host writes plus
/// `RS(k, m)` shard rebuilds (streaming decode writes only the rebuilt shard × `ssd_waf`).
pub fn project_rs_tbw_wear(
    tbw_limit_bytes: f64,
    bytes_already_written: f64,
    daily_host_write_bytes: f64,
    rs: &RsWearInput,
    warn_remaining_years: f64,
    halt_remaining_years: f64,
) -> Result<WearProjection, WearError> {
    if !tbw_limit_bytes.is_finite() || tbw_limit_bytes <= 0.0 {
        return Err(WearError("invalid_tbw_limit"));
    }
    if !bytes_already_written.is_finite() || bytes_already_written < 0.0 {
        return Err(WearError("invalid_written_bytes"));
    }
    if !daily_host_write_bytes.is_finite() || daily_host_write_bytes < 0.0 {
        return Err(WearError("invalid_daily_write_bytes"));
    }
    if !rs.shard_bytes.is_finite() || rs.shard_bytes <= 0.0 {
        return Err(WearError("invalid_rs_shard_bytes"));
    }
    if !rs.daily_failed_shards.is_finite() || rs.daily_failed_shards < 0.0 {
        return Err(WearError("invalid_rs_failure_rate"));
    }
    if !rs.ssd_waf.is_finite() || !(1.0..=MAX_SSD_WAF).contains(&rs.ssd_waf) {
        return Err(WearError("invalid_ssd_waf"));
    }
    if !warn_remaining_years.is_finite()
        || warn_remaining_years < 0.0
        || !halt_remaining_years.is_finite()
        || halt_remaining_years < 0.0
        || halt_remaining_years > warn_remaining_years
    {
        return Err(WearError("invalid_wear_thresholds"));
    }

    let alpha = repair_amplification_alpha(rs.data_shards, rs.parity_shards, rs.batch_loss_threshold)?;
    let network_read_bytes_per_failed_shard = rs.shard_bytes * alpha;
    let write_bytes_per_failed_shard = rs.shard_bytes * rs.ssd_waf;
    let daily_repair_read_bytes = rs.daily_failed_shards * network_read_bytes_per_failed_shard;
    let daily_repair_write_bytes = rs.daily_failed_shards * write_bytes_per_failed_shard;
    let daily_base_nand_write_bytes = daily_host_write_bytes * rs.ssd_waf;
    let total_daily_write_bytes = daily_base_nand_write_bytes + daily_repair_write_bytes;
    if !network_read_bytes_per_failed_shard.is_finite()
        || !write_bytes_per_failed_shard.is_finite()
        || !daily_repair_read_bytes.is_finite()
        || !daily_repair_write_bytes.is_finite()
        || !daily_base_nand_write_bytes.is_finite()
        || !total_daily_write_bytes.is_finite()
    {
        return Err(WearError("wear_projection_overflow"));
    }

    let remaining_tbw_bytes = (tbw_limit_bytes - bytes_already_written).max(0.0);
    let (projected_days_remaining, projected_years_remaining, status) = if remaining_tbw_bytes <= 0.0 {
        (Some(0.0), Some(0.0), WearStatus::Halt)
    } else if total_daily_write_bytes <= 0.0 {
        (None, None, WearStatus::Healthy)
    } else {
        let days = remaining_tbw_bytes / total_daily_write_bytes;
        let years = days / DAYS_PER_YEAR;
        if !days.is_finite() || !years.is_finite() {
            return Err(WearError("wear_projection_overflow"));
        }
        let status = if years <= halt_remaining_years {
            WearStatus::Halt
        } else if years <= warn_remaining_years {
            WearStatus::Warning
        } else {
            WearStatus::Healthy
        };
        (Some(days), Some(years), status)
    };

    Ok(WearProjection {
        repair_amplification_alpha: alpha,
        network_read_bytes_per_failed_shard,
        write_bytes_per_failed_shard,
        daily_repair_read_bytes,
        daily_repair_write_bytes,
        daily_base_nand_write_bytes,
        total_daily_write_bytes,
        remaining_tbw_bytes,
        projected_days_remaining,
        projected_years_remaining,
        status,
    })
}

impl DriveWear {
    /// Project TBW life using this drive's rated endurance and default warning/halt thresholds.
    /// Returns `Ok(None)` for unrated drives (RAM).
    pub fn project_rs_wear(
        &self,
        written_so_far_bytes: u64,
        daily_host_write_bytes: f64,
        rs: &RsWearInput,
    ) -> Result<Option<WearProjection>, WearError> {
        let Some(rating) = self.rating.as_ref() else {
            return Ok(None);
        };
        let tbw_limit_bytes = rating.endurance_tb * 1e12;
        project_rs_tbw_wear(
            tbw_limit_bytes,
            written_so_far_bytes as f64,
            daily_host_write_bytes,
            rs,
            WEAR_WARN_YEARS,
            WEAR_HALT_YEARS,
        )
        .map(Some)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GB: u64 = 1_000_000_000;
    // 2026-12-12T15:12:16Z.
    const T: u64 = 1_797_088_336_223;

    fn dr(key: &str, class: DeviceClass, capacity_bytes: Option<u64>) -> DriveRef {
        DriveRef {
            key: key.to_string(),
            class,
            capacity_bytes,
        }
    }

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nxdb-wear-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn dates_and_ratings() {
        assert_eq!(utc_day(0), "1970-01-01");
        assert_eq!(utc_day(T), "2026-12-12");
        assert_eq!(utc_day(951_782_400_000), "2000-02-29");
        assert_eq!(day_number("2026-12-12"), Some((T / 86_400_000) as i64));
        for bad in [
            "2026-02-30",
            "2026-13-01",
            "2026-1-01",
            "20261212xx",
            "2026-12-1a",
            "+026-12-12",
        ] {
            assert_eq!(day_number(bad), None, "{bad}");
        }
        // NVMe 1 TB: 600 TB / (5 * 365.25) = 328.5 GB per day; 10 % = 32.85 GB.
        let n = Rating::typical(DeviceClass::Nvme, Some(1_000_204_886_016)).unwrap();
        assert!((n.daily_bytes() / 1e9 - 328.6).abs() < 0.2, "{}", n.daily_bytes());
        // HDD: 55 TB per year whatever the size.
        let h = Rating::typical(DeviceClass::Hdd, Some(8_000 * GB)).unwrap();
        assert!((h.daily_bytes() / 1e9 - 150.6).abs() < 0.1);
        assert!(Rating::typical(DeviceClass::Ram, None).is_none());
        // Unknown capacity counts as 1 TB; tiny drives are clamped to 32 GB.
        assert_eq!(Rating::typical(DeviceClass::Ssd, None).unwrap().endurance_tb, 300.0);
        assert!((Rating::typical(DeviceClass::Ssd, Some(1)).unwrap().endurance_tb - 9.6).abs() < 1e-9);
    }

    #[test]
    fn windows_volume_keys() {
        assert_eq!(volume_key(r"A:\nexus-tests"), Some("vol-A".into()));
        assert_eq!(volume_key(r"\\?\c:\Users"), Some("vol-C".into()));
        for bad in ["/home/user", r"\\server\share", "1:", "", "A"] {
            assert_eq!(volume_key(bad), None, "{bad}");
        }
        // A profile with a device keeps the device name.
        let mut p = DeviceProfile::typical(DeviceClass::Nvme);
        p.device = Some("nvme0n1".into());
        assert_eq!(DriveRef::of(&p, Path::new("/tmp")).key, "nvme0n1");
        assert_eq!(drive_key(&DeviceProfile::typical(DeviceClass::Unknown)), "unknown");
    }

    #[test]
    fn budget_rules() {
        let mut l = Ledger::default();
        let cap = Some(1_000 * GB);
        // NVMe 1 TB, 10 %: budget 32.85 GB/day.
        let d = l.charge(
            &dr("nvme0n1", DeviceClass::Nvme, cap),
            WriteKind::Background,
            30 * GB,
            T,
            false,
        );
        assert!(d.allowed && !d.over_budget);
        assert_eq!(d.budget, Some(32_854_209_445));
        // Background over budget: refused and not charged.
        let d2 = l.charge(
            &dr("nvme0n1", DeviceClass::Nvme, cap),
            WriteKind::Background,
            3 * GB,
            T,
            false,
        );
        assert!(!d2.allowed && d2.over_budget);
        assert_eq!(l.drives["nvme0n1"].days["2026-12-12"].total(), 30 * GB);
        // Operator over budget: allowed and flagged, unless enforced.
        let d3 = l.charge(
            &dr("nvme0n1", DeviceClass::Nvme, cap),
            WriteKind::Operator,
            3 * GB,
            T,
            false,
        );
        assert!(d3.allowed && d3.over_budget);
        let d4 = l.charge(
            &dr("nvme0n1", DeviceClass::Nvme, cap),
            WriteKind::Operator,
            3 * GB,
            T,
            true,
        );
        assert!(!d4.allowed);
        // Settle down to what was really written.
        l.settle(&d3, GB);
        assert_eq!(l.drives["nvme0n1"].days["2026-12-12"].operator, GB);
        // Next day starts fresh.
        let d5 = l.charge(
            &dr("nvme0n1", DeviceClass::Nvme, cap),
            WriteKind::Background,
            30 * GB,
            T + 86_400_000,
            false,
        );
        assert!(d5.allowed && d5.used_before == 0);
        // RAM: no limit at all.
        let r = l.charge(
            &dr("fs-tmpfs", DeviceClass::Ram, None),
            WriteKind::Background,
            u64::MAX,
            T,
            true,
        );
        assert!(r.allowed && !r.over_budget && r.budget.is_none());
        // Counters saturate (CWE-190).
        l.charge(
            &dr("fs-tmpfs", DeviceClass::Ram, None),
            WriteKind::Background,
            u64::MAX,
            T,
            true,
        );
        assert_eq!(l.drives["fs-tmpfs"].days["2026-12-12"].background, u64::MAX);
        // Pruning keeps 31 days.
        l.prune(T + 40 * 86_400_000);
        assert!(l.drives["nvme0n1"].days.is_empty());
    }

    #[test]
    fn ledger_file_is_checked_locked_and_atomic() {
        let d = tmp("file");
        let p = d.join("wear.json");
        // Missing file: empty ledger; save then load round-trips.
        let mut l = Ledger::load(&p).unwrap();
        l.charge(&dr("sda", DeviceClass::Hdd, None), WriteKind::Operator, 5, T, false);
        l.save(&p).unwrap();
        assert_eq!(Ledger::load(&p).unwrap(), l);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        }
        // No temp files left behind.
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 1);
        // Hostile or broken files are refused.
        let bad = |text: &str| {
            std::fs::write(&p, text).unwrap();
            Ledger::load(&p).unwrap_err()
        };
        assert_eq!(
            bad("{\"format\":\"other\",\"drives\":{}}"),
            WearError("bad_ledger_format")
        );
        assert_eq!(
            bad("{\"format\":\"nxdb-wear-ledger-v1\",\"drives\":{},\"x\":1}"),
            WearError("bad_ledger_json")
        );
        let entry = |key: &str, share: f64, day: &str, tb: f64| {
            format!(
                "{{\"format\":\"nxdb-wear-ledger-v1\",\"drives\":{{\"{key}\":{{\"class\":\"hdd\",\"capacity_bytes\":null,\
                 \"rating\":{{\"endurance_tb\":{tb},\"over_years\":2.0,\"source\":\"operator\",\"basis\":\"x\"}},\
                 \"share_pct\":{share},\"days\":{{\"{day}\":{{\"operator\":1}}}}}}}}}}"
            )
        };
        assert!(Ledger::load(&{
            std::fs::write(&p, entry("sda", 10.0, "2026-12-12", 110.0)).unwrap();
            p.clone()
        })
        .is_ok());
        assert_eq!(
            bad(&entry("../x", 10.0, "2026-12-12", 110.0)),
            WearError("bad_ledger_entry")
        );
        assert_eq!(
            bad(&entry("sda", 0.0, "2026-12-12", 110.0)),
            WearError("bad_ledger_entry")
        );
        assert_eq!(
            bad(&entry("sda", 10.0, "2026-02-30", 110.0)),
            WearError("bad_ledger_entry")
        );
        assert_eq!(
            bad(&entry("sda", 10.0, "2026-12-12", 1e9)),
            WearError("bad_ledger_entry")
        );
        std::fs::write(&p, vec![b' '; (MAX_LEDGER_BYTES + 2) as usize]).unwrap();
        assert_eq!(Ledger::load(&p).unwrap_err(), WearError("ledger_too_large"));
        std::fs::remove_file(&p).unwrap();
        // Lock: a second taker waits, then gives up; a stale lock is cleared.
        let held = lock(&p).unwrap();
        let t = std::time::Instant::now();
        assert_eq!(lock(&p).err(), Some(WearError("ledger_locked")));
        assert!(t.elapsed() >= LOCK_WAIT);
        drop(held);
        let lp = d.join("wear.json.lock");
        let f = File::create(&lp).unwrap();
        f.set_modified(SystemTime::now() - Duration::from_secs(3600)).unwrap();
        drop(f);
        let got = with_ledger(&p, |l| {
            l.charge(
                &dr("sda", DeviceClass::Hdd, None),
                WriteKind::Operator,
                7,
                now_ms(),
                false,
            )
            .allowed
        })
        .unwrap();
        assert!(got && !lp.exists());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn legacy_letter_entries_fold_into_the_physical_disk() {
        let mut l = Ledger::default();
        let t = 1_800_000_000_000u64;
        // An old ledger: A: (operator rating, 2 GB today) and C: (class default, 1 GB today) on one SSD, D: elsewhere.
        let old = |c| DriveRef {
            key: c,
            class: DeviceClass::Unknown,
            capacity_bytes: None,
        };
        l.charge(&old("vol-A".into()), WriteKind::Operator, 2_000_000_000, t, false);
        l.drive_mut("vol-A", DeviceClass::Unknown, None).rating = Some(Rating {
            endurance_tb: 2400.0,
            over_years: 3.0,
            source: RatingSource::Operator,
            basis: "datasheet".into(),
        });
        l.drive_mut("vol-A", DeviceClass::Unknown, None).share_pct = 5.0;
        l.charge(&old("vol-C".into()), WriteKind::Background, 1_000_000_000, t, false);
        l.charge(&old("vol-D".into()), WriteKind::Operator, 7, t, false);
        let pd1 = DriveRef {
            key: "pd1".into(),
            class: DeviceClass::Nvme,
            capacity_bytes: Some(4_000_000_000_000),
        };
        let resolve = |k: &str| match k {
            "vol-A" | "vol-C" => Some("pd1".to_string()),
            "vol-D" => Some("pd0".to_string()),
            _ => None,
        };
        assert_eq!(
            l.adopt_legacy(&pd1, resolve),
            vec!["vol-A".to_string(), "vol-C".to_string()]
        );
        let d = &l.drives["pd1"];
        let day = utc_day(t);
        assert_eq!(
            (d.days[&day].operator, d.days[&day].background),
            (2_000_000_000, 1_000_000_000)
        );
        let r = d.rating.as_ref().unwrap();
        assert_eq!(
            (r.source, r.endurance_tb, d.share_pct),
            (RatingSource::Operator, 2400.0, 5.0)
        );
        assert_eq!(
            (d.class, d.capacity_bytes),
            (DeviceClass::Nvme, Some(4_000_000_000_000))
        );
        assert!(!l.drives.contains_key("vol-A") && !l.drives.contains_key("vol-C") && l.drives.contains_key("vol-D"));
        // Nothing left to fold: a second call is a no-op.
        assert!(l.adopt_legacy(&pd1, resolve).is_empty());
        // A class-default legacy entry folded into a fresh key gets today's class default, not the old SATA guess.
        let mut l2 = Ledger::default();
        l2.charge(&old("vol-E".into()), WriteKind::Operator, 1, t, false);
        let pd2 = DriveRef {
            key: "pd2".into(),
            class: DeviceClass::Nvme,
            capacity_bytes: Some(4_000_000_000_000),
        };
        l2.adopt_legacy(&pd2, |k| (k == "vol-E").then(|| "pd2".to_string()));
        let r2 = l2.drives["pd2"].rating.as_ref().unwrap();
        assert_eq!((r2.source, r2.endurance_tb), (RatingSource::Typical, 2400.0));
    }

    #[test]
    fn rs_repair_amplification_and_tbw_projection() {
        // RS(8,4): eager t=1 -> α=8, lazy t=2 -> α=4, lazy t=4 -> α=2; replica m=0,t=1 -> α=1.
        assert_eq!(repair_amplification_alpha(8, 4, 1).unwrap(), 8.0);
        assert_eq!(repair_amplification_alpha(8, 4, 2).unwrap(), 4.0);
        assert_eq!(repair_amplification_alpha(8, 4, 4).unwrap(), 2.0);
        assert_eq!(repair_amplification_alpha(8, 0, 1).unwrap(), 1.0);
        assert_eq!(repair_amplification_alpha(0, 4, 1), Err(WearError("invalid_rs_params")));
        assert_eq!(repair_amplification_alpha(8, 4, 0), Err(WearError("invalid_rs_params")));
        assert_eq!(repair_amplification_alpha(8, 4, 5), Err(WearError("invalid_rs_params")));
        assert_eq!(repair_amplification_alpha(8, 0, 2), Err(WearError("invalid_rs_params")));
        assert_eq!(
            repair_amplification_alpha(65, 4, 1),
            Err(WearError("invalid_rs_params"))
        );

        let shard = 1_782_000_000.0; // ~1.78 GB peer share from Whitepaper §2.5.
        let rs_eager = RsWearInput {
            data_shards: 8,
            parity_shards: 4,
            batch_loss_threshold: 1,
            shard_bytes: shard,
            daily_failed_shards: 10.0,
            ssd_waf: 2.5,
        };
        let p_healthy = project_rs_tbw_wear(600e12, 100e12, 20e9, &rs_eager, WEAR_WARN_YEARS, WEAR_HALT_YEARS).unwrap();
        assert_eq!(p_healthy.repair_amplification_alpha, 8.0);
        assert!((p_healthy.network_read_bytes_per_failed_shard - shard * 8.0).abs() < 1.0);
        assert!((p_healthy.write_bytes_per_failed_shard - shard * 2.5).abs() < 1.0);
        assert!((p_healthy.daily_base_nand_write_bytes - 50e9).abs() < 1.0);
        assert!((p_healthy.daily_repair_write_bytes - 10.0 * shard * 2.5).abs() < 1.0);
        assert!((p_healthy.remaining_tbw_bytes - 500e12).abs() < 1.0);
        assert_eq!(p_healthy.status, WearStatus::Healthy);
        assert!(p_healthy.projected_years_remaining.unwrap() > 10.0);

        // Warning zone: ~1.0 year remaining.
        let p_warn = project_rs_tbw_wear(
            100e12,
            0.0,
            0.0,
            &RsWearInput {
                data_shards: 8,
                parity_shards: 4,
                batch_loss_threshold: 2,
                shard_bytes: 100e9,
                daily_failed_shards: 1.0,
                ssd_waf: 2.7379, // ~273.79 GB/d -> 365.25 d = 1.0 yr
            },
            WEAR_WARN_YEARS,
            WEAR_HALT_YEARS,
        )
        .unwrap();
        assert_eq!(p_warn.repair_amplification_alpha, 4.0);
        assert_eq!(p_warn.status, WearStatus::Warning);
        assert!((p_warn.projected_years_remaining.unwrap() - 1.0).abs() < 0.01);

        // Exhausted drive -> 0 days remaining, Halt status.
        let p_halt = project_rs_tbw_wear(600e12, 650e12, 0.0, &rs_eager, WEAR_WARN_YEARS, WEAR_HALT_YEARS).unwrap();
        assert_eq!(p_halt.remaining_tbw_bytes, 0.0);
        assert_eq!(p_halt.projected_days_remaining, Some(0.0));
        assert_eq!(p_halt.projected_years_remaining, Some(0.0));
        assert_eq!(p_halt.status, WearStatus::Halt);

        // Zero write rate on healthy drive -> None remaining time, Healthy (never inf/NaN).
        let p_idle = project_rs_tbw_wear(
            600e12,
            0.0,
            0.0,
            &RsWearInput {
                daily_failed_shards: 0.0,
                ..rs_eager
            },
            WEAR_WARN_YEARS,
            WEAR_HALT_YEARS,
        )
        .unwrap();
        assert_eq!(p_idle.projected_days_remaining, None);
        assert_eq!(p_idle.projected_years_remaining, None);
        assert_eq!(p_idle.status, WearStatus::Healthy);

        // DriveWear helper integrates with existing Rating; RAM returns None.
        let nvme = DriveWear {
            class: DeviceClass::Nvme,
            capacity_bytes: Some(1_000 * GB),
            rating: Rating::typical(DeviceClass::Nvme, Some(1_000 * GB)),
            share_pct: DEFAULT_SHARE_PCT,
            days: BTreeMap::new(),
        };
        assert_eq!(
            nvme.project_rs_wear(600_000 * GB, 0.0, &rs_eager)
                .unwrap()
                .unwrap()
                .status,
            WearStatus::Halt
        );
        let ram = DriveWear {
            class: DeviceClass::Ram,
            capacity_bytes: None,
            rating: None,
            share_pct: DEFAULT_SHARE_PCT,
            days: BTreeMap::new(),
        };
        assert_eq!(ram.project_rs_wear(0, 1e9, &rs_eager).unwrap(), None);
    }

    #[test]
    fn rs_tbw_projection_rejects_zero_and_non_finite_inputs() {
        let valid = RsWearInput {
            data_shards: 8,
            parity_shards: 4,
            batch_loss_threshold: 1,
            shard_bytes: 1e9,
            daily_failed_shards: 1.0,
            ssd_waf: 2.0,
        };
        assert_eq!(
            project_rs_tbw_wear(0.0, 0.0, 1e9, &valid, 2.0, 0.5),
            Err(WearError("invalid_tbw_limit"))
        );
        assert_eq!(
            project_rs_tbw_wear(f64::NAN, 0.0, 1e9, &valid, 2.0, 0.5),
            Err(WearError("invalid_tbw_limit"))
        );
        assert_eq!(
            project_rs_tbw_wear(f64::INFINITY, 0.0, 1e9, &valid, 2.0, 0.5),
            Err(WearError("invalid_tbw_limit"))
        );
        assert_eq!(
            project_rs_tbw_wear(1e15, -1.0, 1e9, &valid, 2.0, 0.5),
            Err(WearError("invalid_written_bytes"))
        );
        assert_eq!(
            project_rs_tbw_wear(1e15, 0.0, f64::NAN, &valid, 2.0, 0.5),
            Err(WearError("invalid_daily_write_bytes"))
        );
        assert_eq!(
            project_rs_tbw_wear(1e15, 0.0, -5.0, &valid, 2.0, 0.5),
            Err(WearError("invalid_daily_write_bytes"))
        );
        assert_eq!(
            project_rs_tbw_wear(
                1e15,
                0.0,
                0.0,
                &RsWearInput {
                    shard_bytes: 0.0,
                    ..valid
                },
                2.0,
                0.5
            ),
            Err(WearError("invalid_rs_shard_bytes"))
        );
        assert_eq!(
            project_rs_tbw_wear(
                1e15,
                0.0,
                0.0,
                &RsWearInput {
                    daily_failed_shards: f64::INFINITY,
                    ..valid
                },
                2.0,
                0.5
            ),
            Err(WearError("invalid_rs_failure_rate"))
        );
        assert_eq!(
            project_rs_tbw_wear(1e15, 0.0, 0.0, &RsWearInput { ssd_waf: 0.5, ..valid }, 2.0, 0.5),
            Err(WearError("invalid_ssd_waf"))
        );
        assert_eq!(
            project_rs_tbw_wear(1e15, 0.0, 0.0, &valid, 0.5, 2.0),
            Err(WearError("invalid_wear_thresholds"))
        );
        // Overflow guard on huge finite values.
        assert_eq!(
            project_rs_tbw_wear(
                1e15,
                0.0,
                0.0,
                &RsWearInput {
                    shard_bytes: f64::MAX,
                    ..valid
                },
                2.0,
                0.5
            ),
            Err(WearError("wear_projection_overflow"))
        );
        assert_eq!(
            project_rs_tbw_wear(1e15, 0.0, f64::MAX, &RsWearInput { ssd_waf: 2.0, ..valid }, 2.0, 0.5),
            Err(WearError("wear_projection_overflow"))
        );
    }
}

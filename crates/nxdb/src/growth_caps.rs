// =============================================================================
// File: crates/nxdb/src/growth_caps.rs
// Purpose: NXDB-47 / NXDB-48, the two growth caps of the owner rule of 2026-11-30 ("dynamic growth and background
//          training must honour both a max parameter count and a max storage size, plus a free-disk floor"), as a
//          small policy every growth path of NXDB checks BEFORE it writes: a grown or merged model (lineage.rs) and a
//          self-train generation (selftrain.rs). Same three limits, same meaning and same default floor (10 GiB) as
//          nexus-engine's `growth_limits.rs`, so one policy file can serve both products.
//            * max_parameters      most parameters the grown thing may have (a count)
//            * max_storage_bytes   most NEW bytes the growth may put on disk, counted together with the bytes the
//                                  caller says are already used (`existing_bytes`)
//            * min_free_disk_bytes bytes that must stay free on the output volume after the write
// Inputs:  a JSON policy (operator file or CLI flags; untrusted, validated here), planned sizes from the caller, the
//          free-space figure of the output volume (OS call below, or injected by a test).
// Outputs: Ok, or a fixed refusal string that carries numbers only (no paths, CWE-209).
// Security controls:
//   - Fail closed (CWE-636): when the free space cannot be read and a floor is set, the growth is refused.
//   - CWE-400 / NIST SC-5: every check runs before the first byte is written; sums saturate (CWE-190).
//   - CWE-20: caps are range-checked; unknown JSON keys are refused; the policy text is capped at 64 KiB.
//   - Storage is counted in bytes NEWLY written. A model kept by reference (lineage.rs) shares the unchanged
//     partitions with its sources, so the sources' bytes are not counted twice; the logical size is reported next to
//     it, and the parameter cap counts the model's full logical parameters.
// Dependencies: serde, serde_json; libc on Unix for `statvfs` (already pinned in Cargo.toml). On Windows the free-space
//     figure is not read here (no new unsafe): callers pass it in, and a floor with an unknown figure refuses.
// =============================================================================

use serde::{Deserialize, Serialize};
use std::path::Path;

/// Largest parameter cap accepted (10^15, as in nexus-engine).
pub const MAX_PARAMETER_CAP: u64 = 1_000_000_000_000_000;
/// Largest storage cap accepted (2^60 bytes).
pub const MAX_BYTES_CAP: u64 = 1 << 60;
/// Default free-disk floor: 10 GiB (the engine's default).
pub const DEFAULT_MIN_FREE_DISK_BYTES: u64 = 10 * (1 << 30);
const MAX_POLICY_JSON: usize = 64 * 1024;
const GIB: f64 = (1u64 << 30) as f64;

/// The two caps and the floor. `None` means no cap of that kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrowthCaps {
    #[serde(default)]
    pub max_parameters: Option<u64>,
    #[serde(default)]
    pub max_storage_bytes: Option<u64>,
    #[serde(default = "default_floor")]
    pub min_free_disk_bytes: u64,
}

fn default_floor() -> u64 {
    DEFAULT_MIN_FREE_DISK_BYTES
}

impl Default for GrowthCaps {
    /// No parameter or storage cap, the 10 GiB free-disk floor.
    fn default() -> Self {
        Self {
            max_parameters: None,
            max_storage_bytes: None,
            min_free_disk_bytes: DEFAULT_MIN_FREE_DISK_BYTES,
        }
    }
}

/// What a growth step plans to do, measured before any write.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Planned {
    /// Parameters the result has in all (logical, including shared tensors).
    pub parameters: u64,
    /// Bytes the step will newly write.
    pub new_bytes: u64,
    /// Bytes the caller already counts against the storage cap (other generations, the composite it joins).
    pub existing_bytes: u64,
}

impl GrowthCaps {
    /// Parses and validates a policy from JSON text.
    ///
    /// # Errors
    /// Text over 64 KiB, an unknown key, or a cap outside its range.
    pub fn from_json(text: &str) -> Result<Self, String> {
        if text.len() > MAX_POLICY_JSON {
            return Err("growth policy above 64 KiB".into());
        }
        let c: Self = serde_json::from_str(text).map_err(|_| "growth policy is not valid".to_string())?;
        c.validate()?;
        Ok(c)
    }

    /// Range checks (CWE-20).
    pub fn validate(&self) -> Result<(), String> {
        if self.max_parameters.is_some_and(|p| p == 0 || p > MAX_PARAMETER_CAP) {
            return Err("max_parameters must be within 1 and 10^15".into());
        }
        if self.max_storage_bytes.is_some_and(|b| b == 0 || b > MAX_BYTES_CAP) {
            return Err("max_storage_bytes must be within 1 and 2^60".into());
        }
        if self.min_free_disk_bytes > MAX_BYTES_CAP {
            return Err("min_free_disk_bytes above 2^60".into());
        }
        Ok(())
    }

    /// Checks one planned growth step against both caps and the floor. Call it BEFORE writing anything.
    ///
    /// `free_bytes` is the free space of the output volume (`free_disk_bytes`), `None` when unknown.
    ///
    /// # Errors
    /// A fixed refusal naming the limit that was crossed (numbers only).
    ///
    /// # Security
    /// Fail closed (CWE-636) when a floor is set and the free space is unknown; saturating sums (CWE-190).
    pub fn check(&self, p: &Planned, free_bytes: Option<u64>) -> Result<(), String> {
        if let Some(max) = self.max_parameters {
            if p.parameters > max {
                return Err(format!(
                    "growth refused: {} parameters is over the {} parameter cap",
                    p.parameters, max
                ));
            }
        }
        if let Some(max) = self.max_storage_bytes {
            let total = p.existing_bytes.saturating_add(p.new_bytes);
            if total > max {
                return Err(format!(
                    "growth refused: {:.3} GiB of storage ({:.3} GiB already used) is over the {:.3} GiB storage cap",
                    total as f64 / GIB,
                    p.existing_bytes as f64 / GIB,
                    max as f64 / GIB
                ));
            }
        }
        if self.min_free_disk_bytes == 0 && p.new_bytes == 0 {
            return Ok(());
        }
        match free_bytes {
            None if self.min_free_disk_bytes > 0 => {
                Err("growth refused: free disk space could not be read (set min_free_disk_bytes to 0 to skip)".into())
            }
            None => Ok(()),
            Some(free) => {
                let want = p.new_bytes.saturating_add(self.min_free_disk_bytes);
                if free < want {
                    Err(format!(
                        "growth refused: needs {:.3} GiB plus {:.3} GiB kept free, but {:.3} GiB is free",
                        p.new_bytes as f64 / GIB,
                        self.min_free_disk_bytes as f64 / GIB,
                        free as f64 / GIB
                    ))
                } else {
                    Ok(())
                }
            }
        }
    }
}

/// Free bytes available to an unprivileged writer on the volume holding `path` (which must exist), `None` when the
/// OS does not say. Unix: `statvfs` (f_bavail * f_frsize). Windows: `GetDiskFreeSpaceExW`. Others: `None`.
#[cfg(unix)]
pub fn free_disk_bytes(path: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut st = std::mem::MaybeUninit::<libc::statvfs>::zeroed();
    // SAFETY: `c` is a valid NUL-terminated path and `st` is a properly sized, writable statvfs; the call only
    // fills `st` and reads nothing else. The result is used only when the call reports success.
    let rc = unsafe { libc::statvfs(c.as_ptr(), st.as_mut_ptr()) };
    if rc != 0 {
        return None;
    }
    // SAFETY: statvfs returned 0, so it initialised the struct.
    let st = unsafe { st.assume_init() };
    // The casts are no-ops on Linux and needed on platforms where these fields are u32.
    #[allow(clippy::unnecessary_cast)]
    let r = (st.f_bavail as u64).checked_mul(st.f_frsize as u64);
    r
}

/// Windows: `GetDiskFreeSpaceExW` on `path` (a folder; the call reports the volume holding it), the bytes available
/// to the calling user (quotas included). `None` on any failure, so a floor with an unknown figure refuses (fail
/// closed, CWE-636). PC finding PC-NXDB-47 (2026-12-22): without this, every Grow / Merge with a floor was refused.
///
/// # Security
/// The path is passed as a NUL-terminated UTF-16 string built from the `OsStr` (no truncation: an embedded NUL makes
/// the read fail, CWE-158); only the out-parameter the call fills is read.
#[cfg(windows)]
pub fn free_disk_bytes(path: &Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    // SECURITY: an embedded NUL would silently shorten the path the OS sees (CWE-158): refuse instead.
    if wide.contains(&0) {
        return None;
    }
    let mut w = wide;
    w.push(0);
    let mut avail: u64 = 0;
    // SAFETY: `w` is a valid NUL-terminated UTF-16 string that outlives the call; `avail` is a writable u64; the two
    // other out-parameters are optional and passed as null. The value is used only when the call reports success.
    let ok = unsafe { GetDiskFreeSpaceExW(w.as_ptr(), &mut avail, std::ptr::null_mut(), std::ptr::null_mut()) };
    if ok == 0 {
        return None;
    }
    Some(avail)
}

/// Neither Unix nor Windows: the figure is not read; callers pass one in, and a floor with an unknown figure refuses.
#[cfg(not(any(unix, windows)))]
pub fn free_disk_bytes(_path: &Path) -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn free_space_is_read_on_unix_and_windows() {
        // PC-NXDB-47 finding: Windows returned None, so every Grow / Merge with a floor was refused.
        let f = free_disk_bytes(&std::env::temp_dir());
        if cfg!(any(unix, windows)) {
            assert!(f.is_some_and(|n| n > 0), "free space of the temp folder is read");
        }
        assert!(
            free_disk_bytes(Path::new("/nonexistent-nxdb-folder/x")).is_none(),
            "missing path fails closed"
        );
    }

    #[test]
    fn each_cap_refuses_past_its_limit_and_only_its_own() {
        let c = GrowthCaps {
            max_parameters: Some(1000),
            max_storage_bytes: Some(10_000),
            min_free_disk_bytes: 5_000,
        };
        let ok = Planned {
            parameters: 1000,
            new_bytes: 4_000,
            existing_bytes: 6_000,
        };
        assert!(c.check(&ok, Some(9_000)).is_ok(), "exactly at every limit passes");
        let e = c.check(&Planned { parameters: 1001, ..ok }, Some(9_000)).unwrap_err();
        assert!(e.contains("parameter cap"), "{e}");
        let e = c
            .check(&Planned { new_bytes: 4_001, ..ok }, Some(u64::MAX))
            .unwrap_err();
        assert!(e.contains("storage cap"), "{e}");
        let e = c.check(&ok, Some(8_999)).unwrap_err();
        assert!(e.contains("kept free"), "{e}");
        // Unknown free space with a floor set refuses (fail closed); with floor 0 it passes.
        assert!(c.check(&ok, None).unwrap_err().contains("could not be read"));
        let no_floor = GrowthCaps {
            min_free_disk_bytes: 0,
            ..c
        };
        assert!(no_floor.check(&ok, None).is_ok());
        // Saturating sums: no wrap-around past a cap.
        let big = Planned {
            parameters: 1,
            new_bytes: u64::MAX,
            existing_bytes: u64::MAX,
        };
        assert!(c.check(&big, Some(u64::MAX)).is_err());
    }

    #[test]
    fn policy_text_is_validated() {
        assert_eq!(GrowthCaps::from_json("{}").unwrap(), GrowthCaps::default());
        assert!(GrowthCaps::from_json(r#"{"max_parameters":0}"#).is_err());
        assert!(GrowthCaps::from_json(r#"{"max_storage_bytes":1,"extra":1}"#).is_err());
        assert!(GrowthCaps::from_json(&" ".repeat(70_000)).is_err());
        let c = GrowthCaps::from_json(r#"{"max_parameters":70000000000,"min_free_disk_bytes":0}"#).unwrap();
        assert_eq!((c.max_parameters, c.min_free_disk_bytes), (Some(70_000_000_000), 0));
    }

    #[cfg(unix)]
    #[test]
    fn free_space_of_the_temp_volume_is_read() {
        assert!(free_disk_bytes(&std::env::temp_dir()).is_some());
        assert!(free_disk_bytes(Path::new("/definitely/not/here")).is_none());
    }
}

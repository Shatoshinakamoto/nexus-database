// =============================================================================
// File: crates/nxdb/src/windisk.rs
// Purpose: Windows storage detection for `storage::detect_class` (NXDB-PC-8 findings, 2026-12-12). The PC run found
//          that (1) the wear budget was keyed on the drive letter, so two volumes on one SSD (A: and C:) got two
//          budgets, and (2) every Windows drive was "unknown" and rated with the SATA SSD assumption (300 TBW) even
//          when it was a 4 TB NVMe. This module asks Windows which physical disk(s) hold a path's volume, the disk's
//          bus type (NVMe, SATA, USB, ...), whether it has a seek penalty (spinning disk), its size and the volume's
//          file system, so the wear ledger keys on the physical disk (`pd<N>`) and the default rating uses the
//          right class and capacity.
//
// Inputs:  a path chosen by the operator. Outputs: a DeviceProfile (class, `pd<N>` device key, file system), or
//          None when anything cannot be read (callers then fall back to the old volume-letter key).
// Trust boundaries: Windows API answers (kernel data; still length-checked before use).
// Security controls:
//   - Least privilege (NIST AC-6): devices are opened with desired access 0 ("query only"); the three IOCTLs used
//     (VOLUME_GET_VOLUME_DISK_EXTENTS, STORAGE_QUERY_PROPERTY, DISK_GET_DRIVE_GEOMETRY_EX) are FILE_ANY_ACCESS, so
//     no administrator rights and no read or write access to the disk are needed. Nothing is ever written.
//   - Bounded parsing (CWE-125, CWE-130, CWE-20): fixed 8-byte-aligned output buffers; every field is read only
//     after checking the byte count Windows returned covers it; at most 32 disk extents; disk numbers < 1024.
//   - Handles are closed on every path by an RAII guard (CWE-404).
//   - File system names are allow-listed (ASCII letters/digits, <= 32 chars) before they leave this module (CWE-20).
// Dependencies: windows-sys =0.61.2 (already pinned for winacl.rs; features Win32_Storage_FileSystem,
//          Win32_System_IO, Win32_System_Ioctl added). Not compiled on other platforms.
// =============================================================================

use crate::storage::{class_from_windows_bus, windows_disk_key, DeviceProfile};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetVolumeInformationW, GetVolumeNameForVolumeMountPointW, GetVolumePathNameW, FILE_SHARE_READ,
    FILE_SHARE_WRITE, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, OPEN_EXISTING,
};
use windows_sys::Win32::System::Ioctl::{
    PropertyStandardQuery, StorageDeviceProperty, StorageDeviceSeekPenaltyProperty, DEVICE_SEEK_PENALTY_DESCRIPTOR,
    DISK_EXTENT, DISK_GEOMETRY_EX, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, IOCTL_STORAGE_QUERY_PROPERTY,
    STORAGE_DEVICE_DESCRIPTOR, STORAGE_PROPERTY_QUERY, VOLUME_DISK_EXTENTS,
};
use windows_sys::Win32::System::IO::DeviceIoControl;

/// Most disk extents read for one volume (a spanned/striped volume has one per disk).
const MAX_EXTENTS: usize = 32;
/// Highest physical disk number accepted.
const MAX_DISK_NUMBER: u32 = 1023;
/// Longest Windows path handled here, in UTF-16 units (the extended-length limit).
const MAX_PATH_UNITS: usize = 32_768;

/// 8-byte-aligned output buffer for IOCTL answers (the structs hold i64 fields).
#[repr(C, align(8))]
struct Buf([u8; 2048]);

/// Closes a device handle when dropped (CWE-404).
struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle came from a successful CreateFileW and is closed exactly once.
        unsafe { CloseHandle(self.0) };
    }
}

/// NUL-terminated UTF-16 for a Windows API call.
fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

/// Text of a NUL-terminated UTF-16 buffer.
fn from_wide(buf: &[u16]) -> String {
    let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..n])
}

/// Opens a device for queries only (desired access 0: no read or write rights, works without administrator).
fn open_query(name: &str) -> Option<Handle> {
    let w = wide(std::ffi::OsStr::new(name));
    // SAFETY: `w` is NUL-terminated and outlives the call; null security attributes and template are allowed.
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            0, // SECURITY: query-only handle (NIST AC-6); the IOCTLs below need no access rights.
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            0,
            null_mut(),
        )
    };
    (h != INVALID_HANDLE_VALUE && !h.is_null()).then_some(Handle(h))
}

/// One METHOD_BUFFERED IOCTL; returns the bytes Windows wrote into `out`.
fn ioctl(h: &Handle, code: u32, input: Option<&STORAGE_PROPERTY_QUERY>, out: &mut Buf) -> Option<usize> {
    let mut got = 0u32;
    let (inp, inlen) = match input {
        Some(q) => (
            q as *const STORAGE_PROPERTY_QUERY as *const core::ffi::c_void,
            size_of::<STORAGE_PROPERTY_QUERY>() as u32,
        ),
        None => (null(), 0),
    };
    // SAFETY: `out` is a valid writable buffer of the stated length; input points to a live struct or is null.
    let ok = unsafe {
        DeviceIoControl(
            h.0,
            code,
            inp,
            inlen,
            out.0.as_mut_ptr().cast(),
            out.0.len() as u32,
            &mut got,
            null_mut(),
        )
    };
    // SECURITY: never trust a count larger than the buffer (CWE-130).
    (ok != 0 && (got as usize) <= out.0.len()).then_some(got as usize)
}

/// Reads a `T` at `offset` if the answer covers it (CWE-125).
fn read_at<T: Copy>(out: &Buf, got: usize, offset: usize) -> Option<T> {
    let end = offset.checked_add(size_of::<T>())?;
    if end > got {
        return None;
    }
    // SAFETY: bounds checked above; read_unaligned does not require alignment.
    Some(unsafe { std::ptr::read_unaligned(out.0.as_ptr().add(offset).cast::<T>()) })
}

/// Physical disk numbers under a volume (`\\?\Volume{...}` without the trailing backslash).
fn volume_disks(volume: &str) -> Option<Vec<u32>> {
    let h = open_query(volume)?;
    let mut out = Buf([0; 2048]);
    let got = ioctl(&h, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, None, &mut out)?;
    let count: u32 = read_at(&out, got, 0)?;
    let first = std::mem::offset_of!(VOLUME_DISK_EXTENTS, Extents);
    let mut disks = Vec::new();
    for i in 0..(count as usize).min(MAX_EXTENTS) {
        let e: DISK_EXTENT = read_at(&out, got, first + i * size_of::<DISK_EXTENT>())?;
        if e.DiskNumber > MAX_DISK_NUMBER {
            return None;
        }
        disks.push(e.DiskNumber);
    }
    (!disks.is_empty()).then_some(disks)
}

/// Bus type, seek penalty and size of `\\.\PhysicalDrive<n>`; each part is None when Windows does not answer.
fn disk_facts(n: u32) -> (Option<i32>, Option<bool>, Option<u64>) {
    let Some(h) = open_query(&format!(r"\\.\PhysicalDrive{n}")) else {
        return (None, None, None);
    };
    let query = |id| STORAGE_PROPERTY_QUERY {
        PropertyId: id,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut out = Buf([0; 2048]);
    let bus = ioctl(
        &h,
        IOCTL_STORAGE_QUERY_PROPERTY,
        Some(&query(StorageDeviceProperty)),
        &mut out,
    )
    .and_then(|got| read_at::<i32>(&out, got, std::mem::offset_of!(STORAGE_DEVICE_DESCRIPTOR, BusType)));
    let seek = ioctl(
        &h,
        IOCTL_STORAGE_QUERY_PROPERTY,
        Some(&query(StorageDeviceSeekPenaltyProperty)),
        &mut out,
    )
    .and_then(|got| {
        read_at::<u8>(
            &out,
            got,
            std::mem::offset_of!(DEVICE_SEEK_PENALTY_DESCRIPTOR, IncursSeekPenalty),
        )
    })
    .map(|b| b != 0);
    let size = ioctl(&h, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, None, &mut out)
        .and_then(|got| read_at::<i64>(&out, got, std::mem::offset_of!(DISK_GEOMETRY_EX, DiskSize)))
        .and_then(|s| u64::try_from(s).ok())
        .filter(|&s| s > 0);
    (bus, seek, size)
}

/// Size in bytes of physical disk `n` (for the wear rating), or None.
pub fn disk_size(n: u32) -> Option<u64> {
    if n > MAX_DISK_NUMBER {
        return None;
    }
    disk_facts(n).2
}

/// Lower-case file system name of a volume root (`ntfs`, `refs`, `exfat`, ...), allow-listed, or None.
fn fs_name(root: &[u16]) -> Option<String> {
    let mut name = [0u16; 64];
    // SAFETY: `root` is NUL-terminated; `name` is writable for its stated length; other outputs are optional.
    let ok = unsafe {
        GetVolumeInformationW(
            root.as_ptr(),
            null_mut(),
            0,
            null_mut(),
            null_mut(),
            null_mut(),
            name.as_mut_ptr(),
            name.len() as u32,
        )
    };
    let s = from_wide(&name).to_ascii_lowercase();
    // SECURITY: allow-list before the name reaches reports or fs_traits (CWE-20).
    (ok != 0 && !s.is_empty() && s.len() <= 32 && s.bytes().all(|b| b.is_ascii_alphanumeric())).then_some(s)
}

/// Detects the profile of the storage that holds `path`; None when Windows does not say (callers fall back).
///
/// UNC paths (`\\server\share`) are network storage. Local volumes are mapped to their physical disk(s): the
/// class comes from the first disk's bus type and seek penalty, the device key is `pd<N>` (`pd0_1` for a volume
/// on two disks), so every volume on one SSD shares one wear budget.
pub fn profile(path: &Path) -> Option<DeviceProfile> {
    let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let w = wide(canon.as_os_str());
    if w.len() > MAX_PATH_UNITS {
        return None;
    }
    let mut root = vec![0u16; MAX_PATH_UNITS];
    // SAFETY: `w` is NUL-terminated; `root` is writable for its stated length.
    if unsafe { GetVolumePathNameW(w.as_ptr(), root.as_mut_ptr(), root.len() as u32) } == 0 {
        return None;
    }
    let root_s = from_wide(&root);
    let fs = fs_name(&root);
    // A UNC root (not the `\\?\` extended prefix) is a network share.
    if root_s.starts_with(r"\\") && !root_s.starts_with(r"\\?\") {
        let mut p = DeviceProfile::typical(crate::storage::DeviceClass::Network);
        p.fs_type = fs;
        return Some(p);
    }
    let mut vol = [0u16; 64];
    // SAFETY: `root` is NUL-terminated (from GetVolumePathNameW); `vol` is writable for its stated length.
    if unsafe { GetVolumeNameForVolumeMountPointW(root.as_ptr(), vol.as_mut_ptr(), vol.len() as u32) } == 0 {
        return None;
    }
    // `\\?\Volume{GUID}\` -> `\\?\Volume{GUID}`: the volume device itself, not its root directory.
    let vol_s = from_wide(&vol);
    let vol_dev = vol_s.trim_end_matches('\\');
    if !vol_dev.starts_with(r"\\?\Volume{") {
        return None;
    }
    let disks = volume_disks(vol_dev)?;
    let (bus, seek, _) = disk_facts(disks[0]);
    let class = class_from_windows_bus(bus, seek);
    let mut p = DeviceProfile::typical(class);
    p.device = windows_disk_key(&disks);
    p.fs_type = fs;
    Some(p)
}

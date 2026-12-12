//! Owner-only file permissions on Windows (CWE-732, NIST SP 800-53 AC-3 / AC-6, SC-12).
//!
//! COPY of nexus-engine `crates/nexus-embodb/src/winacl.rs` (also copied in nexus-catdb and nexus-sitelearn); keep
//! the copies in step. Used here by sign.rs for the partition signing key (NXDB-10b).
//!
//! Purpose: on Unix the signing key is created with mode 0600. Windows has no mode bits, so a new file
//! inherits its folder's ACL (on the owner's PC that included `Authenticated Users: Modify` and
//! `Users: Read`). This module replaces the file's DACL with one entry: full control for the current
//! user's SID, with inheritance from the parent turned off (`PROTECTED_DACL_SECURITY_INFORMATION`).
//!
//! Inputs: a path this process just created or is about to read. Output: `Ok(())` or an `io::Error`.
//! Trust boundary: local file system only; nothing here reads untrusted bytes.
//!
//! Security controls:
//! - The user SID comes from this process's own token (`TokenUser`), never from a name lookup, so a
//!   look-alike account name cannot be granted access (CWE-706).
//! - `SET_ACCESS` with a single ACE replaces every inherited ACE; the protected flag stops the parent
//!   folder from adding them back. Administrators and SYSTEM keep their privilege-based access
//!   (take ownership / backup), which no DACL can remove.
//! - Every buffer from the OS is freed exactly once (`LocalFree`, `CloseHandle`).
//!
//! Dependencies: `windows-sys` =0.61.2 (already pinned in Cargo.lock for tokio, mio and nexus-runtime;
//! Microsoft-maintained raw bindings, no code of its own runs).

use std::ffi::c_void;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, ERROR_SUCCESS, GENERIC_ALL, HANDLE};
use windows_sys::Win32::Security::Authorization::{
    GetNamedSecurityInfoW, SetEntriesInAclW, SetNamedSecurityInfoW, EXPLICIT_ACCESS_W, NO_MULTIPLE_TRUSTEE, SET_ACCESS,
    SE_FILE_OBJECT, TRUSTEE_IS_SID, TRUSTEE_IS_USER, TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    EqualSid, GetTokenInformation, IsWellKnownSid, TokenUser, WinBuiltinAdministratorsSid, WinLocalSystemSid, ACL,
    DACL_SECURITY_INFORMATION, NO_INHERITANCE, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, SUB_CONTAINERS_AND_OBJECTS_INHERIT, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// Closes a token handle on drop.
struct Token(HANDLE);

impl Drop for Token {
    fn drop(&mut self) {
        // SAFETY: the handle came from OpenProcessToken and is closed once.
        unsafe { CloseHandle(self.0) };
    }
}

/// Returns the bytes of this process's `TOKEN_USER` (the SID lives inside the same buffer).
///
/// The buffer is a `Vec<u64>` so it is 8-byte aligned, as `TOKEN_USER` needs.
fn token_user() -> io::Result<Vec<u64>> {
    let mut h: HANDLE = null_mut();
    // SAFETY: GetCurrentProcess returns a pseudo-handle; the out pointer is valid.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut h) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let tok = Token(h);
    let mut need: u32 = 0;
    // First call only asks for the size (it fails with ERROR_INSUFFICIENT_BUFFER by design).
    // SAFETY: null buffer with length 0 is the documented size query.
    unsafe { GetTokenInformation(tok.0, TokenUser, null_mut(), 0, &mut need) };
    // SECURITY: bound the size the OS asks for; a TOKEN_USER is well under 1 KiB (CWE-789).
    if need == 0 || need > 4096 {
        return Err(io::Error::other("token size"));
    }
    let mut buf = vec![0u64; (need as usize).div_ceil(8)];
    // SAFETY: the buffer holds at least `need` bytes and is aligned for TOKEN_USER.
    let ok = unsafe { GetTokenInformation(tok.0, TokenUser, buf.as_mut_ptr() as *mut c_void, need, &mut need) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(buf)
}

/// Replaces the DACL of `path` with one ACE: full control for the current user, nothing inherited.
///
/// Errors: any Win32 failure as `io::Error` (callers map it to their own `io` code).
///
/// Security: closes CWE-732 for private keys and signed bundles on Windows (see module docs).
pub fn restrict_to_owner(path: &Path) -> io::Result<()> {
    restrict(path, NO_INHERITANCE)
}

/// Same as [`restrict_to_owner`] for a folder this process just created; the one ACE is inherited by files and
/// subfolders, so another local account can neither add, swap nor rename anything inside it (PC run 2026-12-09:
/// a key folder under a shared drive inherited `Authenticated Users: Modify`).
pub fn restrict_dir_to_owner(dir: &Path) -> io::Result<()> {
    restrict(dir, SUB_CONTAINERS_AND_OBJECTS_INHERIT)
}

/// True when the owner of `path` is the current user, BUILTIN\Administrators (files made by an elevated
/// process) or LocalSystem. A key planted by another standard account is owned by that account, so it fails.
///
/// Security: stops the loader from re-locking and then signing with a key someone else wrote (CWE-345, CWE-732).
pub fn owned_by_current_user(path: &Path) -> io::Result<bool> {
    let buf = token_user()?;
    // SAFETY: as in `restrict`.
    let me = unsafe { (*(buf.as_ptr() as *const TOKEN_USER)).User.Sid };
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let mut owner: PSID = null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: NUL-terminated path, valid out pointers; `owner` points into `sd`, freed with LocalFree.
    let rc = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut sd,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    // SAFETY: both SIDs are valid while `buf` and `sd` live.
    let ok = unsafe {
        !owner.is_null()
            && (EqualSid(owner, me) != 0
                || IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0
                || IsWellKnownSid(owner, WinLocalSystemSid) != 0)
    };
    // SAFETY: allocated by GetNamedSecurityInfoW with LocalAlloc; freed once.
    unsafe { LocalFree(sd) };
    Ok(ok)
}

fn restrict(path: &Path, inheritance: u32) -> io::Result<()> {
    let buf = token_user()?;
    // SAFETY: `buf` was filled by GetTokenInformation(TokenUser) and is aligned; the SID pointer it holds
    // points inside `buf`, which outlives every use below.
    let sid = unsafe { (*(buf.as_ptr() as *const TOKEN_USER)).User.Sid };
    let ea = EXPLICIT_ACCESS_W {
        grfAccessPermissions: GENERIC_ALL,
        // SECURITY: SET_ACCESS + a NULL old ACL = the new DACL holds this one entry only.
        grfAccessMode: SET_ACCESS,
        grfInheritance: inheritance,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_USER,
            ptstrName: sid as *mut u16,
        },
    };
    let mut acl: *mut ACL = null_mut();
    // SAFETY: one valid entry, no old ACL; `acl` is freed with LocalFree below.
    let rc = unsafe { SetEntriesInAclW(1, &ea, null(), &mut acl) };
    if rc != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    // SECURITY: PROTECTED_DACL stops the parent folder's inheritable ACEs from being merged back in.
    // SAFETY: NUL-terminated path and a valid ACL; owner/group/SACL are left unchanged (null).
    let rc = unsafe {
        SetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            acl,
            null(),
        )
    };
    // SAFETY: `acl` was allocated by SetEntriesInAclW with LocalAlloc and is freed once.
    unsafe { LocalFree(acl as *mut c_void) };
    if rc != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    Ok(())
}

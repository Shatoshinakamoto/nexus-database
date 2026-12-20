//! Owner-only file permissions on Windows (CWE-732, NIST SP 800-53 AC-3 / AC-6, SC-12).
//!
//! COPY of nexus-engine `crates/nexus-embodb/src/winacl.rs` (also copied in nexus-catdb and nexus-sitelearn); keep
//! the copies in step. Used here by sign.rs for the partition signing key (NXDB-10b) and by every owner-only store
//! and body file. DIFFERS from the engine copies since 2026-12-20 (NXDB-PC-22): when this process runs inside an
//! AppContainer (the desktop's Windows store-writer jail, NXDB-52b), the owner-only DACL also names that
//! AppContainer's SID, else the jailed writer locks itself out of the file it just made (a rename or reopen
//! needs both the user check and the AppContainer check to pass).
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
//! - NXDB-PC-22: the only extra ACE is this token's own AppContainer SID (`TokenAppContainerSid`), present only
//!   when the process already runs in that container. It adds no account: an AppContainer process also needs the
//!   user ACE, and a normal process (no AppContainer) gets the one-ACE DACL exactly as before (NIST AC-6).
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
    SE_FILE_OBJECT, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_IS_USER, TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    EqualSid, GetTokenInformation, IsWellKnownSid, TokenAppContainerSid, TokenUser, WinBuiltinAdministratorsSid,
    WinLocalSystemSid, ACL, DACL_SECURITY_INFORMATION, NO_INHERITANCE, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SUB_CONTAINERS_AND_OBJECTS_INHERIT,
    TOKEN_APPCONTAINER_INFORMATION, TOKEN_QUERY, TOKEN_USER,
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

/// Returns the bytes of this process's token information of class `class` (`TokenUser` or `TokenAppContainerSid`;
/// the SID lives inside the same buffer).
///
/// The buffer is a `Vec<u64>` so it is 8-byte aligned, as `TOKEN_USER` and `TOKEN_APPCONTAINER_INFORMATION` need.
fn token_info(class: i32) -> io::Result<Vec<u64>> {
    let mut h: HANDLE = null_mut();
    // SAFETY: GetCurrentProcess returns a pseudo-handle; the out pointer is valid.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut h) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let tok = Token(h);
    let mut need: u32 = 0;
    // First call only asks for the size (it fails with ERROR_INSUFFICIENT_BUFFER by design).
    // SAFETY: null buffer with length 0 is the documented size query.
    unsafe { GetTokenInformation(tok.0, class, null_mut(), 0, &mut need) };
    // SECURITY: bound the size the OS asks for; both structures plus their SID are well under 1 KiB (CWE-789).
    if need == 0 || need > 4096 {
        return Err(io::Error::other("token size"));
    }
    let mut buf = vec![0u64; (need as usize).div_ceil(8)];
    // SAFETY: the buffer holds at least `need` bytes and is aligned for the structure.
    let ok = unsafe { GetTokenInformation(tok.0, class, buf.as_mut_ptr() as *mut c_void, need, &mut need) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(buf)
}

/// Returns the bytes of this process's `TOKEN_USER`.
fn token_user() -> io::Result<Vec<u64>> {
    token_info(TokenUser)
}

/// Returns the bytes of this process's `TOKEN_APPCONTAINER_INFORMATION` when it runs inside an AppContainer, else
/// `None` (a normal token answers with a NULL SID). An error asking is treated as "no AppContainer": the DACL then
/// holds the user ACE only, which is the stricter result (fail closed, CWE-732).
fn token_app_container() -> Option<Vec<u64>> {
    let buf = token_info(TokenAppContainerSid).ok()?;
    // SAFETY: `buf` was filled by GetTokenInformation(TokenAppContainerSid) and is aligned for the structure.
    let sid = unsafe { (*(buf.as_ptr() as *const TOKEN_APPCONTAINER_INFORMATION)).TokenAppContainer };
    if sid.is_null() {
        None
    } else {
        Some(buf)
    }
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
    let entry = |trustee: PSID, kind| EXPLICIT_ACCESS_W {
        grfAccessPermissions: GENERIC_ALL,
        // SECURITY: SET_ACCESS + a NULL old ACL = the new DACL holds only the entries passed below.
        grfAccessMode: SET_ACCESS,
        grfInheritance: inheritance,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: kind,
            ptstrName: trustee as *mut u16,
        },
    };
    let mut entries = vec![entry(sid, TRUSTEE_IS_USER)];
    // SECURITY (NXDB-PC-22): inside an AppContainer, also keep this process's own container SID, so the jailed
    // writer can still rename / reopen the file it just restricted. Never any other SID (NIST AC-6, CWE-732).
    let container = token_app_container();
    if let Some(c) = &container {
        // SAFETY: as in `token_app_container`; the SID points inside `c`, which outlives every use below.
        let csid = unsafe { (*(c.as_ptr() as *const TOKEN_APPCONTAINER_INFORMATION)).TokenAppContainer };
        entries.push(entry(csid, TRUSTEE_IS_UNKNOWN));
    }
    let mut acl: *mut ACL = null_mut();
    // SAFETY: `entries` holds 1 or 2 valid entries, no old ACL; `acl` is freed with LocalFree below.
    let rc = unsafe { SetEntriesInAclW(entries.len() as u32, entries.as_ptr(), null(), &mut acl) };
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

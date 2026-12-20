// =============================================================================
// File: crates/nxdb/src/keyseal.rs
// Purpose: Audit 2026-12-19 item 12 (hardware/OS-sealed vault metadata): seal small secrets (the body vault's
//          256-bit key) to the current OS user, so a copied key file is useless on another account or machine.
//          Windows: DPAPI (`CryptProtectData`, user scope, no UI), whose master key is protected by the user's
//          logon secret and, on machines that have one, by the TPM through Credential Guard / Windows Hello.
//          Linux: no code here; the TPM path is systemd credentials (`systemd-creds encrypt --with-key=tpm2`,
//          `LoadCredentialEncrypted=`), which systemd decrypts into the service's private `$CREDENTIALS_DIRECTORY`;
//          `body_vault::load_or_create_key` reads the key from there first (see docs/features/body-vault.md).
// Inputs:  plaintext secret bytes (caller, trusted) to seal; sealed bytes read from disk (UNTRUSTED: a tampered
//          blob must fail, never decode to something else).
// Outputs: sealed bytes / the original secret, or `None`.
// Security controls:
//   - NIST SC-12 / SC-28, CWE-312, CWE-522: the key is never written in clear on Windows; DPAPI ties it to the
//     user's credentials, and its MAC makes a changed blob fail (CWE-345).
//   - Fixed `entropy` ("nxdb-keyseal-v1:" + purpose) binds a blob to its purpose, so another DPAPI blob of the same
//     user (another program's secret) is refused here, and a vault blob is refused by other purposes.
//   - `CRYPTPROTECT_UI_FORBIDDEN`: never shows a prompt (a service has no desktop).
//   - The OS-allocated plaintext buffer is zeroed before `LocalFree`; the copy returned is the caller's to wipe
//     (CWE-226). Every OS buffer is freed exactly once.
// Dependencies: windows-sys =0.61.2 (`Win32_Security_Cryptography`, already pinned; raw Microsoft bindings).
// =============================================================================

/// Most bytes `unseal` accepts (a DPAPI blob of a 32-byte key is about 230 bytes).
pub const MAX_SEALED_BYTES: usize = 4096;

/// True when this platform seals with an OS facility (Windows DPAPI).
pub const fn available() -> bool {
    cfg!(windows)
}

#[cfg(windows)]
fn entropy(purpose: &str) -> Vec<u8> {
    let mut e = b"nxdb-keyseal-v1:".to_vec();
    e.extend_from_slice(purpose.as_bytes());
    e
}

/// Seals `plain` to the current user for `purpose`. `None` when the platform has no sealing or the OS refused.
#[cfg(windows)]
pub fn seal(plain: &[u8], purpose: &str) -> Option<Vec<u8>> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB};
    let ent = entropy(purpose);
    let inb = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(plain.len()).ok()?,
        pbData: plain.as_ptr() as *mut u8,
    };
    let eb = CRYPT_INTEGER_BLOB {
        cbData: ent.len() as u32,
        pbData: ent.as_ptr() as *mut u8,
    };
    let mut out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    // SAFETY: every pointer is valid for the call; DPAPI only reads `inb` / `eb` and allocates `out` with LocalAlloc.
    let ok = unsafe { CryptProtectData(&inb, null(), &eb, null(), null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out) };
    if ok == 0 || out.pbData.is_null() {
        return None;
    }
    // SAFETY: on success `out` describes `cbData` bytes owned by this process until LocalFree.
    let v = unsafe { std::slice::from_raw_parts(out.pbData, out.cbData as usize) }.to_vec();
    // SAFETY: freed exactly once.
    unsafe { LocalFree(out.pbData as _) };
    Some(v)
}

/// Seals `plain` to the current user for `purpose`. `None` when the platform has no sealing or the OS refused.
#[cfg(not(windows))]
pub fn seal(_plain: &[u8], _purpose: &str) -> Option<Vec<u8>> {
    None
}

/// Opens a blob made by `seal` with the same `purpose`, by the same user. `None` for a changed blob, another
/// user's or machine's blob, another purpose, an oversized blob, or a platform without sealing.
#[cfg(windows)]
pub fn unseal(sealed: &[u8], purpose: &str) -> Option<Vec<u8>> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    // SECURITY: bounded input before any OS call (CWE-400).
    if sealed.is_empty() || sealed.len() > MAX_SEALED_BYTES {
        return None;
    }
    let ent = entropy(purpose);
    let inb = CRYPT_INTEGER_BLOB {
        cbData: sealed.len() as u32,
        pbData: sealed.as_ptr() as *mut u8,
    };
    let eb = CRYPT_INTEGER_BLOB {
        cbData: ent.len() as u32,
        pbData: ent.as_ptr() as *mut u8,
    };
    let mut out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    // SAFETY: as in `seal`; the description out-pointer is null (not requested).
    let ok = unsafe {
        CryptUnprotectData(
            &inb,
            null_mut(),
            &eb,
            null(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        )
    };
    if ok == 0 || out.pbData.is_null() {
        return None;
    }
    let n = out.cbData as usize;
    // SAFETY: `out` holds `n` bytes owned by this process until LocalFree.
    let v = unsafe { std::slice::from_raw_parts(out.pbData, n) }.to_vec();
    // SECURITY: wipe the OS copy of the plaintext before freeing it (CWE-226).
    for i in 0..n {
        // SAFETY: i < n, inside the allocation; volatile so the wipe is not optimised away.
        unsafe { std::ptr::write_volatile(out.pbData.add(i), 0) };
    }
    // SAFETY: freed exactly once.
    unsafe { LocalFree(out.pbData as _) };
    Some(v)
}

/// Opens a blob made by `seal` with the same `purpose`, by the same user. `None` for a changed blob, another
/// user's or machine's blob, another purpose, an oversized blob, or a platform without sealing.
#[cfg(not(windows))]
pub fn unseal(_sealed: &[u8], _purpose: &str) -> Option<Vec<u8>> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_round_trips_where_available_and_refuses_tampering() {
        let key = [7u8; 32];
        match seal(&key, "vault") {
            None => assert!(!available(), "sealing must work on a platform that claims it"),
            Some(blob) => {
                assert!(available());
                assert!(!blob.windows(32).any(|w| w == key), "clear key inside the sealed blob");
                assert_eq!(unseal(&blob, "vault").as_deref(), Some(&key[..]));
                // Another purpose, a changed byte, or an oversized blob never opens.
                assert!(unseal(&blob, "other").is_none());
                let mut bad = blob.clone();
                let last = bad.len() - 1;
                bad[last] ^= 1;
                assert!(unseal(&bad, "vault").is_none());
                assert!(unseal(&vec![0u8; MAX_SEALED_BYTES + 1], "vault").is_none());
            }
        }
        assert!(unseal(&[], "vault").is_none());
    }
}

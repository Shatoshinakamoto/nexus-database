// =============================================================================
// File: crates/nxdb/src/audit_chain.rs
// Purpose: Hash-chained append-only JSONL audit log for `nxdb serve` (audit 2026-12-19, serve.rs finding: "audit.jsonl
//          is not hash-chained and write errors are silently ignored"). Every line is one JSON object that carries
//          `prev`, the SHA-256 (hex) of the previous line's exact bytes, so deleting, editing or reordering a line in
//          the middle of the log breaks the chain at that point. `verify` walks a log and reports the first break.
// Inputs:  audit entries (server-built, serialisable); a log path (operator); for `verify`, a log file (UNTRUSTED).
// Outputs: appended lines; the chain head (hex) after each append; a verify report.
// Trust boundary: the log file on disk may have been edited by anyone with write access to the folder; `verify`
//          reads it with a size cap and treats every byte as untrusted.
// Security controls:
//   - NIST AU-9 / AU-10 / CWE-117: chained lines make edits detectable; serde_json escapes control characters, so a
//     hostile path cannot start a new log line.
//   - NIST AU-5: `append` returns the write error; the server answers 503 instead of a result it could not record.
//   - CWE-400: the tail read at open is bounded (`TAIL_SCAN`); `verify` caps the file (`MAX_VERIFY_BYTES`) and the
//     line length (`MAX_LINE`).
//   - Accepted limit (documented in docs/features/network-server.md): a chain alone cannot show that lines were cut
//     off the END or that the whole file was rewritten; record the head printed by `nxdb serve-audit verify` off-host
//     (or in a signed note) to anchor it.
// Dependencies: sha2 / serde_json / hex helpers already in the crate. No new crates.
// =============================================================================

use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Chain value before the first line.
pub const GENESIS: [u8; 32] = [0u8; 32];
/// Bytes read from the end of an existing log at open to find its last line.
const TAIL_SCAN: u64 = 64 * 1024;
/// Longest accepted line (a server entry is a few hundred bytes).
pub const MAX_LINE: usize = 16 * 1024;
/// Largest log `verify` reads.
pub const MAX_VERIFY_BYTES: u64 = 1 << 30;

fn hex32(b: &[u8; 32]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn line_hash(line: &[u8]) -> [u8; 32] {
    Sha256::digest(line).into()
}

/// One chained JSONL log file. Appends from many threads are serialised by the head lock, so `prev` always names the
/// line written just before.
pub struct AuditChain {
    path: PathBuf,
    head: Mutex<[u8; 32]>,
}

impl AuditChain {
    /// Opens (or prepares to create) the log at `path` and loads its chain head from the last line.
    ///
    /// An existing log written before chaining is continued: its last line is hashed as it is, so the first chained
    /// line links to it (`verify` reports the older lines as `legacy`).
    ///
    /// # Errors
    /// I/O errors other than "not found"; a last line longer than `TAIL_SCAN`.
    pub fn open(path: &Path) -> std::io::Result<AuditChain> {
        let head = match File::open(path) {
            Ok(mut f) => last_line_hash(&mut f)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => GENESIS,
            Err(e) => return Err(e),
        };
        Ok(AuditChain {
            path: path.to_path_buf(),
            head: Mutex::new(head),
        })
    }

    /// Appends `entry` (any JSON object) with its `prev` link and returns the new head (hex).
    ///
    /// # Errors
    /// The entry is not a JSON object, or the write failed (the head is then unchanged, so the next line still
    /// links to the last line that reached the file).
    pub fn append<T: serde::Serialize>(&self, entry: &T) -> std::io::Result<String> {
        let mut v = serde_json::to_value(entry).map_err(std::io::Error::other)?;
        // SECURITY: a poisoned lock still holds a valid head (it is only replaced after a full write), so recover it
        // instead of panicking the connection thread.
        let mut head = self.head.lock().unwrap_or_else(|p| p.into_inner());
        let obj = v
            .as_object_mut()
            .ok_or_else(|| std::io::Error::other("audit entry is not an object"))?;
        obj.insert("prev".into(), serde_json::Value::String(hex32(&head)));
        // SECURITY: serde_json escapes control characters, so the entry is exactly one line (CWE-117).
        let line = serde_json::to_string(&v).map_err(std::io::Error::other)?;
        let mut f = OpenOptions::new().create(true).append(true).open(&self.path)?;
        let mut buf = Vec::with_capacity(line.len() + 1);
        buf.extend_from_slice(line.as_bytes());
        buf.push(b'\n');
        // One write call for the whole line keeps it whole under O_APPEND.
        f.write_all(&buf)?;
        *head = line_hash(line.as_bytes());
        Ok(hex32(&head))
    }

    /// The current chain head (hex).
    pub fn head_hex(&self) -> String {
        hex32(&self.head.lock().unwrap_or_else(|p| p.into_inner()))
    }
}

/// Hash of the last non-empty line of `f` (GENESIS for an empty file).
fn last_line_hash(f: &mut File) -> std::io::Result<[u8; 32]> {
    let len = f.metadata()?.len();
    let start = len.saturating_sub(TAIL_SCAN);
    f.seek(SeekFrom::Start(start))?;
    let mut tail = Vec::new();
    // SECURITY: bounded read even if the file grows meanwhile (CWE-367 / CWE-400).
    f.take(TAIL_SCAN).read_to_end(&mut tail)?;
    while tail.last() == Some(&b'\n') {
        tail.pop();
    }
    if tail.is_empty() {
        return Ok(GENESIS);
    }
    match tail.iter().rposition(|&b| b == b'\n') {
        Some(i) => Ok(line_hash(&tail[i + 1..])),
        None if start == 0 => Ok(line_hash(&tail)),
        None => Err(std::io::Error::other("last audit line is longer than the tail scan")),
    }
}

/// Result of walking a log.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct VerifyReport {
    /// Lines read.
    pub lines: u64,
    /// Lines before the first chained line (written before chaining existed).
    pub legacy: u64,
    /// Head after the last line (hex); record it elsewhere to detect a cut-off end later.
    pub head: String,
    /// 1-based line number of the first break, if any.
    pub broken_at: Option<u64>,
    /// Why the chain broke there.
    pub reason: Option<String>,
}

/// Walks the log at `path`: every chained line's `prev` must equal the hash of the line before it, and once a
/// chained line appears every later line must be chained.
///
/// # Errors
/// I/O errors, a file over `MAX_VERIFY_BYTES`. A broken chain is NOT an error: it is reported in `broken_at`.
pub fn verify(path: &Path) -> std::io::Result<VerifyReport> {
    let f = File::open(path)?;
    if f.metadata()?.len() > MAX_VERIFY_BYTES {
        return Err(std::io::Error::other("audit log is larger than the verify cap"));
    }
    // SECURITY: never read past the cap even if the file grows during the walk (CWE-367).
    let mut rd = BufReader::new(f.take(MAX_VERIFY_BYTES));
    let mut prev = GENESIS;
    let (mut lines, mut legacy, mut chained) = (0u64, 0u64, false);
    let mut buf = Vec::new();
    let broken = |lines: u64, why: &str, prev: &[u8; 32], legacy: u64| VerifyReport {
        lines,
        legacy,
        head: hex32(prev),
        broken_at: Some(lines),
        reason: Some(why.to_string()),
    };
    loop {
        buf.clear();
        // SECURITY: per-line cap (CWE-400).
        let n = (&mut rd).take(MAX_LINE as u64 + 1).read_until(b'\n', &mut buf)?;
        if n == 0 {
            break;
        }
        if buf.last() == Some(&b'\n') {
            buf.pop();
        } else if buf.len() > MAX_LINE {
            return Ok(broken(lines + 1, "line too long", &prev, legacy));
        }
        if buf.is_empty() {
            continue;
        }
        lines += 1;
        let v: Option<serde_json::Value> = serde_json::from_slice(&buf).ok();
        let link = v.as_ref().and_then(|v| v.get("prev")).and_then(|p| p.as_str());
        match link {
            Some(p) => {
                chained = true;
                if p != hex32(&prev) {
                    return Ok(broken(lines, "prev does not match the line before", &prev, legacy));
                }
            }
            None if chained => return Ok(broken(lines, "unchained line after chained lines", &prev, legacy)),
            None => legacy += 1,
        }
        prev = line_hash(&buf);
    }
    Ok(VerifyReport {
        lines,
        legacy,
        head: hex32(&prev),
        broken_at: None,
        reason: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nxdb-auditchain-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d.join("audit.jsonl")
    }

    #[test]
    fn chain_verifies_and_any_edit_breaks_it() {
        let p = tmp("edit");
        let c = AuditChain::open(&p).unwrap();
        for i in 0..5 {
            c.append(&json!({"i": i, "path": format!("/x\n{i}")})).unwrap();
        }
        let r = verify(&p).unwrap();
        assert_eq!((r.lines, r.legacy, r.broken_at), (5, 0, None));
        assert_eq!(r.head, c.head_hex());
        // Reopen continues the chain.
        let c2 = AuditChain::open(&p).unwrap();
        assert_eq!(c2.head_hex(), c.head_hex());
        c2.append(&json!({"i": 5})).unwrap();
        assert_eq!(verify(&p).unwrap().broken_at, None);
        let text = std::fs::read_to_string(&p).unwrap();
        // Edit line 3, delete line 2, swap lines: each is caught at the right line.
        let ls: Vec<&str> = text.lines().collect();
        let edited = text.replacen("\"i\":2", "\"i\":9", 1);
        std::fs::write(&p, &edited).unwrap();
        assert_eq!(verify(&p).unwrap().broken_at, Some(4));
        let mut del = ls.clone();
        del.remove(1);
        std::fs::write(&p, del.join("\n") + "\n").unwrap();
        assert_eq!(verify(&p).unwrap().broken_at, Some(2));
        let mut sw = ls.clone();
        sw.swap(3, 4);
        std::fs::write(&p, sw.join("\n") + "\n").unwrap();
        assert_eq!(verify(&p).unwrap().broken_at, Some(4));
    }

    #[test]
    fn legacy_prefix_is_continued_and_counted() {
        let p = tmp("legacy");
        std::fs::write(&p, "{\"old\":1}\n{\"old\":2}\n").unwrap();
        let c = AuditChain::open(&p).unwrap();
        c.append(&json!({"new": 1})).unwrap();
        let r = verify(&p).unwrap();
        assert_eq!((r.lines, r.legacy, r.broken_at), (3, 2, None));
        // An unchained line after chaining started is a break.
        let mut f = OpenOptions::new().append(true).open(&p).unwrap();
        writeln!(f, "{{\"sneaky\":1}}").unwrap();
        assert_eq!(verify(&p).unwrap().broken_at, Some(4));
        // A non-object entry is refused.
        assert!(c.append(&json!([1, 2])).is_err());
    }

    #[test]
    fn write_failure_is_reported_not_swallowed() {
        let p = tmp("fail");
        // The log path is a directory: every append must fail and leave the head alone.
        std::fs::create_dir_all(&p).unwrap();
        let c = AuditChain {
            path: p.clone(),
            head: Mutex::new(GENESIS),
        };
        assert!(c.append(&json!({"a": 1})).is_err());
        assert_eq!(c.head_hex(), hex32(&GENESIS));
    }
}

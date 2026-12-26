// =============================================================================
// File: crates/nxdb/src/body_fork.rs (private child module of nxdb::body, so it uses that module's own reader)
// Purpose: NXDB-87 (plan section 2.17): `nxdb body fork`: writes an embodied body as it was at a moment into a new
//          folder, for a rewound or forked agent chat and for what-if runs. The copy holds the same journal records up
//          to that moment, byte for byte, so both bodies have the same hash chain up to there and go on separately.
//          The source is only read.
// Inputs:  the source body folder (UNTRUSTED content: every chunk, record and kept file is checked while it is read),
//          the new folder's path and the moment, both from the person at the command line (no MCP tool makes a copy).
// Outputs: a new body folder, opened for writing, and what was copied ([`ForkReport`]).
// What is copied, in this order: the base state of a trimmed body, the journal from its start to the moment, the undo
//          bytes of the code edits and the kept files (`saga-files/`) that the records up to the moment name, and last
//          the checkpoint. A folder without a checkpoint does not open, so a copy that a crash stopped is never taken
//          for a whole body.
// Security controls:
//   - Integrity (NIST SI-7, CWE-345): the source's chain is checked from its base to the moment; the written journal
//     is read again and must end at the same record; kept files are copied only when they match the size and SHA-256
//     their record names.
//   - One view of the source (CWE-367): checkpoint, base and journal are opened together, once; a writer may append to
//     or trim the source meanwhile without changing what is copied.
//   - Never writes over anything (CWE-59, CWE-22): the new folder is new or empty, not a link, and lies outside the
//     source; files are made with `create_new`, owner-only (0600 / owner ACL, CWE-732).
//   - Failure leaves nothing behind (CWE-459): what was written is removed by its fixed names, never recursively, and
//     the folder goes too when the copy made it.
//   - Bounded memory (CWE-400): the journal is copied 256 KiB at a time, kept files one at a time (16 MiB each at
//     most).
//   - An approval that the person gave and that was not used yet stays with the source; the copy asks again (OWASP
//     LLM06, CWE-862).
//   - Errors carry no paths (CWE-209).
// Dependencies: std only, next to the parent module and body_saga.rs (kept files).
// =============================================================================

use super::*;
use crate::{body_rehearsal, body_saga, body_saga_fs};

/// What [`Body::fork_at`] copied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ForkReport {
    /// The record both bodies share last: its number and hash.
    pub seq: u64,
    pub head: String,
    /// Records in the copy's journal (a trimmed source has fewer than `seq`).
    pub records: u64,
    /// Undo bytes of code edits and kept files that the copied records name and that were copied.
    pub files_copied: u64,
    /// Those the source no longer has (dropped under a budget or cleaned up since) or holds damaged. What needs one of
    /// them answers `undo_expired` or `saga_file_missing` in the copy.
    pub files_missing: u64,
    /// Approvals of the person that were given and not yet used at that moment: the copy asks for them again. They are
    /// written after the shared record, one record each.
    pub approvals_withdrawn: u64,
}

impl Body {
    /// NXDB-87: writes the body `src` as it was at `at` (Unix ms) into the folder `new_dir` (absent or empty) and opens
    /// the copy for writing. Later writes go to one of the two only.
    ///
    /// # Errors
    /// `history_trimmed` when `at` lies before the oldest kept state; `fork_inside_source`; a folder that is a link, a
    /// file or not empty; damage in the source as in [`Body::open`]; write failures. After an error `new_dir` is as it
    /// was.
    ///
    /// # Security
    /// See the file header. The copy holds what the source holds (task texts, file bytes for undo), so it is
    /// owner-only like the source (CWE-732). Undoing a file step or a code edit in one of the two bodies changes the
    /// real file; the other body then finds another file than it wrote and refuses (the undo's own check, CWE-367).
    pub fn fork_at(src: &Path, new_dir: &Path, at: u64) -> Result<(Body, ForkReport), String> {
        outside(src, new_dir)?;
        // Everything that can be refused is read before the first byte is written.
        let h = open_history(src)?;
        let base = if h.ckpt.base_seq > 0 {
            Some(h.start.segments(true)?)
        } else {
            None
        };
        let journal = h.journal.try_clone().map_err(|_| "cannot read the body journal")?;
        let then = history_from(src, h, at)?;
        let made = make_dir(new_dir)?;
        let r = write_copy(&then, base, &journal, new_dir).and_then(|mut rep| {
            let mut b = Body::open_rw(new_dir)?;
            // SECURITY: one approval stands for one action, and the source still holds it. Without this both bodies
            // could do the same step that cannot be undone on one yes (OWASP LLM06, CWE-862).
            let n = body_saga_fs::withdraw_approvals(&mut b)? + body_rehearsal::withdraw_approvals(&mut b)?;
            rep.approvals_withdrawn = n as u64;
            Ok((b, rep))
        });
        if r.is_err() {
            discard(new_dir, made);
        }
        r
    }
}

/// Refuses a new folder inside the body it would copy: the source must stay as it is.
///
/// # Errors
/// `fork_inside_source`; a parent folder that does not exist.
///
/// # Security
/// Both sides are resolved first, so a link or `..` in the path cannot hide the place (CWE-22, CWE-59).
fn outside(src: &Path, new_dir: &Path) -> Result<(), String> {
    let home = std::fs::canonicalize(src).map_err(|_| "the body folder is missing")?;
    let parent = match new_dir.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let place = std::fs::canonicalize(parent).map_err(|_| "cannot create the body folder")?;
    if place.starts_with(&home) {
        return Err("fork_inside_source".into());
    }
    Ok(())
}

/// Writes the state `then` (a body at a moment, [`history_from`]) with its history into the empty folder `dir`; `base`
/// holds the segments of the source's base state when it was trimmed, `journal` is the source's open journal.
fn write_copy(
    then: &Body,
    base: Option<Vec<(&'static str, Vec<u8>)>>,
    journal: &File,
    dir: &Path,
) -> Result<ForkReport, String> {
    // Keeps a writer out while the folder holds half a body (CWE-362).
    let _l = lock(dir)?;
    let c = &then.ckpt;
    let start = Ckpt {
        seq: c.base_seq,
        head: c.base_head.clone(),
        t: c.base_t,
        journal_len: 0,
        base_seq: c.base_seq,
        base_head: c.base_head.clone(),
        base_t: c.base_t,
        root: String::new(),
    };
    if let Some(segs) = base {
        write_checkpoint(&dir.join(base_name(c.base_seq)), &start, &segs)?;
    }
    let mut out = new_journal(dir, c.base_seq)?;
    copy_first(journal, &mut out, then.journal_len)?;
    // SECURITY: what was written is read back and must be the same chain up to the same record (NIST SI-7).
    let got = scan(&out, 0, None, c.base_seq, &c.base_head, c.base_t, |_, _| Ok(true))?;
    if got.torn || got.end != then.journal_len || got.seq != then.seq || got.head != then.head {
        return Err("the copied journal does not check".into());
    }
    let undo = copy_undo(then, dir)?;
    let kept = body_saga::copy_files(then.stores()?, &then.dir, dir)?;
    sync_dir(dir)?;
    let end = Ckpt {
        seq: then.seq,
        head: then.head.clone(),
        t: then.last_t,
        journal_len: then.journal_len,
        ..start
    };
    // The checkpoint makes the folder a body, so it comes last.
    write_checkpoint(&dir.join(CHECKPOINT_FILE), &end, &then.fac.0.segments(false)?)?;
    sync_dir(dir)?;
    Ok(ForkReport {
        seq: end.seq,
        head: end.head,
        records: end.seq - end.base_seq,
        files_copied: undo.0 + kept.0,
        files_missing: undo.1 + kept.1,
        approvals_withdrawn: 0,
    })
}

/// Copies the first `len` bytes of `from` to the empty file `to` and syncs it.
fn copy_first(from: &File, to: &mut File, len: u64) -> Result<(), String> {
    let mut buf = vec![0u8; SCAN_READ];
    let mut at = 0u64;
    while at < len {
        let want = usize::try_from(len - at).map_or(SCAN_READ, |n| n.min(SCAN_READ));
        let got = read_up_to_at(from, &mut buf[..want], at).map_err(|_| "cannot read the body journal")?;
        if got == 0 {
            return Err("cannot read the body journal".into());
        }
        to.write_all(&buf[..got]).map_err(|_| "cannot write the body journal")?;
        at += got as u64;
    }
    to.sync_data().map_err(|_| "cannot write the body journal".to_string())
}

/// Copies the undo bytes of every code edit `then` knows and has not undone. Returns (copied, missing).
///
/// # Security
/// [`Body::code_before`] gives bytes only when their size and SHA-256 are the journal's (NIST SI-7).
fn copy_undo(then: &Body, dir: &Path) -> Result<(u64, u64), String> {
    let (mut copied, mut missing) = (0, 0);
    for (id, _) in then.fac.0.code()?.edits.iter().filter(|(_, r)| !r.undone) {
        match then.code_before(*id) {
            Ok(b) => {
                write_undo(&undo_dir(dir)?, *id, &b)?;
                copied += 1;
            }
            Err(_) => missing += 1,
        }
    }
    Ok((copied, missing))
}

/// Removes what a copy that failed left in `dir`, which was new or empty when it began, then `dir` itself when the
/// copy `made` it. Best effort: the caller reports the error that stopped the copy.
///
/// # Security
/// Only regular files with the exact names a copy writes are removed, never a whole tree, and `remove_dir` leaves a
/// folder that holds anything else (CWE-22, CWE-59).
fn discard(dir: &Path, made: bool) {
    let sweep = |d: &Path, ours: &dyn Fn(&str) -> bool| {
        for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
            if ours(&e.file_name().to_string_lossy()) && e.file_type().is_ok_and(|t| t.is_file()) {
                let _ = std::fs::remove_file(e.path());
            }
        }
    };
    for (sub, ours) in [
        (UNDO_DIR, &is_undo_name as &dyn Fn(&str) -> bool),
        (body_saga::FILES_DIR, &body_saga::is_file_name),
    ] {
        let d = dir.join(sub);
        if check_plain(&d, true).is_ok() {
            sweep(&d, ours);
            let _ = std::fs::remove_dir(&d);
        }
    }
    sweep(dir, &|n| {
        [LOCK_FILE, CHECKPOINT_FILE, TAIL_FILE].contains(&n) || is_numbered(n) || is_temp_name(n)
    });
    if made {
        let _ = std::fs::remove_dir(dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::body_saga::{CompensatingAction, Reversibility, SagaJournal};

    /// A temp folder of its own per test (`nxdb-fork-<name>-<pid>`), removed when dropped.
    struct Tmp(PathBuf);
    impl Tmp {
        fn new(name: &str) -> Tmp {
            let d = std::env::temp_dir().join(format!("nxdb-fork-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir(&d).unwrap();
            Tmp(d)
        }
        fn at(&self, n: &str) -> PathBuf {
            self.0.join(n)
        }
    }
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Every file below `d` (relative name) with its bytes.
    fn files(d: &Path) -> BTreeMap<String, Vec<u8>> {
        let mut out = BTreeMap::new();
        for e in std::fs::read_dir(d).unwrap().flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if e.file_type().unwrap().is_dir() {
                for (k, v) in files(&e.path()) {
                    out.insert(format!("{n}/{k}"), v);
                }
            } else {
                out.insert(n, std::fs::read(e.path()).unwrap());
            }
        }
        out
    }

    /// xorshift64*: the same bodies on every run (test data only, never a secret).
    struct Rng(u64);
    impl Rng {
        fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 32) % n
        }
    }

    /// One change of the body: a task, an outcome, a code edit with undo bytes, or a saga step with a large payload.
    fn change(b: &mut Body, r: &mut Rng, n: u64) {
        match r.below(6) {
            0 | 1 => {
                b.task_add(None, &format!("task {n}"), None, 1).unwrap();
            }
            2 | 3 => {
                b.competence_record("nav:ed", !n.is_multiple_of(3)).unwrap();
            }
            4 => {
                let before = format!("before {n}").repeat(20);
                let id = b.code_keep_before(before.as_bytes()).unwrap();
                b.code_edit(
                    id,
                    CodeEditRec {
                        root: "0".repeat(16),
                        path: "src/a.rs".into(),
                        handle: "a.rs#f".into(),
                        before_sha: body_atlas::sha256_hex(before.as_bytes()),
                        after_sha: body_atlas::sha256_hex(b"after"),
                        before_len: before.len() as u64,
                        at_ms: 0,
                        undone: false,
                    },
                )
                .unwrap();
            }
            _ => {
                let back = CompensatingAction {
                    kind: "file.move".into(),
                    target: "a.txt".into(),
                    payload_json: format!("{n}:{}", "p".repeat(700)),
                };
                SagaJournal::new()
                    .record(
                        b,
                        "s",
                        "file.move",
                        "a.txt",
                        Reversibility::Undoable,
                        Some(&back),
                        false,
                    )
                    .unwrap();
            }
        }
    }

    /// The whole state of a body, faculty by faculty.
    fn state(b: &Body) -> Vec<(&'static str, Vec<u8>)> {
        b.fac.0.segments(false).unwrap()
    }

    /// NXDB-87: at random moments of random bodies (folded, trimmed, cut), the copy equals the time-travel view, its
    /// whole chain verifies, both bodies can go on, and the source's files do not change.
    #[test]
    fn a_copy_equals_the_body_at_that_moment() {
        let t = Tmp::new("random");
        let (mut trimmed, mut whole, mut kept) = (0, 0, 0);
        for seed in 1..=12u64 {
            let (mut r, src) = (Rng(seed), t.at(&format!("src{seed}")));
            let mut b = Body::create(&src).unwrap();
            b.set_auto_fold(0);
            let mut moments = Vec::new();
            for n in 0..40 {
                change(&mut b, &mut r, n);
                moments.push(b.last_t);
                // Every second body keeps its whole history.
                match (r.below(12), seed % 2) {
                    (0, _) => b.fold().unwrap(),
                    (1, 0) => b.trim().unwrap(),
                    (2, 0) => b.trim_keep(900).unwrap(),
                    _ => {}
                }
                if r.below(3) == 0 {
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
            b.fold().unwrap();
            drop(b);
            let before = files(&src);
            for k in 0..4 {
                let at = moments[r.below(moments.len() as u64) as usize];
                let dst = t.at(&format!("dst{seed}-{k}"));
                let then = match Body::history_at(&src, at) {
                    Ok(b) => b,
                    Err(e) => {
                        assert!(e.starts_with("history_trimmed"), "{e}");
                        assert_eq!(Body::fork_at(&src, &dst, at).unwrap_err(), e);
                        assert!(!dst.exists());
                        continue;
                    }
                };
                let (mut c, rep) = Body::fork_at(&src, &dst, at).unwrap();
                assert_eq!((rep.seq, rep.head.as_str()), (then.seq, then.head.as_str()));
                assert_eq!(state(&c), state(&then), "seed {seed}, moment {at}");
                assert_eq!(rep.files_missing, 0);
                kept += rep.files_copied;
                if then.ckpt.base_seq > 0 {
                    trimmed += 1;
                } else {
                    whole += 1;
                }
                for (id, e) in then.fac.0.code().unwrap().edits.iter().filter(|(_, e)| !e.undone) {
                    assert_eq!(c.code_before(*id).unwrap().len() as u64, e.before_len);
                }
                // The copy goes on by itself, from the shared record.
                let task = c.task_add(None, "only in the copy", None, 1).unwrap();
                assert_eq!(c.seq, rep.seq + 1);
                c.fold().unwrap();
                drop(c);
                let v = Body::verify(&dst).unwrap();
                assert!(v.checkpoint_matches && v.undo_files_expired == 0, "{v:?}");
                assert_eq!(v.records, rep.records + 1);
                assert!(Body::open(&dst).unwrap().ledger().unwrap().get(task).is_ok());
                assert_eq!(files(&src), before, "the source does not change");
            }
        }
        // The comparison must have met both kinds of source and kept files, or it proves less than it says.
        assert!(
            trimmed > 5 && whole > 5 && kept > 20,
            "{trimmed} trimmed, {whole} whole, {kept} kept files"
        );
    }

    /// A copy that fails leaves the new folder as it was: gone, or empty when it was there before.
    #[test]
    fn a_failed_copy_leaves_nothing_behind() {
        let t = Tmp::new("failed");
        let src = t.at("src");
        let mut b = Body::create(&src).unwrap();
        b.set_auto_fold(0);
        let mut r = Rng(7);
        for n in 0..30 {
            change(&mut b, &mut r, n);
        }
        let now = b.last_t;
        b.fold().unwrap();
        drop(b);
        // One changed byte in the journal's middle.
        let good = files(&src);
        let j = src.join(journal_name(0));
        let mut bad = good[&journal_name(0)].clone();
        let mid = bad.len() / 2;
        bad[mid] ^= 1;
        std::fs::write(&j, &bad).unwrap();
        let (gone, empty) = (t.at("gone"), t.at("empty"));
        std::fs::create_dir(&empty).unwrap();
        assert!(Body::fork_at(&src, &gone, now).is_err());
        assert!(Body::fork_at(&src, &empty, now).is_err());
        assert!(!gone.exists() && files(&empty).is_empty());
        std::fs::write(&j, &good[&journal_name(0)]).unwrap();
        // Half a copy with every kind of file, then the clean-up: only the copy's own names go.
        for made in [true, false] {
            let d = t.at("half");
            drop(Body::fork_at(&src, &d, now).unwrap());
            assert!(d.join(UNDO_DIR).is_dir() && d.join(body_saga::FILES_DIR).is_dir());
            discard(&d, made);
            assert_eq!(d.exists(), !made);
            if !made {
                assert!(files(&d).is_empty() && std::fs::read_dir(&d).unwrap().next().is_none());
                std::fs::write(d.join("mine.txt"), b"x").unwrap();
                discard(&d, true);
                assert_eq!(files(&d).len(), 1, "a file the copy did not write stays");
            }
        }
        assert_eq!(files(&src), good);
    }

    /// Where a copy may go, and what a moment before the kept history answers.
    #[test]
    fn the_new_folder_is_new_and_outside_the_source() {
        let t = Tmp::new("place");
        let src = t.at("src");
        let mut b = Body::create(&src).unwrap();
        b.task_add(None, "one", None, 1).unwrap();
        let now = b.last_t;
        std::thread::sleep(Duration::from_millis(2));
        b.task_add(None, "two", None, 1).unwrap();
        b.trim().unwrap();
        drop(b);
        let before = files(&src);
        let err = |d: &Path, at: u64| Body::fork_at(&src, d, at).unwrap_err();
        assert!(err(&t.at("x"), now).starts_with("history_trimmed"));
        assert!(!t.at("x").exists());
        assert_eq!(err(&src.join("in"), u64::MAX), "fork_inside_source");
        assert_eq!(
            err(&src.join("..").join("src").join("in"), u64::MAX),
            "fork_inside_source"
        );
        assert_eq!(err(&src, u64::MAX), "the body folder is not empty");
        assert!(err(&t.at("no/such"), u64::MAX).contains("cannot create"));
        std::fs::write(t.at("file"), b"x").unwrap();
        assert!(err(&t.at("file"), u64::MAX).contains("link or a file"));
        #[cfg(unix)]
        {
            std::fs::create_dir(t.at("real")).unwrap();
            std::os::unix::fs::symlink(t.at("real"), t.at("link")).unwrap();
            assert!(err(&t.at("link"), u64::MAX).contains("link or a file"));
            // A link to the source does not hide it.
            std::os::unix::fs::symlink(&src, t.at("alias")).unwrap();
            assert_eq!(err(&t.at("alias").join("in"), u64::MAX), "fork_inside_source");
        }
        assert_eq!(files(&src), before);
        // The end of time: the whole body.
        let (c, rep) = Body::fork_at(&src, &t.at("all"), u64::MAX).unwrap();
        assert_eq!((rep.seq, rep.records, c.ledger().unwrap().list().len()), (2, 0, 2));
    }

    /// An approval that was given and not used yet counts in the source only: the copy asks the person again.
    #[test]
    fn a_copy_asks_again_for_an_unused_approval() {
        use crate::body_saga_fs::{Class, FileSaga};
        let t = Tmp::new("approval");
        let (src, root) = (t.at("src"), t.at("root"));
        std::fs::create_dir(&root).unwrap();
        let mut b = Body::create(&src).unwrap();
        let f = FileSaga::open(&b, &root).unwrap();
        let s = f.begin(&mut b, "clean up").unwrap();
        let send = |b: &mut Body, step: Option<i64>| f.external(b, s, Class::Irreversible, "send the mail", None, step);
        assert_eq!(send(&mut b, None).unwrap_err(), "needs_approval");
        let step = f.pending(&b).unwrap()[0].id;
        f.approve(&mut b, step).unwrap();
        let now = b.last_t;
        drop(b);
        let dst = t.at("dst");
        let (mut c, rep) = Body::fork_at(&src, &dst, now).unwrap();
        assert_eq!((rep.approvals_withdrawn, c.seq), (1, rep.seq + 1));
        assert_eq!(f.pending(&c).unwrap().len(), 1);
        assert_eq!(send(&mut c, Some(step)).unwrap_err(), "approval_mismatch");
        drop(c);
        assert!(Body::verify(&dst).unwrap().checkpoint_matches);
        // The source keeps the approval and uses it once.
        send(&mut Body::open_rw(&src).unwrap(), Some(step)).unwrap();
    }

    /// Kept files: a missing or damaged one is counted and left out, never copied, and the copy says so when asked.
    #[test]
    fn a_damaged_kept_file_is_not_copied() {
        let t = Tmp::new("kept");
        let src = t.at("src");
        let mut b = Body::create(&src).unwrap();
        for word in ["first", "second"] {
            let bytes = word.repeat(200);
            let id = b.code_keep_before(bytes.as_bytes()).unwrap();
            b.code_edit(
                id,
                CodeEditRec {
                    root: "0".repeat(16),
                    path: "src/a.rs".into(),
                    handle: "a.rs#f".into(),
                    before_sha: body_atlas::sha256_hex(bytes.as_bytes()),
                    after_sha: body_atlas::sha256_hex(b"after"),
                    before_len: bytes.len() as u64,
                    at_ms: 0,
                    undone: false,
                },
            )
            .unwrap();
        }
        drop(b);
        let first = src.join(UNDO_DIR).join(undo_name(1));
        let mut bytes = std::fs::read(&first).unwrap();
        bytes[0] ^= 1;
        std::fs::write(&first, bytes).unwrap();
        let (c, rep) = Body::fork_at(&src, &t.at("dst"), u64::MAX).unwrap();
        assert_eq!((rep.files_copied, rep.files_missing), (1, 1));
        assert_eq!(c.code_before(1).unwrap_err(), "undo_expired");
        assert_eq!(c.code_before(2).unwrap(), "second".repeat(200).as_bytes());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: PathBuf| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(t.at("dst")), 0o700);
            assert_eq!(mode(t.at("dst").join(UNDO_DIR)), 0o700);
            assert_eq!(mode(t.at("dst").join(UNDO_DIR).join(undo_name(2))), 0o600);
        }
    }
}

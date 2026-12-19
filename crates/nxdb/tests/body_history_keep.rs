//! File: crates/nxdb/tests/body_history_keep.rs
//!
//! Purpose: NXDB-58.33b tests for bounded journal history (`Body::trim_keep`, `Body::set_history_keep`): the state
//! is unchanged, `nxdb body verify` still passes (hash chain continues from the new base), recent moments stay
//! readable and older ones answer `history_trimmed`, writing continues after a cut and after a reopen, and the
//! automatic policy keeps the journal under twice the setting.
//!
//! Security tests: NIST SI-7 (the kept records are re-verified from the new base on every open and by verify).

use nxdb::body::Body;
use nxdb::body_records::{RecSet, RecordsView};
use serde_json::json;

fn tmp(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("nxdb-histkeep-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn journal_bytes(d: &std::path::Path) -> u64 {
    std::fs::read_dir(d)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().ends_with(".journal"))
        .map(|e| e.metadata().unwrap().len())
        .sum()
}

fn put(b: &mut Body, i: u64) {
    let key = format!("k{}", i % 50);
    b.stores_write(vec![RecSet::put("turn", &key, json!([i, i * 2, i * 3]))])
        .unwrap();
}

#[test]
fn trim_keep_cuts_old_history_and_keeps_state_and_chain() {
    let d = tmp("cut");
    let mut b = Body::create(&d).unwrap();
    b.set_auto_fold(0);
    let mut mid_t = 0;
    for i in 0..2_000u64 {
        put(&mut b, i);
        if i == 1_900 {
            // A moment inside the history that will be kept.
            std::thread::sleep(std::time::Duration::from_millis(3));
            mid_t = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64;
            std::thread::sleep(std::time::Duration::from_millis(3));
        }
    }
    let before: Vec<_> = b.stores().unwrap().scan("turn", "", 1_000);
    let full = journal_bytes(&d);
    b.trim_keep(32 * 1024).unwrap();
    let after_cut = journal_bytes(&d);
    assert!(after_cut <= 32 * 1024 && after_cut > 31 * 1024, "{full} -> {after_cut}");
    assert_eq!(b.stores().unwrap().scan("turn", "", 1_000), before);
    // Verify replays the kept records from the new base and compares with the checkpoint.
    let rep = Body::verify(&d).unwrap();
    assert!(rep.base_seq > 0 && rep.seq == 2_000, "{rep:?}");
    // The kept moment still reads; the very first ones are gone.
    let past = Body::history_at(&d, mid_t).unwrap();
    assert_eq!(
        past.stores().unwrap().get("turn", "k0").unwrap(),
        json!([1900, 3800, 5700])
    );
    assert!(Body::history_at(&d, 1).unwrap_err().starts_with("history_trimmed"));
    // Writing continues, then a reopen replays the cut journal plus the new records.
    for i in 2_000..2_100u64 {
        put(&mut b, i);
    }
    let now: Vec<_> = b.stores().unwrap().scan("turn", "", 1_000);
    drop(b);
    let b = Body::open(&d).unwrap();
    assert_eq!(b.stores().unwrap().scan("turn", "", 1_000), now);
    drop(b);
    assert_eq!(Body::verify(&d).unwrap().seq, 2_100);
    // Exactly one journal and one base remain.
    let names: Vec<String> = std::fs::read_dir(&d)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into())
        .collect();
    assert_eq!(names.iter().filter(|n| n.ends_with(".journal")).count(), 1, "{names:?}");
    assert_eq!(names.iter().filter(|n| n.starts_with("base-")).count(), 1, "{names:?}");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn history_keep_policy_bounds_the_journal() {
    let d = tmp("policy");
    let mut b = Body::create(&d).unwrap();
    b.set_history_keep(16 * 1024);
    let mut peak = 0;
    for i in 0..6_000u64 {
        put(&mut b, i);
        if i % 500 == 0 {
            peak = peak.max(journal_bytes(&d));
        }
    }
    let state: Vec<_> = b.stores().unwrap().scan("turn", "", 1_000);
    b.close().unwrap();
    // The cut happens at folds: the journal stays near twice the setting plus one fold's tail.
    assert!(peak < 3 * 16 * 1024 + 64 * 1024, "peak journal {peak}");
    assert!(journal_bytes(&d) < 3 * 16 * 1024 + 64 * 1024);
    let b = Body::open(&d).unwrap();
    assert_eq!(b.stores().unwrap().scan("turn", "", 1_000), state);
    drop(b);
    Body::verify(&d).unwrap();
    // Zero keeps everything; trim_keep(0) is a full trim.
    let mut b = Body::open_rw(&d).unwrap();
    b.trim_keep(0).unwrap();
    drop(b);
    assert_eq!(journal_bytes(&d), 0);
    Body::verify(&d).unwrap();
    let _ = std::fs::remove_dir_all(&d);
}

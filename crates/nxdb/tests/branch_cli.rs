//! UNXDB-1 end to end through the compiled `nxdb` binary: build a real routed store, snapshot its catalog onto a
//! branch, teach the store a new document, snapshot again on another branch, diff, three-way merge with a conflict
//! refused (exit 1, nothing written) and then resolved, and verify the repository after every step.

use std::process::{Command, Output};

fn nxdb(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_nxdb"))
        .args(args)
        .output()
        .expect("spawn nxdb")
}

fn ok(args: &[&str]) -> serde_json::Value {
    let out = nxdb(args);
    assert!(
        out.status.success(),
        "nxdb {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("JSON on stdout")
}

#[test]
fn branch_snapshot_teach_diff_merge_through_the_cli() {
    let base = std::env::temp_dir().join(format!("nxdb_branch_cli_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let corpus = base.join("corpus.jsonl");
    std::fs::write(
        &corpus,
        b"{\"id\":1,\"l1\":\"rust\",\"l2\":\"systems\",\"l3\":\"nvme\",\"shard\":\"rust/systems/nvme/s000\",\"text\":\"Page aligned NVMe reads for lookup tables\"}\n\
          {\"id\":2,\"l1\":\"rust\",\"l2\":\"systems\",\"l3\":\"security\",\"shard\":\"rust/systems/security/s000\",\"text\":\"Merkle partition verification before use\"}\n\
          {\"id\":3,\"l1\":\"rust\",\"l2\":\"systems\",\"l3\":\"security\",\"shard\":\"rust/systems/security/s000\",\"text\":\"Signed partitions with trusted keys only\"}\n",
    )
    .unwrap();
    let store = base.join("store");
    let repo = base.join("repo");
    let (s, r) = (store.to_str().unwrap(), repo.to_str().unwrap());
    ok(&["store", "build", corpus.to_str().unwrap(), s]);

    ok(&["branch", "init", r]);
    let snap = ok(&["branch", "snapshot", r, "main", s, "-m", "first snapshot"]);
    assert_eq!(snap["documents"], 3);
    ok(&["branch", "create", r, "learned"]);

    // Teach the real store one document, snapshot it onto `learned`: the diff names exactly that document.
    let text = base.join("new.txt");
    std::fs::write(&text, "Wear budgets cap daily writes per drive").unwrap();
    ok(&[
        "store",
        "teach",
        s,
        "--leaf",
        "rust/systems/nvme",
        "--file",
        text.to_str().unwrap(),
        "--id",
        "77",
    ]);
    ok(&["branch", "snapshot", r, "learned", s]);
    let d = ok(&["branch", "diff", r, "main", "learned"]);
    assert_eq!(d["added"], serde_json::json!(["rust/systems/nvme#77"]));
    assert_eq!(d["modified"], serde_json::json!([]));

    // main edits another key meanwhile; the merge is three-way and keeps both changes.
    let note = base.join("note.txt");
    std::fs::write(&note, "an operator note").unwrap();
    ok(&[
        "branch",
        "commit",
        r,
        "main",
        "--put",
        "notes/ops",
        note.to_str().unwrap(),
        "-m",
        "note",
    ]);
    let m = ok(&["branch", "merge", r, "learned", "main"]);
    assert_eq!(m["outcome"], "merged");
    assert_eq!(m["taken"], serde_json::json!(["rust/systems/nvme#77"]));
    let log = ok(&["branch", "log", r, "main", "--limit", "10"]);
    assert_eq!(log[0]["parents"].as_array().unwrap().len(), 2);
    assert_eq!(log[0]["docs"], 5);

    // Both branches change the same key differently: refused with exit 1 and nothing written.
    let a = base.join("a.txt");
    let b = base.join("b.txt");
    std::fs::write(&a, "version a").unwrap();
    std::fs::write(&b, "version b").unwrap();
    ok(&[
        "branch",
        "commit",
        r,
        "learned",
        "--put",
        "notes/ops",
        a.to_str().unwrap(),
    ]);
    ok(&["branch", "commit", r, "main", "--put", "notes/ops", b.to_str().unwrap()]);
    let head_before = ok(&["branch", "list", r])["main"].clone();
    let refused = nxdb(&["branch", "merge", r, "learned", "main"]);
    assert_eq!(refused.status.code(), Some(1));
    let rep: serde_json::Value = serde_json::from_slice(&refused.stdout).unwrap();
    assert_eq!(rep["conflicts"], serde_json::json!(["notes/ops"]));
    assert_eq!(ok(&["branch", "list", r])["main"], head_before);
    assert_eq!(
        ok(&["branch", "merge", r, "learned", "main", "--strategy", "ours"])["outcome"],
        "merged"
    );
    let v = ok(&["branch", "verify", r]);
    assert_eq!(v["branches"], 2);

    // Hostile input: a path-like branch name is refused (exit 1) and creates no file outside the repository.
    assert_eq!(nxdb(&["branch", "create", r, "../escape"]).status.code(), Some(1));
    assert!(!base.join("escape").exists());
    let _ = std::fs::remove_dir_all(&base);
}

/// C9 of 2026-12-22: two copies of a store each learn a document without `--id`, so both use the next free number. The
/// merge said "merged" with exit code 0, and only `branch apply` refused the result.
#[test]
fn stores_that_learned_apart_merge_with_a_named_conflict() {
    let base = std::env::temp_dir().join(format!("nxdb_branch_apart_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let path = |n: &str| base.join(n).to_str().unwrap().to_string();
    let docs: String = [("nvme", "Page aligned reads"), ("security", "Merkle verification")]
        .iter()
        .enumerate()
        .map(|(i, (l3, text))| {
            serde_json::json!({"id": i + 1, "l1": "rust", "l2": "systems", "l3": l3,
                               "shard": format!("rust/systems/{l3}/s000"), "text": text})
            .to_string()
                + "\n"
        })
        .collect();
    std::fs::write(base.join("corpus.jsonl"), docs).unwrap();
    let (a, b, r) = (path("a"), path("b"), path("repo"));
    // The same corpus twice gives two equal stores.
    ok(&["store", "build", &path("corpus.jsonl"), &a]);
    ok(&["store", "build", &path("corpus.jsonl"), &b]);
    ok(&["branch", "init", &r]);
    ok(&["branch", "snapshot", &r, "main", &a]);
    ok(&["branch", "create", &r, "side"]);
    for (store, leaf, text) in [
        (&a, "rust/systems/nvme", "Queue depth notes"),
        (&b, "rust/systems/security", "Key rotation notes"),
    ] {
        std::fs::write(base.join("t.txt"), text).unwrap();
        ok(&["store", "teach", store, "--leaf", leaf, "--file", &path("t.txt")]);
    }
    ok(&["branch", "snapshot", &r, "main", &a]);
    ok(&["branch", "snapshot", &r, "side", &b]);

    let refused = nxdb(&["branch", "merge", &r, "side", "main"]);
    assert_eq!(refused.status.code(), Some(1));
    let rep: serde_json::Value = serde_json::from_slice(&refused.stdout).unwrap();
    assert_eq!(
        rep["conflicts"],
        serde_json::json!(["rust/systems/nvme#3", "rust/systems/security#3"])
    );
    let text = String::from_utf8(refused.stderr).unwrap();
    assert!(text.contains("--strategy") && text.contains("--id"), "{text}");

    // One side is kept; applying the result needs the store that holds the texts, and says so.
    let m = ok(&["branch", "merge", &r, "side", "main", "--strategy", "theirs"]);
    assert_eq!(m["outcome"], "merged");
    let out = nxdb(&["branch", "apply", &r, "main", &a]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8(out.stderr).unwrap().contains("--from STORE"));
    assert_eq!(ok(&["branch", "apply", &r, "main", &a, "--from", &b])["matches"], true);
    let _ = std::fs::remove_dir_all(&base);
}

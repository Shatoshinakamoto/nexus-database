//! File: crates/nxdb/tests/fuzz_untrusted_bytes.rs
//!
//! Purpose: mutation fuzzing of every file format nxdb reads from untrusted disks or peers (audit 2026-12-19 item 9:
//! "Fuzzing Untrusted NXDBPRT1 & Journal Bytes", PARTIAL: only hand-written hostile-input tests existed). Runs in the
//! normal test suite with a fixed seed, so CI repeats it; set `NXDB_FUZZ_ITERS=<n>` (and `NXDB_FUZZ_SEED=<n>`) for
//! longer runs.
//!
//! Each case takes a valid file, applies random mutations (bit flips, byte overwrites, truncation, extension,
//! duplicated or deleted spans), and opens it through the public API. Properties:
//!   - nothing panics, aborts or hangs (a panic is reported with its seed and iteration);
//!   - partitions (NXDBPRT1): if open + verify_all accept a mutated file, every segment still holds its ORIGINAL bytes
//!     (the Merkle root covers everything a reader can get out, NIST SI-7, CWE-345);
//!   - stores (router, edits, edit journal), embodied bodies (hash-chained journal), signature and rotation JSON, and
//!     knowledge-branch commits: a mutation is either refused with an error or read without a panic.
//!
//! Security: CWE-20 / CWE-125 / CWE-400 / CWE-835 robustness of parsers facing attacker-controlled bytes (NIST SI-10,
//! SA-11(8) dynamic analysis). No network; files live in the OS temp folder and are removed afterwards.

use nxdb::partition::{PartitionReader, PartitionWriter, SegmentKind};
use std::collections::BTreeMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};

/// xorshift64*: deterministic, dependency-free (test data only, not for secrets).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
}

fn iters(default: usize) -> usize {
    std::env::var("NXDB_FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn seed() -> u64 {
    std::env::var("NXDB_FUZZ_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0x5eed_2026_1220)
}

/// One to four random mutations of `b`.
fn mutate(r: &mut Rng, b: &[u8]) -> Vec<u8> {
    let mut v = b.to_vec();
    for _ in 0..1 + r.below(4) {
        match r.below(7) {
            0 if !v.is_empty() => {
                let i = r.below(v.len());
                v[i] ^= 1 << r.below(8);
            }
            1 if !v.is_empty() => {
                let i = r.below(v.len());
                v[i] = r.next() as u8;
            }
            2 => {
                let n = r.below(v.len() + 1);
                v.truncate(n);
            }
            3 => {
                for _ in 0..1 + r.below(64) {
                    v.push(r.next() as u8);
                }
            }
            4 if v.len() > 2 => {
                let a = r.below(v.len());
                let n = 1 + r.below((v.len() - a).min(512));
                let span: Vec<u8> = v[a..a + n].to_vec();
                let at = r.below(v.len());
                v.splice(at..at, span);
            }
            5 if v.len() > 2 => {
                let a = r.below(v.len());
                let n = 1 + r.below((v.len() - a).min(512));
                v.drain(a..a + n);
            }
            _ if !v.is_empty() => {
                // Interesting values in a 4- or 8-byte field (lengths, counts, offsets).
                let i = r.below(v.len());
                let vals: [u8; 4] = [0x00, 0xff, 0x7f, 0x80];
                for j in i..(i + 8).min(v.len()) {
                    v[j] = vals[r.below(4)];
                }
            }
            _ => v.push(0),
        }
    }
    v
}

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nxdb-fuzz-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Runs `case` with a seed per iteration; a panic fails the test naming the seed and iteration to replay.
fn run(name: &str, n: usize, mut case: impl FnMut(&mut Rng)) {
    let base = seed();
    for i in 0..n {
        let s = base ^ ((i as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let mut r = Rng(s | 1);
        if catch_unwind(AssertUnwindSafe(|| case(&mut r))).is_err() {
            panic!("{name}: panic at iteration {i} (NXDB_FUZZ_SEED={base}, case seed {s})");
        }
    }
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let t = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &t);
        } else {
            std::fs::copy(e.path(), t).unwrap();
        }
    }
}

fn files_under(d: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(d).unwrap() {
        let e = e.unwrap();
        if e.file_type().unwrap().is_dir() {
            files_under(&e.path(), out);
        } else {
            out.push(e.path());
        }
    }
    out.sort();
}

#[test]
fn fuzz_partition_files_never_panic_and_never_serve_changed_bytes() {
    let d = tmp("part");
    let good = d.join("good.nxdbp");
    let segs: Vec<(String, Vec<u8>)> = (0..3)
        .map(|i| {
            (
                format!("blob/s{i}"),
                (0..3000 + i * 1777).map(|j| (j * 31 + i) as u8).collect(),
            )
        })
        .collect();
    let mut w = PartitionWriter::create(&good, 64 * 1024, 64 * 1024).unwrap();
    for (n, b) in &segs {
        w.add_segment(n, SegmentKind::Extent, BTreeMap::new(), &mut &b[..], b.len() as u64)
            .unwrap();
    }
    w.finish().unwrap();
    let bytes = std::fs::read(&good).unwrap();
    let p = d.join("m.nxdbp");
    let mut accepted_changed = 0usize;
    run("partition", iters(1500), |r| {
        let m = mutate(r, &bytes);
        std::fs::write(&p, &m).unwrap();
        let Ok(mut rd) = PartitionReader::open(&p) else { return };
        if rd.verify_all().is_err() {
            return;
        }
        if m != bytes {
            accepted_changed += 1;
        }
        // SECURITY property: whatever was accepted serves only the original segment bytes.
        for (n, b) in &segs {
            if let Ok(got) = rd.read_range(n, 0, b.len() as u64, 1 << 20) {
                assert_eq!(&got, b, "segment {n} changed but verified");
            }
        }
    });
    // Mutations in unused padding may be accepted; that is fine only because the bytes served were checked above.
    eprintln!("partition fuzz: {accepted_changed} changed files passed verify_all (padding only; bytes checked)");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn fuzz_store_router_edits_and_journal_files() {
    let d = tmp("store");
    let mut corpus = String::new();
    for (i, (l3, t)) in [
        ("x1", "red apple fruit sweet orchard"),
        ("x1", "green pear fruit soft orchard"),
        ("z1", "mountain river valley stream water"),
    ]
    .iter()
    .enumerate()
    {
        corpus.push_str(
            &serde_json::json!({"id": i, "l1": "A", "l2": "B", "l3": l3, "shard": format!("A/B/{l3}/s000"),
                "text": t})
            .to_string(),
        );
        corpus.push('\n');
    }
    std::fs::write(d.join("corpus.jsonl"), corpus).unwrap();
    let good = d.join("good");
    nxdb::store::build(&d.join("corpus.jsonl"), &good, 4).unwrap();
    {
        let mut st = nxdb::store::EditStore::open(&good).unwrap();
        st.teach("A/B/x1", "yellow banana fruit tropical", Some(10)).unwrap();
        st.teach("A/B/z1", "lake shore pebble beach", Some(11)).unwrap();
        st.forget(1).unwrap();
    }
    let mut files = Vec::new();
    files_under(&good, &mut files);
    let rels: Vec<PathBuf> = files
        .iter()
        .map(|f| f.strip_prefix(&good).unwrap().to_path_buf())
        .collect();
    let originals: Vec<Vec<u8>> = files.iter().map(|f| std::fs::read(f).unwrap()).collect();
    let work = d.join("work");
    copy_dir(&good, &work);
    let mut opened = 0usize;
    run("store", iters(400), |r| {
        // Restore the clean copy, then damage one file.
        for (rel, b) in rels.iter().zip(&originals) {
            std::fs::write(work.join(rel), b).unwrap();
        }
        let k = r.below(rels.len());
        std::fs::write(work.join(&rels[k]), mutate(r, &originals[k])).unwrap();
        if let Ok(st) = nxdb::store::Store::open(&work, nxdb::store::DEFAULT_SKETCH_RAM_MB) {
            opened += 1;
            let _ = st.query("sweet fruit orchard", 16, 4, 5, true);
            let _ = st.passages(None, 50, 0);
            let _ = nxdb::compose::compose(&st, "river valley", &nxdb::compose::ComposeCfg::default());
        }
    });
    // The harness must reach the query paths too, not only the open checks.
    assert!(opened > 0, "no mutated store opened: the query paths were never fuzzed");
    eprintln!("store fuzz: {opened} mutated stores opened and queried");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn fuzz_body_journal_and_checkpoint_files() {
    let d = tmp("body");
    let good = d.join("good");
    drop(nxdb::body::Body::create(&good).unwrap());
    {
        let mut b = nxdb::body::Body::open_rw(&good).unwrap();
        for i in 0..40u32 {
            b.wait_observe("calc", &format!("click:button:{}", i % 5), 100 + i * 7)
                .unwrap();
        }
    }
    let mut files = Vec::new();
    files_under(&good, &mut files);
    let rels: Vec<PathBuf> = files
        .iter()
        .map(|f| f.strip_prefix(&good).unwrap().to_path_buf())
        .collect();
    let originals: Vec<Vec<u8>> = files.iter().map(|f| std::fs::read(f).unwrap()).collect();
    let work = d.join("work");
    copy_dir(&good, &work);
    let mut opened = 0usize;
    run("body", iters(300), |r| {
        for (rel, b) in rels.iter().zip(&originals) {
            std::fs::write(work.join(rel), b).unwrap();
        }
        let k = r.below(rels.len());
        std::fs::write(work.join(&rels[k]), mutate(r, &originals[k])).unwrap();
        let _ = nxdb::body::Body::verify(&work);
        if let Ok(b) = nxdb::body::Body::open(&work) {
            opened += 1;
            drop(b);
        }
    });
    eprintln!("body fuzz: {opened} mutated bodies opened");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn fuzz_signature_rotation_and_branch_commit_files() {
    let d = tmp("json");
    // A real signature, rotation statement and knowledge-branch commit as seeds.
    let part = d.join("p.nxdbp");
    let body: &[u8] = b"payload";
    let mut w = PartitionWriter::create(&part, 64 * 1024, 64 * 1024).unwrap();
    w.add_segment(
        "blob/a",
        SegmentKind::Extent,
        BTreeMap::new(),
        &mut &body[..],
        body.len() as u64,
    )
    .unwrap();
    w.finish().unwrap();
    let kd = d.join("keys");
    let (k, _) = nxdb::sign::load_or_create_key(&kd).unwrap();
    nxdb::sign::sign_partition(&part, &k, "fuzz", 1, &d.join("p.sig")).unwrap();
    nxdb::key_rotation::rotate(&kd, &d.join("rot.json"), 2).unwrap();
    let repo = d.join("repo");
    let r0 = nxdb::knowledge_branch::Repo::init(&repo).unwrap();
    let mut puts = BTreeMap::new();
    puts.insert("a/b#1".to_string(), nxdb::knowledge_branch::digest(b"x"));
    let head = r0.commit_changes("main", &puts, &Default::default(), "seed").unwrap();
    let commit_path = repo.join("commits").join(format!("{head}.json"));
    let seeds = [
        std::fs::read(d.join("p.sig")).unwrap(),
        std::fs::read(d.join("rot.json")).unwrap(),
        std::fs::read(&commit_path).unwrap(),
    ];
    let f = d.join("m.json");
    run("json", iters(1500), |r| {
        let which = r.below(3);
        let m = mutate(r, &seeds[which]);
        match which {
            0 => {
                std::fs::write(&f, &m).unwrap();
                if let Ok(s) = nxdb::sign::read_signature(&f) {
                    let _ = nxdb::sign::verify_signature(&part, &s, &[[0u8; 32]], 10);
                }
            }
            1 => {
                std::fs::write(&f, &m).unwrap();
                if let Ok(rot) = nxdb::key_rotation::read_rotation(&f) {
                    let _ = nxdb::key_rotation::check_rotation(&rot, 10);
                }
            }
            _ => {
                std::fs::write(&commit_path, &m).unwrap();
                // A changed commit never reads back (content addressing).
                if m != seeds[2] {
                    assert!(r0.commit(&head).is_err());
                }
                let _ = r0.verify();
            }
        }
    });
    let _ = std::fs::remove_dir_all(&d);
}

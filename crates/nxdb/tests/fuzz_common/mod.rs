//! File: crates/nxdb/tests/fuzz_common/mod.rs
//!
//! Purpose: the seeded fuzz harness shared by `tests/fuzz_untrusted_bytes.rs` (files from untrusted disks) and
//! `tests/fuzz_network_records.rs` (records from other computers, NXDB-92). One copy, so both suites replay a
//! failure the same way: `NXDB_FUZZ_SEED=<n>` picks the base seed, `NXDB_FUZZ_ITERS=<n>` the number of cases.
//!
//! Inputs: valid records built by the tests (test data only). Outputs: mutated copies of them, a deterministic
//! random stream, temporary folders under the OS temp folder (removed by the tests).
//! Trust boundary: none here. This file only PRODUCES hostile input; the checks live in the code under test.
//!
//! Two kinds of mutation:
//!   - [`mutate`]: bytes (bit flips, overwrites, truncation, extension, duplicated or deleted spans, boundary values
//!     in length fields). Mostly ends at the first parser.
//!   - [`mutate_json`]: the JSON tree (odd values, wrong types, missing and unknown keys, repeated and reordered
//!     items, deep nesting). The text stays valid JSON, so the checks BEHIND the parser are reached. A test that
//!     owns the signing key signs the result, which is what a hostile but authentic sender can do.
//!
//! Security: test-only code (never shipped). The random numbers are a fixed xorshift stream so that a failure can be
//! replayed; they are not a CSPRNG and are never used for keys or secrets (CWE-338 does not apply to test data).
//! Dependencies: serde_json, sha2 and ring, all already dependencies of the crate; nothing new.

// Each test binary uses its own part of this module.
#![allow(dead_code)]

use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};

/// xorshift64*: deterministic, dependency-free (test data only, not for secrets).
pub struct Rng(pub u64);

impl Rng {
    /// The next 64 random bits.
    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// A number in `0..n` (0 when `n` is 0).
    pub fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }

    /// True in about `percent` of 100 calls.
    pub fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }

    /// One item of `items` (which must not be empty).
    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

/// Number of cases: `NXDB_FUZZ_ITERS`, or `default`.
pub fn iters(default: usize) -> usize {
    std::env::var("NXDB_FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// Asks a test whether it got as deep as it is meant to: a fuzz test that only ever meets the first refusal proves
/// nothing. `default` is the test's usual number of cases, `ok` its own condition, `what` the counts for the message.
///
/// A run with fewer cases than usual is not asked (`NXDB_FUZZ_ITERS=5` for a quick look). The conditions leave room,
/// so that they hold for any `NXDB_FUZZ_SEED`, not only for the fixed one of CI.
pub fn reach(default: usize, ok: bool, what: &str) {
    assert!(ok || iters(default) < default, "reach: {what}");
}

/// Base seed: `NXDB_FUZZ_SEED`, or a fixed number (so CI repeats the same cases).
pub fn seed() -> u64 {
    std::env::var("NXDB_FUZZ_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0x5eed_2026_1220)
}

/// One to four random mutations of `b`.
pub fn mutate(r: &mut Rng, b: &[u8]) -> Vec<u8> {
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

/// A value parsers and checks tend to get wrong: limits of the number types, the first whole number a JavaScript
/// peer cannot hold, empty and very long text, control and direction characters, path-like text, hex of the right
/// length but the wrong alphabet, and the wrong JSON type altogether.
fn odd_value(r: &mut Rng) -> Value {
    match r.below(28) {
        0 => Value::Null,
        1 => json!(true),
        2 => json!(false),
        3 => json!(0),
        4 => json!(-1),
        5 => json!(1),
        6 => json!(i64::MAX),
        7 => json!(i64::MIN),
        8 => json!(u64::MAX),
        9 => json!(1u64 << 53),
        10 => json!((1u64 << 53) + 1),
        11 => json!(u32::MAX),
        12 => json!(0.5),
        13 => json!(1e308),
        14 => json!(-0.0),
        15 => json!(""),
        16 => json!("a".repeat(1 + r.below(5000))),
        17 => json!("\u{0}\u{1}\n\r\t\u{7f}"),
        18 => json!("\u{202e}\u{2028}\u{2029}\u{feff}\u{e9}\u{1f600}"),
        19 => json!("../../../../etc/passwd"),
        20 => json!("C:\\Windows\\System32\\config"),
        21 => json!("0".repeat(64)),
        22 => json!("F".repeat(64)),
        23 => json!("g".repeat(64)),
        24 => json!("https://127.0.0.1/x"),
        25 => json!([]),
        26 => json!({}),
        _ => (0..200).fold(json!(1), |v, _| json!([v])),
    }
}

/// Number of nodes of a JSON tree (every value, container or not).
fn count(v: &Value) -> usize {
    1 + match v {
        Value::Array(a) => a.iter().map(count).sum(),
        Value::Object(m) => m.values().map(count).sum(),
        _ => 0,
    }
}

/// The `k`-th node of a JSON tree in depth-first order (`k` counts down as nodes are passed).
fn nth<'a>(v: &'a mut Value, k: &mut usize) -> Option<&'a mut Value> {
    if *k == 0 {
        return Some(v);
    }
    *k -= 1;
    match v {
        Value::Array(a) => a.iter_mut().find_map(|x| nth(x, k)),
        Value::Object(m) => m.values_mut().find_map(|x| nth(x, k)),
        _ => None,
    }
}

/// Changes one scalar a little: a number by one, doubled or negated; a text by letter case, one more character, a
/// cut, or raw byte damage; a boolean flipped.
fn tweak(r: &mut Rng, v: &mut Value) {
    match v {
        Value::Bool(b) => *b = !*b,
        Value::Number(n) => {
            let i = n.as_i64().unwrap_or(i64::MAX);
            *v = match r.below(4) {
                0 => json!(i.wrapping_add(1)),
                1 => json!(i.wrapping_sub(1)),
                2 => json!(i.wrapping_mul(2)),
                _ => json!(i.wrapping_neg()),
            };
        }
        Value::String(s) => {
            *s = match r.below(5) {
                0 => s.to_ascii_uppercase(),
                1 => format!("{s}{}", *r.pick(&['a', '0', ' ', '/', '|', '%', '\n', '\u{e9}'])),
                2 => s.chars().take(r.below(s.chars().count() + 1)).collect(),
                3 => format!(" {s}"),
                _ => String::from_utf8_lossy(&mutate(r, s.as_bytes())).into_owned(),
            };
        }
        _ => *v = odd_value(r),
    }
}

/// One to three changes to the JSON tree `v`; the result is still valid JSON.
///
/// Repeated items are capped at about 256 KiB of new text so one case cannot fill memory.
pub fn mutate_json(r: &mut Rng, v: &mut Value) {
    for _ in 0..1 + r.below(3) {
        let mut k = r.below(count(v));
        let Some(node) = nth(v, &mut k) else { continue };
        match r.below(10) {
            0 | 1 => *node = odd_value(r),
            2 | 3 => tweak(r, node),
            4 => match node {
                // A required field or an item goes missing.
                Value::Object(m) if !m.is_empty() => {
                    let key = m.keys().nth(r.below(m.len())).cloned().unwrap_or_default();
                    m.remove(&key);
                }
                Value::Array(a) if !a.is_empty() => {
                    a.remove(r.below(a.len()));
                }
                other => *other = odd_value(r),
            },
            5 => match node {
                // A field the format does not have, or one more item.
                Value::Object(m) => {
                    m.insert((*r.pick(&["extra", "", "__proto__", "sig", "v"])).into(), odd_value(r));
                }
                Value::Array(a) => a.push(odd_value(r)),
                other => *other = json!([other.clone()]),
            },
            6 => {
                // One item many times: the caps on list lengths.
                if let Value::Array(a) = node {
                    if !a.is_empty() {
                        let x = a[r.below(a.len())].clone();
                        let room = (256 * 1024) / x.to_string().len().max(1);
                        let n = (*r.pick(&[1usize, 2, 17, 65, 201, 513, 5001])).min(room);
                        a.extend(std::iter::repeat_n(x, n));
                    }
                } else {
                    tweak(r, node);
                }
            }
            7 => {
                // Order rules (sorted lists, Merkle order).
                if let Value::Array(a) = node {
                    if a.len() > 1 {
                        let (i, j) = (r.below(a.len()), r.below(a.len()));
                        a.swap(i, j);
                    } else {
                        a.reverse();
                    }
                } else {
                    tweak(r, node);
                }
            }
            8 => *node = json!({ "value": node.clone() }),
            _ => *node = json!(node.to_string()),
        }
    }
}

/// A new empty folder in the OS temp folder, named for this process (the caller removes it).
pub fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nxdb-fuzz-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Runs `case` with a seed per iteration; a panic fails the test naming the seed and iteration to replay.
pub fn run(name: &str, n: usize, mut case: impl FnMut(&mut Rng)) {
    let base = seed();
    for i in 0..n {
        let s = base ^ ((i as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15));
        // The generator stands still at 0, every other start is as good as the next. (Until NXDB-92 the lowest bit was
        // set here, so the seeds 2 and 3 repeated the same cases.)
        let mut r = Rng(s.max(1));
        if catch_unwind(AssertUnwindSafe(|| case(&mut r))).is_err() {
            panic!("{name}: panic at iteration {i} (NXDB_FUZZ_SEED={base}, case seed {s})");
        }
    }
}

/// Copies a folder tree.
pub fn copy_dir(from: &Path, to: &Path) {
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

/// Every file under `d`, sorted.
pub fn files_under(d: &Path, out: &mut Vec<PathBuf>) {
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

/// Lowercase hex.
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// SHA-256 of `b`.
pub fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

/// A fixed Ed25519 test key (the seed byte repeated; public test material, never a real key).
pub fn key(seed: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
}

/// The public half of `k`, lowercase hex.
pub fn public(k: &Ed25519KeyPair) -> String {
    hex(k.public_key().as_ref())
}

/// `k`'s signature over `msg`, lowercase hex.
pub fn sign_hex(k: &Ed25519KeyPair, msg: &[u8]) -> String {
    hex(k.sign(msg).as_ref())
}

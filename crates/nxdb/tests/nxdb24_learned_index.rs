//! NXDB-24 measurement: when does a learned index beat a binary search for a lookup in this crate?
//!
//! Where this fits: `tiers::LearnedCdfIndex` (NXDB-24) fits one line to the key distribution and binary-searches
//! only inside a window whose width is the worst prediction error measured at build time. The roadmap row claims
//! it is "faster than B-tree / FTS5 lookup at equal recall", and the honesty pass of 2026-12-26 found that nothing
//! in this crate or in nexus-engine calls it. Before connecting it to a lookup, this measures the size at which it
//! starts to pay, so the row is decided by a number and not by a hunch (owner's rule: measure first).
//!
//! Inputs and trust boundaries: none. Every key is generated here; nothing is read from a store, a file or the
//! network, and nothing is written.
//!
//! Security controls: a measurement only. It allocates at most about 24 MB (1,000,000 keys plus the index copy),
//! stays `#[ignore]`d so a CI runner never spends minutes on it (CWE-400), and asserts that both methods return
//! the same answers, so a wrong result cannot be reported as a fast one (the point of the row is "at equal
//! recall").
//!
//! Dependencies: the standard library and this crate. Nothing is added to `Cargo.toml`.
//!
//! Run it with:
//! `cargo test --release -p nxdb --test nxdb24_learned_index -- --ignored --nocapture`

use nxdb::tiers::LearnedCdfIndex;
use std::time::Instant;

/// A deterministic 64-bit generator, so a run can be repeated exactly (no `rand` dependency, and no CSPRNG needed
/// for a benchmark's keys; nothing here is a secret).
fn next(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

/// `n` sorted keys, spread over the whole 64-bit range (what a hash-shaped key looks like: a content id, a
/// partition digest, a key area's first eight bytes).
fn uniform(n: usize, seed: u64) -> Vec<u64> {
    let mut s = seed | 1;
    let mut v: Vec<u64> = (0..n).map(|_| next(&mut s)).collect();
    v.sort_unstable();
    v.dedup();
    v
}

/// `n` sorted keys in a few dense clusters with wide gaps between them (what a prefixed key looks like: an app
/// name, a screen id, a document family). One straight line fits this badly, which is the case the row has to
/// survive.
fn clustered(n: usize, seed: u64) -> Vec<u64> {
    let mut s = seed | 1;
    let clusters = 16u64;
    let mut v: Vec<u64> = (0..n)
        .map(|i| {
            let c = (i as u64 * clusters) / n.max(1) as u64;
            // Each cluster sits at its own far-apart base, and holds keys within a narrow span.
            (c << 58) | (next(&mut s) % (1 << 20))
        })
        .collect();
    v.sort_unstable();
    v.dedup();
    v
}

/// Times both methods over the same 20,000 lookups (half present, half absent) and prints one line.
///
/// * `keys` — the sorted key array (type: &[u64], at least 2 keys).
/// * `label` — what the shape is called in the output.
///
/// Returns `(nanoseconds per plain binary search, nanoseconds per learned lookup, window width)`.
///
/// Security: both methods are checked against each other on every lookup, so a faster-but-wrong index would fail
/// the test instead of being reported as a win.
fn compare(keys: &[u64], label: &str) -> (f64, f64, usize) {
    let idx = LearnedCdfIndex::build(keys);
    let n = keys.len();
    // Half the probes are keys that are there, half are keys that are not (an absent probe is the case where a
    // wrong window would be caught).
    let probes: Vec<u64> = (0..20_000)
        .map(|i| {
            if i % 2 == 0 {
                keys[(i * 7919) % n]
            } else {
                keys[(i * 7919) % n].wrapping_add(1)
            }
        })
        .collect();

    // Both answers are compared before either is timed, so the timing loops carry no assertion cost.
    for p in &probes {
        let plain = keys.binary_search(p).ok();
        assert_eq!(idx.exact_pos(*p), plain, "{label}: learned lookup disagrees on key {p}");
    }

    // The index keeps its own copy of the keys, so whichever method runs first warms the cache for itself and not
    // for the other. Each is timed twice, in the order plain, learned, learned, plain, and the best of its two runs
    // is reported: that cancels most of the ordering bias instead of hiding it.
    let plain = |keys: &[u64]| -> (f64, usize) {
        let t = Instant::now();
        let mut sink = 0usize;
        for p in &probes {
            sink += keys.binary_search(p).unwrap_or(0);
        }
        (t.elapsed().as_nanos() as f64 / probes.len() as f64, sink)
    };
    let learned = |idx: &LearnedCdfIndex| -> (f64, usize) {
        let t = Instant::now();
        let mut sink = 0usize;
        for p in &probes {
            sink += idx.exact_pos(*p).unwrap_or(0);
        }
        (t.elapsed().as_nanos() as f64 / probes.len() as f64, sink)
    };
    let (p1, sink) = plain(keys);
    let (l1, sink2) = learned(&idx);
    let (l2, _) = learned(&idx);
    let (p2, _) = plain(keys);
    let plain_ns = p1.min(p2);
    let learned_ns = l1.min(l2);
    assert_eq!(sink, sink2, "both loops must do the same work");

    // The window is what the learned index saves: a binary search inside `hi - lo` instead of inside `n`.
    let (lo, hi) = idx.search_window(keys[n / 2]);
    (plain_ns, learned_ns, hi - lo)
}

/// NXDB-24: the crossover size, printed for the research note.
#[test]
#[ignore = "measurement; run with --release --ignored --nocapture"]
fn nxdb24_where_a_learned_index_starts_to_pay() {
    println!("NXDB-24: learned index against binary search (20,000 lookups each, half absent)");
    println!("    shape          keys   window   binary ns   learned ns   change");
    for n in [1_000usize, 10_000, 100_000, 1_000_000] {
        for (label, keys) in [("uniform", uniform(n, 0x9E37)), ("clustered", clustered(n, 0x1234))] {
            let (plain, learned, window) = compare(&keys, label);
            let change = (plain - learned) / plain * 100.0;
            println!(
                "    {label:<10} {:>8}  {window:>6}   {plain:>9.1}   {learned:>10.1}   {change:>+6.1} %",
                keys.len()
            );
        }
    }
}

//! File: crates/nxdb/tests/fuzz_network_records.rs
//!
//! Purpose: NXDB-92 (plan section 2.17). Seeded fuzzing of every record another computer can send to an NXDB body or
//! to `nxdb serve`: receipt-log tree proofs and signed tree heads (serve_witness.rs), revocation lists, replay votes
//! (serve_votes.rs), embodied packs with their atlas, skills, recipes, sounds and vocal segments (body_pack.rs,
//! serve_packs.rs, serve_consensus.rs), skill exports (body_skills.rs), machine adverts (body_directory.rs) and
//! reputation events (serve_embodied.rs, body_reputation.rs, body_witness.rs). `tests/fuzz_untrusted_bytes.rs`
//! covers the files read from disks; this file covers what arrives over the network. Both use the harness in
//! `tests/fuzz_common/mod.rs` and run in the normal test suite with a fixed seed (`NXDB_FUZZ_ITERS`,
//! `NXDB_FUZZ_SEED` for longer or other runs).
//!
//! Inputs: valid records built here or taken from the committed cross-language vectors in `tests/data/`, then
//! damaged. Outputs: nothing kept; folders in the OS temp folder are removed.
//! Trust boundary: every record is UNTRUSTED until its checks pass. The tests play three senders:
//!   1. anyone on the wire: random byte damage of a valid record;
//!   2. a hostile but authentic sender: the JSON tree is changed and then SIGNED with the test's own key, so the
//!      signature is right and only the checks behind it can refuse the record;
//!   3. an honest sender, so that each test also proves the valid path still works (a fuzz test that only ever
//!      sees refusals proves little).
//!
//! What each test proves, besides "nothing panics or hangs":
//!   - tree proofs: every true RFC 9162 proof verifies, and no changed proof, digest, index or root does
//!     (CWE-345, CWE-354; reference proofs are built here, independent of the verifier);
//!   - tree heads: the server follows ONE log. It never accepts a smaller head, a head of another branch (split
//!     view), or a head the pinned key did not sign (CWE-347, NIST AU-9, AU-10);
//!   - revocation lists: only the pinned key's lists, only newer ones (CWE-294), and the revoked keys read back are
//!     those of the last accepted list;
//!   - votes: accepted and refused exactly as an independent model of the documented rules says, same tally;
//!     no voter key in any answer (CWE-359);
//!   - packs: an accepted pack has the signed head and the segments the head names, byte for byte; a pack without
//!     the post-quantum signature never passes when it is required; an import leaves a body that verifies, holds
//!     peer skills only as peer skills, never one with an irreversible step, and re-publishes none of it; the
//!     commons lists what it stored; consensus answers hold no publisher key and nothing below k publishers;
//!   - skill exports: an accepted skill can be run step by step and the run ends; the body verifies afterwards;
//!   - adverts and reputation events: accepted and refused as an independent model says; a receipt counts as
//!     logged only with the true inclusion proof; the books verify and reopen.
//!
//! Security: CWE-20, CWE-125, CWE-400, CWE-502 and CWE-835 robustness of parsers that face attacker-controlled
//! bytes (NIST SI-10, SA-11(8) dynamic analysis), plus the integrity and privacy rules named above. Test keys are
//! fixed public test material (`fuzz_common::key`), never real keys. No network is used.
//! Dependencies: serde_json, sha2, ring (already dependencies of the crate).

mod fuzz_common;

use fuzz_common::{
    copy_dir, files_under, hex, iters, key, mutate, mutate_json, public, reach, run, sha256, sign_hex, tmp, Rng,
};
use nxdb::body::Body;
use nxdb::body_atlas::{Action, UiNode};
use nxdb::body_directory as bd;
use nxdb::body_pack::{self as bp, Pack, Policy};
use nxdb::body_resolve::Resolution;
use nxdb::body_skills as bs;
use nxdb::body_voice::{Consent, CONSENT_KIND};
use nxdb::body_witness as bw;
use nxdb::serve_embodied as se;
use nxdb::serve_witness as sw;
use nxdb::{serve_consensus as sc, serve_packs, serve_votes as sv};
use ring::signature::Ed25519KeyPair;
use serde_json::{json, Value};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

/// The clock of the model tests (Unix ms, 2025-12-17). Every API that takes a time gets this one, so a case
/// replays the same way on any day.
const T: i64 = 1_766_000_000_000;

// ------------------------------------------------------------------------------------- reference tree proofs

/// A test leaf digest.
fn leaf(tag: &str, i: usize) -> [u8; 32] {
    sha256(format!("{tag}-{i}").as_bytes())
}

/// The largest power of two below `n` (`n >= 2`): where RFC 9162 splits a tree of `n` leaves.
fn split(n: usize) -> usize {
    1 << (usize::BITS - 1 - (n - 1).leading_zeros())
}

/// A reference Merkle tree over a fixed list of leaf digests, written from the definitions of RFC 9162 and with
/// its own hashing, not from the verifier's loops, so the two can disagree when one of them is wrong. Subtree
/// hashes are kept, so a proof costs a few lookups.
struct Tree {
    leaves: Vec<[u8; 32]>,
    memo: RefCell<HashMap<(usize, usize), [u8; 32]>>,
}

impl Tree {
    fn new(leaves: Vec<[u8; 32]>) -> Tree {
        Tree {
            leaves,
            memo: RefCell::new(HashMap::new()),
        }
    }

    /// Section 2.1.1, MTH(D[lo..hi]): the empty hash, a leaf hash (prefix 0) or a node hash (prefix 1).
    fn mth(&self, lo: usize, hi: usize) -> [u8; 32] {
        if let Some(h) = self.memo.borrow().get(&(lo, hi)) {
            return *h;
        }
        let h = match hi - lo {
            0 => sha256(&[]),
            1 => sha256(&[&[0u8][..], &self.leaves[lo][..]].concat()),
            n => {
                let k = split(n);
                sha256(&[&[1u8][..], &self.mth(lo, lo + k)[..], &self.mth(lo + k, hi)[..]].concat())
            }
        };
        self.memo.borrow_mut().insert((lo, hi), h);
        h
    }

    /// The root of the first `n` leaves.
    fn root(&self, n: usize) -> [u8; 32] {
        self.mth(0, n)
    }

    /// Section 2.1.3.1, PATH(m, D[lo..hi]).
    fn path(&self, m: usize, lo: usize, hi: usize) -> Vec<[u8; 32]> {
        if hi - lo <= 1 {
            return Vec::new();
        }
        let k = split(hi - lo);
        let (mut p, other) = if m < k {
            (self.path(m, lo, lo + k), self.mth(lo + k, hi))
        } else {
            (self.path(m - k, lo + k, hi), self.mth(lo, lo + k))
        };
        p.push(other);
        p
    }

    /// The inclusion proof of leaf `m` in the first `n` leaves.
    fn inclusion(&self, n: usize, m: usize) -> Vec<[u8; 32]> {
        self.path(m, 0, n)
    }

    /// Section 2.1.4.1, SUBPROOF(m, D[lo..hi], whole).
    fn subproof(&self, m: usize, lo: usize, hi: usize, whole: bool) -> Vec<[u8; 32]> {
        if m == hi - lo {
            return if whole { Vec::new() } else { vec![self.mth(lo, hi)] };
        }
        let k = split(hi - lo);
        let (mut p, other) = if m <= k {
            (self.subproof(m, lo, lo + k, whole), self.mth(lo + k, hi))
        } else {
            (self.subproof(m - k, lo + k, hi, false), self.mth(lo, lo + k))
        };
        p.push(other);
        p
    }

    /// The consistency proof between the first `m` and the first `n` leaves. Empty for `m == 0` (this server's
    /// rule: the empty log is a prefix of every log) and for `m == n`.
    fn consistency(&self, n: usize, m: usize) -> Vec<[u8; 32]> {
        if m == 0 || m >= n {
            Vec::new()
        } else {
            self.subproof(m, 0, n, true)
        }
    }
}

/// Flips one random bit of `h`.
fn flip(r: &mut Rng, h: &mut [u8; 32]) {
    h[r.below(32)] ^= 1 << r.below(8);
}

/// A random 32-byte value.
fn junk_hash(r: &mut Rng) -> [u8; 32] {
    let mut h = [0u8; 32];
    for b in &mut h {
        *b = r.next() as u8;
    }
    h
}

/// Makes `proof` a different list: one bit flipped, one hash dropped, two neighbours swapped, or one hash added
/// (the only change that applies to an empty proof).
fn damage_proof(r: &mut Rng, proof: &mut Vec<[u8; 32]>) {
    match r.below(4) {
        0 if !proof.is_empty() => {
            let i = r.below(proof.len());
            flip(r, &mut proof[i]);
        }
        1 if !proof.is_empty() => {
            proof.remove(r.below(proof.len()));
        }
        2 if proof.len() > 1 => {
            let i = r.below(proof.len() - 1);
            proof.swap(i, i + 1);
        }
        _ => {
            // A hash that was never part of the proof, or one that is, at any place.
            let x = if proof.is_empty() || r.chance(50) {
                junk_hash(r)
            } else {
                proof[r.below(proof.len())]
            };
            proof.insert(r.below(proof.len() + 1), x);
        }
    }
}

#[test]
fn fuzz_tree_proofs_are_complete_and_sound() {
    // Completeness: every true proof of every small tree verifies, and the verifier's root function agrees with
    // the reference.
    let small = Tree::new((0..48).map(|i| leaf("small", i)).collect());
    for n in 0..=small.leaves.len() {
        let root = small.root(n);
        assert_eq!(sw::merkle_root(&small.leaves[..n]), root, "root of {n} leaves");
        for (i, digest) in small.leaves[..n].iter().enumerate() {
            let p = small.inclusion(n, i);
            assert!(
                sw::verify_inclusion(digest, i as u64, n as u64, &root, &p),
                "inclusion {i} of {n}"
            );
        }
        for m in 0..=n {
            let p = small.consistency(n, m);
            assert!(
                sw::verify_consistency(m as u64, n as u64, &small.root(m), &root, &p),
                "consistency {m} to {n}"
            );
        }
    }
    // Soundness: one change to a true statement is never accepted.
    let big = Tree::new((0..300).map(|i| leaf("big", i)).collect());
    run("tree", iters(4000), |r| {
        let n = 1 + r.below(big.leaves.len());
        let root = big.root(n);
        if r.chance(50) {
            let i = r.below(n);
            let mut proof = big.inclusion(n, i);
            let (mut digest, mut index) = (big.leaves[i], i as u64);
            match r.below(5) {
                0 | 1 => damage_proof(r, &mut proof),
                2 => flip(r, &mut digest),
                // Another leaf's place in the same tree.
                3 if n > 1 => index = ((i + 1 + r.below(n - 1)) % n) as u64,
                // A place the tree does not have.
                _ => index = *r.pick(&[n as u64, n as u64 + 1, u64::MAX]),
            }
            // SECURITY: the size is not varied here on purpose. An RFC 6962 root does not commit to the number of
            // leaves; the signed tree head binds size and root together (see the tree-head test).
            assert!(
                !sw::verify_inclusion(&digest, index, n as u64, &root, &proof),
                "a changed inclusion statement verified (n {n}, leaf {i}, index {index})"
            );
        } else {
            let m = r.below(n + 1);
            let mut proof = big.consistency(n, m);
            let (mut first_root, mut second_root) = (big.root(m), root);
            let mut first = m as u64;
            match r.below(5) {
                // With m == 0 the verifier's rule is "empty proof"; with m == n it is "empty proof and equal
                // roots". A damaged empty proof is a non-empty one, refused in both cases.
                0 | 1 => damage_proof(r, &mut proof),
                // For m == 0 no root is compared (the empty log is a prefix of every log), so these two changes
                // apply from m == 1.
                2 if m > 0 => flip(r, &mut first_root),
                3 if m > 0 => flip(r, &mut second_root),
                // A "first" log larger than the second.
                _ => first = n as u64 + 1 + r.below(4) as u64,
            }
            assert!(
                !sw::verify_consistency(first, n as u64, &first_root, &second_root, &proof),
                "a changed consistency statement verified ({m} to {n}, first {first})"
            );
        }
        // Arbitrary numbers and hashes: never a panic, never a yes.
        let junk: Vec<[u8; 32]> = (0..r.below(70)).map(|_| junk_hash(r)).collect();
        let (x, y) = (r.next(), r.next());
        let (a, b) = (
            *r.pick(&[0, 1, 2, n as u64, u64::MAX, x]),
            *r.pick(&[0, 1, 2, n as u64, u64::MAX, y]),
        );
        assert!(!sw::verify_inclusion(&junk_hash(r), a, b, &root, &junk));
        // The only true statements with junk: an empty proof for "the empty log is a prefix" or "same log".
        let trivially_true = junk.is_empty() && (a == b || (a == 0 && a <= b));
        assert_eq!(
            sw::verify_consistency(a, b, &root, &root, &junk),
            trivially_true,
            "junk {a} to {b}"
        );
    });
}

// ------------------------------------------------------------------------------------------------ tree heads

/// A tree head for `size` leaves with `root`, signed by `k` (the canonical text of serve_witness.rs: keys sorted,
/// no spaces; pinned by the cross-language vector `tests/data/receipt-log-vector.json`).
fn signed_head(k: &Ed25519KeyPair, size: usize, root: &[u8; 32], timestamp: u64) -> sw::SignedTreeHead {
    let root = hex(root);
    let canonical = format!(
        "{{\"kind\":\"receipt_log_sth\",\"root\":\"{root}\",\"size\":{size},\"timestamp\":{timestamp},\"v\":1}}"
    );
    sw::SignedTreeHead {
        sth: sw::Sth {
            v: 1,
            kind: "receipt_log_sth".into(),
            size: size as u64,
            root,
            timestamp,
        },
        sig: sign_hex(k, format!("{}{canonical}", sw::STH_PREFIX).as_bytes()),
        log_key: public(k),
    }
}

/// The body of a head post.
fn head_post(h: &sw::SignedTreeHead, proof: &[[u8; 32]]) -> Value {
    json!({"head": h, "consistency": proof.iter().map(|p| hex(p)).collect::<Vec<_>>()})
}

#[test]
fn fuzz_tree_heads_follow_one_log_and_never_a_fork() {
    const N: usize = 240;
    let d = tmp("heads");
    let (log_key, other_key) = (key(7), key(8));
    let pinned = public(&log_key);
    // Log 0 is the true log; logs 1..=3 are forks that agree with it up to a leaf and differ from there on.
    let forks: [usize; 4] = [usize::MAX, 20, 90, 170];
    let logs: Vec<Tree> = forks
        .iter()
        .enumerate()
        .map(|(k, at)| {
            Tree::new(
                (0..N)
                    .map(|i| {
                        if i >= *at {
                            leaf(&format!("fork{k}"), i)
                        } else {
                            leaf("log", i)
                        }
                    })
                    .collect(),
            )
        })
        .collect();
    // What the server holds (size, root), which logs every accepted head belongs to, and every accepted size.
    let mut held: Option<(usize, [u8; 32])> = None;
    let mut branches = [true; 4];
    let mut accepted: BTreeMap<usize, [u8; 32]> = BTreeMap::new();
    let (mut clean_ok, mut refused_forks, mut stamp) = (0usize, 0usize, 1_000u64);
    run("heads", iters(900), |r| {
        // Mostly the branch the server is on (it may have followed a fork that was still a true continuation of
        // what it held), otherwise any log.
        let on = branches.iter().position(|b| *b).unwrap_or(0);
        let l = if r.chance(65) { on } else { r.below(4) };
        // Mostly a small step forward (or none), now and then anywhere, so that the log grows over many heads.
        let size = match held {
            _ if r.chance(4) => r.below(N + 1),
            Some((s, _)) => (s + r.below(4)).min(N),
            None => r.below(4),
        };
        let root = logs[l].root(size);
        let from = held.map_or(0, |h| h.0);
        let proof = logs[l].consistency(size, from);
        let foreign = r.chance(8);
        stamp += 1;
        let mut h = signed_head(if foreign { &other_key } else { &log_key }, size, &root, stamp);
        // A foreign signer may also claim to be the pinned key.
        let claims_pinned = foreign && r.chance(50);
        if claims_pinned {
            h.log_key = pinned.clone();
        }
        let mut post = head_post(&h, &proof);
        let style = r.below(10);
        let bytes = match style {
            0..=5 => post.to_string().into_bytes(),
            6 | 7 => {
                mutate_json(r, &mut post);
                post.to_string().into_bytes()
            }
            8 => mutate(r, post.to_string().as_bytes()),
            _ => {
                let mut p = proof.clone();
                damage_proof(r, &mut p);
                head_post(&h, &p).to_string().into_bytes()
            }
        };
        let got = sw::post_head(&d, &bytes, &pinned);
        // What an unchanged post must give (the documented rules, written again here).
        let expected: Result<bool, &str> = if foreign {
            Err(if claims_pinned { "bad_head" } else { "wrong_key" })
        } else {
            match held {
                None => Ok(true),
                Some((s, _)) if size < s => Err("rollback"),
                Some((s, hr)) if size == s => {
                    if root == hr {
                        Ok(false)
                    } else {
                        Err("inconsistent")
                    }
                }
                // The held log must be a prefix of the new one: same root at the held size.
                Some((s, hr)) => {
                    if s == 0 || logs[l].root(s) == hr {
                        Ok(true)
                    } else {
                        Err("inconsistent")
                    }
                }
            }
        };
        if style <= 5 {
            assert_eq!(
                got.as_ref().map(|x| x.1).map_err(|e| *e),
                expected,
                "log {l} size {size} held {held:?}"
            );
            clean_ok += usize::from(got.is_ok());
            refused_forks += usize::from(expected == Err("inconsistent"));
        }
        match got {
            Ok((head, changed)) => {
                // SECURITY: whatever was sent, what the server holds verifies with the pinned key (CWE-347).
                let latest = sw::latest_head(&d)
                    .unwrap()
                    .expect("a head is held after an accepted post");
                assert_eq!(latest, head);
                let got_root = sw::verify_head(&latest, &pinned).expect("the held head verifies");
                let got_size = latest.sth.size as usize;
                if changed {
                    // SECURITY: never back (CWE-294), and never onto another branch (split view, AU-10).
                    assert!(held.is_none_or(|h| got_size > h.0), "the held head went back");
                    for (k, on) in branches.iter_mut().enumerate() {
                        *on = *on && got_size <= N && logs[k].root(got_size) == got_root;
                    }
                    assert!(
                        branches.iter().any(|b| *b),
                        "the accepted heads belong to no single log"
                    );
                    held = Some((got_size, got_root));
                    accepted.insert(got_size, got_root);
                } else {
                    assert_eq!(
                        held,
                        Some((got_size, got_root)),
                        "an unchanged answer named another head"
                    );
                }
            }
            Err(code) => assert!(
                ["bad_head", "wrong_key", "rollback", "inconsistent"].contains(&code),
                "unexpected answer {code}"
            ),
        }
    });
    // Every accepted size reads back with its root; a size never accepted reads back as not witnessed.
    for size in 0..=N {
        assert_eq!(
            sw::root_at(&d, size as u64, &pinned),
            Ok(accepted.get(&size).copied()),
            "size {size}"
        );
    }
    // The harness reached both sides: heads were accepted and forks were refused.
    reach(
        900,
        clean_ok > 20 && refused_forks > 5,
        &format!("{clean_ok} accepted, {refused_forks} forks refused"),
    );
    eprintln!(
        "head fuzz: {} sizes accepted, {clean_ok} clean posts accepted, {refused_forks} forks refused",
        accepted.len()
    );
    let _ = std::fs::remove_dir_all(&d);
}

// ------------------------------------------------------------------------------------------ revocation lists

/// A machine key and a scope id for revocation lists (`sc_` + 32 hex).
fn scope_id(i: usize) -> String {
    format!("sc_{}", &hex(&leaf("scope", i))[..32])
}

/// What serve_witness.rs accepts as a list, written again from its documentation: exactly the four fields, `v` 1,
/// whole numbers of the right width, every key 64 lowercase hex, every scope `sc_` + 32 lowercase hex.
fn model_list(text: &str) -> Option<(i64, BTreeSet<String>)> {
    let v: Value = serde_json::from_str(text).ok()?;
    let m = v.as_object()?;
    if m.len() != 4 || m.get("v")?.as_u64()? != 1 {
        return None;
    }
    let issued_at = m.get("issued_at")?.as_i64()?;
    let texts = |name: &str| -> Option<Vec<String>> {
        m.get(name)?
            .as_array()?
            .iter()
            .map(|x| x.as_str().map(str::to_string))
            .collect()
    };
    let (keys, scopes) = (texts("keys")?, texts("scopes")?);
    let ok = keys.iter().all(|k| lower_hex(k, 64))
        && scopes
            .iter()
            .all(|s| s.len() == 35 && s.starts_with("sc_") && lower_hex(&s[3..], 32));
    ok.then(|| (issued_at, keys.into_iter().collect()))
}

#[test]
fn fuzz_revocation_lists_only_the_master_and_only_newer() {
    let d = tmp("revocations");
    let (master, other) = (key(9), key(10));
    let master_pk = public(&master);
    // Issued time and revoked keys of the list the server must hold now.
    let mut held: Option<(i64, BTreeSet<String>)> = None;
    let (mut accepted, mut stale, mut malformed_signed, mut early) = (0usize, 0usize, 0usize, 0usize);
    run("revocations", iters(700), |r| {
        // The server's clock: it follows the newest list, so that the lists of a long run are not from the future.
        let now = held.as_ref().map_or(T, |h| h.0.max(T));
        // Times move forward on the whole, with repeats and steps back; now and then a master with a wrong clock.
        let issued_at = match held {
            _ if r.chance(4) => {
                let last = now + sw::LIST_AHEAD_MS;
                *r.pick(&[last, last + 1, now + 365 * 24 * HOUR_MS, i64::MAX])
            }
            Some((t, _)) if r.chance(70) => t.saturating_add(r.below(3) as i64),
            Some((t, _)) => t.saturating_sub(1 + r.below(5) as i64),
            None => T,
        };
        let keys: Vec<String> = (0..r.below(4)).map(|_| public(&key(40 + r.below(6) as u8))).collect();
        let scopes: Vec<String> = (0..r.below(3)).map(|_| scope_id(r.below(8))).collect();
        let mut list = json!({"issued_at": issued_at, "keys": keys, "scopes": scopes, "v": 1});
        // A hostile or broken master: the list itself is changed BEFORE it is signed.
        let changed_before = r.chance(30);
        if changed_before {
            mutate_json(r, &mut list);
        }
        let text = list.to_string();
        let foreign = r.chance(8);
        let sig = sign_hex(
            if foreign { &other } else { &master },
            format!("{}{text}", sw::REVOCATIONS_PREFIX).as_bytes(),
        );
        let mut body = json!({"list": text, "sig": sig}).to_string().into_bytes();
        // Anyone on the wire: the signed document is damaged afterwards.
        let changed_after = r.chance(15);
        if changed_after {
            body = mutate(r, &body);
        }
        let got = sw::post_revocations(&d, &body, &master_pk, now);
        if !changed_after {
            let expected = match (foreign, model_list(&text)) {
                (true, _) | (_, None) => Err("bad_list"),
                // SECURITY: one list from the future, once held, would make every later list look older (CWE-672).
                (false, Some((t, _))) if t > now + 120_000 => Err("list_from_future"),
                (false, Some((t, _))) if held.as_ref().is_some_and(|h| h.0 >= t) => Err("stale_list"),
                (false, Some(_)) => Ok(()),
            };
            assert_eq!(got.map(|_| ()), expected, "list {text}");
            stale += usize::from(expected == Err("stale_list"));
            early += usize::from(expected == Err("list_from_future"));
            malformed_signed += usize::from(changed_before && !foreign && expected == Err("bad_list"));
        }
        if let Ok((t, _, n_keys)) = got {
            // SECURITY: an accepted list is signed by the pinned key, well formed and newer (CWE-347, CWE-294).
            let doc = sw::revocations(&d)
                .unwrap()
                .expect("a list is held after an accepted post");
            let (t2, set) = model_list(&doc.list).expect("the held list is well formed");
            assert_eq!(sw::verify_revocations(&doc, &master_pk).map(|x| x.0), Ok(t));
            assert_eq!(t, t2);
            assert!(n_keys >= set.len());
            assert!(
                held.as_ref().is_none_or(|h| t > h.0) && t <= now + 120_000,
                "an older list replaced a newer one, or a list from the future was kept"
            );
            held = Some((t, set));
            accepted += 1;
        }
        // What readers get is the last accepted list, whatever was sent in between.
        let want = held.as_ref().map(|h| h.1.clone()).unwrap_or_default();
        assert_eq!(sw::revoked_keys(&d, &master_pk), Ok(want));
    });
    reach(
        700,
        accepted > 20 && stale > 20 && malformed_signed > 20 && early > 2,
        &format!("{accepted} accepted, {stale} stale, {malformed_signed} malformed, {early} from the future"),
    );
    eprintln!(
        "revocation fuzz: {accepted} lists accepted, {stale} stale, {early} from the future, {malformed_signed} \
         malformed but signed"
    );
    let _ = std::fs::remove_dir_all(&d);
}

// ------------------------------------------------------------------------------------------------ pack tools

/// The post-quantum signature is not required / is required.
const OFF: Policy = Policy { require_pq: false };
const ON: Policy = Policy { require_pq: true };

/// The head of a pack that holds `segments` (name to JSON text), as body_pack.rs writes it: one reference per
/// segment in name order (which is the Merkle order of both content versions), sizes, SHA-256 and the Merkle root.
fn head_of(format: &str, created_at: i64, apps: &Value, app_fps: &Value, segments: &BTreeMap<String, String>) -> Value {
    let leaves: Vec<(String, [u8; 32])> = segments
        .iter()
        .map(|(n, t)| (n.clone(), sha256(t.as_bytes())))
        .collect();
    let refs: Vec<Value> = segments
        .iter()
        .zip(&leaves)
        .map(|((n, t), (_, h))| json!({"name": n, "bytes": t.len(), "sha256": hex(h)}))
        .collect();
    let mut head = json!({"format": format, "created_at": created_at, "apps": apps, "segments": refs,
        "merkle_scheme": bp::MERKLE_SCHEME, "merkle_root": hex(&bp::merkle_root(&leaves))});
    // The head of content version 1 has no fingerprints field at all.
    if app_fps.as_array().is_some_and(|a| !a.is_empty()) {
        head["app_fps"] = app_fps.clone();
    }
    head
}

/// Signs `head` with `k` (envelope v1: Ed25519 over the exact head text) and returns the pack.
fn sign_pack(k: &Ed25519KeyPair, head: &Value, segments: BTreeMap<String, String>) -> Pack {
    // Honest object heads are serialized through the same typed field order as the
    // production writer. Preserve malformed/array objects verbatim for refusal tests.
    let head = if head.is_object() {
        match serde_json::from_value::<bp::Head>(head.clone()) {
            Ok(parsed) => serde_json::to_string(&parsed).expect("canonical test head"),
            Err(_) => head.to_string(),
        }
    } else {
        head.to_string()
    };
    Pack {
        public_key: public(k),
        signature: sign_hex(k, head.as_bytes()),
        head,
        segments,
        pq_alg: None,
        pq_public_key: None,
        pq_signature: None,
    }
}

/// A skills segment with one skill of `app` that clicks `targets` in order (digest not checked by the commons).
fn skills_segment(app: &str, name: &str, targets: &[&str]) -> String {
    let steps: Vec<Value> = targets
        .iter()
        .enumerate()
        .map(|(i, t)| {
            json!({"action": {"kind": "click", "target": t}, "expect_from": format!("s{i}"),
                "expect_to": format!("s{}", i + 1), "param": null})
        })
        .collect();
    json!({"skills": [{"sha256": "0".repeat(64), "skill": {"app": app, "goal_state": "g", "name": name,
        "kind": "nexus-embodb-skill-v1", "params": [], "start_state": "s0", "steps": steps}}]})
    .to_string()
}

/// The bytes of a small valid pack by publisher `seed` (one skills segment).
fn small_pack(seed: u8, app: &str, name: &str) -> Vec<u8> {
    let segments: BTreeMap<String, String> = [(
        "skills".to_string(),
        skills_segment(app, name, &["button:File", "button:Save"]),
    )]
    .into();
    let head = head_of(bp::FORMAT_V1, T - 1000, &json!([app]), &json!([]), &segments);
    serde_json::to_vec(&sign_pack(&key(seed), &head, segments)).unwrap()
}

// ----------------------------------------------------------------------------------------------------- votes

/// The vote book of the model: pack id, then (voter key, app version), to (more successes than failures, time).
type ModelVotes = BTreeMap<String, BTreeMap<(String, String), (bool, i64)>>;

/// What serve_votes.rs must answer to `body` for pack `id`, written again from its documented rules (the order of
/// the checks is part of the contract: it decides which code a vote with several faults gets). `publishers` maps
/// the stored pack ids to their publisher keys. Changes `book` exactly when the vote is accepted.
fn model_vote(
    book: &mut ModelVotes,
    publishers: &BTreeMap<String, String>,
    id: &str,
    body: &[u8],
) -> Result<(), &'static str> {
    if body.len() > sv::MAX_VOTE_BYTES {
        return Err("bad_vote");
    }
    let v: sv::Vote = serde_json::from_slice(body).map_err(|_| "bad_vote")?;
    let version_ok = !v.app_version.is_empty()
        && v.app_version.len() <= 40
        && v.app_version.as_bytes()[0].is_ascii_alphanumeric()
        && v.app_version
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._+-".contains(&c));
    let counts_ok = v.ok <= sv::MAX_COUNT && v.fail <= sv::MAX_COUNT && v.ok + v.fail > 0;
    // 30 days back, 5 minutes ahead.
    let time_ok = v.signed_at >= T - 30 * 24 * 3600 * 1000 && v.signed_at <= T + 5 * 60 * 1000;
    if v.pack != id || !lower_hex(&v.pack, 64) || !version_ok || !counts_ok || !time_ok {
        return Err("bad_vote");
    }
    if !lower_hex(&v.voter, 64) || !lower_hex(&v.signature, 128) {
        return Err("bad_vote");
    }
    let raw = |s: &str| -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    };
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, raw(&v.voter))
        .verify(
            &sv::message(&v.pack, &v.app_version, v.ok, v.fail, v.signed_at),
            &raw(&v.signature),
        )
        .map_err(|_| "bad_vote")?;
    let publisher = publishers.get(&v.pack).ok_or("not_found")?;
    if *publisher == v.voter {
        return Err("own_pack");
    }
    let total: usize = book.values().map(BTreeMap::len).sum();
    let votes = book.entry(v.pack.clone()).or_default();
    let at = (v.voter.clone(), v.app_version.clone());
    match votes.get(&at) {
        Some((_, t)) if *t >= v.signed_at => return Err("stale_vote"),
        Some(_) => {}
        None => {
            let own: Vec<(i64, String)> = votes
                .iter()
                .filter(|((voter, _), _)| *voter == v.voter)
                .map(|((_, version), (_, t))| (*t, version.clone()))
                .collect();
            if own.len() == sv::MAX_VERSIONS {
                // One more version than a voter may hold: its own oldest vote goes, for a newer one only.
                let (oldest, version) = own.into_iter().min().unwrap();
                if v.signed_at <= oldest {
                    return Err("stale_vote");
                }
                votes.remove(&(v.voter.clone(), version));
            } else if votes.len() >= sv::MAX_VOTES_PACK || total >= sv::MAX_VOTES_TOTAL {
                return Err("limit_reached");
            }
        }
    }
    votes.insert(at, (v.ok > v.fail, v.signed_at));
    Ok(())
}

/// A sort key for app versions, written from the documented rule of `serve_votes::cmp_versions` without looking at
/// its code: before every step the two labels are told apart by how they go on (0 = a pre-release tag `-` plus a
/// letter, 1 = the label ends here, 2 = anything else), so a pre-release is older than its release and a label is
/// older than any longer one that starts with it. Then a run of digits compares by its length without leading zeros
/// and by its digits, and anything else by its first byte. Every digit run carries the same stand-in byte `b'5'`,
/// which answers like the real digit against any other byte, because no other byte lies between `0` and `9`. Labels
/// that are equal by all of this ("1.0" and "1.00") are decided by the label itself.
fn version_key(label: &str) -> (Vec<(u8, usize, String)>, String) {
    let mut parts: Vec<(u8, usize, String)> = Vec::new();
    let mut rest = label.as_bytes();
    loop {
        parts.push((
            match rest {
                [] => 1,
                [b'-', c, ..] if c.is_ascii_alphabetic() => 0,
                _ => 2,
            },
            0,
            String::new(),
        ));
        let Some(&first) = rest.first() else { break };
        if first.is_ascii_digit() {
            let end = rest.iter().position(|c| !c.is_ascii_digit()).unwrap_or(rest.len());
            let (run, tail) = rest.split_at(end);
            let n = &run[run.iter().take_while(|c| **c == b'0').count()..];
            parts.push((b'5', n.len(), String::from_utf8_lossy(n).into_owned()));
            rest = tail;
        } else {
            parts.push((first, 0, String::new()));
            rest = &rest[1..];
        }
    }
    (parts, label.to_string())
}

/// What a tally and a warning must say about the votes of one pack, computed voter by voter in whole numbers.
struct ModelCount {
    /// Version, to (worked, failed, weight in parts of one voice).
    versions: BTreeMap<String, (usize, usize, u128)>,
    reporters: usize,
    score: f64,
}

/// Counts `votes`. One voter is one voice, split evenly over the versions it holds votes on.
fn model_count(votes: &BTreeMap<(String, String), (bool, i64)>) -> ModelCount {
    // A voice in parts that every count of 1 to 32 versions divides.
    let voice = (1..=sv::MAX_VERSIONS as u128).fold(1u128, |l, n| {
        let (mut a, mut b) = (l, n);
        while b > 0 {
            (a, b) = (b, a % b);
        }
        l / a * n
    });
    let mut versions: BTreeMap<String, (usize, usize, u128)> = BTreeMap::new();
    let (mut voices, mut reporters) = (0.0f64, 0);
    let voters: BTreeSet<&String> = votes.keys().map(|k| &k.0).collect();
    for voter in voters {
        let own: Vec<(&String, bool)> = votes
            .iter()
            .filter(|((k, _), _)| k == voter)
            .map(|((_, version), (good, _))| (version, *good))
            .collect();
        for (version, good) in &own {
            let e = versions.entry((*version).clone()).or_default();
            e.0 += usize::from(*good);
            e.1 += usize::from(!*good);
            e.2 += voice / own.len() as u128;
        }
        voices += own.iter().filter(|x| x.1).count() as f64 / own.len() as f64;
        reporters += 1;
    }
    // The Wilson lower bound at 95 % over the voters.
    let score = if reporters == 0 {
        0.0
    } else {
        let (n, z) = (reporters as f64, 1.96f64);
        let p = voices / n;
        ((p + z * z / (2.0 * n) - z * (p * (1.0 - p) / n + z * z / (4.0 * n * n)).sqrt()) / (1.0 + z * z / n)).max(0.0)
    };
    ModelCount {
        versions,
        reporters,
        score,
    }
}

/// At most 32 of `versions`: the ones with the most weight, the newer of two with the same; oldest first.
fn model_listed(versions: Vec<(&String, u128)>) -> Vec<String> {
    let mut l: Vec<_> = versions.into_iter().map(|(v, w)| (w, version_key(v))).collect();
    l.sort();
    let mut l: Vec<_> = l.into_iter().rev().take(sv::MAX_VERSIONS).map(|x| x.1).collect();
    l.sort();
    l.into_iter().map(|k| k.1).collect()
}

/// The warnings for a vote book at `k`: per pack the newest version that at least `k` voters reported on, at least
/// half of them failing, while the pack worked for somebody on another version.
fn model_warnings(book: &ModelVotes, k: usize) -> Vec<(String, String, usize, f64, Vec<String>)> {
    let mut out = Vec::new();
    for (id, votes) in book {
        let versions = model_count(votes).versions;
        let worked = |besides: &str| -> Vec<(&String, u128)> {
            versions
                .iter()
                .filter(|(v, c)| v.as_str() != besides && c.0 > 0)
                .map(|(v, c)| (v, c.2))
                .collect()
        };
        let newest = versions
            .iter()
            .filter(|(v, c)| c.0 + c.1 >= k && c.1 >= c.0 && !worked(v).is_empty())
            .max_by_key(|(v, _)| version_key(v));
        if let Some((v, c)) = newest {
            let share = c.1 as f64 / (c.0 + c.1) as f64;
            out.push((id.clone(), v.clone(), c.0 + c.1, share, model_listed(worked(v))));
        }
    }
    out
}

#[test]
fn fuzz_votes_match_an_independent_model() {
    let d = tmp("votes");
    // Two packs by two publishers; the voters include both publishers (a publisher may vote for the OTHER pack).
    let mut publishers: BTreeMap<String, String> = BTreeMap::new();
    for (seed, app) in [(1u8, "ed"), (2u8, "calc")] {
        let (s, _) = serve_packs::publish(&d, &small_pack(seed, app, "save-as"), OFF).unwrap();
        publishers.insert(s.sha256, s.publisher);
    }
    let ids: Vec<String> = publishers.keys().cloned().collect();
    let unknown_id = hex(&leaf("no-such-pack", 0));
    let voters: Vec<Ed25519KeyPair> = [1u8, 2, 11, 12, 13, 14, 15, 16].iter().map(|s| key(*s)).collect();
    let voter_keys: Vec<String> = voters.iter().map(public).collect();
    // Versions, plus some labels that are none.
    let mut versions: Vec<String> = (0..36).map(|i| format!("1.{i}")).collect();
    versions.extend(["1.00", "10.0", "9.4", "v2", "2.0-beta"].map(String::from));
    versions.extend(["", "-1", "1 0", "v/1", &"9".repeat(41)].map(String::from));
    let mut book = ModelVotes::new();
    let (mut accepted, mut by_code): (usize, BTreeMap<&str, usize>) = (0, BTreeMap::new());
    let (mut warned, mut gave_way, mut unlisted) = (0, 0, 0);
    let mut clock = T - 3_600_000;
    run("votes", iters(1500), |r| {
        let id = r.pick(&ids).clone();
        // Mostly a vote for the pack it is posted to; sometimes for the other pack or for one that is not stored.
        let pack = match r.below(20) {
            0 => r.pick(&ids).clone(),
            1 | 2 => unknown_id.clone(),
            _ => id.clone(),
        };
        let post_to = if pack == unknown_id && r.chance(70) {
            unknown_id.clone()
        } else {
            id.clone()
        };
        // SECURITY: two of the voters are loud: they name more made-up versions than one voter may hold (32).
        let loud = r.chance(25);
        // Half of the other votes are about three versions, so that versions gather several voters (warnings need 3).
        let version = if loud {
            format!("7.{}", r.below(70))
        } else if r.chance(50) {
            format!("2.{}", 8 + r.below(3))
        } else {
            r.pick(&versions).clone()
        };
        let count = |r: &mut Rng| {
            if r.chance(4) {
                *r.pick(&[1001, u32::MAX])
            } else {
                *r.pick(&[0u32, 1, 2, 5, 1000])
            }
        };
        let (ok, fail) = (count(r), count(r));
        clock += 1;
        let signed_at = match r.below(24) {
            0 => T - 31 * 24 * 3600 * 1000,
            1 => T + 6 * 60 * 1000,
            2 => T - 29 * 24 * 3600 * 1000,
            // An old vote sent again later: seconds old, or older than everything this voter still has.
            3 => clock - 1000,
            4 => T - 3_600_000 - 1000,
            _ => clock,
        };
        let voter = if loud { &voters[2 + r.below(2)] } else { r.pick(&voters) };
        let mut vote = serde_json::to_value(sv::sign(voter, &pack, &version, ok, fail, signed_at)).unwrap();
        let bytes = match r.below(10) {
            0 => {
                mutate_json(r, &mut vote);
                vote.to_string().into_bytes()
            }
            1 => mutate(r, vote.to_string().as_bytes()),
            _ => vote.to_string().into_bytes(),
        };
        let held = book.get(&post_to).map_or(0, BTreeMap::len);
        let known = |b: &ModelVotes| b.get(&post_to).map(|v| v.keys().cloned().collect::<BTreeSet<_>>());
        let before = known(&book);
        let expected = model_vote(&mut book, &publishers, &post_to, &bytes);
        let got = sv::record(&d, &post_to, &bytes, T);
        assert_eq!(
            got.as_ref().map(|_| ()).map_err(|e| *e),
            expected,
            "vote {}",
            String::from_utf8_lossy(&bytes)
        );
        *by_code.entry(expected.err().unwrap_or("ok")).or_default() += 1;
        if let Ok(tally) = got {
            accepted += 1;
            // A vote that replaced another version's: the count stays, and one of this voter's own votes is gone.
            gave_way += usize::from(book[&post_to].len() == held && known(&book) != before);
            // The tally is the model's: one vote per (voter, version), the newest, and one voice per voter.
            let m = model_count(&book[&post_to]);
            let listed = model_listed(m.versions.iter().map(|(v, c)| (v, c.2)).collect());
            let want: Vec<(String, usize, usize)> = listed
                .into_iter()
                .map(|v| (v.clone(), m.versions[&v].0, m.versions[&v].1))
                .collect();
            let (o, f) = m.versions.values().fold((0, 0), |a, c| (a.0 + c.0, a.1 + c.1));
            assert_eq!((tally.ok_votes, tally.fail_votes, tally.reporters), (o, f, m.reporters));
            assert_eq!(tally.versions, want);
            assert_eq!(tally.more_versions, m.versions.len() - want.len());
            assert!(tally.versions.len() <= sv::MAX_VERSIONS && m.reporters <= voters.len());
            unlisted += usize::from(tally.more_versions > 0);
            // Rounded to three places: a sum that lands on the edge may round either way.
            assert!(
                (tally.score - m.score).abs() <= 0.000_501,
                "score {} instead of {}",
                tally.score,
                m.score
            );
            // Also as `main` checked it before this merge: the labels that are plain numbers come in rising
            // order, whatever else is listed between them.
            let plain = |v: &str| -> Option<Vec<u64>> {
                let digits = |p: &&str| p.bytes().all(|b| b.is_ascii_digit());
                v.split('.').map(|p| Some(p).filter(digits)?.parse().ok()).collect()
            };
            let numbers: Vec<Vec<u64>> = tally.versions.iter().filter_map(|v| plain(&v.0)).collect();
            assert!(numbers.is_sorted(), "{:?}", tally.versions);
            assert_eq!(sv::tally(&d, &post_to), Ok(tally));
            // The warnings are the model's too, at the smallest k and at one that few versions reach.
            let sizes: &[usize] = if r.chance(25) { &[3, 5] } else { &[] };
            for k in sizes.iter().copied() {
                let got: Vec<_> = sv::warnings(&d, None, k)
                    .unwrap()
                    .into_iter()
                    .map(|w| (w.pack, w.app_version, w.reporters, w.fail_share, w.worked_on))
                    .collect();
                let want = model_warnings(&book, k);
                assert_eq!(got.len(), want.len());
                for (g, w) in got.iter().zip(&want) {
                    assert_eq!((&g.0, &g.1, g.2, &g.4), (&w.0, &w.1, w.2, &w.4));
                    assert!((g.3 - w.3).abs() <= 0.000_501, "share {} instead of {}", g.3, w.3);
                }
                warned += got.len();
            }
        }
    });
    // SECURITY: answers hold counts, never who voted (CWE-359), and no warning below 3 reporters (k-anonymity).
    let warnings = sv::warnings(&d, None, 0).unwrap();
    let mut shown = serde_json::to_string(&warnings).unwrap();
    for id in &ids {
        shown.push_str(&serde_json::to_string(&sv::tally(&d, id).unwrap()).unwrap());
    }
    assert!(
        !voter_keys.iter().any(|k| shown.contains(k.as_str())),
        "an answer names a voter"
    );
    for w in &warnings {
        assert!(w.reporters >= sv::MIN_WARN_K && w.fail_share >= 0.5 && !w.worked_on.is_empty());
        assert!(ids.contains(&w.pack));
    }
    // The harness reached every answer of the route.
    for code in ["ok", "bad_vote", "not_found", "own_pack", "stale_vote"] {
        reach(
            1500,
            by_code.get(code).copied().unwrap_or(0) > 0,
            &format!("no vote answered {code}: {by_code:?}"),
        );
    }
    reach(
        1500,
        warned > 20 && gave_way > 20 && unlisted > 20,
        &format!("{warned} warnings, {gave_way} votes gave way, {unlisted} tallies with unlisted versions"),
    );
    eprintln!(
        "vote fuzz: {accepted} accepted ({gave_way} in place of the voter's oldest), {warned} warnings compared, \
         {unlisted} tallies with more versions than they list, answers {by_code:?}"
    );
    let _ = std::fs::remove_dir_all(&d);
}

// ------------------------------------------------------------------------------------------ packs into a body

/// A window with buttons, as an agent reports a screen.
fn screen(title: &str, buttons: &[&str]) -> UiNode {
    let node = |role: &str, name: &str| UiNode {
        role: role.into(),
        name: Some(name.into()),
        children: vec![],
        focusable: None,
    };
    UiNode {
        children: buttons.iter().map(|b| node("button", b)).collect(),
        ..node("window", title)
    }
}

/// The five screens of the "save as" route the committed pack vector was exported from (title, buttons).
const SCREENS: [(&str, &[&str]); 5] = [
    ("Home", &["File"]),
    ("Home", &["File", "Save As"]),
    ("Save As", &["Name"]),
    ("Save As", &["Name", "Save"]),
    ("Saved", &[]),
];
/// The four actions between them (kind, target).
const ROUTE: [(&str, &str); 4] = [
    ("click", "button:File"),
    ("click", "button:Save As"),
    ("type", "edit:Name"),
    ("key", "enter"),
];

/// Walks the route `times` times in `app`: the body's OWN experience. Returns the five state ids in route order
/// (for app "ed" they are the ids of the pack vector; the import test asserts that).
fn learn(b: &mut Body, app: &str, times: usize) -> Vec<String> {
    let ids: Vec<String> = SCREENS
        .iter()
        .map(|(t, bt)| b.observe_tree(app, &screen(t, bt)).unwrap().id)
        .collect();
    for _ in 0..times {
        for (k, (kind, target)) in ROUTE.iter().enumerate() {
            let a = Action {
                kind: (*kind).into(),
                target: (*target).into(),
            };
            b.record(&ids[k], &a, &ids[k + 1], true).unwrap();
        }
    }
    ids
}

/// The digest `Skills::parse_import` expects for a skill body: SHA-256 over the canonical JSON of the TYPED content,
/// which is what a correct exporter writes, and so what a hostile one writes too. `None` when the body is not that
/// shape at all (the import then refuses it before it looks at the digest).
fn skill_digest(body: &Value) -> Option<String> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Typed {
        kind: String,
        name: String,
        app: String,
        start_state: String,
        goal_state: String,
        steps: Vec<bs::SkillStep>,
        params: Vec<String>,
        #[serde(default)]
        intent: Option<String>,
    }
    let t: Typed = serde_json::from_value(body.clone()).ok()?;
    let mut canon = json!({"kind": t.kind, "name": t.name, "app": t.app, "start_state": t.start_state,
        "goal_state": t.goal_state, "steps": t.steps, "params": t.params});
    if let Some(i) = &t.intent {
        canon["intent"] = json!(i);
    }
    Some(hex(&sha256(bs::canonical(&canon).as_bytes())))
}

/// Actions a shared skill or atlas may hold (kind, target).
const GOOD_ACTS: &[(&str, &str)] = &[
    ("click", "button:File"),
    ("click", "button:Save As"),
    ("type", "edit:Name"),
    ("key", "enter"),
    ("scroll", "list:Files"),
    ("click", "button:Open"),
    ("open", "calc"),
];
/// Actions a rule must refuse: an unknown kind, a `|` or a control character in the target, and targets that name
/// an irreversible action (ENW-12: a shared skill with one is skipped, an atlas edge with one is left out).
const BAD_ACTS: &[(&str, &str)] = &[
    ("press", "button:File"),
    ("click", "a|b"),
    ("key", "\u{7}"),
    ("click", "button:Delete file"),
    ("click", "menu:File/menuitem:Send"),
];

/// A skill export as a hostile but authentic publisher may write it: a walk over `pool` states with actions from
/// both lists, parameters that fit their steps or do not, and (nearly always) the digest a correct exporter
/// computes for exactly this content, so only the checks behind the digest can refuse it.
fn odd_skill(r: &mut Rng, pool: &[String]) -> Value {
    let name = if r.chance(8) {
        (*r.pick(&["bad name", "", "a/b"])).to_string()
    } else {
        (*r.pick(&["save-as", "mine", "peer-a", "peer-b", "peer-c"])).to_string()
    };
    let app = *r.pick(&["ed", "ed", "ed", "ed", "ed", "ed", "ed", "ed", "calc", "nope"]);
    // No step at all and more steps than a skill may have are the two ends of the length rule.
    let n = match r.below(40) {
        0 => 0,
        1 => bs::MAX_STEPS + 1,
        _ => 1 + r.below(5),
    };
    let start = r.pick(pool).clone();
    let (mut at, mut steps, mut params) = (start.clone(), Vec::new(), Vec::new());
    for _ in 0..n {
        let to = r.pick(pool).clone();
        let (kind, target) = if r.chance(6) {
            *r.pick(BAD_ACTS)
        } else {
            *r.pick(GOOD_ACTS)
        };
        let param = if kind == "type" && !r.chance(5) {
            params.push(format!("text_{}", params.len() + 1));
            json!(params[params.len() - 1])
        } else if r.chance(2) {
            // A parameter the skill does not declare, or one on a step that types nothing.
            json!("text_9")
        } else {
            Value::Null
        };
        // A broken chain: the step does not start where the one before ended.
        let from = if r.chance(3) { r.pick(pool).clone() } else { at.clone() };
        steps.push(
            json!({"action": {"kind": kind, "target": target}, "expect_from": from, "expect_to": to, "param": param}),
        );
        at = to;
    }
    let mut body = json!({"kind": bs::EXPORT_KIND, "name": name, "app": app, "start_state": start, "goal_state": at,
        "steps": steps, "params": params});
    if r.chance(15) {
        body["intent"] = json!(*r.pick(&["print", "create_file", "navigate", "pay"]));
    }
    if r.chance(6) {
        mutate_json(r, &mut body);
    }
    let digest = if r.chance(4) {
        "0".repeat(64)
    } else {
        skill_digest(&body).unwrap_or_default()
    };
    json!({"skill": body, "sha256": digest})
}

/// An atlas segment as a hostile but authentic publisher may write it: states the body knows (`ed`, `calc`) and
/// states it does not (`fresh`), in the right app or grafted onto another one, with sources, sizes, labels, actions
/// and counts from lists that hold the allowed values and the ones each rule must refuse.
fn odd_atlas(r: &mut Rng, ed: &[String], calc: &[String], fresh: &[String]) -> Value {
    let mut cand: Vec<(&String, &str)> = ed
        .iter()
        .chain(fresh)
        .map(|i| (i, "ed"))
        .chain(calc.iter().take(2).map(|i| (i, "calc")))
        .collect();
    if r.chance(6) {
        // SECURITY: the graft (CWE-345): an id this body may hold for app "calc", claimed for app "ed".
        cand.push((&calc[2], "ed"));
    }
    let (mut states, mut chosen) = (Vec::new(), Vec::new());
    for _ in 0..r.below(cand.len().min(7) + 1) {
        let (id, app) = cand.swap_remove(r.below(cand.len()));
        let (source, dhash) = match r.below(40) {
            0 => ("pixels", Value::Null),
            1 => ("tree", json!(7)),
            2 => ("audio", Value::Null),
            3..=5 => ("pixels", json!(r.next() as i64)),
            _ => ("tree", Value::Null),
        };
        let nodes = if r.chance(3) {
            *r.pick(&[-1i64, 20_001])
        } else {
            *r.pick(&[0i64, 1, 3, 20_000])
        };
        let label = match r.below(30) {
            0 => json!(""),
            1 => json!("l".repeat(129)),
            2 => json!("bell\u{7}"),
            3..=8 => json!(*r.pick(&["home", "saved", "start", "save dialog"])),
            _ => Value::Null,
        };
        let id = if r.chance(2) {
            id.to_ascii_uppercase()
        } else {
            id.clone()
        };
        states.push(json!({"id": id, "app": app, "source": source, "dhash": dhash, "nodes": nodes, "label": label}));
        chosen.push(id);
    }
    if !states.is_empty() && r.chance(4) {
        // The same id twice.
        states.push(states[0].clone());
    }
    let mut edges = Vec::new();
    if !chosen.is_empty() {
        for _ in 0..r.below(7) {
            let from = r.pick(&chosen).clone();
            // Nearly always an end the segment itself lists; else one it does not.
            let to = if r.chance(4) {
                r.pick(fresh).clone()
            } else {
                r.pick(&chosen).clone()
            };
            let (kind, target) = match r.below(100) {
                0..=7 => *r.pick(BAD_ACTS),
                // Well formed, but a step that cannot be undone: left out of the map, the rest of the pack counts.
                8..=17 => *r.pick(&BAD_ACTS[3..]),
                _ => *r.pick(GOOD_ACTS),
            };
            let count = |r: &mut Rng| {
                if r.chance(3) {
                    -1
                } else {
                    *r.pick(&[0i64, 1, 3, 4, 1000, i64::MAX])
                }
            };
            let (ok, fail) = (count(r), count(r));
            edges.push(json!({"from": from, "action": format!("{kind}|{target}"), "to": to, "ok": ok, "fail": fail}));
        }
    }
    json!({"states": states, "edges": edges})
}

/// Everything the public API shows of a body's atlas and skills for `apps`. A reader that replays the files must
/// show the same text as the writer that holds them in memory.
fn shown(b: &Body, apps: &[String]) -> String {
    let (a, lib) = (b.atlas().unwrap(), b.skills().unwrap());
    let stats = a.stats();
    let (mut out, mut states) = (vec![json!(stats)], 0);
    for app in apps {
        for id in a.states_of(app) {
            let steps = a.affordances(&id);
            let counts: Vec<(u64, u64)> = steps
                .iter()
                .map(|s| a.edge_counts(&s.from, &s.action, &s.to).unwrap())
                .collect();
            out.push(json!([a.info(&id, false), steps, counts]));
            states += 1;
        }
        out.push(json!(a.labels(app)));
    }
    // Nothing hides outside the listed apps.
    assert_eq!(states, stats.states, "a state of an app outside {apps:?}");
    let skills: Vec<Value> = lib
        .list(None)
        .iter()
        .map(|s| json!([s, lib.is_peer(&s.name)]))
        .collect();
    out.push(json!(skills));
    Value::Array(out).to_string()
}

/// True when `text` holds an e-mail sign or a run of six or more digits (spaces, dots, slashes and dashes do not
/// break a run; `{vault:...}` handles do not count): the test's own reading of the recipe privacy rule (CWE-359).
fn has_values(text: &str) -> bool {
    let mut plain = String::new();
    let mut rest = text;
    while let Some(i) = rest.find("{vault:") {
        plain.push_str(&rest[..i]);
        rest = rest[i..].find('}').map_or("", |e| &rest[i + e + 1..]);
    }
    plain.push_str(rest);
    let mut run = 0;
    for c in plain.chars() {
        if c.is_ascii_digit() {
            run += 1;
            if run >= 6 {
                return true;
            }
        } else if !matches!(c, ' ' | '-' | '.' | '/') {
            run = 0;
        }
    }
    text.contains('@')
}

#[test]
fn fuzz_pack_imports_keep_the_body_sound_and_its_own_knowledge_apart() {
    let root = tmp("pack-import");
    let vectors: Value = serde_json::from_str(include_str!("data/nxdb-pack-vectors.json")).unwrap();
    let v2: Value = serde_json::from_str(include_str!("data/embodb-pack-v2-vector.json")).unwrap();
    let seg = |v: &Value, name: &str| v["segments"][name].as_str().unwrap().to_string();
    let (vec_atlas, vec_skills) = (seg(&vectors["ed25519"], "atlas"), seg(&vectors["ed25519"], "skills"));
    let v2_head: Value = serde_json::from_str(v2["head"].as_str().unwrap()).unwrap();
    // Three bodies to import into: an empty one; one that walked the vector's route ITSELF (the same screens, so
    // the same state ids), labelled one screen, compiled a skill and knows a second app; and one whose own skill
    // has the name of the vector's skill.
    let templates: Vec<PathBuf> = ["empty", "own", "named"]
        .iter()
        .map(|n| root.join(format!("t-{n}")))
        .collect();
    let (mut ed, mut calc) = (Vec::new(), Vec::new());
    for (i, t) in templates.iter().enumerate() {
        let mut b = Body::create(t).unwrap();
        if i > 0 {
            ed = learn(&mut b, "ed", 3);
            calc = learn(&mut b, "calc", 2);
            b.label(&ed[0], "home").unwrap();
            b.skill_compile(if i == 1 { "mine" } else { "save-as" }, &ed[0], &ed[4], 2)
                .unwrap();
        }
        b.close().unwrap();
    }
    // The premise of the "own" bodies: the vector's skill walks exactly the states they walked.
    let vec_skill: Value = serde_json::from_str(&vec_skills).unwrap();
    assert_eq!(vec_skill["skills"][0]["skill"]["start_state"], json!(ed[0]));
    assert_eq!(vec_skill["skills"][0]["skill"]["goal_state"], json!(ed[4]));
    let fresh: Vec<String> = (0..4).map(|i| hex(&leaf("state", i))[..32].to_string()).collect();
    // Skills walk mostly the vector's states, sometimes one this body may not know or one of another app.
    let mut pool: Vec<String> = ed.iter().cycle().take(20).cloned().collect();
    pool.extend([fresh[0].clone(), fresh[1].clone(), calc[0].clone()]);
    let (publisher, stranger) = (key(21), key(22));
    let trusted = vec![public(&publisher)];
    let apps: Vec<String> = ["ed", "calc", "forms", "notepad"].map(String::from).to_vec();
    // What the body would publish under its OWN key: its states and edges, with or without labels, and its skills.
    let own = |b: &Body, labels: bool| {
        let opt = bp::ExportOptions {
            include_labels: labels,
            created_at: Some(T),
            ..Default::default()
        };
        bp::export(b, &apps, opt, &key(9), None).unwrap().segments
    };
    let scratch = root.join("scratch");
    let mut live: Option<Body> = None;
    let (mut writes, mut accepted, mut with_atlas, mut kept_local, mut labels_added, mut skills_added) =
        (0, 0, 0, 0, 0, 0);
    let (mut named_by_peer, mut edges_refused) = (0, 0);
    let (mut skips, mut errors): (BTreeMap<String, usize>, BTreeMap<String, usize>) = Default::default();
    run("pack-import", iters(600), |r| {
        // A body lives through up to three imports that wrote something (a peer's data on top of a peer's data),
        // then a fresh copy of a template takes its place.
        if live.is_none() || writes >= 3 {
            drop(live.take());
            let _ = std::fs::remove_dir_all(&scratch);
            copy_dir(r.pick(&templates), &scratch);
            live = Some(Body::open_rw(&scratch).unwrap());
            writes = 0;
        }
        let b = live.as_mut().unwrap();

        // ---- The pack of a hostile but authentic publisher.
        let second = r.chance(20);
        let mut segments: BTreeMap<String, String> = BTreeMap::new();
        let changed = |r: &mut Rng, text: &str| {
            let mut v: Value = serde_json::from_str(text).unwrap();
            mutate_json(r, &mut v);
            v.to_string()
        };
        if r.chance(80) {
            let text = match r.below(10) {
                0..=2 => vec_atlas.clone(),
                3 | 4 => changed(r, &vec_atlas),
                _ => odd_atlas(r, &ed, &calc, &fresh).to_string(),
            };
            segments.insert("atlas".into(), text);
        }
        if r.chance(80) {
            let text = match r.below(10) {
                0..=2 => vec_skills.clone(),
                3 => changed(r, &vec_skills),
                _ => {
                    let skills: Vec<Value> = (0..r.below(4)).map(|_| odd_skill(r, &pool)).collect();
                    json!({ "skills": skills }).to_string()
                }
            };
            segments.insert("skills".into(), text);
        }
        if second {
            for name in ["recipes", "sounds", "vocal"] {
                if r.chance(70) {
                    let text = seg(&v2, name);
                    segments.insert(name.into(), if r.chance(30) { changed(r, &text) } else { text });
                }
            }
        }
        if segments.is_empty() {
            segments.insert("skills".into(), vec_skills.clone());
        }
        let mut head_apps = match r.below(20) {
            0 => vec!["calc"],
            1..=5 => vec!["ed", "calc"],
            _ => vec!["ed"],
        };
        let (format, fps) = if second {
            head_apps.extend(["forms", "notepad"]);
            (
                bp::FORMAT_V2,
                if r.chance(60) {
                    v2_head["app_fps"].clone()
                } else {
                    json!([])
                },
            )
        } else {
            (bp::FORMAT_V1, json!([]))
        };
        // SECURITY: a head stamped in the future is refused (the year 2100 here).
        let created_at = if r.chance(3) { 4_102_444_800_000 } else { T };
        let mut head = head_of(format, created_at, &json!(head_apps), &fps, &segments);
        if r.chance(8) {
            mutate_json(r, &mut head);
        }
        let signer = if r.chance(5) { &stranger } else { &publisher };
        let mut pack = sign_pack(signer, &head, segments);
        // Anyone on the wire: one change after the signature was made.
        let damaged = r.chance(6);
        if damaged {
            match r.below(3) {
                0 => pack.head.push(' '),
                1 => pack.segments.values_mut().next().unwrap().push(' '),
                _ => {
                    let other = if pack.signature.starts_with('0') { "1" } else { "0" };
                    pack.signature.replace_range(0..1, other);
                }
            }
        }
        let only: Option<Vec<String>> = match r.below(12) {
            0 => Some(vec!["atlas".into()]),
            1 => Some(vec!["skills".into()]),
            _ => None,
        };

        // ---- The body before the import.
        let (own0, own0_labels, seq0) = (own(b, false), own(b, true), b.status().unwrap().seq);
        // The pack's edges with the counts this body holds for them now (`None`: it does not know the edge).
        type Edge = (String, Action, String, i64, i64, Option<(u64, u64)>);
        let mut edges0: Vec<Edge> = Vec::new();
        let atlas_value: Value = pack
            .segments
            .get("atlas")
            .and_then(|t| serde_json::from_str(t).ok())
            .unwrap_or(Value::Null);
        for e in atlas_value["edges"].as_array().map_or(&[][..], Vec::as_slice) {
            let (Some(from), Some(action), Some(to)) = (e["from"].as_str(), e["action"].as_str(), e["to"].as_str())
            else {
                continue;
            };
            let (Some(ok), Some(fail)) = (e["ok"].as_i64(), e["fail"].as_i64()) else {
                continue;
            };
            let act = Action::from_key(action);
            let a = b.atlas().unwrap();
            let known = a.affordances(from).iter().any(|s| s.action == act && s.to == to);
            let was = known.then(|| a.edge_counts(from, &act, to).unwrap());
            edges0.push((from.into(), act, to.into(), ok, fail, was));
        }

        let got = bp::import(b, &pack, &trusted, None, only.as_deref(), OFF);

        // ---- What must hold afterwards.
        let seq1 = b.status().unwrap().seq;
        // SECURITY: a pack that is not what its publisher signed, or of a publisher this body does not list, is
        // refused (CWE-347, NIST AC-3).
        if damaged || !std::ptr::eq(signer, &publisher) {
            assert!(got.is_err(), "a damaged or untrusted pack was imported");
        }
        // SECURITY: a refused pack leaves no record behind: there is no half import (NIST SI-7).
        if let Err(code) = &got {
            assert_eq!(seq1, seq0, "the refused import ({code}) wrote a record");
            *errors.entry(code.clone()).or_default() += 1;
        }
        if seq1 != seq0 {
            writes += 1;
            // SECURITY: the hash-chained journal and the checkpoint verify after every import (NIST SI-7, AU-10).
            Body::verify(&scratch).unwrap();
        }
        // SECURITY: what the writer holds in memory is what the files say: a reader that replays them sees the
        // same atlas and skills, also after a refusal (a refused record must not stay behind in memory).
        assert_eq!(
            shown(b, &apps),
            shown(&Body::open(&scratch).unwrap(), &apps),
            "memory and journal differ after {got:?}"
        );
        // SECURITY: nothing of a peer is published again under this body's key (EMB-15, CWE-345), and what the body
        // learned itself is as it was: the pack it would publish is the pack it would have published before.
        assert_eq!(own(b, false), own0, "an import changed what this body publishes");
        // With labels it is the same pack but for one documented thing: a pack may NAME a screen this body walked
        // and never named, and that name then goes out with the body's labels (see the limits in the docs).
        let (now_l, then_l) = (own(b, true), own0_labels);
        assert_eq!(now_l["skills"], then_l["skills"]);
        let states = |m: &BTreeMap<String, String>| serde_json::from_str::<Value>(&m["atlas"]).unwrap();
        let (mut now_a, then_a) = (states(&now_l), states(&then_l));
        for (n, t) in now_a["states"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .zip(then_a["states"].as_array().unwrap())
        {
            if t["label"].is_null() && !n["label"].is_null() {
                named_by_peer += 1;
                n["label"] = Value::Null;
            }
        }
        assert_eq!(
            now_a, then_a,
            "an import changed a label the person gave, or what this body publishes"
        );

        let Ok(rep) = got else { return };
        accepted += 1;
        assert_eq!((rep.publisher.as_str(), rep.post_quantum), (trusted[0].as_str(), false));
        let (a, lib) = (b.atlas().unwrap(), b.skills().unwrap());
        // SECURITY: every skill a pack added is marked as a peer's, belongs to an app the signed head names, walks
        // states this atlas knows, and has no step that pays, sends, publishes or deletes (ENW-12, OWASP LLM06).
        for name in &rep.skills_added {
            let s = lib.get(name).expect("an added skill is listed");
            assert!(lib.is_peer(name), "the pack's skill {name} is not marked as a peer's");
            assert!(
                bs::check_name(name).is_ok()
                    && (1..=bs::MAX_STEPS).contains(&s.steps.len())
                    && s.params.len() <= bs::MAX_PARAMS
            );
            assert!(
                head["apps"].as_array().is_some_and(|l| l.contains(&json!(s.app))),
                "skill of an app the head does not name"
            );
            assert_eq!(a.app_of(&s.start_state), Some(s.app.as_str()));
            assert_eq!((s.ok, s.fail), (0, 0));
            for st in &s.steps {
                assert!(
                    !bp::target_irreversible(&st.action.target),
                    "an irreversible step was imported: {}",
                    st.action.target
                );
                assert!(
                    st.action.key().is_ok() && a.app_of(&st.expect_from).is_some() && a.app_of(&st.expect_to).is_some()
                );
            }
        }
        skills_added += rep.skills_added.len();
        for (_, code) in &rep.skills_skipped {
            *skips.entry(code.clone()).or_default() += 1;
        }
        // SECURITY: an edge this body already knew keeps its counts; a new one has the peer's counts capped, so a
        // peer's word never reads as proven experience (nexus-embodb PEER_COUNT_CAP). A new edge whose action sends,
        // pays, publishes or deletes is left out and counted (ENW-12, OWASP LLM06): no plan can lead over it.
        if let Some(pi) = &rep.atlas {
            with_atlas += usize::from(pi.states_added + pi.edges_added > 0);
            kept_local += usize::from(pi.edges_kept_local > 0);
            labels_added += pi.labels_added;
            let final_step = |e: &&Edge| bp::target_irreversible(&e.1.target);
            assert_eq!(pi.edges_refused, edges0.iter().filter(final_step).count());
            edges_refused += pi.edges_refused;
            let mut first: BTreeSet<(String, String, String)> = BTreeSet::new();
            for (from, act, to, ok, fail, was) in &edges0 {
                if !first.insert((from.clone(), act.key().unwrap(), to.clone())) {
                    continue;
                }
                let cap = |n: &i64| (*n as u64).min(nxdb::body_atlas::PEER_COUNT_CAP);
                let refused = bp::target_irreversible(&act.target);
                let new = if refused { (0, 0) } else { (cap(ok), cap(fail)) };
                assert_eq!(
                    a.edge_counts(from, act, to).unwrap(),
                    was.unwrap_or(new),
                    "edge {from} {act:?} {to}"
                );
                assert!(
                    !refused || was.is_some() || !a.affordances(from).iter().any(|s| s.action == *act && s.to == *to),
                    "a peer's final step is offered"
                );
            }
        }
        // SECURITY: an accepted recipe holds no values (CWE-359), and the report counts what the pack holds.
        if let Some(t) = pack.segments.get("recipes") {
            let v: Value = serde_json::from_str(t).unwrap();
            let recipes = v["recipes"].as_array().unwrap();
            assert_eq!(rep.v2.recipes, recipes.len());
            for rec in recipes {
                let texts = rec["steps"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|s| &s["text"])
                    .chain([&rec["title"]]);
                for text in texts {
                    assert!(
                        !has_values(text.as_str().unwrap()),
                        "a recipe with values was accepted: {text}"
                    );
                }
            }
        }
    });
    drop(live);
    let counts = format!(
        "{accepted} accepted ({with_atlas} added states or edges, {kept_local} met edges the body knew, \
         {labels_added} labels, {skills_added} skills, {edges_refused} final steps left out of the map), skipped \
         skills {skips:?}, refused packs {errors:?}; \
         {named_by_peer} sightings of a peer's name on a screen the body walked itself"
    );
    // The harness reached the accepting paths and every kind of refusal it aims at.
    let seen = |m: &BTreeMap<String, usize>, code: &str| m.get(code).copied().unwrap_or(0);
    reach(
        600,
        accepted > 100
            && with_atlas > 10
            && kept_local > 30
            && labels_added > 0
            && skills_added > 20
            && edges_refused > 0,
        &counts,
    );
    for (code, least) in [
        ("irreversible_step", 0),
        ("skill_exists", 10),
        ("unknown_state", 10),
        ("digest_mismatch", 0),
    ] {
        reach(
            600,
            seen(&skips, code) > least,
            &format!("few skills skipped as {code}: {counts}"),
        );
    }
    reach(
        600,
        seen(&errors, "bad_pack") > 100 && seen(&errors, "untrusted_publisher") > 10,
        &counts,
    );
    eprintln!("pack import fuzz: {counts}");
    let _ = std::fs::remove_dir_all(&root);
}

// ---------------------------------------------------------------------------------- pack commons and consensus

/// One skill or recipe of a pack as the consensus rule sees it: recipe or skill, app, name, and the steps, each
/// as the fields the rule compares and the text an answer shows.
type ModelItem = (bool, String, String, Vec<(Vec<String>, String)>);

/// What the test knows about a pack it published: who, when, and its items with their app fingerprint.
struct ModelPack {
    publisher: String,
    created_at: i64,
    items: Vec<(ModelItem, String)>,
}

/// The text a consensus answer shows for a step: at most 160 bytes, cut at a character, control characters shown
/// as spaces (the test's own reading of the rule, CWE-117).
fn show_text(s: &str) -> String {
    let (mut used, mut out) = (0, String::new());
    for c in s.chars() {
        if used + c.len_utf8() > 160 {
            break;
        }
        used += c.len_utf8();
        out.push(if c.is_control() { ' ' } else { c });
    }
    out
}

/// One row of a skills segment as the commons reads it (a click per target; the digest is not checked there), and
/// what the consensus rule compares for it.
fn commons_skill(app: &str, name: &str, targets: &[String]) -> (Value, ModelItem) {
    let (mut steps, mut model) = (Vec::new(), Vec::new());
    for (i, t) in targets.iter().enumerate() {
        let (from, to) = (format!("s{i}"), format!("s{}", i + 1));
        steps.push(
            json!({"action": {"kind": "click", "target": t}, "expect_from": from, "expect_to": to, "param": null}),
        );
        model.push((
            vec!["skill".into(), "click".into(), t.clone(), from, to],
            show_text(&format!("click {t}")),
        ));
    }
    let row = json!({"sha256": "0".repeat(64), "skill": {"app": app, "goal_state": "g", "name": name,
        "kind": bs::EXPORT_KIND, "params": [], "start_state": "s0", "steps": steps}});
    (row, (false, app.into(), name.into(), model))
}

/// One recipe of app "forms" with `steps` (text, needed document kinds, checkpoint), and what the rule compares.
fn commons_recipe(name: &str, steps: &[(&str, &[&str], bool)]) -> (Value, ModelItem) {
    let (mut rows, mut model) = (Vec::new(), Vec::new());
    for (text, needs, checkpoint) in steps {
        rows.push(json!({"text": text, "needs": needs, "checkpoint": checkpoint}));
        let mut sorted = needs.to_vec();
        sorted.sort_unstable();
        let cp = if *checkpoint { "1" } else { "0" };
        model.push((
            vec!["recipe".into(), (*text).into(), sorted.join(","), cp.into()],
            show_text(text),
        ));
    }
    let row = json!({"name": name, "title": "Renew a library card", "app": "forms",
        "doc_kinds": ["proof-of-address", "library-card"], "steps": rows, "contributors": 5});
    (row, (true, "forms".into(), name.into(), model))
}

/// Publishes `bytes` to the commons at `root` and checks the answer against the files and against `stored`, the
/// test's own list of what that commons accepted.
fn published(
    root: &Path,
    bytes: &[u8],
    stored: &mut BTreeMap<String, Vec<u8>>,
) -> Result<serve_packs::PackSummary, &'static str> {
    let id = hex(&sha256(bytes));
    match serve_packs::publish(root, bytes, OFF) {
        Ok((s, duplicate)) => {
            assert_eq!((s.sha256.as_str(), duplicate), (id.as_str(), stored.contains_key(&id)));
            stored.insert(id.clone(), bytes.to_vec());
            // SECURITY: what the commons accepted it also lists and serves, byte for byte (NIST SI-7). A pack that
            // is stored but never listed would take room and votes could never reach it.
            // (The message names the id only: a hostile summary can be megabytes long.)
            assert!(
                serve_packs::summary(root, &id).as_ref() == Some(&s),
                "accepted pack {id} has no readable summary"
            );
            assert_eq!(serve_packs::get(root, &id).as_deref(), Ok(bytes));
            // SECURITY: the listing shows only app ids from the allow-list (CWE-20), never free text of a publisher.
            assert!(
                (1..=64).contains(&s.apps.len()) && s.apps.iter().all(|a| nxdb::body_atlas::check_app(a).is_ok()),
                "apps {:?}",
                s.apps
            );
            assert!(!s.segments.is_empty() && s.publisher.len() == 64 && s.bytes == bytes.len() as u64);
            // SECURITY: the commons hands out only what a reader who trusts the publisher can verify in full: no
            // recipe with values and no voice item without the speaker's consent is served to others (CWE-359).
            let p: Pack = serde_json::from_slice(bytes).unwrap();
            let read = bp::verify(&p, std::slice::from_ref(&s.publisher), None, OFF);
            assert!(read.is_ok(), "the commons accepted a pack a reader refuses: {read:?}");
            Ok(s)
        }
        Err(code) => {
            // A refused pack is not stored (unless the same bytes were accepted before, which cannot be refused).
            assert!(
                !stored.contains_key(&id) && serve_packs::get(root, &id).is_err(),
                "refused ({code}) but stored"
            );
            assert!(
                code.len() <= 40 && code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
                "code {code:?}"
            );
            Err(code)
        }
    }
}

/// Compares a consensus answer with the test's own reading of the rule over `packs`: per (app, name, app
/// fingerprint) the newest pack of each publisher counts (the smaller id when two have the same time); a group is
/// listed from `k` publishers; it is agreed when `k` of them published the same whole list, and then the answer
/// shows such a list and names a pack that holds it.
fn check_consensus(entries: &[sc::Entry], packs: &BTreeMap<String, ModelPack>, recipes: bool, k: usize) {
    type Steps = Vec<(Vec<String>, String)>;
    // Publisher key to (time, pack id, steps): the newest pack of each publisher.
    type Newest<'a> = BTreeMap<&'a str, (i64, &'a str, &'a Steps)>;
    let mut groups: BTreeMap<(&str, &str, &str), Newest<'_>> = BTreeMap::new();
    for (id, p) in packs {
        for ((rec, app, name, steps), fp) in &p.items {
            if *rec != recipes {
                continue;
            }
            let g = groups.entry((app, name, fp)).or_default();
            if g.get(p.publisher.as_str()).is_none_or(|old| old.0 < p.created_at) {
                g.insert(&p.publisher, (p.created_at, id, steps));
            }
        }
    }
    // SECURITY: nothing below k publishers is listed (k-anonymity, CWE-359), and nothing at or above k is hidden.
    groups.retain(|_, g| g.len() >= k);
    let listed: Vec<(&str, &str, &str)> = entries
        .iter()
        .map(|e| (e.app.as_str(), e.name.as_str(), e.app_fp.as_deref().unwrap_or("")))
        .collect();
    assert_eq!(
        listed.iter().collect::<BTreeSet<_>>(),
        groups.keys().collect::<BTreeSet<_>>()
    );
    assert_eq!(listed.len(), groups.len(), "an entry twice");
    for (e, key) in entries.iter().zip(&listed) {
        let g = &groups[key];
        let mut lists: BTreeMap<&Steps, Vec<&str>> = BTreeMap::new();
        for (_, id, steps) in g.values() {
            lists.entry(steps).or_default().push(id);
        }
        let top = lists.values().map(Vec::len).max().unwrap();
        assert_eq!((e.publishers, e.k, e.agreed), (g.len(), k, top >= k), "{key:?}");
        assert!(e.steps.len() <= sc::MAX_STEPS);
        let shown: Vec<&str> = e.steps.iter().map(|s| s.step.as_str()).collect();
        let whole = lists.iter().find(|(steps, ids)| {
            ids.len() == top
                && steps.iter().map(|s| s.1.as_str()).eq(shown.iter().copied())
                && e.pack.as_deref().is_none_or(|p| ids.contains(&p))
        });
        if e.agreed {
            // The answer is a list that k publishers published WHOLE, and the pack it names holds that list.
            assert!(
                whole.is_some() && e.pack.is_some() && e.agreeing == top,
                "{key:?}: {shown:?}"
            );
        } else {
            assert!(e.pack.is_none() && e.agreeing < k);
        }
        for (i, s) in e.steps.iter().enumerate() {
            assert!(
                s.n == i + 1
                    && s.of == g.len()
                    && s.agree <= s.of
                    && s.agreed == (s.agree >= k)
                    && s.disputed != s.agreed
            );
            // SECURITY: shown text is cut and has no control characters (CWE-117).
            assert!(s.step.len() <= 160 && !s.step.chars().any(char::is_control));
            if let (true, Some((steps, _))) = (e.agreed, whole) {
                let same = g
                    .values()
                    .filter(|(_, _, l)| l.get(i).is_some_and(|x| x.0 == steps[i].0))
                    .count();
                assert_eq!(s.agree, same, "{key:?} step {i}");
            }
        }
    }
}

#[test]
fn fuzz_pack_commons_lists_what_it_stores_and_agrees_on_whole_lists() {
    let (wild, clean) = (tmp("commons-wild"), tmp("commons-clean"));
    let vectors: Value = serde_json::from_str(include_str!("data/nxdb-pack-vectors.json")).unwrap();
    let v2: Value = serde_json::from_str(include_str!("data/embodb-pack-v2-vector.json")).unwrap();
    let mut stored: BTreeMap<String, Vec<u8>> = BTreeMap::new();

    // ---- 1. Anyone on the wire: the three committed packs (Ed25519, hybrid with ML-DSA-65, content v2) with byte
    // damage, read as a reader with the publisher on its list reads them, and offered to the commons.
    let seeds: Vec<(Vec<u8>, Pack)> = [&vectors["ed25519"], &vectors["hybrid"], &v2]
        .iter()
        .map(|v| serde_json::from_value::<Pack>((*v).clone()).unwrap())
        .map(|p| (serde_json::to_vec(&p).unwrap(), p))
        .collect();
    let (mut verified, mut verified_pq) = (0, 0);
    run("commons-bytes", iters(500), |r| {
        let (bytes, orig) = r.pick(&seeds);
        let m = match r.below(10) {
            // The honest file, and the same pack with one segment left out (a subset is allowed).
            0 => bytes.clone(),
            1 => {
                let mut p = orig.clone();
                let name = p.segments.keys().nth(r.below(p.segments.len())).unwrap().clone();
                p.segments.remove(&name);
                serde_json::to_vec(&p).unwrap()
            }
            _ => mutate(r, bytes),
        };
        if let Ok(p) = serde_json::from_slice::<Pack>(&m) {
            let trusted = [orig.public_key.clone()];
            // SECURITY: whatever a reader accepts is the head the publisher signed and segments that head names,
            // byte for byte (CWE-345, CWE-347).
            if bp::verify(&p, &trusted, None, OFF).is_ok() {
                assert_eq!(p.head, orig.head);
                assert!(p.segments.iter().all(|(n, t)| orig.segments.get(n) == Some(t)));
                assert!(p.public_key.eq_ignore_ascii_case(&orig.public_key));
                verified += 1;
            }
            // SECURITY: no downgrade (CWE-757): with the post-quantum signature required, only a pack that still
            // carries the publisher's whole hybrid envelope passes.
            if bp::verify(&p, &trusted, None, ON).is_ok() {
                assert!(orig.pq_signature.is_some());
                assert_eq!(
                    (&p.pq_alg, &p.pq_public_key, &p.pq_signature),
                    (&orig.pq_alg, &orig.pq_public_key, &orig.pq_signature)
                );
                verified_pq += 1;
            }
        }
        let _ = published(&wild, &m, &mut stored);
    });
    reach(
        500,
        verified > 20 && verified_pq > 5,
        &format!("{verified} verified, {verified_pq} with the hybrid envelope"),
    );

    // ---- 2. Hostile but authentic publishers at the commons, and an honest crowd for the consensus rule.
    let keys: Vec<Ed25519KeyPair> = (31u8..=38).map(key).collect();
    let key_text: Vec<String> = keys.iter().map(public).collect();
    let long = format!("menu:{}", "\u{e9}".repeat(100));
    let lists: Vec<Vec<String>> = [
        vec!["button:File", "button:Save As", "edit:Name"],
        vec!["button:File", "button:Save"],
        vec!["button:File", "button:Save As", "edit:Name", "button:OK"],
        vec![long.as_str(), "tab\tkey"],
    ]
    .iter()
    .map(|l| l.iter().map(|t| t.to_string()).collect())
    .collect();
    type RecipeSteps = &'static [(&'static str, &'static [&'static str], bool)];
    let recipe_lists: [RecipeSteps; 2] = [
        &[
            ("Open the renewal form", &[], false),
            (
                "Fill the street with {vault:address.home.street}",
                &["proof-of-address"],
                false,
            ),
            (
                "Check the summary with the person before sending",
                &["library-card"],
                true,
            ),
        ],
        &[
            ("Open the renewal form", &[], false),
            (
                "Check the summary with the person before sending",
                &["library-card", "proof-of-address"],
                true,
            ),
        ],
    ];
    let fp = json!([{"app": "forms", "version_label": "3.1", "kind": "package-id", "value": "org.example.forms_3.1"}]);
    let mut model: BTreeMap<String, ModelPack> = BTreeMap::new();
    let mut clean_stored: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut index = sc::Index::default();
    let (mut round, mut agreed_seen, mut disputed_seen) = (0usize, 0usize, 0usize);
    let mut answers: BTreeMap<&str, usize> = BTreeMap::new();
    run("commons", iters(500), |r| {
        round += 1;
        let who = r.below(keys.len());
        // Most publishers agree on the first list; the others keep the rule honest.
        let variant = |r: &mut Rng| *r.pick(&[0usize, 0, 0, 0, 0, 1, 1, 2, 3]);
        let (mut rows, mut items) = (Vec::new(), Vec::new());
        let mut apps: BTreeSet<&str> = BTreeSet::new();
        for (app, name) in [("ed", "save-as"), ("calc", "save-as"), ("ed", "open")] {
            if r.chance(45) {
                let (row, item) = commons_skill(app, name, &lists[variant(r)]);
                rows.push(row);
                items.push(item);
                apps.insert(app);
            }
        }
        let mut segments: BTreeMap<String, String> = BTreeMap::new();
        if !rows.is_empty() {
            segments.insert("skills".into(), json!({ "skills": rows }).to_string());
        }
        let with_recipe = rows.is_empty() || r.chance(30);
        let mut fps = json!([]);
        if with_recipe {
            let (row, item) = commons_recipe("renew-library-card", recipe_lists[r.below(2)]);
            segments.insert("recipes".into(), json!({ "recipes": [row] }).to_string());
            items.push(item);
            apps.insert("forms");
            if r.chance(40) {
                fps = fp.clone();
            }
        }
        let format = if with_recipe { bp::FORMAT_V2 } else { bp::FORMAT_V1 };
        // A few close times, so "the newest pack of a publisher" and equal times both happen.
        let created_at = T - 1000 * r.below(4) as i64;
        let app_list: Vec<&str> = apps.iter().copied().collect();
        let fp_text = fps[0]["value"]
            .as_str()
            .map_or(String::new(), |v| format!("package-id:{v}"));

        // The honest crowd: published as it is, and known to the model.
        if r.chance(55) {
            let head = head_of(format, created_at, &json!(app_list), &fps, &segments);
            let bytes = serde_json::to_vec(&sign_pack(&keys[who], &head, segments)).unwrap();
            let s = published(&clean, &bytes, &mut clean_stored).expect("an honest pack is accepted");
            let items = items
                .into_iter()
                .map(|i| {
                    let f = if i.1 == "forms" { fp_text.clone() } else { String::new() };
                    (i, f)
                })
                .collect();
            model.insert(
                s.sha256,
                ModelPack {
                    publisher: key_text[who].clone(),
                    created_at,
                    items,
                },
            );
        } else {
            // The hostile publisher: one thing a rule must refuse (or nothing), then its own valid signature.
            let hostile = r.below(12);
            let mut head_apps = json!(app_list);
            match hostile {
                // SECURITY: app ids are an allow-list (CWE-20): a huge one would make a summary the commons
                // cannot read back, an odd one would put a publisher's free text into every listing.
                0 => head_apps = json!(["a".repeat(70_000)]),
                1 => head_apps = json!((0..64).map(|i| format!("{i}{}", "b".repeat(2_000))).collect::<Vec<_>>()),
                2 => head_apps = json!([*r.pick(&["", "ed\u{7}", "../x", "ed app", "\u{202e}de"])]),
                // SECURITY: ENW-12: no shared skill with a step that deletes, pays, sends or publishes.
                3 => {
                    let (row, _) = commons_skill(
                        "ed",
                        "tidy",
                        &["button:File".to_string(), "button:Delete all".to_string()],
                    );
                    // Only this segment, so that this rule is the one that has to refuse the pack.
                    segments = BTreeMap::from([("skills".into(), json!({ "skills": [row] }).to_string())]);
                    head_apps = json!(["ed"]);
                }
                // SECURITY: a recipe is steps, never a person's values (CWE-359).
                4 => {
                    let text = *r.pick(&[
                        "Call 555 123 4567 and ask",
                        "Write to desk@example.org",
                        "Card 4111-1111-1111-1111",
                    ]);
                    let (row, _) = commons_recipe("renew-library-card", &[(text, &[], false)]);
                    segments.insert("recipes".into(), json!({ "recipes": [row] }).to_string());
                }
                // SECURITY: a sound made from a voice needs the speaker's signed consent to be shared (AC-3).
                5 => {
                    segments.insert(
                        "sounds".into(),
                        json!({"events": [{"label": "hello", "masks": [1, 2], "voice_derived": true}]}).to_string(),
                    );
                }
                6 => {
                    let name = segments.keys().next().unwrap().clone();
                    let mut v: Value = serde_json::from_str(&segments[&name]).unwrap();
                    mutate_json(r, &mut v);
                    segments.insert(name, v.to_string());
                }
                _ => {}
            }
            let has_v2 = segments.keys().any(|n| n != "skills");
            let format = if has_v2 { bp::FORMAT_V2 } else { format };
            if has_v2 && head_apps == json!(app_list) && !apps.contains("forms") {
                head_apps = json!(app_list.iter().copied().chain(["forms"]).collect::<Vec<_>>());
            }
            let mut head = head_of(
                format,
                if hostile == 7 { 4_102_444_800_000 } else { created_at },
                &head_apps,
                &fps,
                &segments,
            );
            if hostile == 8 {
                mutate_json(r, &mut head);
            }
            let mut pack = sign_pack(&keys[who], &head, segments);
            if hostile == 9 {
                pack.head.push(' ');
            }
            let bytes = if hostile == 10 {
                let mut v = serde_json::to_value(&pack).unwrap();
                mutate_json(r, &mut v);
                v.to_string().into_bytes()
            } else {
                serde_json::to_vec(&pack).unwrap()
            };
            let got = published(&wild, &bytes, &mut stored);
            // The rules a hostile publisher's own signature cannot get around.
            if matches!(hostile, 0..=5 | 7 | 9) {
                assert!(got.is_err(), "hostile pack {hostile} was accepted");
            }
            *answers.entry(got.err().unwrap_or("ok")).or_default() += 1;
        }

        // The consensus answers against the model, as the crowd grows.
        if round % 40 == 0 || round == iters(500) {
            for (kind, recipes) in [(sc::Kind::Skills, false), (sc::Kind::Recipes, true)] {
                for k in [0, 4] {
                    let entries = index.consensus(&clean, kind, None, None, k).unwrap();
                    check_consensus(&entries, &model, recipes, k.max(3));
                    // The index kept between requests answers as one built now.
                    assert_eq!(
                        entries,
                        sc::Index::default().consensus(&clean, kind, None, None, k).unwrap()
                    );
                    // SECURITY: an answer says how many publishers, never who (CWE-359).
                    let text = serde_json::to_string(&entries).unwrap();
                    assert!(
                        !key_text.iter().any(|key| text.contains(key.as_str())),
                        "an answer names a publisher"
                    );
                    agreed_seen += entries.iter().filter(|e| e.agreed).count();
                    disputed_seen += entries.iter().filter(|e| !e.agreed).count();
                }
            }
        }
    });
    // The listing, page by page, is what the commons accepted: nothing more, nothing less.
    for (root, kept) in [(&wild, &stored), (&clean, &clean_stored)] {
        let (mut ids, mut after): (Vec<String>, Option<String>) = (Vec::new(), None);
        loop {
            let (page, next) = serve_packs::list(root, after.as_deref(), 7);
            ids.extend(page.into_iter().map(|s| s.sha256));
            match next {
                Some(n) => after = Some(n),
                None => break,
            }
        }
        assert_eq!(ids, kept.keys().cloned().collect::<Vec<_>>());
    }
    for code in [
        "ok",
        "bad_pack",
        "irreversible_step",
        "recipe_has_values_or_bad_step",
        "needs_consent",
    ] {
        reach(
            500,
            answers.get(code).copied().unwrap_or(0) > 0,
            &format!("no hostile pack answered {code}: {answers:?}"),
        );
    }
    reach(
        500,
        agreed_seen > 5 && disputed_seen > 0,
        &format!("{agreed_seen} agreed and {disputed_seen} disputed entries"),
    );
    eprintln!(
        "commons fuzz: {verified} damaged vectors still verified ({verified_pq} with the hybrid envelope), {} + {} packs stored, \
         hostile answers {answers:?}, consensus entries seen: {agreed_seen} agreed, {disputed_seen} not",
        stored.len(),
        clean_stored.len()
    );
    let _ = std::fs::remove_dir_all(&wild);
    let _ = std::fs::remove_dir_all(&clean);
}

// ------------------------------------------------------------------------------------------- skill exports

/// Controls an executor may report as visible when a step's control is missing: near names, other roles, and
/// names that mean an irreversible action.
const VISIBLE: &[&str] = &[
    "button:File",
    "button:Files",
    "button:Save As...",
    "button:Save as",
    "edit:Name",
    "edit:File name",
    "list:Files",
    "button:Open",
    "button:Delete file",
    "menu:File/menuitem:Send",
    "button:Save and send",
];

/// The app a body's atlas holds a state id for, if any.
fn app_of(b: &Body, id: &str) -> Option<String> {
    b.atlas().unwrap().app_of(id).map(str::to_string)
}

/// A skill export file is a parser of its own (`nxdb body skill import`, the MCP tool, each row of a pack's
/// skills segment). Whatever the file says, the body either refuses it whole and writes nothing, or stores exactly
/// the typed content (the digest of what it exports again is the digest it was given) and can run it: every run
/// ends in "done" or "diverged" within the skill's own number of steps, counts once, and the text typed in a run
/// never reaches a file of the body (CWE-359).
#[test]
fn fuzz_skill_exports_are_stored_as_written_and_run_to_an_end() {
    let dir = tmp("skill-exports");
    let body_dir = dir.join("body");
    let mut b = Body::create(&body_dir).unwrap();
    let ed = learn(&mut b, "ed", 3);
    let calc = learn(&mut b, "calc", 2);
    let unknown = "f".repeat(32);
    let pool: Vec<String> = ed.iter().chain(&calc).cloned().chain([unknown.clone()]).collect();
    let vectors: Value = serde_json::from_str(include_str!("data/nxdb-pack-vectors.json")).unwrap();
    let rows: Value = serde_json::from_str(vectors["ed25519"]["segments"]["skills"].as_str().unwrap()).unwrap();
    let base = rows["skills"][0].clone();
    assert_eq!(
        skill_digest(&base["skill"]).as_deref(),
        base["sha256"].as_str(),
        "the test's digest is the exporter's"
    );

    // What the test expects the body to hold at the end: name -> (peer, runs done, runs failed).
    let mut kept: BTreeMap<String, (bool, u64, u64)> = BTreeMap::new();
    let mut answers: BTreeMap<String, usize> = BTreeMap::new();
    let (mut case, mut done, mut diverged, mut aborted, mut matched, mut typed) = (0usize, 0, 0, 0, 0, 0);
    let mut resumed = 0;
    run("skill-exports", iters(600), |r| {
        case += 1;
        let v = match r.below(10) {
            // An honest file: a part of the route this body walked, in either app, under a new name (or, now and
            // then, a name that may be taken).
            0..=3 => {
                let (app, ids) = if r.chance(70) { ("ed", &ed) } else { ("calc", &calc) };
                let from = r.below(4);
                let to = from + 1 + r.below(4 - from);
                let (mut steps, mut params) = (Vec::new(), Vec::new());
                for i in from..to {
                    let param = if ROUTE[i].0 == "type" {
                        params.push("text_1");
                        json!("text_1")
                    } else {
                        Value::Null
                    };
                    steps.push(
                        json!({"action": {"kind": ROUTE[i].0, "target": ROUTE[i].1}, "expect_from": ids[i],
                        "expect_to": ids[i + 1], "param": param}),
                    );
                }
                let name = if r.chance(12) {
                    (*r.pick(&["save-as", "mine"])).to_string()
                } else {
                    format!("part-{case}")
                };
                let body = json!({"kind": bs::EXPORT_KIND, "name": name, "app": app, "start_state": ids[from],
                    "goal_state": ids[to], "steps": steps, "params": params});
                json!({"sha256": skill_digest(&body).unwrap(), "skill": body})
            }
            // The committed vector's file.
            4 => base.clone(),
            // A changed skill with the digest a correct exporter gives it: only the rules behind the digest can
            // refuse it.
            5 | 6 => {
                let mut v = base.clone();
                mutate_json(r, &mut v["skill"]);
                if let (Some(d), false) = (skill_digest(&v["skill"]), r.chance(10)) {
                    v["sha256"] = json!(d);
                }
                v
            }
            // Any change to the file as a whole (the digest then protects the content).
            7 => {
                let mut v = base.clone();
                mutate_json(r, &mut v);
                v
            }
            _ => odd_skill(r, &pool),
        };
        let (seq, count, peer) = (b.status().unwrap().seq, b.skills().unwrap().len(), r.chance(50));
        let name = match b.skill_import(&v, peer) {
            Err(code) => {
                // SECURITY: a refused file writes nothing (fail closed), and the answer is a short fixed word.
                assert_eq!(
                    (b.status().unwrap().seq, b.skills().unwrap().len()),
                    (seq, count),
                    "{code}"
                );
                assert!(
                    code.len() <= 40 && code.bytes().all(|c| c.is_ascii_lowercase() || c == b'_'),
                    "code {code:?}"
                );
                *answers.entry(code).or_default() += 1;
                return;
            }
            Ok(name) => name,
        };
        *answers.entry("ok".into()).or_default() += 1;
        assert!(!kept.contains_key(&name), "{name} was stored twice");
        let s = b.skills().unwrap().get(&name).unwrap();
        // SECURITY: stored as written (NIST SI-7): the body exports the digest it was given, for the typed content.
        let out = b.skills().unwrap().export(&name).unwrap();
        assert_eq!(
            (&out["sha256"], skill_digest(&out["skill"]).as_deref()),
            (&v["sha256"], v["sha256"].as_str())
        );
        assert!(bs::check_name(&name).is_ok() && (s.ok, s.fail, b.skills().unwrap().is_peer(&name)) == (0, 0, peer));
        assert!((1..=bs::MAX_STEPS).contains(&s.steps.len()) && s.params.len() <= bs::MAX_PARAMS);
        assert_eq!(app_of(&b, &s.start_state).as_deref(), Some(s.app.as_str()));
        let mut at = s.start_state.clone();
        for st in &s.steps {
            assert!(st.expect_from == at && app_of(&b, &st.expect_to).is_some() && st.action.key().is_ok());
            assert!(st
                .param
                .as_ref()
                .is_none_or(|p| st.action.kind == "type" && s.params.contains(p)));
            at = st.expect_to.clone();
        }
        assert_eq!(at, s.goal_state);

        // ---- run it. Each parameter gets a text with a mark that must never be found in the body's files.
        let odd = ["", " line\nbreak", "\u{202e}rtl", "\u{1f600}"];
        let args: BTreeMap<String, String> = s
            .params
            .iter()
            .map(|p| (p.clone(), format!("TYPED-MARK-{case}-{p}{}", r.pick(&odd))))
            .collect();
        // Calls a rule refuses first: nothing starts.
        assert_eq!(b.skill_begin(&name, &unknown, args.clone()).unwrap_err(), "wrong_start");
        let mut bad = args.clone();
        bad.insert("text_99".into(), "x".into());
        assert_eq!(b.skill_begin(&name, &s.start_state, bad).unwrap_err(), "bad_argument");
        if let Some(p) = s.params.first() {
            let mut bad = args.clone();
            bad.remove(p);
            assert_eq!(
                b.skill_begin(&name, &s.start_state, bad).unwrap_err(),
                "missing_argument"
            );
            for text in ["nul\0byte".to_string(), "x".repeat(bs::MAX_ARGUMENT_BYTES + 1)] {
                let mut bad = args.clone();
                bad.insert(p.clone(), text);
                assert_eq!(b.skill_begin(&name, &s.start_state, bad).unwrap_err(), "bad_argument");
            }
        }
        let mut step = b.skill_begin(&name, &s.start_state, args.clone()).unwrap();
        let mut ended = None;
        // SECURITY: bounded (CWE-835): a run has exactly the skill's steps; one pass more would be a bug.
        for i in 0..s.steps.len() {
            let want = &s.steps[i];
            if r.chance(15) {
                // The agent starts over in the middle of the run (NXDB-70) and gets the same step again, unless the
                // step cannot be undone.
                match b.skill_resume(&step.run, &want.expect_from, args.clone()).unwrap() {
                    bs::RunStatus::Next(again) => {
                        assert_eq!(again.maybe_done, want.expect_from == want.expect_to);
                        step = bs::NextStep {
                            maybe_done: false,
                            ..again
                        };
                    }
                    bs::RunStatus::AskPerson(ask) => {
                        assert!(bp::target_irreversible(&want.action.target) && ask.index == i && ask.text.is_none());
                    }
                    other => panic!("{other:?}"),
                }
                resumed += 1;
            }
            assert_eq!(
                (step.index, step.of, &step.expect, &step.action),
                (i, s.steps.len(), &want.expect_to, &want.action)
            );
            let text = want.param.as_ref().map(|p| args[p].clone());
            assert_eq!(step.text, text);
            typed += usize::from(text.is_some());
            if r.chance(25) {
                // The control is missing: the resolver may offer a near name, never an irreversible one.
                let visible: Vec<String> = (0..r.below(6)).map(|_| r.pick(VISIBLE).to_string()).collect();
                match b.skill_resolve(&step.run, &visible) {
                    Ok((Resolution::Matched { target, .. }, next)) => {
                        assert!(
                            visible.contains(&target)
                                && !bp::target_irreversible(&target)
                                && !bp::target_irreversible(&want.action.target)
                        );
                        let next = next.expect("a match comes with the updated step");
                        assert_eq!(
                            (&next.action.target, &next.action.kind, &next.expect),
                            (&target, &want.action.kind, &want.expect_to)
                        );
                        // Only this run changed: the stored skill is as it was.
                        assert_eq!(b.skills().unwrap().get(&name).unwrap().steps, s.steps);
                        matched += 1;
                    }
                    Ok((_, next)) => assert!(next.is_none()),
                    Err(code) => assert!(["bad_control", "too_many_controls"].contains(&code.as_str()), "{code}"),
                }
            }
            if r.chance(4) {
                b.skill_abort(&step.run).unwrap();
                aborted += 1;
                ended = Some(false);
                break;
            }
            // The screen after the step: nearly always the expected one, else another known or unknown one.
            let seen = if r.chance(8) {
                r.pick(&pool).clone()
            } else {
                want.expect_to.clone()
            };
            // Both ways of reporting it give the same answer.
            let answer = if seen != want.expect_from && r.chance(20) {
                b.skill_resume(&step.run, &seen, args.clone())
            } else {
                b.skill_observe(&step.run, &seen)
            };
            match answer.unwrap() {
                bs::RunStatus::AskPerson(ask) => panic!("{ask:?}"),
                bs::RunStatus::Next(next) => {
                    assert!(seen == want.expect_to && i + 1 < s.steps.len() && next.run == step.run);
                    step = next;
                }
                bs::RunStatus::Done { run, skill } => {
                    assert!(seen == want.expect_to && i + 1 == s.steps.len() && run == step.run && skill == name);
                    done += 1;
                    ended = Some(true);
                    break;
                }
                bs::RunStatus::Diverged {
                    expected,
                    observed,
                    replan,
                    ..
                } => {
                    assert!(seen != want.expect_to && expected == want.expect_to && observed == seen);
                    // A new route is offered only from a screen the body knows, and it leads to the skill's goal.
                    if let Some(route) = replan {
                        assert!(app_of(&b, &seen).is_some() && route.steps.last().is_none_or(|l| l.to == s.goal_state));
                    }
                    diverged += 1;
                    ended = Some(false);
                    break;
                }
            }
        }
        let ok = ended.expect("the run ended within the skill's own steps");
        // The run is over and was counted once.
        assert_eq!(b.skill_observe(&step.run, &s.goal_state).unwrap_err(), "unknown_run");
        assert_eq!(b.skill_unfinished().unwrap(), []);
        let after = b.skills().unwrap().get(&name).unwrap();
        assert_eq!((after.ok, after.fail), (u64::from(ok), u64::from(!ok)));
        if r.chance(85) {
            b.skill_forget(&name).unwrap();
        } else {
            kept.insert(name, (peer, after.ok, after.fail));
        }
    });
    let want: Vec<(String, bool, u64, u64)> = kept
        .iter()
        .map(|(n, (p, ok, fail))| (n.clone(), *p, *ok, *fail))
        .collect();
    let held = |b: &Body| -> Vec<(String, bool, u64, u64)> {
        let lib = b.skills().unwrap();
        lib.list(None)
            .into_iter()
            .map(|s| (s.name.clone(), lib.is_peer(&s.name), s.ok, s.fail))
            .collect()
    };
    assert_eq!(held(&b), want);
    b.close().unwrap();
    // The files alone give the same skills, and the body verifies.
    nxdb::body::Body::verify(&body_dir).unwrap();
    assert_eq!(held(&Body::open(&body_dir).unwrap()), want);
    // SECURITY: no text typed in a run was written anywhere (CWE-359, CWE-532).
    let mut files = Vec::new();
    files_under(&body_dir, &mut files);
    for f in &files {
        let bytes = std::fs::read(f).unwrap();
        assert!(
            !bytes.windows(10).any(|w| w == b"TYPED-MARK"),
            "typed text found in {}",
            f.display()
        );
    }
    for code in [
        "ok",
        "bad_export",
        "digest_mismatch",
        "unknown_state",
        "skill_exists",
        "bad_name",
    ] {
        reach(
            600,
            answers.get(code).copied().unwrap_or(0) > 0,
            &format!("no import answered {code}: {answers:?}"),
        );
    }
    let counts = format!(
        "answers {answers:?}; runs: {done} done, {diverged} diverged, {aborted} aborted, {resumed} resumed, {matched} \
         missing controls matched, {typed} typed steps; {} skills kept, {} files scanned for typed text",
        kept.len(),
        files.len()
    );
    reach(
        600,
        done > 100 && diverged > 5 && aborted > 0 && resumed > 20 && matched > 3 && typed > 40 && files.len() > 2,
        &counts,
    );
    eprintln!("skill export fuzz: {counts}");
    let _ = std::fs::remove_dir_all(&dir);
}

// --------------------------------------------------------------------------- adverts and the body directory

/// The words an advert may use, written again from docs/features/embodied-network.md and the menus of P2P-AI's
/// `embodiedscope` (not read from body_directory.rs, so a word that slips into or out of a menu there is noticed).
const CAPABILITIES: &[&str] = &[
    "desktop.app",
    "browser.page",
    "document.edit",
    "files.organise",
    "phone.app",
    "device.print",
    "device.camera.capture",
    "robot.move",
    "rehearsal.vm",
];
const SANDBOXES: &[&str] = &["vm", "overlay", "container", "device_envelope"];
const OS_FAMILIES: &[&str] = &["windows", "macos", "linux", "android", "ios", "other"];
const DEVICE_KINDS: &[&str] = &[
    "camera",
    "microphone",
    "speaker",
    "printer",
    "scanner",
    "robot_arm",
    "phone",
    "display",
    "gpu",
    "keyboard_mouse",
];
const HOUR_MS: i64 = 3_600_000;

/// Exactly `n` lowercase hex digits.
fn lower_hex(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Ed25519 check with the key and the signature as lowercase hex of the exact lengths (ring directly, not the
/// crate's own helper).
fn sig_ok(key_hex: &str, msg: &[u8], sig_hex: &str) -> bool {
    if !lower_hex(key_hex, 64) || !lower_hex(sig_hex, 128) {
        return false;
    }
    let raw = |s: &str| -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    };
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, raw(key_hex))
        .verify(msg, &raw(sig_hex))
        .is_ok()
}

/// `s` is a word of `menu`, or such a word, a colon and a label of 1..=`max` characters `a-z 0-9 . _ -`. With
/// `bare` false the label is required.
fn menu_word(s: &str, menu: &[&str], bare: bool, max: usize) -> bool {
    match s.split_once(':') {
        None => bare && menu.contains(&s),
        Some((word, label)) => {
            menu.contains(&word)
                && (1..=max).contains(&label.len())
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
        }
    }
}

/// An app id as adverts and queries take it: 1..=64 of `A-Z a-z 0-9 . _ : -`.
fn app_word(s: &str) -> bool {
    (1..=64).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_alphanumeric() || b"._:-".contains(&c))
}

/// What the directory must make of an advert's signed text: the advert when every documented field rule holds.
/// The shape is read with the crate's own type (it refuses unknown and missing fields); the rules are written
/// again here.
fn model_advert(text: &str) -> Option<bd::Advert> {
    if text.len() > 8 * 1024 {
        return None;
    }
    let a: bd::Advert = serde_json::from_str(text).ok()?;
    // Sorted and without repeats.
    let ascending = |l: &[String]| l.windows(2).all(|w| w[0] < w[1]);
    // A life of 0 is a withdrawal; the longest life is 8 hours.
    let life = a.expires_at.checked_sub(a.issued_at)?;
    let ok = a.v == 1
        && lower_hex(&a.node_key, 64)
        && menu_word(&a.os, OS_FAMILIES, true, 24)
        && !a.capabilities.is_empty()
        && ascending(&a.capabilities)
        && a.capabilities.iter().all(|c| CAPABILITIES.contains(&c.as_str()))
        && !a.sandboxes.is_empty()
        && ascending(&a.sandboxes)
        && a.sandboxes.iter().all(|s| SANDBOXES.contains(&s.as_str()))
        && a.apps.len() <= 16
        && ascending(&a.apps)
        && a.apps.iter().all(|s| app_word(s))
        && a.devices.len() <= 16
        && ascending(&a.devices)
        && a.devices.iter().all(|s| menu_word(s, DEVICE_KINDS, false, 32))
        && a.issued_at > 0
        && (0..=8 * HOUR_MS).contains(&life);
    ok.then_some(a)
}

/// The model's directory: machine key to its newest accepted advert, the signed text and the signature.
type ModelDirectory = BTreeMap<String, (bd::Advert, String, String)>;

/// What `POST /v1/bodies` must answer to `body` at time `now`: the status and the error code ("" when accepted).
/// The order of the checks is part of the contract (it decides which code an advert with several faults gets).
/// Changes `held` exactly when the advert is accepted.
fn model_advertise(
    held: &mut ModelDirectory,
    revoked: &BTreeSet<String>,
    body: &[u8],
    now: i64,
) -> (u16, &'static str) {
    const BAD: (u16, &str) = (400, "bad_advert");
    let Ok(s) = serde_json::from_slice::<bd::SignedAdvert>(body) else {
        return BAD;
    };
    let Some(a) = model_advert(&s.advert) else {
        return BAD;
    };
    // SECURITY: only a machine can list itself: its own key signs the exact text (CWE-347).
    if !sig_ok(
        &a.node_key,
        format!("NXDB-BODY-ADVERT-V1\n{}", s.advert).as_bytes(),
        &s.sig,
    ) {
        return BAD;
    }
    // SECURITY: a key on the master's revocation list cannot advertise (EMB-47).
    if revoked.contains(&a.node_key) {
        return (403, "revoked");
    }
    // SECURITY: at most 5 minutes ahead of the server's clock and younger than the longest life. An older advert
    // could be a replay of one the directory no longer remembers (CWE-294).
    if a.issued_at > now + 5 * 60_000 || a.issued_at <= now - 8 * HOUR_MS {
        return BAD;
    }
    // SECURITY: newer than the held one, so neither an old advert nor a withdrawn one comes back (CWE-294).
    if held.get(&a.node_key).is_some_and(|h| h.0.issued_at >= a.issued_at) {
        return (409, "stale_advert");
    }
    held.insert(a.node_key.clone(), (a, s.advert, s.sig));
    (200, "")
}

/// A sorted pick of `min`..=3 different `words`.
fn some_of(r: &mut Rng, words: &[&str], min: usize) -> Vec<String> {
    let n = (min + r.below(4 - min)).min(words.len());
    let mut s = BTreeSet::new();
    while s.len() < n {
        s.insert((*r.pick(words)).to_string());
    }
    s.into_iter().collect()
}

/// One of `words`, or nothing (70 %): one part of a directory query.
fn maybe(r: &mut Rng, words: &[&str]) -> Option<String> {
    if r.chance(70) {
        None
    } else {
        Some((*r.pick(words)).to_string())
    }
}

/// Stores a revocation list of the master that revokes `keys`.
fn post_list(root: &Path, master: &Ed25519KeyPair, issued_at: i64, keys: &BTreeSet<String>) {
    let list = json!({"issued_at": issued_at, "keys": keys, "scopes": [], "v": 1}).to_string();
    let sig = sign_hex(master, format!("{}{list}", sw::REVOCATIONS_PREFIX).as_bytes());
    sw::post_revocations(
        root,
        json!({"list": list, "sig": sig}).to_string().as_bytes(),
        &public(master),
        // The server's clock: a list is posted the moment it is made.
        issued_at,
    )
    .unwrap();
}

#[test]
fn fuzz_adverts_are_listed_only_as_their_machines_signed_them() {
    let d = tmp("adverts");
    let book = se::Embodied::open(&d).unwrap();
    let master = key(9);
    let master_pk = public(&master);
    let machines: Vec<Ed25519KeyPair> = (60..66).map(key).collect();
    let mut held = ModelDirectory::new();
    let mut revoked: BTreeSet<String> = BTreeSet::new();
    let (mut now, mut list_time, mut case) = (T, T, 0usize);
    let mut answers: BTreeMap<&str, usize> = BTreeMap::new();
    let (mut lists, mut walks, mut rows_seen, mut hidden, mut bad_filters, mut withdrawn) =
        (0usize, 0usize, 0usize, 0usize, 0usize, 0usize);
    run("adverts", iters(700), |r| {
        case += 1;
        // Up to two minutes pass per case, about 12 hours in all, so lives of 8 hours end during the run.
        now += r.below(120_000) as i64;
        if r.chance(4) {
            // The master revokes up to two machines; a newer list replaces the one before.
            list_time += 1 + r.below(3) as i64;
            revoked = (0..r.below(3)).map(|_| public(r.pick(&machines))).collect();
            post_list(&d, &master, list_time, &revoked);
            lists += 1;
        }
        let k = r.pick(&machines);
        let held_at = held.get(&public(k)).map(|h| h.0.issued_at);
        let issued_at = match r.below(14) {
            // Ahead of the server's clock: allowed up to 5 minutes.
            0 => now + 4 * 60_000,
            1 => now + 6 * 60_000,
            // Exactly the longest life ago is too old; one millisecond later is not.
            2 => now - 8 * HOUR_MS,
            3 => now - 8 * HOUR_MS + 1,
            // The held advert's time again, or an older one: a replay.
            4 => held_at.unwrap_or(now),
            5 => held_at.map_or(now, |t| t - 1 - r.below(1000) as i64),
            _ => now - r.below(60_000) as i64,
        };
        let life = *r.pick(&[
            0i64,
            60_000,
            600_000,
            2 * HOUR_MS,
            8 * HOUR_MS,
            8 * HOUR_MS,
            8 * HOUR_MS + 1,
            -1,
        ]);
        let mut advert = json!({
            "v": 1,
            "node_key": public(k),
            "os": *r.pick(&["windows", "windows:11", "linux:rhel9", "macos", "other"]),
            "capabilities": some_of(r, CAPABILITIES, 1),
            "apps": some_of(r, &["autocad:2026", "blender:4.2", "notepad"], 0),
            "sandboxes": some_of(r, SANDBOXES, 1),
            "devices": some_of(r, &["camera:any", "display:uhd", "gpu:any", "printer:laser"], 0),
            "witness": r.chance(50),
            "issued_at": issued_at,
            "expires_at": issued_at + life,
        });
        // A hostile machine: the advert is changed BEFORE it is signed, so only the rules behind the signature can
        // refuse it.
        if r.chance(30) {
            mutate_json(r, &mut advert);
        }
        let text = advert.to_string();
        // Someone else signs: an attempt to list another person's machine.
        let signer = if r.chance(8) { r.pick(&machines) } else { k };
        let mut envelope = json!({"advert": text, "sig": sign_hex(signer, format!("{}{text}", bd::PREFIX).as_bytes())});
        let body = match r.below(12) {
            0 => {
                mutate_json(r, &mut envelope);
                envelope.to_string().into_bytes()
            }
            // Anyone on the wire.
            1 => mutate(r, envelope.to_string().as_bytes()),
            _ => envelope.to_string().into_bytes(),
        };
        let want = model_advertise(&mut held, &revoked, &body, now);
        let (status, v) = book.advertise(&d, Some(&master_pk), &body, now);
        assert_eq!(
            (status, v["error"].as_str().unwrap_or("")),
            want,
            "advert {}",
            String::from_utf8_lossy(&body)
        );
        if status == 200 {
            let s: bd::SignedAdvert = serde_json::from_slice(&body).unwrap();
            let a = model_advert(&s.advert).unwrap();
            assert_eq!(v, json!({"node_key": a.node_key, "expires_at": a.expires_at}));
            withdrawn += usize::from(a.expires_at == a.issued_at);
        } else {
            // SECURITY: a refusal is one short code: nothing of the request, the store or the server (CWE-209).
            assert_eq!(v, json!({"error": want.1}));
        }
        *answers.entry(if status == 200 { "ok" } else { want.1 }).or_default() += 1;
        if case % 3 != 0 {
            return;
        }
        // Who can do this? A word that is on no menu is an error, not an empty answer.
        let cap = maybe(r, &["desktop.app", "robot.move", "rehearsal.vm", "fly"]);
        let app = maybe(r, &["autocad", "autocad:2026", "notepad", "no such app"]);
        let os = maybe(r, &["windows", "windows:11", "linux", "amiga"]);
        let sandbox = maybe(r, &["vm", "container", "none"]);
        let device = maybe(r, &["display", "display:uhd", "printer", "toaster"]);
        let q = bd::Query {
            capability: cap.as_deref(),
            app: app.as_deref(),
            os: os.as_deref(),
            sandbox: sandbox.as_deref(),
            device: device.as_deref(),
        };
        let on_the_menus = cap.as_deref().is_none_or(|c| CAPABILITIES.contains(&c))
            && app.as_deref().is_none_or(app_word)
            && os.as_deref().is_none_or(|o| menu_word(o, OS_FAMILIES, true, 24))
            && sandbox.as_deref().is_none_or(|s| SANDBOXES.contains(&s))
            && device.as_deref().is_none_or(|x| menu_word(x, DEVICE_KINDS, true, 32));
        let limit = *r.pick(&[1usize, 2, 3, 200]);
        if !on_the_menus {
            assert_eq!(
                book.find(&d, Some(&master_pk), &q, None, limit, now),
                (400, json!({"error": "bad_filter"}))
            );
            bad_filters += 1;
            return;
        }
        // A word without a label finds every label (`autocad` finds `autocad:2026`).
        let fits = |have: &str, want: &Option<String>| {
            want.as_ref()
                .is_none_or(|w| have == w || have.starts_with(&format!("{w}:")))
        };
        let any = |l: &[String], want: &Option<String>| want.is_none() || l.iter().any(|h| fits(h, want));
        // SECURITY: only adverts that have not ended, of machines that are not revoked (CWE-294, EMB-47).
        let live = |key: &String, a: &bd::Advert| a.expires_at > now && !revoked.contains(key);
        let want: Vec<String> = held
            .iter()
            .filter(|(key, (a, _, _))| {
                live(key, a)
                    && any(&a.capabilities, &cap)
                    && any(&a.apps, &app)
                    && any(&a.sandboxes, &sandbox)
                    && any(&a.devices, &device)
                    && fits(&a.os, &os)
            })
            .map(|(key, _)| key.clone())
            .collect();
        hidden += held
            .iter()
            .filter(|(key, (a, _, _))| a.expires_at > now && revoked.contains(*key))
            .count();
        // Page by page, as a reader does.
        let (mut got, mut after, mut pages) = (Vec::new(), None::<String>, 0);
        loop {
            pages += 1;
            assert!(pages <= 8, "the pages do not end");
            let (status, v) = book.find(&d, Some(&master_pk), &q, after.as_deref(), limit, now);
            assert_eq!(status, 200, "{v}");
            let rows = v["bodies"].as_array().unwrap();
            assert!(rows.len() <= limit);
            for row in rows {
                // SECURITY: the server is not a trust anchor. A reader checks every advert itself, and it gets
                // exactly the text the machine signed last (CWE-345, CWE-347).
                let (text, sig) = (row["advert"].as_str().unwrap(), row["sig"].as_str().unwrap());
                let a = model_advert(text).expect("a listed advert is well formed");
                assert!(sig_ok(
                    &a.node_key,
                    format!("NXDB-BODY-ADVERT-V1\n{text}").as_bytes(),
                    sig
                ));
                let h = &held[&a.node_key];
                assert_eq!(
                    (text, sig),
                    (h.1.as_str(), h.2.as_str()),
                    "not the newest accepted advert"
                );
                assert_eq!(row["reputation"]["tasks"], 0);
                got.push(a.node_key);
            }
            match v["next"].as_str() {
                Some(n) => {
                    assert_eq!(got.last().map(String::as_str), Some(n));
                    after = Some(n.to_string());
                }
                None => break,
            }
        }
        assert_eq!(got, want, "query {q:?}, {limit} per page");
        rows_seen += got.len();
        walks += 1;
    });
    // Opened again from its files (every stored advert is verified again), the directory lists the same machines.
    drop(book);
    let again = se::Embodied::open(&d).unwrap();
    let (status, v) = again.find(&d, Some(&master_pk), &bd::Query::default(), None, 200, now);
    assert_eq!(status, 200);
    let listed: Vec<String> = v["bodies"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| model_advert(row["advert"].as_str().unwrap()).unwrap().node_key)
        .collect();
    let live: Vec<String> = held
        .iter()
        .filter(|(key, (a, _, _))| a.expires_at > now && !revoked.contains(*key))
        .map(|(key, _)| key.clone())
        .collect();
    assert_eq!(listed, live);
    drop(again);
    Body::verify(&d.join("embodied").join("directory")).unwrap();
    for code in ["ok", "bad_advert", "revoked", "stale_advert"] {
        reach(
            700,
            answers.get(code).copied().unwrap_or(0) > 0,
            &format!("no advert answered {code}: {answers:?}"),
        );
    }
    let counts = format!(
        "answers {answers:?}; {lists} revocation lists, {withdrawn} withdrawals, {walks} queries with {rows_seen} rows, \
         {hidden} live adverts hidden because their machine is revoked, {bad_filters} filters refused"
    );
    reach(
        700,
        lists > 3 && withdrawn > 3 && walks > 30 && rows_seen > 30 && hidden > 0 && bad_filters > 5,
        &counts,
    );
    eprintln!("advert fuzz: {counts}");
    let _ = std::fs::remove_dir_all(&d);
}

// ---------------------------------------------------------------------------------------- reputation events

/// One finished task in the model's book.
#[derive(Clone, Default)]
struct ModelOutcome {
    /// The receipt digest of a done task; none for a failed one.
    receipt: Option<String>,
    at_ms: i64,
    logged: bool,
    disputed: bool,
    /// Witness key to confirmed (true) or rejected (false).
    witnesses: BTreeMap<String, bool>,
}

/// The model's reputation book: (machine key, task id) to the task's outcome.
type ModelBook = BTreeMap<(String, String), ModelOutcome>;

/// What `POST /v1/reputation` must answer to `body` at time `now`: the status and the error code ("" when
/// accepted), written again from the documented rules (docs/features/embodied-network.md). The order of the
/// checks is part of the contract. `log` is the true receipt log, `witnessed` the sizes of the heads the server
/// holds, `log_key_set` whether a receipt-log key is pinned. Changes `book` exactly when a fact is added.
///
/// Not modelled: the caps of 512 outcomes per machine and 200,000 in all (the test stays far below them).
fn model_event(
    book: &mut ModelBook,
    log: &Tree,
    witnessed: &[u64],
    log_key_set: bool,
    body: &[u8],
    now: i64,
) -> (u16, &'static str) {
    let task_ok = |s: &str| s.len() == 19 && s.starts_with("ht_") && lower_hex(&s[3..], 16);
    let Ok(event) = serde_json::from_slice::<se::Event>(body) else {
        return (400, "bad_event");
    };
    match event {
        se::Event::Outcome {
            node,
            task,
            receipt,
            at_ms,
        } => {
            if !lower_hex(&node, 64) {
                return (400, "bad_node");
            }
            if !task_ok(&task) {
                return (400, "bad_task");
            }
            if receipt.as_ref().is_some_and(|h| !lower_hex(h, 64)) {
                return (400, "bad_receipt");
            }
            // A task ends in the past (5 minutes of clock difference are allowed).
            if at_ms <= 0 || at_ms > now + 5 * 60_000 {
                return (400, "bad_time");
            }
            if let Some(o) = book.get(&(node.clone(), task.clone())) {
                // The same report again changes nothing; another outcome for the task is refused.
                return if o.receipt == receipt && o.at_ms == at_ms {
                    (200, "")
                } else {
                    (409, "already_recorded")
                };
            }
            // SECURITY: one receipt counts for ONE task, over all machines (CWE-294).
            if receipt
                .as_ref()
                .is_some_and(|h| book.values().any(|o| o.receipt.as_ref() == Some(h)))
            {
                return (409, "receipt_reused");
            }
            book.insert(
                (node, task),
                ModelOutcome {
                    receipt,
                    at_ms,
                    ..Default::default()
                },
            );
            (200, "")
        }
        se::Event::Logged {
            node,
            task,
            index,
            size,
            proof,
        } => {
            if !log_key_set {
                return (409, "log_not_configured");
            }
            if proof.len() > 64 || !proof.iter().all(|h| lower_hex(h, 64)) {
                return (400, "bad_proof");
            }
            // SECURITY: only a tree head this server witnessed itself counts (CWE-345).
            if !witnessed.contains(&size) {
                return (409, "head_not_witnessed");
            }
            if !lower_hex(&node, 64) {
                return (400, "bad_node");
            }
            if !task_ok(&task) {
                return (400, "bad_task");
            }
            let Some(o) = book.get_mut(&(node, task)) else {
                return (404, "unknown_task");
            };
            let Some(receipt) = &o.receipt else {
                return (409, "not_done");
            };
            // SECURITY: it must be THE inclusion proof of the STORED receipt at that place of the log (CWE-345,
            // NIST AU-10). The reference tree decides, not the verifier under test.
            let truly = index < size
                && hex(&log.leaves[index as usize]) == *receipt
                && proof
                    == log
                        .inclusion(size as usize, index as usize)
                        .iter()
                        .map(|h| hex(h))
                        .collect::<Vec<_>>();
            if !truly {
                return (400, "bad_proof");
            }
            o.logged = true;
            (200, "")
        }
        se::Event::Dispute { node, task, reason } => {
            if !lower_hex(&node, 64) {
                return (400, "bad_node");
            }
            if !task_ok(&task) {
                return (400, "bad_task");
            }
            // A menu word, never free text.
            if !["not_done", "wrong_result", "damage", "other"].contains(&reason.as_str()) {
                return (400, "bad_reason");
            }
            let Some(o) = book.get_mut(&(node, task)) else {
                return (404, "unknown_task");
            };
            if o.receipt.is_none() {
                return (409, "not_done");
            }
            // A dispute cannot be taken back or repeated, and it is open for 7 days after the task's end.
            if o.disputed {
                return (409, "already_disputed");
            }
            if now - o.at_ms > 7 * 24 * HOUR_MS {
                return (409, "dispute_closed");
            }
            o.disputed = true;
            (200, "")
        }
        se::Event::Witness { node, verdict } => {
            // The verdict's own words and its criterion (https on a public-looking host) are pinned by the
            // cross-language vectors (tests/embodied_network.rs). Here the crate's check of them is taken as
            // given; everything behind it is modelled.
            let signed = match verdict.statement.signing_bytes() {
                Ok(b) => b,
                Err(e) => {
                    return (
                        400,
                        if e == "bad_criterion" {
                            "bad_criterion"
                        } else {
                            "bad_witness"
                        },
                    )
                }
            };
            if !lower_hex(&verdict.node_key, 64) {
                return (400, "bad_witness");
            }
            if !sig_ok(&verdict.node_key, &signed, &verdict.sig) {
                return (400, "bad_witness_signature");
            }
            if !lower_hex(&node, 64) {
                return (400, "bad_node");
            }
            // SECURITY: the machine that did the work cannot confirm it (CWE-284).
            if verdict.node_key == node {
                return (400, "not_independent");
            }
            let Some(o) = book.get_mut(&(node, verdict.statement.task.clone())) else {
                return (404, "unknown_task");
            };
            // SECURITY: a verdict counts only for the receipt it names (CWE-294).
            if o.receipt.as_deref() != Some(verdict.statement.receipt.as_str()) {
                return (400, "receipt_mismatch");
            }
            let confirmed = verdict.statement.verdict == "confirmed";
            match o.witnesses.get(&verdict.node_key) {
                Some(v) if *v == confirmed => (200, ""),
                // A witness cannot change its mind.
                Some(_) => (409, "already_witnessed"),
                None if o.witnesses.len() >= 3 => (409, "witness_limit"),
                None => {
                    o.witnesses.insert(verdict.node_key, confirmed);
                    (200, "")
                }
            }
        }
    }
}

/// The public counts of `node` in the model, as the server answers them. A task is good when it was done, its
/// receipt is proven to be in the log, it was not disputed and no witness rejected it; the score is the Wilson
/// lower bound of good over finished tasks.
fn model_reputation(book: &ModelBook, node: &str) -> Value {
    let mine: Vec<&ModelOutcome> = book.iter().filter(|(k, _)| k.0 == node).map(|(_, o)| o).collect();
    let done = |f: &dyn Fn(&ModelOutcome) -> bool| mine.iter().filter(|o| o.receipt.is_some() && f(o)).count();
    let good = done(&|o| o.logged && !o.disputed && o.witnesses.values().all(|v| *v));
    json!({
        "tasks": mine.len(),
        "done": done(&|_| true),
        "logged": done(&|o| o.logged),
        "disputed": done(&|o| o.disputed),
        "witnessed": done(&|o| o.witnesses.values().any(|v| *v)),
        "witness_rejected": done(&|o| o.witnesses.values().any(|v| !*v)),
        "good": good,
        "score": sv::wilson(good, mine.len()),
    })
}

#[test]
fn fuzz_reputation_events_match_an_independent_model() {
    let d = tmp("reputation");
    let books = se::Embodied::open(&d).unwrap();
    // A receipt log of 48 leaves. The server witnessed its heads at 24 and at 48 leaves, and no other.
    let log_key = key(7);
    let log_pk = public(&log_key);
    let log = Tree::new((0..48).map(|i| leaf("receipt", i)).collect());
    for (size, from, stamp) in [(24, 0, 1_000), (48, 24, 1_001)] {
        let head = head_post(
            &signed_head(&log_key, size, &log.root(size), stamp),
            &log.consistency(size, from),
        );
        sw::post_head(&d, head.to_string().as_bytes(), &log_pk).unwrap();
    }
    let machines: Vec<Ed25519KeyPair> = (70..73).map(key).collect();
    let witnesses: Vec<Ed25519KeyPair> = (80..85).map(key).collect();
    let machine_keys: Vec<String> = machines.iter().map(public).collect();
    // Tasks 0..48 end with a receipt that is in the log (leaf = task number), tasks 48..60 with one that is not.
    let receipt_of = |t: usize| {
        if t < 48 {
            hex(&log.leaves[t])
        } else {
            hex(&leaf("unlogged", t))
        }
    };
    let mut book = ModelBook::new();
    let mut answers: BTreeMap<&str, usize> = BTreeMap::new();
    let mut now = T;
    run("reputation", iters(1500), |r| {
        // Up to 40 minutes pass per case, about 20 days in all, so the 7 days for a dispute end during the run.
        now += r.below(40 * 60_000) as i64;
        let t = r.below(60);
        // Mostly the machine that did the task; sometimes the reporter names another one, or no machine.
        let node = match r.below(40) {
            0 => "F".repeat(64),
            1 => machine_keys[0][..63].to_string(),
            2..=6 => r.pick(&machine_keys).clone(),
            _ => machine_keys[t % 3].clone(),
        };
        let task = if r.chance(3) {
            format!("ht_{t:x}")
        } else {
            format!("ht_{t:016x}")
        };
        let mut event = match r.below(20) {
            0..=5 => match book.get(&(node.clone(), task.clone())) {
                // The same report sent again.
                Some(o) if r.chance(25) => {
                    json!({"op": "outcome", "node": node, "task": task, "receipt": o.receipt, "at_ms": o.at_ms})
                }
                _ => {
                    let at_ms = match r.below(16) {
                        0 => 0,
                        1 => -5,
                        2 => now + 6 * 60_000,
                        3 => now + 4 * 60_000,
                        // Ended more than 7 days ago: recorded, but no longer open to a dispute.
                        4 => now - 8 * 24 * HOUR_MS,
                        _ => now - r.below(3_600_000) as i64,
                    };
                    let mut o = json!({"op": "outcome", "node": node, "task": task, "at_ms": at_ms});
                    match r.below(20) {
                        // A failed task has no receipt (the field is absent or null).
                        0 | 1 => {}
                        2 | 3 => o["receipt"] = Value::Null,
                        // Another task's receipt: one receipt must not count twice.
                        4 | 5 => o["receipt"] = json!(receipt_of(r.below(60))),
                        6 => o["receipt"] = json!("zz"),
                        _ => o["receipt"] = json!(receipt_of(t)),
                    }
                    o
                }
            },
            6..=11 => {
                // The true proof that the task's receipt is in the log, a proof for another place or size, or a
                // damaged one.
                let index = if r.chance(12) { r.below(50) } else { t };
                let size = *r.pick(&[24usize, 48, 48, 48, 48, 48, 48, 32, 0, 49]);
                let mut proof = if index < size && size <= 48 {
                    log.inclusion(size, index)
                } else {
                    vec![junk_hash(r)]
                };
                if r.chance(15) {
                    damage_proof(r, &mut proof);
                }
                let proof: Vec<String> = proof.iter().map(|h| hex(h)).collect();
                json!({"op": "logged", "node": node, "task": task, "index": index, "size": size, "proof": proof})
            }
            12 | 13 => {
                let reason = *r.pick(&["not_done", "wrong_result", "damage", "other", "other", "fraud", ""]);
                // Now and then a task that was disputed before: a dispute is not repeated.
                match book.iter().find(|(_, o)| o.disputed) {
                    Some(((node, task), _)) if r.chance(30) => {
                        json!({"op": "dispute", "node": node, "task": task, "reason": reason})
                    }
                    _ => json!({"op": "dispute", "node": node, "task": task, "reason": reason}),
                }
            }
            _ => {
                // Often a task that has a verdict already: no witness counts twice, and three are the most.
                let seen: Vec<_> = book
                    .iter()
                    .filter(|(_, o)| !o.witnesses.is_empty())
                    .map(|x| x.0)
                    .collect();
                let (node, task, t) = if !seen.is_empty() && r.chance(35) {
                    let (n, k) = (*r.pick(&seen)).clone();
                    let t = usize::from_str_radix(&k[3..], 16).unwrap();
                    (n, k, t)
                } else {
                    (node, task, t)
                };
                // A second machine's signed verdict; sometimes the worker "witnesses" itself.
                let w = if r.chance(8) {
                    &machines[t % 3]
                } else {
                    r.pick(&witnesses)
                };
                let criterion = if r.chance(80) {
                    json!({"kind": "page_contains", "url": "https://example.org/done", "value": "ok"})
                } else {
                    json!({"kind": "url_sha256", "url": "https://example.org/file.bin", "value": hex(&leaf("file", t))})
                };
                // Sometimes a verdict about another receipt.
                let about = if r.chance(10) { r.below(60) } else { t };
                let verdict = if r.chance(85) { "confirmed" } else { "rejected" };
                let mut statement =
                    json!({"task": task, "receipt": receipt_of(about), "criterion": criterion, "verdict": verdict});
                // A hostile witness signs what it likes: the statement is changed BEFORE it is signed.
                if r.chance(20) {
                    mutate_json(r, &mut statement);
                }
                let signed = serde_json::from_value::<bw::Statement>(statement.clone())
                    .ok()
                    .and_then(|s| bw::sign(w, s).ok());
                let verdict = match signed {
                    Some(v) => {
                        let mut v = serde_json::to_value(v).unwrap();
                        // A reporter turns a signed verdict around: the signature no longer covers it (CWE-347).
                        if r.chance(8) {
                            let turned = if v["statement"]["verdict"] == "rejected" {
                                "confirmed"
                            } else {
                                "rejected"
                            };
                            v["statement"]["verdict"] = json!(turned);
                        }
                        v
                    }
                    // The witness code makes no signature for a statement it refuses; it is sent with an empty one.
                    None => json!({"statement": statement, "node_key": public(w), "sig": "0".repeat(128)}),
                };
                json!({"op": "witness", "node": node, "verdict": verdict})
            }
        };
        let body = match r.below(10) {
            // A hostile or broken reporter.
            0 | 1 => {
                mutate_json(r, &mut event);
                event.to_string().into_bytes()
            }
            2 => mutate(r, event.to_string().as_bytes()),
            _ => event.to_string().into_bytes(),
        };
        // A server without a pinned receipt-log key takes no log proofs.
        let pinned = if r.chance(3) { None } else { Some(log_pk.as_str()) };
        let want = model_event(&mut book, &log, &[24, 48], pinned.is_some(), &body, now);
        let (status, v) = books.event(&d, pinned, &body, now);
        assert_eq!(
            (status, v["error"].as_str().unwrap_or("")),
            want,
            "event {}",
            String::from_utf8_lossy(&body)
        );
        if status == 200 {
            // SECURITY: the answer is the machine's new counts: numbers, no task, receipt, witness or requester
            // (CWE-359).
            let node = match serde_json::from_slice::<se::Event>(&body).unwrap() {
                se::Event::Outcome { node, .. }
                | se::Event::Logged { node, .. }
                | se::Event::Dispute { node, .. }
                | se::Event::Witness { node, .. } => node,
            };
            assert_eq!(
                v,
                json!({"node_key": node, "reputation": model_reputation(&book, &node)})
            );
        } else {
            // SECURITY: a refusal is one short code (CWE-209).
            assert_eq!(v, json!({"error": want.1}));
        }
        *answers.entry(if status == 200 { "ok" } else { want.1 }).or_default() += 1;
        // Whatever was sent, every machine's public counts are the model's: a refused event changes nothing.
        for k in &machine_keys {
            assert_eq!(
                books.reputation(k),
                (200, json!({"node_key": k, "reputation": model_reputation(&book, k)}))
            );
        }
    });
    // SECURITY: a self-report raises nothing. Only tasks with a true log proof are good, and each receipt counts
    // once (CWE-345, CWE-294).
    let mut receipts = BTreeSet::new();
    for o in book.values() {
        assert!(
            !o.logged
                || o.receipt
                    .as_ref()
                    .is_some_and(|h| log.leaves.iter().any(|l| hex(l) == *h))
        );
        assert!(
            o.receipt.as_ref().is_none_or(|h| receipts.insert(h.clone())),
            "one receipt counts for two tasks"
        );
        assert!(o.witnesses.len() <= 3);
    }
    let counts: Vec<Value> = machine_keys.iter().map(|k| model_reputation(&book, k)).collect();
    let sum = |name: &str| counts.iter().map(|c| c[name].as_u64().unwrap()).sum::<u64>();
    // Opened again from its files, the book gives the same counts, and it verifies.
    drop(books);
    let again = se::Embodied::open(&d).unwrap();
    for (k, c) in machine_keys.iter().zip(&counts) {
        assert_eq!(again.reputation(k), (200, json!({"node_key": k, "reputation": c})));
    }
    drop(again);
    Body::verify(&d.join("embodied").join("reputation")).unwrap();
    for code in [
        "ok",
        "bad_event",
        "bad_node",
        "bad_task",
        "bad_receipt",
        "bad_time",
        "already_recorded",
        "receipt_reused",
        "log_not_configured",
        "bad_proof",
        "head_not_witnessed",
        "unknown_task",
        "not_done",
        "bad_reason",
        "already_disputed",
        "dispute_closed",
        "bad_witness",
        "bad_criterion",
        "bad_witness_signature",
        "not_independent",
        "receipt_mismatch",
        "already_witnessed",
        "witness_limit",
    ] {
        reach(
            1500,
            answers.get(code).copied().unwrap_or(0) > 0,
            &format!("no event answered {code}: {answers:?}"),
        );
    }
    let counts = format!(
        "answers {answers:?}; {} tasks, {} done, {} logged, {} disputed, {} witnessed, {} rejected by a witness, {} good",
        sum("tasks"),
        sum("done"),
        sum("logged"),
        sum("disputed"),
        sum("witnessed"),
        sum("witness_rejected"),
        sum("good")
    );
    reach(
        1500,
        sum("good") > 0 && sum("logged") >= sum("good") && sum("disputed") > 0 && sum("witness_rejected") > 0,
        &counts,
    );
    eprintln!("reputation fuzz: {counts}");
    let _ = std::fs::remove_dir_all(&d);
}

// ------------------------------------------------------------- named tests for the gaps these fuzz tests found
//
// Each test below pins one fix with fixed inputs, so it does not depend on the fuzz seed.

/// An advert of machine `k`, issued at `issued_at` for one minute, as `POST /v1/bodies` takes it.
fn minute_advert(k: &Ed25519KeyPair, issued_at: i64) -> Vec<u8> {
    let text = json!({"v": 1, "node_key": public(k), "os": "linux", "capabilities": ["desktop.app"], "apps": [],
        "sandboxes": ["vm"], "devices": [], "witness": false, "issued_at": issued_at, "expires_at": issued_at + 60_000})
    .to_string();
    let sig = sign_hex(k, format!("{}{text}", bd::PREFIX).as_bytes());
    json!({"advert": text, "sig": sig}).to_string().into_bytes()
}

/// Fixed case for the revoked-key cache of the body directory. The directory notices a new revocation list by the
/// length and the time of the list file. A list of the SAME length stored inside one tick of the file system's
/// clock (4 ms on many Linux kernels, and two lists that revoke one key each have the same length) left both
/// unchanged, so the directory went on answering from the list before it: the key revoked a moment ago could still
/// advertise and stayed listed (EMB-47, CWE-367). The test makes the two files look alike by putting the old time
/// back, which is what one clock tick does, and asks for the machine of the NEW list to be refused at once.
#[test]
fn a_new_revocation_list_counts_at_once_even_when_the_file_looks_the_same() {
    let d = tmp("revoked-tick");
    let book = se::Embodied::open(&d).unwrap();
    let master = key(9);
    let master_pk = public(&master);
    let (a, b) = (key(61), key(62));
    let listed = |now: i64| -> Vec<String> {
        let (status, v) = book.find(&d, Some(&master_pk), &bd::Query::default(), None, 200, now);
        assert_eq!(status, 200);
        let rows = v["bodies"].as_array().unwrap();
        rows.iter()
            .map(|row| model_advert(row["advert"].as_str().unwrap()).unwrap().node_key)
            .collect()
    };
    // The first list revokes machine A. The directory reads it: A is refused, B is listed.
    post_list(&d, &master, T, &BTreeSet::from([public(&a)]));
    assert_eq!(
        book.advertise(&d, Some(&master_pk), &minute_advert(&a, T), T),
        (403, json!({"error": "revoked"}))
    );
    assert_eq!(book.advertise(&d, Some(&master_pk), &minute_advert(&b, T), T).0, 200);
    assert_eq!(listed(T), [public(&b)]);
    let file = d.join("witness").join("revocations.json");
    let before = std::fs::metadata(&file).unwrap();
    // The second list revokes machine B instead. It has the same length, and here also the same file time.
    post_list(&d, &master, T + 1, &BTreeSet::from([public(&b)]));
    let f = std::fs::OpenOptions::new().write(true).open(&file).unwrap();
    f.set_modified(before.modified().unwrap()).unwrap();
    drop(f);
    let after = std::fs::metadata(&file).unwrap();
    assert_eq!(
        (after.len(), after.modified().unwrap()),
        (before.len(), before.modified().unwrap()),
        "the test's premise"
    );
    // SECURITY: the newest list counts at once: B is hidden and refused, A may advertise again.
    assert_eq!(
        listed(T + 2),
        Vec::<String>::new(),
        "a machine revoked a moment ago is still listed"
    );
    assert_eq!(
        book.advertise(&d, Some(&master_pk), &minute_advert(&b, T + 2), T + 2),
        (403, json!({"error": "revoked"}))
    );
    assert_eq!(
        book.advertise(&d, Some(&master_pk), &minute_advert(&a, T + 2), T + 2).0,
        200
    );
    assert_eq!(listed(T + 2), [public(&a)]);
    drop(book);
    let _ = std::fs::remove_dir_all(&d);
}

/// Publishes a pack of publisher `seed` whose skill "save-as" of app "ed" clicks `targets`; returns the pack id.
fn publish_list(root: &Path, seed: u8, targets: &[&str]) -> String {
    let segments: BTreeMap<String, String> = [("skills".to_string(), skills_segment("ed", "save-as", targets))].into();
    let head = head_of(bp::FORMAT_V1, T - 1000, &json!(["ed"]), &json!([]), &segments);
    let bytes = serde_json::to_vec(&sign_pack(&key(seed), &head, segments)).unwrap();
    serve_packs::publish(root, &bytes, OFF).unwrap().0.sha256
}

/// NXDB-92, found by [`fuzz_pack_commons_lists_what_it_stores_and_agrees_on_whole_lists`] under the seed 12345: when
/// two lists have equally many publishers, the answer must not depend on which pack this server happened to read
/// first. It did: a server that had been running showed one list and named its pack, the same server after a restart
/// (or a replica with the same packs) showed the other, both as "agreed".
#[test]
fn a_tie_between_two_lists_does_not_depend_on_the_order_of_arrival() {
    let (apple, zoom) = (["button:Apple", "button:OK"], ["button:Zoom", "button:OK"]);
    let shown = |e: &[sc::Entry]| -> Vec<String> { e[0].steps.iter().map(|s| s.step.clone()).collect() };
    // Three publishers per list are an agreement (k is 3); two per list are none, so the steps are voted on one by one.
    for per_list in [3u8, 2] {
        let mut answers = Vec::new();
        for (first, second) in [(apple, zoom), (zoom, apple)] {
            let d = tmp("tie");
            let mut kept = sc::Index::default();
            // The index reads the first crowd before the second one exists.
            for seed in 0..per_list {
                publish_list(&d, 41 + seed, &first);
            }
            kept.consensus(&d, sc::Kind::Skills, None, None, 3).unwrap();
            for seed in 0..per_list {
                publish_list(&d, 51 + seed, &second);
            }
            let old = kept.consensus(&d, sc::Kind::Skills, None, None, 3).unwrap();
            let new = sc::Index::default()
                .consensus(&d, sc::Kind::Skills, None, None, 3)
                .unwrap();
            // SECURITY: one set of packs has one answer (CWE-345): the smaller step decides, as in the gateway.
            assert_eq!(old, new, "a server answers otherwise after a restart");
            assert_eq!(shown(&old), ["click button:Apple", "click button:OK"]);
            assert_eq!((old.len(), old[0].publishers), (1, 2 * usize::from(per_list)));
            assert_eq!((old[0].agreed, old[0].pack.is_some()), (per_list == 3, per_list == 3));
            answers.push((old[0].agreeing, old[0].agreed, shown(&old)));
            let _ = std::fs::remove_dir_all(&d);
        }
        assert_eq!(answers[0], answers[1]);
    }
}

/// NXDB-92, the same gap as [`a_new_revocation_list_counts_at_once_even_when_the_file_looks_the_same`] in the second
/// cache of this kind: the consensus answer names the best scored pack, and the scores it keeps in memory must follow
/// a new vote also when votes.json has the same length and the same file time as before.
#[test]
fn a_new_vote_counts_at_once_even_when_the_file_looks_the_same() {
    let d = tmp("votes-tick");
    // Three publishers share one list, in packs that differ (the publisher's key is part of the pack).
    let packs: Vec<String> = (41..44)
        .map(|seed| publish_list(&d, seed, &["button:File", "button:Save"]))
        .collect();
    let voters = [key(11), key(12)];
    let vote = |voter: &Ed25519KeyPair, pack: &str, good: bool, at: i64| {
        let v = sv::sign(voter, pack, "1.0", u32::from(good), u32::from(!good), at);
        sv::record(&d, pack, &serde_json::to_vec(&v).unwrap(), T).unwrap();
    };
    let mut index = sc::Index::default();
    let mut best = || {
        let e = index.consensus(&d, sc::Kind::Skills, None, None, 3).unwrap();
        e[0].pack.clone().unwrap()
    };
    // The first voter saw the first pack work, the second voter saw the second pack fail.
    vote(&voters[0], &packs[0], true, T - 10);
    vote(&voters[1], &packs[1], false, T - 10);
    assert_eq!(best(), packs[0]);
    let file = serve_packs::dir(&d).join("votes.json");
    let before = std::fs::metadata(&file).unwrap();
    // Both change their mind. The file keeps its length, and here also its time.
    vote(&voters[0], &packs[0], false, T - 5);
    vote(&voters[1], &packs[1], true, T - 5);
    let f = std::fs::OpenOptions::new().write(true).open(&file).unwrap();
    f.set_modified(before.modified().unwrap()).unwrap();
    drop(f);
    let after = std::fs::metadata(&file).unwrap();
    assert_eq!(
        (after.len(), after.modified().unwrap()),
        (before.len(), before.modified().unwrap()),
        "the test's premise"
    );
    // SECURITY: a pack that now fails for its voters is no longer the one an answer names (CWE-367).
    assert_eq!(
        best(),
        packs[1],
        "the answer still follows the votes before the last ones"
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// A signed consent of a speaker for a voice, as a pack item carries it.
fn signed_consent(speaker: &Ed25519KeyPair, uses: &[&str], expires_ms: i64, signer: &Ed25519KeyPair) -> Value {
    let c = Consent {
        kind: CONSENT_KIND.into(),
        voice_id: "test-voice".into(),
        speaker: "Test Speaker".into(),
        granted_to: "nxdb fuzz tests".into(),
        uses: uses.iter().map(|u| u.to_string()).collect(),
        expires_ms,
        public_key: public(speaker),
    };
    json!({"consent": c, "signature": sign_hex(signer, &c.signing_bytes())})
}

/// A v2 pack of publisher `k` for app "forms" with the given segments.
fn v2_pack(k: &Ed25519KeyPair, segments: &[(&str, Value)]) -> Vec<u8> {
    let segments: BTreeMap<String, String> = segments.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect();
    let head = head_of(bp::FORMAT_V2, T, &json!(["forms"]), &json!([]), &segments);
    serde_json::to_vec(&sign_pack(k, &head, segments)).unwrap()
}

/// ENW-12 for the screen map in the commons (OWASP LLM06): a pack whose map holds a step that sends or pays is refused as
/// one whose skill does, and so is a map that no reader would take. A map of harmless steps is stored.
#[test]
fn the_commons_refuses_a_map_with_a_step_that_cannot_be_undone() {
    let root = tmp("map-steps");
    let k = key(43);
    let (a, b) = ("ab".repeat(16), "cd".repeat(16));
    let state =
        |id: &str, app: &str| json!({"id": id, "app": app, "source": "tree", "dhash": null, "nodes": 3, "label": null});
    let publish = |states: Value, target: &str, ok: i64| {
        let edge = json!({"from": a, "action": format!("click|{target}"), "to": b, "ok": ok, "fail": 0});
        let segments = BTreeMap::from([(
            "atlas".to_string(),
            json!({"states": states, "edges": [edge]}).to_string(),
        )]);
        let head = head_of(bp::FORMAT_V1, T, &json!(["ed"]), &json!([]), &segments);
        let bytes = serde_json::to_vec(&sign_pack(&k, &head, segments)).unwrap();
        serve_packs::publish(&root, &bytes, OFF).map(|_| ())
    };
    let two = json!([state(&a, "ed"), state(&b, "ed")]);
    assert_eq!(publish(two.clone(), "button:New", 3), Ok(()));
    for last in [
        "button:Send",
        "window:Mail/button:Pay $4.99/month",
        "menu:File/menuitem:Delete",
    ] {
        assert_eq!(publish(two.clone(), last, 3), Err("irreversible_step"), "{last}");
    }
    // An app the head does not name, a step to a screen that is not there, a count below zero.
    assert_eq!(
        publish(json!([state(&a, "ed"), state(&b, "calc")]), "button:New", 3),
        Err("bad_pack")
    );
    assert_eq!(publish(json!([state(&a, "ed")]), "button:New", 3), Err("bad_pack"));
    assert_eq!(publish(two, "button:New", -1), Err("bad_pack"));
    assert_eq!(serve_packs::list(&root, None, 10).0.len(), 1);
    let _ = std::fs::remove_dir_all(&root);
}

/// NXDB-92 finding 1 (CWE-20): the head's app ids are an allow-list for every reader and for the commons. Before
/// the fix only their number was checked: a pack signed with a 70,000-character "app id" was stored by the commons
/// with a summary it could not read back, so it took room, was never listed and no vote could reach it.
#[test]
fn a_pack_head_takes_only_allow_listed_app_ids() {
    let root = tmp("named-apps");
    let k = key(41);
    let pk = [public(&k)];
    let (row, _) = commons_skill("ed", "save-as", &["button:File".to_string()]);
    let pack_for = |apps: &Value| {
        let segments = BTreeMap::from([("skills".to_string(), json!({ "skills": [row] }).to_string())]);
        sign_pack(&k, &head_of(bp::FORMAT_V1, T, apps, &json!([]), &segments), segments)
    };
    let long = "a".repeat(70_000);
    for bad in [
        "",
        "ed app",
        "ed\u{7}",
        "../x",
        "\u{e9}d",
        &"a".repeat(65),
        long.as_str(),
    ] {
        let p = pack_for(&json!(["ed", bad]));
        assert_eq!(
            bp::verify_head(&p, &pk, None, OFF).unwrap_err(),
            "bad_pack",
            "{:?}",
            &bad[..bad.len().min(20)]
        );
        assert_eq!(
            serve_packs::publish(&root, &serde_json::to_vec(&p).unwrap(), OFF).unwrap_err(),
            "bad_pack"
        );
    }
    // Refused means not stored.
    assert!(serve_packs::list(&root, None, 10).0.is_empty());
    // The longest allowed id passes, is listed and can be fetched.
    let widest = format!("{}.{}", "A".repeat(31), "z-_:9".repeat(6) + "ab");
    assert_eq!(widest.len(), 64);
    let good = serde_json::to_vec(&pack_for(&json!(["ed", widest]))).unwrap();
    let (s, duplicate) = serve_packs::publish(&root, &good, OFF).unwrap();
    assert!(!duplicate && s.apps == ["ed".to_string(), widest.clone()]);
    assert_eq!(serve_packs::summary(&root, &s.sha256), Some(s.clone()));
    assert_eq!(serve_packs::list(&root, None, 10).0, vec![s]);
    // A body does not sign a head that readers refuse.
    let mut b = Body::create(&root.join("body")).unwrap();
    learn(&mut b, "ed", 1);
    for apps in [
        vec!["ed app".to_string()],
        vec!["ed".to_string(), long.clone()],
        vec![String::new()],
    ] {
        for (atlas, skills) in [(true, true), (false, true), (true, false)] {
            let opt = bp::ExportOptions {
                atlas,
                skills,
                include_labels: false,
                created_at: Some(T),
            };
            assert_eq!(bp::export(&b, &apps, opt, &k, None).unwrap_err(), "bad_app");
        }
    }
    b.close().unwrap();
    let _ = std::fs::remove_dir_all(&root);
}

/// NXDB-92 finding 2 (CWE-359, NIST AC-3): the commons applies the content rules of the v2 segments at upload, as
/// every reader does at import. Before the fix a recipe with a phone number, or a sound made from a voice without
/// the speaker's consent, was stored and handed to every reader that asked.
#[test]
fn the_commons_refuses_content_that_every_reader_refuses() {
    let root = tmp("named-content");
    let (k, speaker, other) = (key(42), key(43), key(44));
    let year_2100 = 4_102_444_800_000;
    let sound = |consent: Option<Value>| {
        let mut e = json!({"label": "hello", "masks": [1, 2], "voice_derived": true});
        if let Some(c) = consent {
            e["consent"] = c;
        }
        ("sounds", json!({ "events": [e] }))
    };
    let recipe = |text: &str| {
        (
            "recipes",
            json!({ "recipes": [commons_recipe("renew-card", &[(text, &[], false)]).0] }),
        )
    };
    let refused = [
        (recipe("Call 555 123 4567 and ask"), "recipe_has_values_or_bad_step"),
        (recipe("Write to desk@example.org"), "recipe_has_values_or_bad_step"),
        (sound(None), "needs_consent"),
        (
            sound(Some(signed_consent(&speaker, &["speech"], year_2100, &speaker))),
            "consent_not_share",
        ),
        (
            sound(Some(signed_consent(&speaker, &["share"], 1, &speaker))),
            "consent_expired",
        ),
        // Signed by someone who is not the speaker named in the consent.
        (
            sound(Some(signed_consent(&speaker, &["share"], year_2100, &other))),
            "bad_consent",
        ),
    ];
    for (segment, code) in &refused {
        let bytes = v2_pack(&k, std::slice::from_ref(segment));
        assert_eq!(serve_packs::publish(&root, &bytes, OFF).unwrap_err(), *code);
        // The commons and a reader that trusts the publisher say the same: refused.
        let p: Pack = serde_json::from_slice(&bytes).unwrap();
        assert!(bp::verify(&p, &[public(&k)], None, OFF).is_err());
    }
    assert!(
        serve_packs::list(&root, None, 10).0.is_empty(),
        "a refused pack was stored"
    );
    // The same items in their allowed form are accepted: a recipe with a vault handle, a sound with the speaker's
    // own unexpired consent to share.
    let good = [
        recipe("Fill the street with {vault:address.home.street}"),
        sound(Some(signed_consent(
            &speaker,
            &["share", "speech"],
            year_2100,
            &speaker,
        ))),
    ];
    let bytes = v2_pack(&k, &good);
    let (s, _) = serve_packs::publish(&root, &bytes, OFF).unwrap();
    assert_eq!(s.segments, ["recipes", "sounds"]);
    let p: Pack = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        bp::verify(&p, &[public(&k)], None, OFF).map(|(_, c)| (c.recipes, c.sounds, c.vocal)),
        Ok((1, 1, 0))
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// NXDB-92 finding 3 (EMB-15, CWE-345): what a body knows only from a peer pack is a hint, never its own proof.
/// Before the fix a route a peer claimed (counts capped at 3) could be compiled into a skill at once and then went
/// out under this machine's own key, and it counted as this machine's own competence.
#[test]
fn a_route_known_only_from_a_peer_is_not_this_machines_proof() {
    let root = tmp("named-peer-proof");
    let (publisher, own) = (key(45), key(46));
    let mut a = Body::create(&root.join("a")).unwrap();
    let ids = learn(&mut a, "ed", 3);
    let apps = ["ed".to_string()];
    let opt = |atlas, skills| bp::ExportOptions {
        atlas,
        skills,
        include_labels: false,
        created_at: Some(T),
    };
    let pack = bp::export(&a, &apps, opt(true, false), &publisher, None).unwrap();
    a.close().unwrap();

    let mut b = Body::create(&root.join("b")).unwrap();
    let rep = bp::import(&mut b, &pack, &[public(&publisher)], None, None, OFF).unwrap();
    assert_eq!(rep.atlas.map(|x| (x.states_added, x.edges_added)), Some((5, 4)));
    // The body can plan with the peer's route, and the counts are the peer's, capped.
    let first = Action {
        kind: ROUTE[0].0.into(),
        target: ROUTE[0].1.into(),
    };
    assert_eq!(b.atlas().unwrap().edge_counts(&ids[0], &first, &ids[1]), Ok((3, 0)));
    assert_eq!(
        b.atlas().unwrap().local_edge_counts(&ids[0], &first, &ids[1]),
        Ok((0, 0))
    );
    // SECURITY: no skill from a route this machine never walked, however low the bar.
    assert_eq!(
        b.skill_compile("save-as", &ids[0], &ids[4], 1).unwrap_err(),
        "not_proven"
    );
    // SECURITY: and no competence from it: the edges are read, nothing is credited.
    assert_eq!(b.competence_seed_from_atlas("ed", &ids), Ok(4));
    assert!(b.competence_report().unwrap().iter().all(|x| x.domain != "app:ed"));
    // Nothing of the peer's goes out under this machine's key.
    assert_eq!(
        bp::export(&b, &apps, opt(true, true), &own, None).map(|p| p.segments["atlas"].contains("\"edges\":[]")),
        Ok(true)
    );

    // After this machine walked the route itself, the same calls give its own evidence.
    assert_eq!(learn(&mut b, "ed", 1), ids);
    assert_eq!(
        b.atlas().unwrap().local_edge_counts(&ids[0], &first, &ids[1]),
        Ok((1, 0))
    );
    assert_eq!(
        b.skill_compile("save-as", &ids[0], &ids[4], 2).unwrap_err(),
        "not_proven"
    );
    b.skill_compile("save-as", &ids[0], &ids[4], 1).unwrap();
    assert_eq!(b.competence_seed_from_atlas("ed", &ids), Ok(4));
    assert!(b
        .competence_report()
        .unwrap()
        .iter()
        .any(|x| x.domain == "app:ed" && x.total > 0.0));
    let out = bp::export(&b, &apps, opt(true, true), &own, None).unwrap();
    assert!(out.segments["skills"].contains("save-as") && !out.segments["atlas"].contains("\"edges\":[]"));
    b.close().unwrap();
    let _ = std::fs::remove_dir_all(&root);
}

/// The bare-list form of a record: the values of the object `text` in the order of the text, which is the order in
/// which serde reads a struct from a list.
fn bare_list(text: &str) -> Value {
    struct Values;
    impl<'de> serde::de::Visitor<'de> for Values {
        type Value = Vec<Value>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("an object")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(self, mut a: A) -> Result<Vec<Value>, A::Error> {
            let mut v = Vec::new();
            while let Some((_, x)) = a.next_entry::<String, Value>()? {
                v.push(x);
            }
            Ok(v)
        }
    }
    let mut d = serde_json::Deserializer::from_str(text);
    Value::Array(serde::Deserializer::deserialize_map(&mut d, Values).unwrap())
}

/// NXDB-100 (CWE-436): a record counts only with its field names. serde also reads a struct from a bare list in field
/// order, which the Go and JavaScript readers refuse, so one signed record could count here and not there. Each list
/// form below is signed over its own text and is one that serde_json takes; every reader has to refuse it.
#[test]
fn a_record_written_as_a_bare_list_is_refused_by_every_reader() {
    fn takes<T: serde::de::DeserializeOwned>(v: &Value) {
        assert!(
            serde_json::from_value::<T>(v.clone()).is_ok(),
            "the test's premise: {v}"
        );
    }
    let d = tmp("bare-lists");
    let book = se::Embodied::open(&d).unwrap();
    let (master, k) = (key(9), key(71));
    let (master_pk, pk) = (public(&master), public(&k));
    let post = |v: &Value| v.to_string().into_bytes();

    // Adverts: the signed text, and the envelope.
    let advert = |v: &Value| {
        let text = v.to_string();
        let sig = sign_hex(&k, format!("{}{text}", bd::PREFIX).as_bytes());
        json!({"advert": text, "sig": sig})
    };
    let good: Value = serde_json::from_slice(&minute_advert(&k, T)).unwrap();
    let typed: bd::Advert = serde_json::from_str(good["advert"].as_str().unwrap()).unwrap();
    let list = bare_list(&serde_json::to_string(&typed).unwrap());
    takes::<bd::Advert>(&list);
    let envelope = json!([good["advert"], good["sig"]]);
    takes::<bd::SignedAdvert>(&envelope);
    for bad in [advert(&list), envelope] {
        let got = book.advertise(&d, Some(&master_pk), &post(&bad), T);
        assert_eq!(got, (400, json!({"error": "bad_advert"})));
    }
    assert_eq!(book.advertise(&d, Some(&master_pk), &post(&good), T).0, 200);

    // Reputation events: the event, and each struct inside a witness's verdict.
    let task = "ht_00000000000000aa";
    let outcome = json!({"op": "outcome", "node": pk, "task": task, "receipt": "a".repeat(64), "at_ms": T});
    let list = json!(["outcome", pk, task, "a".repeat(64), T]);
    takes::<se::Event>(&list);
    assert_eq!(
        book.event(&d, None, &post(&list), T),
        (400, json!({"error": "bad_event"}))
    );
    assert_eq!(book.event(&d, None, &post(&outcome), T).0, 200);
    let criterion = json!({"kind": "page_contains", "url": "https://example.org/", "value": "ok"});
    let statement = json!({"task": task, "receipt": "a".repeat(64), "criterion": criterion, "verdict": "confirmed"});
    let verdict = json!({"statement": statement, "node_key": pk, "sig": "b".repeat(128)});
    let mut in_statement = verdict.clone();
    in_statement["statement"] = json!([task, "a".repeat(64), criterion, "confirmed"]);
    let mut in_criterion = verdict.clone();
    in_criterion["statement"]["criterion"] = json!(["page_contains", "https://example.org/", "ok"]);
    let witness = |v: &Value| json!({"op": "witness", "node": pk, "verdict": v});
    for bad in [json!([statement, pk, "b".repeat(128)]), in_statement, in_criterion] {
        takes::<se::Event>(&witness(&bad));
        assert_eq!(
            book.event(&d, None, &post(&witness(&bad)), T),
            (400, json!({"error": "bad_event"})),
            "{bad}"
        );
    }
    let (_, got) = book.event(&d, None, &post(&witness(&verdict)), T);
    assert_ne!(got, json!({"error": "bad_event"}), "the named form is read");

    // Gap reports: the envelope (the report itself is read as a map everywhere).
    let report = json!({"kind": "cannot_do", "app": "ed", "app_version": "1.0", "intent": "print"});
    let gap = nxdb::serve_gaps::sign(&k, &report, T).unwrap();
    let list = bare_list(&serde_json::to_string(&gap).unwrap());
    takes::<nxdb::serve_gaps::SignedGap>(&list);
    assert_eq!(
        book.report_gap(&d, None, &post(&list), 5, T),
        (400, json!({"error": "bad_gap"}))
    );
    assert_eq!(book.report_gap(&d, None, &post(&json!(gap)), 5, T).0, 200);

    // Tree heads and revocation lists.
    let head = signed_head(&master, 1, &[7; 32], T as u64);
    let list = json!([bare_list(&serde_json::to_string(&head).unwrap()), []]);
    takes::<sw::HeadPost>(&list);
    let in_head = json!({"head": bare_list(&serde_json::to_string(&head).unwrap()), "consistency": []});
    takes::<sw::HeadPost>(&in_head);
    let mut in_sth = head_post(&head, &[]);
    in_sth["head"]["sth"] = bare_list(&serde_json::to_string(&head.sth).unwrap());
    takes::<sw::HeadPost>(&in_sth);
    for bad in [list, in_head, in_sth] {
        assert_eq!(sw::post_head(&d, &post(&bad), &master_pk).unwrap_err(), "bad_head");
    }
    assert!(sw::post_head(&d, &post(&head_post(&head, &[])), &master_pk).is_ok());
    let revoked = |text: String| {
        let sig = sign_hex(&master, format!("{}{text}", sw::REVOCATIONS_PREFIX).as_bytes());
        json!({"list": text, "sig": sig})
    };
    let named = revoked(json!({"issued_at": T, "keys": [], "scopes": [], "v": 1}).to_string());
    for bad in [
        revoked(json!([T, [], [], 1]).to_string()),
        json!([named["list"], named["sig"]]),
    ] {
        let got = sw::post_revocations(&d, &post(&bad), &master_pk, T);
        assert_eq!(got.unwrap_err(), "bad_list");
    }
    assert!(sw::post_revocations(&d, &post(&named), &master_pk, T).is_ok());

    // Packs: the pack, a skill, its body, a step and an action. Before the fix the check for steps that cannot be
    // undone did not look into the last four, so the commons stored such a pack.
    let apps = json!(["ed"]);
    let skills_pack = |rows: Value| {
        let segments = BTreeMap::from([("skills".to_string(), json!({ "skills": rows }).to_string())]);
        sign_pack(&k, &head_of(bp::FORMAT_V1, T, &apps, &json!([]), &segments), segments)
    };
    let (row, _) = commons_skill("ed", "save-as", &["button:File".to_string()]);
    let (sends, _) = commons_skill("ed", "mail", &["button:Send".to_string()]);
    let named = skills_pack(json!([row]));
    let whole = bare_list(&serde_json::to_string(&named).unwrap());
    let mut in_body = sends.clone();
    in_body["skill"] = json!(["ed", "mail", sends["skill"]["steps"]]);
    let mut in_step = sends.clone();
    in_step["skill"]["steps"][0] = json!([sends["skill"]["steps"][0]["action"], "s0", "s1", null]);
    let mut in_action = sends.clone();
    in_action["skill"]["steps"][0]["action"] = json!(["click", "button:Send"]);
    let lists = [json!([sends["skill"], "0".repeat(64)]), in_body, in_step, in_action];
    let publish = |b: &[u8]| serve_packs::publish(&d, b, OFF).map(|x| x.0.sha256);
    assert_eq!(publish(&post(&whole)), Err("bad_pack"));
    for bad in lists {
        let p = skills_pack(json!([bad]));
        assert_eq!(publish(&post(&json!(p))), Err("bad_pack"), "{bad}");
        assert!(bp::irreversible_skills(&p.segments["skills"]).is_err());
    }
    assert_eq!(
        publish(&post(&json!(skills_pack(json!([sends]))))),
        Err("irreversible_step")
    );
    let id = publish(&post(&json!(named))).unwrap();
    let recipe = commons_recipe("renew-card", &[("Open the form", &[], false)]).0;
    let recipes = |r: Value| v2_pack(&k, &[("recipes", json!({ "recipes": r }))]);
    let mut in_step = recipe.clone();
    in_step["steps"][0] = json!(["Open the form", [], false]);
    assert_eq!(publish(&recipes(json!([in_step]))), Err("bad_pack"));
    assert!(publish(&recipes(json!([recipe]))).is_ok());

    // Votes.
    let v = sv::sign(&key(72), &id, "1.0", 1, 0, T);
    let list = bare_list(&serde_json::to_string(&v).unwrap());
    takes::<sv::Vote>(&list);
    assert_eq!(sv::record(&d, &id, &post(&list), T).unwrap_err(), "bad_vote");
    assert!(sv::record(&d, &id, &post(&json!(v)), T).is_ok());

    // A reader's import: the atlas segment.
    let mut b = Body::create(&d.join("body")).unwrap();
    learn(&mut b, "ed", 1);
    let opt = bp::ExportOptions {
        atlas: true,
        skills: false,
        include_labels: false,
        created_at: Some(T),
    };
    let p = bp::export(&b, &["ed".to_string()], opt, &k, None).unwrap();
    b.close().unwrap();
    let mut atlas: Value = serde_json::from_str(&p.segments["atlas"]).unwrap();
    let state: nxdb::body_atlas::PeerState = serde_json::from_value(atlas["states"][0].clone()).unwrap();
    atlas["states"][0] = bare_list(&serde_json::to_string(&state).unwrap());
    takes::<nxdb::body_atlas::PeerSegment>(&atlas);
    let segments = BTreeMap::from([("atlas".to_string(), atlas.to_string())]);
    let bad = sign_pack(&k, &head_of(bp::FORMAT_V1, T, &apps, &json!([]), &segments), segments);
    let mut reader = Body::create(&d.join("reader")).unwrap();
    let take = |r: &mut Body, p: &Pack| bp::import(r, p, std::slice::from_ref(&pk), None, None, OFF).map(|_| ());
    assert_eq!(take(&mut reader, &bad), Err("bad_pack".into()));
    assert_eq!(take(&mut reader, &p), Ok(()));
    drop((reader, book));
    let _ = std::fs::remove_dir_all(&d);
}

// =============================================================================
// File: crates/nxdb/src/serve_votes.rs
// Purpose: NXDB-58.40 (EMB-41 reputation by replay, EMB-42 app-update early warning) on the `nxdb serve` pack
//          commons. Nodes report how often a pack's skills replayed and failed on an app version (counts only). The
//          server keeps one vote per node key, pack and app version, scores each pack with the Wilson lower bound
//          and lists an early warning when at least k distinct nodes see a pack fail on a version while it worked
//          on another. Modelled on the P2P-AI gateway commons (embodied_commons.go), with three differences: a vote
//          is SIGNED by the node's Ed25519 key, so the voter is a key, not a server token; versions are compared by
//          number (the gateway compares them as text); and only versions with ok votes count as working (the
//          gateway also counts the version a pack was published for).
// Inputs:  signed vote JSON from any token holder (UNTRUSTED), `app` filter (UNTRUSTED), the store folder.
// Outputs: `<store>/packs/votes.json` (owner-only, temp + rename), per-pack tallies, warnings.
// Trust boundary: everything in a vote. A signature proves which key voted, not that the count is true; scores are
//          advice, and each node still checks every replayed step against its live screen (plan rule ENW-R4).
// Security controls:
//   - CWE-347 / CWE-345: Ed25519 signature over a fixed, domain-separated message (`nxdb-replay-vote-v1`) holding
//     pack id, app version, counts and time; checked before anything is stored.
//   - CWE-294 (replay): one vote per (key, pack, version); a newer signed_at REPLACES the older vote, an equal or
//     older one is refused, so resending cannot inflate or roll back a count; signed_at must be within 30 days back
//     and 5 minutes ahead.
//   - Self-promotion: the pack's publisher key cannot vote on its own pack.
//   - CWE-359 / privacy (plan rule ENW-R3): counts only; voter keys are never listed; a warning needs at least k
//     distinct voters (default 5, minimum 3).
//   - CWE-400 / CWE-770: vote body 4 KiB, counts 0..1000, 4,096 votes and 32 versions per pack, 200,000 votes in all,
//     votes.json read with a 64 MiB cap; per-token vote budget lives in serve.rs (120 per hour).
//   - CWE-636: an unreadable or malformed votes file is an error (fail closed), never silently replaced by empty.
//   - CWE-367: a reader that keeps the scores in memory (serve_consensus.rs) compares a stamp that also counts the
//     vote files this process stored, so a new vote is read even when the file's length and time did not change.
//   - CWE-20: app versions `[A-Za-z0-9][A-Za-z0-9._+-]{0,39}`, app names `[A-Za-z0-9._:-]{1,64}`.
// Dependencies: ring (Ed25519 verify, already a dependency), serde / serde_json; serve_packs.rs (ids, files).
// =============================================================================

use crate::serve_packs;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

/// Largest vote body.
pub const MAX_VOTE_BYTES: usize = 4 * 1024;
/// Largest ok / fail count in one report.
pub const MAX_COUNT: u32 = 1000;
/// Most votes on one pack.
pub const MAX_VOTES_PACK: usize = 4096;
/// Most app versions voted on per pack.
pub const MAX_VERSIONS: usize = 32;
/// Most votes in one commons.
pub const MAX_VOTES_TOTAL: usize = 200_000;
/// Default and smallest k for warnings.
pub const DEFAULT_WARN_K: usize = 5;
pub const MIN_WARN_K: usize = 3;
const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
const PAST_MS: i64 = 30 * 24 * 3600 * 1000;
const AHEAD_MS: i64 = 5 * 60 * 1000;
const DOMAIN: &str = "nxdb-replay-vote-v1";
const WILSON_Z: f64 = 1.96;

/// Serializes read-modify-write of votes.json within one server process.
static LOCK: Mutex<()> = Mutex::new(());
/// Vote files this process has stored (in any store). Part of [`scores_stamp`].
static VOTES_STORED: AtomicU64 = AtomicU64::new(0);

/// What a reader compares to see that votes.json changed: its length, its modified time, and the number of vote
/// files this process has stored.
pub(crate) type Stamp = (u64, Option<std::time::SystemTime>, u64);

/// One signed replay report, as sent by a node.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Vote {
    /// Pack id (SHA-256 of the pack bytes, lowercase hex).
    pub pack: String,
    pub app_version: String,
    pub ok: u32,
    pub fail: u32,
    /// Milliseconds since the Unix epoch, chosen by the voter.
    pub signed_at: i64,
    /// Voter Ed25519 public key, 64 lowercase hex characters.
    pub voter: String,
    /// Ed25519 signature over [`message`], 128 lowercase hex characters.
    pub signature: String,
}

/// What is kept per (voter, version): the vote (more successes than failures) and its time.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Stored {
    ok: bool,
    signed_at: i64,
}

/// votes.json: pack id -> "voter|version" -> stored vote.
type Book = BTreeMap<String, BTreeMap<String, Stored>>;

/// The exact bytes a voter signs.
pub fn message(pack: &str, app_version: &str, ok: u32, fail: u32, signed_at: i64) -> Vec<u8> {
    format!("{DOMAIN}\n{pack}\n{app_version}\n{ok}\n{fail}\n{signed_at}").into_bytes()
}

/// Builds and signs a vote with the node's key (client side).
pub fn sign(
    key: &ring::signature::Ed25519KeyPair,
    pack: &str,
    app_version: &str,
    ok: u32,
    fail: u32,
    signed_at: i64,
) -> Vote {
    use ring::signature::KeyPair;
    let sig = key.sign(&message(pack, app_version, ok, fail, signed_at));
    Vote {
        pack: pack.to_string(),
        app_version: app_version.to_string(),
        ok,
        fail,
        signed_at,
        voter: crate::partition::hex(key.public_key().as_ref()),
        signature: crate::partition::hex(sig.as_ref()),
    }
}

/// True for an app version: `[A-Za-z0-9][A-Za-z0-9._+-]{0,39}`.
pub fn valid_version(v: &str) -> bool {
    let b = v.as_bytes();
    !b.is_empty()
        && b.len() <= 40
        && b[0].is_ascii_alphanumeric()
        && b.iter().all(|c| c.is_ascii_alphanumeric() || b"._+-".contains(c))
}

/// True for an app name: `[A-Za-z0-9._:-]{1,64}`.
pub fn valid_app(a: &str) -> bool {
    !a.is_empty() && a.len() <= 64 && a.bytes().all(|c| c.is_ascii_alphanumeric() || b"._:-".contains(&c))
}

fn lower_hex(s: &str, len: usize) -> Option<Vec<u8>> {
    if s.len() != len || !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    (0..len / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok())
        .collect()
}

fn path(root: &Path) -> std::path::PathBuf {
    serve_packs::dir(root).join("votes.json")
}

/// Reads votes.json; a missing file is empty, anything unreadable is an error (fail closed, CWE-636).
fn load(root: &Path) -> Result<Book, &'static str> {
    let p = path(root);
    match std::fs::symlink_metadata(&p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Book::new()),
        Err(_) => return Err("io"),
        Ok(m) if !m.file_type().is_file() || m.len() > MAX_FILE_BYTES => return Err("io"),
        Ok(_) => {}
    }
    let raw = std::fs::read(&p).map_err(|_| "io")?;
    serde_json::from_slice(&raw).map_err(|_| "io")
}

/// The Wilson score lower bound for `s` successes out of `n` (0 when n is 0), rounded to 3 places.
pub fn wilson(s: usize, n: usize) -> f64 {
    if n == 0 {
        return 0.0;
    }
    let (z, p, n) = (WILSON_Z, s as f64 / n as f64, n as f64);
    let lb = (p + z * z / (2.0 * n) - z * (p * (1.0 - p) / n + z * z / (4.0 * n * n)).sqrt()) / (1.0 + z * z / n);
    (lb.max(0.0) * 1000.0).round() / 1000.0
}

/// Tally of one pack: totals, score and per-version counts (never voter keys).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Tally {
    pub pack: String,
    pub ok_votes: usize,
    pub fail_votes: usize,
    pub score: f64,
    /// (app_version, ok votes, fail votes), sorted by version, oldest first (`cmp_versions`: numbers as numbers).
    pub versions: Vec<(String, usize, usize)>,
}

/// Takes the leading digits off `s` and returns them without leading zeros.
fn number<'a>(s: &mut &'a [u8]) -> &'a [u8] {
    let cur: &'a [u8] = s;
    let (d, rest) = cur.split_at(cur.iter().take_while(|c| c.is_ascii_digit()).count());
    *s = rest;
    &d[d.iter().take_while(|c| **c == b'0').count()..]
}

/// Order of two app versions, oldest first: runs of digits compare as numbers (9.0 before 10.0, 1.9 before 1.10), the
/// rest as text. A version that goes on with `-` and a letter is a pre-release and older (2.0-beta before 2.0).
/// Versions that are equal by this rule (1.1 and 1.01) fall back to text, so the order is total. Versions are free
/// text, so no rule is always right: 1.0a counts as newer than 1.0.
///
/// Security: digits are compared by length and then as text, never parsed: a long number cannot overflow (CWE-190).
fn cmp_versions(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering::Equal;
    // How a version goes on: 0 = pre-release tag, 1 = it ends here, 2 = anything else.
    let class = |s: &[u8]| match s {
        [] => 1u8,
        [b'-', c, ..] if c.is_ascii_alphabetic() => 0,
        _ => 2,
    };
    let (mut x, mut y) = (a.as_bytes(), b.as_bytes());
    loop {
        let c = class(x).cmp(&class(y));
        if c != Equal {
            return c;
        }
        let (Some(&p), Some(&q)) = (x.first(), y.first()) else {
            return a.cmp(b); // both ended
        };
        if p.is_ascii_digit() && q.is_ascii_digit() {
            let (m, n) = (number(&mut x), number(&mut y));
            let o = m.len().cmp(&n.len()).then_with(|| m.cmp(n));
            if o != Equal {
                return o;
            }
        } else if p != q {
            return p.cmp(&q);
        } else {
            (x, y) = (&x[1..], &y[1..]);
        }
    }
}

fn tally_of(id: &str, votes: Option<&BTreeMap<String, Stored>>) -> Tally {
    let mut per: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for (k, s) in votes.into_iter().flatten() {
        let ver = k.split_once('|').map_or("", |(_, v)| v).to_string();
        let e = per.entry(ver).or_default();
        if s.ok {
            e.0 += 1
        } else {
            e.1 += 1
        }
    }
    let (ok, fail) = per.values().fold((0, 0), |a, v| (a.0 + v.0, a.1 + v.1));
    let mut versions: Vec<(String, usize, usize)> = per.into_iter().map(|(v, (o, f))| (v, o, f)).collect();
    versions.sort_by(|a, b| cmp_versions(&a.0, &b.0));
    Tally {
        pack: id.to_string(),
        ok_votes: ok,
        fail_votes: fail,
        score: wilson(ok, ok + fail),
        versions,
    }
}

/// Checks and records one vote for pack `id` (the vote must name the same pack); returns the pack's new tally.
///
/// # Errors
/// `bad_vote` (shape, signature, time), `not_found` (no such pack), `own_pack` (publisher votes for itself),
/// `stale_vote` (not newer than this key's stored vote), `limit_reached` (versions / votes caps), `io`.
pub fn record(root: &Path, id: &str, body: &[u8], now_ms: i64) -> Result<Tally, &'static str> {
    if body.len() > MAX_VOTE_BYTES {
        return Err("bad_vote");
    }
    let v: Vote = serde_json::from_slice(body).map_err(|_| "bad_vote")?;
    // SECURITY: shape allow-lists before any crypto or file work (CWE-20).
    if v.pack != id
        || !serve_packs::valid_id(&v.pack)
        || !valid_version(&v.app_version)
        || v.ok > MAX_COUNT
        || v.fail > MAX_COUNT
        || v.ok + v.fail == 0
        || v.signed_at < now_ms - PAST_MS
        || v.signed_at > now_ms + AHEAD_MS
    {
        return Err("bad_vote");
    }
    let pk = lower_hex(&v.voter, 64).ok_or("bad_vote")?;
    let sig = lower_hex(&v.signature, 128).ok_or("bad_vote")?;
    // SECURITY: the signature binds key, pack, version, counts and time (CWE-347).
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &pk)
        .verify(&message(&v.pack, &v.app_version, v.ok, v.fail, v.signed_at), &sig)
        .map_err(|_| "bad_vote")?;
    let summary = serve_packs::summary(root, &v.pack).ok_or("not_found")?;
    // SECURITY: a publisher cannot raise its own pack's score (self-promotion).
    if summary.publisher == v.voter {
        return Err("own_pack");
    }
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut book = load(root)?;
    let total: usize = book.values().map(|m| m.len()).sum();
    let votes = book.entry(v.pack.clone()).or_default();
    let key = format!("{}|{}", v.voter, v.app_version);
    match votes.get(&key) {
        // SECURITY: newer replaces, equal or older is refused: a resent or old vote changes nothing (CWE-294).
        Some(s) if s.signed_at >= v.signed_at => return Err("stale_vote"),
        Some(_) => {}
        None => {
            let versions: std::collections::BTreeSet<&str> =
                votes.keys().filter_map(|k| k.split_once('|').map(|x| x.1)).collect();
            if votes.len() >= MAX_VOTES_PACK
                || total >= MAX_VOTES_TOTAL
                || (versions.len() >= MAX_VERSIONS && !versions.contains(v.app_version.as_str()))
            {
                return Err("limit_reached");
            }
        }
    }
    votes.insert(
        key,
        Stored {
            ok: v.ok > v.fail,
            signed_at: v.signed_at,
        },
    );
    let t = tally_of(&v.pack, book.get(&v.pack));
    let text = serde_json::to_vec(&book).map_err(|_| "io")?;
    serve_packs::replace_file(root, "votes.json", &text)?;
    // SECURITY: readers that keep the scores in memory see this vote on their next call, also when the new file has
    // the length and the modified time of the one before (CWE-367).
    VOTES_STORED.fetch_add(1, Ordering::SeqCst);
    Ok(t)
}

/// The tally of one pack (zeros when nobody voted).
///
/// # Errors
/// `bad_id`, `not_found`, `io`.
pub fn tally(root: &Path, id: &str) -> Result<Tally, &'static str> {
    if !serve_packs::valid_id(id) {
        return Err("bad_id");
    }
    serve_packs::summary(root, id).ok_or("not_found")?;
    let book = load(root)?;
    Ok(tally_of(id, book.get(id)))
}

/// The stamp of the votes file of `root`, for a reader that keeps [`scores`] in memory: read the stamp first, then
/// the scores, and read both again when a later stamp differs.
///
/// # Security
/// Length and modified time alone miss a vote that leaves the file the same size within one tick of the file
/// clock (one voter turning from ok to failed and another from failed to ok do that). The count of stored vote
/// files closes that gap inside this process (CWE-367); it is read BEFORE the file, so a vote stored after this
/// line changes the next stamp. A votes file written by another process is still noticed by length and time only.
pub(crate) fn scores_stamp(root: &Path) -> Stamp {
    let stored = VOTES_STORED.load(Ordering::SeqCst);
    let (len, time) = std::fs::metadata(path(root)).map_or((0, None), |m| (m.len(), m.modified().ok()));
    (len, time, stored)
}

/// The score of every pack somebody voted on (NXDB-58.W3).
///
/// # Errors
/// `io` (unreadable votes file).
pub(crate) fn scores(root: &Path) -> Result<std::collections::HashMap<String, f64>, &'static str> {
    Ok(load(root)?
        .iter()
        .map(|(id, v)| (id.clone(), tally_of(id, Some(v)).score))
        .collect())
}

/// One early warning: the newest app version on which at least k distinct voters reported, at least half failing,
/// while the pack worked (ok votes) on another version.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Warning {
    pub pack: String,
    pub apps: Vec<String>,
    pub app_version: String,
    pub reporters: usize,
    pub fail_share: f64,
    pub worked_on: Vec<String>,
}

/// Warnings for every pack (or those covering `app`), sorted by pack id. `k` is clamped to at least 3.
///
/// # Errors
/// `io` (unreadable votes file).
pub fn warnings(root: &Path, app: Option<&str>, k: usize) -> Result<Vec<Warning>, &'static str> {
    let k = k.max(MIN_WARN_K);
    let book = load(root)?;
    let mut out = Vec::new();
    for (id, votes) in &book {
        let t = tally_of(id, Some(votes));
        let mut best: Option<Warning> = None;
        for (ver, ok, fail) in &t.versions {
            let n = ok + fail;
            // SECURITY: k-anonymity: no warning, so no signal about any voter, below k voters (CWE-359).
            if n < k || fail * 2 < n {
                continue;
            }
            let worked_on: Vec<String> = t
                .versions
                .iter()
                .filter(|(v2, o2, _)| v2 != ver && *o2 > 0)
                .map(|x| x.0.clone())
                .collect();
            // `versions` is sorted oldest first, so a later hit is a newer version and replaces the earlier one.
            if worked_on.is_empty() {
                continue;
            }
            best = Some(Warning {
                pack: id.clone(),
                apps: Vec::new(),
                app_version: ver.clone(),
                reporters: n,
                fail_share: ((*fail as f64 / n as f64) * 1000.0).round() / 1000.0,
                worked_on,
            });
        }
        let Some(mut w) = best else { continue };
        let Some(s) = serve_packs::summary(root, id) else {
            continue;
        };
        if app.is_some_and(|a| !s.apps.iter().any(|x| x == a)) {
            continue;
        }
        w.apps = s.apps;
        out.push(w);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::Ed25519KeyPair;

    fn key(seed: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
    }

    fn tmp(n: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("nxdb-votes-{n}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn votes_replace_score_and_warn_at_k() {
        let d = tmp("v");
        let v: serde_json::Value = serde_json::from_str(include_str!("../tests/data/nxdb-pack-vectors.json")).unwrap();
        let (s, _) = serve_packs::publish(&d, &serde_json::to_vec(&v["ed25519"]).unwrap(), Default::default()).unwrap();
        let id = s.sha256.clone();
        let now = 1_800_000_000_000i64;
        let send = |k: &Ed25519KeyPair, ver: &str, ok: u32, fail: u32, t: i64| {
            record(
                &d,
                &id,
                &serde_json::to_vec(&sign(k, &id, ver, ok, fail, t)).unwrap(),
                now,
            )
        };
        // Five nodes: worked on 1.0, four of five fail on 2.0.
        for i in 1..=5u8 {
            send(&key(i), "1.0", 9, 0, now - 1000).unwrap();
            send(
                &key(i),
                "2.0",
                if i == 5 { 4 } else { 0 },
                if i == 5 { 0 } else { 3 },
                now - 500,
            )
            .unwrap();
        }
        let t = tally(&d, &id).unwrap();
        assert_eq!((t.ok_votes, t.fail_votes), (6, 4));
        assert_eq!(t.versions[1], ("2.0".to_string(), 1, 4));
        let w = warnings(&d, Some("ed"), 5).unwrap();
        assert_eq!(w.len(), 1);
        assert_eq!((w[0].app_version.as_str(), w[0].reporters), ("2.0", 5));
        assert_eq!(w[0].worked_on, vec!["1.0".to_string()]);
        assert!(warnings(&d, Some("ed"), 6).unwrap().is_empty(), "below k: nothing");
        assert!(warnings(&d, Some("other"), 5).unwrap().is_empty());
        // Replay of the same vote, or an older one: refused; a newer one replaces (no inflation).
        assert_eq!(send(&key(1), "2.0", 0, 3, now - 500), Err("stale_vote"));
        assert_eq!(send(&key(1), "2.0", 0, 3, now - 900), Err("stale_vote"));
        send(&key(1), "2.0", 5, 0, now).unwrap();
        assert_eq!(tally(&d, &id).unwrap().versions[1], ("2.0".to_string(), 2, 3));
        // Forged signature, wrong counts, time out of window, unknown field, publisher's own vote.
        let mut f = sign(&key(7), &id, "1.0", 1, 0, now);
        f.ok = 2;
        assert_eq!(record(&d, &id, &serde_json::to_vec(&f).unwrap(), now), Err("bad_vote"));
        assert_eq!(send(&key(7), "1.0", 0, 0, now), Err("bad_vote"));
        assert_eq!(send(&key(7), "1.0", 1001, 0, now), Err("bad_vote"));
        assert_eq!(send(&key(7), "1.0", 1, 0, now + AHEAD_MS + 1), Err("bad_vote"));
        assert_eq!(send(&key(7), "1.0", 1, 0, now - PAST_MS - 1), Err("bad_vote"));
        assert_eq!(send(&key(7), "../x", 1, 0, now), Err("bad_vote"));
        let mut extra = serde_json::to_value(sign(&key(7), &id, "1.0", 1, 0, now)).unwrap();
        extra["x"] = serde_json::json!(1);
        assert_eq!(
            record(&d, &id, &serde_json::to_vec(&extra).unwrap(), now),
            Err("bad_vote")
        );
        let zero = "0".repeat(64);
        let other = serde_json::to_vec(&sign(&key(7), &zero, "1.0", 1, 0, now)).unwrap();
        assert_eq!(record(&d, &zero, &other, now), Err("not_found"));
        assert_eq!(
            record(&d, &id, &other, now),
            Err("bad_vote"),
            "body must name the path's pack"
        );
        // Damaged votes file: fail closed.
        std::fs::write(path(&d), b"{not json").unwrap();
        assert_eq!(tally(&d, &id), Err("io"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn versions_compare_as_numbers() {
        let long = format!("{}.1", "9".repeat(40));
        let want = [
            "1.01",
            "1.1",
            "1.9",
            "1.10",
            "2.0-beta2",
            "2.0-beta10",
            "2.0-rc1",
            "2.0",
            "2.0.1",
            "9.0",
            "10.0",
            &long,
        ];
        let mut got = want.to_vec();
        got.reverse();
        got.sort_by(|a, b| cmp_versions(a, b));
        assert_eq!(got, want);
    }

    /// B5 of the findings of 2026-12-22: "10.0" sorted before "9.0", so the warning named the older version.
    #[test]
    fn warning_names_the_newest_version_by_number() {
        let d = tmp("newest");
        let v: serde_json::Value = serde_json::from_str(include_str!("../tests/data/nxdb-pack-vectors.json")).unwrap();
        let (s, _) = serve_packs::publish(&d, &serde_json::to_vec(&v["ed25519"]).unwrap(), Default::default()).unwrap();
        let now = 1_800_000_000_000i64;
        for i in 1..=3u8 {
            for (ver, ok, fail) in [("8.0", 5, 0), ("9.0", 0, 3), ("10.0", 0, 3)] {
                let vote = sign(&key(i), &s.sha256, ver, ok, fail, now - 500);
                record(&d, &s.sha256, &serde_json::to_vec(&vote).unwrap(), now).unwrap();
            }
        }
        let t = tally(&d, &s.sha256).unwrap();
        let order: Vec<&str> = t.versions.iter().map(|v| v.0.as_str()).collect();
        assert_eq!(order, ["8.0", "9.0", "10.0"]);
        let w = warnings(&d, None, 3).unwrap();
        assert_eq!(
            (w[0].app_version.as_str(), &w[0].worked_on),
            ("10.0", &vec!["8.0".to_string()])
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn wilson_bounds() {
        assert_eq!(wilson(0, 0), 0.0);
        assert!(wilson(1, 1) < 0.3, "one vote is worth little");
        assert!(wilson(95, 100) > 0.88);
    }
}

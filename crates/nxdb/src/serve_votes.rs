// =============================================================================
// File: crates/nxdb/src/serve_votes.rs
// Purpose: NXDB-58.40 (EMB-41 reputation by replay, EMB-42 app-update early warning) on the `nxdb serve` pack
//          commons. Nodes report how often a pack's skills replayed and failed on an app version (counts only). The
//          server keeps one vote per node key, pack and app version, scores each pack with the Wilson lower bound
//          over the KEYS (each is one voice) and lists an early warning when at least k distinct nodes see a pack
//          fail on a version while it worked on another. Modelled on the P2P-AI gateway commons
//          (embodied_commons.go), with four differences: a vote is SIGNED by the node's Ed25519 key, so the voter is
//          a key, not a server token; the limit on app versions holds per voter, not per pack; versions are compared
//          by number (the gateway compares them as text); and only versions with ok votes count as working (the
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
//   - One key is one voice (CWE-294, NXDB-102): an app version is free text to a voter. The score therefore counts
//     voters, each with the share of its versions on which the pack worked, and not (voter, version) pairs: one key
//     with 32 made-up versions weighs as much as one with a single version.
//   - One key cannot shut others out (CWE-770, NXDB-102): a voter holds at most 32 versions per pack. A newer vote on
//     one more version takes the place of this voter's OWN oldest vote, never of another voter's. A dropped vote
//     cannot come back: at the limit a vote has to be newer than the oldest one the voter still holds.
//   - Self-promotion: the pack's publisher key cannot vote on its own pack.
//   - CWE-359 / privacy (plan rule ENW-R3): counts only; voter keys are never listed; a warning needs at least k
//     distinct voters (default 5, minimum 3).
//   - CWE-400 / CWE-770: vote body 4 KiB, counts 0..1000, 32 versions per voter and pack, 4,096 votes per pack, 200,000
//     votes in all, 32 versions in an answer (the rest is counted, never dropped silently), votes.json read with a
//     64 MiB cap; per-token vote budget lives in serve.rs (120 per hour).
//   - CWE-636: an unreadable or malformed votes file is an error (fail closed), never silently replaced by empty.
//   - CWE-367: a reader that keeps the scores in memory (serve_consensus.rs) compares a stamp that also counts the
//     vote files this process stored, so a new vote is read even when the file's length and time did not change.
//   - CWE-20: app versions `[A-Za-z0-9][A-Za-z0-9._+-]{0,39}`, app names `[A-Za-z0-9._:-]{1,64}`.
// Dependencies: ring (Ed25519 verify, already a dependency), serde / serde_json; serve_packs.rs (ids, files).
// =============================================================================

use crate::{named_json, serve_packs};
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
/// Most app versions one voter holds votes on per pack, and most versions an answer lists.
pub const MAX_VERSIONS: usize = 32;
/// Most votes in one commons.
pub const MAX_VOTES_TOTAL: usize = 200_000;
/// NXDB-105: signed votes handed out in one `export` answer, so a replica's pull is bounded (CWE-400). A replica
/// that wants more asks again after the id it last saw.
pub const MAX_EXPORT: usize = 500;
/// Default and smallest k for warnings.
pub const DEFAULT_WARN_K: usize = 5;
pub const MIN_WARN_K: usize = 3;
const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
const PAST_MS: i64 = 30 * 24 * 3600 * 1000;
const AHEAD_MS: i64 = 5 * 60 * 1000;
const DOMAIN: &str = "nxdb-replay-vote-v1";
const WILSON_Z: f64 = 1.96;
/// One voice in whole numbers: the least common multiple of 1..=[`MAX_VERSIONS`], so that a voter's voice is split
/// over its versions without rounding and two equal weights compare equal.
const VOICE: u128 = 144_403_552_893_600;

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

/// What is kept per (voter, version): the vote (more successes than failures), its time, and — since NXDB-105 — the
/// counts and signature it came with, so a replica can check the vote itself instead of trusting this server.
///
/// Entries written before 2026-12-26 have no `signature`, and those are never handed to a replica: a server cannot
/// prove they were ever signed, so `export` leaves them out (fail closed). They still score here, where the
/// signature was checked when the vote arrived.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Stored {
    ok: bool,
    signed_at: i64,
    /// Successes the voter reported. 0 on an entry written before NXDB-105.
    #[serde(default)]
    ok_n: u32,
    /// Failures the voter reported. 0 on an entry written before NXDB-105.
    #[serde(default)]
    fail_n: u32,
    /// The vote's Ed25519 signature, 128 lowercase hex characters. Empty on an entry written before NXDB-105.
    #[serde(default)]
    signature: String,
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
    wilson_share(s as f64, n)
}

/// [`wilson`] for a sum of `n` voices of 0..=1 each, which need not be a whole number.
fn wilson_share(voices: f64, n: usize) -> f64 {
    if n == 0 {
        return 0.0;
    }
    let (z, p, n) = (WILSON_Z, voices / n as f64, n as f64);
    let lb = (p + z * z / (2.0 * n) - z * (p * (1.0 - p) / n + z * z / (4.0 * n * n)).sqrt()) / (1.0 + z * z / n);
    (lb.max(0.0) * 1000.0).round() / 1000.0
}

/// Tally of one pack: totals, score and per-version counts (never voter keys).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Tally {
    pub pack: String,
    pub ok_votes: usize,
    pub fail_votes: usize,
    /// How many distinct voters these votes come from.
    pub reporters: usize,
    /// Wilson lower bound over the voters. Each voter is one voice: the share of its versions on which the pack
    /// worked.
    pub score: f64,
    /// (app_version, ok votes, fail votes), oldest version first (`cmp_versions`: numbers as numbers): the
    /// [`MAX_VERSIONS`] versions with the most weight, where a voter's voice is split evenly over the versions it
    /// reported on.
    pub versions: Vec<(String, usize, usize)>,
    /// How many more versions have votes than `versions` lists.
    pub more_versions: usize,
}

/// The votes on one app version of one pack.
#[derive(Default)]
struct OfVersion {
    ok: usize,
    fail: usize,
    /// The voices behind them: each voter's [`VOICE`], split evenly over its versions.
    weight: u128,
}

/// The votes of one pack, counted per app version and per voter.
#[derive(Default)]
struct Count<'a> {
    versions: BTreeMap<&'a str, OfVersion>,
    /// The voices for the pack, in [`VOICE`]s.
    voices: u128,
    reporters: usize,
}

impl<'a> Count<'a> {
    /// Counts `votes`.
    ///
    /// # Security
    /// A version label is free text to the voter. Everything that ranks (the score, and which versions an answer
    /// lists) therefore goes by voters: naming more versions splits a voice, it never adds one (CWE-294).
    fn of(votes: &'a BTreeMap<String, Stored>) -> Self {
        // `record` writes the keys as "<64 hex>|<version>"; neither part can hold the separator.
        let parts = |k: &'a str| k.split_once('|').unwrap_or((k, ""));
        // Voter -> (versions on which the pack worked, versions reported on).
        let mut voters: BTreeMap<&str, (u128, u128)> = BTreeMap::new();
        for (k, s) in votes {
            let v = voters.entry(parts(k).0).or_default();
            v.0 += u128::from(s.ok);
            v.1 += 1;
        }
        let mut versions: BTreeMap<&str, OfVersion> = BTreeMap::new();
        for (k, s) in votes {
            let (voter, version) = parts(k);
            let e = versions.entry(version).or_default();
            if s.ok {
                e.ok += 1;
            } else {
                e.fail += 1;
            }
            e.weight += VOICE / voters[voter].1;
        }
        Count {
            versions,
            voices: voters.values().map(|(ok, all)| VOICE * ok / all).sum(),
            reporters: voters.len(),
        }
    }

    /// The labels for which `keep` holds, at most [`MAX_VERSIONS`] of them, oldest first. When there are more, the
    /// ones with the most weight stay, and the newer of two with equal weight.
    fn heaviest(&self, keep: impl Fn(&str, &OfVersion) -> bool) -> Vec<&'a str> {
        let mut l: Vec<(&'a str, u128)> = self
            .versions
            .iter()
            .filter(|(v, c)| keep(v, c))
            .map(|(v, c)| (*v, c.weight))
            .collect();
        l.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| cmp_versions(b.0, a.0)));
        l.truncate(MAX_VERSIONS);
        l.sort_unstable_by(|a, b| cmp_versions(a.0, b.0));
        l.into_iter().map(|x| x.0).collect()
    }

    fn score(&self) -> f64 {
        // The whole voices apart from the rest, so that a sum that is a whole number is exactly that number.
        let voices = (self.voices / VOICE) as f64 + (self.voices % VOICE) as f64 / VOICE as f64;
        wilson_share(voices, self.reporters)
    }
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
    let c = votes.map(Count::of).unwrap_or_default();
    let shown = c.heaviest(|_, _| true);
    Tally {
        pack: id.to_string(),
        ok_votes: c.versions.values().map(|v| v.ok).sum(),
        fail_votes: c.versions.values().map(|v| v.fail).sum(),
        reporters: c.reporters,
        score: c.score(),
        more_versions: c.versions.len() - shown.len(),
        versions: shown
            .into_iter()
            .map(|v| (v.to_string(), c.versions[v].ok, c.versions[v].fail))
            .collect(),
    }
}

/// Checks and records one vote for pack `id` (the vote must name the same pack); returns the pack's new tally.
///
/// # Errors
/// `bad_vote` (shape, signature, time), `not_found` (no such pack), `own_pack` (publisher votes for itself),
/// `stale_vote` (not newer than this key's stored vote on this version or, for a key that holds [`MAX_VERSIONS`]
/// versions, than its oldest vote), `limit_reached` (votes caps), `io`.
pub fn record(root: &Path, id: &str, body: &[u8], now_ms: i64) -> Result<Tally, &'static str> {
    if body.len() > MAX_VOTE_BYTES {
        return Err("bad_vote");
    }
    // SECURITY: named fields only, as the gateway reads them (NXDB-100, CWE-436).
    let v: Vote = named_json::read(body).map_err(|_| "bad_vote")?;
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
            // This voter's other votes on the pack, oldest first.
            let mut own: Vec<(i64, String)> = votes
                .range(format!("{}|", v.voter)..)
                .take_while(|(k, _)| k.starts_with(&v.voter))
                .map(|(k, s)| (s.signed_at, k.clone()))
                .collect();
            own.sort_unstable();
            let over = (own.len() + 1).saturating_sub(MAX_VERSIONS);
            if over > 0 {
                // SECURITY: a voter at its limit gives up its OWN oldest vote, so made-up versions never push out
                // what others reported (CWE-770). The new vote must be newer than the one that goes: a vote that
                // was dropped, sent again by anyone who saw it, is refused here (CWE-294).
                if own[over - 1].0 >= v.signed_at {
                    return Err("stale_vote");
                }
                for (_, k) in &own[..over] {
                    votes.remove(k);
                }
            } else if votes.len() >= MAX_VOTES_PACK || total >= MAX_VOTES_TOTAL {
                return Err("limit_reached");
            }
        }
    }
    votes.insert(
        key,
        Stored {
            ok: v.ok > v.fail,
            signed_at: v.signed_at,
            // NXDB-105: kept so a replica can verify this vote with the voter's key, instead of taking this
            // server's word for it. The signature was checked above, before anything was stored.
            ok_n: v.ok,
            fail_n: v.fail,
            signature: v.signature.clone(),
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

/// NXDB-105: the signed votes this server holds, so a replica can mirror them and check each one itself.
///
/// * `root` — the store folder (type: &Path).
/// * `after` — the cursor of the previous page: votes are ordered by `"<pack>|<voter>|<version>"` and only keys
///   strictly greater than this are returned (type: Option<&str>, at most 256 characters).
/// * `limit` — votes in this answer (type: usize, 1..=[`MAX_EXPORT`]; anything larger is clamped).
///
/// Returns the votes and the cursor to ask from next, or `None` when the last page was reached.
///
/// # Errors
/// `io` when the vote file cannot be read, `bad_cursor` when `after` is longer than 256 characters.
///
/// Security: only entries that still carry their signature are returned, so a replica never receives a vote it
/// cannot verify (fail closed, CWE-345); entries written before NXDB-105 have none and are skipped. The answer is
/// capped (CWE-400) and holds nothing but what the voter signed: pack, app version, counts, time, key and
/// signature. A voter key is public in a vote by design (it is the voice), and no question text, token or path is
/// part of an entry (CWE-359).
pub fn export(root: &Path, after: Option<&str>, limit: usize) -> Result<(Vec<Vote>, Option<String>), &'static str> {
    if after.is_some_and(|a| a.len() > 256) {
        return Err("bad_cursor");
    }
    let limit = limit.clamp(1, MAX_EXPORT);
    let book = load(root)?;
    let mut out = Vec::new();
    let mut last = None;
    'packs: for (pack, votes) in &book {
        for (key, st) in votes {
            // The cursor orders by pack first, then by the "voter|version" key, which is how the maps are ordered,
            // so a page never repeats or skips an entry even while new votes arrive (CWE-662).
            let cursor = format!("{pack}|{key}");
            if after.is_some_and(|a| cursor.as_str() <= a) {
                continue;
            }
            // SECURITY: an entry that cannot be proved is not handed on (see `Stored`).
            if st.signature.is_empty() {
                continue;
            }
            let Some((voter, app_version)) = key.split_once('|') else {
                continue;
            };
            out.push(Vote {
                pack: pack.clone(),
                app_version: app_version.to_string(),
                ok: st.ok_n,
                fail: st.fail_n,
                signed_at: st.signed_at,
                voter: voter.to_string(),
                signature: st.signature.clone(),
            });
            last = Some(cursor);
            if out.len() >= limit {
                break 'packs;
            }
        }
    }
    // A full page means there may be more; a short one is the end.
    let next = if out.len() >= limit { last } else { None };
    Ok((out, next))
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

/// One early warning: the newest app version ([`cmp_versions`]) on which at least k distinct voters reported, at
/// least half failing, while the pack worked (ok votes) on another version. `worked_on` lists at most
/// [`MAX_VERSIONS`] of those, oldest first.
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
        // Over ALL versions with votes, not only the ones a tally lists.
        let c = Count::of(votes);
        let failing = c.versions.iter().filter(|(ver, v)| {
            let n = v.ok + v.fail;
            // SECURITY: k-anonymity: no warning, so no signal about any voter, below k voters (CWE-359). A voter has
            // one vote per version, so the votes on a version are as many as its voters.
            n >= k && v.fail * 2 >= n && c.versions.iter().any(|(other, o)| other != *ver && o.ok > 0)
        });
        let Some((ver, v)) = failing.max_by(|a, b| cmp_versions(a.0, b.0)) else {
            continue;
        };
        let Some(s) = serve_packs::summary(root, id) else {
            continue;
        };
        if app.is_some_and(|a| !s.apps.iter().any(|x| x == a)) {
            continue;
        }
        let n = v.ok + v.fail;
        out.push(Warning {
            pack: id.clone(),
            apps: s.apps,
            app_version: ver.to_string(),
            reporters: n,
            fail_share: ((v.fail as f64 / n as f64) * 1000.0).round() / 1000.0,
            worked_on: c
                .heaviest(|other, o| other != *ver && o.ok > 0)
                .into_iter()
                .map(String::from)
                .collect(),
        });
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

    /// A commons with one small pack; returns its folder and the pack's id.
    fn one_pack(name: &str) -> (std::path::PathBuf, String) {
        let d = tmp(name);
        let v: serde_json::Value = serde_json::from_str(include_str!("../tests/data/nxdb-pack-vectors.json")).unwrap();
        let (s, _) = serve_packs::publish(&d, &serde_json::to_vec(&v["ed25519"]).unwrap(), Default::default()).unwrap();
        (d, s.sha256)
    }

    const NOW: i64 = 1_800_000_000_000;

    /// Voter `k` reports on `ver`: worked or failed.
    fn send(d: &Path, id: &str, k: u8, ver: &str, worked: bool, at: i64) -> Result<Tally, &'static str> {
        let v = sign(&key(k), id, ver, u32::from(worked), u32::from(!worked), at);
        record(d, id, &serde_json::to_vec(&v).unwrap(), NOW)
    }

    /// NXDB-102: a version label is free text, so naming many of them must not give a key more weight.
    #[test]
    fn one_key_is_one_voice_however_many_versions_it_names() {
        let (d, id) = one_pack("voice");
        let first = send(&d, &id, 9, "1.0", true, NOW - 1000).unwrap();
        assert_eq!((first.score, first.reporters), (wilson(1, 1), 1));
        // SECURITY: 31 more made-up versions leave the score where one vote put it (CWE-294). Counted as 32 votes
        // it would be 0.893 instead of 0.207.
        let mut last = first.clone();
        for i in 1..32 {
            last = send(&d, &id, 9, &format!("1.{i}"), true, NOW - 1000 + i).unwrap();
        }
        assert_eq!((last.ok_votes, last.reporters, last.versions.len()), (32, 1, 32));
        assert_eq!(last.score, first.score);
        assert!(wilson(32, 32) > 0.89 && first.score < 0.21);
        // Three voters who saw it fail on the real version outweigh the loud one.
        for k in 1..=3 {
            last = send(&d, &id, k, "2.0", false, NOW).unwrap();
        }
        assert_eq!((last.score, last.reporters), (wilson(1, 4), 4));
        // A voter for whom it worked on one of two versions is half a voice.
        last = send(&d, &id, 1, "1.0", true, NOW).unwrap();
        assert_eq!(last.score, wilson_share(1.5, 4));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// NXDB-102: made-up versions of one key take the place of its own votes, never of what others reported.
    #[test]
    fn a_voter_at_its_limit_gives_up_its_own_oldest_vote() {
        let (d, id) = one_pack("limit");
        let honest = send(&d, &id, 1, "17.4", true, NOW - 5000).unwrap();
        assert_eq!(honest.versions, vec![("17.4".to_string(), 1, 0)]);
        let loud = |i: i64| send(&d, &id, 9, &format!("0.{i}"), false, NOW - 1000 + i);
        for i in 0..40 {
            loud(i).unwrap();
        }
        let t = tally(&d, &id).unwrap();
        assert_eq!(
            (t.ok_votes, t.fail_votes, t.reporters),
            (1, 32, 2),
            "32 of the 40 remain"
        );
        // SECURITY: 33 versions have votes. The one left out of the answer is a made-up one: the honest voter's
        // whole voice weighs more than a thirty-second part of the loud one (CWE-770).
        assert_eq!((t.versions.len(), t.more_versions), (32, 1));
        assert_eq!(t.versions.last(), Some(&("17.4".to_string(), 1, 0)));
        assert!(
            !t.versions.iter().any(|v| v.0 == "0.8"),
            "the oldest of equal weight goes"
        );
        // SECURITY: a vote that gave way does not come back when somebody sends it again (CWE-294), and neither
        // does one with the time of the oldest vote that is left.
        assert_eq!(loud(0), Err("stale_vote"));
        assert_eq!(loud(7), Err("stale_vote"));
        assert_eq!(send(&d, &id, 9, "0.99", false, NOW - 1000 + 8), Err("stale_vote"));
        // A new version still gets its votes, and with them its warning.
        for k in 1..=3 {
            send(&d, &id, k, "18.0", false, NOW).unwrap();
        }
        let w = warnings(&d, None, 3).unwrap();
        assert_eq!((w[0].app_version.as_str(), w[0].reporters), ("18.0", 3));
        assert_eq!(w[0].worked_on, vec!["17.4".to_string()]);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The cap on a pack's votes holds for new voters; a voter at its own limit may still renew its votes.
    #[test]
    fn a_full_pack_takes_no_new_voter_but_renews_votes() {
        let (d, id) = one_pack("full");
        let me = crate::partition::hex(ring::signature::KeyPair::public_key(&key(9)).as_ref());
        // An entry as a server wrote it before NXDB-105: no counts and no signature kept. Such an entry still
        // scores and still holds its place at the caps; `export` leaves it out, which
        // `the_export_leaves_out_an_entry_that_kept_no_signature` checks.
        let vote = |at: i64| Stored {
            ok: true,
            signed_at: at,
            ok_n: 0,
            fail_n: 0,
            signature: String::new(),
        };
        let mut votes: BTreeMap<String, Stored> = (0..MAX_VERSIONS as i64)
            .map(|i| (format!("{me}|1.{i}"), vote(NOW - 1000 + i)))
            .collect();
        for i in votes.len()..MAX_VOTES_PACK {
            votes.insert(format!("{i:064x}|1.0"), vote(NOW - 1000));
        }
        let book: Book = [(id.clone(), votes)].into();
        serve_packs::replace_file(&d, "votes.json", &serde_json::to_vec(&book).unwrap()).unwrap();
        assert_eq!(send(&d, &id, 1, "1.0", true, NOW), Err("limit_reached"));
        let t = send(&d, &id, 9, "2.0", true, NOW).unwrap();
        assert_eq!(
            (t.ok_votes, t.reporters),
            (MAX_VOTES_PACK, MAX_VOTES_PACK - MAX_VERSIONS + 1)
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn versions_are_ordered_as_people_read_them() {
        // Every label comes before all that follow it, whichever of the two is asked first. The two long numbers do
        // not fit in 64 bits.
        let l: Vec<&str> = "1 1.0 1.00 1.0.1 1.2 1.02.1 1.10 9.4 10.0 010.1 99999999999999999999999999999999999999 \
                            100000000000000000000000000000000000000 V1 v1 v2 v10"
            .split(' ')
            .collect();
        assert_eq!(l.len(), 16);
        for (i, a) in l.iter().enumerate() {
            for (j, b) in l.iter().enumerate() {
                assert_eq!(cmp_versions(a, b), i.cmp(&j), "{a} against {b}");
            }
        }
        // A pre-release is older than its release (the rule `cmp_versions` follows), which the list above does not
        // cover: every label there ends either at a digit or at another label.
        assert!(cmp_versions("2.0-beta", "2.0").is_lt(), "a pre-release comes first");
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

    /// NXDB-105: an entry written before this row kept no signature, so a replica is never handed it.
    #[test]
    fn the_export_leaves_out_an_entry_that_kept_no_signature() {
        let (d, id) = one_pack("export-old");
        // One old-style entry (no signature) and one real, signed vote.
        let old: BTreeMap<String, Stored> = [(
            format!("{:064x}|1.0", 7),
            Stored {
                ok: true,
                signed_at: NOW - 1000,
                ok_n: 0,
                fail_n: 0,
                signature: String::new(),
            },
        )]
        .into();
        let book: Book = [(id.clone(), old)].into();
        serve_packs::replace_file(&d, "votes.json", &serde_json::to_vec(&book).unwrap()).unwrap();
        let (votes, next) = export(&d, None, MAX_EXPORT).unwrap();
        assert!(
            votes.is_empty(),
            "an entry with no signature is not handed on: {votes:?}"
        );
        assert!(next.is_none());

        send(&d, &id, 9, "1.0", true, NOW).unwrap();
        let (votes, _) = export(&d, None, MAX_EXPORT).unwrap();
        assert_eq!(votes.len(), 1, "the signed vote is handed on");
        assert_eq!((votes[0].ok, votes[0].fail), (1, 0), "with the counts the voter signed");
        // A page that is full means there may be more; the cursor moves forward.
        let (one, next) = export(&d, None, 1).unwrap();
        assert_eq!(one.len(), 1);
        assert!(next.is_some(), "a full page hands back a cursor");
        let (rest, _) = export(&d, next.as_deref(), MAX_EXPORT).unwrap();
        assert!(rest.is_empty(), "nothing after the last vote: {rest:?}");
        assert_eq!(export(&d, Some(&"x".repeat(257)), 1), Err("bad_cursor"));
    }
}

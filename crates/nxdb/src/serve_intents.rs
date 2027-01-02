// =============================================================================
// File: crates/nxdb/src/serve_intents.rs
// Purpose: NXDB-104 (ENW-29 gap board of the embodied commons) on `nxdb serve --embodied --packs`: which "cannot do
//          yet" gaps (NXDB-68, serve_gaps.rs) a published pack has answered, and which are still open. A node that
//          replayed a pack's skill for one asked intent reports whether it worked; once k distinct keys say it worked
//          on that app version, and they are not outnumbered by keys that say it failed, the gap counts as closed and
//          the board names the pack that closed it.
//          The rules are those of the P2P-AI gateway (`embodied_gap_board.go`, `GET /v1/embodied/gaps/board`), with
//          the difference this server always has: a report is SIGNED by the node's Ed25519 key, because one server
//          token is held by many machines (as in serve_gaps.rs and serve_votes.rs).
//          Why a report must name the intent: a pack holds many skills, and its overall replay vote (serve_votes.rs)
//          says nothing about one of them. The gateway's simulation closed 13 to 23 of 100 gaps with a skill that
//          does not work when it went by the overall vote, and none when reports had to name the intent.
// Inputs:  signed replay reports from any token holder (UNTRUSTED), board filters (UNTRUSTED), the store folder
//          (pack summaries written at publish from the verified head, serve_packs.rs) and the gap board's rows.
// Outputs: `<store>/packs/intents.json` (owner-only, temp + rename), per-pair tallies, board rows. Counts only.
// Trust boundary: everything in a report. A signature proves which key reported, not that the replay worked, and
//          whoever holds a token can make keys. "Closed" is what k testers say, never a permission: a node still
//          imports only from publishers its owner listed and checks every replayed step against the live screen
//          (plan rule ENW-R4).
// Security controls:
//   - CWE-347 / CWE-345 / CWE-290: Ed25519 over a domain-separated message (`nxdb-intent-replay-v1`) holding the
//     pack id, app, app version, intent, counts and time; checked before anything is stored. A report can only name
//     a pair the pack really carries, because the pairs come from the publisher's signed skills
//     (`body_pack::skill_pairs`, stored in the pack summary), so no report can make a pack claim a skill.
//   - CWE-294 (replay): one entry per (key, pack, app, version, intent); a newer `signed_at` replaces the older
//     entry, an equal or older one is refused. Repeating the same answer keeps the moment the answer was first given
//     (`since`), so resending cannot move a closing time; changing the answer resets it.
//   - CWE-770 (one key cannot shut others out): at most 32 entries per voter and pack; a voter at its limit gives up
//     its OWN oldest entry, never another voter's, and the new report must be newer than the one that goes.
//   - Self-promotion: the publisher key of a pack cannot report on its own pack, and keys that uploaded it do not
//     count either (`serve_packs::summary`, publisher field).
//   - CWE-359 / privacy (plan rule ENW-R3): counts only, never a key; a gap row needs k distinct reporters
//     (serve_gaps.rs) and an answer needs k distinct testers before the board calls it closed.
//   - CWE-400 / CWE-770: report body 4 KiB, counts 0..=1000, 4,096 entries per pack, 200,000 in all, 90 days,
//     200 rows and 5 answers per row in a board page; the per-token budget lives in serve.rs.
//   - CWE-636: an unreadable or malformed intents file is an error (fail closed), never silently empty.
//   - CWE-20: app `[A-Za-z0-9._:-]{1,64}`, version `[A-Za-z0-9][A-Za-z0-9._+-]{0,39}` (both as serve_votes.rs), the
//     intent menu of body_skills, whole numbers in range; no field can carry a sentence.
// Dependencies: ring (Ed25519 verify, already a dependency), serde / serde_json; serve_packs.rs (ids, summaries,
//          file writing), serve_gaps.rs (the asked rows), body_skills.rs (the intent menu).
// =============================================================================

use crate::{named_json, serve_gaps, serve_packs};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Mutex;

/// Largest report body.
pub const MAX_BODY_BYTES: usize = 4 * 1024;
/// Largest count in one report.
pub const MAX_COUNT: u32 = 1000;
/// Entries one voter may hold for one pack.
pub const MAX_PER_VOTER: usize = 32;
/// Entries one pack may hold.
pub const MAX_PER_PACK: usize = 4096;
/// Entries in the whole file.
pub const MAX_TOTAL: usize = 200_000;
/// Rows in one board page.
pub const MAX_ROWS: usize = 200;
/// Answers listed per row.
pub const MAX_ANSWERS: usize = 5;
const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
const PAST_MS: i64 = 30 * 24 * 3600 * 1000;
const AHEAD_MS: i64 = 5 * 60 * 1000;
/// An entry this old no longer counts (as for gap reports).
const MAX_AGE_MS: i64 = 90 * 24 * 3600 * 1000;
const DOMAIN: &str = "nxdb-intent-replay-v1";

/// Serializes read-modify-write of intents.json within one server process.
static LOCK: Mutex<()> = Mutex::new(());

/// A signed replay report about one (app, app version, intent) of one pack.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Report {
    /// Pack id (SHA-256 of the pack bytes, lowercase hex).
    pub pack: String,
    pub app: String,
    pub app_version: String,
    /// One word of the skill intent menu ([`crate::body_skills::SKILL_INTENTS`]).
    pub intent: String,
    pub ok: u32,
    pub fail: u32,
    /// Milliseconds since the Unix epoch, chosen by the reporter.
    pub signed_at: i64,
    /// Reporter Ed25519 public key, 64 lowercase hex characters.
    pub voter: String,
    /// Ed25519 signature over [`message`], 128 lowercase hex characters.
    pub signature: String,
}

/// What is kept per (voter, app, version, intent).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Stored {
    /// The answer: more successes than failures.
    ok: bool,
    signed_at: i64,
    /// When this answer was first given. Repeating it does not move it; changing it resets it.
    since: i64,
}

/// pack id -> "voter|app|version|intent" -> entry.
type Book = BTreeMap<String, BTreeMap<String, Stored>>;

/// The message a reporter signs.
pub fn message(pack: &str, app: &str, app_version: &str, intent: &str, ok: u32, fail: u32, signed_at: i64) -> Vec<u8> {
    format!("{DOMAIN}\n{pack}\n{app}\n{app_version}\n{intent}\n{ok}\n{fail}\n{signed_at}").into_bytes()
}

/// Builds and signs a report with the node's key (client side).
#[allow(clippy::too_many_arguments)]
pub fn sign(
    key: &ring::signature::Ed25519KeyPair,
    pack: &str,
    app: &str,
    app_version: &str,
    intent: &str,
    ok: u32,
    fail: u32,
    signed_at: i64,
) -> Report {
    use ring::signature::KeyPair;
    let sig = key.sign(&message(pack, app, app_version, intent, ok, fail, signed_at));
    Report {
        pack: pack.to_string(),
        app: app.to_string(),
        app_version: app_version.to_string(),
        intent: intent.to_string(),
        ok,
        fail,
        signed_at,
        voter: crate::partition::hex(key.public_key().as_ref()),
        signature: crate::partition::hex(sig.as_ref()),
    }
}

/// What the board says about one pack's answer to one asked pair.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Answer {
    pub pack: String,
    /// The publisher key of that pack, as the pack list already shows it.
    pub publisher: String,
    /// Distinct keys that replayed it as working on this app version.
    pub ok_reporters: usize,
    /// Distinct keys that replayed it as failing.
    pub fail_reporters: usize,
    /// When the k-th key called it working, when it counts as closed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub closed_since: Option<i64>,
}

/// One asked skill on one app version: what a report names and what the board counts.
#[derive(Debug, Clone, Copy)]
struct Pair<'a> {
    app: &'a str,
    version: &'a str,
    /// A word of the skill intent menu.
    intent: &'a str,
}

fn path(root: &Path) -> std::path::PathBuf {
    serve_packs::dir(root).join("intents.json")
}

/// Reads intents.json; a missing file is empty, anything unreadable is an error (fail closed, CWE-636).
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

fn lower_hex(s: &str, len: usize) -> Option<Vec<u8>> {
    if s.len() != len || !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    (0..len / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok())
        .collect()
}

/// Stores one signed replay report and answers with the tally of the pair it named.
///
/// # Parameters
/// - `root`: the store folder; `id`: the pack id from the route (the report must name the same one).
/// - `body`: the report as JSON (UNTRUSTED); `now_ms`: this server's time.
/// - `k`: how many distinct keys close a gap on this server (`--warn-k`), as for [`pack_rows`] and [`board`]: the sender
///   must not read "closed" where the board says "open".
///
/// # Errors
/// `bad_report` (shape, pattern, signature or time), `not_found` (no such pack), `no_such_pair` (the pack has no
/// signed skill for that app and intent), `own_pack` (the publisher), `stale_report` (an equal or older report),
/// `limit_reached` (a cap), `io`.
///
/// # Security
/// Everything in the report is untrusted. The order is: size, shape, patterns, signature, then the pack's own signed
/// pairs, then the caps; nothing is written before all of them pass (fail closed, CWE-20, CWE-347, CWE-345).
pub fn record(root: &Path, id: &str, body: &[u8], k: usize, now_ms: i64) -> Result<Answer, &'static str> {
    if body.len() > MAX_BODY_BYTES {
        return Err("bad_report");
    }
    // SECURITY: named fields only, so the same bytes mean the same here and in the Go reader (NXDB-100, CWE-436).
    let r: Report = named_json::read(body).map_err(|_| "bad_report")?;
    // SECURITY: shape allow-lists before any crypto or file work (CWE-20).
    if r.pack != id
        || !serve_packs::valid_id(&r.pack)
        || !crate::serve_votes::valid_app(&r.app)
        || !crate::serve_votes::valid_version(&r.app_version)
        || !crate::body_skills::SKILL_INTENTS.contains(&r.intent.as_str())
        || r.ok > MAX_COUNT
        || r.fail > MAX_COUNT
        || r.ok + r.fail == 0
        || r.signed_at < now_ms - PAST_MS
        || r.signed_at > now_ms + AHEAD_MS
    {
        return Err("bad_report");
    }
    let pk = lower_hex(&r.voter, 64).ok_or("bad_report")?;
    let sig = lower_hex(&r.signature, 128).ok_or("bad_report")?;
    // SECURITY: the signature binds key, pack, app, version, intent, counts and time (CWE-347).
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &pk)
        .verify(
            &message(&r.pack, &r.app, &r.app_version, &r.intent, r.ok, r.fail, r.signed_at),
            &sig,
        )
        .map_err(|_| "bad_report")?;
    let summary = serve_packs::summary(root, &r.pack).ok_or("not_found")?;
    // SECURITY: a publisher cannot close a gap with its own pack (self-promotion).
    if summary.publisher == r.voter {
        return Err("own_pack");
    }
    // SECURITY: only a pair the publisher signed can be reported on, so a report cannot invent an answer (CWE-345).
    if !summary.pairs.iter().any(|p| *p == format!("{}|{}", r.app, r.intent)) {
        return Err("no_such_pair");
    }
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut book = load(root)?;
    let total: usize = book.values().map(|m| m.len()).sum();
    let entries = book.entry(r.pack.clone()).or_default();
    let key = format!("{}|{}|{}|{}", r.voter, r.app, r.app_version, r.intent);
    let answer = r.ok > r.fail;
    let mut since = r.signed_at;
    match entries.get(&key) {
        // SECURITY: newer replaces, equal or older is refused (CWE-294).
        Some(s) if s.signed_at >= r.signed_at => return Err("stale_report"),
        // The same answer again keeps the moment it was first given, so a closing time cannot be moved by resending.
        Some(s) => {
            if s.ok == answer {
                since = s.since;
            }
        }
        None => {
            // This voter's other entries for the pack, oldest first.
            let mut own: Vec<(i64, String)> = entries
                .range(format!("{}|", r.voter)..)
                .take_while(|(k, _)| k.starts_with(&r.voter))
                .map(|(k, s)| (s.signed_at, k.clone()))
                .collect();
            own.sort_unstable();
            let over = (own.len() + 1).saturating_sub(MAX_PER_VOTER);
            if over > 0 {
                // SECURITY: a voter at its limit gives up its OWN oldest entry (CWE-770), and the new report must be
                // newer than the one that goes, so a dropped entry cannot come back (CWE-294).
                if own[over - 1].0 >= r.signed_at {
                    return Err("stale_report");
                }
                for (_, k) in &own[..over] {
                    entries.remove(k);
                }
            } else if entries.len() >= MAX_PER_PACK || total >= MAX_TOTAL {
                return Err("limit_reached");
            }
        }
    }
    entries.insert(
        key,
        Stored {
            ok: answer,
            signed_at: r.signed_at,
            since,
        },
    );
    let a = answer_of(
        &r.pack,
        &summary.publisher,
        book.get(&r.pack),
        Pair {
            app: &r.app,
            version: &r.app_version,
            intent: &r.intent,
        },
        k,
        now_ms,
    );
    let text = serde_json::to_vec(&book).map_err(|_| "io")?;
    serve_packs::replace_file(root, "intents.json", &text)?;
    Ok(a)
}

/// The tally of one pack for one asked pair on one app version.
///
/// `k` is the smallest number of distinct keys an answer needs before it counts as working, as everywhere in the
/// commons. A pair that k keys call failing, and that they are not outnumbered on, is never closed, however many
/// older successes it has (the gateway's rule: a skill that an app update broke opens its gap again).
fn answer_of(
    pack: &str,
    publisher: &str,
    entries: Option<&BTreeMap<String, Stored>>,
    pair: Pair<'_>,
    k: usize,
    now: i64,
) -> Answer {
    let suffix = format!("|{}|{}|{}", pair.app, pair.version, pair.intent);
    let mut ok: Vec<i64> = Vec::new();
    let mut fail = 0usize;
    if let Some(m) = entries {
        for (key, s) in m {
            // Only entries for this exact pair and app version, and only ones that have not expired.
            if !key.ends_with(&suffix) || now.saturating_sub(s.signed_at) > MAX_AGE_MS {
                continue;
            }
            if s.ok {
                ok.push(s.since);
            } else {
                fail += 1;
            }
        }
    }
    ok.sort_unstable();
    // Voted down: k keys say it fails and the keys that say it works do not outnumber them.
    let down = fail >= k && fail >= ok.len();
    let closed_since = (!down && ok.len() >= k).then(|| ok[k - 1]);
    Answer {
        pack: pack.to_string(),
        publisher: publisher.to_string(),
        ok_reporters: ok.len(),
        fail_reporters: fail,
        closed_since,
    }
}

/// The gap board: the asked "cannot do yet" rows with the packs that answer them.
///
/// # Parameters
/// - `root`: the store folder; `gaps`: the gap board of the same server (its rows are the asked skills).
/// - `app`, `intent`: filters (both optional); `status`: `open`, `closed` or `None` for both.
/// - `k`: distinct reporters a gap row and an answer each need; `now`: this server's time.
///
/// # Errors
/// `bad_filter` for an app, intent or status that is not allowed; `io` for an unreadable intents file; the gap
/// board's own errors.
///
/// # Security
/// Counts and pack ids only, never a reporter or tester key (CWE-359). A row is listed only when the gap board
/// itself lists it, so the k-anonymity of the asked rows holds here too.
pub fn board(
    root: &Path,
    gaps: &serve_gaps::Board,
    app: Option<&str>,
    intent: Option<&str>,
    status: Option<&str>,
    k: usize,
    now: i64,
) -> Result<Value, String> {
    if intent.is_some_and(|i| !crate::body_skills::SKILL_INTENTS.contains(&i))
        || status.is_some_and(|s| s != "open" && s != "closed")
    {
        return Err("bad_filter".into());
    }
    let asked = gaps.list(Some("cannot_do"), app, k, now)?;
    let book = load(root).map_err(|e| e.to_string())?;
    // Pack ids by the pair they answer, from the summaries written at publish (the publisher's signed skills).
    let mut by_pair: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    for id in serve_packs::ids(root) {
        let Some(s) = serve_packs::summary(root, &id) else {
            continue;
        };
        for pair in &s.pairs {
            by_pair
                .entry(pair.clone())
                .or_default()
                .push((id.clone(), s.publisher.clone()));
        }
    }
    let no_rows: Vec<Value> = Vec::new();
    let no_packs: Vec<(String, String)> = Vec::new();
    let mut rows = Vec::new();
    for row in asked["data"].as_array().unwrap_or(&no_rows) {
        let (Some(a), Some(v), Some(i)) = (row["app"].as_str(), row["app_version"].as_str(), row["intent"].as_str())
        else {
            continue;
        };
        if intent.is_some_and(|f| f != i) {
            continue;
        }
        let mut answers: Vec<Answer> = by_pair
            .get(&format!("{a}|{i}"))
            .unwrap_or(&no_packs)
            .iter()
            .map(|(id, pub_key)| {
                answer_of(
                    id,
                    pub_key,
                    book.get(id),
                    Pair {
                        app: a,
                        version: v,
                        intent: i,
                    },
                    k,
                    now,
                )
            })
            .filter(|x| x.ok_reporters + x.fail_reporters > 0)
            .collect();
        // The pack that closed it first comes first, then the one with the most keys behind it, then by id.
        answers.sort_by(|x, y| {
            (x.closed_since.is_none(), x.closed_since, y.ok_reporters, &x.pack).cmp(&(
                y.closed_since.is_none(),
                y.closed_since,
                x.ok_reporters,
                &y.pack,
            ))
        });
        let closed = answers.iter().any(|x| x.closed_since.is_some());
        if status.is_some_and(|s| (s == "closed") != closed) {
            continue;
        }
        answers.truncate(MAX_ANSWERS);
        rows.push(json!({
            "app": a,
            "app_version": v,
            "intent": i,
            "reporters": row["reporters"],
            "status": if closed { "closed" } else { "open" },
            "answers": answers,
        }));
    }
    rows.truncate(MAX_ROWS);
    Ok(json!({"object": "list", "data": rows, "min_reporters": k}))
}

/// Which pairs of a pack have reports at all, for its own page (counts only).
///
/// # Errors
/// `io` (unreadable intents file).
pub fn pack_rows(root: &Path, id: &str, k: usize, now: i64) -> Result<Value, &'static str> {
    let summary = serve_packs::summary(root, id).ok_or("not_found")?;
    let book = load(root)?;
    let mut seen: BTreeSet<(String, String, String)> = BTreeSet::new();
    if let Some(m) = book.get(id) {
        for key in m.keys() {
            let p: Vec<&str> = key.split('|').collect();
            if let [_, app, version, intent] = p[..] {
                seen.insert((app.to_string(), version.to_string(), intent.to_string()));
            }
        }
    }
    let data: Vec<Value> = seen
        .iter()
        .map(|(app, version, intent)| {
            let a = answer_of(
                id,
                &summary.publisher,
                book.get(id),
                Pair { app, version, intent },
                k,
                now,
            );
            json!({"app": app, "app_version": version, "intent": intent, "ok_reporters": a.ok_reporters,
                   "fail_reporters": a.fail_reporters, "closed_since": a.closed_since})
        })
        .collect();
    Ok(json!({"object": "list", "data": data, "min_reporters": k}))
}

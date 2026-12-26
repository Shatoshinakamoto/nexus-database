// =============================================================================
// File: crates/nxdb/src/serve_gaps.rs
// Purpose: NXDB-68 (plan section 2.17; ENW-7 and ENW-8 of the embodied network): the gap board of
//          `nxdb serve --embodied`. Machines report what their agents cannot do in an app yet (`cannot_do`) and how
//          accessible an app is to them (`a11y`), so that others know what to explore next. serve_embodied.rs hands in
//          checked callers; this file checks, keeps and lists the reports.
//          The report bodies, what is refused, and the listed rows are those of the P2P-AI gateway
//          (`embodied_gaps.go`): `nxdb body gap reports` prints bodies that both servers take, and the shared vector
//          tests/data/embodied-gaps-vector.json must give the same answers in Rust and in Go.
//          One difference on purpose: the gateway knows its caller by an API key of their own. A server here gives the
//          same token to many machines, so a report is SIGNED by its machine's Ed25519 key, as a replay vote is
//          (serve_votes.rs) and an advert (body_directory.rs).
// Inputs:  signed reports from any token holder (UNTRUSTED), list filters (UNTRUSTED), the board's own body folder.
// Outputs: rows of counts (never a key), one entry per machine and row in the body's records.
// Store layout (records kind `gapboard`): key `<kind>|<app>|<app version>|<intent or empty>|<node key>` ->
//          `[signed_at, controls, unlabeled, unreachable or null]` (zeros for `cannot_do`).
// Trust boundary: a signature proves which key reported, not that the report is true, and whoever holds a token can
//          make keys. Rows are advice about where to look, never a permission.
// Security controls:
//   - CWE-347 / CWE-345 / CWE-290: nobody reports in another machine's name: Ed25519 over a domain-separated message
//     that holds the key, the time and the exact report text.
//   - CWE-294 (replay): one entry per machine and row; only a newer `signed_at` replaces it; a report is taken from 30
//     days back to 5 minutes ahead.
//   - CWE-359 (k-anonymity, plan rule ENW-R3): a row is listed from k machines on (k as for the vote warnings, at least
//     3); the reachability median has fewer reporters than its row, so it needs k of its own; keys are never listed.
//   - Medians, not means: one wrong or hostile report cannot move a row far.
//   - CWE-20, OWASP LLM01: exact fields, app and version patterns, the intent menu, whole numbers in a range; no field
//     can carry a sentence.
//   - CWE-400 / CWE-770: report text 2 KiB, 200 reports per machine and day, 20,000 entries (the oldest goes first),
//     200 rows in an answer; serve.rs adds the hourly budget per token.
//   - Retention (CWE-359): an entry is not counted once it is 90 days old, and is then removed from the disk together
//     with the journal that held it, at the next start or the first report of a new day.
//   - CWE-636: a stored entry that does not decode stops the board instead of being skipped.
// Dependencies: ring (Ed25519), serde, serde_json (pinned, already used by nxdb).
// =============================================================================

use ring::signature::Ed25519KeyPair;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::path::Path;

use crate::body::Body;
use crate::body_directory::open_or_create;
use crate::body_records::RecSet;
use crate::body_skills::SKILL_INTENTS;
use crate::partition::hex;
use crate::serve_votes::{valid_app, valid_version};
use crate::serve_witness::{ed25519_ok, valid_key};

/// Domain prefix of report signatures.
pub const PREFIX: &str = "NXDB-GAP-REPORT-V1\n";
/// Records kind of the entries.
pub const KIND: &str = "gapboard";
/// Longest report text (the gateway's body cap).
pub const MAX_REPORT_BYTES: usize = 2 * 1024;
/// Most controls in one accessibility report (the gateway's cap).
pub const MAX_CONTROLS: u32 = 100_000;
/// Reports the board takes from one machine in 24 h.
pub const MAX_PER_DAY: usize = 200;
/// Most entries on the board (one per machine and row).
pub const MAX_ENTRIES: usize = 20_000;
/// Most rows in one answer.
pub const MAX_ROWS: usize = 200;
/// How long an entry counts.
pub const MAX_AGE_MS: i64 = 90 * DAY_MS;
const DAY_MS: i64 = 24 * 3600 * 1000;
/// How old a report may be when it arrives, and how far ahead of this clock.
const PAST_MS: i64 = 30 * DAY_MS;
const AHEAD_MS: i64 = 5 * 60 * 1000;
/// Removals per journal record (`body_records` takes 128 changes in one).
const BATCH: usize = 100;

/// What a report is about: a row of the board.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Row {
    /// `a11y` or `cannot_do`.
    kind: &'static str,
    app: String,
    version: String,
    /// A word of the intent menu; empty for `a11y`.
    intent: &'static str,
}

/// One machine's latest report on a row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Entry {
    signed_at: i64,
    controls: u32,
    unlabeled: u32,
    /// `None` when the machine did not measure keyboard reachability.
    unreachable: Option<u32>,
}

/// The stored form of an [`Entry`].
type Stored = (i64, u32, u32, Option<u32>);

/// A report as it travels: the exact JSON text of the body (what the P2P-AI gateway takes), and who signed it when.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedGap {
    pub report: String,
    /// The machine's Ed25519 public key (64 lowercase hex).
    pub node_key: String,
    /// Unix ms.
    pub signed_at: i64,
    /// Ed25519 signature over [`message`] (128 lowercase hex).
    pub sig: String,
}

/// The exact bytes a machine signs.
pub fn message(node_key: &str, signed_at: i64, report: &str) -> Vec<u8> {
    format!("{PREFIX}{node_key}\n{signed_at}\n{report}").into_bytes()
}

/// Signs a report body (one of `body_gaps::reports`) with the machine's key.
///
/// # Errors
/// `bad_gap` when the board would refuse the body.
pub fn sign(key: &Ed25519KeyPair, report: &Value, now: i64) -> Result<SignedGap, String> {
    let report = report.to_string();
    parse(&report)?;
    let node_key = crate::sign::public_key_hex(key);
    let sig = hex(key.sign(&message(&node_key, now, &report)).as_ref());
    Ok(SignedGap {
        report,
        node_key,
        signed_at: now,
        sig,
    })
}

/// A whole number from 0 to [`MAX_CONTROLS`]; a fraction, text, null or a missing field is refused. `5.0` is 5, as in
/// the gateway (JSON has one kind of number).
fn count(v: Option<&Value>) -> Option<u32> {
    let f = v?.as_f64()?;
    ((0.0..=f64::from(MAX_CONTROLS)).contains(&f) && f.fract() == 0.0).then_some(f as u32)
}

/// Checks a report body: exactly `kind`, `app`, `app_version` and, for `cannot_do`, `intent`; for `a11y`, `controls`
/// (1 to 100,000), `unlabeled` and, only when it was measured, `unreachable` (neither above `controls`).
///
/// # Errors
/// `bad_gap`.
fn parse(text: &str) -> Result<(Row, Entry), String> {
    let bad = || "bad_gap".to_string();
    if text.len() > MAX_REPORT_BYTES {
        return Err(bad());
    }
    let b: serde_json::Map<String, Value> = serde_json::from_str(text).map_err(|_| bad())?;
    let word = |k: &str| b.get(k).and_then(Value::as_str).unwrap_or("");
    let (app, version) = (word("app"), word("app_version"));
    if !valid_app(app) || !valid_version(version) {
        return Err(bad());
    }
    let mut entry = Entry {
        signed_at: 0,
        controls: 0,
        unlabeled: 0,
        unreachable: None,
    };
    let (kind, intent) = match word("kind") {
        "cannot_do" => {
            let intent = SKILL_INTENTS.iter().find(|i| **i == word("intent")).ok_or_else(bad)?;
            if b.len() != 4 {
                return Err(bad());
            }
            ("cannot_do", *intent)
        }
        "a11y" => {
            entry.controls = count(b.get("controls")).filter(|n| *n > 0).ok_or_else(bad)?;
            entry.unlabeled = count(b.get("unlabeled")).ok_or_else(bad)?;
            // SECURITY (CWE-20): "not measured" is said by leaving the field out; one that is there must be a count.
            let measured = b.contains_key("unreachable");
            if measured {
                entry.unreachable = Some(count(b.get("unreachable")).ok_or_else(bad)?);
            }
            if b.len() != 5 + usize::from(measured)
                || entry.unlabeled > entry.controls
                || entry.unreachable.is_some_and(|n| n > entry.controls)
            {
                return Err(bad());
            }
            ("a11y", "")
        }
        _ => return Err(bad()),
    };
    Ok((
        Row {
            kind,
            app: app.to_string(),
            version: version.to_string(),
            intent,
        },
        entry,
    ))
}

/// Median; the mean of the two middle values for an even count.
fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(f64::total_cmp);
    match (v.len(), v.len() / 2) {
        (0, _) => 0.0,
        (n, m) if n % 2 == 1 => v[m],
        (_, m) => (v[m - 1] + v[m]) / 2.0,
    }
}

/// A number as the gateway writes it: a whole one without a fraction part.
fn number(x: f64) -> Value {
    if x.fract() == 0.0 {
        json!(x as u64)
    } else {
        json!(x)
    }
}

/// A share rounded to three digits.
fn share(x: f64) -> Value {
    number((x * 1000.0 + 0.5).floor() / 1000.0)
}

/// The gap board: entries in memory, kept in a body of their own.
pub struct Board {
    body: Body,
    rows: BTreeMap<Row, BTreeMap<String, Entry>>,
    /// Entries in all rows.
    entries: usize,
    /// When each machine's reports of the last 24 h came in (memory only, as in the gateway).
    today: BTreeMap<String, VecDeque<i64>>,
    /// When old entries were last removed.
    cleaned: i64,
}

impl Board {
    /// Opens the board's body in `dir` (created when absent) and removes entries past their age.
    ///
    /// # Errors
    /// Body errors; `store` for an entry that does not decode (damage: fail closed, CWE-636).
    pub fn open(dir: &Path, now: i64) -> Result<Board, String> {
        let mut body = open_or_create(dir)?;
        // The journal is no archive of who reported what: a short history is enough (CWE-359, CWE-400).
        body.set_history_keep(1 << 20);
        let mut rows: BTreeMap<Row, BTreeMap<String, Entry>> = BTreeMap::new();
        let mut entries = 0;
        for (key, text) in body.stores()?.scan_text(KIND, "") {
            let (row, node, e) = decode(key, text).ok_or("store")?;
            rows.entry(row).or_default().insert(node, e);
            entries += 1;
        }
        let mut b = Board {
            body,
            rows,
            entries,
            today: BTreeMap::new(),
            cleaned: now,
        };
        b.clean(now)?;
        Ok(b)
    }

    /// Removes entries past [`MAX_AGE_MS`], also from the journal's history.
    fn clean(&mut self, now: i64) -> Result<(), String> {
        let old: Vec<(Row, String)> = self
            .rows
            .iter()
            .flat_map(|(r, m)| m.iter().map(move |(n, e)| (r, n, e)))
            .filter(|(_, _, e)| expired(e, now))
            .map(|(r, n, _)| (r.clone(), n.clone()))
            .collect();
        for part in old.chunks(BATCH) {
            self.body
                .stores_write(part.iter().map(|(r, n)| RecSet::del(KIND, &key_of(r, n))).collect())?;
            part.iter().for_each(|(r, n)| self.forget(r, n));
        }
        if !old.is_empty() {
            // SECURITY (CWE-359): a removed report leaves the journal too, not only the current state.
            self.body.trim()?;
        }
        self.cleaned = now;
        Ok(())
    }

    /// Drops an entry from memory.
    fn forget(&mut self, row: &Row, node: &str) {
        if let Some(m) = self.rows.get_mut(row) {
            if m.remove(node).is_some() {
                self.entries -= 1;
            }
            if m.is_empty() {
                self.rows.remove(row);
            }
        }
    }

    /// Checks and keeps a machine's report; it replaces the machine's older one on the same row.
    ///
    /// # Errors
    /// `bad_gap` (shape, menu, signature, or a time outside the window), `stale_report` (not newer than the kept one),
    /// `daily_limit`, body write errors.
    pub fn put(&mut self, s: &SignedGap, now: i64) -> Result<(), String> {
        let (row, mut entry) = parse(&s.report)?;
        entry.signed_at = s.signed_at;
        // SECURITY: the signature covers the exact text received, the key and the time (CWE-347, CWE-294).
        if s.signed_at > now.saturating_add(AHEAD_MS)
            || s.signed_at < now.saturating_sub(PAST_MS)
            || !valid_key(&s.node_key)
            || !ed25519_ok(&s.node_key, &message(&s.node_key, s.signed_at, &s.report), &s.sig)
        {
            return Err("bad_gap".into());
        }
        if now.saturating_sub(self.cleaned) >= DAY_MS {
            self.clean(now)?;
        }
        let held = self.rows.get(&row).and_then(|m| m.get(&s.node_key));
        if held.is_some_and(|h| h.signed_at >= entry.signed_at) {
            return Err("stale_report".into());
        }
        let new = held.is_none();
        // Only reports that are taken count, so nobody can use up a machine's day by sending its old reports again.
        self.today.retain(|_, q| {
            q.retain(|t| now.saturating_sub(*t) < DAY_MS);
            !q.is_empty()
        });
        if self.today.get(&s.node_key).is_some_and(|q| q.len() >= MAX_PER_DAY) {
            return Err("daily_limit".into());
        }
        let stored: Stored = (entry.signed_at, entry.controls, entry.unlabeled, entry.unreachable);
        let mut sets = vec![RecSet::put(KIND, &key_of(&row, &s.node_key), json!(stored))];
        // SECURITY (CWE-770): a full board gives up its oldest entry, as the gateway does.
        let oldest = (new && self.entries >= MAX_ENTRIES)
            .then(|| {
                self.rows
                    .iter()
                    .flat_map(|(r, m)| m.iter().map(move |(n, e)| (e.signed_at, r, n)))
                    .min()
                    .map(|(_, r, n)| (r.clone(), n.clone()))
            })
            .flatten();
        if let Some((r, n)) = &oldest {
            sets.push(RecSet::del(KIND, &key_of(r, n)));
        }
        self.body.stores_write(sets)?;
        if let Some((r, n)) = &oldest {
            self.forget(r, n);
        }
        self.entries += usize::from(new);
        self.rows.entry(row).or_default().insert(s.node_key.clone(), entry);
        self.today.entry(s.node_key.clone()).or_default().push_back(now);
        Ok(())
    }

    /// The rows that at least `k` machines reported, most reported first, at most [`MAX_ROWS`]; `kind` and `app` narrow
    /// them. The JSON is the gateway's.
    ///
    /// # Errors
    /// `bad_filter`.
    pub fn list(&self, kind: Option<&str>, app: Option<&str>, k: usize, now: i64) -> Result<Value, String> {
        if kind.is_some_and(|x| x != "cannot_do" && x != "a11y") || app.is_some_and(|a| !valid_app(a)) {
            return Err("bad_filter".into());
        }
        let mut out: Vec<(usize, String, &str, Value)> = Vec::new();
        for (row, m) in &self.rows {
            if kind.is_some_and(|x| x != row.kind) || app.is_some_and(|a| a != row.app) {
                continue;
            }
            let live: Vec<&Entry> = m.values().filter(|e| !expired(e, now)).collect();
            // SECURITY (CWE-359): k distinct machines before a row is shown.
            if live.len() < k {
                continue;
            }
            let mut v = json!({"kind": row.kind, "app": row.app, "app_version": row.version, "reporters": live.len()});
            if row.kind == "cannot_do" {
                v["intent"] = json!(row.intent);
            } else {
                let of = |n: u32, e: &Entry| f64::from(n) / f64::from(e.controls);
                v["median_controls"] = number(median(live.iter().map(|e| f64::from(e.controls)).collect()));
                v["median_unlabeled_share"] = share(median(live.iter().map(|e| of(e.unlabeled, e)).collect()));
                // A machine that did not measure reachability is left out, not counted as 0. SECURITY (CWE-359): this
                // median needs k machines of its own; below k the row does not say how many there are either.
                let reach: Vec<f64> = live.iter().filter_map(|e| Some(of(e.unreachable?, e))).collect();
                if reach.len() >= k {
                    v["reach_reporters"] = json!(reach.len());
                    v["median_unreachable_share"] = share(median(reach));
                }
            }
            out.push((
                live.len(),
                format!("{}{}{}", row.kind, row.app, row.version),
                row.intent,
                v,
            ));
        }
        out.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| (&a.1, a.2).cmp(&(&b.1, b.2))));
        out.truncate(MAX_ROWS);
        let data: Vec<Value> = out.into_iter().map(|r| r.3).collect();
        Ok(json!({"object": "list", "data": data, "min_reporters": k}))
    }
}

/// An entry this old no longer counts.
fn expired(e: &Entry, now: i64) -> bool {
    now.saturating_sub(e.signed_at) > MAX_AGE_MS
}

/// The record key of an entry. No part can hold `|`, so it splits one way only.
fn key_of(r: &Row, node: &str) -> String {
    format!("{}|{}|{}|{}|{node}", r.kind, r.app, r.version, r.intent)
}

/// A stored entry, checked by the rules of [`parse`]; `None` = damage.
fn decode(key: &str, text: &str) -> Option<(Row, String, Entry)> {
    let p: Vec<&str> = key.split('|').collect();
    let [kind, app, version, intent, node] = p[..] else {
        return None;
    };
    let (signed_at, controls, unlabeled, unreachable): Stored = serde_json::from_str(text).ok()?;
    let mut body = json!({"kind": kind, "app": app, "app_version": version});
    if kind == "cannot_do" {
        body["intent"] = json!(intent);
    } else {
        body["controls"] = json!(controls);
        body["unlabeled"] = json!(unlabeled);
        if let Some(n) = unreachable {
            body["unreachable"] = json!(n);
        }
    }
    let (row, e) = parse(&body.to_string()).ok()?;
    let e = Entry { signed_at, ..e };
    let same = (e.controls, e.unlabeled, e.unreachable) == (controls, unlabeled, unreachable);
    (same && row.intent == intent && valid_key(node)).then(|| (row, node.to_string(), e))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000_000;

    fn key(seed: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
    }

    fn dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("nxdb-gaps-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn cannot(app: &str, intent: &str) -> Value {
        json!({"kind": "cannot_do", "app": app, "app_version": "1.0", "intent": intent})
    }

    /// A row shows up with its k-th machine, never sooner, and one machine counts once however often it reports.
    #[test]
    fn a_row_needs_k_machines_and_a_machine_counts_once() {
        let d = dir("k");
        let mut b = Board::open(&d, NOW).unwrap();
        for i in 0..5 {
            b.put(&sign(&key(1), &cannot("ed", "print"), NOW + i).unwrap(), NOW + i)
                .unwrap();
        }
        b.put(&sign(&key(2), &cannot("ed", "print"), NOW).unwrap(), NOW)
            .unwrap();
        assert_eq!(
            b.list(None, None, 3, NOW).unwrap(),
            json!({"object": "list", "data": [], "min_reporters": 3})
        );
        b.put(&sign(&key(3), &cannot("ed", "print"), NOW).unwrap(), NOW)
            .unwrap();
        let want = json!([{"kind": "cannot_do", "app": "ed", "app_version": "1.0", "reporters": 3, "intent": "print"}]);
        assert_eq!(b.list(None, None, 3, NOW).unwrap()["data"], want);
        assert_eq!(b.list(Some("a11y"), None, 3, NOW).unwrap()["data"], json!([]));
        assert_eq!(b.list(None, Some("ed2"), 3, NOW).unwrap()["data"], json!([]));
        assert_eq!(b.list(Some("x"), None, 3, NOW).unwrap_err(), "bad_filter");
        assert_eq!(b.list(None, Some("a b"), 3, NOW).unwrap_err(), "bad_filter");
        // The board reads the same after a restart.
        drop(b);
        let b = Board::open(&d, NOW).unwrap();
        assert_eq!(
            (b.list(None, None, 3, NOW).unwrap()["data"].clone(), b.entries),
            (want, 3)
        );
        drop(b);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// SECURITY: a report counts for the key that signed it, once, and only inside its time window.
    #[test]
    fn nobody_reports_for_another_machine_or_twice() {
        let d = dir("sig");
        let mut b = Board::open(&d, NOW).unwrap();
        let good = sign(&key(1), &cannot("ed", "print"), NOW).unwrap();
        let other = crate::sign::public_key_hex(&key(2));
        type Change = fn(&mut SignedGap, &str);
        let changes: [Change; 5] = [
            |s, other| s.node_key = other.to_string(),
            |s, _| s.signed_at += 1,
            |s, _| s.report = s.report.replace("print", "click"),
            |s, _| s.sig = s.sig.to_uppercase(),
            |s, _| s.node_key.push('0'),
        ];
        for f in changes {
            let mut s = good.clone();
            f(&mut s, &other);
            assert_eq!(b.put(&s, NOW).unwrap_err(), "bad_gap", "{s:?}");
        }
        for (at, ok) in [
            (NOW - PAST_MS - 1, false),
            (NOW + AHEAD_MS + 1, false),
            (NOW - PAST_MS, true),
            (NOW + AHEAD_MS, true),
        ] {
            let s = sign(&key(1), &cannot("ed", "print"), at).unwrap();
            assert_eq!(b.put(&s, NOW).is_ok(), ok, "{at}");
        }
        // The one signed five minutes ahead is held now: older or equal ones cannot replace it.
        assert_eq!(b.put(&good, NOW).unwrap_err(), "stale_report");
        assert_eq!(b.entries, 1);
        drop(b);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Limits: reports per machine and day (refused ones do not count), and the oldest entry of a full board goes.
    #[test]
    fn a_machine_has_a_daily_limit_and_a_full_board_gives_up_its_oldest() {
        let d = dir("limit");
        let mut b = Board::open(&d, NOW).unwrap();
        let one = sign(&key(1), &cannot("ed", "print"), NOW).unwrap();
        b.put(&one, NOW).unwrap();
        for _ in 0..300 {
            assert_eq!(b.put(&one, NOW).unwrap_err(), "stale_report");
        }
        // Filled in memory: 199 more reports of the same day.
        b.today
            .get_mut(&one.node_key)
            .unwrap()
            .extend(std::iter::repeat_n(NOW, MAX_PER_DAY - 1));
        let more = |t: i64| sign(&key(1), &cannot("ed", "click"), t).unwrap();
        assert_eq!(b.put(&more(NOW), NOW).unwrap_err(), "daily_limit");
        assert!(b
            .put(&sign(&key(2), &cannot("ed", "click"), NOW + 1).unwrap(), NOW)
            .is_ok());
        assert!(b.put(&more(NOW + DAY_MS), NOW + DAY_MS).is_ok());
        // The cap: `entries` is set to it, and the next new entry replaces the oldest, which is `one`.
        b.entries = MAX_ENTRIES;
        let t = NOW + DAY_MS;
        b.put(&sign(&key(3), &cannot("ed", "wait"), t).unwrap(), t).unwrap();
        assert_eq!(b.entries, MAX_ENTRIES);
        assert!(!b.rows.keys().any(|r| r.intent == "print"));
        assert!(b
            .body
            .stores()
            .unwrap()
            .scan_text(KIND, "cannot_do|ed|1.0|print|")
            .next()
            .is_none());
        drop(b);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Retention: an entry stops counting after 90 days and then leaves the disk, the journal included.
    #[test]
    fn an_old_report_is_not_counted_and_leaves_the_disk() {
        let d = dir("age");
        let mut b = Board::open(&d, NOW).unwrap();
        for seed in 1..=3 {
            let at = NOW + i64::from(seed) * DAY_MS;
            b.put(&sign(&key(seed), &cannot("ed", "print"), at).unwrap(), at)
                .unwrap();
        }
        let late = NOW + DAY_MS + MAX_AGE_MS;
        assert_eq!(b.list(None, None, 3, late).unwrap()["data"][0]["reporters"], 3);
        assert_eq!(b.list(None, None, 3, late + 1).unwrap()["data"], json!([]));
        let gone = crate::sign::public_key_hex(&key(1));
        let holds = |k: &str| {
            std::fs::read_dir(&d).unwrap().flatten().any(|e| {
                let bytes = std::fs::read(e.path()).unwrap_or_default();
                bytes.windows(k.len()).any(|w| w == k.as_bytes())
            })
        };
        b.body.fold().unwrap();
        assert!(holds(&gone));
        // The first report of a later day cleans up.
        b.put(&sign(&key(4), &cannot("ed", "print"), late + 1).unwrap(), late + 1)
            .unwrap();
        assert_eq!(b.entries, 3);
        b.body.fold().unwrap();
        assert!(!holds(&gone) && holds(&crate::sign::public_key_hex(&key(2))));
        drop(b);
        // So does a start.
        let b = Board::open(&d, NOW + 200 * DAY_MS).unwrap();
        assert_eq!(b.entries, 0);
        drop(b);
        assert!(!holds(&crate::sign::public_key_hex(&key(2))));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A stored entry that breaks a rule is damage: the board does not open.
    #[test]
    fn a_damaged_entry_stops_the_board() {
        let node = "ab".repeat(32);
        for (k, v) in [
            (format!("cannot_do|ed|1.0|pay|{node}"), json!([1, 0, 0, null])),
            (format!("cannot_do|ed|1.0|print|{node}"), json!([1, 2, 0, null])),
            (format!("a11y|ed|1.0||{node}"), json!([1, 2, 3, null])),
            (format!("a11y|ed|1.0|print|{node}"), json!([1, 2, 1, null])),
            (format!("a11y|ed|1.0||{node}x"), json!([1, 2, 1, null])),
            (format!("a11y|ed|1.0|{node}"), json!([1, 2, 1, null])),
            (format!("a11y|ed|1.0||{node}"), json!([1, 2, 1])),
        ] {
            let d = dir("damage");
            let mut b = Body::create(&d).unwrap();
            b.stores_write(vec![RecSet::put(KIND, &k, v)]).unwrap();
            drop(b);
            assert_eq!(Board::open(&d, NOW).err().as_deref(), Some("store"), "{k}");
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    #[test]
    fn medians_and_shares_round_as_the_gateway_does() {
        assert_eq!(median(vec![3.0, 1.0, 2.0]), 2.0);
        assert_eq!(median(vec![4.0, 1.0, 2.0, 3.0]), 2.5);
        assert_eq!(share(1.0 / 3.0).to_string(), "0.333");
        assert_eq!(share(0.0005).to_string(), "0.001");
        assert_eq!(
            (share(1.0).to_string(), share(0.0).to_string()),
            ("1".into(), "0".into())
        );
        assert_eq!(number(120.0).to_string(), "120");
        assert_eq!(number(120.5).to_string(), "120.5");
    }
}

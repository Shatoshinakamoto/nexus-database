// =============================================================================
// File: crates/nxdb/src/serve_gaps.rs
// Purpose: NXDB-68: the gap board of `nxdb serve --embodied`. Computers report what their agents cannot do yet in an app
//          (`cannot_do`) and how many controls of an app have no name or cannot be reached by keyboard (`a11y`). The board
//          lists a row only when enough different reporters sent it. Same requests, rules and answers as the P2P-AI
//          gateway (`embodied_gaps.go`, ENW-7, ENW-8, ENW-30); tests/data/embodied-gaps-vector.json holds both to it.
//            POST /v1/embodied/gaps   {kind: "cannot_do", app, app_version, intent}
//            POST /v1/embodied/gaps   {kind: "a11y", app, app_version, controls, unlabeled[, unreachable]}
//            GET  /v1/embodied/gaps?kind=&app=
//          `nxdb body gap reports` (body_gaps.rs) prints exactly these request bodies.
// Inputs:  request bodies and filters (UNTRUSTED), and the id of the access token that sent them (from serve.rs).
// Outputs: rows with counts and medians; never who reported.
// Store:   a body of its own (`<store>/embodied/gaps`), records kind `gap_report`, key
//          `<kind>|<app>|<app version>|<intent or ->|<reporter>` -> `[controls, unlabeled, unreachable or -1, at_ms]`.
// Security controls:
//   - CWE-345 / CWE-290: a reporter is the access token that sent the report, which the server has checked, and never
//     a name or key that the report states. So one token holder counts once in a row, however often it reports.
//   - CWE-359 (k-anonymity): a row needs `k` reporters, the median of `unreachable` needs `k` of its own.
//   - CWE-294: one entry for each reporter and row; a newer report replaces the older one.
//   - CWE-400 / CWE-770: request 2 KiB; reports older than 90 days are removed; at most 2,000 entries for each reporter
//     and 20,000 in all (the oldest go first); the same report again within a day writes nothing; the journal of the
//     board keeps about 8 MiB of history. How many reports a token may send in a day is limited in serve.rs.
//   - CWE-20: app, version and intent by the allow-lists of body_gaps.rs, numbers 0..=100,000; stored records are
//     checked again when they are read (`damaged_gap`).
// Dependencies: serde, serde_json (pinned); body.rs (hash-chained store), body_gaps.rs, body_skills.rs (menus).
// =============================================================================

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Deserializer};
use serde_json::{json, Value};

use crate::body::Body;
use crate::body_atlas::check_app;
use crate::body_directory::open_or_create;
use crate::body_gaps::{check_app_version, MAX_REPORT_CONTROLS};
use crate::body_records::{to_value, RecSet, MAX_SETS};
use crate::body_skills::check_intent;

/// Largest request body (the gateway's limit).
pub const MAX_REPORT_BYTES: usize = 2 * 1024;
/// Reports that one token may send in a day (serve.rs counts them).
pub const REPORTS_PER_DAY: usize = 200;
/// Most rows in one answer.
pub const MAX_LIST: usize = 200;
/// Entries of one reporter, and of all of them.
const MAX_ENTRIES_REPORTER: usize = 2_000;
const MAX_ENTRIES: usize = 20_000;
const DAY_MS: i64 = 86_400_000;
/// How long a report counts.
const MAX_AGE_MS: i64 = 90 * DAY_MS;
/// Journal history the board keeps. Nothing reads it, but it shows the last changes when something looks wrong.
const HISTORY_BYTES: u64 = 8 * 1024 * 1024;
/// Records kind. `embodied_gap` and `embodied_gap_daily` of the first version (24 to 26 December 2026, never released) are
/// left alone and not counted: they hold keys that a sender could make up.
const KIND: &str = "gap_report";
/// The word for "no intent" in a key, and the number for "not measured" in a value.
const NO_INTENT: &str = "-";
const NOT_MEASURED: i64 = -1;

/// `[controls, unlabeled, unreachable or -1, at_ms]`.
type Stored = (i64, i64, i64, i64);

/// A whole number 0..=100,000. SECURITY (CWE-20): `null`, text, fractions and negative numbers are refused, so a sender's
/// mistake is never read as "not measured" or 0. `5.0` is 5, as in the gateway.
fn count<'de, D: Deserializer<'de>>(d: D) -> Result<i64, D::Error> {
    let f = f64::deserialize(d)?;
    if f < 0.0 || f > MAX_REPORT_CONTROLS as f64 || f.fract() != 0.0 {
        return Err(serde::de::Error::custom("not a count"));
    }
    Ok(f as i64)
}

/// A count that may be left out, but not be `null`.
fn measured<'de, D: Deserializer<'de>>(d: D) -> Result<Option<i64>, D::Error> {
    count(d).map(Some)
}

/// A report as it is sent. Unknown keys are refused.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Sent {
    CannotDo {
        app: String,
        app_version: String,
        intent: String,
    },
    A11y {
        app: String,
        app_version: String,
        #[serde(deserialize_with = "count")]
        controls: i64,
        #[serde(deserialize_with = "count")]
        unlabeled: i64,
        /// Left out when the reporter could not measure it (ENW-30).
        #[serde(default, deserialize_with = "measured")]
        unreachable: Option<i64>,
    },
}

/// A checked report: the row it belongs to and its numbers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// `<kind>|<app>|<app version>|<intent or ->|`: none of the parts can hold `|`, so it splits one way only.
    row: String,
    numbers: (i64, i64, i64),
}

impl Report {
    /// Reads and checks a request body.
    ///
    /// # Errors
    /// `bad_gap` (not one of the two shapes), `bad_app`, `bad_app_version`, `bad_intent`, `bad_count`.
    pub fn parse(body: &[u8]) -> Result<Report, String> {
        if body.len() > MAX_REPORT_BYTES {
            return Err("bad_gap".into());
        }
        let sent: Sent = serde_json::from_slice(body).map_err(|_| "bad_gap")?;
        let (kind, app, version, intent, numbers) = match &sent {
            Sent::CannotDo {
                app,
                app_version,
                intent,
            } => {
                check_intent(Some(intent)).map_err(|_| "bad_intent")?;
                ("cannot_do", app, app_version, intent.as_str(), (0, 0, NOT_MEASURED))
            }
            Sent::A11y {
                app,
                app_version,
                controls,
                unlabeled,
                unreachable,
            } => {
                let x = unreachable.unwrap_or(NOT_MEASURED);
                if *controls < 1 || unlabeled > controls || x > *controls {
                    return Err("bad_count".into());
                }
                ("a11y", app, app_version, NO_INTENT, (*controls, *unlabeled, x))
            }
        };
        check_app(app)?;
        check_app_version(version)?;
        Ok(Report {
            row: format!("{kind}|{app}|{version}|{intent}|"),
            numbers,
        })
    }
}

/// One stored entry.
struct Entry<'a> {
    kind: &'a str,
    app: &'a str,
    version: &'a str,
    intent: &'a str,
    reporter: &'a str,
    v: Stored,
}

/// Splits and checks a stored record. SECURITY (CWE-20, CWE-636): what [`Report::parse`] could not have written is damage.
fn entry<'a>(key: &'a str, text: &str) -> Result<Entry<'a>, String> {
    let bad = || "damaged_gap".to_string();
    let mut p = key.split('|');
    let mut next = || p.next().ok_or_else(bad);
    let (kind, app, version, intent, reporter) = (next()?, next()?, next()?, next()?, next()?);
    let v: Stored = serde_json::from_str(text).map_err(|_| bad())?;
    let ok = p.next().is_none()
        && check_app(app).is_ok()
        && check_app_version(version).is_ok()
        && match kind {
            "cannot_do" => check_intent(Some(intent)).is_ok(),
            "a11y" => {
                let top = 1..=MAX_REPORT_CONTROLS as i64;
                intent == NO_INTENT
                    && top.contains(&v.0)
                    && (0..=v.0).contains(&v.1)
                    && (NOT_MEASURED..=v.0).contains(&v.2)
            }
            _ => false,
        };
    if !ok {
        return Err(bad());
    }
    Ok(Entry {
        kind,
        app,
        version,
        intent,
        reporter,
        v,
    })
}

/// True when a report no longer counts. A clock that was set back makes nothing expire.
fn expired(at_ms: i64, now: i64) -> bool {
    now.saturating_sub(at_ms) > MAX_AGE_MS
}

/// The gateway's median: the mean of the two middle values of an even number.
fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(f64::total_cmp);
    let n = v.len();
    match n {
        0 => 0.0,
        _ if n % 2 == 1 => v[n / 2],
        _ => (v[n / 2 - 1] + v[n / 2]) / 2.0,
    }
}

/// A number as Go writes it: `20`, not `20.0`.
fn number(f: f64) -> Value {
    if f.fract() == 0.0 {
        json!(f as i64)
    } else {
        json!(f)
    }
}

/// A share with three decimals.
fn share(v: Vec<f64>) -> Value {
    number((median(v) * 1000.0 + 0.5).floor() / 1000.0)
}

/// The board of one server.
pub struct GapBoard {
    body: Body,
}

impl GapBoard {
    /// Opens (or creates) the board's own body.
    ///
    /// # Errors
    /// Body errors: a damaged or locked board stops the server instead of starting empty (CWE-636).
    pub fn open(dir: &Path) -> Result<GapBoard, String> {
        let mut body = open_or_create(dir)?;
        // SECURITY (CWE-400): old history goes when the journal has grown to twice this size.
        body.set_history_keep(HISTORY_BYTES);
        Ok(GapBoard { body })
    }

    /// Stores a checked report of `reporter` (the id of the access token that sent it; no `|`), and removes the reports
    /// that are too old or too many.
    ///
    /// # Errors
    /// `bad_reporter`, `damaged_gap`, body write errors.
    pub fn report(&mut self, reporter: &str, r: &Report, now: i64) -> Result<(), String> {
        if reporter.is_empty() || reporter.contains('|') {
            return Err("bad_reporter".into());
        }
        let key = format!("{}{reporter}", r.row);
        let (c, u, x) = r.numbers;
        self.body.stores_change(|view| {
            let mut gone: Vec<&str> = Vec::new();
            let (mut mine, mut all) = (Vec::new(), Vec::new());
            for (k, text) in view.scan_text(KIND, "") {
                let e = entry(k, text)?;
                if k == key {
                    // Nothing new: a report that is repeated all day writes one record.
                    if (e.v.0, e.v.1, e.v.2) == (c, u, x) && now.saturating_sub(e.v.3) < DAY_MS {
                        return Ok(((), Vec::new()));
                    }
                } else if expired(e.v.3, now) {
                    gone.push(k);
                } else {
                    all.push((e.v.3, k));
                    if e.reporter == reporter {
                        mine.push((e.v.3, k));
                    }
                }
            }
            // SECURITY (CWE-770): room for the new entry. A reporter first loses entries of its own, so one token cannot
            // push out what the others said.
            for (mut list, most) in [(mine, MAX_ENTRIES_REPORTER), (all, MAX_ENTRIES)] {
                list.retain(|(_, k)| !gone.contains(k));
                list.sort_unstable();
                let over = (list.len() + 1).saturating_sub(most);
                gone.extend(list.iter().take(over).map(|(_, k)| *k));
            }
            // What does not fit into one record goes with the next report.
            gone.truncate(MAX_SETS - 1);
            let mut sets: Vec<RecSet> = gone.iter().map(|k| RecSet::del(KIND, k)).collect();
            sets.push(RecSet::put(KIND, &key, to_value(&(c, u, x, now))?));
            Ok(((), sets))
        })
    }

    /// The rows with at least `k` reporters, most reported first, at most [`MAX_LIST`].
    ///
    /// Security: counts and medians only; a row below `k` is not mentioned (CWE-359).
    ///
    /// # Errors
    /// `bad_filter`, `damaged_gap`.
    pub fn list(&self, kind: Option<&str>, app: Option<&str>, k: usize, now: i64) -> Result<Value, String> {
        if kind.is_some_and(|w| w != "cannot_do" && w != "a11y") || app.is_some_and(|a| check_app(a).is_err()) {
            return Err("bad_filter".into());
        }
        let mut rows: BTreeMap<(&str, &str, &str, &str), Vec<Stored>> = BTreeMap::new();
        for (key, text) in self.body.stores()?.scan_text(KIND, "") {
            let e = entry(key, text)?;
            if kind.is_none_or(|w| w == e.kind) && app.is_none_or(|a| a == e.app) && !expired(e.v.3, now) {
                rows.entry((e.kind, e.app, e.version, e.intent)).or_default().push(e.v);
            }
        }
        let mut listed: Vec<_> = rows.into_iter().filter(|(_, v)| v.len() >= k.max(1)).collect();
        // The gateway's order: reporters, then kind, app and version as one text, then the intent.
        listed.sort_by_cached_key(|((kind, app, version, intent), v)| {
            (Reverse(v.len()), format!("{kind}{app}{version}"), intent.to_string())
        });
        listed.truncate(MAX_LIST);
        let data: Vec<Value> = listed
            .into_iter()
            .map(|((kind, app, version, intent), v)| {
                let mut row = json!({"kind": kind, "app": app, "app_version": version, "reporters": v.len()});
                if kind == "cannot_do" {
                    row["intent"] = json!(intent);
                    return row;
                }
                let part = |n: i64, of: i64| n as f64 / of as f64;
                row["median_controls"] = number(median(v.iter().map(|e| e.0 as f64).collect()));
                row["median_unlabeled_share"] = share(v.iter().map(|e| part(e.1, e.0)).collect());
                // SECURITY (CWE-359): this median covers only those who measured it, possibly one of many. Below `k` of
                // them the row does not even say how many there are.
                let reach: Vec<f64> = v.iter().filter(|e| e.2 >= 0).map(|e| part(e.2, e.0)).collect();
                if reach.len() >= k.max(1) {
                    row["reach_reporters"] = json!(reach.len());
                    row["median_unreachable_share"] = share(reach);
                }
                row
            })
            .collect();
        Ok(json!({"object": "list", "data": data, "min_reporters": k}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_798_000_000_000;

    fn board(name: &str) -> (GapBoard, std::path::PathBuf) {
        let d = std::env::temp_dir().join(format!("nxdb_gapboard_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        (GapBoard::open(&d).unwrap(), d)
    }

    fn cannot(app: &str, intent: &str) -> Report {
        let b = json!({"kind": "cannot_do", "app": app, "app_version": "11.2", "intent": intent});
        Report::parse(&serde_json::to_vec(&b).unwrap()).unwrap()
    }

    fn rows(b: &GapBoard, k: usize, now: i64) -> Vec<Value> {
        b.list(None, None, k, now).unwrap()["data"].as_array().unwrap().clone()
    }

    #[test]
    fn only_the_two_shapes_of_the_gateway_are_read() {
        for (text, want) in [
            (r#"{"kind":"cannot_do","app":"a","app_version":"1","intent":"print"}"#, "ok"),
            (r#"{"kind":"a11y","app":"a","app_version":"1","controls":3,"unlabeled":3,"unreachable":0}"#, "ok"),
            (r#"{"kind":"a11y","app":"a","app_version":"1","controls":3.0,"unlabeled":1}"#, "ok"),
            // The first version took any key from the sender.
            (
                r#"{"kind":"cannot_do","app":"a","intent":"print","reporter_key":"00","count":3}"#,
                "bad_gap",
            ),
            (r#"{"kind":"cannot_do","app":"a","app_version":"1","intent":"pay"}"#, "bad_intent"),
            (r#"{"kind":"cannot_do","app":"a|b","app_version":"1","intent":"print"}"#, "bad_app"),
            (r#"{"kind":"cannot_do","app":"a","app_version":"1|","intent":"print"}"#, "bad_app_version"),
            (r#"{"kind":"cannot_do","app":"a","app_version":"1","intent":"print","x":1}"#, "bad_gap"),
            (r#"{"kind":"a11y","app":"a","app_version":"1","controls":3,"unlabeled":1,"unreachable":null}"#, "bad_gap"),
            (r#"{"kind":"a11y","app":"a","app_version":"1","controls":3,"unlabeled":"1"}"#, "bad_gap"),
            (r#"{"kind":"a11y","app":"a","app_version":"1","controls":3,"unlabeled":0.5}"#, "bad_gap"),
            (r#"{"kind":"a11y","app":"a","app_version":"1","controls":3,"unlabeled":-1}"#, "bad_gap"),
            (r#"{"kind":"a11y","app":"a","app_version":"1","controls":100001,"unlabeled":1}"#, "bad_gap"),
            (r#"{"kind":"a11y","app":"a","app_version":"1","controls":0,"unlabeled":0}"#, "bad_count"),
            (r#"{"kind":"a11y","app":"a","app_version":"1","controls":3,"unlabeled":4}"#, "bad_count"),
            (r#"{"kind":"a11y","app":"a","app_version":"1","controls":3,"unlabeled":1,"unreachable":4}"#, "bad_count"),
            (r#"{"kind":"else","app":"a","app_version":"1"}"#, "bad_gap"),
            ("[]", "bad_gap"),
        ] {
            let got = Report::parse(text.as_bytes()).map_or_else(|e| e, |_| "ok".into());
            assert_eq!(got, want, "{text}");
        }
        let long = format!(
            r#"{{"kind":"cannot_do","app":"a","app_version":"1","intent":"print"{}}}"#,
            " ".repeat(MAX_REPORT_BYTES)
        );
        assert_eq!(Report::parse(long.as_bytes()).unwrap_err(), "bad_gap");
    }

    #[test]
    fn a_reporter_counts_once_and_old_reports_go() {
        let (mut b, d) = board("once");
        let r = cannot("notepad", "print");
        for _ in 0..5 {
            b.report("t1", &r, NOW).unwrap();
        }
        b.report("t2", &r, NOW).unwrap();
        assert!(rows(&b, 3, NOW).is_empty(), "two reporters are not three");
        b.report("t3", &r, NOW + 40 * DAY_MS).unwrap();
        assert_eq!(rows(&b, 3, NOW + 40 * DAY_MS)[0]["reporters"], 3);
        // After 90 days the first two no longer count, and the next report removes them.
        assert!(rows(&b, 3, NOW + 91 * DAY_MS).is_empty());
        b.report("t4", &r, NOW + 91 * DAY_MS).unwrap();
        assert_eq!(b.body.stores().unwrap().scan_text(KIND, "").count(), 2);
        // The same after a restart, and names that are no token ids are refused.
        drop(b);
        let mut b = GapBoard::open(&d).unwrap();
        assert_eq!(rows(&b, 2, NOW + 91 * DAY_MS).len(), 1);
        assert_eq!(b.report("a|b", &r, NOW).unwrap_err(), "bad_reporter");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_same_report_again_writes_nothing_for_a_day() {
        let (mut b, d) = board("same");
        let r = cannot("notepad", "print");
        b.report("t1", &r, NOW).unwrap();
        let at = |b: &GapBoard| -> i64 {
            let view = b.body.stores().unwrap();
            let (k, text) = view.scan_text(KIND, "").next().unwrap();
            entry(k, text).unwrap().v.3
        };
        b.report("t1", &r, NOW + DAY_MS - 1).unwrap();
        assert_eq!(at(&b), NOW);
        b.report("t1", &r, NOW + DAY_MS).unwrap();
        assert_eq!(at(&b), NOW + DAY_MS, "renewed after a day, so it stays on the board");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn one_token_cannot_fill_the_board_or_push_others_out() {
        let (mut b, d) = board("cap");
        b.report("other", &cannot("notepad", "print"), NOW - DAY_MS).unwrap();
        // Entries as `report` would have stored them, written together to save time.
        let all: Vec<RecSet> = (0..MAX_ENTRIES_REPORTER as i64)
            .map(|i| {
                let key = format!("cannot_do|app{i}|1|print|t1");
                RecSet::put(KIND, &key, to_value(&(0, 0, NOT_MEASURED, NOW + i)).unwrap())
            })
            .collect();
        for part in all.chunks(MAX_SETS) {
            b.body.stores_write(part.to_vec()).unwrap();
        }
        b.report("t1", &cannot("new", "print"), NOW + 5_000).unwrap();
        let keys: Vec<String> = b.body.stores().unwrap().scan_text(KIND, "").map(|(k, _)| k.into()).collect();
        assert_eq!(keys.len(), MAX_ENTRIES_REPORTER + 1);
        assert!(!keys.contains(&"cannot_do|app0|1|print|t1".to_string()), "its own oldest went");
        assert!(keys.contains(&"cannot_do|notepad|11.2|print|other".to_string()));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_forged_record_refuses_the_list() {
        for (key, v) in [
            ("cannot_do|a|1|pay|t1", json!([0, 0, -1, 5])),
            ("cannot_do|a|1|print", json!([0, 0, -1, 5])),
            ("cannot_do|a|1|print|t1|x", json!([0, 0, -1, 5])),
            ("a11y|a|1|-|t1", json!([0, 0, -1, 5])),
            ("a11y|a|1|-|t1", json!([3, 4, -1, 5])),
            ("a11y|a|1|-|t1", json!([3, 1, -2, 5])),
            ("a11y|a|1|-|t1", json!({"controls": 3})),
        ] {
            let (mut b, d) = board("forged");
            b.body.stores_write(vec![RecSet::put(KIND, key, v)]).unwrap();
            assert_eq!(b.list(None, None, 3, NOW).unwrap_err(), "damaged_gap", "{key}");
            let _ = std::fs::remove_dir_all(&d);
        }
    }
}

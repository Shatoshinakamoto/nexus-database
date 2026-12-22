// =============================================================================
// File: crates/nxdb/src/body_gaps.rs
// Purpose: NXDB-67 (plan section 2.17; the body side of NXDB-58.W8 and of the embodied network's ENW-8 / ENW-29):
//          "cannot do yet" counts. When an agent could not do something in an app (no skill carries the intent, the
//          atlas has no route, a replay left its path, or it gave up), the body counts it per app and intent. The
//          counts tell the owner what to explore next, and `reports` turns them, together with the atlas'
//          accessibility counts (NXDB-58.W7), into the exact bodies the P2P-AI gateway's gap board takes
//          (`POST /v1/embodied/gaps`, kinds `cannot_do` and `a11y`). Sending them stays the node's job and the
//          person's choice: this module only counts and prints.
// Inputs:  app ids, intent words, reasons and an app version label from the agent or the operator (UNTRUSTED:
//          allow-listed below); the body's own records, atlas and skill library.
// Outputs: gap rows and ready report bodies (numbers, app ids and menu words only).
// Store layout (records kind `gap`): key `<app>|<intent>` ->
//          `[no_skill, no_route, diverged, gave_up, first_ms, last_ms]`.
// Security controls:
//   - Input validation (CWE-20): app by the atlas' allow-list (`bad_app`), intent from the fixed 14-word menu
//     (`bad_intent`: no pay, send, publish, delete or credential word exists, so no such gap can be stated),
//     reason from four fixed words (`bad_reason`), app version by the gateway's own pattern (`bad_app_version`).
//   - Bounds (CWE-770, CWE-190): at most 4,096 gap rows (`too_many_gaps`); counts saturate; stored values are
//     decoded fail closed (`damaged_gap`), never repaired silently.
//   - Privacy (CWE-359, CWE-200): a row holds an app id, a menu word, counts and two times; never a screen name,
//     a typed value or a task text. A report states only numbers that are true as published: the accessibility
//     report counts only screens whose every control reported reachability, and a gap is withheld while a skill
//     tagged for it arrived after the last failure.
//   - Integrity: every change is one record of the body's hash-chained journal (NIST AU-10), replayed and
//     verified with the body.
// Dependencies: serde / serde_json (pinned); body_atlas (`check_app`, accessibility counts), body_skills (intent
//          menu, library), body_records, body_receipts (`now_ms`). No new dependency.
// =============================================================================

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::{json, Value};

use crate::body::Body;
use crate::body_atlas::check_app;
use crate::body_receipts::now_ms;
use crate::body_records::{get_as, RecSet};
use crate::body_skills::check_intent;

/// Records kind of the gap rows.
pub const KIND: &str = "gap";
/// Why something could not be done, in stored order: no compiled skill carries the intent; the atlas has no route
/// to the goal; a replayed skill left its expected path; the agent tried and gave up.
pub const REASONS: [&str; 4] = ["no_skill", "no_route", "diverged", "gave_up"];
/// Most gap rows in one body (CWE-770).
pub const MAX_GAPS: usize = 4096;
/// The gateway's cap on `controls` in an accessibility report (P2P-AI `embodied_gaps.go`).
pub const MAX_REPORT_CONTROLS: u64 = 100_000;

/// The stored form of a row: four counts in [`REASONS`] order, then the first and the last note (ms since 1970).
type Stored = (i64, i64, i64, i64, i64, i64);

/// One gap: what could not be done in an app, how often and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Gap {
    pub app: String,
    /// One word of the intent menu (`body_skills::SKILL_INTENTS`).
    pub intent: String,
    /// All notes of this gap.
    pub count: u64,
    pub no_skill: u64,
    pub no_route: u64,
    pub diverged: u64,
    pub gave_up: u64,
    /// First and last note (ms since 1970).
    pub first_ms: i64,
    pub last_ms: i64,
    /// True when the skill library holds a skill of this app tagged with this intent (compiled here or imported).
    pub have_skill: bool,
    /// False once such a skill arrived after the last note: nothing failed since, so the gap may be closed. A
    /// later note opens it again (the skill did not help).
    pub open: bool,
}

/// What [`reports`] answers.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct GapReports {
    /// Ready bodies for the gateway's `POST /v1/embodied/gaps`, one request each.
    pub reports: Vec<Value>,
    /// Intents left out because a skill tagged for them arrived after the last failure.
    pub closed: Vec<String>,
    /// Screens the accessibility report counts, and measured screens left out to stay under the gateway's cap.
    pub a11y_screens: usize,
    pub a11y_screens_over_cap: usize,
    /// Why no accessibility report was made, when none was: `no_counted_screens` (no tree screen of the app
    /// carries counts) or `reachability_not_measured` (no screen reported reachability for every control).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub a11y_skipped: Option<&'static str>,
}

/// The gateway's app version pattern (`^[A-Za-z0-9][A-Za-z0-9._+-]{0,39}$`), checked without a regex.
///
/// # Errors
/// `bad_app_version`.
pub fn check_app_version(v: &str) -> Result<(), String> {
    let b = v.as_bytes();
    let ok = !b.is_empty()
        && b.len() <= 40
        && b[0].is_ascii_alphanumeric()
        && b.iter().all(|c| c.is_ascii_alphanumeric() || b"._+-".contains(c));
    if ok {
        Ok(())
    } else {
        Err("bad_app_version".into())
    }
}

/// SECURITY (CWE-20): both parts are allow-listed, and neither can hold `|`, so the key splits one way only.
fn key_of(app: &str, intent: &str) -> Result<String, String> {
    check_app(app)?;
    check_intent(Some(intent))?;
    Ok(format!("{app}|{intent}"))
}

/// The four counts of a stored row. SECURITY (CWE-20): fail closed, a negative count or time or a last note
/// before the first is damage, never a wrapped or silently repaired number.
fn counts_of(s: Stored) -> Result<[u64; 4], String> {
    let n = [s.0, s.1, s.2, s.3];
    if n.iter().any(|x| *x < 0) || s.4 < 0 || s.5 < s.4 {
        return Err("damaged_gap".into());
    }
    Ok(n.map(i64::unsigned_abs))
}

/// Builds the row callers see. `tagged` is the library's `(app, intent)` map ([`crate::body_skills::Skills::tagged`]).
fn row(tagged: &BTreeMap<(&str, &str), u64>, app: &str, intent: &str, s: Stored) -> Result<Gap, String> {
    let n = counts_of(s)?;
    let skill_ms = tagged.get(&(app, intent)).copied();
    Ok(Gap {
        app: app.to_string(),
        intent: intent.to_string(),
        count: n.iter().fold(0u64, |a, x| a.saturating_add(*x)),
        no_skill: n[0],
        no_route: n[1],
        diverged: n[2],
        gave_up: n[3],
        first_ms: s.4,
        last_ms: s.5,
        have_skill: skill_ms.is_some(),
        // Open unless a tagged skill was added at or after the last note (`last_ms` is not negative here).
        open: skill_ms.is_none_or(|t| t < s.5.unsigned_abs()),
    })
}

/// Counts one "could not do `intent` in `app`" (one journal record) and returns the row.
///
/// # Errors
/// `bad_app`, `bad_intent`, `bad_reason`, `too_many_gaps`, `damaged_gap`, `read_only`, journal errors.
pub fn note(body: &mut Body, app: &str, intent: &str, reason: &str) -> Result<Gap, String> {
    note_at(body, app, intent, reason, now_ms())
}

/// [`note`] at `now` (ms since 1970; a clock that went backwards never moves `last_ms` back).
///
/// # Errors
/// As [`note`].
pub fn note_at(body: &mut Body, app: &str, intent: &str, reason: &str, now: i64) -> Result<Gap, String> {
    let key = key_of(app, intent)?;
    let which = REASONS.iter().position(|r| *r == reason).ok_or("bad_reason")?;
    let now = now.max(0);
    let old = get_as::<Stored>(body.stores()?, KIND, &key).map_err(|_| "damaged_gap")?;
    // SECURITY (CWE-770): a new row only below the cap; an existing row can always be counted.
    if old.is_none() && body.stores()?.scan_text(KIND, "").count() >= MAX_GAPS {
        return Err("too_many_gaps".into());
    }
    let old = old.unwrap_or((0, 0, 0, 0, now, now));
    counts_of(old)?;
    let mut n = [old.0, old.1, old.2, old.3];
    // Saturating (CWE-190): a count that large is damage or abuse, never a reason to wrap to zero.
    n[which] = n[which].saturating_add(1);
    let stored: Stored = (n[0], n[1], n[2], n[3], old.4.min(now), old.5.max(now));
    body.stores_write(vec![RecSet::put(KIND, &key, json!(stored))])?;
    row(&body.skills()?.tagged(), app, intent, stored)
}

/// Removes a gap row (the owner or agent decided it is solved or was noise). Answers whether a row existed.
///
/// # Errors
/// `bad_app`, `bad_intent`, `read_only`, journal errors.
pub fn forget(body: &mut Body, app: &str, intent: &str) -> Result<bool, String> {
    let key = key_of(app, intent)?;
    if body.stores()?.get_text(KIND, &key).is_none() {
        return Ok(false);
    }
    body.stores_write(vec![RecSet::del(KIND, &key)])?;
    Ok(true)
}

/// The gap rows, optionally of one app, most counted first (then by app and intent, so equal bodies answer alike).
///
/// # Errors
/// `bad_app`, `damaged_gap`.
pub fn list(body: &Body, app: Option<&str>) -> Result<Vec<Gap>, String> {
    if let Some(a) = app {
        check_app(a)?;
    }
    // An app id cannot hold `|`, so `<app>|` is an exact prefix of that app's rows only.
    let prefix = app.map(|a| format!("{a}|")).unwrap_or_default();
    let tagged = body.skills()?.tagged();
    let mut out = Vec::new();
    for (key, text) in body.stores()?.scan_text(KIND, &prefix) {
        let (a, i) = key.split_once('|').ok_or("damaged_gap")?;
        // SECURITY (CWE-20): stored keys are checked again, so a forged record cannot put an off-menu word into
        // a report.
        key_of(a, i).map_err(|_| "damaged_gap")?;
        let s: Stored = serde_json::from_str(text).map_err(|_| "damaged_gap")?;
        out.push(row(&tagged, a, i, s)?);
    }
    out.sort_by(|x, y| {
        y.count
            .cmp(&x.count)
            .then_with(|| (&x.app, &x.intent).cmp(&(&y.app, &y.intent)))
    });
    Ok(out)
}

/// The ready gap reports of one app for the gateway's board: one `cannot_do` body per open gap noted at least
/// `min_count` times, and one `a11y` body from the atlas' counts over the screens whose every control reported
/// reachability.
///
/// Nothing is sent: the caller (the node helper, by the person's choice) posts each body.
///
/// # Errors
/// `bad_app`, `bad_app_version`, `bad_min_count` (0), `damaged_gap`.
pub fn reports(body: &Body, app: &str, app_version: &str, min_count: u64) -> Result<GapReports, String> {
    check_app(app)?;
    check_app_version(app_version)?;
    if min_count == 0 {
        return Err("bad_min_count".into());
    }
    let (mut reports, mut closed) = (Vec::new(), Vec::new());
    for g in list(body, Some(app))? {
        if !g.open {
            // A skill tagged for it arrived after the last failure: not published as open any more.
            closed.push(g.intent);
        } else if g.count >= min_count {
            reports.push(json!({"kind": "cannot_do", "app": app, "app_version": app_version, "intent": g.intent}));
        }
    }
    closed.sort();
    let atlas = body.atlas()?;
    // SECURITY / accuracy: publish only numbers that are true as stated. `unreachable` is counted among the
    // controls that reported reachability, so only screens where every control reported it are summed.
    let m = atlas.a11y_measured(app, MAX_REPORT_CONTROLS)?;
    let a11y_skipped = if m.states > 0 {
        reports.push(json!({"kind": "a11y", "app": app, "app_version": app_version,
            "controls": m.controls, "unlabeled": m.unlabeled, "unreachable": m.unreachable}));
        None
    } else if atlas.a11y(app)?.states_counted == 0 {
        Some("no_counted_screens")
    } else {
        Some("reachability_not_measured")
    };
    Ok(GapReports {
        reports,
        closed,
        a11y_screens: m.states,
        a11y_screens_over_cap: m.states_over_cap,
        a11y_skipped,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_version_follows_the_gateway_pattern() {
        for ok in ["1", "17.4.1", "2026.12+build-7", "a", &"9".repeat(40)] {
            assert!(check_app_version(ok).is_ok(), "{ok}");
        }
        for bad in ["", ".1", "-1", "1 2", "1/2", "v1\n", &"9".repeat(41), "1\u{e9}"] {
            assert_eq!(check_app_version(bad).unwrap_err(), "bad_app_version", "{bad:?}");
        }
    }

    #[test]
    fn keys_split_one_way_only() {
        assert_eq!(key_of("ed:main", "print").unwrap(), "ed:main|print");
        assert_eq!(key_of("ed|x", "print").unwrap_err(), "bad_app");
        assert_eq!(key_of("ed", "pay").unwrap_err(), "bad_intent");
        assert_eq!(key_of("ed", "print|x").unwrap_err(), "bad_intent");
    }

    #[test]
    fn stored_rows_decode_fail_closed_and_open_follows_the_skill_time() {
        for bad in [
            (-1, 0, 0, 0, 5, 5),
            (0, 0, 0, -3, 5, 5),
            (1, 0, 0, 0, -1, 5),
            (1, 0, 0, 0, 9, 5),
        ] {
            assert_eq!(counts_of(bad).unwrap_err(), "damaged_gap", "{bad:?}");
        }
        assert_eq!(counts_of((1, 2, 3, 4, 5, 5)).unwrap(), [1, 2, 3, 4]);
        // No tagged skill: open. A skill added before the last note: still open. At or after it: closed.
        let s = (1, 0, 2, 0, 100, 200);
        let mut tagged = BTreeMap::new();
        let g = row(&tagged, "ed", "print", s).unwrap();
        assert!((g.count, g.have_skill, g.open) == (3, false, true));
        tagged.insert(("ed", "print"), 150u64);
        let g = row(&tagged, "ed", "print", s).unwrap();
        assert!(g.have_skill && g.open);
        tagged.insert(("ed", "print"), 200);
        assert!(!row(&tagged, "ed", "print", s).unwrap().open);
        // Another app's or another intent's skill closes nothing.
        assert!(row(&tagged, "ed", "capture", s).unwrap().open && row(&tagged, "ed2", "print", s).unwrap().open);
        // Counts saturate in the sum (CWE-190).
        assert_eq!(
            row(&tagged, "ed", "capture", (i64::MAX, i64::MAX, 3, 0, 1, 1))
                .unwrap()
                .count,
            u64::MAX
        );
    }
}

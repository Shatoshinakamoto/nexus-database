//! File: crates/nxdb/tests/body_gaps.rs
//!
//! Purpose: NXDB-67 (plan section 2.17): the body's "cannot do yet" counts per app and intent and the ready gap
//! reports for the P2P-AI gateway's board (`POST /v1/embodied/gaps`). Checks the counts, their order, that they
//! live in the hash-chained journal (reopen, fold, verify), that a gap closes when a tagged skill arrives after the
//! last failure and opens again on the next one, that the reports have exactly the gateway's shapes, and that the
//! accessibility report states only measured numbers.
//!
//! Security tests: CWE-20 (off-list app, intent, reason and version refused with fixed codes and nothing written;
//! forged stored rows refuse the list instead of reaching a report), CWE-770 (row cap), CWE-359 (no screen name or
//! typed text in a row or a report), deny by default (a read-only body refuses notes).

use std::path::PathBuf;

use nxdb::body::Body;
use nxdb::body_atlas::{Action, UiNode};
use nxdb::body_gaps::{self, MAX_GAPS, REASONS};
use nxdb::body_records::RecSet;
use nxdb::body_skills::SKILL_INTENTS;
use serde_json::{json, Value};

/// A body in its own temp folder, removed when dropped.
struct Tmp(PathBuf);

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn body(tag: &str) -> (Tmp, Body) {
    let d = std::env::temp_dir().join(format!("nxdb-gaps-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let b = Body::create(&d).unwrap();
    (Tmp(d), b)
}

/// A childless node: role, name ("" = none) and keyboard reachability as the agent reported it.
fn ctl(role: &str, name: &str, focusable: Option<bool>) -> UiNode {
    UiNode {
        role: role.into(),
        name: if name.is_empty() { None } else { Some(name.into()) },
        children: vec![],
        focusable,
    }
}

fn window(title: &str, children: Vec<UiNode>) -> UiNode {
    UiNode {
        role: "window".into(),
        name: Some(title.into()),
        children,
        focusable: None,
    }
}

/// Two screens of app `ed` joined by one proven click, so a skill can be compiled from the first to the second.
fn two_screens(b: &mut Body) -> (String, String) {
    let home = b
        .observe_tree("ed", &window("Home", vec![ctl("button", "Print", None)]))
        .unwrap()
        .id;
    let done = b
        .observe_tree(
            "ed",
            &window(
                "Printed",
                vec![ctl("button", "Back", None), ctl("button", "Again", None)],
            ),
        )
        .unwrap()
        .id;
    let click = Action {
        kind: "click".into(),
        target: "button:Print".into(),
    };
    for _ in 0..3 {
        b.record(&home, &click, &done, true).unwrap();
    }
    (home, done)
}

#[test]
fn counts_live_in_the_journal_and_follow_the_skill_library() {
    let (t, mut b) = body("counts");
    let (home, done) = two_screens(&mut b);
    assert!(body_gaps::list(&b, None).unwrap().is_empty());

    // Three notes of one gap and one of another; a clock that ran backwards moves `first_ms`, never `last_ms`.
    let g = body_gaps::note_at(&mut b, "ed", "print", "no_skill", 1_000).unwrap();
    assert_eq!((g.count, g.no_skill, g.first_ms, g.last_ms), (1, 1, 1_000, 1_000));
    assert!(g.open && !g.have_skill);
    body_gaps::note_at(&mut b, "ed", "print", "diverged", 2_000).unwrap();
    let g = body_gaps::note_at(&mut b, "ed", "print", "diverged", 500).unwrap();
    assert_eq!(
        (g.count, g.no_skill, g.diverged, g.first_ms, g.last_ms),
        (3, 1, 2, 500, 2_000)
    );
    body_gaps::note_at(&mut b, "ed", "capture", "gave_up", 3_000).unwrap();
    body_gaps::note_at(&mut b, "mail:main", "read", "no_route", 3_000).unwrap();

    // Most counted first, then by app and intent; one app narrows the list.
    let order = |b: &Body, app: Option<&str>| -> Vec<(String, String, u64)> {
        body_gaps::list(b, app)
            .unwrap()
            .into_iter()
            .map(|g| (g.app, g.intent, g.count))
            .collect()
    };
    let all = vec![
        ("ed".to_string(), "print".to_string(), 3),
        ("ed".to_string(), "capture".to_string(), 1),
        ("mail:main".to_string(), "read".to_string(), 1),
    ];
    assert_eq!(order(&b, None), all);
    assert_eq!(order(&b, Some("ed")), all[..2].to_vec());
    assert!(
        order(&b, Some("e")).is_empty(),
        "an app id is matched whole, never as a prefix"
    );

    // SECURITY (CWE-20): off-list input is refused with a fixed code and nothing is written.
    let seq = b.status().unwrap().seq;
    for app in ["", "ed|x", "a b", "ed\n", &"a".repeat(65)] {
        assert_eq!(
            body_gaps::note(&mut b, app, "print", "no_skill").unwrap_err(),
            "bad_app",
            "{app:?}"
        );
        assert_eq!(body_gaps::list(&b, Some(app)).unwrap_err(), "bad_app", "{app:?}");
        assert_eq!(
            body_gaps::forget(&mut b, app, "print").unwrap_err(),
            "bad_app",
            "{app:?}"
        );
    }
    for intent in ["", "pay", "send", "delete", "PRINT", "print ", "print|x"] {
        assert_eq!(
            body_gaps::note(&mut b, "ed", intent, "no_skill").unwrap_err(),
            "bad_intent",
            "{intent:?}"
        );
        assert_eq!(
            body_gaps::forget(&mut b, "ed", intent).unwrap_err(),
            "bad_intent",
            "{intent:?}"
        );
    }
    for reason in ["", "because", "NO_SKILL", "no_skill "] {
        assert_eq!(
            body_gaps::note(&mut b, "ed", "print", reason).unwrap_err(),
            "bad_reason",
            "{reason:?}"
        );
    }
    assert_eq!(b.status().unwrap().seq, seq, "a refused note writes no record");
    for r in REASONS {
        assert!(body_gaps::note_at(&mut b, "ed", "wait", r, 4_000).is_ok(), "{r}");
    }
    assert!(SKILL_INTENTS.contains(&"wait") && body_gaps::forget(&mut b, "ed", "wait").unwrap());
    assert!(
        !body_gaps::forget(&mut b, "ed", "wait").unwrap(),
        "forgetting twice finds nothing"
    );

    // The rows are journal records: the same after a reopen and after a fold, and the body verifies.
    drop(b);
    let mut b = Body::open_rw(&t.0).unwrap();
    assert_eq!(order(&b, None), all);
    b.fold().unwrap();
    assert_eq!(order(&b, None), all);
    drop(b);
    assert!(Body::verify(&t.0).unwrap().checkpoint_matches);

    // A read-only body lists but refuses a note (deny by default).
    let ro = Body::open(&t.0).unwrap();
    assert_eq!(order(&ro, None), all);
    drop(ro);
    let mut ro = Body::open(&t.0).unwrap();
    assert_eq!(
        body_gaps::note(&mut ro, "ed", "print", "no_skill").unwrap_err(),
        "read_only"
    );
    drop(ro);

    // An untagged skill, or one tagged with another intent, closes nothing; a skill tagged `print` that arrives
    // after the last failure closes the gap; the next failure opens it again.
    let mut b = Body::open_rw(&t.0).unwrap();
    b.skill_compile("go", &home, &done, 3).unwrap();
    b.skill_compile_tagged("go-nav", &home, &done, 3, Some("navigate"))
        .unwrap();
    let print = |b: &Body| body_gaps::list(b, Some("ed")).unwrap().remove(0);
    assert!(print(&b).open && !print(&b).have_skill);
    b.skill_compile_tagged("print-it", &home, &done, 3, Some("print"))
        .unwrap();
    assert!(print(&b).have_skill && !print(&b).open);
    let r = body_gaps::reports(&b, "ed", "17.4.1", 1).unwrap();
    assert_eq!(r.closed, vec!["print".to_string()]);
    assert_eq!(
        r.reports,
        vec![
            json!({"kind": "cannot_do", "app": "ed", "app_version": "17.4.1", "intent": "capture"}),
            json!({"kind": "a11y", "app": "ed", "app_version": "17.4.1", "controls": 3, "unlabeled": 0}),
        ]
    );
    let later = b.status().unwrap().last_t as i64 + 60_000;
    let g = body_gaps::note_at(&mut b, "ed", "print", "diverged", later).unwrap();
    assert!(g.have_skill && g.open && g.count == 4);
    // Forgetting the skill leaves the gap open as well.
    b.skill_forget("print-it").unwrap();
    assert!(print(&b).open && !print(&b).have_skill);
}

#[test]
fn reports_have_the_gateway_shapes_and_only_measured_numbers() {
    let (_t, mut b) = body("reports");
    // No screen of the app at all: no accessibility report, said plainly.
    let r = body_gaps::reports(&b, "ed", "1", 1).unwrap();
    assert!(r.reports.is_empty() && r.closed.is_empty());
    assert_eq!(r.a11y_skipped, Some("no_counted_screens"));

    // Screen one reports reachability for none of its controls, screen two for only one of two: neither may be
    // stated as measured, so the report leaves `unreachable` out (an unmeasured screen is not "0 unreachable").
    b.observe_tree(
        "ed",
        &window("One", vec![ctl("button", "", None), ctl("edit", "Name", None)]),
    )
    .unwrap();
    b.observe_tree(
        "ed",
        &window(
            "Two",
            vec![
                ctl("button", "Go", Some(false)),
                ctl("link", "", None),
                ctl("text", "x", None),
            ],
        ),
    )
    .unwrap();
    let r = body_gaps::reports(&b, "ed", "1", 1).unwrap();
    assert_eq!((r.a11y_skipped, r.a11y_screens), (None, 2));
    assert_eq!(
        r.reports,
        vec![json!({"kind": "a11y", "app": "ed", "app_version": "1", "controls": 4, "unlabeled": 2})]
    );

    // Screens three and four report every control: 3 + 4 controls, 1 + 2 unlabeled, 1 + 0 mouse-only.
    b.observe_tree(
        "ed",
        &window(
            "Three",
            vec![
                ctl("button", "Ok", Some(true)),
                ctl("button", "", Some(false)),
                ctl("checkbox", "Keep", Some(true)),
            ],
        ),
    )
    .unwrap();
    b.observe_tree(
        "ed",
        &window(
            "Four",
            vec![
                ctl("button", "", Some(true)),
                ctl("edit", "", Some(true)),
                ctl("link", "More", Some(true)),
                ctl("slider", "Zoom", Some(true)),
                ctl("text", "", Some(false)),
            ],
        ),
    )
    .unwrap();
    body_gaps::note(&mut b, "ed", "print", "no_route").unwrap();
    body_gaps::note(&mut b, "ed", "print", "no_route").unwrap();
    body_gaps::note(&mut b, "ed", "rename_file", "gave_up").unwrap();
    let r = body_gaps::reports(&b, "ed", "2026.12+build-7", 2).unwrap();
    assert_eq!((r.a11y_skipped, r.a11y_screens, r.a11y_screens_over_cap), (None, 2, 0));
    assert_eq!(
        r.reports,
        vec![
            json!({"kind": "cannot_do", "app": "ed", "app_version": "2026.12+build-7", "intent": "print"}),
            json!({"kind": "a11y", "app": "ed", "app_version": "2026.12+build-7",
                   "controls": 7, "unlabeled": 3, "unreachable": 1}),
        ]
    );
    // The gateway takes exactly these keys and bounds (P2P-AI embodied_gaps.go): 4 keys for cannot_do, 6 for a measured
    // a11y report, controls 1..=100000 and both parts within it.
    for v in &body_gaps::reports(&b, "ed", "1", 1).unwrap().reports {
        let o = v.as_object().unwrap();
        match o["kind"].as_str().unwrap() {
            "cannot_do" => assert!(o.len() == 4 && SKILL_INTENTS.contains(&o["intent"].as_str().unwrap())),
            "a11y" => {
                let n = |k: &str| o[k].as_u64().unwrap();
                assert!(o.len() == 6 && (1..=100_000).contains(&n("controls")));
                assert!(n("unlabeled") <= n("controls") && n("unreachable") <= n("controls"));
            }
            k => panic!("unknown kind {k}"),
        }
    }
    // SECURITY (CWE-359): a report and a row carry ids, menu words and numbers only, never a control's name.
    let text = serde_json::to_string(&(
        body_gaps::reports(&b, "ed", "1", 1).unwrap(),
        body_gaps::list(&b, None).unwrap(),
    ))
    .unwrap();
    for name in ["Keep", "Zoom", "More", "Three", "Four", "Name"] {
        assert!(!text.contains(name), "{name} leaked into {text}");
    }

    // A cap below the measured sum leaves whole screens out and says so (ids are digests: no screen is favoured).
    let a = b.atlas().unwrap();
    let m = a.a11y_measured("ed", 5).unwrap();
    assert_eq!((m.states, m.states_over_cap), (1, 1));
    assert!(m.controls <= 5 && m.unlabeled <= m.controls && m.unreachable.unwrap() <= m.controls);
    let m = a.a11y_measured("ed", 2).unwrap();
    assert_eq!((m.states, m.states_over_cap, m.controls), (0, 2, 0));
    assert_eq!(a.a11y_measured("ed|x", 5).unwrap_err(), "bad_app");

    // Bad report arguments: fixed codes.
    for v in ["", ".1", "1 2", "1/2", &"9".repeat(41)] {
        assert_eq!(
            body_gaps::reports(&b, "ed", v, 1).unwrap_err(),
            "bad_app_version",
            "{v:?}"
        );
    }
    assert_eq!(body_gaps::reports(&b, "ed", "1", 0).unwrap_err(), "bad_min_count");
    assert_eq!(body_gaps::reports(&b, "e d", "1", 1).unwrap_err(), "bad_app");
}

/// A source that writes `focusable` only where it is true (Chrome's accessibility tree) says nothing about the controls
/// the keyboard cannot reach. Its silence must never be reported as "0 unreachable".
#[test]
fn silence_about_reachability_is_not_reported_as_zero() {
    let (_t, mut b) = body("silence");
    let mut see = |title: &str, controls: Vec<UiNode>| -> (u64, Option<u64>) {
        b.observe_tree("web", &window(title, controls)).unwrap();
        let mut r = body_gaps::reports(&b, "web", "1", 1).unwrap().reports;
        assert_eq!(r.len(), 1);
        let r = r.remove(0);
        (
            r["controls"].as_u64().unwrap(),
            r.get("unreachable").map(|n| n.as_u64().unwrap()),
        )
    };
    let yes = |name: &str| ctl("button", name, Some(true));
    // Every control of every screen has an answer: 0 is what was seen.
    assert_eq!(see("Sign in", vec![yes("Go"), yes("Help")]), (2, Some(0)));
    // One control without an answer, and no "false" anywhere: the source may just not tell.
    assert_eq!(see("Inbox", vec![yes("Reply"), ctl("link", "More", None)]), (4, None));
    // Once it says "false", the screens with an answer for every control count (the inbox stays out).
    assert_eq!(
        see("Map", vec![yes("Zoom"), ctl("slider", "Tilt", Some(false))]),
        (4, Some(1))
    );
}

#[test]
fn forged_rows_and_the_row_cap_fail_closed() {
    // SECURITY (CWE-20): a stored row that no note could have written refuses the list (and so every report)
    // instead of putting an off-menu word or a wrapped count on the network board.
    let forged: [(&str, Value); 6] = [
        ("ed|pay", json!([1, 0, 0, 0, 5, 5])),
        ("ed", json!([1, 0, 0, 0, 5, 5])),
        ("ed|print", json!([-1, 0, 0, 0, 5, 5])),
        ("ed|print", json!([1, 0, 0, 0, 9, 5])),
        ("ed|print", json!({"count": 1})),
        ("ed|print", json!([1, 0, 0, 5, 5])),
    ];
    for (i, (key, v)) in forged.iter().enumerate() {
        let (_t, mut b) = body(&format!("forged{i}"));
        b.stores_write(vec![RecSet::put(body_gaps::KIND, key, v.clone())])
            .unwrap();
        assert_eq!(body_gaps::list(&b, None).unwrap_err(), "damaged_gap", "{key} {v}");
        // The reports of app `ed` read the rows under `ed|` (a key without the bar belongs to no app).
        if key.starts_with("ed|") {
            assert_eq!(
                body_gaps::reports(&b, "ed", "1", 1).unwrap_err(),
                "damaged_gap",
                "{key} {v}"
            );
        }
    }
    // A damaged row is not counted on either (never repaired silently).
    let (_t, mut b) = body("forged-note");
    b.stores_write(vec![RecSet::put(
        body_gaps::KIND,
        "ed|print",
        json!([1, 0, 0, 0, 9, 5]),
    )])
    .unwrap();
    assert_eq!(
        body_gaps::note(&mut b, "ed", "print", "no_skill").unwrap_err(),
        "damaged_gap"
    );

    // SECURITY (CWE-770): at the cap a new row is refused; a row that exists can still be counted.
    let (_t, mut b) = body("cap");
    let mut keys: Vec<String> = Vec::new();
    'fill: for app in 0.. {
        for intent in SKILL_INTENTS {
            if keys.len() == MAX_GAPS {
                break 'fill;
            }
            keys.push(format!("app{app}|{intent}"));
        }
    }
    for chunk in keys.chunks(128) {
        b.stores_write(
            chunk
                .iter()
                .map(|k| RecSet::put(body_gaps::KIND, k, json!([1, 0, 0, 0, 1, 1])))
                .collect(),
        )
        .unwrap();
    }
    assert_eq!(body_gaps::list(&b, None).unwrap().len(), MAX_GAPS);
    assert_eq!(
        body_gaps::note(&mut b, "brand-new", "print", "no_skill").unwrap_err(),
        "too_many_gaps"
    );
    assert_eq!(body_gaps::note(&mut b, "app0", "print", "no_skill").unwrap().count, 2);
    assert!(body_gaps::forget(&mut b, "app0", "print").unwrap());
    assert_eq!(
        body_gaps::note(&mut b, "brand-new", "print", "no_skill").unwrap().count,
        1
    );
}

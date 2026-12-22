//! File: crates/nxdb/tests/body_faculties.rs
//!
//! Purpose: NXDB-58.1 / 58.2 (plan section 2.16): every nexus-embodb EMB-1 atlas test (crates/nexus-embodb/tests/
//! atlas.rs) and EMB-2 ledger test (tests/ledger.rs) mirrored on the NXDB body spine, with the same inputs and the
//! same expected answers, so the faculties keep embodb's behaviour while living in one hash-chained journal.
//! Tamper tests use the spine's own chain (journal bytes) instead of embodb's SQL `UPDATE` / `DELETE`.
//!
//! Security tests: CWE-359 (no screen text in any body file), CWE-400 (deep / huge trees, long text refused),
//! CWE-20 (unknown action kinds, bad app ids), CWE-59 (linked body folder refused), CWE-639 (finish needs the
//! lease token), CWE-835 (cycles refused), NIST AU-9 / AU-10 (edited or deleted record detected).

use std::collections::{HashSet, VecDeque};
use std::path::PathBuf;

use nxdb::body::Body;
use nxdb::body_atlas::{dhash, Action, UiNode, DEFAULT_MIN_RELIABILITY};

/// A fresh body in its own temp folder (removed when the guard drops).
struct Tmp(PathBuf);

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn body(name: &str) -> (Tmp, Body) {
    let d = std::env::temp_dir().join(format!("nxdb-bodyf-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let b = Body::create(&d).unwrap();
    (Tmp(d), b)
}

fn node(role: &str, name: &str, children: Vec<UiNode>) -> UiNode {
    UiNode {
        role: role.into(),
        name: if name.is_empty() { None } else { Some(name.into()) },
        children,
        focusable: None,
    }
}

fn screen(title: &str, buttons: &[&str]) -> UiNode {
    node(
        "window",
        title,
        buttons.iter().map(|b| node("button", b, vec![])).collect(),
    )
}

fn act(kind: &str, target: &str) -> Action {
    Action {
        kind: kind.into(),
        target: target.into(),
    }
}

// ------------------------------------------------------------------------------------------------- atlas

#[test]
fn same_structure_same_state_and_digits_masked() {
    let (_t, mut a) = body("same");
    let s1 = a.observe_tree("mail", &screen("Inbox (12)", &["Compose"])).unwrap();
    let s2 = a.observe_tree("mail", &screen("Inbox (13)", &["Compose"])).unwrap();
    assert_eq!(s1.id, s2.id, "counters must not create new states");
    assert!(s1.new && !s2.new);
    assert_eq!(s2.seen, 2);
    let s3 = a
        .observe_tree("mail", &screen("Inbox (12)", &["Compose", "Delete"]))
        .unwrap();
    assert_ne!(s1.id, s3.id);
    // Same structure in another app is another state.
    let s4 = a.observe_tree("notes", &screen("Inbox (12)", &["Compose"])).unwrap();
    assert_ne!(s1.id, s4.id);
}

#[test]
fn privacy_no_screen_text_in_any_file() {
    let (t, mut a) = body("privacy");
    let tr = node(
        "window",
        "Secret Project Falcon",
        vec![
            node("password", "hunter2-correct-horse", vec![]),
            node("edit", "alice@example.org", vec![]),
        ],
    );
    let s = a.observe_tree("mail", &tr).unwrap();
    let s2 = a.observe_tree("mail", &screen("Sent", &[])).unwrap();
    a.record(&s.id, &act("type", "edit:To"), &s2.id, true).unwrap();
    a.fold().unwrap();
    drop(a);
    for e in std::fs::read_dir(&t.0).unwrap() {
        let raw = std::fs::read(e.unwrap().path()).unwrap();
        let hay = String::from_utf8_lossy(&raw).to_lowercase();
        for secret in ["secret project falcon", "hunter2", "alice@example.org", "falcon"] {
            assert!(!hay.contains(secret), "screen text leaked: {secret}");
        }
    }
}

#[test]
fn password_names_do_not_change_state() {
    let (_t, mut a) = body("pw");
    let x = a
        .observe_tree("app", &node("window", "Login", vec![node("password", "aaa", vec![])]))
        .unwrap();
    let y = a
        .observe_tree("app", &node("window", "Login", vec![node("password", "bbb", vec![])]))
        .unwrap();
    assert_eq!(x.id, y.id);
}

/// NXDB-58.W7 / ENW-30: a childless node with the given role, name ("" = none) and keyboard reachability.
fn ctl(role: &str, name: &str, focusable: Option<bool>) -> UiNode {
    UiNode {
        focusable,
        ..node(role, name, vec![])
    }
}

/// NXDB-58.W7 / ENW-30: per-screen accessibility counts come from the tree's structure only, never change the
/// state id, survive a reopen and a fold, and a repeated sighting writes the same bytes as before this format.
#[test]
fn a11y_counts_per_screen_state() {
    let (t, mut a) = body("a11y");
    a.set_auto_fold(0);
    // Screen one: 4 controls; 2 without a name (one missing, one blank); reachability reported for 3 of them, 1 of
    // those mouse-only. The text node is no control, whatever it says about focus.
    let one = node(
        "window",
        "Editor",
        vec![
            ctl("button", "Save", Some(true)),
            ctl("button", "", Some(true)),
            ctl("Edit", "   ", Some(false)),
            ctl("checkbox", "Wrap", None),
            ctl("text", "", Some(false)),
        ],
    );
    let s1 = a.observe_tree("editor", &one).unwrap();
    // Screen two: every control named, reachability not reported. Another app and a picture state do not count.
    let s2 = a.observe_tree("editor", &screen("Open", &["Ok", "Cancel"])).unwrap();
    a.observe_tree("other", &screen("Main", &["Go"])).unwrap();
    a.observe_pixels("editor", &frame(1, 0), 64, 48).unwrap();
    assert_ne!(s1.id, s2.id);
    let r = a.atlas().unwrap().a11y("editor").unwrap();
    assert_eq!((r.states, r.states_counted), (2, 2));
    assert_eq!((r.controls, r.unlabeled, r.unreachable, r.reach_reported), (6, 2, 1, 3));
    assert_eq!(r.worst.len(), 1, "only screens with a problem are listed");
    assert_eq!(
        (r.worst[0].state.as_str(), r.worst[0].counts.stored()),
        (s1.id.as_str(), [4, 2, 1, 3])
    );

    // The flag is no part of the state id: the same screen without it is the same state, and a sighting that
    // reports no reachability keeps what the earlier one measured.
    let mut plain = one.clone();
    plain.children.iter_mut().for_each(|c| c.focusable = None);
    assert_eq!(a.observe_tree("editor", &plain).unwrap().id, s1.id);
    assert_eq!(a.atlas().unwrap().a11y("editor").unwrap(), r);
    // The app is fixed (the mouse-only field takes the keyboard now): the newest reported counts stand.
    let mut fixed = one.clone();
    fixed.children[2].focusable = Some(true);
    assert_eq!(a.observe_tree("editor", &fixed).unwrap().id, s1.id);
    let r2 = a.atlas().unwrap().a11y("editor").unwrap();
    assert_eq!(
        (r2.controls, r2.unlabeled, r2.unreachable, r2.reach_reported),
        (6, 2, 0, 3)
    );
    assert_eq!(a.atlas().unwrap().a11y("bad app!").unwrap_err(), "bad_app");
    assert_eq!(a.atlas().unwrap().a11y("unseen").unwrap().states, 0);
    drop(a);

    // Journal: counts ride only with a new state or a change (3 new tree states + 1 change); the repeat and the
    // picture state wrote records without them, byte for byte what older code wrote.
    let j = String::from_utf8(std::fs::read(t.0.join("body-00000000000000000000.journal")).unwrap()).unwrap();
    assert_eq!(j.matches("atlas_state").count(), 6, "{j}");
    assert_eq!(j.matches("\"a11y\"").count(), 4, "{j}");
    assert!(
        j.contains("\"a11y\":[4,2,1,3]") && j.contains("\"a11y\":[4,2,0,3]"),
        "{j}"
    );
    // Structure only: no screen text reached the disk with the counts.
    assert!(!j.to_lowercase().contains("save") && !j.to_lowercase().contains("wrap"));

    // Reopen (journal replay), then fold (checkpoint) and reopen: the same answer each time.
    assert_eq!(Body::open(&t.0).unwrap().atlas().unwrap().a11y("editor").unwrap(), r2);
    let mut rw = Body::open_rw(&t.0).unwrap();
    rw.fold().unwrap();
    drop(rw);
    assert_eq!(Body::open(&t.0).unwrap().atlas().unwrap().a11y("editor").unwrap(), r2);
    assert!(Body::verify(&t.0).is_ok());
}

#[cfg(unix)]
#[test]
fn linked_body_folder_refused() {
    let (t, a) = body("link");
    drop(a);
    let link = t.0.with_extension("lnk");
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(&t.0, &link).unwrap();
    assert!(Body::open(&link).unwrap_err().contains("link"));
    assert!(Body::open_rw(&link).unwrap_err().contains("link"));
    let _ = std::fs::remove_file(&link);
}

#[test]
fn bounds_and_allow_lists() {
    let (_t, mut a) = body("bounds");
    let mut deep = node("leaf", "", vec![]);
    for _ in 0..70 {
        deep = node("group", "", vec![deep]);
    }
    assert_eq!(a.observe_tree("app", &deep).unwrap_err(), "tree_too_deep");
    let wide = node("window", "", (0..20_001).map(|_| node("b", "", vec![])).collect());
    assert_eq!(a.observe_tree("app", &wide).unwrap_err(), "tree_too_big");
    assert_eq!(a.observe_tree("bad app/..", &screen("x", &[])).unwrap_err(), "bad_app");
    let s = a.observe_tree("app", &screen("x", &[])).unwrap();
    assert_eq!(
        a.record(&s.id, &act("rm -rf", ""), &s.id, true).unwrap_err(),
        "bad_action"
    );
    assert_eq!(
        a.record(&s.id, &act("click", "a|b"), &s.id, true).unwrap_err(),
        "bad_action"
    );
    assert_eq!(
        a.record(&s.id, &act("click", "x"), "00000000000000000000000000000000", true)
            .unwrap_err(),
        "unknown_state"
    );
    let o = a.observe_tree("other", &screen("x", &[])).unwrap();
    assert_eq!(
        a.record(&s.id, &act("click", "x"), &o.id, true).unwrap_err(),
        "cross_app"
    );
    assert_eq!(a.label(&s.id, "bad\nlabel").unwrap_err(), "bad_label");
    // Refused calls leave nothing in the journal: only the three observations are records.
    assert_eq!(a.status().unwrap().seq, 2);
}

fn frame(seed: u8, noise: u8) -> Vec<u8> {
    // 64x48 gradient picture with a seed-dependent block, plus small noise (same as the embodb test).
    let (w, h) = (64usize, 48usize);
    let mut v = vec![0u8; w * h];
    for y in 0..h {
        for x in 0..w {
            let mut p = ((x * 4) as u8).wrapping_add((y * 2) as u8);
            if (x / 16 + y / 12) % 4 == (seed as usize % 4) {
                p = p.wrapping_add(90);
            }
            p = p.saturating_add(((x * 7 + y * 13) % (noise as usize + 1)) as u8);
            v[y * w + x] = p;
        }
    }
    v
}

#[test]
fn picture_states_match_within_radius() {
    let (_t, mut a) = body("pix");
    let s1 = a.observe_pixels("game", &frame(1, 0), 64, 48).unwrap();
    let s1b = a.observe_pixels("game", &frame(1, 3), 64, 48).unwrap();
    assert_eq!(s1.id, s1b.id, "small noise is the same screen");
    let s2 = a.observe_pixels("game", &frame(2, 0), 64, 48).unwrap();
    assert_ne!(s1.id, s2.id);
    assert_eq!(dhash(&[0u8; 10], 5, 2).unwrap_err(), "bad_frame");
    assert_eq!(dhash(&[0u8; 100], 10, 8).unwrap_err(), "bad_frame");
}

#[test]
fn plans_most_reliable_route_and_labels() {
    let (_t, mut a) = body("plan");
    let home = a.observe_tree("ed", &screen("Home", &["File"])).unwrap().id;
    let menu = a
        .observe_tree("ed", &screen("Home", &["File", "Export", "Open"]))
        .unwrap()
        .id;
    let dlg = a.observe_tree("ed", &screen("Export", &["PDF", "Cancel"])).unwrap().id;
    let toolbar = a.observe_tree("ed", &screen("Home", &["Toolbar"])).unwrap().id;
    // Reliable two-step path via the menu.
    for _ in 0..8 {
        a.record(&home, &act("click", "button:File"), &menu, true).unwrap();
        a.record(&menu, &act("click", "button:Export"), &dlg, true).unwrap();
    }
    // Unreliable shortcut: Ctrl+E works 1 time in 5.
    a.record(&home, &act("key", "ctrl+e"), &dlg, true).unwrap();
    for _ in 0..4 {
        a.record(&home, &act("key", "ctrl+e"), &dlg, false).unwrap();
    }
    a.record(&home, &act("click", "button:Toolbar"), &toolbar, true)
        .unwrap();
    let r = a
        .atlas()
        .unwrap()
        .plan(&home, &dlg, DEFAULT_MIN_RELIABILITY)
        .unwrap()
        .unwrap();
    assert_eq!(r.steps.len(), 2, "reliable menu route beats the flaky shortcut: {r:?}");
    assert_eq!(r.steps[0].action, act("click", "button:File"));
    assert!(r.probability > 0.8);
    // Already there.
    assert!(a
        .atlas()
        .unwrap()
        .plan(&dlg, &dlg, 0.2)
        .unwrap()
        .unwrap()
        .steps
        .is_empty());
    // No route back.
    assert!(a.atlas().unwrap().plan(&dlg, &home, 0.2).unwrap().is_none());
    // Labels.
    a.label(&dlg, "export dialog").unwrap();
    assert_eq!(
        a.atlas().unwrap().find_label("ed", "export dialog").as_deref(),
        Some(dlg.as_str())
    );
    assert_eq!(a.label(&home, "export dialog").unwrap_err(), "label_taken");
    let st = a.atlas().unwrap().stats();
    assert_eq!((st.apps, st.states, st.labelled), (1, 4, 1));
    let aff = a.atlas().unwrap().affordances(&home);
    assert_eq!(aff[0].action, act("click", "button:File"));
}

/// Simulated app: a deterministic tree of screens (same as the embodb test). Mechanism check only.
#[test]
fn simulated_app_route_vs_exploration() {
    let n = 40usize;
    let children = |i: usize| (1..=3).map(move |k| 3 * i + k).filter(move |&c| c < n);
    let (_t, mut a) = body("sim");
    a.set_auto_fold(0);
    let ids: Vec<String> = (0..n)
        .map(|i| {
            a.observe_tree(
                "sim",
                &screen(
                    &format!("Screen{}", (b'A' + (i % 26) as u8) as char),
                    &[&format!("s{}", "x".repeat(i + 1))],
                ),
            )
            .unwrap()
            .id
        })
        .collect();
    assert_eq!(ids.iter().collect::<HashSet<_>>().len(), n);
    for i in 0..n {
        for c in children(i) {
            a.record(&ids[i], &act("click", &format!("button:to{c}")), &ids[c], true)
                .unwrap();
            a.record(&ids[c], &act("click", "button:back"), &ids[i], true).unwrap();
        }
    }
    let mut planned = 0usize;
    let mut explored = 0usize;
    for goal in 1..n {
        planned += a
            .atlas()
            .unwrap()
            .plan(&ids[0], &ids[goal], 0.2)
            .unwrap()
            .unwrap()
            .steps
            .len();
        let mut q = VecDeque::from([0usize]);
        let mut seen = HashSet::from([0usize]);
        let mut actions = 0usize;
        'bfs: while let Some(s) = q.pop_front() {
            for c in children(s) {
                actions += 2;
                if c == goal {
                    break 'bfs;
                }
                if seen.insert(c) {
                    q.push_back(c);
                }
            }
        }
        explored += actions;
    }
    // nexus-embodb prints the same pair for this app (planned actions 102, exploration actions 1560, 15.3x;
    // `cargo test -p nexus-embodb --test atlas simulated -- --nocapture`, 2026-12-13).
    assert_eq!((planned, explored), (102, 1560));
}

// ------------------------------------------------------------------------------------------------ ledger

#[test]
fn dependency_order_and_parent_finish() {
    let (_t, mut l) = body("deps");
    let build = l.task_add(None, "Build feature", None, 3).unwrap();
    let design = l.task_add(Some(build), "Design", None, 3).unwrap();
    let code = l.task_add(Some(build), "Code", Some("cargo test"), 3).unwrap();
    let docs = l.task_add(Some(build), "Docs", None, 3).unwrap();
    l.task_dep(code, design).unwrap();
    l.task_dep(docs, code).unwrap();
    let ready: Vec<u64> = l.ledger().unwrap().next_ready(10).iter().map(|t| t.id).collect();
    assert_eq!(ready, vec![design]);
    for id in [design, code, docs] {
        assert_eq!(l.ledger().unwrap().next_ready(10)[0].id, id);
        let lease = l.task_start(id, 60_000).unwrap();
        assert_eq!(
            l.task_start(id, 60_000).unwrap_err(),
            "not_ready",
            "a running step cannot start twice"
        );
        l.task_finish(id, &lease.token, true, "ok").unwrap();
    }
    assert_eq!(
        l.ledger().unwrap().get(build).unwrap().status,
        "done",
        "parent finishes when all children are done"
    );
    assert!(l.ledger().unwrap().next_ready(10).is_empty());
    assert_eq!(l.task_add(Some(build), "late", None, 3).unwrap_err(), "parent_not_open");
    assert_eq!(
        l.ledger().unwrap().render_checklist(),
        "✓ Build feature\n  ✓ Design\n  ✓ Code\n  ✓ Docs\n"
    );
}

#[test]
fn inherited_dependencies() {
    let (_t, mut l) = body("inh");
    let a = l.task_add(None, "A", None, 1).unwrap();
    let b = l.task_add(None, "B", None, 1).unwrap();
    let b1 = l.task_add(Some(b), "B1", None, 1).unwrap();
    l.task_dep(b, a).unwrap();
    assert_eq!(
        l.ledger().unwrap().get(b1).unwrap().waiting_on,
        vec![a],
        "children wait for their parent's dependencies"
    );
    assert_eq!(
        l.ledger()
            .unwrap()
            .next_ready(10)
            .iter()
            .map(|t| t.id)
            .collect::<Vec<_>>(),
        vec![a]
    );
}

#[test]
fn cycles_refused() {
    let (_t, mut l) = body("cyc");
    let a = l.task_add(None, "A", None, 1).unwrap();
    let b = l.task_add(None, "B", None, 1).unwrap();
    let c = l.task_add(None, "C", None, 1).unwrap();
    l.task_dep(b, a).unwrap();
    l.task_dep(c, b).unwrap();
    assert_eq!(l.task_dep(a, c).unwrap_err(), "cycle");
    assert_eq!(l.task_dep(a, a).unwrap_err(), "self_dependency");
    let p = l.task_add(None, "P", None, 1).unwrap();
    let ch = l.task_add(Some(p), "child", None, 1).unwrap();
    assert_eq!(l.task_dep(ch, p).unwrap_err(), "ancestor_dependency");
    assert_eq!(
        l.task_dep(p, ch).unwrap_err(),
        "cycle",
        "a parent cannot wait on its own child"
    );
}

#[test]
fn leases_recovery_retries_and_blocking() {
    let (_t, mut l) = body("lease");
    let a = l.task_add(None, "flaky", None, 2).unwrap();
    let b = l.task_add(None, "after flaky", None, 2).unwrap();
    l.task_dep(b, a).unwrap();
    let lease = l.task_start(a, 1_000).unwrap();
    assert_eq!(
        l.task_finish(a, "00000000000000000000000000000000", true, "")
            .unwrap_err(),
        "bad_lease"
    );
    assert_eq!(lease.token.len(), 32);
    // Crash: the lease expires, recover puts the step back.
    assert_eq!(l.task_recover(lease.until_ms + 1).unwrap(), 1);
    assert_eq!(l.ledger().unwrap().get(a).unwrap().status, "pending");
    assert_eq!(
        l.task_finish(a, &lease.token, true, "").unwrap_err(),
        "not_running",
        "stale worker cannot finish"
    );
    // Second attempt fails -> attempts (2) reached max -> failed.
    let lease2 = l.task_start(a, 60_000).unwrap();
    assert_ne!(lease.token, lease2.token);
    let t = l.task_finish(a, &lease2.token, false, "test failed").unwrap();
    assert_eq!(t.status, "failed");
    assert!(l.ledger().unwrap().get(b).unwrap().blocked);
    let p = l.ledger().unwrap().progress();
    assert_eq!((p.failed, p.blocked), (1, 1));
    assert_eq!(l.ledger().unwrap().render_checklist(), "✗ flaky\n⊘ after flaky\n");
}

#[test]
fn retry_then_success() {
    let (_t, mut l) = body("retry");
    let a = l.task_add(None, "retry me", None, 3).unwrap();
    let x = l.task_start(a, 60_000).unwrap();
    assert_eq!(
        l.task_finish(a, &x.token, false, "first try failed").unwrap().status,
        "pending"
    );
    let y = l.task_start(a, 60_000).unwrap();
    let t = l.task_finish(a, &y.token, true, "fixed").unwrap();
    assert_eq!((t.status.as_str(), t.attempts), ("done", 2));
}

#[test]
fn hash_chain_detects_edits() {
    let (t, mut l) = body("edit");
    let a = l.task_add(None, "step", None, 1).unwrap();
    let s = l.task_start(a, 60_000).unwrap();
    l.task_finish(a, &s.token, true, "all good").unwrap();
    drop(l);
    assert_eq!(Body::verify(&t.0).unwrap().records, 3);
    let jp = t.0.join("body-00000000000000000000.journal");
    let raw = std::fs::read_to_string(&jp).unwrap();
    std::fs::write(&jp, raw.replace("all good", "nothing!")).unwrap();
    assert!(Body::verify(&t.0).unwrap_err().contains("hash"));
    assert!(Body::open(&t.0).is_err());
}

#[test]
fn deleted_record_detected() {
    let (t, mut l) = body("del");
    l.set_auto_fold(0);
    for n in ["one", "two", "three"] {
        l.task_add(None, n, None, 1).unwrap();
    }
    drop(l);
    let jp = t.0.join("body-00000000000000000000.journal");
    let raw = std::fs::read_to_string(&jp).unwrap();
    let kept: String = raw
        .split_inclusive('\n')
        .enumerate()
        .filter(|(i, _)| *i != 1)
        .map(|(_, l)| l)
        .collect();
    std::fs::write(&jp, kept).unwrap();
    assert!(Body::verify(&t.0).unwrap_err().contains("chain"));
}

#[test]
fn ledger_bounds() {
    let (_t, mut l) = body("lbounds");
    assert_eq!(l.task_add(None, "", None, 1).unwrap_err(), "bad_text");
    assert_eq!(l.task_add(None, &"x".repeat(513), None, 1).unwrap_err(), "bad_text");
    assert_eq!(l.task_add(None, "ok", None, 0).unwrap_err(), "bad_attempts");
    assert_eq!(l.task_add(None, "bell\u{7}", None, 1).unwrap_err(), "bad_text");
    let a = l.task_add(None, "ok", None, 1).unwrap();
    assert_eq!(l.task_start(a, 10).unwrap_err(), "bad_lease");
    assert_eq!(l.task_add(Some(999), "orphan", None, 1).unwrap_err(), "unknown_task");
}

#[test]
fn inherited_cycles_refused() {
    let (_t, mut l) = body("inhcyc");
    let a = l.task_add(None, "A", None, 1).unwrap();
    let a1 = l.task_add(Some(a), "A1", None, 1).unwrap();
    let b = l.task_add(None, "B", None, 1).unwrap();
    // B waits for A's child; then A waiting for B would deadlock A1 (it inherits A's dependency).
    l.task_dep(b, a1).unwrap();
    assert_eq!(l.task_dep(a, b).unwrap_err(), "cycle");
    // A sibling waiting on B is fine.
    let c = l.task_add(None, "C", None, 1).unwrap();
    l.task_dep(c, b).unwrap();
}

// ------------------------------------------------------------------------------------------------- spine

/// A writer killed in the middle of appending (simulated by a torn last line at every possible cut point) always
/// leaves a body that opens with every whole record and verifies after the next writer cuts the tail.
#[test]
fn kill_during_write_recovers_at_every_cut_point() {
    let (t, mut l) = body("kill");
    l.set_auto_fold(0);
    l.task_add(None, "kept", None, 1).unwrap();
    l.task_add(None, "lost", None, 1).unwrap();
    drop(l);
    let jp = t.0.join("body-00000000000000000000.journal");
    let full = std::fs::read(&jp).unwrap();
    let first_end = full.iter().position(|&b| b == b'\n').unwrap() + 1;
    for cut in first_end..full.len() {
        std::fs::write(&jp, &full[..cut]).unwrap();
        let ro = Body::open(&t.0).unwrap();
        assert_eq!(ro.status().unwrap().seq, 1, "cut at {cut}");
        drop(ro);
        let rw = Body::open_rw(&t.0).unwrap();
        assert_eq!(rw.ledger().unwrap().list().len(), 1);
        drop(rw);
        assert_eq!(std::fs::read(&jp).unwrap(), &full[..first_end]);
        assert!(!Body::verify(&t.0).unwrap().torn_tail);
    }
}

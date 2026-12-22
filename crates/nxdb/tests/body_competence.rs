//! File: crates/nxdb/tests/body_competence.rs
//!
//! Purpose: NXDB-58.10 (plan section 2.16): nexus-embodb's EMB-10 competence tests (crates/nexus-embodb/tests/
//! perception.rs `competence_is_conservative_and_decays`, `competence_seeded_from_atlas_and_skills`, and the
//! competence part of tests/mcp.rs `competence_trails_vox_tools`) mirrored on the NXDB body with the same inputs
//! and expected advice. Plus the NXDB parts: outcomes live in the hash-chained journal (reopen, fold, verify and
//! history give the same numbers bit for bit), a read-only body refuses records.
//!
//! Security tests: CWE-20 (bad domain, bad weight refused before anything is written), OWASP LLM06
//! (`competence_record` hidden without --allow-write).

use std::path::PathBuf;

use nxdb::body::Body;
use nxdb::body_atlas::{Action, UiNode};
use nxdb::body_competence::wilson_lower;
use serde_json::json;

/// A body in its own temp folder, removed when dropped.
struct TmpBody(PathBuf);

impl Drop for TmpBody {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn new_body(tag: &str) -> (TmpBody, Body) {
    let d = std::env::temp_dir().join(format!("nxdb-competence-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let b = Body::create(&d).unwrap();
    (TmpBody(d), b)
}

const NOW: i64 = 1_000_000_000_000;
const YEAR: i64 = 365 * 86_400_000;

#[test]
fn competence_is_conservative_and_decays() {
    let (_d, mut c) = new_body("decay");
    // New domain: ask the person.
    assert_eq!(c.competence_assess_at("app:mail", NOW).unwrap().advice, "ask_person");
    // 3/3 is not enough to act alone.
    for _ in 0..3 {
        c.competence_record_at("app:mail", true, 1, NOW).unwrap();
    }
    assert_eq!(c.competence_assess_at("app:mail", NOW).unwrap().advice, "ask_person");
    for _ in 0..30 {
        c.competence_record_at("app:mail", true, 1, NOW).unwrap();
    }
    let a = c.competence_assess_at("app:mail", NOW).unwrap();
    assert_eq!(a.advice, "act", "{a:?}");
    // A run of recent failures pulls it down; old successes have faded a year later.
    for _ in 0..10 {
        c.competence_record_at("app:mail", false, 1, NOW + YEAR).unwrap();
    }
    assert_eq!(
        c.competence_assess_at("app:mail", NOW + YEAR).unwrap().advice,
        "ask_person"
    );
    assert!(wilson_lower(0.0, 0.0).abs() < 1e-12);
    assert!(wilson_lower(8.0, 10.0) > 0.45 && wilson_lower(8.0, 10.0) < 0.5);
    assert_eq!(c.competence_record("no-colon", true).unwrap_err(), "bad_domain");
    assert_eq!(c.competence_record_at("app:x", true, 0, NOW).unwrap_err(), "bad_weight");
    // Refused calls wrote nothing.
    assert_eq!(c.status().unwrap().seq, 43);
}

#[test]
fn competence_seeded_from_atlas_and_skills() {
    let (_d, mut b) = new_body("seed");
    let mut mk = |t: &str| {
        b.observe_tree(
            "ed",
            &UiNode {
                role: "window".into(),
                name: Some(t.into()),
                children: vec![],
                focusable: None,
            },
        )
        .unwrap()
        .id
    };
    let (x, y) = (mk("One"), mk("Two"));
    let act = Action {
        kind: "click".into(),
        target: "button:Go".into(),
    };
    for _ in 0..40 {
        b.record(&x, &act, &y, true).unwrap();
    }
    b.skill_compile("go", &x, &y, 3).unwrap();
    assert_eq!(b.competence_seed_from_atlas("ed", &[x.clone(), y.clone()]).unwrap(), 1);
    assert_eq!(b.competence_assess("app:ed").unwrap().advice, "act");
    b.competence_seed_from_skills().unwrap();
    let r = b.competence_report().unwrap();
    assert_eq!(r[0].domain, "app:ed");
    // A skill with runs seeds its own domain.
    let run = b.skill_begin("go", &x, Default::default()).unwrap().run;
    b.skill_observe(&run, &y).unwrap();
    assert_eq!(b.competence_seed_from_skills().unwrap(), 1);
    // Assessed now: a millisecond between seeding and assessing decays the outcome by ~3e-10 (was a flaky `== 1.0`).
    assert!((b.competence_assess("skill:go").unwrap().successes - 1.0).abs() < 1e-6);
}

#[test]
fn outcomes_live_in_the_journal() {
    let (d, mut b) = new_body("journal");
    for i in 0..50 {
        b.competence_record_at("tool:cargo", i % 7 != 0, 1 + (i % 3) as u32, NOW + i * 3_600_000)
            .unwrap();
        b.competence_record_at("app:mail", i % 2 == 0, 1000, NOW - YEAR + i)
            .unwrap();
    }
    let at = NOW + 60 * 3_600_000;
    let before = (
        b.competence_assess_at("tool:cargo", at).unwrap(),
        b.competence_assess_at("app:mail", at).unwrap(),
    );
    let t_mid = b.status().unwrap().last_t;
    drop(b);
    // Reopen (journal replay), fold (checkpoint) and reopen again: the same numbers, bit for bit.
    let b = Body::open(&d.0).unwrap();
    assert_eq!(b.competence_assess_at("tool:cargo", at).unwrap(), before.0);
    assert_eq!(b.competence_assess_at("app:mail", at).unwrap(), before.1);
    assert_eq!(b.status().unwrap().competence_domains, 2);
    drop(b);
    let mut w = Body::open_rw(&d.0).unwrap();
    w.fold().unwrap();
    w.competence_record("task:refactor", true).unwrap();
    drop(w);
    let b = Body::open(&d.0).unwrap();
    assert_eq!(b.competence_assess_at("tool:cargo", at).unwrap(), before.0);
    assert_eq!(b.competence().unwrap().domains(), 3);
    assert!(Body::verify(&d.0).unwrap().checkpoint_matches);
    // History: before the last record there were two domains.
    let h = Body::history_at(&d.0, t_mid).unwrap();
    assert_eq!(h.competence().unwrap().domains(), 2);
    // A read-only body refuses records.
    let mut ro = Body::open(&d.0).unwrap();
    assert_eq!(ro.competence_record("tool:cargo", true).unwrap_err(), "read_only");
    // The journal holds the records.
    let recs = Body::records(&d.0, 0, u64::MAX, 1000).unwrap();
    assert!(recs
        .iter()
        .any(|r| matches!(r.op, nxdb::body::Op::CompetenceRecord { .. })));
}

#[test]
fn mcp_competence_tools() {
    use nxdb::mcp::Server;
    use nxdb::mcp_body::BodyTools;
    let (d, b) = new_body("mcp");
    drop(b);
    let server = |write: bool| {
        Server::new(Default::default(), None, Vec::new(), nxdb::guards::Registry::new())
            .unwrap()
            .with_body(BodyTools::open(Some(&d.0), None, None, write).unwrap())
    };
    let call = |s: &Server, name: &str, args: serde_json::Value| {
        let r = s
            .handle(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                            "params": {"name": name, "arguments": args}}))
            .unwrap();
        assert_eq!(r["result"]["isError"], json!(false), "{name}: {r}");
        r["result"]["structuredContent"].clone()
    };
    let names = |s: &Server| -> Vec<String> {
        let r = s
            .handle(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
            .unwrap();
        r["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_string())
            .collect()
    };
    {
        let ro = server(false);
        assert!(!names(&ro).contains(&"competence_record".to_string()));
        assert_eq!(
            call(&ro, "competence_assess", json!({"domain": "app:mail"}))["advice"],
            json!("ask_person")
        );
    }
    let s = server(true);
    for _ in 0..40 {
        call(&s, "competence_record", json!({"domain": "tool:cargo", "ok": true}));
    }
    assert_eq!(
        call(&s, "competence_assess", json!({"domain": "tool:cargo"}))["advice"],
        json!("act")
    );
    assert_eq!(
        call(&s, "competence_report", json!({}))["domains"][0]["domain"],
        json!("tool:cargo")
    );
    // A bad domain is answered with its code.
    let r = s
        .handle(&json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                        "params": {"name": "competence_record", "arguments": {"domain": "nocolon", "ok": true}}}))
        .unwrap();
    assert_eq!(r["result"]["isError"], json!(true));
    assert!(r["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("bad_domain"));
}

/// `nxdb body competence ...`: record, assess (now and at an earlier moment through history), report, seed; bad
/// input refused with its code (exit 1) or a usage error (exit 2).
#[test]
fn cli_competence_commands() {
    use std::process::Command;
    let (d, b) = new_body("cli");
    drop(b);
    let dir = d.0.to_str().unwrap();
    let nxdb = |args: &[&str]| Command::new(env!("CARGO_BIN_EXE_nxdb")).args(args).output().unwrap();
    let ok = |args: &[&str]| -> serde_json::Value {
        let o = nxdb(args);
        assert!(o.status.success(), "{args:?}: {}", String::from_utf8_lossy(&o.stderr));
        serde_json::from_slice(&o.stdout).unwrap()
    };
    assert_eq!(
        ok(&[
            "body",
            "competence",
            "record",
            dir,
            "tool:cargo",
            "--ok",
            "--weight",
            "40"
        ])["advice"],
        json!("act")
    );
    assert_eq!(
        ok(&["body", "competence", "assess", dir, "tool:cargo"])["advice"],
        json!("act")
    );
    // Before the record the body knew nothing.
    assert_eq!(
        ok(&[
            "body",
            "competence",
            "assess",
            dir,
            "tool:cargo",
            "--at",
            "2020-01-01T00:00:00Z"
        ])["total"],
        json!(0.0)
    );
    assert_eq!(
        ok(&["body", "competence", "report", dir])[0]["domain"],
        json!("tool:cargo")
    );
    assert_eq!(ok(&["body", "competence", "seed", dir, "--skills"])["seeded"], json!(0));
    let o = nxdb(&["body", "competence", "record", dir, "nocolon", "--ok"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("bad_domain"));
    assert_eq!(
        nxdb(&["body", "competence", "record", dir, "app:x", "--ok", "--weight", "1001"])
            .status
            .code(),
        Some(2)
    );
    assert_eq!(nxdb(&["body", "competence", "seed", dir]).status.code(), Some(2));
}

//! File: crates/nxdb/tests/mcp_body_stores.rs
//!
//! Purpose: NXDB-58.17..58.31 over MCP (plan section 2.16): the wave 3 store tools of `nxdb mcp` carry
//! nexus-embodb's tool names and answers, are off unless the operator names them, and keep the human gates
//! (irreversible journal steps need the person's `nxdb body journal approve`; a model-supplied saga approval is
//! refused). Also the person-side CLI (`nxdb body journal|vault|saga`).
//!
//! Security tests: OWASP LLM06 / NIST AC-6, CM-7 (stores off by default, write tools only with --allow-write),
//! CWE-862 (approvals only from the person, bound to the exact intent), CWE-200 / CWE-532 (vault values never
//! returned or printed), CWE-22 (journal paths confined to the root), CWE-20 (schema checks: day pattern,
//! empty-schema value, enums), CWE-209 (fixed error codes).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use nxdb::body::Body;
use nxdb::guards::Registry;
use nxdb::mcp::Server;
use nxdb::mcp_body::{BodyTools, StoreOptions};
use serde_json::{json, Value};

/// A temp folder removed when the guard drops.
struct Tmp(PathBuf);

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tmp(name: &str) -> Tmp {
    let d = std::env::temp_dir().join(format!("nxdb-mcps-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    Tmp(d)
}

fn server(body: &Path, allow_write: bool, o: &StoreOptions) -> Server {
    let tools = BodyTools::open(Some(body), None, None, allow_write)
        .unwrap()
        .with_stores(o)
        .unwrap();
    Server::new(BTreeMap::new(), None, Vec::new(), Registry::new())
        .unwrap()
        .with_body(tools)
}

fn call(s: &Server, name: &str, args: Value) -> Value {
    let r = s
        .handle(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                        "params": {"name": name, "arguments": args}}))
        .unwrap();
    let res = &r["result"];
    if res["isError"] == json!(true) {
        let t: Value = serde_json::from_str(res["content"][0]["text"].as_str().unwrap()).unwrap();
        return json!({"error": t["error"]});
    }
    res["structuredContent"].clone()
}

fn names(s: &Server) -> Vec<String> {
    let r = s
        .handle(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        .unwrap();
    r["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect()
}

fn all(t: &Tmp) -> StoreOptions {
    let (root, docs) = (t.0.join("root"), t.0.join("docs"));
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&docs).unwrap();
    std::fs::write(docs.join("a.json"), "{\"theme\": \"dark\", \"size\": 3}\n").unwrap();
    StoreOptions {
        stores: vec!["all".into()],
        vault_key_dir: Some(t.0.join("key")),
        journal_root: Some(root),
        doctwin_root: Some(docs),
    }
}

#[test]
fn stores_are_off_unless_named_and_writes_need_allow_write() {
    let t = tmp("gates");
    let body = t.0.join("body");
    Body::create(&body).unwrap();
    // Nothing named: the body's own 26 tools without code (atlas, ledger, skills, ...), no store tool.
    let plain = server(&body, true, &StoreOptions::default());
    assert!(!names(&plain)
        .iter()
        .any(|n| n.starts_with("saga_") || n.starts_with("journal_")));
    assert_eq!(call(&plain, "saga_list", json!({})), json!({"error": "not_configured"}));
    let plain_n = names(&plain).len();
    drop(plain); // one writer at a time holds the body's lock
                 // One store named: only its tools.
    let one = server(
        &body,
        true,
        &StoreOptions {
            stores: vec!["effector".into()],
            ..Default::default()
        },
    );
    let n = names(&one);
    assert!(n.contains(&"effector_record".to_string()) && !n.contains(&"pref_get".to_string()));
    drop(one);
    // Everything, read-only: the 44 store tools minus the 18 write tools are listed; a write tool does not exist.
    let ro = server(&body, false, &all(&t));
    let n = names(&ro);
    for w in [
        "journal_write",
        "saga_record",
        "pref_learn",
        "doctwin_replace",
        "effector_record",
    ] {
        assert!(!n.contains(&w.to_string()), "{w}");
        assert_eq!(call(&ro, w, json!({})), json!({"error": "unknown_tool"}), "{w}");
    }
    assert!(n.contains(&"vault_check".to_string()) && n.contains(&"world_route".to_string()));
    // NXDB-58.7 vox_check: a score checked against the human range; an unknown voice and a bad score refused.
    let score = json!({"kind": "nexus-vox-score-v1", "tempo_bpm": 120, "notes": [
        {"pitch": "C4", "beats": 1, "lyric": "la"}, {"pitch": "C7", "beats": 1, "technique": "whistle"}]});
    let v = call(&ro, "vox_check", json!({"score": score}));
    assert_eq!(v["notes"], json!(2), "{v}");
    assert_eq!(v["syllables"][0]["text"], json!("la"));
    // C7 is moved down an octave into the human range: nothing out of range or extended.
    assert_eq!(v["fit"]["transpose"], json!(-12), "{v}");
    assert_eq!(
        call(&ro, "vox_check", json!({"score": score, "voice": "ada"})),
        json!({"error": "unknown_voice"})
    );
    assert_eq!(
        call(&ro, "vox_check", json!({"score": {"kind": "x"}})),
        json!({"error": "bad_score"})
    );
    drop(ro);
    let rw = server(&body, true, &all(&t));
    assert_eq!(names(&rw).len(), plain_n + 44);
    drop(rw);
    // An unknown store name and stores without a body are operator errors.
    let bad = StoreOptions {
        stores: vec!["nope".into()],
        ..Default::default()
    };
    let e = BodyTools::open(Some(&body), None, None, false).and_then(|b| b.with_stores(&bad));
    assert!(e.is_err());
    let e = BodyTools::open(None, None, None, false).and_then(|b| b.with_stores(&all(&t)));
    assert_eq!(e.err().as_deref(), Some("stores need --body"));
    // The vault key may not live inside the body (a copied body never carries its key).
    let inside = StoreOptions {
        vault_key_dir: Some(body.join("k")),
        ..Default::default()
    };
    let e = BodyTools::open(Some(&body), None, None, false).and_then(|b| b.with_stores(&inside));
    assert_eq!(e.err().as_deref(), Some("key_in_body"));
}

/// A server pointed at the wrong key folder never makes a second key for a body that already holds fields: fields
/// sealed with it could not be opened with the first key (NIST SC-12).
#[test]
fn a_wrong_vault_key_folder_never_mints_a_second_key() {
    let t = tmp("vaultkey");
    let body = t.0.join("body");
    Body::create(&body).unwrap();
    let (right, wrong) = (t.0.join("keys"), t.0.join("wrong"));
    let start = |dir: &std::path::Path| {
        let o = StoreOptions {
            vault_key_dir: Some(dir.to_path_buf()),
            ..Default::default()
        };
        BodyTools::open(Some(&body), None, None, false)
            .and_then(|b| b.with_stores(&o))
            .map(|_| ())
    };
    // A body without fields: the first start makes the key.
    start(&right).unwrap();
    let key = nxdb::body_vault::load_key(&right, &body).unwrap();
    let policy = nxdb::body_vault::Policy {
        allow: vec!["app:wallet".into()],
        ask_first: false,
        max_per_day: 5,
    };
    let mut b = Body::open_rw(&body).unwrap();
    nxdb::body_vault::Vault::new(&key)
        .unwrap()
        .put(&mut b, "card.expiry", "11/29", &policy)
        .unwrap();
    drop(b);
    // Now the folder must hold this body's key; a wrong one is refused and stays empty.
    assert_eq!(start(&wrong).unwrap_err(), "no_key");
    assert!(!wrong.exists(), "no key and no folder is made");
    start(&right).unwrap();
}

#[test]
fn store_tools_answer_like_embodb_and_keep_human_gates() {
    let t = tmp("flow");
    let body = t.0.join("body");
    Body::create(&body).unwrap();
    let o = all(&t);
    let s = server(&body, true, &o);

    // Saga: a model-supplied approval is refused; irreversible needs the person; undoable records.
    let a = json!({"session": "s1", "action_kind": "send_email", "target": "mail:x", "reversibility": "irreversible",
                   "approved_by_person": true});
    assert_eq!(call(&s, "saga_record", a), json!({"error": "approval_not_from_model"}));
    let a = json!({"session": "s1", "action_kind": "send_email", "target": "mail:x", "reversibility": "irreversible"});
    assert_eq!(call(&s, "saga_record", a), json!({"error": "needs_approval"}));
    let a = json!({"session": "s1", "action_kind": "set_theme", "target": "app:x", "reversibility": "compensable",
                   "comp_kind": "set_theme", "comp_target": "app:x", "comp_payload": "{\"theme\":\"light\"}"});
    assert_eq!(call(&s, "saga_record", a), json!({"seq": 1}));
    assert_eq!(
        call(&s, "saga_list", json!({"session": "s1"}))["steps"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let rb = call(&s, "saga_rollback", json!({"session": "s1"}));
    assert_eq!(rb["actions"].as_array().map(Vec::len), Some(1), "{rb}");

    // Journal: write + set (any JSON value) + undo restores the folder; paths stay inside the root.
    let saga = call(&s, "journal_begin", json!({"label": "tidy"}))["saga"]
        .as_i64()
        .unwrap();
    let w = call(
        &s,
        "journal_write",
        json!({"saga": saga, "path": "notes.txt", "text": "hi"}),
    );
    assert_eq!(w["status"], json!("done"), "{w}");
    let set = call(
        &s,
        "journal_set",
        json!({"saga": saga, "path": "cfg.json", "key": "a.b", "value": [1, {"x": null}]}),
    );
    assert_eq!(set["op"], json!("set_json"), "{set}");
    assert_eq!(
        call(
            &s,
            "journal_write",
            json!({"saga": saga, "path": "../out.txt", "text": "x"})
        ),
        json!({"error": "bad_path"})
    );
    // An irreversible external step: needs the person; a made-up approval id does not pass.
    let ext = json!({"saga": saga, "class": "irreversible", "intent": "send invoice 7"});
    assert_eq!(
        call(&s, "journal_external", ext.clone()),
        json!({"error": "needs_approval"})
    );
    let st = call(&s, "journal_status", json!({"saga": saga}));
    let pend = st["pending_approvals"].as_array().unwrap();
    assert_eq!(pend.len(), 1, "{st}");
    let pid = pend[0]["id"].as_i64().unwrap();
    let mut forged = ext.clone();
    forged["approval"] = json!(pid);
    assert_eq!(
        call(&s, "journal_external", forged.clone()),
        json!({"error": "approval_mismatch"})
    );
    let undo = call(&s, "journal_undo", json!({"saga": saga}));
    assert_eq!(undo["restored"].as_array().map(Vec::len), Some(2), "{undo}");
    assert!(!o.journal_root.as_ref().unwrap().join("notes.txt").exists());

    // Vault: names and policies only; a template check names no value.
    assert_eq!(call(&s, "vault_list", json!({})), json!({"fields": []}));
    let c = call(
        &s,
        "vault_check",
        json!({"template": "hi {vault:email}", "target": "site:example.com"}),
    );
    assert!(c.get("error").is_none(), "{c}");

    // Preferences, affordances, effector, receipts, rehearsal, prospective, world, curiosity.
    let p = json!({"scope": "mail", "key": "sig", "value": "short", "evidence": "person edited it"});
    assert_eq!(call(&s, "pref_learn", p), json!({"learned": true}));
    assert_eq!(
        call(&s, "pref_get", json!({"scope": "mail", "key": "sig"}))["preferred"]["value"],
        json!("short")
    );
    let ob = json!({"app": "shop", "control": "buy", "state_changed": true, "reversible": false, "settle_ms": 300});
    assert_eq!(call(&s, "affordance_observe", ob), json!({"recorded": true}));
    let pr = call(&s, "affordance_predict", json!({"app": "shop", "control": "buy"}));
    assert!(pr.get("error").is_none(), "{pr}");
    let er = json!({"family": "convert", "tier": "cli", "ok": true, "tokens": 10, "elapsed_ms": 5});
    assert_eq!(call(&s, "effector_record", er), json!({"recorded": true}));
    assert!(call(&s, "effector_recommend", json!({"family": "convert"}))
        .get("error")
        .is_none());
    assert_eq!(
        call(&s, "receipts_list", json!({"day": "2026-12-19"})),
        json!({"receipts": []})
    );
    assert_eq!(
        call(&s, "receipts_list", json!({"day": "2026-1-19"}))["error"],
        json!("bad_arguments")
    );
    assert_eq!(call(&s, "receipts_list", json!({})), json!({"error": "bad_arguments"}));
    assert_eq!(call(&s, "receipts_verify", json!({})), json!({"verified_count": 0}));
    assert_eq!(call(&s, "rehearsal_list", json!({})), json!({"runs": []}));
    assert_eq!(
        call(&s, "rehearsal_get", json!({"run_id": 9})),
        json!({"error": "not_found"})
    );
    assert_eq!(call(&s, "prospective_list", json!({})), json!({"triggers": []}));
    assert_eq!(call(&s, "world_states", json!({})), json!({"states": []}));
    let r = call(
        &s,
        "world_route",
        json!({"device_id": "lamp", "from_state": "off", "to_state": "on"}),
    );
    assert_eq!(r, json!({"route": null}));
    assert_eq!(
        call(&s, "curiosity_stats", json!({"sandbox_id": "sb"}))["error"],
        json!("not_found")
    );

    // Document twin: outline, read by handle, replace with the live hash, undo.
    let units = call(&s, "doctwin_outline", json!({"path": "a.json"}))["units"].clone();
    let theme = units
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["name"] == json!("theme"))
        .unwrap()
        .clone();
    let h = theme["handle"].as_str().unwrap();
    let rd = call(&s, "doctwin_read", json!({"handle": h}));
    assert_eq!(rd["text"], json!("\"theme\": \"dark\""), "{rd}");
    let rep = call(
        &s,
        "doctwin_replace",
        json!({"handle": h, "expected_sha256": theme["sha256"], "new_text": "\"theme\": \"light\""}),
    );
    let edit = rep["edit_id"].as_i64().unwrap();
    assert!(std::fs::read_to_string(o.doctwin_root.as_ref().unwrap().join("a.json"))
        .unwrap()
        .contains("light"));
    assert_eq!(
        call(&s, "doctwin_undo", json!({"edit_id": edit})),
        json!({"path": "a.json"})
    );
    drop(s);
    // Every change above is a record of the body's hash-chained journal.
    assert!(Body::verify(&body).is_ok());
}

/// NXDB-67: the gap tools exist only under `--stores gaps` and `gap_note` only with `--allow-write`; the schema
/// refuses off-list words before the body is asked (CWE-20); the person's CLI reads and writes the same rows.
#[test]
fn gap_tools_count_and_report_and_keep_the_gates() {
    let t = tmp("gaps");
    let body = t.0.join("body");
    Body::create(&body).unwrap();
    let only = StoreOptions {
        stores: vec!["gaps".into()],
        ..Default::default()
    };
    // Not named: the tools are not configured.
    let plain = server(&body, true, &StoreOptions::default());
    assert_eq!(call(&plain, "gap_list", json!({})), json!({"error": "not_configured"}));
    drop(plain);
    let s = server(&body, true, &only);
    let n = names(&s);
    for tool in ["gap_note", "gap_list", "gap_reports"] {
        assert!(n.contains(&tool.to_string()), "{tool}");
    }
    assert!(
        !n.iter().any(|x| x.starts_with("saga_")),
        "only the named store's tools"
    );
    let g = call(
        &s,
        "gap_note",
        json!({"app": "ed", "intent": "print", "reason": "no_skill"}),
    );
    assert_eq!(
        (&g["count"], &g["open"], &g["have_skill"]),
        (&json!(1), &json!(true), &json!(false)),
        "{g}"
    );
    call(
        &s,
        "gap_note",
        json!({"app": "ed", "intent": "print", "reason": "diverged"}),
    );
    // SECURITY (CWE-20): off-menu intent or reason, a bad app, a missing or an extra field never reach the body.
    for bad in [
        json!({"app": "ed", "intent": "pay", "reason": "no_skill"}),
        json!({"app": "ed", "intent": "print", "reason": "because"}),
        json!({"app": "e d", "intent": "print", "reason": "no_skill"}),
        json!({"app": "ed", "intent": "print"}),
        json!({"app": "ed", "intent": "print", "reason": "no_skill", "note": "typed text"}),
    ] {
        assert_eq!(
            call(&s, "gap_note", bad.clone()),
            json!({"error": "bad_arguments"}),
            "{bad}"
        );
    }
    let l = call(&s, "gap_list", json!({"app": "ed"}));
    assert_eq!(
        (&l["gaps"][0]["count"], &l["gaps"][0]["diverged"]),
        (&json!(2), &json!(1)),
        "{l}"
    );
    let r = call(
        &s,
        "gap_reports",
        json!({"app": "ed", "app_version": "17.4.1", "min_count": 2}),
    );
    assert_eq!(
        r["reports"],
        json!([{"kind": "cannot_do", "app": "ed", "app_version": "17.4.1", "intent": "print"}]),
        "{r}"
    );
    assert_eq!(r["a11y_skipped"], json!("no_counted_screens"));
    let r = call(
        &s,
        "gap_reports",
        json!({"app": "ed", "app_version": "17.4.1", "min_count": 3}),
    );
    assert_eq!(r["reports"], json!([]), "below the asked count nothing is reported");
    for bad in [
        json!({"app": "ed", "app_version": ".1"}),
        json!({"app": "ed", "app_version": "1", "min_count": 0}),
        json!({"app": "ed"}),
    ] {
        assert_eq!(
            call(&s, "gap_reports", bad.clone()),
            json!({"error": "bad_arguments"}),
            "{bad}"
        );
    }
    drop(s);
    // Read-only: the write tool does not exist for the model; the read tools answer.
    let ro = server(&body, false, &only);
    assert!(!names(&ro).contains(&"gap_note".to_string()));
    assert_eq!(
        call(
            &ro,
            "gap_note",
            json!({"app": "ed", "intent": "print", "reason": "no_skill"})
        ),
        json!({"error": "unknown_tool"})
    );
    assert_eq!(call(&ro, "gap_list", json!({}))["gaps"][0]["count"], json!(2));
    drop(ro);
    // The person's CLI: same rows, same reports; a refused word is a runtime error (1), a missing flag is usage (2).
    let exe = env!("CARGO_BIN_EXE_nxdb");
    let run = |args: &[&str]| {
        let out = Command::new(exe).args(args).output().unwrap();
        let v: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
        (out.status.code(), v)
    };
    let b = body.to_str().unwrap();
    let (code, v) = run(&[
        "body", "gap", "note", b, "--app", "ed", "--intent", "print", "--reason", "gave_up",
    ]);
    assert_eq!(
        (code, &v["count"], &v["gave_up"]),
        (Some(0), &json!(3), &json!(1)),
        "{v}"
    );
    let (code, v) = run(&["body", "gap", "list", b, "--app", "ed"]);
    assert_eq!(
        (code, &v[0]["intent"], &v[0]["count"]),
        (Some(0), &json!("print"), &json!(3)),
        "{v}"
    );
    let (code, v) = run(&[
        "body",
        "gap",
        "reports",
        b,
        "--app",
        "ed",
        "--app-version",
        "17.4.1",
        "--min-count",
        "3",
    ]);
    assert_eq!(code, Some(0));
    assert_eq!(
        v["reports"],
        json!([{"kind": "cannot_do", "app": "ed", "app_version": "17.4.1", "intent": "print"}]),
        "{v}"
    );
    let (code, _) = run(&[
        "body", "gap", "note", b, "--app", "ed", "--intent", "pay", "--reason", "no_skill",
    ]);
    assert_eq!(code, Some(1));
    let (code, _) = run(&["body", "gap", "reports", b, "--app", "ed", "--app-version", "../1"]);
    assert_eq!(code, Some(1));
    let (code, _) = run(&["body", "gap", "note", b, "--app", "ed"]);
    assert_eq!(code, Some(2));
    let (code, v) = run(&["body", "gap", "forget", b, "--app", "ed", "--intent", "print"]);
    assert_eq!((code, &v["forgotten"]), (Some(0), &json!(true)), "{v}");
    let (code, v) = run(&["body", "gap", "list", b]);
    assert_eq!((code, v), (Some(0), json!([])));
    // Every change above is a record of the body's hash-chained journal.
    assert!(Body::verify(&body).is_ok());
}

#[test]
fn person_cli_approves_journal_steps_and_never_prints_vault_values() {
    let t = tmp("cli");
    let body = t.0.join("body");
    Body::create(&body).unwrap();
    let o = all(&t);
    let exe = env!("CARGO_BIN_EXE_nxdb");
    let run = |args: &[&str]| {
        let out = Command::new(exe).args(args).output().unwrap();
        (out.status.success(), String::from_utf8_lossy(&out.stdout).into_owned())
    };
    let (b, root) = (
        body.to_str().unwrap(),
        o.journal_root.as_ref().unwrap().to_str().unwrap(),
    );
    // The model asks for an irreversible step ...
    let s = server(&body, true, &o);
    let saga = call(&s, "journal_begin", json!({"label": "bill"}))["saga"]
        .as_i64()
        .unwrap();
    let ext = json!({"saga": saga, "class": "irreversible", "intent": "send invoice 7"});
    assert_eq!(
        call(&s, "journal_external", ext.clone()),
        json!({"error": "needs_approval"})
    );
    let pid = call(&s, "journal_status", json!({"saga": saga}))["pending_approvals"][0]["id"]
        .as_i64()
        .unwrap();
    drop(s); // releases the writer lock for the person's CLI
             // ... the person approves it at the terminal ...
    let (ok, out) = run(&["body", "journal", "approve", b, &pid.to_string(), "--root", root]);
    assert!(ok, "{out}");
    assert!(out.contains("\"approved\""), "{out}");
    // ... and the model may then record it once, with the same intent.
    let s = server(&body, true, &o);
    let mut with = ext.clone();
    with["approval"] = json!(pid);
    assert_eq!(call(&s, "journal_external", with.clone())["status"], json!("done"));
    assert_eq!(
        call(&s, "journal_external", with),
        json!({"error": "approval_mismatch"})
    );
    drop(s);

    // Vault: the value comes from a file and is never printed; the MCP list shows the name only.
    let vf = t.0.join("v.txt");
    std::fs::write(&vf, "secret-value-42\n").unwrap();
    let kd = o.vault_key_dir.as_ref().unwrap().to_str().unwrap();
    let (ok, out) = run(&[
        "body",
        "vault",
        "put",
        b,
        "email",
        "--value-file",
        vf.to_str().unwrap(),
        "--allow",
        "site:example.com",
        "--key-dir",
        kd,
    ]);
    assert!(ok && !out.contains("secret-value-42"), "{out}");
    let (ok, out) = run(&["body", "vault", "list", b, "--key-dir", kd]);
    assert!(ok && out.contains("email") && !out.contains("secret-value-42"), "{out}");
    let s = server(&body, false, &o);
    let l = call(&s, "vault_list", json!({})).to_string();
    assert!(l.contains("email") && !l.contains("secret-value-42"), "{l}");
    let c = call(
        &s,
        "vault_check",
        json!({"template": "{vault:email}", "target": "site:example.com"}),
    )
    .to_string();
    assert!(!c.contains("secret-value-42"), "{c}");
    drop(s);

    // Saga: the person's approval flag exists only on the CLI.
    let (ok, out) = run(&[
        "body",
        "saga",
        "record",
        b,
        "--session",
        "s",
        "--kind",
        "send_email",
        "--target",
        "mail:x",
        "--reversibility",
        "irreversible",
        "--approved-by-person",
    ]);
    assert!(ok && out.contains("\"seq\""), "{out}");
    let (ok, _) = run(&[
        "body",
        "saga",
        "record",
        b,
        "--session",
        "s",
        "--kind",
        "send_email",
        "--target",
        "mail:x",
        "--reversibility",
        "irreversible",
    ]);
    assert!(!ok);
}

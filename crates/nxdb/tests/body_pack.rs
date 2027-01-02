//! File: crates/nxdb/tests/body_pack.rs
//!
//! Purpose: NXDB-58.14 (plan section 2.16, EMB-14): signed embodied packs read and written by an NXDB body.
//! A body exports its atlas and skills, a second body that trusts the key imports them as peer data, plans the same
//! route with capped peer reliabilities and replays the skill; peer data is never re-exported; the import lives in
//! the hash-chained journal (reopen, verify). Plus the nexus-embodb cross-language vector
//! (`tests/data/embodb-pack-v2-vector.json`, copied from nexus-engine crates/nexus-embodb/testdata at 74354a9d9),
//! which the P2P-AI Go reader also checks.
//!
//! Security tests: CWE-347 / CWE-345 (tampered head, segment, signature, stripped or partial post-quantum fields,
//! untrusted publisher, future head, unknown fields), NIST AC-3 deny by default, `NEXUS_REQUIRE_PQ` downgrade
//! refusal, CWE-732 (key files 0600, a wider key refused, key folder inside the body refused), CWE-345 (a peer state
//! colliding with another app's id refuses the whole pack, nothing written).

use std::path::{Path, PathBuf};

use nxdb::body::Body;
use nxdb::body_atlas::{Action, PeerEdge, PeerSegment, PeerState, UiNode, PEER_COUNT_CAP};
use nxdb::body_pack::{self, ExportOptions, Pack, Policy};

struct Tmp(PathBuf);

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tmp(tag: &str) -> Tmp {
    let d = std::env::temp_dir().join(format!("nxdb-pack-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    Tmp(d)
}

fn screen(title: &str, buttons: &[&str]) -> UiNode {
    UiNode {
        role: "window".into(),
        name: Some(title.into()),
        children: buttons
            .iter()
            .map(|b| UiNode {
                role: "button".into(),
                name: Some((*b).into()),
                children: vec![],
                focusable: None,
            })
            .collect(),
        focusable: None,
    }
}

fn act(kind: &str, target: &str) -> Action {
    Action {
        kind: kind.into(),
        target: target.into(),
    }
}

/// home -File-> menu -Save As-> dialog -type-> typed -enter-> saved, `times` successful runs; labels on both ends.
fn learn(b: &mut Body, times: usize) -> Vec<String> {
    let ids: Vec<String> = [
        ("Home", vec!["File"]),
        ("Home", vec!["File", "Save As"]),
        ("Save As", vec!["Name"]),
        ("Save As", vec!["Name", "Save"]),
        ("Saved", vec![]),
    ]
    .iter()
    .map(|(t, bt)| b.observe_tree("ed", &screen(t, bt)).unwrap().id)
    .collect();
    let acts = [
        act("click", "button:File"),
        act("click", "button:Save As"),
        act("type", "edit:Name"),
        act("key", "enter"),
    ];
    for _ in 0..times {
        for (k, a) in acts.iter().enumerate() {
            b.record(&ids[k], a, &ids[k + 1], true).unwrap();
        }
    }
    b.label(&ids[0], "home").unwrap();
    b.label(&ids[4], "saved").unwrap();
    ids
}

fn apps() -> Vec<String> {
    vec!["ed".into()]
}

fn keys(dir: &Path, body: &Path) -> (ring::signature::Ed25519KeyPair, body_pack::PqKey) {
    (
        body_pack::load_or_create_key(dir, body).unwrap(),
        body_pack::load_or_create_pq_key(dir, body).unwrap(),
    )
}

const OFF: Policy = Policy { require_pq: false };
const ON: Policy = Policy { require_pq: true };

#[test]
fn round_trip_between_two_bodies_with_peer_rules() {
    let t = tmp("rt");
    let (da, db) = (t.0.join("a"), t.0.join("b"));
    let mut a = Body::create(&da).unwrap();
    let ids = learn(&mut a, 5);
    a.skill_compile("save-as", &ids[0], &ids[4], 3).unwrap();
    let (k, pq) = keys(&t.0.join("keys"), &da);
    let pk = body_pack::public_key_hex(&k);
    let opt = ExportOptions {
        include_labels: true,
        ..Default::default()
    };
    let p = body_pack::export(&a, &apps(), opt, &k, Some(&pq)).unwrap();
    assert!(p.pq_signature.is_some(), "a pq key writes the hybrid envelope");
    let file = t.0.join("ed.pack.json");
    body_pack::write_file(&file, &p).unwrap();
    assert!(body_pack::write_file(&file, &p).is_err(), "never overwrites");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
    }
    let read = body_pack::read_file(&file).unwrap();
    assert_eq!(read, p);

    // Untrusted: refused, nothing written.
    let mut b = Body::create(&db).unwrap();
    assert_eq!(
        body_pack::import(&mut b, &read, &[], None, None, OFF).unwrap_err(),
        "untrusted_publisher"
    );
    assert_eq!(b.atlas().unwrap().stats().states, 0);

    let rep = body_pack::import(&mut b, &read, std::slice::from_ref(&pk), None, None, ON).unwrap();
    assert!(rep.post_quantum);
    assert_eq!(rep.publisher, pk);
    let at = rep.atlas.unwrap();
    assert_eq!(
        (at.states_added, at.edges_added, at.edges_kept_local, at.labels_added),
        (5, 4, 0, 2)
    );
    assert_eq!(rep.skills_added, vec!["save-as".to_string()]);
    // Same route, peer counts capped: 3 successes -> (3+1)/(3+2) = 0.8 per edge.
    let route = b.atlas().unwrap().plan(&ids[0], &ids[4], 0.5).unwrap().unwrap();
    assert_eq!(route.steps.len(), 4);
    let (ok, fail) = b
        .atlas()
        .unwrap()
        .edge_counts(&ids[0], &act("click", "button:File"), &ids[1])
        .unwrap();
    assert_eq!((ok, fail), (PEER_COUNT_CAP, 0));
    assert!(route.steps.iter().all(|s| (s.reliability - 0.8).abs() < 1e-12));
    assert_eq!(b.atlas().unwrap().find_label("ed", "saved"), Some(ids[4].clone()));
    assert!(b.skills().unwrap().is_peer("save-as"));

    // Peer data is never re-exported under B's key: nothing of A's survives in B's pack.
    let (kb, _) = keys(&t.0.join("keys-b"), &db);
    let pb = body_pack::export(&b, &apps(), ExportOptions::default(), &kb, None).unwrap();
    assert_eq!(pb.segments["atlas"], r#"{"states":[],"edges":[]}"#);
    assert_eq!(pb.segments["skills"], r#"{"skills":[]}"#);

    // B's own outcome replaces the peer counts of that edge; then B exports that edge (its own evidence now),
    // but only between states B has seen itself.
    b.observe_tree("ed", &screen("Home", &["File"])).unwrap();
    b.observe_tree("ed", &screen("Home", &["File", "Save As"])).unwrap();
    b.record(&ids[0], &act("click", "button:File"), &ids[1], true).unwrap();
    assert_eq!(
        b.atlas()
            .unwrap()
            .edge_counts(&ids[0], &act("click", "button:File"), &ids[1])
            .unwrap(),
        (1, 0)
    );
    let pb = body_pack::export(&b, &apps(), ExportOptions::default(), &kb, None).unwrap();
    let seg: serde_json::Value = serde_json::from_str(&pb.segments["atlas"]).unwrap();
    assert_eq!(seg["states"].as_array().unwrap().len(), 2);
    assert_eq!(seg["edges"].as_array().unwrap().len(), 1);

    // A second import of the same pack adds nothing and keeps B's counts.
    let rep2 = body_pack::import(&mut b, &read, std::slice::from_ref(&pk), None, None, OFF).unwrap();
    let at2 = rep2.atlas.unwrap();
    assert_eq!((at2.states_added, at2.edges_added, at2.edges_kept_local), (0, 0, 4));
    assert_eq!(
        rep2.skills_skipped,
        vec![("save-as".to_string(), "skill_exists".to_string())]
    );
    assert_eq!(
        b.atlas()
            .unwrap()
            .edge_counts(&ids[0], &act("click", "button:File"), &ids[1])
            .unwrap(),
        (1, 0)
    );

    // The import is in the journal: a reopen rebuilds it and the chain verifies.
    let stats = b.atlas().unwrap().stats();
    drop(b);
    Body::verify(&db).unwrap();
    let b = Body::open(&db).unwrap();
    assert_eq!(b.atlas().unwrap().stats(), stats);
    assert!(b.skills().unwrap().is_peer("save-as"));
    assert_eq!(
        b.atlas()
            .unwrap()
            .edge_counts(&ids[1], &act("click", "button:Save As"), &ids[2])
            .unwrap(),
        (3, 0)
    );
}

#[test]
fn tampering_downgrades_and_policy_are_refused() {
    let t = tmp("tamper");
    let da = t.0.join("a");
    let mut a = Body::create(&da).unwrap();
    learn(&mut a, 2);
    let (k, pq) = keys(&t.0.join("keys"), &da);
    let pk = vec![body_pack::public_key_hex(&k)];
    let v2 = body_pack::export(&a, &apps(), ExportOptions::default(), &k, Some(&pq)).unwrap();
    let v1 = body_pack::export(&a, &apps(), ExportOptions::default(), &k, None).unwrap();
    body_pack::verify(&v2, &pk, None, ON).unwrap();
    body_pack::verify(&v1, &pk, None, OFF).unwrap();
    // This machine's own key is trusted without a list.
    body_pack::verify(&v1, &[], Some(&pk[0]), OFF).unwrap();
    assert_eq!(body_pack::verify(&v1, &pk, None, ON).unwrap_err(), "pq_required");

    let check = |p: &Pack, why: &str| {
        assert_eq!(body_pack::verify(p, &pk, None, OFF).unwrap_err(), "bad_pack", "{why}");
    };
    // Stripping the pq fields of a v2 pack does not make a valid v1 pack (the Ed25519 signature is over the
    // hybrid message).
    let mut p = v2.clone();
    (p.pq_alg, p.pq_public_key, p.pq_signature) = (None, None, None);
    check(&p, "stripped pq fields");
    let mut p = v2.clone();
    p.pq_signature = None;
    check(&p, "partial pq fields");
    let mut p = v2.clone();
    p.pq_alg = Some("ml-dsa-87".into());
    check(&p, "unknown pq alg");
    // Another ML-DSA key cannot be paired with this Ed25519 signature.
    let other = body_pack::PqKey::generate().unwrap();
    let mut p = v2.clone();
    p.pq_public_key = Some(other.public_key_hex());
    check(&p, "substituted pq key");
    let mut p = v2.clone();
    let mut sig = p.pq_signature.clone().unwrap();
    let last = if sig.ends_with('0') { "1" } else { "0" };
    sig.replace_range(sig.len() - 1.., last);
    p.pq_signature = Some(sig);
    check(&p, "pq signature changed");
    let mut p = v1.clone();
    p.head = p.head.replace("\"ed\"", "\"ee\"");
    check(&p, "head changed");
    let mut p = v1.clone();
    p.segments
        .insert("atlas".into(), p.segments["atlas"].replace("click", "clack"));
    check(&p, "segment changed");
    let mut p = v1.clone();
    p.segments.insert("sounds".into(), "{}".into());
    check(&p, "segment the head does not list");
    // A future head (signed by the right key) is refused.
    let fut = body_pack::export(
        &a,
        &apps(),
        ExportOptions {
            created_at: Some(i64::MAX / 2),
            ..Default::default()
        },
        &k,
        None,
    )
    .unwrap();
    check(&fut, "head from the future");
    // Unknown fields in the file are refused before anything else.
    let text = serde_json::to_string(&v1).unwrap().replacen('{', r#"{"extra":1,"#, 1);
    assert!(serde_json::from_str::<Pack>(&text).is_err());
}

/// A step into a screen of an app that is not packed is left out, and an app named twice counts once, so the commons and
/// every import take what `export` writes.
#[test]
fn an_export_of_one_app_holds_both_ends_of_every_step() {
    let t = tmp("one-app");
    let da = t.0.join("a");
    let mut a = Body::create(&da).unwrap();
    let ids = learn(&mut a, 1);
    let calc = a.observe_tree("calc", &screen("Calculator", &["1"])).unwrap().id;
    a.record(&ids[4], &act("open", "calc"), &calc, true).unwrap();
    a.record(&calc, &act("open", "ed"), &ids[0], true).unwrap();
    let (k, _) = keys(&t.0.join("keys"), &da);
    let trusted = [body_pack::public_key_hex(&k)];
    let root = t.0.join("commons");
    for (n, (names, states, edges)) in [
        (vec!["ed"], 5, 4),
        (vec!["ed", "ed"], 5, 4),
        (vec!["calc"], 1, 0),
        (vec!["ed", "calc", "ed"], 6, 6),
    ]
    .into_iter()
    .enumerate()
    {
        let names: Vec<String> = names.into_iter().map(String::from).collect();
        let p = body_pack::export(&a, &names, ExportOptions::default(), &k, None).unwrap();
        let bytes = serde_json::to_vec(&p).unwrap();
        let (summary, _) = nxdb::serve_packs::publish(&root, &bytes, OFF).unwrap();
        let mut once = names.clone();
        once.dedup();
        once.truncate(2);
        assert_eq!(summary.apps, once, "{names:?}");
        let mut b = Body::create(&t.0.join(format!("b{n}"))).unwrap();
        let rep = body_pack::import(&mut b, &p, &trusted, None, None, OFF).unwrap();
        let got = rep.atlas.unwrap();
        assert_eq!((got.states_added, got.edges_added), (states, edges), "{names:?}");
    }
}

#[test]
fn colliding_state_refuses_the_whole_pack() {
    let t = tmp("collide");
    let mut b = Body::create(&t.0.join("b")).unwrap();
    let mine = b.observe_tree("ed", &screen("Home", &["File"])).unwrap().id;
    let state = |id: &str, app: &str| PeerState {
        id: id.into(),
        app: app.into(),
        source: "tree".into(),
        dhash: None,
        nodes: 2,
        label: None,
    };
    let fresh = "0123456789abcdef0123456789abcdef";
    // A peer claims this body's state id for another app: the whole segment is refused, nothing written.
    let seg = PeerSegment {
        states: vec![state(fresh, "other"), state(&mine, "other")],
        edges: vec![],
    };
    assert_eq!(
        b.atlas_import_peer(&seg, &["other".to_string()]).unwrap_err(),
        "bad_pack"
    );
    assert_eq!(b.atlas().unwrap().stats().states, 1, "nothing written");
    // A state of an app the head does not list, an edge to a state outside the segment, a negative count, a
    // non-canonical action and a picture state without its hash are refused the same way.
    let edge = |from: &str, action: &str, to: &str, ok: i64| PeerEdge {
        from: from.into(),
        action: action.into(),
        to: to.into(),
        ok,
        fail: 0,
    };
    let other = "fedcba9876543210fedcba9876543210";
    let apps = vec!["x".to_string()];
    let bad = [
        PeerSegment {
            states: vec![state(fresh, "y")],
            edges: vec![],
        },
        PeerSegment {
            states: vec![state(fresh, "x")],
            edges: vec![edge(fresh, "click|b", other, 1)],
        },
        PeerSegment {
            states: vec![state(fresh, "x"), state(other, "x")],
            edges: vec![edge(fresh, "click|b", other, -1)],
        },
        PeerSegment {
            states: vec![state(fresh, "x"), state(other, "x")],
            edges: vec![edge(fresh, "teleport|b", other, 1)],
        },
        PeerSegment {
            states: vec![PeerState {
                source: "pixels".into(),
                ..state(fresh, "x")
            }],
            edges: vec![],
        },
    ];
    for (i, seg) in bad.iter().enumerate() {
        assert_eq!(b.atlas_import_peer(seg, &apps).unwrap_err(), "bad_pack", "case {i}");
    }
    assert_eq!(b.atlas().unwrap().stats().states, 1, "nothing written");
}

#[test]
fn key_files_are_private_and_never_in_the_body() {
    let t = tmp("keys");
    let body = t.0.join("body");
    Body::create(&body).unwrap();
    assert_eq!(
        body_pack::load_or_create_key(&body.join("keys"), &body).unwrap_err(),
        "key_in_body"
    );
    assert_eq!(
        body_pack::load_or_create_pq_key(&body, &body).unwrap_err(),
        "key_in_body"
    );
    let kd = t.0.join("keys");
    let k1 = body_pack::load_or_create_key(&kd, &body).unwrap();
    let k2 = body_pack::load_or_create_key(&kd, &body).unwrap();
    assert_eq!(
        body_pack::public_key_hex(&k1),
        body_pack::public_key_hex(&k2),
        "loaded, not replaced"
    );
    let q1 = body_pack::load_or_create_pq_key(&kd, &body).unwrap();
    let q2 = body_pack::load_or_create_pq_key(&kd, &body).unwrap();
    assert_eq!(q1.public_key_hex(), q2.public_key_hex());
    assert!(!format!("{q1:?}").contains(&q1.public_key_hex()[..64]));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&kd), 0o700);
        assert_eq!(mode(&kd.join(body_pack::KEY_FILE)), 0o600);
        assert_eq!(mode(&kd.join(body_pack::PQ_KEY_FILE)), 0o600);
        std::fs::set_permissions(kd.join(body_pack::KEY_FILE), std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            body_pack::load_or_create_key(&kd, &body).unwrap_err(),
            "key_not_private"
        );
        std::os::unix::fs::symlink(kd.join(body_pack::KEY_FILE), t.0.join("link")).unwrap();
        let kd2 = t.0.join("k2");
        std::fs::create_dir_all(&kd2).unwrap();
        std::os::unix::fs::symlink(kd.join(body_pack::PQ_KEY_FILE), kd2.join(body_pack::PQ_KEY_FILE)).unwrap();
        assert_eq!(
            body_pack::load_or_create_pq_key(&kd2, &body).unwrap_err(),
            "bad_key",
            "links refused"
        );
    }
}

#[test]
fn embodb_cross_language_vector_imports() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/embodb-pack-v2-vector.json");
    let p = body_pack::read_file(&path).unwrap();
    let pk = vec![p.public_key.clone()];
    let (h, v2) = body_pack::verify(&p, &pk, None, OFF).unwrap();
    assert_eq!(h.format, body_pack::FORMAT_V2);
    assert_eq!(h.app_fps.len(), 2);
    assert_eq!((v2.recipes, v2.sounds, v2.vocal), (1, 1, 1));
    let names: Vec<_> = h.segments.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, ["recipes", "sounds", "vocal"]);
    // An Ed25519-only vector is refused when the person requires post-quantum signatures.
    assert_eq!(body_pack::verify(&p, &pk, None, ON).unwrap_err(), "pq_required");
    // Importing it into a body: no atlas or skills segment, so nothing is written; counts reported.
    let t = tmp("vector");
    let mut b = Body::create(&t.0.join("b")).unwrap();
    let rep = body_pack::import(&mut b, &p, &pk, None, None, OFF).unwrap();
    assert!(rep.atlas.is_none() && rep.skills_added.is_empty());
    assert_eq!(rep.v2, v2);
    // A recipe step changed to carry a value: the segment digest no longer matches.
    let mut bad = p.clone();
    let r = bad.segments["recipes"].replacen("library", "4111 1111 1111 1111", 1);
    bad.segments.insert("recipes".into(), r);
    assert_eq!(body_pack::verify(&bad, &pk, None, OFF).unwrap_err(), "bad_pack");
}

#[test]
fn large_atlas_is_written_in_several_records() {
    let t = tmp("large");
    let (da, db) = (t.0.join("a"), t.0.join("b"));
    let mut a = Body::create(&da).unwrap();
    let mut prev: Option<String> = None;
    for i in 0..1500 {
        // Names are digit-masked into the state id, so number the screens with letters.
        let name: String = format!("{i:04}").bytes().map(|d| (b'a' + d - b'0') as char).collect();
        let id = a.observe_tree("big", &screen(&name, &["Next"])).unwrap().id;
        if let Some(p) = &prev {
            a.record(p, &act("click", "button:Next"), &id, true).unwrap();
        }
        prev = Some(id);
    }
    let (k, _) = keys(&t.0.join("keys"), &da);
    let p = body_pack::export(&a, &["big".to_string()], ExportOptions::default(), &k, None).unwrap();
    let mut b = Body::create(&db).unwrap();
    let rep = body_pack::import(&mut b, &p, &[body_pack::public_key_hex(&k)], None, None, OFF).unwrap();
    let at = rep.atlas.unwrap();
    assert_eq!((at.states_added, at.edges_added), (1500, 1499));
    drop(b);
    let v = Body::verify(&db).unwrap();
    assert!(v.records > 2, "split into several records: {}", v.records);
}

/// NXDB-58.15: the runtime's swarm share hands a received pack to the writer server through `nxdb/pack_import`.
/// The method exists only with `--pack-inbox` on a writable body, is never a tool (a model's `tools/call` cannot
/// reach it), takes a bare `<64 hex>.pack` name inside the inbox (no paths), and keeps every import rule.
#[test]
fn pack_import_method_is_runtime_only_and_keeps_the_rules() {
    use nxdb::guards::Registry;
    use nxdb::mcp::Server;
    use nxdb::mcp_body::BodyTools;
    use serde_json::{json, Value};

    let t = tmp("inbox");
    let (da, db, inbox) = (t.0.join("a"), t.0.join("b"), t.0.join("inbox"));
    std::fs::create_dir_all(&inbox).unwrap();
    let mut a = Body::create(&da).unwrap();
    let ids = learn(&mut a, 4);
    a.skill_compile("save-as", &ids[0], &ids[4], 3).unwrap();
    let (k, pq) = keys(&t.0.join("keys"), &da);
    let pk = body_pack::public_key_hex(&k);
    let p = body_pack::export(&a, &apps(), ExportOptions::default(), &k, Some(&pq)).unwrap();
    drop(a);
    let name = format!("{}.pack", "ab".repeat(32));
    body_pack::write_file(&inbox.join(&name), &p).unwrap();
    Body::create(&db).unwrap();

    // A read-only server cannot get the method.
    let ro = Server::new(Default::default(), None, Vec::new(), Registry::new())
        .unwrap()
        .with_body(BodyTools::open(Some(&db), None, None, false).unwrap());
    assert!(ro.with_pack_inbox(&inbox).is_err());

    let srv = |inbox_on: bool| {
        let s = Server::new(Default::default(), None, Vec::new(), Registry::new())
            .unwrap()
            .with_body(BodyTools::open(Some(&db), None, None, true).unwrap());
        if inbox_on {
            s.with_pack_inbox(&inbox).unwrap()
        } else {
            s
        }
    };
    let call = |s: &Server, params: Value| -> Value {
        s.handle(&json!({"jsonrpc": "2.0", "id": 1, "method": "nxdb/pack_import", "params": params}))
            .unwrap()
    };
    // Without --pack-inbox the method does not exist.
    {
        let s = srv(false);
        let r = call(&s, json!({"file": name, "trusted": [pk]}));
        assert_eq!(r["error"]["code"], -32601);
    }
    let s = srv(true);
    // Never listed, never callable as a tool.
    let list = s
        .handle(&json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
        .unwrap();
    assert!(!list.to_string().contains("pack_import"));
    let as_tool = s
        .handle(&json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                        "params": {"name": "nxdb/pack_import", "arguments": {"file": name}}}))
        .unwrap();
    assert_eq!(as_tool["result"]["isError"], true);
    // SECURITY: names only, of one shape (CWE-22); keys of one shape (CWE-20).
    for bad in [
        json!({"file": "../a/journal"}),
        json!({"file": format!("{}.pack", "AB".repeat(32))}),
        json!({"file": format!("x/{name}")}),
        json!({"file": name, "trusted": ["nothex"]}),
        json!({"file": name, "own_key": pk}),
        json!({"file": name, "require_pq": "yes"}),
        json!("not an object"),
    ] {
        assert_eq!(call(&s, bad.clone())["error"]["code"], -32602, "{bad}");
    }
    // Deny by default: no trusted key, nothing written.
    assert_eq!(
        call(&s, json!({"file": name}))["result"]["error"],
        "untrusted_publisher"
    );
    // Missing file: a fixed code.
    let missing = format!("{}.pack", "cd".repeat(32));
    assert_eq!(
        call(&s, json!({"file": missing, "trusted": [pk]}))["result"]["error"],
        "io"
    );
    // Trusted: imported as peer data.
    let r = call(
        &s,
        json!({"file": name, "trusted": [pk.to_ascii_uppercase()], "require_pq": true}),
    );
    let rep = &r["result"]["report"];
    assert_eq!(rep["publisher"], pk);
    assert_eq!(rep["post_quantum"], true);
    assert_eq!(rep["atlas"]["states_added"], 5);
    assert_eq!(rep["skills_added"].as_array().unwrap().len(), 1);
    drop(s);
    let b = Body::open(&db).unwrap();
    assert_eq!(b.atlas().unwrap().stats().states, 5);
    drop(b);
    Body::verify(&db).unwrap();
}

/// The operator's `NEXUS_REQUIRE_PQ` holds for the pack inbox of `nxdb mcp` as it does for `nxdb body pack import` and
/// `nxdb serve --packs`: a pack signed with Ed25519 alone is refused, also when the call asks for less (CWE-347).
/// Through the real binary, because the switch is read from the server's environment.
#[test]
fn the_pack_inbox_follows_the_post_quantum_switch() {
    use serde_json::{json, Value};
    use std::io::Write;
    use std::process::{Command, Stdio};

    let t = tmp("inboxpq");
    let (da, inbox) = (t.0.join("a"), t.0.join("inbox"));
    std::fs::create_dir_all(&inbox).unwrap();
    let mut a = Body::create(&da).unwrap();
    learn(&mut a, 4);
    let (k, pq) = keys(&t.0.join("keys"), &da);
    let pk = body_pack::public_key_hex(&k);
    let (ed, hy) = (format!("{}.pack", "ab".repeat(32)), format!("{}.pack", "cd".repeat(32)));
    for (name, pq) in [(&ed, None), (&hy, Some(&pq))] {
        let p = body_pack::export(&a, &apps(), ExportOptions::default(), &k, pq).unwrap();
        body_pack::write_file(&inbox.join(name), &p).unwrap();
    }
    drop(a);
    // (switch, answer to the Ed25519-only pack)
    for (n, (env, want)) in [(Some("1"), Some("pq_required")), (Some("0"), None), (None, None)]
        .into_iter()
        .enumerate()
    {
        let db = t.0.join(format!("b{n}"));
        Body::create(&db).unwrap();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_nxdb"));
        cmd.args(["mcp", "--allow-write", "--body"])
            .arg(&db)
            .arg("--pack-inbox")
            .arg(&inbox);
        cmd.env_remove(body_pack::REQUIRE_PQ_ENV);
        if let Some(v) = env {
            cmd.env(body_pack::REQUIRE_PQ_ENV, v);
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let msg = |id: u64, params: Value| {
            json!({"jsonrpc": "2.0", "id": id, "method": "nxdb/pack_import", "params": params}).to_string() + "\n"
        };
        let input = msg(1, json!({"file": ed, "trusted": [pk], "require_pq": false}))
            + &msg(2, json!({"file": ed, "trusted": [pk]}))
            + &msg(3, json!({"file": hy, "trusted": [pk]}));
        child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "{env:?}");
        let r: Vec<Value> = String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(r.len(), 3);
        for x in &r[..2] {
            assert_eq!(x["result"]["error"].as_str(), want, "{env:?}: {x}");
        }
        assert_eq!(r[2]["result"]["report"]["post_quantum"], true, "{env:?}");
    }
}

/// ENW-12 for the screen map: a peer's edge that sends or pays is left out of the import and counted, so no plan of
/// the importing body contains it; the harmless edges of the same pack arrive. The same action, once this machine has
/// done it itself, is its own experience and is planned like any other.
#[test]
fn irreversible_edges_of_a_peer_are_never_imported_or_planned() {
    let t = tmp("irredge");
    let (da, db) = (t.0.join("a"), t.0.join("b"));
    let mut a = Body::create(&da).unwrap();
    let names = ["Inbox", "Compose", "Sent", "Basket", "Paid"];
    let id: Vec<String> = names
        .iter()
        .map(|n| a.observe_tree("ed", &screen(n, &[n])).unwrap().id)
        .collect();
    let send = act("click", "window:Mail/button:Send");
    let pay = act("click", "button:Pay $4.99/month"); // a name with a slash is one name
    for (f, x, to) in [
        (0, act("click", "button:New"), 1),
        (1, send.clone(), 2),
        (0, act("click", "button:Basket"), 3),
        (3, pay.clone(), 4),
    ] {
        for _ in 0..5 {
            a.record(&id[f], &x, &id[to], true).unwrap();
        }
    }
    let (k, pq) = keys(&t.0.join("keys"), &da);
    let pk = body_pack::public_key_hex(&k);
    // This version does not even write such steps into a pack ...
    let p = body_pack::export(&a, &apps(), ExportOptions::default(), &k, Some(&pq)).unwrap();
    let mut c = Body::create(&t.0.join("c")).unwrap();
    let at = body_pack::import(&mut c, &p, std::slice::from_ref(&pk), None, None, ON)
        .unwrap()
        .atlas
        .unwrap();
    assert_eq!((at.states_added, at.edges_added, at.edges_refused), (5, 2, 0));
    // ... but another version or program does, so the reader leaves them out as well.
    let mut seg = a.atlas().unwrap().export_peer(&apps(), false).unwrap();
    assert_eq!(seg.edges.len(), 2);
    for (f, x, to) in [(1, send.clone(), 2), (3, pay, 4)] {
        let (from, action, to) = (id[f].clone(), x.key().unwrap(), id[to].clone());
        seg.edges.push(PeerEdge {
            from,
            action,
            to,
            ok: 5,
            fail: 0,
        });
    }
    let mut b = Body::create(&db).unwrap();
    let at = b.atlas_import_peer(&seg, &apps()).unwrap();
    assert_eq!((at.states_added, at.edges_added, at.edges_refused), (5, 2, 2));
    let plan = |b: &Body, f: usize, to: usize| b.atlas().unwrap().plan(&id[f], &id[to], 0.0).unwrap();
    assert!(
        plan(&b, 0, 1).is_some() && plan(&b, 0, 3).is_some(),
        "harmless routes still work"
    );
    assert!(
        plan(&b, 0, 2).is_none() && plan(&b, 3, 4).is_none(),
        "no route sends or pays"
    );
    // This machine did it itself: its own experience.
    b.record(&id[1], &send, &id[2], true).unwrap();
    assert_eq!(plan(&b, 0, 2).unwrap().steps.len(), 2);
    drop(b);
    Body::verify(&db).unwrap();
}

/// A skill file taken over with `--peer` is held to the rule for skills in a pack.
#[test]
fn a_peer_skill_with_an_irreversible_step_is_refused_from_a_file_too() {
    let t = tmp("irrskill");
    let mut a = Body::create(&t.0.join("a")).unwrap();
    let id: Vec<String> = ["Inbox", "Compose", "Sent"]
        .iter()
        .map(|n| a.observe_tree("ed", &screen(n, &[n])).unwrap().id)
        .collect();
    for _ in 0..5 {
        a.record(&id[0], &act("click", "button:New"), &id[1], true).unwrap();
        a.record(&id[1], &act("click", "button:Send"), &id[2], true).unwrap();
    }
    a.skill_compile("mail", &id[0], &id[2], 3).unwrap();
    let ex = a.skills().unwrap().export("mail").unwrap();
    let mut b = Body::create(&t.0.join("b")).unwrap();
    for n in ["Inbox", "Compose", "Sent"] {
        b.observe_tree("ed", &screen(n, &[n])).unwrap();
    }
    assert_eq!(b.skill_import(&ex, true).unwrap_err(), "irreversible_step");
    // The person's own skill, moved between their own bodies, is theirs to keep.
    assert_eq!(b.skill_import(&ex, false).unwrap(), "mail");
}

/// NXDB-58.40: packs written by an NXDB body, shared with the P2P-AI Go reader (`embodiedpack`, copied to its
/// `testdata/nxdb-pack-vectors.json`): one Ed25519-only (envelope v1) and one hybrid (Ed25519 + ML-DSA-65) pack of
/// the same body. Regenerate with `NXDB_WRITE_PACK_VECTORS=1 cargo test -p nxdb --test body_pack
/// nxdb_pack_vectors` and copy the file to P2P-AI when it changes.
#[test]
fn nxdb_pack_vectors_verify_and_import() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/nxdb-pack-vectors.json");
    if std::env::var_os("NXDB_WRITE_PACK_VECTORS").is_some() {
        let t = tmp("vectors-w");
        let da = t.0.join("a");
        let mut a = Body::create(&da).unwrap();
        let ids = learn(&mut a, 4);
        a.skill_compile("save-as", &ids[0], &ids[4], 3).unwrap();
        let (k, pq) = keys(&t.0.join("keys"), &da);
        let opt = ExportOptions {
            created_at: Some(1_766_000_000_000),
            ..Default::default()
        };
        let v1 = body_pack::export(&a, &apps(), opt, &k, None).unwrap();
        let v2 = body_pack::export(&a, &apps(), opt, &k, Some(&pq)).unwrap();
        let doc = serde_json::json!({
            "about": "NXDB-58.40 vectors: packs written by an NXDB body (nexus-database crates/nxdb/src/body_pack.rs). \
                      Same body, same head; `ed25519` is envelope v1, `hybrid` is envelope v2 (Ed25519 + ML-DSA-65).",
            "publisher": body_pack::public_key_hex(&k),
            "apps": apps(),
            "states": 5, "edges": 4, "skills": 1,
            "ed25519": v1,
            "hybrid": v2,
        });
        std::fs::write(&path, serde_json::to_string_pretty(&doc).unwrap() + "\n").unwrap();
    }
    let doc: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let pk = vec![doc["publisher"].as_str().unwrap().to_string()];
    for (name, pq) in [("ed25519", false), ("hybrid", true)] {
        let p: Pack = serde_json::from_value(doc[name].clone()).unwrap();
        assert_eq!(p.pq_signature.is_some(), pq, "{name}");
        let policy = if pq { ON } else { OFF };
        body_pack::verify(&p, &pk, None, policy).unwrap();
        let t = tmp(&format!("vectors-{name}"));
        let mut b = Body::create(&t.0.join("b")).unwrap();
        let rep = body_pack::import(&mut b, &p, &pk, None, None, policy).unwrap();
        let at = rep.atlas.unwrap();
        assert_eq!(
            (at.states_added, at.edges_added, rep.skills_added.len()),
            (5, 4, 1),
            "{name}"
        );
    }
}

/// NXDB-58.W12 (ENW-12): the irreversible-step rule matches P2P-AI's Go `embodiedpack.IrreversibleSkills` on a shared
/// vector (`tests/data/enw12-irreversible-vectors.json`, copied to P2P-AI `embodiedpack/testdata`). Regenerate with
/// `NXDB_WRITE_ENW12_VECTORS=1 cargo test -p nxdb --test body_pack enw12` and copy the file when it changes.
#[test]
fn enw12_irreversible_vectors_match() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/enw12-irreversible-vectors.json");
    if std::env::var_os("NXDB_WRITE_ENW12_VECTORS").is_some() {
        let targets = [
            "button:Send",
            "button:Sender",
            "menuitem:File/menuitem:Format",
            "menuitem:File/button:Format Disk",
            "textbox:Postcode",
            "button:Place Order",
            "button:SEND NOW",
            "link:Share",
            "button:Shared folder",
            "button:Delete",
            "button:Delete-all",
            "menuitem:Edit/menuitem:Remove line",
            "button:S\u{e9}nd",
            "button:2FA setup",
            "button:",
            "Send",
            "a/b/c:Pay now:extra",
            "menuitem:File/menuitem:Save As",
            "button:Open",
            "button:Sort order",
            "button:Empty Trash",
            "button:Empty",
            "tab:Payments",
            "button:Pay",
            "listitem:Post-it notes",
            "button:post",
            "button:Unsubscribe me",
            "button:Close Account",
            "button:Close",
            "button:x x x x x x x x x x x x x x x x x x x x x x x x x x x x x x x x send",
            "button:Change Password",
            "link:Publish",
            "button:Buy",
            "button:Buyer info",
            "window:Mail/button:Send/text:Draft",
            "button:Transfer files",
            "button:Withdraw",
            "menuitem:Tools/menuitem:Uninstall",
            "button:Wipe",
            "button:Erase",
            "button:Submit",
            "button:MFA",
            "button:Tweet",
            "button:Donate",
            "button:Checkout",
            "button:Deactivate",
            "button:Format Drive",
            "button:Empty Recycle Bin",
            "button:Passcode",
            "button:Credentials",
            "button:\u{212a}ill switch",
            "button:PAY\u{0130}",
            // A name may hold a `/` itself: it is read as a whole.
            "button:Pay $4.99/month",
            "button:Send/Receive",
            "button:Pay now/",
            "window:Mail/button:Send/Receive all",
            "button:Send 10:30/11:30",
            "button:Delete/Save: later",
            "window:Send message/button:Cancel",
            "button:Open 24/7",
            "window:Share/menuitem:Undo/Redo",
        ];
        let rows: Vec<serde_json::Value> = targets
            .iter()
            .map(|t| serde_json::json!({"target": t, "irreversible": body_pack::target_irreversible(t)}))
            .collect();
        let seg = serde_json::json!({"skills": [
            {"skill": {"name": "save-as", "steps": [{"action": {"kind": "click", "target": "button:Save As"}}]}},
            {"skill": {"name": "mail-out", "steps": [
                {"action": {"kind": "click", "target": "button:Compose"}},
                {"action": {"kind": "click", "target": "window:Mail/button:Send"}}]}},
            {"skill": {"name": "no-steps"}}
        ]})
        .to_string();
        let doc = serde_json::json!({
            "about": "NXDB-58.W12 / ENW-12 vectors: whole-word match of the last selector element's name against the \
                      irreversible verb list (nexus-database body_pack::target_irreversible, P2P-AI \
                      embodiedpack.IrreversibleSkills). `segment` is a skills segment; `segment_irreversible` its \
                      offending skill names in order.",
            "targets": rows,
            "segment": seg,
            "segment_irreversible": body_pack::irreversible_skills(&seg).unwrap(),
            "bad_segments": ["{", "{\"skills\":{}}", "{\"skills\":[{\"skill\":{\"steps\":{}}}]}"],
        });
        std::fs::write(&path, serde_json::to_string_pretty(&doc).unwrap() + "\n").unwrap();
    }
    let doc: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let rows = doc["targets"].as_array().unwrap();
    assert!(rows.len() >= 50);
    for r in rows {
        let t = r["target"].as_str().unwrap();
        assert_eq!(
            body_pack::target_irreversible(t),
            r["irreversible"].as_bool().unwrap(),
            "{t}"
        );
    }
    let names = body_pack::irreversible_skills(doc["segment"].as_str().unwrap()).unwrap();
    let want: Vec<String> = serde_json::from_value(doc["segment_irreversible"].clone()).unwrap();
    assert_eq!(names, want);
    assert_eq!(want, vec!["mail-out".to_string()]);
    for b in doc["bad_segments"].as_array().unwrap() {
        assert!(body_pack::irreversible_skills(b.as_str().unwrap()).is_err());
    }
}

/// Point 66 (CWE-200): the person chooses which apps a pack shows. A skill that goes into another app would name a screen
/// of it, and no import could use it without that screen: it stays here, and the command says which ones did.
#[test]
fn a_skill_that_touches_an_app_that_was_not_chosen_stays_here() {
    let t = tmp("two-apps");
    let da = t.0.join("a");
    let mut a = Body::create(&da).unwrap();
    let mut see = |app: &str, title: &str| a.observe_tree(app, &screen(title, &["Go"])).unwrap().id;
    let (note, page, mail) = (see("notes", "Note"), see("notes", "Page"), see("mail", "Compose"));
    let steps = [
        (&note, act("click", "button:Next page"), &page),
        (&page, act("open", "mail"), &mail),
        (&mail, act("open", "notes"), &note),
    ];
    for (from, action, to) in &steps {
        for _ in 0..3 {
            a.record(from, action, to, true).unwrap();
        }
    }
    a.skill_compile("turn", &note, &page, 3).unwrap();
    a.skill_compile("write-mail", &note, &mail, 3).unwrap();
    // The other app is only on the way: it begins and ends in the notes.
    a.skill_compile("round", &page, &note, 3).unwrap();
    drop(a);

    let (key_dir, out) = (t.0.join("keys"), t.0.join("p.json"));
    let export = |apps: &[&str]| {
        let mut args = vec![
            "body",
            "pack",
            "export",
            da.to_str().unwrap(),
            "--key-dir",
            key_dir.to_str().unwrap(),
        ];
        args.extend(["--out", out.to_str().unwrap(), "--no-pq"]);
        for app in apps {
            args.extend(["--app", app]);
        }
        let o = std::process::Command::new(env!("CARGO_BIN_EXE_nxdb"))
            .args(args)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        let said: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
        let p = body_pack::read_file(&out).unwrap();
        std::fs::remove_file(&out).unwrap();
        (said, p, String::from_utf8(o.stderr).unwrap())
    };
    let into_new_body = |name: &str, p: &Pack| {
        let mut b = Body::create(&t.0.join(name)).unwrap();
        body_pack::import(&mut b, p, std::slice::from_ref(&p.public_key), None, None, OFF).unwrap()
    };
    let (said, p, err) = export(&["notes"]);
    assert!(
        !p.segments["skills"].contains(&mail),
        "the pack names a screen of an app that was not chosen"
    );
    assert!(!p.segments["atlas"].contains(&mail));
    assert_eq!(said["skills_left_out"], serde_json::json!(["round", "write-mail"]));
    assert!(err.contains("write-mail") && err.contains("--app"), "{err}");
    let rep = into_new_body("b", &p);
    assert_eq!(
        (rep.skills_added, rep.skills_skipped),
        (vec!["turn".to_string()], vec![])
    );

    // With both apps, all three go.
    let (said, p, err) = export(&["notes", "mail"]);
    assert_eq!(said["skills_left_out"], serde_json::json!([]));
    assert!(err.is_empty(), "{err}");
    let rep = into_new_body("c", &p);
    assert_eq!((rep.skills_added.len(), rep.skills_skipped.len()), (3, 0));
}

/// The pack `p` with another text of segment `name`, signed again with `key` (envelope v1): what an older version, or
/// another program with that key, could have written.
fn resigned(mut p: Pack, name: &str, text: String, key: &ring::signature::Ed25519KeyPair) -> Pack {
    use sha2::{Digest, Sha256};
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    p.segments.insert(name.to_string(), text);
    let mut head: body_pack::Head = serde_json::from_str(&p.head).unwrap();
    let mut leaves = Vec::new();
    for s in &mut head.segments {
        let text = &p.segments[&s.name];
        let sum: [u8; 32] = Sha256::digest(text).into();
        (s.bytes, s.sha256) = (text.len() as u64, hex(&sum));
        leaves.push((s.name.clone(), sum));
    }
    head.merkle_root = hex(&body_pack::merkle_root(&leaves));
    p.head = serde_json::to_string(&head).unwrap();
    p.signature = hex(key.sign(p.head.as_bytes()).as_ref());
    p
}

/// NXDB-58.W12: a pack whose skill sends something is signed and valid, but import skips that skill
/// (`irreversible_step`) and keeps the rest; the atlas still imports.
#[test]
fn import_skips_a_skill_with_an_irreversible_step() {
    let t = tmp("enw12-import");
    let da = t.0.join("a");
    let mut a = Body::create(&da).unwrap();
    let ids: Vec<String> = [("Mail", vec!["Compose"]), ("Draft", vec!["Send"]), ("Sent", vec![])]
        .iter()
        .map(|(ti, bt)| a.observe_tree("ed", &screen(ti, bt)).unwrap().id)
        .collect();
    let steps = [act("click", "button:Compose"), act("click", "button:Send")];
    for _ in 0..4 {
        for (k, s) in steps.iter().enumerate() {
            a.record(&ids[k], s, &ids[k + 1], true).unwrap();
        }
    }
    a.skill_compile("mail-out", &ids[0], &ids[2], 3).unwrap();
    a.skill_compile("compose", &ids[0], &ids[1], 3).unwrap();
    let (k, _) = keys(&t.0.join("keys"), &da);
    let p = body_pack::export(&a, &apps(), ExportOptions::default(), &k, None).unwrap();
    // This version keeps such a skill here and names it; the others go.
    assert_eq!(body_pack::skills_left_out(&a, &apps()).unwrap(), ["mail-out"]);
    let skills: serde_json::Value = serde_json::from_str(&p.segments["skills"]).unwrap();
    let names: Vec<_> = skills["skills"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| &s["skill"]["name"])
        .collect();
    assert_eq!(names, ["compose"]);
    // An older version signed it into the pack.
    let skills = serde_json::json!({"skills": [a.skills().unwrap().export("mail-out").unwrap()]});
    let p = resigned(p, "skills", skills.to_string(), &k);
    let pk = vec![body_pack::public_key_hex(&k)];
    let mut b = Body::create(&t.0.join("b")).unwrap();
    let rep = body_pack::import(&mut b, &p, &pk, None, None, OFF).unwrap();
    assert!(rep.skills_added.is_empty());
    assert_eq!(
        rep.skills_skipped,
        vec![("mail-out".to_string(), "irreversible_step".to_string())]
    );
    assert_eq!(rep.atlas.unwrap().states_added, 3);
    // The commons server refuses the whole pack, as the P2P-AI gateway does.
    let root = t.0.join("serve");
    let body = serde_json::to_vec(&p).unwrap();
    assert_eq!(
        nxdb::serve_packs::publish(&root, &body, OFF).unwrap_err(),
        "irreversible_step"
    );
}

/// ENW-29: an optional intent tag per skill. A pack with one tagged and one untagged skill, shared with nexus-embodb
/// and the P2P-AI Go reader (`tests/data/enw29-intent-pack-vectors.json`). Untagged exports keep their old digest; the
/// tag is inside the digest, so changing or adding it breaks the export. Regenerate with
/// `NXDB_WRITE_ENW29_VECTORS=1 cargo test -p nxdb --test body_pack enw29` and copy the file when it changes.
#[test]
fn enw29_intent_tag_in_packs() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/enw29-intent-pack-vectors.json");
    if std::env::var_os("NXDB_WRITE_ENW29_VECTORS").is_some() {
        let t = tmp("enw29-w");
        let da = t.0.join("a");
        let mut a = Body::create(&da).unwrap();
        let ids = learn(&mut a, 4);
        let k = a
            .skill_compile_tagged("save-as", &ids[0], &ids[4], 3, Some("create_file"))
            .unwrap();
        assert_eq!(k.intent.as_deref(), Some("create_file"));
        a.skill_compile("open-save", &ids[0], &ids[2], 3).unwrap();
        let key = body_pack::load_or_create_key(&t.0.join("keys"), &da).unwrap();
        let opt = ExportOptions {
            created_at: Some(1_766_000_000_000),
            ..Default::default()
        };
        let pack = body_pack::export(&a, &apps(), opt, &key, None).unwrap();
        let doc = serde_json::json!({
            "about": "ENW-29 vectors: a pack (envelope v1) with skill `save-as` tagged intent `create_file` and \
                      skill `open-save` untagged, written by nexus-database crates/nxdb/tests/body_pack.rs. The intent \
                      is one word of the remote-hands menu (embodiedscope.Intents) and sits inside the skill export's \
                      digest only when present. `tampered` is the tagged export with another intent: digest_mismatch.",
            "publisher": body_pack::public_key_hex(&key),
            "intents": {"save-as": "create_file", "open-save": null},
            "exports": {"save-as": a.skills().unwrap().export("save-as").unwrap(),
                        "open-save": a.skills().unwrap().export("open-save").unwrap()},
            "pack": pack,
        });
        std::fs::write(&path, serde_json::to_string_pretty(&doc).unwrap() + "\n").unwrap();
    }
    let doc: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let pk = vec![doc["publisher"].as_str().unwrap().to_string()];
    let p: Pack = serde_json::from_value(doc["pack"].clone()).unwrap();
    body_pack::verify(&p, &pk, None, OFF).unwrap();
    let t = tmp("enw29-r");
    let mut b = Body::create(&t.0.join("b")).unwrap();
    let rep = body_pack::import(&mut b, &p, &pk, None, None, OFF).unwrap();
    assert_eq!(rep.skills_added.len(), 2);
    // NXDB-69 / CSH-36: the pack's intents as one sorted list without repeats (what a hub listing shows), and the
    // library filtered by intent. A malformed segment or a word off the menu is an error, never a shown word.
    assert_eq!(
        body_pack::skill_intents(&p.segments["skills"]).unwrap(),
        ["create_file"]
    );
    assert_eq!(body_pack::skill_intents("{}").unwrap(), Vec::<String>::new());
    let two = r#"{"skills":[{"skill":{"intent":"print"}},{"skill":{"intent":"click"}},{"skill":{"intent":"print"}},{"skill":{}}]}"#;
    assert_eq!(body_pack::skill_intents(two).unwrap(), ["click", "print"]);
    for bad in [
        "not json",
        r#"{"skills":7}"#,
        r#"{"skills":[{"skill":{"intent":"pay"}}]}"#,
        r#"{"skills":[{"skill":{"intent":7}}]}"#,
    ] {
        assert_eq!(
            body_pack::skill_intents(bad).unwrap_err(),
            "bad_skills_segment",
            "{bad}"
        );
    }
    // NXDB-104: the same skills as (app, intent) pairs, which the gap board uses to say that a pack answers a gap.
    // Only a skill whose app the signed head lists counts: otherwise a publisher could claim another app's gap.
    let apps = body_pack::verify(&p, &pk, None, OFF).unwrap().0.apps;
    assert_eq!(
        body_pack::skill_pairs(&p.segments["skills"], &apps).unwrap(),
        vec![("ed".to_string(), "create_file".to_string())]
    );
    let pairs = r#"{"skills":[{"skill":{"app":"ed","intent":"print"}},{"skill":{"app":"other","intent":"print"}},
        {"skill":{"app":"ed","intent":"print"}},{"skill":{"app":"ed"}},{"skill":{"intent":"print"}}]}"#;
    let ed = vec!["ed".to_string()];
    assert_eq!(
        body_pack::skill_pairs(pairs, &ed).unwrap(),
        vec![("ed".to_string(), "print".to_string())]
    );
    assert_eq!(body_pack::skill_pairs("{}", &ed).unwrap(), Vec::new());
    for bad in ["not json", r#"{"skills":[{"skill":{"app":"ed","intent":7}}]}"#] {
        assert_eq!(
            body_pack::skill_pairs(bad, &ed).unwrap_err(),
            "bad_skills_segment",
            "{bad}"
        );
    }
    let lib = b.skills().unwrap();
    let names = |v: Vec<nxdb::body_skills::Skill>| v.into_iter().map(|k| k.name).collect::<Vec<_>>();
    assert_eq!(names(lib.list_by(None, Some("create_file")).unwrap()), ["save-as"]);
    assert_eq!(
        names(lib.list_by(Some("ed"), Some("print")).unwrap()),
        Vec::<String>::new()
    );
    assert_eq!(
        names(lib.list_by(Some("other"), Some("create_file")).unwrap()),
        Vec::<String>::new()
    );
    assert_eq!(names(lib.list_by(None, None).unwrap()), names(lib.list(None)));
    assert_eq!(lib.list_by(None, Some("pay")).unwrap_err(), "bad_intent");
    for (name, want) in doc["intents"].as_object().unwrap() {
        let got = b.skills().unwrap().get(name).unwrap().intent;
        assert_eq!(got.as_deref(), want.as_str(), "{name}");
        // The import re-exports byte for byte (same digest), tagged or not.
        assert_eq!(
            b.skills().unwrap().export(name).unwrap(),
            doc["exports"][name],
            "{name}"
        );
    }
    // An untagged export has no `intent` key at all (older readers keep working).
    assert!(doc["exports"]["open-save"]["skill"].get("intent").is_none());
    // SECURITY: the intent is signed content: changing it breaks the digest (CWE-345); a word off the menu is refused.
    let mut tampered = doc["exports"]["save-as"].clone();
    tampered["skill"]["intent"] = "read".into();
    let t2 = tmp("enw29-t");
    let mut c = Body::create(&t2.0.join("c")).unwrap();
    learn(&mut c, 1);
    assert_eq!(c.skill_import(&tampered, true).unwrap_err(), "digest_mismatch");
    let ids = learn(&mut c, 3);
    assert_eq!(
        c.skill_compile_tagged("x", &ids[0], &ids[4], 3, Some("pay"))
            .unwrap_err(),
        "bad_intent"
    );
    drop(c);
    drop(b);
    Body::verify(&t.0.join("b")).unwrap();
}

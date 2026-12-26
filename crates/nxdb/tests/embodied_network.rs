// =============================================================================
// File: crates/nxdb/tests/embodied_network.rs
// Purpose: End-to-end tests of NXDB-58.W2 (body directory), W3 (consensus skills and recipes), W5 (witnessed done) and
//          W13 (reputation) over real sockets, packs and the CLI, and the vector shared with the P2P-AI Go gateway,
//          tests/data/embodied-network-vectors.json (copied there as testdata; `NXDB_WRITE_NETWORK_VECTORS=1 cargo test
//          -p nxdb --test embodied_network shared_vector` writes it again).
// Inputs:  temporary folders, fixed test seeds (never real keys), the receipt-log and revocation vectors.
// Security tests: reader tokens cannot report (AC-3), forged / revoked adverts (CWE-347), unwitnessed log heads (CWE-345),
//          one receipt for two tasks (CWE-294), nothing below k publishers and no publisher keys (CWE-359), hostile
//          queries (CWE-20), off by default (CM-7).
// Dependencies: nxdb, ring, serde_json, sha2 (pinned).
// =============================================================================

use nxdb::body_directory::{self as bd, Offer, Query};
use nxdb::body_pack::{Head, Pack, SegmentRef, FORMAT_V1, FORMAT_V2, MERKLE_SCHEME};
use nxdb::body_schema::{DisplayInfo, HardwareProfile};
use nxdb::body_witness::{self as bw, Criterion, Statement};
use nxdb::serve::{run_server, stop_server, NxdbClient, Role, ServeConfig, TokenPolicy};
use nxdb::serve_consensus::Kind;
use nxdb::serve_embodied::Event;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::{atomic::AtomicBool, Arc};

const VECTOR: &str = "tests/data/embodied-network-vectors.json";
/// Creation time of the vector's packs and adverts (fixed, in the past).
const T: i64 = 1_766_000_000_000;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn key(seed: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
}

fn public(k: &Ed25519KeyPair) -> String {
    hex(k.public_key().as_ref())
}

fn now() -> i64 {
    nxdb::body_receipts::now_ms()
}

/// A folder removed when the test ends.
struct Tmp(PathBuf);
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn tmp(tag: &str) -> Tmp {
    let d = std::env::temp_dir().join(format!("nxdb-embnet-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    Tmp(d)
}

/// A running server and its two clients.
struct Srv {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<Result<(), String>>>,
}
impl Srv {
    fn start(mut cfg: ServeConfig) -> Srv {
        cfg.tokens = [("admin", Role::Admin), ("reader", Role::Reader)]
            .map(|(t, role)| TokenPolicy {
                token: t.into(),
                role,
                max_rpm: 10_000,
            })
            .into();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let s = Arc::clone(&stop);
        Srv {
            addr,
            stop,
            handle: Some(std::thread::spawn(move || run_server(l, cfg, s))),
        }
    }
    fn client(&self, tok: &str) -> NxdbClient {
        NxdbClient::new(self.addr, tok)
    }
}
impl Drop for Srv {
    fn drop(&mut self) {
        stop_server(self.addr, &self.stop);
        let r = self.handle.take().unwrap().join();
        if !std::thread::panicking() {
            r.unwrap().unwrap();
        }
    }
}

/// A signed pack with one segment (envelope v1), as any embodb / NXDB body would publish it.
fn pack(seed: u8, created_at: i64, app: &str, segment: &str, text: &str) -> Vec<u8> {
    let sha: [u8; 32] = Sha256::digest(text.as_bytes()).into();
    let head = serde_json::to_string(&Head {
        format: if segment == "skills" { FORMAT_V1 } else { FORMAT_V2 }.into(),
        created_at,
        apps: vec![app.into()],
        segments: vec![SegmentRef {
            name: segment.into(),
            bytes: text.len() as u64,
            sha256: hex(&sha),
        }],
        merkle_scheme: MERKLE_SCHEME.into(),
        merkle_root: hex(&nxdb::body_pack::merkle_root(&[(segment.into(), sha)])),
        app_fps: Vec::new(),
    })
    .unwrap();
    let k = key(seed);
    serde_json::to_vec(&Pack {
        public_key: public(&k),
        signature: hex(k.sign(head.as_bytes()).as_ref()),
        head,
        segments: [(segment.to_string(), text.to_string())].into(),
        pq_alg: None,
        pq_public_key: None,
        pq_signature: None,
    })
    .unwrap()
}

/// A skills segment with one skill that clicks `targets` in order.
fn skill(app: &str, name: &str, targets: &[&str]) -> String {
    let steps: Vec<Value> = targets
        .iter()
        .enumerate()
        .map(|(i, t)| {
            json!({"action": {"kind": "click", "target": t}, "expect_from": format!("s{i}"),
                "expect_to": format!("s{}", i + 1), "param": null})
        })
        .collect();
    json!({"skills": [{"sha256": "0".repeat(64), "skill": {"app": app, "goal_state": "g", "name": name,
        "kind": "nexus-embodb-skill-v1", "params": [], "start_state": "s0", "steps": steps}}]})
    .to_string()
}

fn recipe(name: &str, steps: &[&str]) -> String {
    let steps: Vec<Value> = steps
        .iter()
        .map(|t| json!({"text": t, "needs": [], "checkpoint": false}))
        .collect();
    json!({"recipes": [{"name": name, "title": "Renew a card", "app": "forms", "doc_kinds": ["form"],
        "steps": steps, "contributors": 3}]})
    .to_string()
}

fn profile() -> HardwareProfile {
    HardwareProfile {
        name: "desk".into(),
        displays: vec![DisplayInfo {
            id: "main".into(),
            width: 3840,
            height: 2160,
            dpi_scale: 1.5,
            primary: true,
        }],
        has_keyboard: true,
        has_mouse: true,
        has_touch: false,
        has_mic: false,
        has_camera: true,
        has_speakers: false,
        gpu_name: None,
        gpu_display_safe: false,
    }
}

fn offer() -> Offer {
    Offer {
        os: "windows:11".into(),
        capabilities: vec!["desktop.app".into(), "browser.page".into()],
        apps: vec!["autocad:2026".into()],
        sandboxes: vec!["vm".into()],
        devices: Vec::new(),
        witness: true,
    }
}

fn statement(task: &str, receipt: &str, verdict: &str) -> Statement {
    Statement {
        task: task.into(),
        receipt: receipt.into(),
        criterion: Criterion {
            kind: "page_contains".into(),
            url: "https://example.org/status?a=1&b=2".into(),
            value: "Order <saved> & \"ok\" \u{2028} été".into(),
        },
        verdict: verdict.into(),
    }
}

/// The vector's packs: (publisher seed, pack bytes). k = 5.
fn vector_packs() -> Vec<Vec<u8>> {
    let mut v = Vec::new();
    // notepad/save: five agree, one has a different second step.
    for s in 1..=6 {
        let second = if s == 6 { "menu:SaveAs" } else { "button:Save" };
        v.push(pack(
            s,
            T,
            "notepad",
            "skills",
            &skill("notepad", "save", &["menu:File", second]),
        ));
    }
    // notepad/find: five agree, one goes on for one more step.
    for s in 11..=16 {
        let steps: &[&str] = if s == 16 {
            &["menu:Edit", "menu:Find", "button:Next"]
        } else {
            &["menu:Edit", "menu:Find"]
        };
        v.push(pack(s, T, "notepad", "skills", &skill("notepad", "find", steps)));
    }
    // notepad/zoom: every position has five votes, but only four published one whole list.
    for (s, a, b) in [
        (21, "menu:View", "menu:Zoom"),
        (22, "menu:View", "menu:Zoom"),
        (23, "menu:View", "menu:Zoom"),
        (24, "menu:View", "menu:Zoom"),
        (25, "menu:View", "button:Plus"),
        (26, "button:Lens", "menu:Zoom"),
    ] {
        v.push(pack(s, T, "notepad", "skills", &skill("notepad", "zoom", &[a, b])));
    }
    // notepad/print: four publishers, never listed.
    for s in 31..=34 {
        v.push(pack(
            s,
            T,
            "notepad",
            "skills",
            &skill("notepad", "print", &["menu:File", "button:Print"]),
        ));
    }
    // forms recipe: five publishers, three against two on the last step.
    for s in 41..=45 {
        let last = if s >= 44 {
            "Print the receipt"
        } else {
            "Check the summary before sending"
        };
        v.push(pack(
            s,
            T,
            "forms",
            "recipes",
            &recipe("renew-card", &["Open the renewal form", last]),
        ));
    }
    v
}

fn publish_all(c: &NxdbClient, packs: &[Vec<u8>]) {
    for p in packs {
        c.publish_pack(p).unwrap();
    }
}

fn entries(c: &NxdbClient, kind: Kind, app: Option<&str>) -> Vec<Value> {
    c.pack_consensus(kind, app).unwrap()["consensus"]
        .as_array()
        .unwrap()
        .clone()
}

/// The answer the vector pins: without pack ids (the gateway names packs differently).
fn pinned(mut e: Value) -> Value {
    e.as_object_mut().unwrap().remove("pack");
    e
}

#[test]
fn shared_vector_with_the_p2p_ai_gateway() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(VECTOR);
    let d = tmp("vector");
    let srv = Srv::start(ServeConfig {
        root: d.0.clone(),
        packs: true,
        warn_k: 5,
        ..Default::default()
    });
    let c = srv.client("admin");
    let packs = vector_packs();
    publish_all(&c, &packs);
    let signed = bd::build(&profile(), &offer(), &key(7), T, 3_600_000).unwrap();
    let advert = bd::verify(&signed).unwrap();
    let digest = hex(&Sha256::digest(b"receipt-3"));
    let verdicts: Vec<_> = ["confirmed", "rejected"]
        .iter()
        .map(|v| bw::sign(&key(8), statement("ht_0123456789abcdef", &digest, v)).unwrap())
        .collect();
    let doc = json!({
        "about": "NXDB-58.W2/W3/W5 vectors written by nexus-database crates/nxdb/tests/embodied_network.rs. Test seeds only.",
        "witness": verdicts,
        "advert": {"signed": signed, "hands_request": advert.hands_request()},
        "consensus": {
            "k": 5,
            "packs": packs.iter().map(|p| serde_json::from_slice::<Value>(p).unwrap()).collect::<Vec<_>>(),
            "skills": entries(&c, Kind::Skills, None).into_iter().map(pinned).collect::<Vec<_>>(),
            "recipes": entries(&c, Kind::Recipes, None).into_iter().map(pinned).collect::<Vec<_>>(),
        },
    });
    if std::env::var_os("NXDB_WRITE_NETWORK_VECTORS").is_some() {
        std::fs::write(&path, serde_json::to_string_pretty(&doc).unwrap() + "\n").unwrap();
    }
    let held: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(held, doc, "the vector must be written again and copied to P2P-AI");
    for w in held["witness"].as_array().unwrap() {
        bw::verify(&serde_json::from_value(w.clone()).unwrap()).unwrap();
    }
}

#[test]
fn consensus_lists_what_k_publishers_really_share() {
    let d = tmp("consensus");
    let srv = Srv::start(ServeConfig {
        root: d.0.clone(),
        packs: true,
        warn_k: 5,
        ..Default::default()
    });
    let (admin, reader) = (srv.client("admin"), srv.client("reader"));
    assert!(entries(&reader, Kind::Skills, None).is_empty());
    publish_all(&admin, &vector_packs());
    let e = entries(&reader, Kind::Skills, Some("notepad"));
    let names: Vec<_> = e.iter().map(|x| x["name"].as_str().unwrap()).collect();
    // SECURITY: `print` has four publishers and is never listed (k-anonymity, CWE-359).
    assert_eq!(names, ["find", "save", "zoom"]);
    for x in &e[..2] {
        assert_eq!(
            (&x["publishers"], &x["agreeing"], &x["agreed"]),
            (&json!(6), &json!(5), &json!(true))
        );
        assert_eq!(x["steps"].as_array().unwrap().len(), 2, "{x}");
    }
    // Majorities per position are not an agreement on a list.
    assert_eq!((&e[2]["agreeing"], &e[2]["agreed"]), (&json!(4), &json!(false)));
    assert!(e[2].get("pack").is_none());
    // The agreed entry names a real pack with that list; no publisher key is in the answer.
    let id = e[1]["pack"].as_str().unwrap();
    let publishers: Vec<String> = (1..=45).map(|s| public(&key(s))).collect();
    let p = reader.fetch_pack(id, &publishers, Default::default()).unwrap();
    assert!(p.segments["skills"].contains("button:Save"));
    let text = serde_json::to_string(&e).unwrap();
    assert!(publishers.iter().all(|k| !text.contains(k)));
    let r = entries(&reader, Kind::Recipes, None);
    assert_eq!(
        (r.len(), &r[0]["agreed"], &r[0]["steps"][1]["disputed"]),
        (1, &json!(false), &json!(true))
    );
    // The newest pack of a publisher counts, once: publisher 6 now agrees, publisher 1 changes its mind.
    let newer = |s, t: &[&str]| pack(s, T + 1, "notepad", "skills", &skill("notepad", "save", t));
    admin.publish_pack(&newer(6, &["menu:File", "button:Save"])).unwrap();
    let save = |c| {
        entries(c, Kind::Skills, Some("notepad"))
            .into_iter()
            .find(|x| x["name"] == "save")
    };
    assert_eq!(save(&reader).unwrap()["agreeing"], 6);
    admin.publish_pack(&newer(1, &["menu:File", "menu:SaveAs"])).unwrap();
    assert_eq!(save(&reader).unwrap()["agreeing"], 5);
    // SECURITY: a recipe that carries a value is refused at the door (HTTP 400 with the rule's code) and adds
    // nothing (CWE-359). Before the NXDB-92 fix the commons stored and served such a pack.
    let bad = recipe("renew-card", &["Call 555-123-4567 and ask for Anna", "Send it"]);
    assert_eq!(
        admin.publish_pack(&pack(46, T, "forms", "recipes", &bad)).unwrap_err(),
        "publish status 400: recipe_has_values_or_bad_step"
    );
    assert_eq!(entries(&reader, Kind::Recipes, None)[0]["publishers"], 5);
    assert_eq!(reader.pack_consensus(Kind::Skills, Some("a b")).unwrap_err(), "bad_app");
}

#[test]
fn directory_over_the_network() {
    let d = tmp("directory");
    let off = Srv::start(ServeConfig {
        root: d.0.clone(),
        ..Default::default()
    });
    let q = Query::default();
    assert!(off.client("admin").find_bodies(&q, None).is_err(), "off by default");
    drop(off);
    let rv: Value = serde_json::from_str(include_str!("data/embodied-revocations-vector.json")).unwrap();
    let srv = Srv::start(ServeConfig {
        root: d.0.clone(),
        embodied: true,
        revocations_key: Some(rv["public_key"].as_str().unwrap().into()),
        ..Default::default()
    });
    let c = srv.client("reader");
    let s = bd::build(&profile(), &offer(), &key(1), now(), 600_000).unwrap();
    c.advertise(&s).unwrap();
    let mut o = offer();
    o.os = "linux".into();
    o.apps = vec!["gimp".into()];
    c.advertise(&bd::build(&profile(), &o, &key(2), now(), 600_000).unwrap())
        .unwrap();
    let find = |q: &Query<'_>| c.find_bodies(q, None).unwrap().0;
    assert_eq!(find(&q).len(), 2);
    let cad = Query {
        app: Some("autocad"),
        sandbox: Some("vm"),
        device: Some("camera"),
        ..Default::default()
    };
    let hit = find(&cad);
    assert_eq!((hit.len(), hit[0].0.node_key.as_str()), (1, public(&key(1)).as_str()));
    assert_eq!(hit[0].1["tasks"], 0);
    // SECURITY: another machine's name on this advert does not verify (CWE-347); replays are refused (CWE-294).
    let mut forged = s.clone();
    forged.advert = forged.advert.replace(&public(&key(1)), &public(&key(2)));
    assert!(c.advertise(&forged).unwrap_err().contains("bad_advert"));
    assert!(c.advertise(&s).unwrap_err().contains("stale_advert"));
    assert_eq!(
        c.find_bodies(
            &Query {
                app: Some("a&b"),
                ..q.clone()
            },
            None
        )
        .unwrap_err(),
        "bad_filter"
    );
    // Withdrawing takes the machine out.
    c.advertise(&bd::build(&profile(), &offer(), &key(1), now() + 1, 0).unwrap())
        .unwrap();
    assert!(find(&cad).is_empty());
    assert_eq!(find(&q).len(), 1);
    // The book is there again after a restart.
    drop(srv);
    let srv = Srv::start(ServeConfig {
        root: d.0.clone(),
        embodied: true,
        ..Default::default()
    });
    assert_eq!(srv.client("reader").find_bodies(&q, None).unwrap().0.len(), 1);
}

#[test]
fn reputation_needs_a_witnessed_log_and_one_receipt_per_task() {
    let d = tmp("reputation");
    let lv: Value = serde_json::from_str(include_str!("data/receipt-log-vector.json")).unwrap();
    let srv = Srv::start(ServeConfig {
        root: d.0.clone(),
        embodied: true,
        receipt_log_key: Some(lv["log_key"].as_str().unwrap().into()),
        ..Default::default()
    });
    let (admin, reader) = (srv.client("admin"), srv.client("reader"));
    let node = public(&key(1));
    let leaf = lv["leaves"][3].as_str().unwrap().to_string();
    let inc = &lv["inclusion"][1];
    let task = |i: u32| format!("ht_{i:016x}");
    let outcome = |i: u32, receipt: Option<&str>| Event::Outcome {
        node: node.clone(),
        task: task(i),
        receipt: receipt.map(str::to_string),
        at_ms: now(),
    };
    // SECURITY: only an admin token reports (NIST AC-3).
    assert!(reader.report(&outcome(1, None)).unwrap_err().contains("forbidden"));
    admin.report(&outcome(1, Some(&leaf))).unwrap();
    admin.report(&outcome(2, None)).unwrap();
    assert!(admin
        .report(&outcome(3, Some(&leaf)))
        .unwrap_err()
        .contains("receipt_reused"));
    let logged = |i: u32| Event::Logged {
        node: node.clone(),
        task: task(i),
        index: inc["index"].as_u64().unwrap(),
        size: inc["size"].as_u64().unwrap(),
        proof: serde_json::from_value(inc["proof"].clone()).unwrap(),
    };
    // The head must have been witnessed by this server first (CWE-345).
    assert!(admin.report(&logged(1)).unwrap_err().contains("head_not_witnessed"));
    let head = serde_json::from_value(lv["sth"].clone()).unwrap();
    admin.post_receipt_head(&head, &[]).unwrap();
    let r = admin.report(&logged(1)).unwrap()["reputation"].clone();
    assert_eq!(
        (&r["tasks"], &r["done"], &r["logged"], &r["good"]),
        (&json!(2), &json!(1), &json!(1), &json!(1))
    );
    let score = r["score"].as_f64().unwrap();
    assert!(score > 0.0);
    let say = |seed, v: &str| Event::Witness {
        node: node.clone(),
        verdict: bw::sign(&key(seed), statement(&task(1), &leaf, v)).unwrap(),
    };
    assert!(admin
        .report(&say(1, "confirmed"))
        .unwrap_err()
        .contains("not_independent"));
    assert_eq!(
        admin.report(&say(2, "confirmed")).unwrap()["reputation"]["witnessed"],
        1
    );
    let r = admin.report(&say(3, "rejected")).unwrap()["reputation"].clone();
    assert_eq!(
        (&r["good"], &r["witness_rejected"], &r["score"]),
        (&json!(0), &json!(1), &json!(0.0))
    );
    assert_eq!(reader.reputation(&node).unwrap()["reputation"], r);
    assert_eq!(reader.reputation("../x").unwrap_err(), "bad_node");
}

/// Runs the CLI; returns its JSON or the exit failure text.
fn cli(args: &[&str]) -> Result<Value, String> {
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_nxdb"))
        .args(args)
        .output()
        .unwrap();
    if o.status.success() {
        Ok(serde_json::from_slice(&o.stdout).unwrap())
    } else {
        Err(String::from_utf8_lossy(&o.stderr).into_owned())
    }
}

#[test]
fn cli_advert_and_witness() {
    let d = tmp("cli");
    let p = |n: &str| d.0.join(n).to_str().unwrap().to_string();
    let (body, keys, other, okeys) = (p("body"), p("keys"), p("other"), p("okeys"));
    let mut b = nxdb::body::Body::create(Path::new(&body)).unwrap();
    nxdb::body_schema::upsert_profile(&mut b, &profile()).unwrap();
    let act = nxdb::body_receipts::Action {
        day: "2026-12-22",
        task_id: Some(1),
        effector: "ui",
        action: "save",
        target: "Report",
        outcome: "ok",
        artifact_sha256: None,
    };
    let rec = nxdb::body_receipts::record(&mut b, &key(9), &act).unwrap();
    drop(b);
    nxdb::body::Body::create(Path::new(&other)).unwrap();
    let base = [
        "body",
        "advert",
        &body,
        "--profile",
        "desk",
        "--os",
        "windows:11",
        "--key-dir",
        &keys,
    ];
    let with = |extra: &[&str]| cli(&[&base[..], extra].concat());
    let s = with(&[
        "--cap",
        "desktop.app",
        "--sandbox",
        "vm",
        "--app",
        "notepad",
        "--ttl-s",
        "600",
    ])
    .unwrap();
    let a = bd::verify(&serde_json::from_value(s).unwrap()).unwrap();
    assert_eq!(
        (a.expires_at - a.issued_at, a.apps.as_slice()),
        (600_000, &["notepad".to_string()][..])
    );
    let w = with(&["--cap", "desktop.app", "--sandbox", "vm", "--withdraw"]).unwrap();
    let w = bd::verify(&serde_json::from_value(w).unwrap()).unwrap();
    assert_eq!(w.expires_at, w.issued_at);
    assert!(with(&["--cap", "bank.pay", "--sandbox", "vm"])
        .unwrap_err()
        .contains("bad_advert"));
    // A second machine signs, this one attaches.
    let st = p("st.json");
    let v = statement("ht_0123456789abcdef", &rec.receipt_hash, "confirmed");
    std::fs::write(&st, serde_json::to_string(&v).unwrap()).unwrap();
    let signed = cli(&["body", "witness", "sign", &other, &st, "--key-dir", &okeys]).unwrap();
    let vf = p("verdict.json");
    std::fs::write(&vf, signed.to_string()).unwrap();
    assert_eq!(
        cli(&["body", "witness", "attach", &body, "1", &vf]).unwrap(),
        json!([signed])
    );
    assert_eq!(cli(&["body", "witness", "list", &body, "1"]).unwrap(), json!([signed]));
    std::fs::write(&vf, signed.to_string().replace("confirmed", "rejected")).unwrap();
    let e = cli(&["body", "witness", "attach", &body, "1", &vf]).unwrap_err();
    assert!(e.contains("bad_witness_signature"), "{e}");
}

/// Pages of one, the revoked machine hidden without using up a page, and a revoked machine refused.
#[test]
fn directory_pages_and_revocations() {
    let d = tmp("pages");
    let rv: Value = serde_json::from_str(include_str!("data/embodied-revocations-vector.json")).unwrap();
    let list_key = key(0x6b);
    let rk = public(&list_key);
    assert_eq!(rk, rv["public_key"].as_str().unwrap());
    let e = nxdb::serve_embodied::Embodied::open(&d.0).unwrap();
    let t = now();
    let put = |s: u8, at| {
        let a = bd::build(&profile(), &offer(), &key(s), at, 600_000).unwrap();
        e.advertise(&d.0, Some(&rk), &serde_json::to_vec(&a).unwrap(), at)
    };
    for s in 1..=5 {
        assert_eq!(put(s, t).0, 200);
    }
    // The master revokes machine 3 (same document shape as the shared revocation vector).
    let list = json!({"issued_at": t, "keys": [public(&key(3))], "scopes": [], "v": 1}).to_string();
    let prefix = nxdb::serve_witness::REVOCATIONS_PREFIX;
    let sig = hex(list_key.sign(format!("{prefix}{list}").as_bytes()).as_ref());
    let doc = json!({"list": list, "sig": sig}).to_string();
    nxdb::serve_witness::post_revocations(&d.0, doc.as_bytes(), &rk, t).unwrap();
    let (mut after, mut seen) = (None::<String>, Vec::new());
    loop {
        let (st, v) = e.find(&d.0, Some(&rk), &Query::default(), after.as_deref(), 1, t);
        assert_eq!((st, v["bodies"].as_array().unwrap().len()), (200, 1));
        let a = v["bodies"][0]["advert"].as_str().unwrap();
        seen.push(
            serde_json::from_str::<Value>(a).unwrap()["node_key"]
                .as_str()
                .unwrap()
                .to_string(),
        );
        match v["next"].as_str() {
            Some(n) => after = Some(n.into()),
            None => break,
        }
    }
    let mut want: Vec<_> = [1, 2, 4, 5].map(|s| public(&key(s))).into();
    want.sort();
    assert_eq!(seen, want);
    let (st, v) = put(3, t + 1);
    assert_eq!((st, &v["error"]), (403, &json!("revoked")));
    // SECURITY: a damaged list stops the directory instead of hiding nobody (CWE-636).
    let held = d.0.join("witness");
    let f = [held.join("revocations.json"), d.0.join("revocations.json")]
        .into_iter()
        .find(|p| p.is_file())
        .expect("the held list");
    std::fs::write(f, "{}").unwrap();
    assert_eq!(e.find(&d.0, Some(&rk), &Query::default(), None, 1, t).0, 500);
}

const REP_VECTOR: &str = "tests/data/embodied-reputation-vector.json";

/// ENW-27: reputation steps shared with the P2P-AI gateway (`embodied_trust.go`). Each step is one
/// `POST /v1/reputation` event body, the clock to apply it at (`now_ms`) and the exact answer (status + JSON). The log
/// head and inclusion proofs are the shared receipt-log vector's. `NXDB_WRITE_NETWORK_VECTORS=1` writes it again.
#[test]
fn reputation_vector_with_the_p2p_ai_gateway() {
    use nxdb::serve_embodied::Embodied;
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(REP_VECTOR);
    let d = tmp("rep-vector");
    let lv: Value = serde_json::from_str(include_str!("data/receipt-log-vector.json")).unwrap();
    let log_key = lv["log_key"].as_str().unwrap();
    let head = json!({"head": lv["sth"], "consistency": []});
    nxdb::serve_witness::post_head(&d.0, head.to_string().as_bytes(), log_key).unwrap();
    let book = Embodied::open(&d.0).unwrap();
    let (a, b) = (public(&key(1)), public(&key(4)));
    let leaf = |i: usize| lv["leaves"][i].as_str().unwrap().to_string();
    let inc = |i: usize| lv["inclusion"][i].clone();
    let task = |i: u32| format!("ht_{i:016x}");
    let at = T;
    let now = T + 3_600_000;
    let outcome = |n: &str, t: u32, r: Option<String>| json!({"op": "outcome", "node": n, "task": task(t), "receipt": r, "at_ms": at});
    let logged = |n: &str, t: u32, i: usize| {
        let p = inc(i);
        json!({"op": "logged", "node": n, "task": task(t), "index": p["index"], "size": p["size"], "proof": p["proof"]})
    };
    let verdict = |seed: u8, t: u32, r: String, v: &str| bw::sign(&key(seed), statement(&task(t), &r, v)).unwrap();
    let mut steps: Vec<(&str, Value, i64)> = vec![
        ("done task of A", outcome(&a, 1, Some(leaf(0))), now),
        ("failed task of A", outcome(&a, 2, None), now),
        ("same report again changes nothing", outcome(&a, 2, None), now),
        ("one receipt counts for one task", outcome(&a, 3, Some(leaf(0))), now),
        ("done task of B", outcome(&b, 4, Some(leaf(3))), now),
        ("A's receipt proven in the log", logged(&a, 1, 0), now),
        ("proof of another leaf", logged(&b, 4, 0), now),
        ("B's receipt proven", logged(&b, 4, 1), now),
        ("a failed task has no receipt", logged(&a, 2, 0), now),
        (
            "a machine cannot witness itself",
            json!({"op": "witness", "node": a, "verdict": verdict(1, 1, leaf(0), "confirmed")}),
            now,
        ),
        (
            "independent confirmation",
            json!({"op": "witness", "node": a, "verdict": verdict(2, 1, leaf(0), "confirmed")}),
            now,
        ),
        (
            "verdict about another receipt",
            json!({"op": "witness", "node": a, "verdict": verdict(3, 1, leaf(3), "confirmed")}),
            now,
        ),
        (
            "rejection of B's task",
            json!({"op": "witness", "node": b, "verdict": verdict(3, 4, leaf(3), "rejected")}),
            now,
        ),
        ("third done task of A", outcome(&a, 5, Some(leaf(6))), now),
        ("proven", logged(&a, 5, 2), now),
        (
            "dispute words are a menu",
            json!({"op": "dispute", "node": a, "task": task(5), "reason": "rude"}),
            now,
        ),
        (
            "dispute",
            json!({"op": "dispute", "node": a, "task": task(5), "reason": "wrong_result"}),
            now,
        ),
        (
            "no second dispute",
            json!({"op": "dispute", "node": a, "task": task(5), "reason": "damage"}),
            now,
        ),
        (
            "end time too far ahead",
            json!({"op": "outcome", "node": b, "task": task(6), "at_ms": now + 600_000}),
            now,
        ),
        (
            "dispute window is 7 days",
            json!({"op": "dispute", "node": b, "task": task(4), "reason": "not_done"}),
            at + 7 * 24 * 3_600_000 + 1,
        ),
        ("bad node key", outcome("../x", 7, None), now),
    ];
    let mut out = Vec::new();
    for (what, ev, now_ms) in steps.drain(..) {
        let (status, answer) = book.event(&d.0, Some(log_key), ev.to_string().as_bytes(), now_ms);
        out.push(json!({"what": what, "event": ev, "now_ms": now_ms, "status": status, "answer": answer}));
    }
    let doc = json!({
        "about": "ENW-27 reputation steps written by nexus-database crates/nxdb/tests/embodied_network.rs (body_reputation.rs, serve_embodied.rs). Apply each event in order on an empty book whose witnessed receipt-log head is receipt-log-vector.json's sth, with the clock at now_ms; the answer must be equal. Test seeds only.",
        "log_key": log_key,
        "head": lv["sth"],
        "steps": out,
        "final": {"a": book.reputation(&a).1, "b": book.reputation(&b).1},
    });
    if std::env::var_os("NXDB_WRITE_NETWORK_VECTORS").is_some() {
        std::fs::write(&path, serde_json::to_string_pretty(&doc).unwrap() + "\n").unwrap();
    }
    let held: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(held, doc, "the vector must be written again and copied to P2P-AI");
    // Pinned facts: A has 3 tasks (1 good), B one rejected task; every refusal is a short code.
    assert_eq!(held["final"]["a"]["reputation"]["good"], 1);
    assert_eq!(held["final"]["b"]["reputation"]["witness_rejected"], 1);
}

const GAP_VECTOR: &str = "tests/data/embodied-gaps-vector.json";

/// NXDB-68: gap reports and the board shared with the P2P-AI gateway (`embodied_gaps.go`). Each step is one
/// `POST /v1/embodied/gaps` body, who sent it, the clock and the status; then the board with k = 3 for each filter.
/// `NXDB_WRITE_NETWORK_VECTORS=1` writes it again.
#[test]
fn gap_vector_with_the_p2p_ai_gateway() {
    use nxdb::serve_embodied::Embodied;
    use nxdb::serve_gaps::Report;
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(GAP_VECTOR);
    let d = tmp("gap-vector");
    let e = Embodied::open(&d.0).unwrap();
    const DAY: i64 = 86_400_000;
    let cannot = |app: &str, v: &str, i: &str| json!({"kind": "cannot_do", "app": app, "app_version": v, "intent": i});
    let a11y = |app: &str, c: Value, u: Value, x: Option<Value>| {
        let mut j = json!({"kind": "a11y", "app": app, "app_version": "11.2", "controls": c, "unlabeled": u});
        if let Some(x) = x {
            j["unreachable"] = x;
        }
        j
    };
    let print = cannot("notepad", "11.2", "print");
    let mut steps: Vec<(&str, i64, Value)> = vec![
        ("r1", T, print.clone()),
        ("r1", T + 1, print.clone()),
        ("r2", T + 2, print.clone()),
        ("r3", T + 3, print.clone()),
        ("r4", T + 4, print.clone()),
        // Two reporters only: not listed. Another version is another row.
        ("r1", T + 5, cannot("notepad", "11.2", "rename_file")),
        ("r2", T + 6, cannot("notepad", "11.2", "rename_file")),
        ("r3", T + 7, cannot("notepad", "11.3", "rename_file")),
        // An even and an odd number of reporters, one far off, and only two that measured reachability.
        ("r1", T + 8, a11y("notepad", json!(1000), json!(10), Some(json!(0)))),
        ("r2", T + 9, a11y("notepad", json!(900), json!(12), Some(json!(3)))),
        ("r3", T + 10, a11y("notepad", json!(100_000), json!(100_000), None)),
        ("r4", T + 11, a11y("notepad", json!(1001), json!(333), None)),
        ("r1", T + 12, a11y("browser", json!(7), json!(1), Some(json!(1)))),
        ("r2", T + 13, a11y("browser", json!(7.0), json!(2), Some(json!(2)))),
        ("r3", T + 14, a11y("browser", json!(9), json!(9), Some(json!(9)))),
        // A newer report replaces the older one.
        ("r3", T + 15, a11y("browser", json!(7), json!(3), Some(json!(3)))),
        // Refused by both servers.
        ("r5", T + 16, cannot("notepad", "11.2", "pay")),
        ("r5", T + 16, cannot("no|te", "11.2", "print")),
        ("r5", T + 16, cannot("notepad", "-1", "print")),
        ("r5", T + 16, json!({"kind": "cannot_do", "app": "notepad", "intent": "print"})),
        ("r5", T + 16, json!({"kind": "cannot_do", "app": "notepad", "app_version": "11.2", "intent": "print", "reporter_key": "aa"})),
        ("r5", T + 16, a11y("notepad", json!(0), json!(0), Some(json!(0)))),
        ("r5", T + 16, a11y("notepad", json!(3), json!(4), Some(json!(0)))),
        ("r5", T + 16, a11y("notepad", json!(3), json!(1), Some(json!(4)))),
        ("r5", T + 16, a11y("notepad", json!(3), json!(1), Some(Value::Null))),
        ("r5", T + 16, a11y("notepad", json!(3), json!(0.5), None)),
        ("r5", T + 16, a11y("notepad", json!(100_001), json!(1), None)),
        ("r5", T + 16, a11y("notepad", json!("3"), json!(1), None)),
        ("r5", T + 16, json!({"kind": "praise", "app": "notepad", "app_version": "11.2"})),
        // Reports of 80 days later still see the first ones.
        ("r6", T + 80 * DAY, print.clone()),
    ];
    let mut out = Vec::new();
    for (who, now_ms, request) in steps.drain(..) {
        let status = match Report::parse(request.to_string().as_bytes()) {
            Ok(r) => e.report_gap(who, &r, 3, now_ms).0,
            Err(_) => 400,
        };
        out.push(json!({"reporter": who, "now_ms": now_ms, "request": request, "status": status}));
    }
    let lists: Vec<Value> = [
        ("", "", T + 80 * DAY),
        ("cannot_do", "", T + 80 * DAY),
        ("a11y", "browser", T + 80 * DAY),
        ("", "gimp", T + 80 * DAY),
        // 91 days after the first reports only the last one is left.
        ("", "", T + 91 * DAY),
    ]
    .iter()
    .map(|(kind, app, now_ms)| {
        let some = |s: &'static str| Some(s).filter(|s| !s.is_empty());
        let (status, answer) = e.list_gaps(some(kind), some(app), 3, *now_ms);
        json!({"kind": kind, "app": app, "now_ms": now_ms, "status": status, "answer": answer})
    })
    .collect();
    let doc = json!({
        "about": "NXDB-68 gap reports written by nexus-database crates/nxdb/tests/embodied_network.rs (serve_gaps.rs). Send each request in order as its reporter (one access key each) to an empty board that needs k reporters, with the clock at now_ms; status and lists must be equal.",
        "k": 3,
        "steps": out,
        "lists": lists,
    });
    if std::env::var_os("NXDB_WRITE_NETWORK_VECTORS").is_some() {
        std::fs::write(&path, serde_json::to_string_pretty(&doc).unwrap() + "\n").unwrap();
    }
    let held: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(held, doc, "the vector must be written again and copied to P2P-AI");
    // Pinned facts: the rows of the first list, and that nothing below three reporters shows.
    let rows: Vec<(&str, &str, u64)> = held["lists"][0]["answer"]["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (r["kind"].as_str().unwrap(), r["app"].as_str().unwrap(), r["reporters"].as_u64().unwrap())
        })
        .collect();
    assert_eq!(rows, [("cannot_do", "notepad", 5), ("a11y", "notepad", 4), ("a11y", "browser", 3)]);
    assert!(held["lists"][0]["answer"]["data"][1].get("reach_reporters").is_none(), "two measured, three needed");
    assert!(held["lists"][4]["answer"]["data"].as_array().unwrap().is_empty());
}

/// NXDB-68: who reports is the access token. One token holder is one reporter whatever it writes, the bodies that
/// `nxdb body gap reports` prints are taken as they are, and a token has 200 reports in a day.
#[test]
fn gap_reports_count_tokens_and_not_what_the_sender_says() {
    let d = tmp("gap-tokens");
    let mut b = nxdb::body::Body::create(&d.0.join("agent")).unwrap();
    nxdb::body_gaps::note(&mut b, "notepad", "print", "no_skill").unwrap();
    let report = nxdb::body_gaps::reports(&b, "notepad", "11.2", 1).unwrap().reports.remove(0);
    let srv = Srv::start(ServeConfig {
        root: d.0.join("store"),
        embodied: true,
        warn_k: 3,
        ..Default::default()
    });
    let (admin, reader) = (srv.client("admin"), srv.client("reader"));
    assert_eq!(admin.report_gap(&report).unwrap(), json!({"recorded": true, "reporters_needed": 3}));
    for i in 0..200 {
        let mut r = report.clone();
        if i % 2 == 1 {
            // SECURITY: a key that the sender makes up is refused (CWE-345).
            r["reporter_key"] = json!(format!("{i:064x}"));
            assert!(reader.report_gap(&r).unwrap_err().contains("bad_gap"));
        } else {
            reader.report_gap(&r).unwrap();
        }
    }
    let board = reader.gaps(None).unwrap();
    assert_eq!(board, json!({"object": "list", "data": [], "min_reporters": 3}), "two tokens, not three");
    // 100 of the 200 are used up; refused bodies do not count.
    for _ in 0..100 {
        reader.report_gap(&report).unwrap();
    }
    assert!(reader.report_gap(&report).unwrap_err().contains("budget"));
    assert!(admin.report_gap(&report).is_ok(), "the other token has its own budget");
    assert_eq!(reader.gaps(Some("a b")).unwrap_err(), "bad_app");
}

// =============================================================================
// File: crates/nxdb/tests/embodied_network.rs
// Purpose: End-to-end tests of NXDB-58.W2 (body directory), W3 (consensus skills and recipes), W5 (witnessed done),
//          W13 (reputation) and NXDB-68 (gap board) over real sockets, packs and the CLI, and the vectors shared with the
//          P2P-AI Go gateway: tests/data/embodied-{network-vectors,reputation-vector,gaps-vector}.json (copied there as
//          testdata; `NXDB_WRITE_NETWORK_VECTORS=1 cargo test -p nxdb --test embodied_network vector` writes them again).
// Inputs:  temporary folders, fixed test seeds (never real keys), the receipt-log and revocation vectors.
// Security tests: reader tokens cannot report (AC-3), forged / revoked adverts (CWE-347), unwitnessed log heads (CWE-345),
//          one receipt for two tasks (CWE-294), nothing below k publishers and no publisher keys (CWE-359), nobody reports
//          a gap for another machine (CWE-290), hostile bodies and queries (CWE-20), off by default (CM-7).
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

/// Report bodies for the vector: why, the exact text, whether a board takes it.
fn gap_bodies() -> Vec<(String, String, bool)> {
    let mut v: Vec<(String, String, bool)> = nxdb::body_skills::SKILL_INTENTS
        .iter()
        .map(|i| {
            let b = json!({"kind": "cannot_do", "app": "excel", "app_version": "16.89", "intent": i});
            (format!("intent {i}"), b.to_string(), true)
        })
        .collect();
    let gap = r#""kind":"cannot_do","app":"ed","app_version":"1""#;
    let a11y = r#""kind":"a11y","app":"ed","app_version":"1""#;
    let mut add = |why: &str, text: String, ok: bool| v.push((why.into(), text, ok));
    let long = |app: usize, version: usize| {
        let (a, v) = ("a".repeat(app), "1".repeat(version));
        format!(r#"{{"kind":"cannot_do","app":"{a}","app_version":"{v}","intent":"wait"}}"#)
    };
    let padded = |n: usize| {
        let b = format!(r#"{{{gap},"intent":"print"}}"#);
        format!("{b}{}", " ".repeat(n - b.len()))
    };
    for (why, fields) in [
        ("reachability not measured", r#""controls":10,"unlabeled":3"#),
        (
            "reachability measured",
            r#""controls":10,"unlabeled":3,"unreachable":0"#,
        ),
        (
            "whole numbers in other notations",
            r#""controls":5.0,"unlabeled":1e0,"unreachable":-0"#,
        ),
        (
            "the largest counts",
            r#""controls":100000,"unlabeled":1e5,"unreachable":100000"#,
        ),
    ] {
        add(why, format!("{{{a11y},{fields}}}"), true);
    }
    add("longest names", long(64, 40), true);
    add("exactly 2 KiB", padded(2048), true);
    add(
        "order, spaces and escapes",
        "\n{ \"intent\" : \"print\", \"app_version\":\"1\",\t\"app\":\"\\u0065d\", \"kind\":\"cannot_do\" }".into(),
        true,
    );
    add(
        "the last of two equal keys counts",
        format!(r#"{{"kind":"a11y",{gap},"intent":"print"}}"#),
        true,
    );

    for (why, fields) in [
        ("an intent that is not on the menu", r#","intent":"pay""#),
        ("no intent", ""),
        ("a free text field", r#","intent":"print","note":"my bank""#),
        ("a count on cannot_do", r#","intent":"print","controls":3"#),
        (
            "the last of two intents is not on the menu",
            r#","intent":"print","intent":"pay""#,
        ),
    ] {
        add(why, format!("{{{gap}{fields}}}"), false);
    }
    for (why, fields) in [
        ("no control", r#""controls":0,"unlabeled":0"#),
        ("too many controls", r#""controls":100001,"unlabeled":0"#),
        ("a negative count", r#""controls":-5,"unlabeled":0"#),
        ("a fraction", r#""controls":10.5,"unlabeled":0"#),
        ("text for a count", r#""controls":"10","unlabeled":0"#),
        ("null for a count", r#""controls":10,"unlabeled":null"#),
        ("a number out of range", r#""controls":1e400,"unlabeled":0"#),
        ("more unlabeled than controls", r#""controls":10,"unlabeled":11"#),
        ("no unlabeled", r#""controls":10"#),
        ("unreachable without unlabeled", r#""controls":10,"unreachable":0"#),
        (
            "more unreachable than controls",
            r#""controls":10,"unlabeled":0,"unreachable":11"#,
        ),
        (
            "null is not \"not measured\"",
            r#""controls":10,"unlabeled":0,"unreachable":null"#,
        ),
        (
            "text is not \"not measured\"",
            r#""controls":10,"unlabeled":0,"unreachable":"""#,
        ),
        ("an intent on a11y", r#""controls":10,"unlabeled":0,"intent":"print""#),
    ] {
        add(why, format!("{{{a11y},{fields}}}"), false);
    }
    for (why, app, version, kind) in [
        ("an unknown kind", "ed", "1", "story"),
        ("no kind", "ed", "1", ""),
        ("no app", "", "1", "cannot_do"),
        ("an app with a space", "my app", "1", "cannot_do"),
        ("an app with a line break", "ed\n", "1", "cannot_do"),
        ("an app outside ASCII", "\u{e9}d", "1", "cannot_do"),
        ("no version", "ed", "", "cannot_do"),
        ("a version that starts with a dot", "ed", ".1", "cannot_do"),
        ("a version with a slash", "ed", "1/2", "cannot_do"),
    ] {
        let b = json!({"kind": kind, "app": app, "app_version": version, "intent": "print"});
        add(why, b.to_string(), false);
    }
    add("an app of 65 characters", long(65, 1), false);
    add("a version of 41 characters", long(1, 41), false);
    add("one byte over 2 KiB", padded(2049), false);
    add(
        "text after the object",
        format!(r#"{{{gap},"intent":"print"}} x"#),
        false,
    );
    for (why, text) in [
        ("a list", "[]"),
        ("null", "null"),
        ("no text", ""),
        ("a cut object", "{\"kind\":"),
    ] {
        add(why, text.into(), false);
    }
    v
}

/// Reports for the vector, oldest first: who sends it (a number) and the body. Fourteen reporters renew their own
/// reports, few of them measure reachability in `ed1`, and some rows stay below k.
fn gap_run() -> Vec<(u8, Value)> {
    let mut x = 0x5eed_u64;
    // xorshift64: the same run on every machine.
    let mut next = |n: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x % n
    };
    (0..360)
        .map(|_| {
            let by = next(14) as u8;
            // `ed1` + `1` sorts before `ed` + `11.2` on the gateway: it joins kind, app and version.
            let (app, version) = (
                ["ed", "ed1", "browser:main"][next(3) as usize],
                ["1", "11.2"][next(2) as usize],
            );
            if next(2) == 0 {
                let i = ["print", "print", "capture", "capture", "wait", "read"][next(6) as usize];
                return (
                    by,
                    json!({"kind": "cannot_do", "app": app, "app_version": version, "intent": i}),
                );
            }
            let controls = 1 + next(400);
            let mut b = json!({"kind": "a11y", "app": app, "app_version": version, "controls": controls,
                               "unlabeled": next(controls + 1)});
            if next(10) < if app == "ed1" { 2 } else { 7 } {
                b["unreachable"] = json!(next(controls + 1));
            }
            (by, b)
        })
        .collect()
}

/// NXDB-68: both boards take and refuse the same bodies and list the same rows. `NXDB_WRITE_NETWORK_VECTORS=1` writes
/// the vector again. It also pins one signed report, for programs that report to `nxdb serve`.
#[test]
fn gap_vector_with_the_p2p_ai_gateway() {
    use nxdb::serve_embodied::Embodied;
    use nxdb::serve_gaps::{message, sign, SignedGap};
    const K: usize = 5;
    // Signed by hand: `sign` refuses what a board would refuse.
    let signed = |seed: u8, at: i64, report: &str| {
        let (k, report) = (key(seed), report.to_string());
        let node_key = public(&k);
        let sig = hex(k.sign(&message(&node_key, at, &report)).as_ref());
        serde_json::to_vec(&SignedGap {
            report,
            node_key,
            signed_at: at,
            sig,
        })
        .unwrap()
    };
    let bodies = gap_bodies();
    let d = tmp("gap-bodies");
    let e = Embodied::open(&d.0).unwrap();
    let taken = json!({"recorded": true, "reporters_needed": K});
    for (i, (why, text, ok)) in bodies.iter().enumerate() {
        // One reporter per body, so no report is stale or over a daily limit.
        let got = e.report_gap(&d.0, None, &signed(i as u8 + 1, T, text), K, T);
        let want = if *ok {
            (200, taken.clone())
        } else {
            (400, json!({"error": "bad_gap"}))
        };
        assert_eq!(got, want, "{why}: {text}");
    }
    drop(e);
    let d = tmp("gap-run");
    let e = Embodied::open(&d.0).unwrap();
    let run = gap_run();
    for (i, (by, b)) in run.iter().enumerate() {
        let r = e.report_gap(&d.0, None, &signed(by + 1, T + i as i64, &b.to_string()), K, T);
        assert_eq!(r, (200, taken.clone()), "{b}");
    }
    let some = |s: &'static str| (!s.is_empty()).then_some(s);
    let answers: Vec<Value> = [
        ("", ""),
        ("a11y", ""),
        ("cannot_do", ""),
        ("", "ed"),
        ("a11y", "ed1"),
        ("cannot_do", "browser:main"),
        ("", "unknown"),
    ]
    .into_iter()
    .map(|(kind, app)| {
        let (status, v) = e.gaps(some(kind), some(app), K, T);
        assert_eq!(status, 200);
        json!({"kind": kind, "app": app, "answer": v})
    })
    .collect();
    for (kind, app) in [("story", ""), ("", "a b")] {
        assert_eq!(e.gaps(some(kind), some(app), K, T).0, 400);
    }
    // The run must reach what it is for: rows below k, and rows with and without a reachability median.
    let rows = answers[0]["answer"]["data"].as_array().unwrap();
    let all: std::collections::BTreeSet<_> = run
        .iter()
        .map(|(_, b)| {
            (
                b["kind"].to_string(),
                b["app"].to_string(),
                b["app_version"].to_string(),
                b["intent"].to_string(),
            )
        })
        .collect();
    let reach = |has: bool| {
        rows.iter()
            .filter(|r| r["kind"] == "a11y" && r.get("median_unreachable_share").is_some() == has)
            .count()
    };
    assert!(
        rows.len() < all.len() && reach(true) > 1 && reach(false) > 1,
        "{rows:?}"
    );
    let gap = json!({"kind": "cannot_do", "app": "ed", "app_version": "1", "intent": "print"});
    let one = sign(&key(1), &gap, T).unwrap();
    // `signer` is the field `node_key`: under that name the secret scan takes the public test key for an API key.
    let example = json!({"report": one.report, "signer": one.node_key, "signed_at": one.signed_at, "sig": one.sig});
    let doc = json!({
        "about": "NXDB-68 gap board vector written by nexus-database crates/nxdb/tests/embodied_network.rs. Test seeds only.",
        "min_reporters": K,
        "taken": taken,
        "bodies": bodies.iter().map(|(why, text, ok)| json!({"why": why, "text": text, "ok": ok})).collect::<Vec<_>>(),
        "reports": run.iter().map(|(by, b)| json!([by, b])).collect::<Vec<_>>(),
        "answers": answers,
        "signed": example,
    });
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(GAP_VECTOR);
    if std::env::var_os("NXDB_WRITE_NETWORK_VECTORS").is_some() {
        // One entry per line: small, and a change shows as the lines that changed.
        let list = |k: &str| {
            let v: Vec<String> = doc[k].as_array().unwrap().iter().map(|x| format!("  {x}")).collect();
            format!("[\n{}\n ]", v.join(",\n"))
        };
        let text = format!(
            "{{\n \"about\": {},\n \"min_reporters\": {K},\n \"taken\": {},\n \"signed\": {},\n \"bodies\": {},\n \"reports\": {},\n \"answers\": {}\n}}\n",
            doc["about"], doc["taken"], doc["signed"], list("bodies"), list("reports"), list("answers"),
        );
        std::fs::write(&path, text).unwrap();
    }
    let held: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(held, doc, "the vector must be written again and copied to P2P-AI");
}

/// NXDB-68 over the network: any token reports for its own machine, a row shows from the k-th machine on, and a body's
/// reports go from the command line to the board as they are printed.
#[test]
fn gaps_over_the_network() {
    let d = tmp("gaps-net");
    let rv: Value = serde_json::from_str(include_str!("data/embodied-revocations-vector.json")).unwrap();
    let srv = Srv::start(ServeConfig {
        root: d.0.clone(),
        embodied: true,
        warn_k: 3,
        revocations_key: Some(rv["public_key"].as_str().unwrap().into()),
        ..Default::default()
    });
    let c = srv.client("reader");
    let gap = json!({"kind": "cannot_do", "app": "ed", "app_version": "1", "intent": "print"});
    let taken = json!({"recorded": true, "reporters_needed": 3});
    // SECURITY: one machine, however often it reports, is one reporter (CWE-294).
    assert_eq!(c.report_gap(&key(1), &gap).unwrap(), taken);
    std::thread::sleep(std::time::Duration::from_millis(3));
    assert_eq!(c.report_gap(&key(1), &gap).unwrap(), taken);
    assert_eq!(c.report_gap(&key(2), &gap).unwrap(), taken);
    let empty = json!({"object": "list", "data": [], "min_reporters": 3});
    assert_eq!(c.gaps(None, None).unwrap(), empty);

    // The third machine reports what its body counted, from the command line.
    let (body, keys) = (d.0.join("body"), d.0.join("keys"));
    let (body, keys) = (body.to_str().unwrap(), keys.to_str().unwrap());
    cli(&["body", "init", body]).unwrap();
    cli(&[
        "body", "gap", "note", body, "--app", "ed", "--intent", "print", "--reason", "no_route",
    ])
    .unwrap();
    let args = ["body", "gap", "reports", body, "--app", "ed", "--app-version", "1"];
    let plain = cli(&args).unwrap();
    assert_eq!((&plain["reports"], plain.get("signed")), (&json!([gap]), None));
    let signed = cli(&[&args[..], &["--key-dir", keys]].concat()).unwrap()["signed"].clone();
    assert_eq!(signed.as_array().unwrap().len(), 1);
    let post = |tok: &str, body: &str| {
        use std::io::{Read, Write};
        let mut s = std::net::TcpStream::connect(srv.addr).unwrap();
        let n = body.len();
        write!(s, "POST /v1/embodied/gaps HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {tok}\r\nContent-Length: {n}\r\nConnection: close\r\n\r\n{body}").unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        out.split(' ').nth(1).unwrap().parse::<u16>().unwrap()
    };
    let text = signed[0].to_string();
    // SECURITY: no token, another machine's name, a changed report and the unsigned shape are refused.
    assert_eq!(post("wrong", &text), 401);
    let key_of = signed[0]["node_key"].as_str().unwrap();
    assert_eq!(post("reader", &text.replace(key_of, &public(&key(4)))), 400);
    assert_eq!(post("reader", &text.replace("print", "click")), 400);
    let unsigned =
        json!({"reporter": public(&key(5)), "kind": "cannot_do", "app": "ed", "app_version": "1", "intent": "print"});
    assert_eq!(post("reader", &unsigned.to_string()), 400);
    assert_eq!(c.gaps(None, None).unwrap(), empty);
    assert_eq!(post("reader", &text), 200);
    let mut row = gap.clone();
    row["reporters"] = json!(3);
    let got = c.gaps(Some("cannot_do"), Some("ed")).unwrap();
    assert_eq!(got["data"], json!([row]));
    // SECURITY: no reporter is named (CWE-359).
    assert!(![public(&key(1)), key_of.to_string()]
        .iter()
        .any(|k| got.to_string().contains(k.as_str())));
    assert_eq!(post("reader", &text), 409, "the same report again");
    assert_eq!(c.gaps(Some("a11y"), None).unwrap(), empty);
    assert_eq!(c.gaps(Some("story"), None).unwrap_err(), "bad_filter");

    // SECURITY: a revoked machine reports nothing more.
    let list = json!({"issued_at": now(), "keys": [public(&key(6))], "scopes": [], "v": 1}).to_string();
    let prefix = nxdb::serve_witness::REVOCATIONS_PREFIX;
    let sig = hex(key(0x6b).sign(format!("{prefix}{list}").as_bytes()).as_ref());
    let doc = json!({"list": list, "sig": sig}).to_string();
    nxdb::serve_witness::post_revocations(&d.0, doc.as_bytes(), rv["public_key"].as_str().unwrap(), now()).unwrap();
    assert_eq!(c.report_gap(&key(6), &gap).unwrap_err(), "gap report: revoked");
}

/// A skills segment with one skill that carries an intent tag, as a pack that answers a gap must (NXDB-104).
fn tagged_skill(app: &str, name: &str, intent: &str) -> String {
    json!({"skills": [{"sha256": "0".repeat(64), "skill": {"app": app, "goal_state": "g", "name": name,
        "kind": "nexus-embodb-skill-v1", "params": [], "start_state": "s0", "intent": intent,
        "steps": [{"action": {"kind": "click", "target": "File"}, "expect_from": "s0", "expect_to": "s1",
                   "param": null}]}}]})
    .to_string()
}

/// Points 53 and 54: a refused replay report has the status of its reason, as the page promises, and never the 500 of a
/// broken server; and the answer to a report counts with the server's own `--warn-k`, like the board.
#[test]
fn a_replay_report_is_answered_with_the_rules_of_the_board() {
    let d = tmp("enw29-answers");
    let srv = Srv::start(ServeConfig {
        root: d.0.clone(),
        packs: true,
        embodied: true,
        warn_k: 5,
        ..Default::default()
    });
    let c = srv.client("admin");
    let bytes = pack(9, T, "ed", "skills", &tagged_skill("ed", "print-file", "print"));
    let id = c.publish_pack(&bytes).unwrap()["pack"]["sha256"]
        .as_str()
        .unwrap()
        .to_string();
    let post = |pack: &str, body: &str| -> (u16, String) {
        use std::io::{Read, Write};
        let mut s = std::net::TcpStream::connect(srv.addr).unwrap();
        let head = format!(
            "POST /v1/packs/{pack}/replays HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer reader\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        s.write_all(head.as_bytes()).unwrap();
        s.write_all(body.as_bytes()).unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        let (head, body) = out.split_once("\r\n\r\n").unwrap();
        let v: Value = serde_json::from_str(body).unwrap();
        let status = head.split(' ').nth(1).unwrap().parse().unwrap();
        (status, v["error"].as_str().unwrap_or("").to_string())
    };
    let report = |seed: u8, pack: &str, intent: &str, at: i64| {
        let r = nxdb::serve_intents::sign(&key(seed), pack, "ed", "1", intent, 3, 0, at);
        serde_json::to_string(&r).unwrap()
    };
    let (good, at) = ("print", now());
    let refused = |status: u16, code: &str| (status, code.to_string());
    assert_eq!(post(&id, "{}"), refused(400, "bad_report"));
    assert_eq!(post(&id, "not json"), refused(400, "bad_report"));
    let forged = report(11, &id, good, at).replace(&public(&key(11)), &public(&key(12)));
    assert_eq!(post(&id, &forged), refused(400, "bad_report"));
    assert_eq!(post(&id, &report(11, &id, "scroll", at)), refused(409, "no_such_pair"));
    assert_eq!(post(&id, &report(9, &id, good, at)), refused(403, "own_pack"));
    let other = "0".repeat(64);
    assert_eq!(post(&other, &report(11, &other, good, at)), refused(404, "not_found"));
    assert_eq!(post(&id, &report(11, &id, good, at)).0, 200);
    assert_eq!(post(&id, &report(11, &id, good, at)), refused(409, "stale_report"));

    // Five machines close a gap here. Whoever reports third is not told that three were enough.
    for seed in 12..16u8 {
        let a = c.replay_intent(&key(seed), &id, "ed", "1", good, 2, 0).unwrap();
        let closed = seed == 15;
        assert_eq!(a["ok_reporters"], json!(seed - 10), "{a}");
        assert_eq!(a["closed_since"].is_i64(), closed, "{a}");
    }
}

/// NXDB-104: the gap board says which asked skill a published pack has answered, and only k agreeing machines can
/// say so. The rules are the gateway's (embodied_gap_board.go), with reports signed by the node's own key.
#[test]
fn the_gap_board_names_the_pack_that_closed_a_gap() {
    let d = tmp("enw29-board");
    let srv = Srv::start(ServeConfig {
        root: d.0.clone(),
        packs: true,
        embodied: true,
        warn_k: 3,
        ..Default::default()
    });
    let c = srv.client("admin");
    // A pack of publisher key(9) with one signed skill: app "ed", intent "print".
    let bytes = pack(9, T, "ed", "skills", &tagged_skill("ed", "print-file", "print"));
    let published = c.publish_pack(&bytes).unwrap();
    let id = published["pack"]["sha256"].as_str().unwrap().to_string();
    // The pack list shows the pair, read from the verified segment at publish.
    let listed = c.list_packs(None, 10).unwrap();
    assert_eq!(published["pack"]["pairs"], json!(["ed|print"]), "{published}");
    assert_eq!(listed["packs"][0]["pairs"], json!(["ed|print"]), "{listed}");

    // Three machines ask for the same thing: "my agent cannot print in ed 1".
    let gap = json!({"kind": "cannot_do", "app": "ed", "app_version": "1", "intent": "print"});
    for seed in 11..14u8 {
        c.report_gap(&key(seed), &gap).unwrap();
    }
    let board = c.gap_board(None, None, None).unwrap();
    assert_eq!(board["data"][0]["status"], "open", "{board}");
    assert_eq!(board["data"][0]["reporters"], 3, "{board}");
    assert_eq!(board["data"][0]["answers"], json!([]), "{board}");

    // SECURITY: the publisher cannot close its own gap, and no report can name a pair the pack has no signed skill
    // for (self-promotion, CWE-345).
    let own = c.replay_intent(&key(9), &id, "ed", "1", "print", 3, 0).unwrap_err();
    assert!(own.contains("own_pack"), "{own}");
    let other = c.replay_intent(&key(11), &id, "ed", "1", "scroll", 3, 0).unwrap_err();
    assert!(other.contains("no_such_pair"), "{other}");

    // Two machines replayed it: below k, so the gap stays open and the board already shows who tried.
    for seed in 11..13u8 {
        c.replay_intent(&key(seed), &id, "ed", "1", "print", 4, 0).unwrap();
    }
    let board = c.gap_board(Some("ed"), Some("print"), None).unwrap();
    assert_eq!(board["data"][0]["status"], "open", "{board}");
    assert_eq!(board["data"][0]["answers"][0]["ok_reporters"], 2, "{board}");
    assert_eq!(board["data"][0]["answers"][0]["pack"], json!(id), "{board}");
    assert!(board["data"][0]["answers"][0]["closed_since"].is_null(), "{board}");

    // The third agreeing machine closes it, and the board names the pack and when it was closed.
    let a = c.replay_intent(&key(13), &id, "ed", "1", "print", 2, 1).unwrap();
    assert_eq!(
        (a["ok_reporters"].as_u64(), a["fail_reporters"].as_u64()),
        (Some(3), Some(0))
    );
    assert!(a["closed_since"].as_i64().is_some(), "{a}");
    let board = c.gap_board(None, None, Some("closed")).unwrap();
    assert_eq!(board["data"][0]["status"], "closed", "{board}");
    assert_eq!(
        board["data"][0]["answers"][0]["publisher"],
        json!(public(&key(9))),
        "{board}"
    );
    assert_eq!(c.gap_board(None, None, Some("open")).unwrap()["data"], json!([]));
    // A key is one voice however often it reports: the same machine again does not add a reporter.
    c.replay_intent(&key(13), &id, "ed", "1", "print", 9, 0).unwrap();
    let board = c.gap_board(None, None, None).unwrap();
    assert_eq!(board["data"][0]["answers"][0]["ok_reporters"], 3, "{board}");

    // An app update broke the skill: three machines report it failing, so the gap opens again (the keys that say it
    // works no longer outnumber them).
    for seed in 21..24u8 {
        c.replay_intent(&key(seed), &id, "ed", "1", "print", 0, 5).unwrap();
    }
    let board = c.gap_board(None, None, None).unwrap();
    assert_eq!(board["data"][0]["status"], "open", "{board}");
    assert_eq!(board["data"][0]["answers"][0]["fail_reporters"], 3, "{board}");
    assert!(board["data"][0]["answers"][0]["closed_since"].is_null(), "{board}");

    // A report about another app version says nothing about this one.
    c.replay_intent(&key(31), &id, "ed", "2", "print", 5, 0).unwrap();
    let board = c.gap_board(None, None, None).unwrap();
    assert_eq!(board["data"][0]["answers"][0]["ok_reporters"], 3, "{board}");

    // Filters are checked; a word that is not on the menu is refused before anything is read.
    assert!(c.gap_board(None, Some("pay"), None).unwrap_err().contains("bad_filter"));
    assert!(c
        .gap_board(None, None, Some("maybe"))
        .unwrap_err()
        .contains("bad_filter"));
    // The pack's own page lists the pairs that have reports, with counts only.
    let rows = c.gaps(Some("cannot_do"), Some("ed")).unwrap();
    assert_eq!(rows["data"][0]["intent"], "print", "{rows}");
}

/// NXDB-105: a replica mirrors the primary's signed votes and checks every one of them itself.
///
/// The plan's note on rows 58.40..47 said votes were "not replicated (stored unsigned)": the server kept only
/// "more successes than failures" and the time, so a replica had nothing to verify. This test pins the new
/// behaviour: the export hands out the vote as the voter signed it, a replica stores it through the same path a
/// node's vote takes, the mirrored score matches the primary's, and a vote the replica cannot verify is refused.
#[test]
fn a_replica_mirrors_the_signed_votes_and_checks_them_itself() {
    let d = tmp("votes-export");
    let srv = Srv::start(ServeConfig {
        root: d.0.clone(),
        packs: true,
        warn_k: 5,
        ..Default::default()
    });
    let c = srv.client("admin");
    let bytes = pack(1, T, "ed", "skills", &skill("ed", "print", &["File", "Print"]));
    let id = c.publish_pack(&bytes).unwrap()["pack"]["sha256"]
        .as_str()
        .unwrap()
        .to_string();
    // Three nodes report on two app versions; the counts are what each voter signed. The POST answers with the
    // pack's tally, so the last one is the primary's score with every vote in.
    let mut before = serde_json::Value::Null;
    for (seed, version, ok, fail) in [(11u8, "1.0", 9u32, 1u32), (12, "1.0", 7, 2), (13, "2.0", 1, 8)] {
        before = c.vote(&key(seed), &id, version, ok, fail).unwrap();
    }

    // The export hands over each vote whole: counts, time, voter and signature.
    let (votes, next) = c.export_votes(None, 500).unwrap();
    assert_eq!(votes.len(), 3, "{votes:?}");
    assert!(next.is_none(), "one page holds three votes");
    let one = votes.iter().find(|v| v.app_version == "2.0").unwrap();
    assert_eq!((one.ok, one.fail), (1, 8), "the counts are the voter's own");
    assert_eq!(one.voter, public(&key(13)));
    assert_eq!(one.signature.len(), 128);
    // The signature verifies away from the server, which is the whole point.
    let unhex = |h: &str| -> Vec<u8> {
        (0..h.len() / 2)
            .map(|i| u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).unwrap())
            .collect()
    };
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &unhex(&one.voter))
        .verify(
            &nxdb::serve_votes::message(&one.pack, &one.app_version, one.ok, one.fail, one.signed_at),
            &unhex(&one.signature),
        )
        .expect("the exported signature verifies with the voter's key alone");

    // A second store pulls packs and votes from the first; it re-verifies everything.
    let r = tmp("votes-replica");
    let rep = nxdb::serve_packs::pull(&c, &r.0, nxdb::body_pack::Policy::from_env()).unwrap();
    assert_eq!((rep.added, rep.refused), (1, 0), "{rep:?}");
    assert_eq!((rep.votes_kept, rep.votes_skipped), (3, 0), "{rep:?}");
    // The mirrored tally is the primary's tally, computed again from the votes themselves.
    let after = nxdb::serve_votes::tally(&r.0, &id).unwrap();
    let mirrored = serde_json::to_value(&after).unwrap();
    assert_eq!(mirrored["score_micro"], before["score_micro"], "{mirrored} vs {before}");
    assert_eq!(mirrored["ok_votes"], before["ok_votes"]);
    assert_eq!(mirrored["fail_votes"], before["fail_votes"]);

    // Pulling again changes nothing: every vote is already here and the older copy is refused (CWE-294).
    let again = nxdb::serve_packs::pull(&c, &r.0, nxdb::body_pack::Policy::from_env()).unwrap();
    assert_eq!((again.votes_kept, again.votes_skipped), (0, 3), "{again:?}");

    // A tampered vote is refused by the replica's own check, not by trust in the primary.
    let mut bad = votes[0].clone();
    bad.ok = bad.ok.saturating_add(1);
    let body = serde_json::to_vec(&bad).unwrap();
    assert_eq!(
        nxdb::serve_votes::record(&r.0, &bad.pack, &body, nxdb::body_receipts::now_ms() as i64),
        Err("bad_vote"),
        "a changed count breaks the signature"
    );
}

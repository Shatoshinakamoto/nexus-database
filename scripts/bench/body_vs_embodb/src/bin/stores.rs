//! NXDB-58.17-31 (+ wave 2: 58.6 / 7 / 8 / 28 / 29 / 33) bench (plan section 2.16): the wave 3 store modules on the NXDB body against nexus-embodb
//! (SQLite), same seeded workload, same answers asserted, timings printed as JSON. Not shipped; scratch folders only.
//!
//! Usage: `stores --dir <new folder> --seed <n> [--n <ops>] [--only receipts,effector,saga,...] [--history-keep BYTES]`. `--dir` must not exist (both stores are created
//! under it). Security: no network, no secrets (the Ed25519 key is derived from the seed, test only), all paths
//! under `--dir`.
use std::path::Path;
use std::time::Instant;

use nexus_embodb as emb;
use nxdb::body::Body;
use nxdb::{body_effector as nef, body_prospective as npm, body_receipts as nrc, body_saga as nsg};
use nxdb::body_saga_fs as nfs;
use nxdb::body_doctwin as ndt;
use nxdb::{body_curiosity as ncu, body_demo as ndm, body_world as nwd};
use nxdb::{body_schema as nbs, body_turn_taking as ntt, body_vocal as nvg};
use nxdb::body_episodes as nep;
use nxdb::body_voice as nvx;
use ring::signature::KeyPair;
use nxdb::{body_affordance as naf, body_preferences as npf, body_rehearsal as nrh, body_vault as nvt};
use ring::signature::Ed25519KeyPair;
use serde_json::{json, Value};

/// Small deterministic generator (splitmix64), so both stores see the same inputs.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// p50 / p99 / mean of microsecond samples.
fn pct(mut v: Vec<f64>) -> Value {
    if v.is_empty() {
        return json!(null);
    }
    v.sort_by(f64::total_cmp);
    let at = |q: f64| v[((v.len() as f64 - 1.0) * q).round() as usize];
    json!({"n": v.len(), "p50_us": at(0.5), "p99_us": at(0.99), "mean_us": v.iter().sum::<f64>() / v.len() as f64})
}

fn us(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1e6
}

/// Bytes of the file `d`, or of every file under the folder `d` (recursive); SQLite side files counted too.
/// Folder bytes of a body after `Body::trim` (history dropped, state kept): the size a person who keeps only the
/// current state would pay. Runs after the measured part, so it changes no timing.
/// NXDB-58.33b: `--history-keep BYTES` (0 = all) for the bodies of the wave 2 sections.
static HISTORY_KEEP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// A new body with the run's history setting.
fn mk_body(d: &Path) -> Body {
    let mut b = Body::create(d).unwrap();
    b.set_history_keep(HISTORY_KEEP.load(std::sync::atomic::Ordering::Relaxed));
    b
}

fn trimmed_bytes(d: &Path) -> u64 {
    let mut b = Body::open_rw(d).unwrap();
    b.trim().unwrap();
    drop(b);
    tree_bytes(d)
}

fn tree_bytes(d: &Path) -> u64 {
    if d.is_file() {
        let side = |ext: &str| std::fs::metadata(format!("{}{ext}", d.display())).map_or(0, |m| m.len());
        return d.metadata().map_or(0, |m| m.len()) + side("-wal") + side("-shm");
    }
    let mut n = 0;
    if let Ok(rd) = std::fs::read_dir(d) {
        for e in rd.flatten() {
            let Ok(m) = e.metadata() else { continue };
            if m.is_dir() {
                n += tree_bytes(&e.path());
            } else {
                n += m.len();
            }
        }
    }
    n
}

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1).cloned())
}

fn same<A: serde::Serialize, B: serde::Serialize>(what: &str, a: &A, b: &B) {
    let (x, y) = (serde_json::to_value(a).unwrap(), serde_json::to_value(b).unwrap());
    if x != y {
        let cut = |v: &Value| v.to_string().chars().take(600).collect::<String>();
        panic!("{what}: NXDB and embodb answers differ\nnxdb   {}\nembodb {}", cut(&x), cut(&y));
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let dir = std::path::PathBuf::from(arg(&args, "--dir").expect("--dir <new folder>"));
    assert!(!dir.exists(), "--dir must not exist");
    let seed: u64 = arg(&args, "--seed").map_or(59, |s| s.parse().expect("--seed number"));
    // `--only a,b`: run only those sections (default: all).
    let only = arg(&args, "--only");
    let want = |k: &str| only.as_deref().is_none_or(|o| o.split(',').any(|x| x == k));
    let n: usize = arg(&args, "--n").map_or(2000, |s| s.parse().expect("--n number"));
    let keep: u64 = arg(&args, "--history-keep").map_or(0, |s| s.parse().expect("--history-keep bytes"));
    HISTORY_KEEP.store(keep, std::sync::atomic::Ordering::Relaxed);
    std::fs::create_dir_all(&dir).unwrap();
    let mut seed_bytes = [0u8; 32];
    seed_bytes[..8].copy_from_slice(&seed.to_le_bytes());
    let key = Ed25519KeyPair::from_seed_unchecked(&seed_bytes).unwrap();
    let mut out = serde_json::Map::new();
    out.insert("seed".into(), json!(seed));
    out.insert("n".into(), json!(n));
    out.insert("history_keep".into(), json!(keep));

    // ------------------------------------------------------------------ receipts (EMB-23 / NXDB-58.23)
    if want("receipts") {
        let mut b = Body::create(&dir.join("rc-body")).unwrap();
        let e = emb::receipts::ReceiptLog::open(dir.join("rc.sqlite")).unwrap();
        let mut r = Rng(seed);
        let (mut tn, mut te) = (Vec::new(), Vec::new());
        let effs = ["cli", "api", "mcp", "a11y", "pixels"];
        for i in 0..n {
            let day = format!("2026-12-{:02}", 1 + r.below(5));
            let task = (r.below(3) > 0).then(|| r.below(50) as i64);
            let eff = effs[r.below(5) as usize];
            let target = format!("file-{}.txt", r.below(1000));
            let t = Instant::now();
            let er = e.record(&key, &day, task, eff, "convert", &target, "ok", None).unwrap();
            te.push(us(t));
            let a = nrc::Action { day: &day, task_id: task, effector: eff, action: "convert", target: &target,
                outcome: "ok", artifact_sha256: None };
            let t = Instant::now();
            let nr = nrc::record_at(&mut b, &key, &a, er.at_ms).unwrap();
            tn.push(us(t));
            // Same key, inputs and time: byte-equal receipt, hash and signature.
            same(&format!("receipt {i}"), &nr, &er);
        }
        let t = Instant::now();
        let vn = nrc::verify_all(&b).unwrap();
        let vn_us = us(t);
        let t = Instant::now();
        let ve = e.verify_all().unwrap();
        let ve_us = us(t);
        assert_eq!(vn, ve);
        let (mut dn, mut de) = (Vec::new(), Vec::new());
        for d in 1..=5 {
            let day = format!("2026-12-{d:02}");
            let t = Instant::now();
            let x = e.build_daily_digest(&key, &day).unwrap();
            de.push(us(t));
            let t = Instant::now();
            let y = nrc::build_daily_digest_at(&mut b, &key, &day, x.created_ms).unwrap();
            dn.push(us(t));
            same("digest", &y, &x);
            same("day list", &nrc::list_day(&b, &day).unwrap(), &e.list_day(&day).unwrap());
        }
        drop(b);
        out.insert("receipts".into(), json!({
            "record_nxdb": pct(tn), "record_embodb": pct(te),
            "verify_all_nxdb_us": vn_us, "verify_all_embodb_us": ve_us,
            "digest_nxdb": pct(dn), "digest_embodb": pct(de),
            "bytes_nxdb": tree_bytes(&dir.join("rc-body")), "bytes_embodb": tree_bytes(&dir.join("rc.sqlite")),
            "equal_receipts": n}));
    }

    // ------------------------------------------------------------------ effector ladder (EMB-24 / NXDB-58.24)
    if want("effector") {
        let mut b = Body::create(&dir.join("ef-body")).unwrap();
        let e = emb::effector::EffectorLadder::open(dir.join("ef.sqlite")).unwrap();
        let mut r = Rng(seed ^ 1);
        let (mut tn, mut te, mut qn, mut qe) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        for i in 0..n {
            let fam = format!("fam-{}", r.below(40));
            let ti = r.below(5) as usize;
            let ok = r.below(10) < 7 - ti as u64;
            let (tok, ms) = (r.below(5000) as u32, r.below(3000) as u32);
            let t = Instant::now();
            e.record(&fam, emb::effector::EffectorTier::ALL[ti], ok, tok, ms).unwrap();
            te.push(us(t));
            let t = Instant::now();
            nef::record(&mut b, &fam, nef::EffectorTier::ALL[ti], ok, tok, ms).unwrap();
            tn.push(us(t));
            if i % 10 == 0 {
                let th = r.below(100) as f64 / 100.0;
                let t = Instant::now();
                let x = e.recommend(&fam, th).unwrap();
                qe.push(us(t));
                let t = Instant::now();
                let y = nef::recommend(&b, &fam, th).unwrap();
                qn.push(us(t));
                same("ladder plan", &y, &x);
            }
        }
        drop(b);
        out.insert("effector".into(), json!({
            "record_nxdb": pct(tn), "record_embodb": pct(te), "recommend_nxdb": pct(qn), "recommend_embodb": pct(qe),
            "bytes_nxdb": tree_bytes(&dir.join("ef-body")), "bytes_embodb": tree_bytes(&dir.join("ef.sqlite"))}));
    }

    // ------------------------------------------------------------------ saga (EMB-18 / NXDB-58.18)
    if want("saga") {
        let mut b = Body::create(&dir.join("sg-body")).unwrap();
        let e = emb::saga::SagaJournal::open(dir.join("sg.sqlite")).unwrap();
        let s = nsg::SagaJournal::new();
        let mut r = Rng(seed ^ 2);
        let (mut tn, mut te, mut qn, mut qe) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        let mut plans = 0;
        for i in 0..n {
            let sess = format!("s{}", r.below(20));
            let k = r.below(10);
            let target = format!("doc-{}.md", r.below(500));
            let payload = format!("{{\"to\":\"old-{}.md\",\"pad\":\"{}\"}}", r.below(500), "x".repeat(r.below(900) as usize));
            let (er, nr) = match k {
                0 => (emb::saga::Reversibility::Irreversible, nsg::Reversibility::Irreversible),
                1..=3 => (emb::saga::Reversibility::Undoable, nsg::Reversibility::Undoable),
                _ => (emb::saga::Reversibility::Compensable, nsg::Reversibility::Compensable),
            };
            let ec = emb::saga::CompensatingAction { kind: "move".into(), target: target.clone(), payload_json: payload.clone() };
            let nc = nsg::CompensatingAction { kind: "move".into(), target: target.clone(), payload_json: payload };
            let comp = k >= 4;
            let t = Instant::now();
            let x = e.record(&sess, "rename", &target, er, comp.then_some(&ec), true).unwrap();
            te.push(us(t));
            let t = Instant::now();
            let y = s.record(&mut b, &sess, "rename", &target, nr, comp.then_some(&nc), true).unwrap();
            tn.push(us(t));
            assert_eq!(x, y, "step {i} seq");
            if i % 25 == 24 {
                let lim = 1 + r.below(8) as usize;
                let t = Instant::now();
                let x = e.rollback_last(&sess, lim).unwrap();
                qe.push(us(t));
                let t = Instant::now();
                let y = s.rollback_last(&mut b, &sess, lim).unwrap();
                qn.push(us(t));
                same("rollback plan", &y, &x);
                plans += 1;
            }
        }
        // Times differ by construction (each store stamps its own clock), so lists compare without the times.
        let strip = |v: Value| -> Value {
            let mut v = v;
            if let Some(a) = v.as_array_mut() {
                for x in a {
                    if let Some(o) = x.as_object_mut() {
                        o.remove("created_ms");
                        o.remove("reverted_ms");
                    }
                }
            }
            v
        };
        let xl = strip(serde_json::to_value(e.list(None, 500).unwrap()).unwrap());
        let yl = strip(serde_json::to_value(s.list(&b, None, 500).unwrap()).unwrap());
        let (xa, ya) = (xl.as_array().unwrap(), yl.as_array().unwrap());
        assert_eq!(xa.len(), ya.len(), "saga list length");
        if let Some(i) = (0..xa.len()).find(|&i| xa[i] != ya[i]) {
            panic!("saga list differs at {i}: seq {} vs {}", xa[i]["seq"], ya[i]["seq"]);
        }
        drop(b);
        out.insert("saga".into(), json!({
            "record_nxdb": pct(tn), "record_embodb": pct(te), "rollback_nxdb": pct(qn), "rollback_embodb": pct(qe),
            "equal_plans": plans,
            "bytes_nxdb": tree_bytes(&dir.join("sg-body")), "bytes_embodb": tree_bytes(&dir.join("sg.sqlite"))}));
    }

    // ------------------------------------------------------------------ prospective (EMB-19 / NXDB-58.19)
    if want("prospective") {
        let mut b = Body::create(&dir.join("pm-body")).unwrap();
        let e = emb::prospective::ProspectiveMemory::open(dir.join("pm.sqlite")).unwrap();
        let led = emb::ledger::Ledger::open(dir.join("pm-ledger.sqlite")).unwrap();
        let pk = emb::pack::public_key_hex(&key);
        let trusted = vec![pk];
        let mut r = Rng(seed ^ 3);
        let kinds = ["file", "sound", "task_done", "atlas_state"];
        for i in 0..200 {
            let ek = kinds[r.below(4) as usize];
            let pat = match r.below(3) { 0 => "*".to_string(), 1 => format!("k{}*", r.below(5)), _ => format!("k{}", r.below(30)) };
            let es = emb::prospective::TriggerSpec { name: format!("t{i}"), event_kind: ek.into(), match_pattern: pat.clone(),
                task_title: format!("handle {i}"), task_check: None, task_max_tries: 3, min_interval_ms: 1000 + r.below(5000) as i64,
                max_fires: (r.below(2) == 0).then(|| 1 + r.below(5) as i64), expires_ms: None };
            let ns = npm::TriggerSpec { name: es.name.clone(), event_kind: es.event_kind.clone(), match_pattern: pat,
                task_title: es.task_title.clone(), task_check: None, task_max_tries: 3, min_interval_ms: es.min_interval_ms,
                max_fires: es.max_fires, expires_ms: None };
            let x = emb::prospective::sign_trigger(&key, &es).unwrap();
            let y = npm::sign_trigger(&key, &ns).unwrap();
            same("signed trigger", &y, &x);
            e.register(&x, &trusted, None).unwrap();
            npm::register(&mut b, &y, &trusted, None).unwrap();
        }
        let (mut tn, mut te) = (Vec::new(), Vec::new());
        let mut now = 1_800_000_000_000i64;
        let mut fired = 0usize;
        for _ in 0..n {
            now += r.below(3000) as i64;
            let ek = kinds[r.below(4) as usize];
            let key_s = format!("k{}{}", r.below(30), r.below(10));
            let t = Instant::now();
            let x = e.evaluate_event(ek, &key_s, now, &trusted, None, &led).unwrap();
            te.push(us(t));
            let t = Instant::now();
            let y = npm::evaluate_event(&mut b, ek, &key_s, now, &trusted, None).unwrap();
            tn.push(us(t));
            // Task ids come from each store's own ledger; both start at 1 and add in the same order.
            same("event outcome", &y, &x);
            fired += x.fired.len();
        }
        drop(b);
        out.insert("prospective".into(), json!({
            "evaluate_nxdb": pct(tn), "evaluate_embodb": pct(te), "fired": fired,
            "bytes_nxdb": tree_bytes(&dir.join("pm-body")),
            "bytes_embodb": tree_bytes(&dir.join("pm.sqlite")) + tree_bytes(&dir.join("pm-ledger.sqlite"))}));
    }

    // ------------------------------------------------------------------ preferences (EMB-22 / NXDB-58.22)
    if want("preferences") {
        let mut b = Body::create(&dir.join("pf-body")).unwrap();
        let e = emb::preferences::Preferences::open(dir.join("pf.sqlite")).unwrap();
        let mut r = Rng(seed ^ 4);
        let (mut tn, mut te, mut qn, mut qe) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        let mut now = 1_800_000_000_000i64;
        for i in 0..n {
            now += r.below(6 * 3_600_000) as i64;
            let (sc, k) = (format!("s{}", r.below(8)), format!("k{}", r.below(12)));
            let val = format!("value {}", r.below(5));
            let ev = format!("evidence {i}");
            if r.below(4) == 0 {
                let t = Instant::now();
                let x = e.contradict_at(&sc, &k, &val, &ev, now).unwrap();
                te.push(us(t));
                let t = Instant::now();
                let y = npf::contradict_at(&mut b, &sc, &k, &val, &ev, now).unwrap();
                tn.push(us(t));
                assert_eq!(x, y);
            } else {
                let hl = (r.below(3) > 0).then(|| 1.0 + r.below(60) as f64);
                let t = Instant::now();
                e.learn_at(&sc, &k, &val, &ev, hl, now).unwrap();
                te.push(us(t));
                let t = Instant::now();
                npf::learn_at(&mut b, &sc, &k, &val, &ev, hl, now).unwrap();
                tn.push(us(t));
            }
            if i % 10 == 0 {
                let t = Instant::now();
                let x = e.explain_at(&sc, &k, now).unwrap();
                qe.push(us(t));
                let t = Instant::now();
                let y = npf::explain_at(&b, &sc, &k, now).unwrap();
                qn.push(us(t));
                same("preference explain", &y, &x);
            }
        }
        same("preference list", &npf::list(&b, None, now).unwrap(), &e.list(None, now).unwrap());
        drop(b);
        out.insert("preferences".into(), json!({
            "write_nxdb": pct(tn), "write_embodb": pct(te), "explain_nxdb": pct(qn), "explain_embodb": pct(qe),
            "bytes_nxdb": tree_bytes(&dir.join("pf-body")), "bytes_embodb": tree_bytes(&dir.join("pf.sqlite"))}));
    }

    // ------------------------------------------------------------------ affordances (EMB-20 / NXDB-58.20)
    if want("affordances") {
        let mut b = Body::create(&dir.join("af-body")).unwrap();
        let e = emb::affordance::AffordanceManual::open(dir.join("af.sqlite")).unwrap();
        let mut r = Rng(seed ^ 5);
        let (mut tn, mut te, mut qn, mut qe) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        for i in 0..n {
            let app = format!("app{}", r.below(6));
            let ctl = format!("btn:{}", r.below(40));
            let (sc, ft, net, rev, ms) = (r.below(2) == 0, r.below(3) as u32, r.below(9) == 0, r.below(5) > 0, r.below(4000) as u32);
            let eff = (r.below(2) == 0).then(|| format!("effect {}", r.below(9)));
            let t = Instant::now();
            e.observe(emb::affordance::Observation { app: &app, control: &ctl, state_changed: sc, files_touched: ft,
                network_seen: net, reversible: rev, settle_ms: ms, effect_summary: eff.as_deref() }).unwrap();
            te.push(us(t));
            let t = Instant::now();
            naf::observe(&mut b, &naf::Observation { app: &app, control: &ctl, state_changed: sc, files_touched: ft,
                network_seen: net, reversible: rev, settle_ms: ms, effect_summary: eff.as_deref() }).unwrap();
            tn.push(us(t));
            if i % 10 == 0 {
                let t = Instant::now();
                let x = e.predict_reversible(&app, &ctl).unwrap();
                qe.push(us(t));
                let t = Instant::now();
                let y = naf::predict_reversible(&b, &app, &ctl).unwrap();
                qn.push(us(t));
                same("affordance prediction", &y, &x);
            }
        }
        same("affordance list", &naf::list(&b, None, 500).unwrap(), &e.list(None, 500).unwrap());
        drop(b);
        out.insert("affordance".into(), json!({
            "observe_nxdb": pct(tn), "observe_embodb": pct(te), "predict_nxdb": pct(qn), "predict_embodb": pct(qe),
            "bytes_nxdb": tree_bytes(&dir.join("af-body")), "bytes_embodb": tree_bytes(&dir.join("af.sqlite"))}));
    }

    // ------------------------------------------------------------------ rehearsal (EMB-21 / NXDB-58.21)
    if want("rehearsal") {
        let mut b = Body::create(&dir.join("rh-body")).unwrap();
        let e = emb::rehearsal::RehearsalStore::open(dir.join("rh.sqlite")).unwrap();
        let mut r = Rng(seed ^ 6);
        let mut live: std::collections::HashMap<String, (String, String)> = (0..300)
            .map(|i| (format!("item-{i}"), (format!("file-{i}.txt"), format!("v{i}"))))
            .collect();
        let (mut tn, mut te) = (Vec::new(), Vec::new());
        let (mut clean, mut runs) = (0, 0);
        for _ in 0..(n / 20).max(5) {
            let k = 1 + r.below(60) as usize;
            let ops: Vec<(String, String, Option<String>, String, bool)> = (0..k)
                .map(|_| {
                    let i = r.below(320);
                    let tgt = format!("file-{}.txt", if r.below(20) == 0 { r.below(300) } else { 1000 + r.below(100_000) });
                    let before = (r.below(3) == 0).then(|| if r.below(10) == 0 { "stale".to_string() } else { format!("v{i}") });
                    (format!("item-{i}"), tgt, before, format!("n{}", r.below(1000)), r.below(40) == 0)
                })
                .collect();
            let eo: Vec<emb::rehearsal::BatchOp> = ops.iter().map(|o| emb::rehearsal::BatchOp { item_id: o.0.clone(),
                target: o.1.clone(), expected_before: o.2.clone(), new_value: o.3.clone(), protected: o.4 }).collect();
            let no: Vec<nrh::BatchOp> = ops.iter().map(|o| nrh::BatchOp { item_id: o.0.clone(), target: o.1.clone(),
                expected_before: o.2.clone(), new_value: o.3.clone(), protected: o.4 }).collect();
            // Live targets are unique, so the overlay's owner map does not depend on HashMap order.
            let t = Instant::now();
            let x = e.rehearse("batch", &live, &eo).unwrap();
            te.push(us(t));
            let t = Instant::now();
            let y = nrh::rehearse(&mut b, "batch", &live, &no).unwrap();
            tn.push(us(t));
            same("rehearsal report", &y, &x);
            runs += 1;
            if x.clean {
                clean += 1;
                e.approve(x.run_id, &x.diff_sha256).unwrap();
                nrh::approve(&mut b, y.run_id, &y.diff_sha256).unwrap();
                let mut l2 = live.clone();
                assert_eq!(e.commit_to_live(x.run_id, &mut live).unwrap(), nrh::commit_to_live(&mut b, y.run_id, &mut l2).unwrap());
                assert_eq!(live, l2);
            }
        }
        same("rehearsal list", &nrh::list(&b, Some("batch"), 200).unwrap(), &e.list(Some("batch"), 200).unwrap());
        drop(b);
        out.insert("rehearsal".into(), json!({
            "rehearse_nxdb": pct(tn), "rehearse_embodb": pct(te), "runs": runs, "clean": clean,
            "bytes_nxdb": tree_bytes(&dir.join("rh-body")), "bytes_embodb": tree_bytes(&dir.join("rh.sqlite"))}));
    }

    // ------------------------------------------------------------------ vault (EMB-17 / NXDB-58.17)
    if want("vault") {
        let vkey = [seed as u8 ^ 0x5a; 32];
        let mut b = Body::create(&dir.join("vt-body")).unwrap();
        let e = emb::vault::Vault::open(dir.join("vt.sqlite"), &vkey).unwrap();
        let v = nvt::Vault::new(&vkey).unwrap();
        let mut r = Rng(seed ^ 7);
        // 40 fields (handles name 42, so some are unknown); the same values and policies in both stores.
        for i in 0..40 {
            let allow = vec![format!("site:*.shop{}.example", i % 4), format!("app:form{}", i % 3)];
            let (ask, max) = (i % 5 == 0, 20 + (i % 7) as u32);
            let val = format!("value number {i}");
            e.put(&format!("f.n{i}"), &val, &emb::vault::Policy { allow: allow.clone(), ask_first: ask, max_per_day: max }).unwrap();
            v.put(&mut b, &format!("f.n{i}"), &val, &nvt::Policy { allow, ask_first: ask, max_per_day: max }).unwrap();
        }
        let (mut tn, mut te) = (Vec::new(), Vec::new());
        let mut oks = 0;
        for _ in 0..n {
            let h = 1 + r.below(4);
            let tpl: String = (0..h).map(|_| format!("[{{vault:f.n{}}}]", r.below(42))).collect();
            let target = if r.below(2) == 0 { format!("site:www.shop{}.example", r.below(5)) } else { format!("app:form{}", r.below(4)) };
            let ap = r.below(2) == 0;
            let t = Instant::now();
            let x = e.fill(&tpl, &target, ap).map_err(|er| er.0.to_string());
            te.push(us(t));
            let t = Instant::now();
            let y = v.fill(&mut b, &tpl, &target, ap);
            tn.push(us(t));
            assert_eq!(x, y, "vault fill {tpl} {target}");
            oks += usize::from(x.is_ok());
        }
        let el = e.uses(10_000).unwrap();
        let nl = v.uses(&b, 10_000).unwrap();
        let strip = |l: Vec<(String, String, i64, String)>| l.into_iter().map(|(a, b2, _, d)| (a, b2, d)).collect::<Vec<_>>();
        assert_eq!(strip(nl), strip(el), "vault use log");
        same("vault list", &v.list(&b).unwrap(), &e.list().unwrap());
        drop(b);
        out.insert("vault".into(), json!({
            "fill_nxdb": pct(tn), "fill_embodb": pct(te), "ok_fills": oks,
            "bytes_nxdb": tree_bytes(&dir.join("vt-body")), "bytes_embodb": tree_bytes(&dir.join("vt.sqlite"))}));
    }
    // ------------------------------------------------------------------ file saga (EMB-18b / NXDB-58.18)
    if want("saga_fs") {
        let (er, nr) = (dir.join("fs-root-e"), dir.join("fs-root-n"));
        std::fs::create_dir_all(&er).unwrap();
        std::fs::create_dir_all(&nr).unwrap();
        let mut b = Body::create(&dir.join("fs-body")).unwrap();
        let e = emb::saga_fs::FileSaga::open(Some(&dir.join("fs.sqlite")), &er).unwrap();
        let f = nfs::FileSaga::open(&b, &nr).unwrap();
        let mut r = Rng(seed ^ 11);
        // Same starting files in both roots; contents 0..2 KiB so copies are both inline and saga files.
        let body = |r: &mut Rng| -> Vec<u8> { (0..r.below(2048)).map(|i| (i as u8) ^ (r.below(256) as u8)).collect() };
        for i in 0..100 {
            let c = body(&mut r);
            std::fs::write(er.join(format!("f{i}")), &c).unwrap();
            std::fs::write(nr.join(format!("f{i}")), &c).unwrap();
        }
        // StepInfo minus the wall-clock time; errors as their code.
        let strip = |x: Result<Value, String>| x.map(|mut v| { v.as_object_mut().unwrap().remove("at_ms"); v });
        let ev = |x: Result<emb::saga_fs::StepInfo, emb::store::EmbError>| strip(x.map(|s| serde_json::to_value(s).unwrap()).map_err(|er| er.0.to_string()));
        let nv = |x: Result<nfs::StepInfo, String>| strip(x.map(|s| serde_json::to_value(s).unwrap()));
        let (mut tn, mut te, mut un, mut ue) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        let (mut oks, mut undos, mut conflicts) = (0usize, 0usize, 0usize);
        let mut saga = (e.begin("task 0").unwrap(), f.begin(&mut b, "task 0").unwrap());
        assert_eq!(saga.0, saga.1);
        for i in 0..n {
            let p = format!("f{}", r.below(140));
            let q = format!("d{}/f{}", r.below(4), r.below(140));
            let op = r.below(100);
            let data = body(&mut r);
            let key = format!("k{}.v{}", r.below(5), r.below(3));
            let val = json!(r.below(1000));
            let dname = format!("d{}", r.below(4));
            let (x, y);
            macro_rules! both {
                ($ee:expr, $nn:expr) => {{
                    let t = Instant::now();
                    x = ev($ee);
                    te.push(us(t));
                    let t = Instant::now();
                    y = nv($nn);
                    tn.push(us(t));
                }};
            }
            match op {
                0..=39 => both!(e.write(saga.0, &p, &data, None), f.write(&mut b, saga.1, &p, &data, None)),
                40..=44 => both!(e.mkdir(saga.0, &dname), f.mkdir(&mut b, saga.1, &dname)),
                45..=59 => both!(e.move_path(saga.0, &p, &q), f.move_path(&mut b, saga.1, &p, &q)),
                60..=74 => both!(e.delete(saga.0, &p, None), f.delete(&mut b, saga.1, &p, None)),
                75..=89 => both!(e.set_json(saga.0, "s.json", &key, &val), f.set_json(&mut b, saga.1, "s.json", &key, &val)),
                90..=95 => both!(
                    e.external(saga.0, emb::saga_fs::Class::Compensable, &format!("draft {i}"), Some("delete draft"), None),
                    f.external(&mut b, saga.1, nfs::Class::Compensable, &format!("draft {i}"), Some("delete draft"), None)),
                _ => {
                    // Irreversible: ask (needs_approval), the person approves the pending step, then act once.
                    let it = format!("send mail {}", r.below(3));
                    both!(
                        e.external(saga.0, emb::saga_fs::Class::Irreversible, &it, None, None),
                        f.external(&mut b, saga.1, nfs::Class::Irreversible, &it, None, None));
                    assert_eq!(x, y, "file saga op {i}");
                    let pe = e.pending().unwrap();
                    let pn = f.pending(&b).unwrap();
                    let ids = |v: Vec<(i64, String, String)>| v;
                    same("pending", &ids(pn.iter().map(|s| (s.id, s.intent.clone(), s.status.clone())).collect()),
                        &ids(pe.iter().map(|s| (s.id, s.intent.clone(), s.status.clone())).collect()));
                    if let Some(last) = pe.last() {
                        assert_eq!(nv(f.approve(&mut b, last.id)), ev(e.approve(last.id)), "approve");
                        let (x2, y2) = (
                            ev(e.external(saga.0, emb::saga_fs::Class::Irreversible, &it, None, Some(last.id))),
                            nv(f.external(&mut b, saga.1, nfs::Class::Irreversible, &it, None, Some(last.id))));
                        assert_eq!(x2, y2, "file saga approved op {i}");
                    }
                    continue;
                }
            }
            assert_eq!(x, y, "file saga op {i} ({op})");
            oks += usize::from(x.is_ok());
            if i % 50 == 49 {
                // Now and then the person edits a file the saga wrote: undo must stop there in both.
                if r.below(3) == 0 {
                    let c = body(&mut r);
                    let victim = format!("f{}", r.below(140));
                    if er.join(&victim).is_file() {
                        std::fs::write(er.join(&victim), &c).unwrap();
                        std::fs::write(nr.join(&victim), &c).unwrap();
                    }
                }
                let t = Instant::now();
                let xe = e.undo(saga.0).map_err(|er| er.0.to_string());
                ue.push(us(t));
                let t = Instant::now();
                let xn = f.undo(&mut b, saga.1);
                un.push(us(t));
                assert_eq!(serde_json::to_value(&xn).unwrap(), serde_json::to_value(&xe).unwrap(), "undo {i}");
                undos += 1;
                conflicts += usize::from(xe.as_ref().is_ok_and(|u| u.stopped_at.is_some()));
                same("steps", &f.steps(&b, saga.1).unwrap().into_iter().map(|s| (s.id, s.status)).collect::<Vec<_>>(),
                    &e.steps(saga.0).unwrap().into_iter().map(|s| (s.id, s.status)).collect::<Vec<_>>());
                let label = format!("task {i}");
                saga = (e.begin(&label).unwrap(), f.begin(&mut b, &label).unwrap());
                assert_eq!(saga.0, saga.1);
            }
        }
        same("undo since 0", &f.undo_since(&mut b, 0).unwrap(), &e.undo_since(0).unwrap());
        // Both roots end byte-identical.
        fn tree(d: &Path, base: &Path, out: &mut Vec<(String, String)>) {
            let mut v: Vec<_> = std::fs::read_dir(d).unwrap().flatten().collect();
            v.sort_by_key(|x| x.file_name());
            for x in v {
                let p = x.path();
                let rel = p.strip_prefix(base).unwrap().display().to_string();
                if p.is_dir() {
                    out.push((rel, "dir".into()));
                    tree(&p, base, out);
                } else {
                    out.push((rel, { let d = ring::digest::digest(&ring::digest::SHA256, &std::fs::read(&p).unwrap()); d.as_ref().iter().map(|b| format!("{b:02x}")).collect::<String>() }));
                }
            }
        }
        let (mut te2, mut tn2) = (Vec::new(), Vec::new());
        tree(&er, &er, &mut te2);
        tree(&nr, &nr, &mut tn2);
        assert_eq!(tn2, te2, "file saga roots differ");
        drop(b);
        out.insert("saga_fs".into(), json!({
            "act_nxdb": pct(tn), "act_embodb": pct(te), "undo_nxdb": pct(un), "undo_embodb": pct(ue),
            "ok_actions": oks, "undos": undos, "undos_stopped_by_conflict": conflicts, "files_equal": te2.len(),
            "bytes_nxdb": tree_bytes(&dir.join("fs-body")), "bytes_embodb": tree_bytes(&dir.join("fs.sqlite"))}));
    }
    // ------------------------------------------------------------------ curiosity (EMB-31 / NXDB-58.31)
    if want("curiosity") {
        let mut b = Body::create(&dir.join("cu-body")).unwrap();
        let e = emb::curiosity::CuriosityExplorer::open(dir.join("cu.sqlite")).unwrap();
        let mut r = Rng(seed ^ 13);
        assert_eq!(ncu::start_session(&mut b, "sb", false, 10).unwrap_err(), e.start_session("sb", false, 10).unwrap_err().0);
        // A hidden 30x30 grid world with a few shortcuts; the explorer only sees edges of states it reached.
        let side = 30u64;
        let edges = |st: u64, r: &mut Rng| -> Vec<(String, String)> {
            let (x, y) = (st % side, st / side);
            let mut v = Vec::new();
            if x + 1 < side { v.push(("east".to_string(), format!("s{}", st + 1))); }
            if x > 0 { v.push(("west".to_string(), format!("s{}", st - 1))); }
            if y + 1 < side { v.push(("south".to_string(), format!("s{}", st + side))); }
            if y > 0 { v.push(("north".to_string(), format!("s{}", st - side))); }
            if r.below(10) == 0 { v.push(("jump".to_string(), format!("s{}", r.below(side * side)))); }
            v
        };
        let (mut tn, mut te, mut qn, mut qe) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        let mut steps = 0usize;
        for sess in 0..3 {
            let sid = format!("sandbox-{sess}");
            ncu::start_session(&mut b, &sid, true, 1500).unwrap();
            e.start_session(&sid, true, 1500).unwrap();
            let mut cur = 0u64;
            loop {
                let out = edges(cur, &mut r);
                let outr: Vec<(&str, &str)> = out.iter().map(|(a, t)| (a.as_str(), t.as_str())).collect();
                let st = format!("s{cur}");
                let t = Instant::now();
                let x = e.record_observation(&sid, &st, &outr).map_err(|er| er.0.to_string());
                te.push(us(t));
                let t = Instant::now();
                let y = ncu::record_observation(&mut b, &sid, &st, &outr);
                tn.push(us(t));
                assert_eq!(serde_json::to_value(&y).unwrap(), serde_json::to_value(&x).unwrap(), "curiosity observe");
                if x.is_err() {
                    break;
                }
                steps += 1;
                let t = Instant::now();
                let x = e.next_step(&sid, &st).unwrap();
                qe.push(us(t));
                let t = Instant::now();
                let y = ncu::next_step(&b, &sid, &st).unwrap();
                qn.push(us(t));
                same("curiosity next", &y, &x);
                match x {
                    Some(nf) => cur = nf.to_state[1..].parse().unwrap(),
                    None => break,
                }
            }
            same("curiosity stats", &ncu::stats(&b, &sid).unwrap(), &e.stats(&sid).unwrap());
        }
        let covered = ncu::stats(&b, "sandbox-0").unwrap().states_visited;
        drop(b);
        out.insert("curiosity".into(), json!({
            "observe_nxdb": pct(tn), "observe_embodb": pct(te), "next_nxdb": pct(qn), "next_embodb": pct(qe),
            "steps": steps, "states_covered_first_session": covered, "grid_states": side * side,
            "bytes_nxdb": tree_bytes(&dir.join("cu-body")), "bytes_embodb": tree_bytes(&dir.join("cu.sqlite"))}));
    }
    // ------------------------------------------------------------------ world atlas (EMB-27 / NXDB-58.27)
    if want("world") {
        let mut b = Body::create(&dir.join("wd-body")).unwrap();
        let e = emb::world_atlas::WorldAtlas::open(dir.join("wd.sqlite")).unwrap();
        let mut r = Rng(seed ^ 17);
        let doms = [
            (emb::world_atlas::DeviceDomain::HomeAssistant, nwd::DeviceDomain::HomeAssistant),
            (emb::world_atlas::DeviceDomain::RobotPose, nwd::DeviceDomain::RobotPose),
            (emb::world_atlas::DeviceDomain::PhoneScreen, nwd::DeviceDomain::PhoneScreen),
            (emb::world_atlas::DeviceDomain::SerialDevice, nwd::DeviceDomain::SerialDevice),
        ];
        let (mut wn, mut we) = (Vec::new(), Vec::new());
        for d in 0..6 {
            let dev = format!("device.{d}");
            let (ed, nd) = doms[d % 4];
            for s in 0..60 {
                // Attributes 10 B .. 12 KiB, so some are kept files on the NXDB side.
                let pad = if r.below(10) == 0 { 9000 + r.below(3000) } else { r.below(200) } as usize;
                let props = json!({"s": s, "pad": "x".repeat(pad)}).to_string();
                e.upsert_state(&dev, &format!("st{s}"), ed, &props).unwrap();
                nwd::upsert_state(&mut b, &dev, &format!("st{s}"), nd, &props).unwrap();
            }
        }
        for _ in 0..n {
            let dev = format!("device.{}", r.below(6));
            let (f, t) = (format!("st{}", r.below(60)), format!("st{}", r.below(60)));
            // Few distinct costs and actions, so equal-cost routes (ties) are common.
            let act = format!("act{}", r.below(4));
            let (cost, rev) = (1 + r.below(5) as u32 * 100, r.below(4) != 0);
            let t0 = Instant::now();
            e.record_transition(&dev, &f, &t, &act, cost, rev).unwrap();
            we.push(us(t0));
            let t0 = Instant::now();
            nwd::record_transition(&mut b, &dev, &f, &t, &act, cost, rev).unwrap();
            wn.push(us(t0));
        }
        let (mut rn, mut re) = (Vec::new(), Vec::new());
        let mut found = 0;
        for _ in 0..n / 2 {
            let dev = format!("device.{}", r.below(6));
            let (f, t) = (format!("st{}", r.below(60)), format!("st{}", r.below(60)));
            let t0 = Instant::now();
            let x = e.find_route(&dev, &f, &t).unwrap();
            re.push(us(t0));
            let t0 = Instant::now();
            let y = nwd::find_route(&b, &dev, &f, &t).unwrap();
            rn.push(us(t0));
            same("world route", &y, &x);
            found += usize::from(x.is_some());
        }
        let strip = |v: Value| -> Value {
            Value::Array(v.as_array().unwrap().iter().map(|n| { let mut n = n.clone(); n.as_object_mut().unwrap().remove("updated_ms"); n }).collect())
        };
        assert_eq!(strip(serde_json::to_value(nwd::list_states(&b, None).unwrap()).unwrap()),
                   strip(serde_json::to_value(e.list_states(None).unwrap()).unwrap()), "world list");
        drop(b);
        out.insert("world".into(), json!({
            "transition_nxdb": pct(wn), "transition_embodb": pct(we), "route_nxdb": pct(rn), "route_embodb": pct(re),
            "routes_found": found, "routes_asked": n / 2,
            "bytes_nxdb": tree_bytes(&dir.join("wd-body")), "bytes_embodb": tree_bytes(&dir.join("wd.sqlite"))}));
    }
    // ------------------------------------------------------------------ demo capture (EMB-26 / NXDB-58.26)
    if want("demo") {
        let vkey = [seed as u8 ^ 0x33; 32];
        let mut b = Body::create(&dir.join("dm-body")).unwrap();
        let ea = emb::atlas::Atlas::open(dir.join("dm-atlas.sqlite")).unwrap();
        let es = emb::skills::SkillLibrary::open(dir.join("dm-skills.sqlite")).unwrap();
        let ev = emb::vault::Vault::open(dir.join("dm-vault.sqlite"), &vkey).unwrap();
        let ed = emb::demo_capture::DemoCapture::open(dir.join("dm.sqlite")).unwrap();
        let nv = nvt::Vault::new(&vkey).unwrap();
        let mut r = Rng(seed ^ 19);
        let secrets: Vec<String> = (0..6).map(|i| format!("secret-value-{i}-{}", r.below(1_000_000))).collect();
        for (i, sv) in secrets.iter().enumerate() {
            let pol = |allow: Vec<String>| (allow, false, 10u32);
            let (al, af, mx) = pol(vec!["app:shop".into()]);
            ev.put(&format!("f.s{i}"), sv, &emb::vault::Policy { allow: al.clone(), ask_first: af, max_per_day: mx }).unwrap();
            nv.put(&mut b, &format!("f.s{i}"), sv, &nvt::Policy { allow: al, ask_first: af, max_per_day: mx }).unwrap();
        }
        // 40 screens: screen i has i % 7 + 1 buttons named after i, so every tree is a different state.
        let screen = |i: usize| json!({"role": "window", "name": format!("Shop {i}"),
            "children": (0..=(i % 7)).map(|k| json!({"role": "button", "name": format!("b{i}x{k}")})).collect::<Vec<_>>()});
        let mut ids = Vec::new();
        for i in 0..40 {
            let x = ea.observe_tree("shop", &serde_json::from_value(screen(i)).unwrap()).unwrap();
            let y = b.observe_tree("shop", &serde_json::from_value(screen(i)).unwrap()).unwrap();
            assert_eq!(x.id, y.id);
            ids.push(x.id);
        }
        let (mut tn, mut te, mut cn, mut ce) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        let (mut recorded, mut compiled) = (0usize, 0usize);
        let demos = n / 10;
        for d in 0..demos {
            let len = 1 + r.below(6) as usize;
            let mut cur = r.below(40) as usize;
            let mut steps_e = Vec::new();
            let mut steps_n = Vec::new();
            for _ in 0..len {
                let mut nxt = r.below(40) as usize;
                if nxt == cur { nxt = (nxt + 1) % 40; }
                let typed = match r.below(6) {
                    0 => None,
                    1 => Some(format!("pay {}", secrets[r.below(6) as usize])),
                    2 => Some(format!("{} and {}", secrets[0], secrets[1])),
                    3 => Some(format!("{{vault:f.s{}}}", r.below(6))),
                    _ => Some(format!("plain text {}", r.below(100))),
                };
                let (kind, target) = ("click".to_string(), format!("button:b{cur}x0"));
                steps_e.push(emb::demo_capture::DemoStepInput { from_state: ids[cur].clone(),
                    action: emb::atlas::Action { kind: kind.clone(), target: target.clone() }, to_state: ids[nxt].clone(), typed_input: typed.clone() });
                steps_n.push(ndm::DemoStepInput { from_state: ids[cur].clone(),
                    action: nxdb::body_atlas::Action { kind, target }, to_state: ids[nxt].clone(), typed_input: typed });
                cur = nxt;
            }
            let id = format!("demo{d}");
            let use_vault = r.below(4) != 0;
            let t = Instant::now();
            let x = ed.record_demo(&id, "shop", true, &steps_e, use_vault.then_some(&ev)).map_err(|er| er.0.to_string());
            te.push(us(t));
            let t = Instant::now();
            let y = ndm::record_demo(&mut b, &id, "shop", true, &steps_n, use_vault.then_some(&nv));
            tn.push(us(t));
            let norm = |v: Result<Value, String>| v;
            let xv = norm(x.map(|(s, a)| json!([s, a.into_iter().collect::<std::collections::BTreeMap<_, _>>()])));
            let yv = norm(y.map(|(s, a)| json!([s, a.into_iter().collect::<std::collections::BTreeMap<_, _>>()])));
            assert_eq!(yv, xv, "demo record {d}");
            if xv.is_ok() {
                recorded += 1;
                if d % 3 == 0 {
                    let name = format!("skill{}", d % 60);
                    let t = Instant::now();
                    let x = ed.compile_to_skill(&id, &name, &ea, &es).map_err(|er| er.0.to_string());
                    ce.push(us(t));
                    let t = Instant::now();
                    let y = ndm::compile_to_skill(&mut b, &id, &name);
                    cn.push(us(t));
                    assert_eq!(serde_json::to_value(&y).unwrap(), serde_json::to_value(&x).unwrap(), "demo compile {d}");
                    compiled += usize::from(x.is_ok());
                }
                same("demo get", &ndm::get(&b, &id).unwrap(), &ed.get(&id).unwrap());
            }
        }
        drop(b);
        out.insert("demo".into(), json!({
            "record_nxdb": pct(tn), "record_embodb": pct(te), "compile_nxdb": pct(cn), "compile_embodb": pct(ce),
            "demos": demos, "recorded": recorded, "compiled": compiled,
            "bytes_nxdb": tree_bytes(&dir.join("dm-body")),
            "bytes_embodb": tree_bytes(&dir.join("dm.sqlite")) + tree_bytes(&dir.join("dm-atlas.sqlite"))
                + tree_bytes(&dir.join("dm-skills.sqlite")) + tree_bytes(&dir.join("dm-vault.sqlite"))}));
    }
    // ------------------------------------------------------------------ document twin (EMB-25 / NXDB-58.25)
    if want("doctwin") {
        let (er, nr) = (dir.join("dt-root-e"), dir.join("dt-root-n"));
        let mut r = Rng(seed ^ 23);
        let word = |r: &mut Rng| -> String { ["alpha", "beta", "gamma", "delta", "x, y", "q\"t"][r.below(6) as usize].to_string() };
        let mut files: Vec<(String, String)> = Vec::new();
        for i in 0..30 {
            // CSV with quoted cells (commas, doubled quotes), CRLF in some files.
            let nl = if i % 5 == 0 { "\r\n" } else { "\n" };
            let mut t = String::new();
            for _ in 0..(3 + r.below(20)) {
                let cells: Vec<String> = (0..(1 + r.below(8))).map(|_| {
                    let w = word(&mut r);
                    if w.contains(',') || w.contains('"') { format!("\"{}\"", w.replace('"', "\"\"")) } else { w }
                }).collect();
                t += &cells.join(",");
                t += nl;
            }
            files.push((format!("sheets/s{i}.csv"), t));
            let kv: Vec<String> = (0..(1 + r.below(12))).map(|k| match r.below(4) {
                0 => format!("  \"k{}\": {{\"in\": [1, {{\"d\": \"{}\"}}]}}", r.below(8), k),
                1 => format!("  \"k{}\": \"s{},}}\"", r.below(8), k),
                _ => format!("  \"k{}\": {}", r.below(8), r.below(1000)),
            }).collect();
            files.push((format!("cfg/c{i}.json"), format!("{{\n{}\n}}\n", kv.join(",\n"))));
            let mut ini = String::new();
            for sct in 0..(1 + r.below(3)) {
                if sct > 0 { ini += &format!("[sec{}]\n", r.below(3)); }
                for _ in 0..(1 + r.below(5)) { ini += &format!("key{} = v{}\n; note\n", r.below(4), r.below(99)); }
            }
            files.push((format!("cfg/i{i}.ini"), ini));
            let mut md = String::new();
            for _ in 0..(1 + r.below(6)) {
                md += &format!("{} Title {}\ntext {}\n", "#".repeat(1 + r.below(3) as usize), r.below(4), r.below(100));
                if r.below(3) == 0 { md += "```\n# not a heading\n---\n```\n"; }
                if r.below(3) == 0 { md += "---\n"; }
            }
            files.push((format!("notes/n{i}.md"), md));
        }
        for root in [&er, &nr] {
            for (p, t) in &files {
                let f = root.join(p);
                std::fs::create_dir_all(f.parent().unwrap()).unwrap();
                std::fs::write(&f, t).unwrap();
            }
        }
        let mut b = Body::create(&dir.join("dt-body")).unwrap();
        let e = emb::doctwin::DocTwin::open(dir.join("dt.sqlite"), &er).unwrap();
        let tw = ndt::DocTwin::open(&b, &nr).unwrap();
        let t = Instant::now();
        let xs = e.index().unwrap();
        let ix_e = us(t);
        let t = Instant::now();
        let ys = tw.index(&mut b).unwrap();
        let ix_n = us(t);
        same("doctwin index", &ys, &xs);
        let (mut on, mut oe, mut rn, mut re, mut pn, mut pe) = (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
        let (mut edits, mut undos) = (Vec::new(), 0usize);
        let er_s = |x: Result<Value, emb::store::EmbError>| x.map_err(|er| er.0.to_string());
        for i in 0..n {
            let (path, _) = &files[r.below(files.len() as u64) as usize];
            let t = Instant::now();
            let x = er_s(e.outline(path).map(|v| serde_json::to_value(v).unwrap()));
            oe.push(us(t));
            let t = Instant::now();
            let y = tw.outline(&mut b, path).map(|v| serde_json::to_value(v).unwrap());
            on.push(us(t));
            assert_eq!(y, x, "doctwin outline {i} {path}");
            let units = x.unwrap();
            let units = units.as_array().unwrap();
            if units.is_empty() { continue; }
            let h = units[r.below(units.len() as u64) as usize]["handle"].as_str().unwrap().to_string();
            let t = Instant::now();
            let x = er_s(e.read_handle(&h).map(|v| serde_json::to_value(v).unwrap()));
            re.push(us(t));
            let t = Instant::now();
            let y = tw.read_handle(&mut b, &h).map(|v| serde_json::to_value(v).unwrap());
            rn.push(us(t));
            assert_eq!(y, x, "doctwin read {i} {h}");
            let sha = x.as_ref().map(|v| v["unit"]["sha256"].as_str().unwrap().to_string()).unwrap_or_default();
            match r.below(10) {
                0 => {
                    // The person edits the file outside the twin: both must re-index alike.
                    let extra = format!("{}\n", word(&mut r));
                    for root in [&er, &nr] {
                        let mut c = std::fs::read(root.join(path)).unwrap();
                        c.extend_from_slice(extra.as_bytes());
                        std::fs::write(root.join(path), c).unwrap();
                    }
                }
                1 => assert_eq!(tw.replace(&mut b, &h, "00", "z").map(|_| ()), er_s(e.replace(&h, "00", "z").map(|_| Value::Null)).map(|_| ()), "stale replace"),
                2 | 3 if !edits.is_empty() => {
                    let id = edits[r.below(edits.len() as u64) as usize];
                    let x = er_s(e.undo(id).map(Value::from));
                    let y = tw.undo(&mut b, id).map(Value::from);
                    assert_eq!(y, x, "doctwin undo {i} {id}");
                    undos += usize::from(x.is_ok());
                }
                _ => {
                    let txt = word(&mut r);
                    let t = Instant::now();
                    let x = er_s(e.replace(&h, &sha, &txt).map(|v| serde_json::to_value(v).unwrap()));
                    pe.push(us(t));
                    let t = Instant::now();
                    let y = tw.replace(&mut b, &h, &sha, &txt).map(|v| serde_json::to_value(v).unwrap());
                    pn.push(us(t));
                    assert_eq!(y, x, "doctwin replace {i} {h}");
                    if let Ok(v) = x { edits.push(v["edit_id"].as_i64().unwrap()); }
                }
            }
        }
        same("doctwin stats", &tw.stats(&b).unwrap(), &e.stats().unwrap());
        for (p, _) in &files {
            assert_eq!(std::fs::read(nr.join(p)).unwrap(), std::fs::read(er.join(p)).unwrap(), "doctwin file {p}");
        }
        drop(b);
        out.insert("doctwin".into(), json!({
            "index_nxdb_us": ix_n, "index_embodb_us": ix_e, "outline_nxdb": pct(on), "outline_embodb": pct(oe),
            "read_nxdb": pct(rn), "read_embodb": pct(re), "replace_nxdb": pct(pn), "replace_embodb": pct(pe),
            "docs": files.len(), "units": xs.units, "edits": edits.len(), "undos": undos,
            "bytes_nxdb": tree_bytes(&dir.join("dt-body")), "bytes_embodb": tree_bytes(&dir.join("dt.sqlite"))}));
    }
    // ------------------------------------------------------------------ wave 2: turn-taking, vocal gestures, body schema
    // (EMB-33 / 28 / 29 -> NXDB-58.33 / 28 / 29). Every answer and refusal compared; f64 numbers compared as values.
    let es = |e: emb::store::EmbError| e.0.to_string();
    if want("turn") {
        let mut b = mk_body(&dir.join("tt-body"));
        let e = emb::turn_taking::TurnTakingMemory::open(dir.join("tt.sqlite")).unwrap();
        let mut r = Rng(seed ^ 33);
        let (mut wn, mut we, mut cn, mut ce) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        let mut held = 0usize;
        for i in 0..n * 5 {
            // Speakers with a crisp or a thoughtful style; a bad label now and then.
            let sp = if r.below(200) == 0 { String::new() } else { format!("speaker-{}", r.below(50)) };
            let thoughtful = r.below(50) < 25;
            let mid = r.below(2) == 0;
            let pause = if mid { if thoughtful { 300 + r.below(300) } else { 80 + r.below(150) } } else { 200 + r.below(900) } as u32;
            let pause = if r.below(500) == 0 { u32::MAX } else { pause };
            let t = Instant::now();
            let x = e.record_pause(&sp, pause, mid).map(|v| serde_json::to_value(v).unwrap()).map_err(es);
            we.push(us(t));
            let t = Instant::now();
            let y = ntt::record_pause(&mut b, &sp, pause, mid).map(|v| serde_json::to_value(v).unwrap());
            wn.push(us(t));
            assert_eq!(y, x, "turn record {i}");
            let q = r.below(1200) as u32;
            let t = Instant::now();
            let x = e.classify_pause(&sp, q).map(|v| serde_json::to_value(v).unwrap()).map_err(es);
            ce.push(us(t));
            let t = Instant::now();
            let y = ntt::classify_pause(&b, &sp, q).map(|v| serde_json::to_value(v).unwrap());
            cn.push(us(t));
            assert_eq!(y, x, "turn classify {i}");
            held += usize::from(x.as_ref().is_ok_and(|v| v["action"] == "hold_floor"));
        }
        drop(b);
        let rb = Body::open(&dir.join("tt-body")).unwrap();
        for k in 0..50 {
            let sp = format!("speaker-{k}");
            same("turn cadence after reopen", &ntt::cadence(&rb, &sp).unwrap(), &e.cadence(&sp).unwrap());
        }
        out.insert("turn".into(), json!({
            "record_nxdb": pct(wn), "record_embodb": pct(we), "classify_nxdb": pct(cn), "classify_embodb": pct(ce),
            "held": held, "ops": n * 5,
            "bytes_nxdb": tree_bytes(&dir.join("tt-body")), "bytes_nxdb_trimmed": trimmed_bytes(&dir.join("tt-body")), "bytes_embodb": tree_bytes(&dir.join("tt.sqlite"))}));
    }
    if want("vocal") {
        let mut b = mk_body(&dir.join("vg-body"));
        let e = emb::vocal_gestures::VocalGestureBank::open(dir.join("vg.sqlite")).unwrap();
        let mut r = Rng(seed ^ 28);
        let (mut un, mut ue, mut rn, mut re) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        let base = ["laugh", "hum", "sigh", "whistle", "click"];
        let mut samples = 0usize;
        for i in 0..n / 4 {
            let name = if r.below(3) == 0 { base[r.below(5) as usize].to_string() } else { format!("g{}", r.below(60)) };
            let f = |r: &mut Rng, lo: f64, span: f64| lo + (r.below(1_000_000) as f64 / 1_000_000.0) * span;
            let p = emb::vocal_gestures::GestureProgram {
                name: name.clone(),
                duration_ms: 10 + r.below(6000) as u32,
                sample_rate: 6_000 + r.below(50_000) as u32,
                f0_start_hz: f(&mut r, 20.0, 9_000.0),
                f0_end_hz: f(&mut r, 20.0, 9_000.0),
                am_hz: f(&mut r, -5.0, 50.0),
                noise_mix: f(&mut r, -0.2, 1.4),
                gain: if r.below(100) == 0 { f64::NAN } else { f(&mut r, 0.0, 1.2) },
                notes: if r.below(100) == 0 { String::new() } else { format!("note {}", r.below(9)) },
            };
            let np: nvg::GestureProgram = serde_json::from_value(serde_json::to_value(&p).unwrap_or(json!(null)))
                .unwrap_or_else(|_| nvg::GestureProgram { name: p.name.clone(), duration_ms: p.duration_ms,
                    sample_rate: p.sample_rate, f0_start_hz: p.f0_start_hz, f0_end_hz: p.f0_end_hz, am_hz: p.am_hz,
                    noise_mix: p.noise_mix, gain: p.gain, notes: p.notes.clone() });
            let t = Instant::now();
            let x = e.upsert(&p).map_err(es);
            ue.push(us(t));
            let t = Instant::now();
            let y = nvg::upsert(&mut b, &np);
            un.push(us(t));
            assert_eq!(y, x, "vocal upsert {i}");
            if i % 5 == 0 {
                let t = Instant::now();
                let x = e.render(&name).map(|v| serde_json::to_value(v).unwrap()).map_err(es);
                re.push(us(t));
                let t = Instant::now();
                let y = nvg::render(&b, &name).map(|v| serde_json::to_value(v).unwrap());
                rn.push(us(t));
                assert_eq!(y, x, "vocal render {i} {name}");
                samples += x.as_ref().map_or(0, |v| v["samples"].as_array().unwrap().len());
            }
        }
        same("vocal list", &nvg::list(&b).unwrap(), &e.list().unwrap());
        drop(b);
        same("vocal list after reopen", &nvg::list(&Body::open(&dir.join("vg-body")).unwrap()).unwrap(), &e.list().unwrap());
        out.insert("vocal".into(), json!({
            "upsert_nxdb": pct(un), "upsert_embodb": pct(ue), "render_nxdb": pct(rn), "render_embodb": pct(re),
            "rendered_samples": samples,
            "bytes_nxdb": tree_bytes(&dir.join("vg-body")), "bytes_nxdb_trimmed": trimmed_bytes(&dir.join("vg-body")), "bytes_embodb": tree_bytes(&dir.join("vg.sqlite"))}));
    }
    if want("bschema") {
        let mut b = mk_body(&dir.join("bs-body"));
        let e = emb::body_schema::BodySchema::open(dir.join("bs.sqlite")).unwrap();
        let mut r = Rng(seed ^ 29);
        let (mut mn, mut me, mut an, mut ae) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        let sizes = [(3840u32, 2160u32), (2560, 1440), (1920, 1080), (1366, 768), (100, 100)];
        for k in 0..12 {
            let (w, h) = sizes[r.below(5) as usize];
            let dpi = [1.0, 1.25, 1.5, 2.0, 9.0][r.below(5) as usize];
            let v = json!({"name": format!("m{k}"), "displays": [
                {"id": format!("m{k}-a"), "width": w, "height": h, "dpi_scale": dpi, "primary": r.below(2) == 0},
                {"id": format!("m{k}-b"), "width": 1920, "height": 1080, "dpi_scale": 1.0, "primary": false}],
                "has_keyboard": true, "has_mouse": true, "has_touch": false, "has_mic": true, "has_camera": false,
                "has_speakers": true, "gpu_name": "Example GPU", "gpu_display_safe": false});
            let x = e.upsert_profile(&serde_json::from_value(v.clone()).unwrap()).map_err(es);
            let y = nbs::upsert_profile(&mut b, &serde_json::from_value(v).unwrap());
            assert_eq!(y, x, "bschema profile {k}");
        }
        for i in 0..n * 2 {
            let (p, a) = (format!("m{}", r.below(13)), format!("app{}", r.below(20)));
            let err = r.below(600_000) as f64 / 1000.0;
            let lat = r.below(5000) as u32;
            let t = Instant::now();
            let x = e.record_metric(&p, &a, err, lat).map_err(es);
            me.push(us(t));
            let t = Instant::now();
            let y = nbs::record_metric(&mut b, &p, &a, err, lat);
            mn.push(us(t));
            assert_eq!(y, x, "bschema metric {i}");
            let (q, xx, yy) = (format!("m{}", r.below(13)), r.below(5000) as u32, r.below(3000) as u32);
            let t = Instant::now();
            let x = e.adapt_point(&p, &q, &a, xx, yy).map(|v| serde_json::to_value(v).unwrap()).map_err(es);
            ae.push(us(t));
            let t = Instant::now();
            let y = nbs::adapt_point(&b, &p, &q, &a, xx, yy).map(|v| serde_json::to_value(v).unwrap());
            an.push(us(t));
            assert_eq!(y, x, "bschema adapt {i}");
            let base = r.below(400) as u32;
            assert_eq!(nbs::adapt_wait_ms(&b, &p, &a, base), e.adapt_wait_ms(&p, &a, base).map_err(es), "bschema wait {i}");
        }
        drop(b);
        out.insert("bschema".into(), json!({
            "metric_nxdb": pct(mn), "metric_embodb": pct(me), "adapt_nxdb": pct(an), "adapt_embodb": pct(ae),
            "bytes_nxdb": tree_bytes(&dir.join("bs-body")), "bytes_nxdb_trimmed": trimmed_bytes(&dir.join("bs-body")), "bytes_embodb": tree_bytes(&dir.join("bs.sqlite"))}));
    }
    // ------------------------------------------------------------------ wave 2: visual episodes and sound events
    // (EMB-6 / EMB-8 -> NXDB-58.6 / 58.8). Keyframe times differ by clock, so `at_ms` is left out of the compare.
    if want("episodes") {
        let mut b = mk_body(&dir.join("ep-body"));
        let e = emb::episodes::Episodes::open(dir.join("ep.sqlite")).unwrap();
        let mut r = Rng(seed ^ 6);
        let noat = |v: Value| -> Value {
            match v {
                Value::Array(a) => Value::Array(a.into_iter().map(|mut k| { k.as_object_mut().unwrap().remove("at_ms"); k }).collect()),
                o => o,
            }
        };
        // 60 scenes of 64x48; a frame is a scene plus a few changed pixels, the scene changing every ~3 frames.
        let scenes: Vec<Vec<u8>> = (0..60).map(|_| (0..64 * 48).map(|_| r.below(256) as u8).collect()).collect();
        let mut scene = 0usize;
        let mut make = |r: &mut Rng| -> Vec<u8> {
            if r.below(3) == 0 { scene = r.below(60) as usize; }
            let mut f = scenes[scene].clone();
            for _ in 0..r.below(40) { let i = r.below(f.len() as u64) as usize; f[i] = r.below(256) as u8; }
            f
        };
        let (mut sn, mut se, mut rn, mut re_) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        let mut kept = 0usize;
        for i in 0..n * 5 {
            let f = make(&mut r);
            let stream = if r.below(300) == 0 { "bad/stream".to_string() } else { format!("cam{}", r.below(4)) };
            let state = (r.below(3) == 0).then(|| format!("{:032x}", r.next() as u128 * 7));
            let state = if r.below(400) == 0 { Some("zz".to_string()) } else { state };
            let task = (r.below(2) == 0).then(|| r.below(1000) as i64);
            let note = (r.below(4) == 0).then(|| format!("saw {}", r.below(99)));
            let t = Instant::now();
            let x = e.see(&stream, &f, 64, 48, state.as_deref(), task, note.as_deref()).map(|v| serde_json::to_value(v).unwrap()).map_err(es);
            se.push(us(t));
            let t = Instant::now();
            let links = nep::Links { atlas_state: state.as_deref(), task, note: note.as_deref() };
            let y = nep::see(&mut b, &stream, nep::Frame { gray: &f, width: 64, height: 48 }, links, 10).map(|v| serde_json::to_value(v).unwrap());
            sn.push(us(t));
            assert_eq!(y, x, "episodes see {i}");
            kept += usize::from(y.as_ref().is_ok_and(|v| v["kept"] == json!(true)));
        }
        for i in 0..n / 2 {
            let f = make(&mut r);
            let (radius, limit) = (r.below(17) as u32, 1 + r.below(20) as usize);
            let t = Instant::now();
            let x = e.recall(&f, 64, 48, radius, limit).map(|v| noat(serde_json::to_value(v).unwrap())).map_err(es);
            re_.push(us(t));
            let t = Instant::now();
            let y = nep::recall(&b, nep::Frame { gray: &f, width: 64, height: 48 }, radius, limit).map(|v| noat(serde_json::to_value(v).unwrap()));
            rn.push(us(t));
            assert_eq!(y, x, "episodes recall {i}");
        }
        for k in 0..4 {
            let s = format!("cam{k}");
            assert_eq!(nep::count(&b, &s).unwrap(), e.count(&s).unwrap(), "episodes count {s}");
        }
        // Sounds: 40 labels of 2-3 tones (1 s at 16 kHz); clips of 0.5 s cut from a label's tones with noise.
        let tones = |fs: &[u64], secs: f64, off: usize, noise: u64, r: &mut Rng| -> Vec<i16> {
            let n = (secs * 16_000.0) as usize;
            (0..n).map(|i| {
                let t = (i + off) as f64 / 16_000.0;
                let v: f64 = fs.iter().map(|f| (2.0 * std::f64::consts::PI * *f as f64 * t).sin()).sum::<f64>() * 6000.0;
                (v + (r.below(2 * noise + 1) as f64 - noise as f64)) as i16
            }).collect()
        };
        let mut labels: Vec<Vec<u64>> = Vec::new();
        let (mut ln, mut le, mut hn, mut he) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        for i in 0..40 {
            let fs: Vec<u64> = (0..2 + r.below(2)).map(|_| 200 + r.below(4800)).collect();
            let rate = if r.below(50) == 0 { 4_000 } else { 16_000 };
            let label = if r.below(50) == 0 { String::new() } else { format!("sound {i}") };
            let pcm = tones(&fs, 1.0, 0, 200, &mut r);
            let t = Instant::now();
            let x = e.learn_sound(&label, &pcm, rate).map_err(es);
            le.push(us(t));
            let t = Instant::now();
            let y = nep::learn_sound(&mut b, &label, &pcm, rate);
            ln.push(us(t));
            assert_eq!(y, x, "episodes learn {i}");
            labels.push(fs);
        }
        for i in 0..n / 4 {
            if i % 100 == 50 {
                let l = format!("sound {}", r.below(40));
                assert_eq!(nep::forget_sound(&mut b, &l), e.forget_sound(&l).map_err(es), "episodes forget {i}");
            }
            if i % 100 == 75 {
                let k = r.below(40) as usize;
                let pcm = tones(&labels[k], 1.0, 0, 100, &mut r);
                let l = format!("sound {k}");
                assert_eq!(nep::learn_sound(&mut b, &l, &pcm, 16_000), e.learn_sound(&l, &pcm, 16_000).map_err(es), "episodes relearn {i}");
            }
            let k = r.below(40) as usize;
            let pcm = tones(&labels[k], 0.5, r.below(6000) as usize, 1500, &mut r);
            let min = 0.3 + r.below(60) as f64 / 100.0;
            let t = Instant::now();
            let x = e.hear(&pcm, 16_000, min).map(|v| serde_json::to_value(v).unwrap()).map_err(es);
            he.push(us(t));
            let t = Instant::now();
            let y = nep::hear(&b, &pcm, 16_000, min).map(|v| serde_json::to_value(v).unwrap());
            hn.push(us(t));
            assert_eq!(y, x, "episodes hear {i}");
        }
        drop(b);
        let rb = Body::open(&dir.join("ep-body")).unwrap();
        for k in 0..4 {
            let s = format!("cam{k}");
            assert_eq!(nep::count(&rb, &s).unwrap(), e.count(&s).unwrap(), "episodes count after reopen {s}");
        }
        drop(rb);
        out.insert("episodes".into(), json!({
            "frames": n * 5, "kept": kept,
            "see_nxdb": pct(sn), "see_embodb": pct(se), "recall_nxdb": pct(rn), "recall_embodb": pct(re_),
            "learn_nxdb": pct(ln), "learn_embodb": pct(le), "hear_nxdb": pct(hn), "hear_embodb": pct(he),
            "bytes_nxdb": tree_bytes(&dir.join("ep-body")), "bytes_nxdb_trimmed": trimmed_bytes(&dir.join("ep-body")), "bytes_embodb": tree_bytes(&dir.join("ep.sqlite"))}));
    }
    // ------------------------------------------------------------------ wave 2: voice bank and singing score
    // (EMB-7 -> NXDB-58.7). Consents signed with seeded keys; every answer and refusal compared, f64 by value.
    if want("voice") {
        let mut b = mk_body(&dir.join("vx-body"));
        let e = emb::voice::VoiceBank::open(dir.join("vx.sqlite")).unwrap();
        let mut r = Rng(seed ^ 7);
        let hx = |v: &[u8]| v.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let keys: Vec<Ed25519KeyPair> = (0..12u8)
            .map(|k| { let mut sd = [0u8; 32]; sd[0] = k; sd[1..9].copy_from_slice(&seed.to_le_bytes()); Ed25519KeyPair::from_seed_unchecked(&sd).unwrap() })
            .collect();
        let uses_all = ["speech", "singing", "measure", "share"];
        let sine = |parts: &[(f64, f64)], r: &mut Rng| -> Vec<i16> {
            let mut v = Vec::new();
            for (hz, secs) in parts {
                for i in 0..(secs * 16_000.0) as usize {
                    v.push(((i as f64 * 2.0 * std::f64::consts::PI * hz / 16_000.0).sin() * 11_000.0 + (r.below(401) as f64 - 200.0)) as i16);
                }
            }
            v
        };
        let names = ["C3", "D3", "E3", "G3", "A3", "C4", "E4", "G4", "C5", "E5", "G5", "C6", "rest", "Bb4", "F#3"];
        let techs = ["sing", "hum", "whistle", "breath", "click"];
        let (mut an, mut ae, mut zn, mut ze, mut fnx, mut fe, mut mn, mut me) =
            (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
        let es7 = |x: emb::store::EmbError| x.0.to_string();
        for i in 0..n / 2 {
            let vid = format!("v{}", r.below(12));
            let kidx = vid[1..].parse::<usize>().unwrap();
            match r.below(10) {
                0..=1 => {
                    // Add or renew; sometimes forged, expired, widened or under another key.
                    let mut uses: Vec<String> = uses_all.iter().filter(|_| r.below(3) > 0).map(|u| u.to_string()).collect();
                    if uses.is_empty() { uses.push("measure".into()); }
                    let k = if r.below(15) == 0 { &keys[(kidx + 1) % 12] } else { &keys[kidx] };
                    let exp = if r.below(20) == 0 { 1_000 } else { 4_102_444_800_000 };
                    let mk = |c: &emb::voice::Consent| nvx::Consent { kind: c.kind.clone(), voice_id: c.voice_id.clone(), speaker: c.speaker.clone(), granted_to: c.granted_to.clone(), uses: c.uses.clone(), expires_ms: c.expires_ms, public_key: c.public_key.clone() };
                    let mut c = emb::voice::Consent { kind: emb::voice::CONSENT_KIND.into(), voice_id: vid.clone(), speaker: format!("speaker {kidx}"),
                        granted_to: "bench-pc".into(), uses, expires_ms: exp, public_key: hx(k.public_key().as_ref()) };
                    let sig = hx(k.sign(&c.signing_bytes()).as_ref());
                    if r.below(15) == 0 { c.uses.push("speech".into()); }
                    let nc = mk(&c);
                    assert_eq!(nc.signing_bytes(), c.signing_bytes(), "voice signing bytes {i}");
                    let t = Instant::now();
                    let x = e.add_voice(&c, &sig).map_err(es7);
                    ae.push(us(t));
                    let t = Instant::now();
                    let y = nvx::add_voice(&mut b, &nc, &sig);
                    an.push(us(t));
                    assert_eq!(y, x, "voice add {i}");
                }
                2..=3 => {
                    let parts: Vec<(f64, f64)> = (0..1 + r.below(3)).map(|_| (90.0 + r.below(500) as f64, 0.5)).collect();
                    let pcm = if r.below(20) == 0 { vec![0i16; 16_000] } else { sine(&parts, &mut r) };
                    let t = Instant::now();
                    let x = e.measure(&vid, &pcm, 16_000).map(|v| serde_json::to_value(v).unwrap()).map_err(es7);
                    me.push(us(t));
                    let t = Instant::now();
                    let y = nvx::measure(&mut b, &vid, &pcm, 16_000).map(|v| serde_json::to_value(v).unwrap());
                    mn.push(us(t));
                    assert_eq!(y, x, "voice measure {i}");
                }
                4..=6 => {
                    let lyrics = ["la", "-", "", "oh"];
                    let notes: Vec<Value> = (0..1 + r.below(40)).map(|_| {
                        let (p, bt, ly, tq) = (names[r.below(15) as usize], 0.25 + r.below(8) as f64 * 0.25, lyrics[r.below(4) as usize], techs[r.below(5) as usize]);
                        json!({"pitch": p, "beats": bt, "lyric": ly, "technique": tq, "vibrato": r.below(5) as f64 / 4.0, "glide": r.below(2) == 0})
                    }).collect();
                    let text = json!({"kind": "nexus-vox-score-v1", "tempo_bpm": 60 + r.below(120), "notes": notes}).to_string();
                    let (xs, ys) = (emb::voice::Score::parse(&text).unwrap(), nvx::Score::parse(&text).unwrap());
                    let t = Instant::now();
                    let x = e.fit(&vid, &xs).map(|v| serde_json::to_value(v).unwrap()).map_err(es7);
                    fe.push(us(t));
                    let t = Instant::now();
                    let y = nvx::fit(&b, &vid, &ys).map(|v| serde_json::to_value(v).unwrap());
                    fnx.push(us(t));
                    assert_eq!(y, x, "voice fit {i}");
                    if i % 25 == 0 {
                        same("voice timeline", &ys.timeline().unwrap(), &xs.timeline().unwrap());
                        same("voice contour", &ys.f0_contour(10.0).unwrap(), &xs.f0_contour(10.0).unwrap());
                        assert_eq!(ys.render_guide(16_000).unwrap(), xs.render_guide(16_000).unwrap(), "voice guide {i}");
                    }
                }
                7..=8 => {
                    let u = uses_all[r.below(4) as usize];
                    let t = Instant::now();
                    let x = e.authorize(&vid, u).map(|c| c.signing_bytes()).map_err(es7);
                    ze.push(us(t));
                    let t = Instant::now();
                    let y = nvx::authorize(&b, &vid, u).map(|c| c.signing_bytes());
                    zn.push(us(t));
                    assert_eq!(y, x, "voice authorize {i}");
                    same("voice get", &nvx::get(&b, &vid).map_err(|x| x), &e.get(&vid).map_err(es7));
                }
                _ => {
                    if r.below(4) == 0 {
                        assert_eq!(nvx::revoke(&mut b, &vid), e.revoke(&vid).map_err(es7), "voice revoke {i}");
                    }
                }
            }
        }
        drop(b);
        let rb = Body::open(&dir.join("vx-body")).unwrap();
        for k in 0..12 {
            let v = format!("v{k}");
            same("voice get after reopen", &nvx::get(&rb, &v), &e.get(&v).map_err(es7));
        }
        drop(rb);
        out.insert("voice".into(), json!({
            "add_nxdb": pct(an), "add_embodb": pct(ae), "authorize_nxdb": pct(zn), "authorize_embodb": pct(ze),
            "fit_nxdb": pct(fnx), "fit_embodb": pct(fe), "measure_nxdb": pct(mn), "measure_embodb": pct(me),
            "bytes_nxdb": tree_bytes(&dir.join("vx-body")), "bytes_nxdb_trimmed": trimmed_bytes(&dir.join("vx-body")), "bytes_embodb": tree_bytes(&dir.join("vx.sqlite"))}));
    }
    println!("{}", Value::Object(out));
}

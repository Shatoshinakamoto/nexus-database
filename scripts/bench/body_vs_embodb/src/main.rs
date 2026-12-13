//! File: scripts/bench/body_vs_embodb/src/main.rs
//!
//! Purpose: NXDB-58.0..58.2 measurement (plan section 2.16): the same embodied workloads on the NXDB body spine
//! (crates/nxdb/src/body*.rs) and on nexus-embodb (SQLite, crates/nexus-embodb in nexus-engine), with the same
//! inputs, in the same process, on the same drive. Both sides write durably on every call (NXDB: one journal line
//! + fdatasync; embodb: SQLite autocommit with its defaults, rollback journal + synchronous=FULL).
//!
//! Workloads: (A) a simulated app of N screens (3 children each, back edges, every 5th screen reachable by a flaky
//! shortcut): observe + record latency, state ids compared; (B) plans from the home screen to every screen, routes
//! compared step by step; (C) reopen + first plan; (D) picture states: M distinct frames inserted, then each seen
//! again (lookup + sighting), ids compared; (E) task ledger: T tasks with dependencies, started and finished in
//! ready order, checklists compared; (F) bytes on disk; (G) full verify.
//!
//! Output: one JSON object of numbers (no screen text, no task text) on stdout.
//! Usage: body-vs-embodb --dir NEW_SCRATCH_DIR [--screens N] [--pix M] [--tasks T] [--seed S]
//! Security: writes only inside the new scratch folder it creates (refuses an existing one); no network.

use std::path::Path;
use std::time::Instant;

use nexus_embodb::atlas::{Action as EAction, Atlas as EAtlas, UiNode as ENode};
use nexus_embodb::ledger::Ledger as ELedger;
use nxdb::body::Body;
use nxdb::body_atlas::{Action as NAction, UiNode as NNode};
use serde_json::{json, Value};

/// Latency summary in microseconds.
fn summary(mut v: Vec<f64>) -> Value {
    if v.is_empty() {
        return json!(null);
    }
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let q = |p: f64| v[((v.len() - 1) as f64 * p).round() as usize];
    let mean = v.iter().sum::<f64>() / v.len() as f64;
    json!({"n": v.len(), "p50_us": q(0.5), "p90_us": q(0.9), "p99_us": q(0.99), "max_us": v[v.len() - 1],
           "mean_us": mean, "total_s": v.iter().sum::<f64>() / 1e6})
}

fn us(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1e6
}

/// xorshift64*: deterministic test data (not security relevant).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
}

/// `i` written in letters (a, b, ..., z, ba, bb, ...): names are digit-masked by both atlases, so screens must
/// differ in letters to be different states.
fn letters(mut i: usize) -> String {
    let mut s = Vec::new();
    loop {
        s.push(b'a' + (i % 26) as u8);
        i /= 26;
        if i == 0 {
            break;
        }
    }
    s.reverse();
    String::from_utf8(s).unwrap()
}

/// Screen `i` of the simulated app as JSON (both crates deserialize the same tree).
fn screen(i: usize) -> Value {
    json!({"role": "window", "name": format!("Screen {}", letters(i)),
           "children": [{"role": "button", "name": format!("Open {}", letters(i * 7 + 3))},
                        {"role": "group", "name": "Navigation",
                         "children": [{"role": "button", "name": "Back"}]}]})
}

fn dir_bytes(d: &Path) -> u64 {
    std::fs::read_dir(d)
        .map(|r| {
            r.flatten()
                .filter_map(|e| e.metadata().ok())
                .filter(|m| m.is_file())
                .map(|m| m.len())
                .sum()
        })
        .unwrap_or(0)
}

fn file_bytes(p: &Path) -> u64 {
    std::fs::metadata(p).map_or(0, |m| m.len())
}

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let root = std::path::PathBuf::from(arg(&args, "--dir").expect("--dir NEW_SCRATCH_DIR"));
    let n: usize = arg(&args, "--screens").map_or(1000, |v| v.parse().unwrap());
    let m: usize = arg(&args, "--pix").map_or(1000, |v| v.parse().unwrap());
    let tasks: usize = arg(&args, "--tasks").map_or(500, |v| v.parse().unwrap());
    let seed: u64 = arg(&args, "--seed").map_or(58, |v| v.parse().unwrap());
    // SECURITY: never write into a folder that already exists (no clobbering of someone else's files).
    std::fs::create_dir(&root).expect("--dir must be a new folder");
    let nd = root.join("nxdb-body");
    let ea = root.join("embodb.atlas");
    let el = root.join("embodb.ledger");
    let mut out = serde_json::Map::new();
    out.insert(
        "config".into(),
        json!({"screens": n, "pix": m, "tasks": tasks, "seed": seed}),
    );

    // ------------------------------------------------------------------ (A) simulated app: observe + record
    let mut body = Body::create(&nd).unwrap();
    let emb = EAtlas::open(&ea).unwrap();
    let (mut n_obs, mut e_obs) = (Vec::new(), Vec::new());
    let mut ids = Vec::with_capacity(n);
    let mut id_mismatch = 0usize;
    for i in 0..n {
        let v = screen(i);
        let nt: NNode = serde_json::from_value(v.clone()).unwrap();
        let et: ENode = serde_json::from_value(v).unwrap();
        let t = Instant::now();
        let a = body.observe_tree("sim", &nt).unwrap();
        n_obs.push(us(t));
        let t = Instant::now();
        let b = emb.observe_tree("sim", &et).unwrap();
        e_obs.push(us(t));
        id_mismatch += usize::from(a.id != b.id);
        ids.push(a.id);
    }
    let distinct = ids.iter().collect::<std::collections::HashSet<_>>().len();
    // Edges: tree children (ok), back (ok), every 7th child edge also failed once, every 5th screen reachable from
    // home by a flaky shortcut (1 ok, 3 fails) so plans must weigh reliability.
    let mut edges: Vec<(usize, String, String, usize, bool)> = Vec::new();
    for i in 0..n {
        for k in 1..=3 {
            let c = 3 * i + k;
            if c < n {
                edges.push((i, "click".into(), format!("button:to{c}"), c, true));
                edges.push((c, "click".into(), "button:Back".into(), i, true));
                if c % 7 == 0 {
                    edges.push((i, "click".into(), format!("button:to{c}"), c, false));
                }
            }
        }
        if i > 0 && i % 5 == 0 {
            edges.push((0, "key".into(), format!("ctrl+{i}"), i, true));
            for _ in 0..3 {
                edges.push((0, "key".into(), format!("ctrl+{i}"), i, false));
            }
        }
    }
    let (mut n_rec, mut e_rec) = (Vec::new(), Vec::new());
    for (f, kind, target, to, ok) in &edges {
        let na = NAction {
            kind: kind.clone(),
            target: target.clone(),
        };
        let ea_ = EAction {
            kind: kind.clone(),
            target: target.clone(),
        };
        let t = Instant::now();
        body.record(&ids[*f], &na, &ids[*to], *ok).unwrap();
        n_rec.push(us(t));
        let t = Instant::now();
        emb.record(&ids[*f], &ea_, &ids[*to], *ok).unwrap();
        e_rec.push(us(t));
    }
    out.insert(
        "A_write".into(),
        json!({"distinct_states": distinct, "state_id_mismatches": id_mismatch, "edges_recorded": edges.len(),
               "nxdb_observe": summary(n_obs), "embodb_observe": summary(e_obs),
               "nxdb_record": summary(n_rec), "embodb_record": summary(e_rec)}),
    );

    // ------------------------------------------------------------------ (B) plans: same routes, latency
    let (mut n_plan, mut e_plan) = (Vec::new(), Vec::new());
    let (mut same, mut differ, mut steps_total) = (0usize, 0usize, 0usize);
    let mut rng = Rng(seed);
    // Home to up to 1,000 evenly spread screens, plus 1,000 random pairs (embodb plans get slow on big atlases).
    let step = ((n - 1) / 1000).max(1);
    let mut pairs: Vec<(usize, usize)> = (1..n).step_by(step).take(1000).map(|g| (0, g)).collect();
    for _ in 0..n.min(1000) {
        pairs.push(((rng.next() % n as u64) as usize, (rng.next() % n as u64) as usize));
    }
    for &(f, g) in &pairs {
        let t = Instant::now();
        let a = body.atlas().plan(&ids[f], &ids[g], 0.2).unwrap();
        n_plan.push(us(t));
        let t = Instant::now();
        let b = emb.plan(&ids[f], &ids[g], 0.2).unwrap();
        e_plan.push(us(t));
        let key_a = a.as_ref().map(|r| {
            r.steps
                .iter()
                .map(|s| (s.from.clone(), s.action.key().unwrap(), s.to.clone()))
                .collect::<Vec<_>>()
        });
        let key_b = b.as_ref().map(|r| {
            r.steps
                .iter()
                .map(|s| (s.from.clone(), s.action.key().unwrap(), s.to.clone()))
                .collect::<Vec<_>>()
        });
        let prob_ok = match (&a, &b) {
            (Some(x), Some(y)) => (x.probability - y.probability).abs() < 1e-9,
            (None, None) => true,
            _ => false,
        };
        if key_a == key_b && prob_ok {
            same += 1;
        } else {
            differ += 1;
        }
        steps_total += key_a.map_or(0, |k| k.len());
    }
    out.insert(
        "B_plan".into(),
        json!({"plans": pairs.len(), "identical_routes": same, "different_routes": differ, "steps_total": steps_total,
               "nxdb": summary(n_plan), "embodb": summary(e_plan)}),
    );

    // ------------------------------------------------------------------ (C) reopen + first plan
    let tail = body.status().tail_records;
    drop(body);
    drop(emb);
    let goal = n - 1;
    let t = Instant::now();
    let b2 = Body::open(&nd).unwrap();
    let _ = b2.atlas().plan(&ids[0], &ids[goal], 0.2).unwrap();
    let n_open_tail = us(t);
    drop(b2);
    let mut bw = Body::open_rw(&nd).unwrap();
    bw.fold().unwrap();
    drop(bw);
    let t = Instant::now();
    let b2 = Body::open(&nd).unwrap();
    let _ = b2.atlas().plan(&ids[0], &ids[goal], 0.2).unwrap();
    let n_open_folded = us(t);
    drop(b2);
    let t = Instant::now();
    let e2 = EAtlas::open(&ea).unwrap();
    let _ = e2.plan(&ids[0], &ids[goal], 0.2).unwrap();
    let e_open = us(t);
    drop(e2);
    out.insert(
        "C_open_plus_first_plan".into(),
        json!({"nxdb_tail_records_replayed": tail, "nxdb_open_replay_us": n_open_tail,
               "nxdb_open_folded_us": n_open_folded, "embodb_open_us": e_open}),
    );

    // ------------------------------------------------------------------ (D) picture states
    let mut body = Body::open_rw(&nd).unwrap();
    let emb = EAtlas::open(&ea).unwrap();
    let (w, h) = (18usize, 16usize);
    let frames: Vec<Vec<u8>> = (0..m)
        .map(|_| (0..w * h).map(|_| (rng.next() >> 56) as u8).collect())
        .collect();
    let (mut n_ins, mut e_ins, mut n_see, mut e_see, mut n_lookup) = (vec![], vec![], vec![], vec![], vec![]);
    let (mut pix_mismatch, mut matched_again) = (0usize, 0usize);
    let mut pix_ids = Vec::with_capacity(m);
    for f in &frames {
        let t = Instant::now();
        let a = body.observe_pixels("game", f, w, h).unwrap();
        n_ins.push(us(t));
        let t = Instant::now();
        let b = emb.observe_pixels("game", f, w, h).unwrap();
        e_ins.push(us(t));
        pix_mismatch += usize::from(a.id != b.id);
        pix_ids.push(a.id);
    }
    for (i, f) in frames.iter().enumerate() {
        // Same screen again with a little noise (one pixel brighter): the nearest state within the radius.
        let mut g = f.clone();
        g[(i * 31) % (w * h)] = g[(i * 31) % (w * h)].saturating_add(3);
        let hsh = nxdb::body_atlas::dhash(&g, w, h).unwrap();
        let t = Instant::now();
        let _ = body.atlas().pixel_id("game", hsh).unwrap();
        n_lookup.push(us(t));
        let t = Instant::now();
        let a = body.observe_pixels("game", &g, w, h).unwrap();
        n_see.push(us(t));
        let t = Instant::now();
        let b = emb.observe_pixels("game", &g, w, h).unwrap();
        e_see.push(us(t));
        pix_mismatch += usize::from(a.id != b.id);
        matched_again += usize::from(a.id == pix_ids[i]);
    }
    let pix_distinct = pix_ids.iter().collect::<std::collections::HashSet<_>>().len();
    out.insert(
        "D_pixels".into(),
        json!({"frames": m, "distinct_states": pix_distinct, "id_mismatches": pix_mismatch,
               "seen_again_as_same_state": matched_again,
               "nxdb_observe_new": summary(n_ins), "embodb_observe_new": summary(e_ins),
               "nxdb_observe_again": summary(n_see), "embodb_observe_again": summary(e_see),
               "nxdb_lookup_only": summary(n_lookup)}),
    );

    // ------------------------------------------------------------------ (E) task ledger
    let led = ELedger::open(&el).unwrap();
    let (mut n_add, mut e_add, mut n_dep, mut e_dep) = (vec![], vec![], vec![], vec![]);
    let (mut n_start, mut e_start, mut n_fin, mut e_fin) = (vec![], vec![], vec![], vec![]);
    let mut parent: Option<(u64, i64)> = None;
    for i in 0..tasks {
        // Every 10th task opens a new group; the others are its children; every 3rd child needs the one before.
        let title = format!("task {i}");
        if i % 10 == 0 {
            let t = Instant::now();
            let a = body.task_add(None, &title, None, 2).unwrap();
            n_add.push(us(t));
            let t = Instant::now();
            let b = led.add(None, &title, None, 2).unwrap();
            e_add.push(us(t));
            assert_eq!(a as i64, b);
            parent = Some((a, b));
        } else {
            let (pa, pb) = parent.unwrap();
            let t = Instant::now();
            let a = body.task_add(Some(pa), &title, Some("check"), 2).unwrap();
            n_add.push(us(t));
            let t = Instant::now();
            let b = led.add(Some(pb), &title, Some("check"), 2).unwrap();
            e_add.push(us(t));
            assert_eq!(a as i64, b);
            if i % 3 == 0 && i % 10 != 1 {
                let t = Instant::now();
                body.task_dep(a, a - 1).unwrap();
                n_dep.push(us(t));
                let t = Instant::now();
                led.add_dep(b, b - 1).unwrap();
                e_dep.push(us(t));
            }
        }
    }
    let mut k = 0usize;
    loop {
        let ra: Vec<u64> = body.ledger().next_ready(1).iter().map(|t| t.id).collect();
        let rb: Vec<i64> = led.next_ready(1).unwrap().iter().map(|t| t.id).collect();
        assert_eq!(ra.iter().map(|&x| x as i64).collect::<Vec<_>>(), rb, "same next step");
        let Some(&id) = ra.first() else { break };
        let ok = k % 11 != 5; // some first tries fail, then retry
        let t = Instant::now();
        let la = body.task_start(id, 60_000).unwrap();
        n_start.push(us(t));
        let t = Instant::now();
        let lb = led.start(id as i64, 60_000).unwrap();
        e_start.push(us(t));
        let t = Instant::now();
        body.task_finish(id, &la.token, ok, "r").unwrap();
        n_fin.push(us(t));
        let t = Instant::now();
        led.finish(id as i64, &lb.token, ok, "r").unwrap();
        e_fin.push(us(t));
        k += 1;
    }
    let same_checklist = body.ledger().render_checklist() == led.render_checklist().unwrap();
    out.insert(
        "E_ledger".into(),
        json!({"tasks": tasks, "steps_run": k, "same_checklist": same_checklist,
               "nxdb_add": summary(n_add), "embodb_add": summary(e_add),
               "nxdb_dep": summary(n_dep), "embodb_dep": summary(e_dep),
               "nxdb_start": summary(n_start), "embodb_start": summary(e_start),
               "nxdb_finish": summary(n_fin), "embodb_finish": summary(e_fin)}),
    );

    // ------------------------------------------------------------------ (F) bytes, (G) verify
    let seq = body.status().seq;
    body.fold().unwrap();
    drop(body);
    let t = Instant::now();
    let v = Body::verify(&nd).unwrap();
    let n_verify = us(t);
    let t = Instant::now();
    let chain = led.verify_chain().unwrap();
    let e_verify = us(t);
    drop(led);
    drop(emb);
    out.insert(
        "F_bytes".into(),
        json!({"nxdb_folder": dir_bytes(&nd), "nxdb_checkpoint": file_bytes(&nd.join("body.nxdbp")),
               "nxdb_journal": file_bytes(&nd.join("body-00000000000000000000.journal")),
               "embodb_atlas": file_bytes(&ea), "embodb_ledger": file_bytes(&el), "nxdb_records": seq}),
    );
    out.insert(
        "G_verify".into(),
        json!({"nxdb_full_verify_us": n_verify, "nxdb_records_checked": v.records,
               "nxdb_checkpoint_matches": v.checkpoint_matches,
               "embodb_ledger_chain_us": e_verify, "embodb_ledger_events": chain,
               "embodb_atlas_has_chain": false}),
    );
    println!("{}", serde_json::to_string_pretty(&Value::Object(out)).unwrap());
}

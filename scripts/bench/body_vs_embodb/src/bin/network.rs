// =============================================================================
// File: scripts/bench/body_vs_embodb/src/bin/network.rs
// Purpose: Speed, accuracy and resource use of the NXDB-58 network records: body directory (W2), pack consensus (W3),
//          witnessed finish (W5) and reputation (W13). nexus-embodb has none of these; the accuracy section compares
//          the consensus rule with the position-by-position rule of the P2P-AI gateway (embodied_consensus.go),
//          rebuilt here from its source. Results: docs/research/nxdb58-network-records.md.
// Inputs:  --seed N, --dir NEW-FOLDER (removed at the end), --bodies, --packs, --outcomes, --trials.
// Outputs: one JSON object on stdout.
// Security: a test harness only (never shipped); synthetic data, keys derived from counters (never real keys).
// Dependencies: nxdb (path), ring, serde_json.
// =============================================================================

use nxdb::body::Body;
use nxdb::body_directory::{self as bd, Directory, Offer, Query};
use nxdb::body_done::{CriterionRule, DoneSpec};
use nxdb::body_pack::{self, Head, Pack, SegmentRef, FORMAT_V1, MERKLE_SCHEME};
use nxdb::body_receipts::{record_at, Action};
use nxdb::body_schema::{DisplayInfo, HardwareProfile};
use nxdb::body_witness::{self as bw, Criterion, Statement};
use nxdb::serve_consensus::{agreed_list, Index, Kind};
use nxdb::{body_reputation as rep, serve_packs, sign};
use ring::digest::{digest, SHA256};
use ring::signature::Ed25519KeyPair;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

const T: i64 = 1_766_000_000_000;

/// xorshift64*: deterministic test data (not security relevant).
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        ((self.next() >> 11) % n as u64) as usize
    }
    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn sha(b: &[u8]) -> [u8; 32] {
    digest(&SHA256, b).as_ref().try_into().unwrap()
}
fn key(n: usize) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&sha(format!("bench-{n}").as_bytes())).unwrap()
}
fn arg(name: &str) -> Option<String> {
    let a: Vec<String> = std::env::args().collect();
    a.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}
fn num(name: &str, default: usize) -> usize {
    arg(name).map_or(default, |v| v.parse().expect("number"))
}
fn rss_kb() -> u64 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    s.lines()
        .find_map(|l| l.strip_prefix("VmRSS:"))
        .and_then(|l| l.trim().trim_end_matches(" kB").parse().ok())
        .unwrap_or(0)
}
fn du(p: &Path) -> u64 {
    std::fs::read_dir(p).map_or(0, |d| {
        d.flatten()
            .map(|e| match e.metadata() {
                Ok(m) if m.is_dir() => du(&e.path()),
                Ok(m) => m.len(),
                Err(_) => 0,
            })
            .sum()
    })
}
/// p50 / p99 in microseconds.
fn pct(mut v: Vec<f64>) -> Value {
    v.sort_by(f64::total_cmp);
    let at = |q: f64| (v[((v.len() - 1) as f64 * q) as usize] * 10.0).round() / 10.0;
    json!({"n": v.len(), "p50_us": at(0.5), "p99_us": at(0.99)})
}
fn timed<R>(v: &mut Vec<f64>, f: impl FnOnce() -> R) -> R {
    let t = Instant::now();
    let r = f();
    v.push(t.elapsed().as_secs_f64() * 1e6);
    r
}
fn ms(t: Instant) -> f64 {
    (t.elapsed().as_secs_f64() * 1e4).round() / 10.0
}

fn directory(root: &Path, n: usize, r: &mut Rng) -> Value {
    let profile = HardwareProfile {
        name: "desk".into(),
        displays: vec![DisplayInfo {
            id: "a".into(),
            width: 2560,
            height: 1440,
            dpi_scale: 1.0,
            primary: true,
        }],
        has_keyboard: true,
        has_mouse: true,
        has_touch: false,
        has_mic: true,
        has_camera: false,
        has_speakers: true,
        gpu_name: None,
        gpu_display_safe: false,
    };
    let mut apps_of = Vec::new();
    let adverts: Vec<_> = (0..n)
        .map(|i| {
            let mut apps: Vec<String> = (0..4).map(|_| format!("app{}:{}", r.below(200), 2024 + r.below(3))).collect();
            apps.sort();
            apps.dedup();
            let o = Offer {
                os: ["windows:11", "linux", "macos:15"][r.below(3)].into(),
                capabilities: vec!["desktop.app".into()],
                apps: apps.clone(),
                sandboxes: vec![["vm", "container"][r.below(2)].into()],
                devices: Vec::new(),
                witness: r.chance(30),
            };
            let k = key(i);
            apps_of.push((sign::public_key_hex(&k), o.os.clone(), apps));
            bd::build(&profile, &o, &k, T, bd::MAX_TTL_MS).unwrap()
        })
        .collect();
    let dir = root.join("directory");
    let rss0 = rss_kb();
    let mut d = Directory::open(&dir).unwrap();
    let mut put = Vec::new();
    for a in &adverts {
        timed(&mut put, || d.put(a, T)).unwrap();
    }
    let rss = rss_kb() - rss0;
    let (mut find, mut wrong) = (Vec::new(), 0);
    for _ in 0..500 {
        let app = format!("app{}", r.below(200));
        let q = Query {
            app: Some(&app),
            os: Some("windows"),
            ..Default::default()
        };
        let got: Vec<String> = timed(&mut find, || {
            d.find(&q, None, 200, T).unwrap().iter().map(|l| l.advert.node_key.clone()).collect()
        });
        let mut want: Vec<String> = apps_of
            .iter()
            .filter(|(_, os, a)| os == "windows:11" && a.iter().any(|x| x.split(':').next() == Some(&app)))
            .map(|(k, ..)| k.clone())
            .collect();
        want.sort();
        wrong += usize::from(got != want);
    }
    drop(d);
    let t = Instant::now();
    let d = Directory::open(&dir).unwrap();
    let open = ms(t);
    drop(d);
    json!({"machines": n, "put": pct(put), "find": pct(find), "wrong_answers": wrong, "reopen_and_verify_ms": open,
        "disk_bytes": du(&dir), "advert_bytes": adverts.iter().map(|a| a.advert.len() + a.sig.len()).sum::<usize>(),
        "rss_kb": rss})
}

fn skills_pack(k: &Ed25519KeyPair, skills: &[(String, Vec<String>)]) -> Vec<u8> {
    let rows: Vec<Value> = skills
        .iter()
        .map(|(name, steps)| {
            let steps: Vec<Value> = steps
                .iter()
                .enumerate()
                .map(|(i, t)| {
                    json!({"action": {"kind": "click", "target": t}, "expect_from": format!("s{i}"),
                    "expect_to": format!("s{}", i + 1), "param": null})
                })
                .collect();
            json!({"sha256": "0".repeat(64), "skill": {"app": "app", "goal_state": "g", "name": name,
                "kind": "nexus-embodb-skill-v1", "params": [], "start_state": "s0", "steps": steps}})
        })
        .collect();
    let text = json!({ "skills": rows }).to_string();
    let h = sha(text.as_bytes());
    let head = serde_json::to_string(&Head {
        format: FORMAT_V1.into(),
        created_at: T,
        apps: vec!["app".into()],
        segments: vec![SegmentRef {
            name: "skills".into(),
            bytes: text.len() as u64,
            sha256: hex(&h),
        }],
        merkle_scheme: MERKLE_SCHEME.into(),
        merkle_root: hex(&body_pack::merkle_root(&[("skills".into(), h)])),
        app_fps: Vec::new(),
    })
    .unwrap();
    serde_json::to_vec(&Pack {
        public_key: sign::public_key_hex(k),
        signature: hex(k.sign(head.as_bytes()).as_ref()),
        head,
        segments: [("skills".to_string(), text)].into(),
        pq_alg: None,
        pq_public_key: None,
        pq_signature: None,
    })
    .unwrap()
}

/// `n` packs of 20 skills each, drawn from 100 names; one pack in ten holds a variant.
fn consensus(root: &Path, n: usize, r: &mut Rng) -> Value {
    for i in 0..n {
        let from = r.below(100);
        let skills: Vec<_> = (0..20)
            .map(|j| {
                let s = (from + j) % 100;
                let mut steps: Vec<String> = (0..4 + s % 8).map(|x| format!("button:S{s}x{x}")).collect();
                if r.chance(10) {
                    steps.push(format!("button:Extra{}", r.below(3)));
                }
                (format!("skill{s}"), steps)
            })
            .collect();
        serve_packs::publish(root, &skills_pack(&key(i), &skills), Default::default()).unwrap();
    }
    // The index's memory is read in a fresh process: this one still holds freed memory from publishing.
    let me = std::env::current_exe().unwrap();
    let child = std::process::Command::new(me).arg("--index").arg(root).output().unwrap();
    let rss: u64 = String::from_utf8_lossy(&child.stdout).trim().parse().unwrap();
    let mut ix = Index::default();
    let t = Instant::now();
    let got = ix.consensus(root, Kind::Skills, None, None, 5).unwrap();
    let cold = ms(t);
    let (mut all, mut one) = (Vec::new(), Vec::new());
    for i in 0..60 {
        timed(&mut all, || ix.consensus(root, Kind::Skills, None, None, 5)).unwrap();
        let name = format!("skill{}", i % 100);
        timed(&mut one, || ix.consensus(root, Kind::Skills, Some("app"), Some(&name), 5)).unwrap();
    }
    serve_packs::publish(root, &skills_pack(&key(n), &[("skill1".into(), vec!["a".into()])]), Default::default()).unwrap();
    let mut add = Vec::new();
    timed(&mut add, || ix.consensus(root, Kind::Skills, None, None, 5)).unwrap();
    json!({"packs": n, "entries": got.len(), "agreed": got.iter().filter(|e| e.agreed).count(), "cold_ms": cold,
        "warm_all": pct(all), "warm_one_skill": pct(one), "after_one_new_pack_us": add[0].round(),
        "pack_folder_bytes": du(&serve_packs::dir(root)), "index_rss_kb": rss})
}

/// The gateway's rule: most common step per position (missing positions do not vote), agreed = every position >= k.
fn gateway_rule(lists: &[&[u32]], k: usize) -> (Vec<u32>, bool) {
    let len = lists.iter().map(|l| l.len()).max().unwrap_or(0);
    let mut agreed = true;
    let out = (0..len)
        .map(|i| {
            let mut c: BTreeMap<u32, usize> = BTreeMap::new();
            for l in lists {
                if let Some(s) = l.get(i) {
                    *c.entry(*s).or_default() += 1;
                }
            }
            let top = *c.values().max().unwrap();
            agreed &= top >= k;
            *c.iter().find(|(_, n)| **n == top).unwrap().0
        })
        .collect();
    (out, agreed)
}

/// Simulated publishers of one skill: each has the usual route, a second route (20 %), or a slip (`noise` %): one step
/// changed, dropped, or a step added at the end.
fn accuracy(trials: usize, noise: usize, r: &mut Rng) -> Value {
    let k = 5;
    // [real agreements, found by the rule, false agreements, shown list = the usual route] per rule.
    let (mut real, mut g, mut n) = (0, [0usize; 3], [0usize; 3]);
    for _ in 0..trials {
        let usual: Vec<u32> = (0..3 + r.below(8)).map(|_| r.below(50) as u32).collect();
        let mut second = usual.clone();
        let at = r.below(second.len());
        second[at] = 100 + r.below(50) as u32;
        let mut lists: Vec<Vec<u32>> = (0..5 + r.below(8))
            .map(|_| {
                let mut l = if r.chance(20) { second.clone() } else { usual.clone() };
                if r.chance(noise) {
                    let i = r.below(l.len());
                    match r.below(3) {
                        0 => l[i] = 200 + r.below(50) as u32,
                        1 => {
                            l.remove(i);
                        }
                        _ => l.push(200 + r.below(50) as u32),
                    }
                }
                l
            })
            .collect();
        lists.sort();
        let v: Vec<&[u32]> = lists.iter().map(Vec::as_slice).collect();
        let count = |l: &[u32]| v.iter().filter(|x| **x == l).count();
        let shared = v.iter().any(|l| count(l) >= k);
        real += usize::from(shared);
        let (gl, ga) = gateway_rule(&v, k);
        let nl = agreed_list(&v, k);
        let na = count(&nl) >= k;
        for (a, l, said) in [(&mut g, &gl, ga), (&mut n, &nl, na)] {
            let true_agreement = said && count(l) >= k;
            a[0] += usize::from(true_agreement);
            a[1] += usize::from(said && !true_agreement);
            a[2] += usize::from(*l == usual);
        }
    }
    let row = |a: [usize; 3]| json!({"agreements_found": a[0], "false_agreements": a[1], "shows_the_usual_route": a[2]});
    json!({"slip_percent": noise, "skills": trials, "real_agreements": real, "gateway_rule": row(g), "nxdb_rule": row(n)})
}

fn statement(task: usize, receipt: &str) -> Statement {
    Statement {
        task: format!("ht_{task:016x}"),
        receipt: receipt.into(),
        criterion: Criterion {
            kind: "page_contains".into(),
            url: "https://example.org/status".into(),
            value: "saved".into(),
        },
        verdict: "confirmed".into(),
    }
}

fn witnessed(root: &Path, n: usize) -> Value {
    let mut b = Body::create(&root.join("body")).unwrap();
    let (me, w) = (key(1), key(2));
    for (t, extra) in [("plain", None), ("seen", Some(sign::public_key_hex(&w)))] {
        let mut rules = vec![CriterionRule::CommandExitZero];
        rules.extend(extra.map(|k| CriterionRule::Witnessed { keys: vec![k], min: 1 }));
        b.done_register(&DoneSpec {
            task_type: t.into(),
            rules,
        })
        .unwrap();
    }
    let (mut attach, mut plain, mut seen, mut refused) = (Vec::new(), Vec::new(), Vec::new(), 0);
    for i in 0..2 * n {
        let ty = ["plain", "seen"][i % 2];
        let id = b.task_add_typed(None, "t", None, 3, Some(ty)).unwrap();
        let l = b.task_start(id, 600_000).unwrap();
        let a = Action {
            day: "2026-12-22",
            task_id: Some(id as i64),
            effector: "ui",
            action: "save",
            target: "Report",
            outcome: "ok",
            artifact_sha256: None,
        };
        let r = record_at(&mut b, &me, &a, T + i as i64).unwrap();
        let ok = json!({"exit_code": 0});
        if ty == "seen" {
            refused += usize::from(b.task_finish_checked(id, &l.token, None, &ok).is_err());
            let v = bw::sign(&w, statement(i, &r.receipt_hash)).unwrap();
            timed(&mut attach, || bw::attach(&mut b, i as i64 + 1, &v)).unwrap();
            timed(&mut seen, || b.task_finish_checked(id, &l.token, None, &ok)).unwrap();
        } else {
            timed(&mut plain, || b.task_finish_checked(id, &l.token, None, &ok)).unwrap();
        }
    }
    json!({"attach": pct(attach), "finish_without_witness_rule": pct(plain), "finish_with_witness_rule": pct(seen),
        "unwitnessed_finishes_refused": format!("{refused}/{n}")})
}

fn reputation(root: &Path, n: usize, r: &mut Rng) -> Value {
    let dir = root.join("book");
    let mut b = Body::create(&dir).unwrap();
    let nodes: Vec<String> = (0..8).map(|i| sign::public_key_hex(&key(i))).collect();
    let (mut rec, mut log, mut read) = (Vec::new(), Vec::new(), Vec::new());
    let mut want: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    for i in 0..n {
        let node = &nodes[i % 8];
        let task = format!("ht_{i:016x}");
        let d = sha(&i.to_le_bytes());
        let done = !r.chance(10);
        timed(&mut rec, || rep::record(&mut b, node, &task, done.then(|| hex(&d)).as_deref(), T, T)).unwrap();
        let e = want.entry(node).or_default();
        e.0 += 1;
        if done && r.chance(80) {
            let root = nxdb::serve_witness::merkle_root(&[d]);
            timed(&mut log, || rep::prove_logged(&mut b, node, &task, 0, 1, &root, &[])).unwrap();
            if r.chance(5) {
                rep::dispute(&mut b, node, &task, "other", T).unwrap();
            } else {
                e.1 += 1;
            }
        }
    }
    let mut wrong = 0;
    for i in 0..400 {
        let p = timed(&mut read, || rep::reputation(&b, &nodes[i % 8])).unwrap();
        wrong += usize::from((p.tasks, p.good) != want[nodes[i % 8].as_str()]);
    }
    drop(b);
    let t = Instant::now();
    let b = Body::open(&dir).unwrap();
    rep::reputation(&b, &nodes[0]).unwrap();
    json!({"outcomes": n, "per_machine": n / 8, "record": pct(rec), "log_proof": pct(log), "read_score": pct(read),
        "wrong_answers": wrong, "reopen_and_first_score_ms": ms(t), "disk_bytes": du(&dir)})
}

fn main() {
    if let Some(root) = arg("--index") {
        // Child mode of `consensus`: resident memory added by building the index, in KiB.
        let (rss0, mut ix) = (rss_kb(), Index::default());
        ix.consensus(Path::new(&root), Kind::Skills, None, None, 5).unwrap();
        println!("{}", rss_kb() - rss0);
        return;
    }
    let seed = num("--seed", 59);
    let root = PathBuf::from(arg("--dir").expect("--dir NEW-FOLDER"));
    std::fs::create_dir(&root).expect("--dir must be a new folder");
    let mut r = Rng(seed as u64 * 0x9e37_79b9 + 1);
    let acc: Vec<Value> = [0, 10, 25, 50].map(|n| accuracy(num("--trials", 20_000), n, &mut r)).into();
    let out = json!({
        "seed": seed,
        "directory": directory(&root, num("--bodies", bd::MAX_BODIES), &mut r),
        "consensus": consensus(&root, num("--packs", 2_000), &mut r),
        "consensus_accuracy": acc,
        "witnessed_finish": witnessed(&root, 300),
        "reputation": reputation(&root, num("--outcomes", rep::MAX_PER_NODE * 8), &mut r),
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
    std::fs::remove_dir_all(&root).unwrap();
}

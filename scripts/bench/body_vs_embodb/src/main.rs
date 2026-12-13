//! File: scripts/bench/body_vs_embodb/src/main.rs
//!
//! Purpose: NXDB-58.0..58.10 measurement (plan section 2.16): the same embodied workloads on the NXDB body spine
//! (crates/nxdb/src/body*.rs) and on nexus-embodb (SQLite, crates/nexus-embodb in nexus-engine), with the same
//! inputs, in the same process, on the same drive. Both sides write durably on every call (NXDB: one journal line
//! + fdatasync; embodb: SQLite autocommit with its defaults, rollback journal + synchronous=FULL).
//!
//! Workloads: (A) a simulated app of N screens (3 children each, back edges, every 5th screen reachable by a flaky
//! shortcut): observe + record latency, state ids compared; (B) plans from the home screen to every screen, routes
//! compared step by step; (C) reopen + first plan; (D) picture states: M distinct frames inserted, then each seen
//! again (lookup + sighting), ids compared; (E) task ledger: T tasks with dependencies, started and finished in
//! ready order, checklists compared; (F) bytes on disk; (G) full verify; (H, NXDB-58.3, with --code-tree) the code
//! graph: a copy of a source tree indexed by both, every file's outline and a sample of references compared, reopen,
//! outline / find / refs / read latency, replace + undo of random symbols (journaled on both sides), bytes;
//! (I, NXDB-58.4, with --mcp ROUNDS) the MCP servers: the same JSON-RPC tool calls (observe, record, plan, task
//! add / next / start / finish / status, code find / read / replace / undo) sent to `nxdb mcp`'s server and to
//! `nexus-embodb mcp`'s server in process, per-tool latency of the whole call (parse, validate, act, answer),
//! answers compared; (J, NXDB-58.5, with --skills CHAINS) skills: CHAINS proven routes of 8 steps (every third a
//! `type` step) recorded on both atlases, compiled into skills, each run once to the goal (every tenth diverges at
//! its second step and gets a replan), exported, cross-imported (embodb export into NXDB and back), reopened;
//! compiled skills, run statuses, replans and export digests compared, latency per call, bytes; (K, NXDB-58.10,
//! with --competence OUTCOMES) competence: OUTCOMES weighted outcomes over 200 domains spread over 400 days,
//! every domain assessed (all numbers compared bit for bit), report, seeding from a 1,000-screen atlas, reopen;
//! (L, NXDB-58.11, with --trails TOUCHES) trails: TOUCHES touches of 600 items in 30 topics over working sessions
//! (each on one or two topics, 20..80 touches, then ended), 200 named trails saved, 500 recalls compared (order
//! and strengths), trails through items compared, 50 forgets, reopen to the first recall (live tail, as left,
//! after a fold, worst live tail); (M, NXDB-58.30, with --waits EPISODES [--wait-edges E]) learned settle waits:
//! the EMB-30 flaky-wait study run on both real stores (EPISODES actions over E edges, default 10; recommend, count
//! a flaky step when the screen settles later, observe), every recommendation compared, latency, reopen, bytes;
//! (N, NXDB-58.32, with --done TASKS) done criteria: 20 task types registered on both, TASKS steps (each of one
//! type) started and finished; a "lazy" step (every third) first claims done without proof (embodb's ledger and MCP
//! `task_finish` take it, NXDB refuses a typed step: counted), a quarter of the rest first offer a failing proof
//! (`criteria_unmet` on both), then a passing one; every check report compared, latency, reopen, bytes;
//! (O, NXDB-58.34, with --explain TASKS) explain: the E ledger flow (groups of 10, dependencies, a failed first try
//! now and then) plus competence outcomes for one app on both, then explain_task of random tasks on both (task,
//! parent title, children and summary compared), latency, reopen to the first explain, and NXDB's explain as of a
//! past moment.
//!
//! Output: one JSON object of numbers (no screen text, no task text, no source text) on stdout.
//! Usage: body-vs-embodb --dir NEW_SCRATCH_DIR [--screens N] [--pix M] [--tasks T] [--seed S] [--code-tree DIR]
//!        [--code-only] [--mcp ROUNDS [--mcp-only]] [--skills CHAINS [--skills-only]]
//!        [--competence OUTCOMES [--competence-only]] [--trails TOUCHES [--trails-only]]
//!        [--waits EPISODES [--wait-edges E] [--waits-only]] [--done TASKS [--done-only]]
//!        [--explain TASKS [--explain-only]] [--no-tail-index]
//! `--no-tail-index` (NXDB-58.11d A/B): the trails writers keep no `body.tail` index, so readers replay the whole
//! tail as before 58.11d.
//! Security: writes only inside the new scratch folder it creates (refuses an existing one); the code tree is
//! copied into it first (links skipped), so edits never touch the original; no network.

use std::path::Path;
use std::time::Instant;

use nexus_embodb::atlas::{Action as EAction, Atlas as EAtlas, UiNode as ENode};
use nexus_embodb::codegraph::CodeGraph as ECode;
use nxdb::body_code::CodeGraph as NCode;
use nexus_embodb::ledger::Ledger as ELedger;
use nxdb::body::Body;
use nxdb::body_atlas::{Action as NAction, UiNode as NNode};
use serde_json::{json, Value};

/// Set by `--no-tail-index`: trails writers turn the 58.11d tail index off (same-session A/B).
static NO_TAIL_INDEX: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Applies `--no-tail-index` to a writer.
fn tail_switch(mut b: Body) -> Body {
    if NO_TAIL_INDEX.load(std::sync::atomic::Ordering::Relaxed) {
        b.set_tail_index(false);
    }
    b
}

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

/// Copies the source files of `from` into `to` (folders and regular files only; links, dot folders and build
/// folders skipped). Returns the files copied.
fn copy_tree(from: &Path, to: &Path) -> usize {
    std::fs::create_dir_all(to).unwrap();
    let mut n = 0;
    let mut rd: Vec<_> = std::fs::read_dir(from).unwrap().flatten().collect();
    rd.sort_by_key(|e| e.file_name());
    for e in rd {
        let name = e.file_name().to_string_lossy().into_owned();
        let ft = std::fs::symlink_metadata(e.path()).unwrap().file_type();
        if ft.is_dir() {
            if !name.starts_with('.') && !["target", "node_modules"].contains(&name.as_str()) {
                n += copy_tree(&e.path(), &to.join(&name));
            }
        } else if ft.is_file() {
            std::fs::copy(e.path(), to.join(&name)).unwrap();
            n += 1;
        }
    }
    n
}

/// One synthetic Rust file for workload I: `n` small functions, each calling the one before.
fn rust_file(f: usize, n: usize) -> String {
    let mut s = String::new();
    for i in 0..n {
        let prev = if i == 0 { "1".to_string() } else { format!("f{f}_{}(x)", i - 1) };
        s.push_str(&format!("pub fn f{f}_{i}(x: i32) -> i32 {{\n    {prev} + x\n}}\n\n"));
    }
    s
}

/// Per-tool latencies: (NXDB, embodb).
type Lat = std::collections::BTreeMap<&'static str, (Vec<f64>, Vec<f64>)>;

/// Sends one tool call to each server (its own arguments each: lease tokens and edit ids differ), times the whole
/// call, and returns both answers' structured content.
fn both(
    ns: &nxdb::mcp::Server,
    es: &mut nexus_embodb::mcp::Server,
    lat: &mut Lat,
    tool: &'static str,
    an: Value,
    ae: Value,
) -> (Value, Value) {
    let msg = |args: Value| {
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": args}})
    };
    let res = |r: Option<Value>| -> Value {
        let r = r.unwrap();
        assert_eq!(r["result"]["isError"], json!(false), "{tool}: {r}");
        r["result"]["structuredContent"].clone()
    };
    let (mn, me) = (msg(an), msg(ae));
    let t = Instant::now();
    let a = res(ns.handle(&mn));
    let ta = us(t);
    let t = Instant::now();
    let b = res(es.handle(&me));
    let tb = us(t);
    let e = lat.entry(tool).or_default();
    e.0.push(ta);
    e.1.push(tb);
    (a, b)
}

/// (I) the MCP servers of both sides: the same tool calls, whole-call latency per tool, answers compared.
fn mcp_workload(root: &Path, rounds: usize, seed: u64) -> Value {
    use nexus_embodb::mcp::Server as EServer;
    use nxdb::mcp::Server as NServer;
    use nxdb::mcp_body::BodyTools;
    // Two copies of one small project (both sides edit files).
    let (nr, er) = (root.join("mcp-nxdb-root"), root.join("mcp-embodb-root"));
    for r in [&nr, &er] {
        std::fs::create_dir_all(r.join("src")).unwrap();
        for f in 0..40 {
            std::fs::write(r.join(format!("src/m{f}.rs")), rust_file(f, 20)).unwrap();
        }
    }
    let nb = root.join("mcp-nxdb-body");
    drop(Body::create(&nb).unwrap());
    let t = Instant::now();
    let tools = BodyTools::open(
        Some(&nb),
        Some(&nr),
        Some(&root.join("mcp-nxdb-code.nxdbp")),
        true,
    )
    .unwrap();
    let ns = NServer::new(Default::default(), None, Vec::new(), nxdb::guards::Registry::new())
        .unwrap()
        .with_body(tools);
    let n_start = us(t);
    let t = Instant::now();
    let ecode = ECode::open(&er, Some(&root.join("mcp-embodb-code.db"))).unwrap();
    ecode.index().unwrap();
    let mut es = EServer {
        atlas: Some(EAtlas::open(root.join("mcp-embodb.atlas")).unwrap()),
        ledger: Some(ELedger::open(root.join("mcp-embodb.ledger")).unwrap()),
        code: Some(ecode),
        allow_write: true,
        ..Default::default()
    };
    let e_start = us(t);
    let mut lat: Lat = Default::default();
    let mut mismatch: std::collections::BTreeMap<&'static str, usize> = Default::default();
    let mut rng = Rng(seed ^ 0x4d43);
    let mut prev: Option<String> = None;
    let mut home = String::new();
    for r in 0..rounds {
        let same = |tool: &'static str, args: Value, lat: &mut Lat, es: &mut EServer| {
            both(&ns, es, lat, tool, args.clone(), args)
        };
        let (a, b) = same("atlas_observe", json!({"app": "sim", "tree": screen(r)}), &mut lat, &mut es);
        *mismatch.entry("atlas_observe").or_default() += usize::from(a["id"] != b["id"]);
        let id = a["id"].as_str().unwrap().to_string();
        if r == 0 {
            home = id.clone();
        }
        if let Some(p) = &prev {
            let act = json!({"kind": "click", "target": format!("button:to{r}")});
            same("atlas_record", json!({"from": p, "action": act, "to": id, "ok": true}), &mut lat, &mut es);
            let (a, b) = same("atlas_plan", json!({"from": home, "goal": id}), &mut lat, &mut es);
            *mismatch.entry("atlas_plan").or_default() += usize::from(a["route"] != b["route"]);
        }
        prev = Some(id);
        let (a, b) = same("task_add", json!({"title": format!("step {r}")}), &mut lat, &mut es);
        *mismatch.entry("task_add").or_default() += usize::from(a["id"] != b["id"]);
        let tid = a["id"].clone();
        let (a, b) = same("task_next", json!({"limit": 5}), &mut lat, &mut es);
        *mismatch.entry("task_next").or_default() += usize::from(a != b);
        let (la, lb) = same("task_start", json!({"id": tid}), &mut lat, &mut es);
        both(
            &ns,
            &mut es,
            &mut lat,
            "task_finish",
            json!({"id": tid, "token": la["token"], "ok": true, "result": "done"}),
            json!({"id": tid, "token": lb["token"], "ok": true, "result": "done"}),
        );
        // Code: one random function of one random file, read, replaced (same text + a space), undone.
        let (f, i) = (rng.next() % 40, rng.next() % 20);
        let (a, b) = same("code_find", json!({"name": format!("f{f}_{i}")}), &mut lat, &mut es);
        *mismatch.entry("code_find").or_default() +=
            usize::from(a["symbols"][0]["handle"] != b["symbols"][0]["handle"]);
        let handle = a["symbols"][0]["handle"].clone();
        let (a, b) = same("code_read", json!({"handle": handle}), &mut lat, &mut es);
        *mismatch.entry("code_read").or_default() += usize::from(a["file_content"] != b["file_content"]);
        let new_text = format!("{} ", a["file_content"].as_str().unwrap());
        let (ra, rb) = same(
            "code_replace",
            json!({"handle": handle, "sha256": a["symbol"]["sha256"], "text": new_text}),
            &mut lat,
            &mut es,
        );
        both(&ns, &mut es, &mut lat, "code_undo", json!({"edit": ra["edit"]}), json!({"edit": rb["edit"]}));
    }
    let (a, b) = both(&ns, &mut es, &mut lat, "task_status", json!({}), json!({}));
    *mismatch.entry("task_status").or_default() += usize::from(a["checklist"] != b["checklist"]);
    let mut per_tool = serde_json::Map::new();
    for (k, (a, b)) in lat {
        per_tool.insert(k.into(), json!({"nxdb": summary(a), "embodb": summary(b)}));
    }
    // Same tree after every replace was undone, on both sides.
    let same_files = (0..40).all(|f| {
        let p = format!("src/m{f}.rs");
        std::fs::read(nr.join(&p)).unwrap() == std::fs::read(er.join(&p)).unwrap()
            && std::fs::read(nr.join(&p)).unwrap() == rust_file(f, 20).into_bytes()
    });
    json!({"rounds": rounds, "start_us": {"nxdb": n_start, "embodb": e_start}, "mismatches": mismatch,
           "files_restored_on_both": same_files, "tools": per_tool})
}

/// Run status as JSON without the run id (random on both sides, so never compared).
fn status_key(v: Value) -> Value {
    let mut v = v;
    if let Some(o) = v.as_object_mut() {
        o.remove("run");
    }
    v
}

/// (J) skills on both sides: compile, run, diverge + replan, export, cross-import, reopen. Same atlas inputs.
fn skills_workload(root: &Path, chains: usize, seed: u64) -> Value {
    use nexus_embodb::skills::SkillLibrary as ELib;
    const LEN: usize = 8;
    let nb = root.join("skills-nxdb-body");
    let (ea, es) = (root.join("skills-embodb.atlas"), root.join("skills-embodb.skills"));
    let mut body = Body::create(&nb).unwrap();
    let emb = EAtlas::open(&ea).unwrap();
    let mut lib = ELib::open(&es).unwrap();
    // Atlas: chain c = screens c*(LEN+1) .. c*(LEN+1)+LEN; step j is `type` when j % 3 == 1, else a click; every
    // edge succeeds twice and every fourth also fails once (reliability 0.6, still above the 0.5 bar).
    let mut ids: Vec<Vec<String>> = Vec::with_capacity(chains);
    let mut state_mismatch = 0usize;
    for c in 0..chains {
        let mut chain = Vec::with_capacity(LEN + 1);
        for j in 0..=LEN {
            let v = screen(c * (LEN + 1) + j);
            let a = body.observe_tree("sim", &serde_json::from_value(v.clone()).unwrap()).unwrap();
            let b = emb.observe_tree("sim", &serde_json::from_value(v).unwrap()).unwrap();
            state_mismatch += usize::from(a.id != b.id);
            chain.push(a.id);
        }
        for j in 0..LEN {
            let (kind, target) = if j % 3 == 1 {
                ("type", "textbox:field".to_string())
            } else {
                ("click", format!("button:next{}", letters(j)))
            };
            let na = NAction { kind: kind.into(), target: target.clone() };
            let ea_ = EAction { kind: kind.into(), target };
            let mut oks = vec![true, true];
            if (c * LEN + j) % 4 == 0 {
                oks.push(false);
            }
            for ok in oks {
                body.record(&chain[j], &na, &chain[j + 1], ok).unwrap();
                emb.record(&chain[j], &ea_, &chain[j + 1], ok).unwrap();
            }
        }
        ids.push(chain);
    }
    // Labels on the first 20 chains' ends, for suggest.
    for (c, chain) in ids.iter().enumerate().take(20) {
        for (end, id) in [("start", &chain[0]), ("goal", &chain[LEN])] {
            let l = format!("{end} {}", letters(c));
            body.label(id, &l).unwrap();
            emb.label(id, &l).unwrap();
        }
    }
    let mut lat: Lat = Default::default();
    let push = |lat: &mut Lat, k: &'static str, a: f64, b: f64| {
        let e = lat.entry(k).or_default();
        e.0.push(a);
        e.1.push(b);
    };
    let mut mismatch: std::collections::BTreeMap<&'static str, usize> = Default::default();
    // Compile.
    for (c, chain) in ids.iter().enumerate() {
        let name = format!("s{c}");
        let t = Instant::now();
        let a = body.skill_compile(&name, &chain[0], &chain[LEN], 2).unwrap();
        let ta = us(t);
        let t = Instant::now();
        let b = lib.compile(&emb, &name, &chain[0], &chain[LEN], 2).unwrap();
        push(&mut lat, "compile", ta, us(t));
        let (va, vb) = (serde_json::to_value(&a).unwrap(), serde_json::to_value(&b).unwrap());
        *mismatch.entry("compile").or_default() += usize::from(va != vb);
    }
    // Suggest (labelled pairs with a proven route).
    let t = Instant::now();
    let sa = body.skill_suggest("sim", 2).unwrap();
    let ta = us(t);
    let t = Instant::now();
    let sb = lib.suggest(&emb, "sim", 2).unwrap();
    push(&mut lat, "suggest", ta, us(t));
    *mismatch.entry("suggest").or_default() += usize::from(sa != sb);
    let suggested = sa.len();
    // Run every skill once; every tenth reports the start screen again at step 2 (diverges, gets a replan).
    let (mut done, mut diverged) = (0usize, 0usize);
    let mut rng = Rng(seed ^ 0x534b);
    for (c, chain) in ids.iter().enumerate() {
        let name = format!("s{c}");
        let mut args_n = std::collections::BTreeMap::new();
        let mut args_e = std::collections::HashMap::new();
        for p in body.skills().unwrap().get(&name).unwrap().params {
            let v = format!("typed {}", rng.next());
            args_n.insert(p.clone(), v.clone());
            args_e.insert(p, v);
        }
        let t = Instant::now();
        let a = body.skill_begin(&name, &chain[0], args_n).unwrap();
        let ta = us(t);
        let t = Instant::now();
        let b = lib.begin(&name, &chain[0], args_e).unwrap();
        push(&mut lat, "begin", ta, us(t));
        let (ra, rb) = (a.run.clone(), b.run.clone());
        *mismatch.entry("begin").or_default() +=
            usize::from(status_key(serde_json::to_value(&a).unwrap()) != status_key(serde_json::to_value(&b).unwrap()));
        for j in 1..=LEN {
            let seen = if c % 10 == 0 && j == 2 { &chain[0] } else { &chain[j] };
            let t = Instant::now();
            let a = body.skill_observe(&ra, seen).unwrap();
            let ta = us(t);
            let t = Instant::now();
            let b = lib.observe(&emb, &rb, seen).unwrap();
            push(&mut lat, "observe", ta, us(t));
            let (va, vb) = (serde_json::to_value(&a).unwrap(), serde_json::to_value(&b).unwrap());
            let (va, vb) = (status_key(va), status_key(vb));
            // The next step nests its own run id.
            let strip = |mut v: Value| {
                if let Some(o) = v.as_object_mut() {
                    for x in o.values_mut() {
                        if let Some(xo) = x.as_object_mut() {
                            xo.remove("run");
                        }
                    }
                }
                v
            };
            *mismatch.entry("observe").or_default() += usize::from(strip(va.clone()) != strip(vb));
            match va["status"].as_str() {
                Some("done") => {
                    done += 1;
                    break;
                }
                Some("diverged") => {
                    diverged += 1;
                    break;
                }
                _ => {}
            }
        }
    }
    // Export: same digest on both sides.
    let mut exports = Vec::with_capacity(chains);
    for c in 0..chains {
        let name = format!("s{c}");
        let t = Instant::now();
        let a = body.skills().unwrap().export(&name).unwrap();
        let ta = us(t);
        let t = Instant::now();
        let b = lib.export(&name).unwrap();
        push(&mut lat, "export", ta, us(t));
        *mismatch.entry("export").or_default() += usize::from(a != b);
        exports.push((a, b));
    }
    // Cross-import on every fifth skill: NXDB takes embodb's export, embodb takes NXDB's; re-exports must match.
    let mut cross = 0usize;
    for c in (0..chains).step_by(5) {
        let name = format!("s{c}");
        let t = Instant::now();
        body.skill_forget(&name).unwrap();
        let ta = us(t);
        let t = Instant::now();
        lib.forget(&name).unwrap();
        push(&mut lat, "forget", ta, us(t));
        let (a, b) = &exports[c];
        let t = Instant::now();
        body.skill_import(b, true).unwrap();
        let ta = us(t);
        let t = Instant::now();
        lib.import_peer(&emb, a).unwrap();
        push(&mut lat, "import", ta, us(t));
        let same = body.skills().unwrap().export(&name).unwrap() == *a && lib.export(&name).unwrap() == *b;
        *mismatch.entry("cross_import").or_default() += usize::from(!same);
        cross += 1;
    }
    let list_n = body.skills().unwrap().list(None).len();
    let tail = body.status().unwrap().tail_records;
    // Reopen to the first skill list; every time is the median of 7 fresh opens (NXDB-58.5d; was one open each).
    let n_list = |n: &mut usize| {
        med7(|| {
            let t = Instant::now();
            let b = Body::open(&nb).unwrap();
            *n = b.skills().unwrap().list(None).len();
            us(t)
        })
    };
    let e_list = |n: &mut usize| {
        med7(|| {
            let t = Instant::now();
            let l = ELib::open(&es).unwrap();
            *n = l.list(None).unwrap().len();
            us(t)
        })
    };
    // NXDB-58.5c: a reader opening while the writer is still open replays the live tail (embodb: its library
    // opened beside its open writer).
    let (mut a_live, mut b_live) = (0usize, 0usize);
    let ta_live = n_list(&mut a_live);
    let tb_live = e_list(&mut b_live);
    let bytes_before = dir_bytes(&nb);
    // Closing the writer folds a tail worth folding (NXDB-58.5c), as SQLite checkpoints at the last close.
    let t = Instant::now();
    body.close().unwrap();
    let fold_us = us(t);
    drop(lib);
    drop(emb);
    // Reopen to the first list (NXDB: the whole body; embodb: the skill library only).
    let mut a = 0usize;
    let ta = n_list(&mut a);
    let tail_left = Body::open(&nb).unwrap().status().unwrap().tail_records;
    let mut b = 0usize;
    let tb = e_list(&mut b);
    // embodb with its atlas too (what a run needs), for a like-for-like open of both faculties.
    let tb_atlas = med7(|| {
        let t = Instant::now();
        let l = ELib::open(&es).unwrap();
        let n = l.list(None).unwrap().len();
        let e = EAtlas::open(&ea).unwrap();
        let x = us(t);
        assert_eq!(n, b);
        drop((l, e));
        x
    });
    // Fold (checkpoint the journal) whatever the close left, then open again.
    let mut w = Body::open_rw(&nb).unwrap();
    w.fold().unwrap();
    drop(w);
    let mut a_fold = 0usize;
    let ta_fold = n_list(&mut a_fold);
    // NXDB-58.5d: the worst live tail: a writer one record short of its in-session fold with skill records only
    // (Body::fold_limit: AUTO_FOLD_SKILLS_MIN_BYTES or 1/AUTO_FOLD_SKILLS_SHARE of the checkpoint), forgetting and importing its own
    // skills again, so the list still holds the same skills as embodb's.
    let mut w = Body::open_rw(&nb).unwrap();
    w.set_auto_fold(0);
    let st = w.status().unwrap();
    // NXDB-58.5e: the writer's own fold rule (it depends on what its tail index can cover).
    let j0 = st.journal_bytes;
    let mut c = 0usize;
    loop {
        let before = w.status().unwrap().journal_bytes;
        let name = format!("s{c}");
        if let Ok(e) = w.skills().unwrap().export(&name) {
            w.skill_forget(&name).unwrap();
            w.skill_import(&e, false).unwrap();
        }
        let after = w.status().unwrap().journal_bytes;
        c = (c + 1) % chains;
        if after - j0 + (after - before) >= w.fold_limit() {
            break;
        }
    }
    let worst_tail = w.status().unwrap().tail_records;
    let mut a_worst = 0usize;
    let ta_worst = n_list(&mut a_worst);
    drop(w);
    let mut per = serde_json::Map::new();
    for (k, (a, b)) in lat {
        per.insert(k.into(), json!({"nxdb": summary(a), "embodb": summary(b)}));
    }
    json!({"chains": chains, "steps_per_skill": LEN, "state_id_mismatches": state_mismatch,
           "skills": list_n, "suggested": suggested, "runs_done": done, "runs_diverged": diverged,
           "cross_imported": cross, "mismatches": mismatch,
           "reopen_to_list_us": {"nxdb_live_tail": ta_live, "embodb_live": tb_live, "nxdb_as_left": ta,
                                 "nxdb_after_fold": ta_fold, "nxdb_live_tail_worst": ta_worst,
                                 "embodb_skills_only": tb, "embodb_skills_plus_atlas": tb_atlas,
                                 "skills_nxdb_live": a_live, "skills_embodb_live": b_live, "skills_nxdb": a,
                                 "skills_nxdb_after_fold": a_fold, "skills_nxdb_live_worst": a_worst,
                                 "skills_embodb": b, "tail_records_live": tail, "tail_records_as_left": tail_left,
                                 "tail_records_live_worst": worst_tail, "median_of": 7},
           "close_us": fold_us,
           "bytes": {"nxdb_body_folder_live": bytes_before, "nxdb_body_folder_after_fold": dir_bytes(&nb),
                     "embodb_atlas_plus_skills": file_bytes(&ea) + file_bytes(&es)},
           "calls": per})
}

/// (K) competence on both sides: the same weighted outcomes, every domain assessed, report, seed, reopen.
fn competence_workload(root: &Path, outcomes: usize, seed: u64) -> Value {
    use nexus_embodb::competence::Competence as EComp;
    const DOMAINS: usize = 200;
    const DAY: i64 = 86_400_000;
    let now: i64 = 1_800_000_000_000;
    let nb = root.join("comp-nxdb-body");
    let ef = root.join("comp-embodb.competence");
    let mut body = tail_switch(Body::create(&nb).unwrap());
    let emb = EComp::open(&ef).unwrap();
    let mut rng = Rng(seed ^ 0x434f);
    let kinds = ["app", "tool", "skill", "task"];
    let dom = |i: usize| format!("{}:d{}", kinds[i % 4], letters(i));
    let mut lat: Lat = Default::default();
    let push = |lat: &mut Lat, k: &'static str, a: f64, b: f64| {
        let e = lat.entry(k).or_default();
        e.0.push(a);
        e.1.push(b);
    };
    for _ in 0..outcomes {
        let i = (rng.next() % DOMAINS as u64) as usize;
        // Each domain has its own success rate (0.30 .. 0.99), so the advice spreads over all three answers.
        let p = 30 + (i * 37) % 70;
        let ok = (rng.next() % 100) < p as u64;
        let w = 1 + (rng.next() % 5) as u32;
        let at = now - (rng.next() % 400) as i64 * DAY - (rng.next() % DAY as u64) as i64;
        let d = dom(i);
        let t = Instant::now();
        body.competence_record_at(&d, ok, w, at).unwrap();
        let ta = us(t);
        let t = Instant::now();
        emb.record_at(&d, ok, f64::from(w), at).unwrap();
        push(&mut lat, "record", ta, us(t));
    }
    // Assess every domain: every number equal, bit for bit.
    let (mut mismatch, mut max_diff) = (0usize, 0f64);
    let mut advice: std::collections::BTreeMap<&'static str, usize> = Default::default();
    for i in 0..DOMAINS {
        let d = dom(i);
        let t = Instant::now();
        let a = body.competence_assess_at(&d, now).unwrap();
        let ta = us(t);
        let t = Instant::now();
        let b = emb.assess_at(&d, now).unwrap();
        push(&mut lat, "assess", ta, us(t));
        let same = a.successes.to_bits() == b.successes.to_bits()
            && a.total.to_bits() == b.total.to_bits()
            && a.lower.to_bits() == b.lower.to_bits()
            && a.rate.to_bits() == b.rate.to_bits()
            && a.advice == b.advice;
        mismatch += usize::from(!same);
        max_diff = max_diff.max((a.lower - b.lower).abs());
        *advice.entry(a.advice).or_default() += 1;
    }
    // Report: every domain, weakest first (assessed now on both sides).
    let t = Instant::now();
    let ra = body.competence_report().unwrap();
    let ta = us(t);
    let t = Instant::now();
    let rb = emb.report().unwrap();
    push(&mut lat, "report", ta, us(t));
    let report_same = ra.len() == rb.len() && ra.iter().zip(&rb).all(|(a, b)| a.domain == b.domain);
    // Seed from an atlas of 1,000 screens (3 children each) recorded on both sides.
    let ea = EAtlas::open(root.join("comp-embodb.atlas")).unwrap();
    let mut ids = Vec::new();
    for i in 0..1000 {
        let v = screen(i);
        let a = body.observe_tree("sim", &serde_json::from_value(v.clone()).unwrap()).unwrap();
        ea.observe_tree("sim", &serde_json::from_value(v).unwrap()).unwrap();
        ids.push(a.id);
    }
    for i in 0..1000usize {
        for k in 1..=3 {
            let c = 3 * i + k;
            if c < 1000 {
                let act_n = NAction { kind: "click".into(), target: format!("button:to{c}") };
                let act_e = EAction { kind: "click".into(), target: format!("button:to{c}") };
                for r in 0..(1 + c % 4) {
                    let ok = (r + c) % 5 != 0;
                    body.record(&ids[i], &act_n, &ids[c], ok).unwrap();
                    ea.record(&ids[i], &act_e, &ids[c], ok).unwrap();
                }
            }
        }
    }
    let t = Instant::now();
    let na = body.competence_seed_from_atlas("sim", &ids).unwrap();
    let seed_n = us(t);
    let t = Instant::now();
    let nb_ = emb.seed_from_atlas(&ea, "sim", &ids).unwrap();
    let seed_e = us(t);
    // Seeded outcomes carry the time of seeding on each side, so compare them undecayed (assessed at time 0).
    let (sa, sb) = (
        body.competence_assess_at("app:sim", 0).unwrap(),
        emb.assess_at("app:sim", 0).unwrap(),
    );
    let seed_same = na == nb_ && sa.successes == sb.successes && sa.total == sb.total;
    let tail = body.status().unwrap().tail_records;
    // Reopen to the first assessment, each the median of 7 fresh opens (NXDB-58.11; was one open each, which
    // weighed one cold open on each side).
    let n_first = |lower: &mut f64| {
        med7(|| {
            let t0 = Instant::now();
            let b = Body::open(&nb).unwrap();
            *lower = b.competence_assess_at(&dom(7), now).unwrap().lower;
            us(t0)
        })
    };
    let e_first = |lower: &mut f64| {
        med7(|| {
            let t0 = Instant::now();
            let e = EComp::open(&ef).unwrap();
            *lower = e.assess_at(&dom(7), now).unwrap().lower;
            us(t0)
        })
    };
    // NXDB-58.5c: a reader opening while both writers are still open (NXDB replays the live tail).
    let (mut a, mut b) = (0f64, 0f64);
    let ta_live = n_first(&mut a);
    let tb_live = e_first(&mut b);
    let live_same = a.to_bits() == b.to_bits();
    // Closing the writer folds a tail worth folding (NXDB-58.5c), as SQLite checkpoints at the last close.
    let t = Instant::now();
    body.close().unwrap();
    let close_us = us(t);
    drop(emb);
    drop(ea);
    // Reopen to the first assessment, as the writers left the stores.
    let ta = n_first(&mut a);
    let tail_left = Body::open(&nb).unwrap().status().unwrap().tail_records;
    let tb = e_first(&mut b);
    let reopen_same = live_same && a.to_bits() == b.to_bits();
    let mut w = tail_switch(Body::open_rw(&nb).unwrap());
    w.fold().unwrap();
    drop(w);
    let ta_fold = n_first(&mut a);
    let fold_same = a.to_bits() == b.to_bits();
    // The worst live tail: a writer one record short of its in-session fold (Body::fold_limit; NXDB-58.5e: 64 KiB or
    // 1/8 of the checkpoint with the tail index on, NXDB-58.5c's 16 KiB or 1/32 off). Its outcomes go to another
    // domain, so the assessed domain still equals embodb's.
    let mut w = tail_switch(Body::open_rw(&nb).unwrap());
    w.set_auto_fold(0);
    let st = w.status().unwrap();
    // NXDB-58.5e: the writer's own fold rule (it depends on what its tail index can cover).
    let j0 = st.journal_bytes;
    let mut k = 0i64;
    loop {
        let before = w.status().unwrap().journal_bytes;
        w.competence_record_at(&dom(8), k % 3 != 0, 1, now - k).unwrap();
        let after = w.status().unwrap().journal_bytes;
        k += 1;
        if after - j0 + (after - before) >= w.fold_limit() {
            break;
        }
    }
    let worst_tail = w.status().unwrap().tail_records;
    let worst_bytes = w.status().unwrap().journal_bytes - j0;
    let ta_worst = n_first(&mut a);
    let worst_same = a.to_bits() == b.to_bits();
    w.set_auto_fold(nxdb::body::DEFAULT_AUTO_FOLD);
    w.close().unwrap();
    let mut per = serde_json::Map::new();
    for (k, (a, b)) in lat {
        per.insert(k.into(), json!({"nxdb": summary(a), "embodb": summary(b)}));
    }
    json!({"outcomes": outcomes, "domains": DOMAINS, "assess_mismatches": mismatch, "max_lower_diff": max_diff,
           "advice": advice, "report_same_order": report_same,
           "seed": {"edges_nxdb": na, "edges_embodb": nb_, "same_counts": seed_same, "nxdb_us": seed_n,
                    "embodb_us": seed_e},
           "reopen_to_assess_us": {"nxdb_live_tail": ta_live, "embodb_live": tb_live, "nxdb_as_left": ta,
                                   "nxdb_after_fold": ta_fold, "embodb": tb, "tail_records_live": tail,
                                   "tail_records_as_left": tail_left, "nxdb_live_tail_worst": ta_worst,
                                   "tail_records_live_worst": worst_tail, "tail_bytes_live_worst": worst_bytes,
                                   "same": reopen_same && fold_same && worst_same},
           "close_us": close_us,
           "bytes": {"nxdb_body_folder": dir_bytes(&nb), "nxdb_checkpoint": file_bytes(&nb.join("body.nxdbp")),
                     "embodb_competence": file_bytes(&ef)},
           "calls": per})
}

/// Compares two recall answers: (same order, largest strength difference at the same rank, largest strength
/// difference of one item present in both).
fn cmp_recall(a: &[nxdb::body_trails::Associate], b: &[nexus_embodb::trails::Associate]) -> (bool, f64, f64) {
    let same = a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.item == y.item);
    let rank = a
        .iter()
        .zip(b)
        .map(|(x, y)| (x.strength - y.strength).abs())
        .fold(0.0, f64::max);
    let by: std::collections::HashMap<&str, f64> = b.iter().map(|y| (y.item.as_str(), y.strength)).collect();
    let item = a
        .iter()
        .filter_map(|x| by.get(x.item.as_str()).map(|s| (x.strength - s).abs()))
        .fold(0.0, f64::max);
    (same, rank, item)
}

/// Median of 7 timed runs of `f` (each a fresh open, so each pays the whole reopen; files stay in the page cache).
fn med7(mut f: impl FnMut() -> f64) -> f64 {
    let mut v: Vec<f64> = (0..7).map(|_| f()).collect();
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[3]
}

/// (L) associative trails on both sides (NXDB-58.11).
fn trails_workload(root: &Path, touches: usize, seed: u64) -> Value {
    use nexus_embodb::trails::{TrailStep as EStep, Trails as ETrails};
    use nxdb::body_trails::TrailStep as NStep;
    const TOPICS: usize = 30;
    const PER_TOPIC: usize = 20;
    const MIN: i64 = 60_000;
    let kinds = ["symbol", "file", "task", "url", "passage"];
    let item = |t: usize, j: usize| format!("{}:t{}/i{}", kinds[j % 5], letters(t), letters(j));
    let nb = root.join("trails-nxdb-body");
    let ef = root.join("trails-embodb.trails");
    let mut body = tail_switch(Body::create(&nb).unwrap());
    let mut emb = ETrails::open(&ef).unwrap();
    let mut rng = Rng(seed ^ 0x5452);
    let mut lat: Lat = Default::default();
    let push = |lat: &mut Lat, k: &'static str, a: f64, b: f64| {
        let e = lat.entry(k).or_default();
        e.0.push(a);
        e.1.push(b);
    };
    // Working sessions: one or two topics each, 20..80 touches a few minutes apart, then ended; hours to two days
    // between sessions.
    let mut at: i64 = 1_800_000_000_000;
    let (mut done, mut sessions) = (0usize, 0usize);
    while done < touches {
        let name = format!("s{sessions}");
        sessions += 1;
        let topics = [(rng.next() % TOPICS as u64) as usize, (rng.next() % TOPICS as u64) as usize];
        let two = rng.next() % 3 == 0;
        let len = 20 + (rng.next() % 61) as usize;
        for _ in 0..len.min(touches - done) {
            let t = if two && rng.next() % 2 == 0 { topics[1] } else { topics[0] };
            // A few hot items per topic (the function being fixed, its test) and a long tail.
            let j = if rng.next() % 3 == 0 {
                (rng.next() % 3) as usize
            } else {
                (rng.next() % PER_TOPIC as u64) as usize
            };
            let it = item(t, j);
            at += MIN + (rng.next() % (14 * MIN as u64)) as i64;
            let t0 = Instant::now();
            body.trail_touch_at(&name, &it, at).unwrap();
            let ta = us(t0);
            let t0 = Instant::now();
            emb.touch_at(&name, &it, at).unwrap();
            push(&mut lat, "touch", ta, us(t0));
            done += 1;
        }
        let t0 = Instant::now();
        body.trail_end(&name).unwrap();
        let ta = us(t0);
        let t0 = Instant::now();
        emb.end_session(&name);
        push(&mut lat, "end_session", ta, us(t0));
        at += 3_600_000 + (rng.next() % (47 * 3_600_000)) as i64;
    }
    // Named trails: 200 saves of 3..10 annotated steps.
    for k in 0..200 {
        let t = (rng.next() % TOPICS as u64) as usize;
        let n = 3 + (rng.next() % 8) as usize;
        let js: Vec<usize> = (0..n).map(|_| (rng.next() % PER_TOPIC as u64) as usize).collect();
        let ns: Vec<NStep> = js
            .iter()
            .map(|&j| NStep { item: item(t, j), note: Some(format!("step note {j}")) })
            .collect();
        let es: Vec<EStep> = js
            .iter()
            .map(|&j| EStep { item: item(t, j), note: Some(format!("step note {j}")) })
            .collect();
        let name = format!("trail-{k}");
        let t0 = Instant::now();
        body.trail_save(&name, "how it was found", &ns).unwrap();
        let ta = us(t0);
        let t0 = Instant::now();
        emb.save_trail(&name, "how it was found", &es).unwrap();
        push(&mut lat, "save_trail", ta, us(t0));
    }
    let now = at + 3_600_000;
    // 500 recalls (every 6th with a kind filter): order and strengths compared.
    let probes: Vec<(String, Option<&str>)> = (0..500)
        .map(|q| {
            let it = item((rng.next() % TOPICS as u64) as usize, (rng.next() % PER_TOPIC as u64) as usize);
            (it, (q % 6 == 0).then_some(kinds[q % 5]))
        })
        .collect();
    let (mut order_same, mut max_rank, mut max_item, mut nonempty) = (0usize, 0f64, 0f64, 0usize);
    let mut through_same = 0usize;
    for (it, kind) in &probes {
        let t0 = Instant::now();
        let a = body.trail_recall_at(it, *kind, 20, now).unwrap();
        let ta = us(t0);
        let t0 = Instant::now();
        let b = emb.recall_at(it, *kind, 20, now).unwrap();
        push(&mut lat, "recall", ta, us(t0));
        let (same, r, i) = cmp_recall(&a, &b);
        order_same += usize::from(same);
        nonempty += usize::from(!a.is_empty());
        max_rank = max_rank.max(r);
        max_item = max_item.max(i);
        let t0 = Instant::now();
        let ta_ = body.trails_through(it).unwrap();
        let ta = us(t0);
        let t0 = Instant::now();
        let tb_ = emb.trails_through(it).unwrap();
        push(&mut lat, "trails_through", ta, us(t0));
        through_same += usize::from(ta_ == tb_);
    }
    let st = body.status().unwrap();
    let (links, tail) = (st.trail_links, st.tail_records);
    let probe = probes.iter().find(|p| p.1.is_none()).unwrap().0.clone();
    // Reopen to the first recall while both writers are still open (NXDB replays the live tail). Each reopen time
    // is the median of 7 fresh opens.
    let n_first = |a: &mut Vec<nxdb::body_trails::Associate>| {
        med7(|| {
            let t0 = Instant::now();
            let b = Body::open(&nb).unwrap();
            *a = b.trail_recall_at(&probe, None, 20, now).unwrap();
            us(t0)
        })
    };
    let e_first = |b: &mut Vec<nexus_embodb::trails::Associate>| {
        med7(|| {
            let t0 = Instant::now();
            let e = ETrails::open(&ef).unwrap();
            *b = e.recall_at(&probe, None, 20, now).unwrap();
            us(t0)
        })
    };
    // NXDB-58.11d: records a reader still scans at open (after the tail index's record, if one is used).
    let unindexed = || {
        let s = Body::open(&nb).unwrap().status().unwrap();
        s.seq - s.folded_seq.max(s.tail_index_seq)
    };
    let (mut a, mut b) = (Vec::new(), Vec::new());
    let ta_live = n_first(&mut a);
    let live_unindexed = unindexed();
    let tb_live = e_first(&mut b);
    let live_same = cmp_recall(&a, &b).0;
    let t0 = Instant::now();
    body.close().unwrap();
    let close_us = us(t0);
    drop(emb);
    // As the writers left the stores.
    let ta_left = n_first(&mut a);
    let tail_left = Body::open(&nb).unwrap().status().unwrap().tail_records;
    let tb = e_first(&mut b);
    let left_same = cmp_recall(&a, &b).0;
    let mut w = tail_switch(Body::open_rw(&nb).unwrap());
    w.fold().unwrap();
    drop(w);
    let ta_fold = n_first(&mut a);
    let fold_same = cmp_recall(&a, &b).0;
    // The worst live tail: a writer one record short of its in-session fold, touching new items in a new session
    // (the probe's links do not change, so its answer still equals embodb's).
    let mut w = tail_switch(Body::open_rw(&nb).unwrap());
    w.set_auto_fold(0);
    let st = w.status().unwrap();
    // NXDB-58.5e: the writer's own fold rule (it depends on what its tail index can cover).
    let j0 = st.journal_bytes;
    let mut k = 0usize;
    loop {
        let before = w.status().unwrap().journal_bytes;
        w.trail_touch_at("worst", &format!("file:new/{}", letters(k)), now).unwrap();
        let after = w.status().unwrap().journal_bytes;
        k += 1;
        if after - j0 + (after - before) >= w.fold_limit() {
            break;
        }
    }
    let worst_tail = w.status().unwrap().tail_records;
    let ta_worst = n_first(&mut a);
    let worst_unindexed = unindexed();
    let worst_same = cmp_recall(&a, &b).0;
    w.set_auto_fold(nxdb::body::DEFAULT_AUTO_FOLD);
    w.close().unwrap();
    // 50 forgets, then the probes again (the worst-tail items are NXDB-only, so they are forgotten first).
    let mut w = tail_switch(Body::open_rw(&nb).unwrap());
    for i in 0..k {
        w.trail_forget(&format!("file:new/{}", letters(i))).unwrap();
    }
    let emb = ETrails::open(&ef).unwrap();
    let mut forgot_same = 0usize;
    for _ in 0..50 {
        let it = item((rng.next() % TOPICS as u64) as usize, (rng.next() % PER_TOPIC as u64) as usize);
        let t0 = Instant::now();
        let na = w.trail_forget(&it).unwrap();
        let ta = us(t0);
        let t0 = Instant::now();
        let nb_ = emb.forget(&it).unwrap();
        push(&mut lat, "forget", ta, us(t0));
        forgot_same += usize::from(na == nb_);
    }
    let mut after_same = 0usize;
    for (it, kind) in probes.iter().take(100) {
        let a = w.trail_recall_at(it, *kind, 20, now).unwrap();
        let b = emb.recall_at(it, *kind, 20, now).unwrap();
        after_same += usize::from(cmp_recall(&a, &b).0 && w.trails_through(it).unwrap() == emb.trails_through(it).unwrap());
    }
    w.close().unwrap();
    drop(emb);
    let mut per = serde_json::Map::new();
    for (k, (a, b)) in lat {
        per.insert(k.into(), json!({"nxdb": summary(a), "embodb": summary(b)}));
    }
    json!({"touches": touches, "sessions": sessions, "links": links, "named_trails": 200,
           "recalls": probes.len(), "recalls_nonempty": nonempty, "recall_same_order": order_same,
           "max_strength_diff_at_rank": max_rank, "max_strength_diff_same_item": max_item,
           "trails_through_same": through_same, "forget_counts_same": forgot_same,
           "recall_same_after_forgets_of_100": after_same,
           "reopen_to_recall_us": {"nxdb_live_tail": ta_live, "embodb_live": tb_live, "nxdb_as_left": ta_left,
                                   "nxdb_after_fold": ta_fold, "embodb": tb, "tail_records_live": tail,
                                   "tail_records_as_left": tail_left, "nxdb_live_tail_worst": ta_worst,
                                   "tail_records_live_worst": worst_tail,
                                   "tail_records_live_unindexed": live_unindexed,
                                   "tail_records_live_worst_unindexed": worst_unindexed,
                                   "same": live_same && left_same && fold_same && worst_same},
           "close_us": close_us,
           "bytes": {"nxdb_body_folder": dir_bytes(&nb), "nxdb_checkpoint": file_bytes(&nb.join("body.nxdbp")),
                     "embodb_trails": file_bytes(&ef)},
           "calls": per})
}

/// (M) learned settle waits on both sides (NXDB-58.30): the EMB-30 study (embodb examples/emb_part2_studies.rs
/// `study_emb30_learned_waits`: half the edges settle in 45 ms + 0..90 jitter, half in 380 ms + 0..90; each episode
/// asks for a wait, counts a flaky step when the screen settles later, then records the settle time) run on the
/// real stores instead of in memory, with fixed 150 ms and 500 ms sleeps beside it. Every recommendation is compared
/// field by field; recommend and observe latency; reopen to the first recommendation (live tail, as left, after a
/// fold, worst live tail; median of 7 fresh opens); bytes.
fn waits_workload(root: &Path, episodes: usize, edges: usize, seed: u64) -> Value {
    use nexus_embodb::waits::WaitBook;
    let nb = root.join("waits-nxdb-body");
    let ef = root.join("waits-embodb.waits");
    let mut body = tail_switch(Body::create(&nb).unwrap());
    let emb = WaitBook::open(&ef).unwrap();
    let mut rng = Rng(seed ^ 0x5741);
    let mut lat: Lat = Default::default();
    let push = |lat: &mut Lat, k: &'static str, a: f64, b: f64| {
        let e = lat.entry(k).or_default();
        e.0.push(a);
        e.1.push(b);
    };
    let apps = ["mail", "calc", "browser", "editor"];
    let edge = |e: usize| (apps[e % 4], format!("click:button:{}", letters(e)));
    let base = |e: usize| if e % 2 == 0 { 45u32 } else { 380 };
    let same_rec = |a: &nxdb::body_waits::WaitRecommendation, b: &nexus_embodb::waits::WaitRecommendation| {
        (a.wait_ms, a.p50_ms, a.p95_ms, a.sample_count) == (b.wait_ms, b.p50_ms, b.p95_ms, b.sample_count)
    };
    let (mut same, mut flaky_learned, mut flaky_150, mut flaky_500) = (0usize, 0usize, 0usize, 0usize);
    let mut wait_learned = 0u64;
    for _ in 0..episodes {
        let e = (rng.next() % edges as u64) as usize;
        let (app, key) = edge(e);
        let actual = base(e) + (rng.next() % 90) as u32;
        let t0 = Instant::now();
        let a = body.wait_recommend(app, &key).unwrap();
        let ta = us(t0);
        let t0 = Instant::now();
        let b = emb.recommend(app, &key).unwrap();
        push(&mut lat, "recommend", ta, us(t0));
        same += usize::from(same_rec(&a, &b));
        flaky_learned += usize::from(actual > a.wait_ms);
        wait_learned += u64::from(a.wait_ms);
        flaky_150 += usize::from(actual > 150);
        flaky_500 += usize::from(actual > 500);
        let t0 = Instant::now();
        body.wait_observe(app, &key, actual).unwrap();
        let ta = us(t0);
        let t0 = Instant::now();
        emb.observe(app, &key, actual).unwrap();
        push(&mut lat, "observe", ta, us(t0));
    }
    let st = body.status().unwrap();
    let (edges_seen, tail) = (st.wait_edges, st.tail_records);
    let (papp, pkey) = edge(1);
    // Reopen to the first recommendation; each time is the median of 7 fresh opens.
    let n_first = |a: &mut Option<nxdb::body_waits::WaitRecommendation>| {
        med7(|| {
            let t0 = Instant::now();
            let b = Body::open(&nb).unwrap();
            *a = Some(b.wait_recommend(papp, &pkey).unwrap());
            us(t0)
        })
    };
    let e_first = |b: &mut Option<nexus_embodb::waits::WaitRecommendation>| {
        med7(|| {
            let t0 = Instant::now();
            let e = WaitBook::open(&ef).unwrap();
            *b = Some(e.recommend(papp, &pkey).unwrap());
            us(t0)
        })
    };
    let (mut a, mut b) = (None, None);
    let ta_live = n_first(&mut a);
    let tb_live = e_first(&mut b);
    let same_ab = |a: &Option<_>, b: &Option<_>| same_rec(a.as_ref().unwrap(), b.as_ref().unwrap());
    let live_same = same_ab(&a, &b);
    let t0 = Instant::now();
    body.close().unwrap();
    let close_us = us(t0);
    drop(emb);
    let ta_left = n_first(&mut a);
    let tail_left = Body::open(&nb).unwrap().status().unwrap().tail_records;
    let tb = e_first(&mut b);
    let left_same = same_ab(&a, &b);
    let mut w = tail_switch(Body::open_rw(&nb).unwrap());
    w.fold().unwrap();
    drop(w);
    let ta_fold = n_first(&mut a);
    let fold_same = same_ab(&a, &b);
    // The worst live tail: a writer one record short of its in-session fold (Body::fold_limit), observing other edges
    // (the probe's samples do not change, so its answer still equals embodb's).
    let mut w = tail_switch(Body::open_rw(&nb).unwrap());
    w.set_auto_fold(0);
    let st = w.status().unwrap();
    // NXDB-58.5e: the writer's own fold rule (it depends on what its tail index can cover).
    let j0 = st.journal_bytes;
    let mut k = 0usize;
    loop {
        let before = w.status().unwrap().journal_bytes;
        let (app, key) = edge(edges + k % 50);
        w.wait_observe(app, &key, 100 + (k % 300) as u32).unwrap();
        let after = w.status().unwrap().journal_bytes;
        k += 1;
        if after - j0 + (after - before) >= w.fold_limit() {
            break;
        }
    }
    let worst_tail = w.status().unwrap().tail_records;
    let worst_bytes = w.status().unwrap().journal_bytes - j0;
    let ta_worst = n_first(&mut a);
    let worst_same = same_ab(&a, &b);
    w.set_auto_fold(nxdb::body::DEFAULT_AUTO_FOLD);
    drop(w);
    let mut per = serde_json::Map::new();
    for (k, (a, b)) in lat {
        per.insert(k.into(), json!({"nxdb": summary(a), "embodb": summary(b)}));
    }
    json!({"episodes": episodes, "edges": edges, "edges_seen": edges_seen,
           "recommend_same": same,
           "flaky_steps": {"learned": flaky_learned, "fixed_150ms": flaky_150, "fixed_500ms": flaky_500},
           "total_wait_s": {"learned": wait_learned as f64 / 1000.0, "fixed_150ms": (episodes * 150) as f64 / 1000.0,
                            "fixed_500ms": (episodes * 500) as f64 / 1000.0},
           "reopen_to_recommend_us": {"nxdb_live_tail": ta_live, "embodb_live": tb_live, "nxdb_as_left": ta_left,
                                      "nxdb_after_fold": ta_fold, "embodb": tb, "tail_records_live": tail,
                                      "tail_records_as_left": tail_left, "nxdb_live_tail_worst": ta_worst,
                                      "tail_records_live_worst": worst_tail, "tail_bytes_live_worst": worst_bytes,
                                      "same": live_same && left_same && fold_same && worst_same},
           "close_us": close_us,
           "bytes": {"nxdb_body_folder": dir_bytes(&nb), "nxdb_checkpoint": file_bytes(&nb.join("body.nxdbp")),
                     "embodb_waits": file_bytes(&ef)},
           "calls": per})
}

/// (N) done criteria on both sides (NXDB-58.32): the same 20 task types, the same steps, proofs and lazy claims.
fn done_workload(root: &Path, tasks: usize, seed: u64) -> Value {
    use nexus_embodb::done_criteria::{
        CriterionRule as ERule, DoneCheckReport as ERep, DoneCriteria as EDone, DoneSpec as ESpec,
    };
    use nxdb::body_done::{CriterionRule as NRule, DoneCheckReport as NRep, DoneSpec as NSpec};
    let nb = root.join("done-nxdb-body");
    let (el, ed) = (root.join("done-embodb.ledger"), root.join("done-embodb.done"));
    let mut body = tail_switch(Body::create(&nb).unwrap());
    let led = ELedger::open(&el).unwrap();
    let emb = EDone::open(&ed).unwrap();
    let mut rng = Rng(seed ^ 0x444f_4e45);
    let mut lat: Lat = Default::default();
    let push = |lat: &mut Lat, k: &'static str, a: f64, b: f64| {
        let e = lat.entry(k).or_default();
        e.0.push(a);
        e.1.push(b);
    };
    let sha = |i: usize| format!("{:064x}", (i as u128).wrapping_mul(0x9e37_79b9_7f4a_7c15_f39c_c060_5ced_c834));
    // Type k needs 1..=4 rules out of the five kinds (k % 5 first, then the next ones), as JSON both crates read.
    let rules = |k: usize| -> Vec<Value> {
        (0..1 + k % 4)
            .map(|j| match (k + j) % 5 {
                0 => json!({"kind": "command_exit_zero"}),
                1 => json!({"kind": "file_hash_present", "expected_sha256": sha(k)}),
                2 => json!({"kind": "setting_readback", "key": format!("key{k}"), "expected_value": format!("on{k}")}),
                3 => json!({"kind": "receipt_present"}),
                _ => json!({"kind": "custom_bool", "field": format!("check{k}")}),
            })
            .collect()
    };
    // A proof that meets every rule of type k, plus fields no rule reads (a log, a screenshot path).
    let good = |k: usize| -> Value {
        json!({"exit_code": 0, "file_sha256": sha(k), "readback_key": format!("key{k}"),
               "readback_value": format!("on{k}"), "receipt_seq": 7, "checks": {format!("check{k}"): true},
               "stdout": "x".repeat(2000), "screenshot": "shot.png"})
    };
    let types = 20usize;
    for k in 0..types {
        let r = rules(k);
        let ns = NSpec { task_type: format!("type-{k}"), rules: serde_json::from_value::<Vec<NRule>>(json!(r)).unwrap() };
        let es = ESpec { task_type: format!("type-{k}"), rules: serde_json::from_value::<Vec<ERule>>(json!(r)).unwrap() };
        let t0 = Instant::now();
        body.done_register(&ns).unwrap();
        let ta = us(t0);
        let t0 = Instant::now();
        emb.register(&es).unwrap();
        push(&mut lat, "register", ta, us(t0));
    }
    let same_rep = |a: &NRep, b: &ERep| {
        (a.task_type.as_str(), a.passed, &a.satisfied, &a.missing) == (b.task_type.as_str(), b.passed, &b.satisfied, &b.missing)
    };
    let (mut checks, mut same) = (0usize, 0usize);
    let (mut lazy, mut lazy_refused_nxdb, mut lazy_done_embodb) = (0usize, 0usize, 0usize);
    let (mut unmet_both, mut done_nxdb, mut done_embodb) = (0usize, 0usize, 0usize);
    for i in 0..tasks {
        let k = (rng.next() % types as u64) as usize;
        let ty = format!("type-{k}");
        let title = format!("step {i}");
        let a = body.task_add_typed(None, &title, None, 3, Some(&ty)).unwrap();
        let b = led.add(None, &title, None, 3).unwrap();
        let la = body.task_start(a, 600_000).unwrap();
        let lb = led.start(b, 600_000).unwrap();
        // done_check of the passing proof (read only, both).
        let p = good(k);
        let t0 = Instant::now();
        let ra = body.done_check(&ty, &p).unwrap();
        let ta = us(t0);
        let t0 = Instant::now();
        let rb = emb.evaluate(&ty, &p).unwrap();
        push(&mut lat, "done_check", ta, us(t0));
        checks += 1;
        same += usize::from(same_rep(&ra, &rb));
        if i % 3 == 0 {
            // A lazy agent says "done" with no proof through the plain finish (embodb's MCP task_finish).
            lazy += 1;
            lazy_refused_nxdb += usize::from(body.task_finish(a, &la.token, true, "done").unwrap_err() == "proof_required");
            let t = led.finish(b, &lb.token, true, "done").unwrap();
            lazy_done_embodb += usize::from(t.status == "done");
            // NXDB's step is still running: the agent has to bring the proof.
            body.task_finish_checked(a, &la.token, None, &p).unwrap();
            done_nxdb += 1;
            continue;
        }
        if rng.next() % 4 == 0 {
            // A failing proof first: one rule unmet, the step stays running on both.
            let mut bad = p.clone();
            bad["exit_code"] = json!(1);
            bad["file_sha256"] = json!("nope");
            bad["readback_value"] = json!("off");
            bad["receipt_seq"] = json!(0);
            bad["checks"] = json!({});
            let t0 = Instant::now();
            let ea = body.task_finish_checked(a, &la.token, None, &bad).unwrap_err();
            let ta = us(t0);
            let t0 = Instant::now();
            let eb = emb.finish_checked(&led, b, &lb.token, &ty, &bad).unwrap_err();
            push(&mut lat, "finish_checked_unmet", ta, us(t0));
            unmet_both += usize::from(ea == "criteria_unmet" && eb.0 == "criteria_unmet");
        }
        let t0 = Instant::now();
        let ra = body.task_finish_checked(a, &la.token, None, &p).unwrap();
        let ta = us(t0);
        let t0 = Instant::now();
        let rb = emb.finish_checked(&led, b, &lb.token, &ty, &p).unwrap();
        push(&mut lat, "finish_checked", ta, us(t0));
        checks += 1;
        same += usize::from(same_rep(&ra, &rb));
        done_nxdb += 1;
        done_embodb += 1;
    }
    // Every done step on NXDB carries the proof fields its rules read; none carries the log.
    let recs = Body::records(&nb, 0, u64::MAX, 1_000_000).unwrap();
    let fin: Vec<String> = recs
        .iter()
        .map(|r| serde_json::to_string(&r.op).unwrap())
        .filter(|o| o.contains("\"k\":\"task_finish_checked\""))
        .collect();
    let evidence_kept = fin.iter().filter(|o| o.contains("evidence") && !o.contains("xxxxxxxx")).count();
    let st = body.status().unwrap();
    let tail = st.tail_records;
    let p0 = good(3);
    let n_first = |a: &mut Option<NRep>| {
        med7(|| {
            let t0 = Instant::now();
            let b = Body::open(&nb).unwrap();
            *a = Some(b.done_check("type-3", &p0).unwrap());
            us(t0)
        })
    };
    let e_first = |b: &mut Option<ERep>| {
        med7(|| {
            let t0 = Instant::now();
            let e = EDone::open(&ed).unwrap();
            *b = Some(e.evaluate("type-3", &p0).unwrap());
            us(t0)
        })
    };
    let (mut a, mut b) = (None, None);
    let ta_live = n_first(&mut a);
    let tb = e_first(&mut b);
    let reopen_same = same_rep(a.as_ref().unwrap(), b.as_ref().unwrap());
    body.close().unwrap();
    drop((led, emb));
    let ta_left = n_first(&mut a);
    let mut w = tail_switch(Body::open_rw(&nb).unwrap());
    w.fold().unwrap();
    drop(w);
    let ta_fold = n_first(&mut a);
    let fold_same = same_rep(a.as_ref().unwrap(), b.as_ref().unwrap());
    // NXDB-58.5e: the worst live tail: a writer one step short of its in-session fold (Body::fold_limit), adding,
    // starting and finishing steps of type-3 with the passing proof (the probe's rules do not change, so its
    // report still equals embodb's).
    let mut w = tail_switch(Body::open_rw(&nb).unwrap());
    w.set_auto_fold(0);
    let j0 = w.status().unwrap().journal_bytes;
    let mut k = 0usize;
    loop {
        let before = w.status().unwrap().journal_bytes;
        let id = w.task_add_typed(None, &format!("worst {k}"), None, 3, Some("type-3")).unwrap();
        let l = w.task_start(id, 600_000).unwrap();
        w.task_finish_checked(id, &l.token, None, &p0).unwrap();
        let after = w.status().unwrap().journal_bytes;
        k += 1;
        // Stop when the next step's three records would reach the fold.
        if after - j0 + (after - before) >= w.fold_limit() {
            break;
        }
    }
    let worst_tail = w.status().unwrap().tail_records;
    let worst_bytes = w.status().unwrap().journal_bytes - j0;
    let ta_worst = n_first(&mut a);
    let worst_same = same_rep(a.as_ref().unwrap(), b.as_ref().unwrap());
    w.set_auto_fold(nxdb::body::DEFAULT_AUTO_FOLD);
    drop(w);
    let t0 = Instant::now();
    let v = Body::verify(&nb).unwrap();
    let verify_us = us(t0);
    let mut per = serde_json::Map::new();
    for (k, (a, b)) in lat {
        per.insert(k.into(), json!({"nxdb": summary(a), "embodb": summary(b)}));
    }
    json!({"tasks": tasks, "types": types, "checks_compared": checks, "checks_same": same,
           "lazy_claims": {"made": lazy, "nxdb_refused": lazy_refused_nxdb, "embodb_done_unverified": lazy_done_embodb},
           "unmet_refused_both": unmet_both,
           "done_verified": {"nxdb": done_nxdb, "embodb": done_embodb},
           "evidence_kept": {"nxdb": evidence_kept, "embodb": 0},
           "reopen_to_check_us": {"nxdb_live_tail": ta_live, "nxdb_as_left": ta_left, "nxdb_after_fold": ta_fold,
                                  "embodb": tb, "tail_records_live": tail, "nxdb_live_tail_worst": ta_worst,
                                  "tail_records_live_worst": worst_tail, "tail_bytes_live_worst": worst_bytes,
                                  "same": reopen_same && fold_same && worst_same},
           "verify": {"us": verify_us, "records": v.records, "checkpoint_matches": v.checkpoint_matches},
           "bytes": {"nxdb_body_folder": dir_bytes(&nb), "embodb_ledger": file_bytes(&el), "embodb_done": file_bytes(&ed)},
           "calls": per})
}

/// (O) explain on both sides (NXDB-58.34): the same ledger, competence outcomes and explain calls.
fn explain_workload(root: &Path, tasks: usize, seed: u64) -> Value {
    use nexus_embodb::competence::Competence as EComp;
    use nexus_embodb::explain::{explain_task as e_explain, ExplainContext};
    use nexus_embodb::skills::SkillLibrary as ELib;
    let nb = root.join("explain-nxdb-body");
    let (el, ec, es) = (root.join("explain-embodb.ledger"), root.join("explain-embodb.comp"), root.join("explain-embodb.skills"));
    let mut body = Body::create(&nb).unwrap();
    let led = ELedger::open(&el).unwrap();
    let comp = EComp::open(&ec).unwrap();
    let lib = ELib::open(&es).unwrap();
    let mut rng = Rng(seed ^ 0x4558_504c);
    let mut parent: Option<u64> = None;
    for i in 0..tasks {
        let title = format!("task {}", letters(i));
        let p = if i % 10 == 0 { None } else { parent };
        let a = body.task_add(p, &title, Some("check"), 2).unwrap();
        let b = led.add(p.map(|x| x as i64), &title, Some("check"), 2).unwrap();
        assert_eq!(a as i64, b);
        if i % 10 == 0 {
            parent = Some(a);
        } else if i % 3 == 0 && i % 10 != 1 {
            body.task_dep(a, a - 1).unwrap();
            led.add_dep(b, b - 1).unwrap();
        }
    }
    let mut k = 0usize;
    let mut mid_at = 0u64;
    loop {
        let ra: Vec<u64> = body.ledger().unwrap().next_ready(1).iter().map(|t| t.id).collect();
        let Some(&id) = ra.first() else { break };
        let ok = k % 11 != 5;
        let la = body.task_start(id, 60_000).unwrap();
        let lb = led.start(id as i64, 60_000).unwrap();
        body.task_finish(id, &la.token, ok, "r").unwrap();
        led.finish(id as i64, &lb.token, ok, "r").unwrap();
        if ok && k % 7 == 0 {
            // The same outcome goes to both stores (one draw, so the call ids drawn later are unchanged).
            let o = rng.next() % 5 != 0;
            body.competence_record("app:mail", o).unwrap();
            comp.record("app:mail", o).unwrap();
        }
        k += 1;
        if k == tasks / 2 {
            std::thread::sleep(std::time::Duration::from_millis(3));
            mid_at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
            std::thread::sleep(std::time::Duration::from_millis(3));
        }
    }
    let mut lat: Lat = Default::default();
    let (mut same, mut advice_n, mut advice_e, mut events) = (0usize, 0usize, 0usize, 0usize);
    // Advice equal: same domain and advice label, decayed totals within 0.1 % (the two reads are ms apart).
    let mut advice_same = 0usize;
    let calls = 300usize;
    let ids: Vec<u64> = (0..calls).map(|_| 1 + rng.next() % tasks as u64).collect();
    let same_rep = |a: &nxdb::body_explain::ExplainReport, b: &nexus_embodb::explain::ExplainReport| {
        let (ta, tb) = (&a.task, &b.task);
        (ta.id as i64, ta.parent.map(|x| x as i64), &ta.title, &ta.status, i64::from(ta.attempts), ta.result.as_ref())
            == (tb.id, tb.parent, &tb.title, &tb.status, tb.attempts, tb.result.as_ref())
            && a.parent_title == b.parent_title
            && a.children.iter().map(|(i, t, s)| (*i as i64, t, s)).eq(b.children.iter().map(|(i, t, s)| (*i, t, s)))
            && a.summary.split("; ").next() == Some(b.summary.as_str())
    };
    for &id in &ids {
        let t0 = Instant::now();
        let a = body.explain_task(id, Some("mail")).unwrap();
        let ta = us(t0);
        let t0 = Instant::now();
        let ctx = ExplainContext { app: Some("mail"), session: None, pref_scope: None };
        let b = e_explain(&led, id as i64, ctx, Some(&comp), Some(&lib), None, None, None, None).unwrap();
        push_lat(&mut lat, "explain", ta, us(t0));
        same += usize::from(same_rep(&a, &b));
        advice_n += usize::from(a.competence_advice.is_some());
        advice_e += usize::from(b.competence_advice.is_some());
        if let (Some(x), Some(y)) = (&a.competence_advice, &b.competence_advice) {
            let close = (x.total - y.total).abs() <= 1e-3 * x.total.max(1.0);
            advice_same += usize::from(x.domain == y.domain && x.advice == y.advice && close);
        }
        events += a.events.len();
    }
    let st = body.status().unwrap();
    let (records, tail) = (st.seq, st.tail_records);
    let probe = ids[0];
    let n_first = || {
        med7(|| {
            let t0 = Instant::now();
            let b = Body::open(&nb).unwrap();
            b.explain_task(probe, Some("mail")).unwrap();
            us(t0)
        })
    };
    let e_first = || {
        med7(|| {
            let t0 = Instant::now();
            let (l, c, s) = (ELedger::open(&el).unwrap(), EComp::open(&ec).unwrap(), ELib::open(&es).unwrap());
            let ctx = ExplainContext { app: Some("mail"), session: None, pref_scope: None };
            e_explain(&l, probe as i64, ctx, Some(&c), Some(&s), None, None, None, None).unwrap();
            us(t0)
        })
    };
    let ta_live = n_first();
    let tb = e_first();
    body.close().unwrap();
    drop((led, comp, lib));
    let ta_left = n_first();
    let mut w = Body::open_rw(&nb).unwrap();
    w.fold().unwrap();
    drop(w);
    let ta_fold = n_first();
    // NXDB only: the same explain as of the moment halfway through the run.
    let t_hist = med7(|| {
        let t0 = Instant::now();
        let h = Body::history_at(&nb, mid_at).unwrap();
        h.explain_task_at(probe, Some("mail"), mid_at).unwrap();
        us(t0)
    });
    let mut per = serde_json::Map::new();
    for (k, (a, b)) in lat {
        per.insert(k.into(), json!({"nxdb": summary(a), "embodb": summary(b)}));
    }
    json!({"tasks": tasks, "steps_run": k, "journal_records": records, "calls": calls, "reports_same": same,
           "competence_advice_given": {"nxdb": advice_n, "embodb": advice_e}, "competence_advice_same": advice_same,
           "events_per_report_mean": events as f64 / calls as f64,
           "reopen_to_explain_us": {"nxdb_live_tail": ta_live, "nxdb_as_left": ta_left, "nxdb_after_fold": ta_fold,
                                    "embodb": tb, "tail_records_live": tail},
           "nxdb_explain_at_past_moment_us": t_hist,
           "calls_us": per})
}

fn push_lat(lat: &mut Lat, k: &'static str, a: f64, b: f64) {
    let e = lat.entry(k).or_default();
    e.0.push(a);
    e.1.push(b);
}

/// (H) the code graph on both sides over a copy of `tree`.
fn code_workload(root: &Path, tree: &Path, seed: u64) -> Value {
    let work = root.join("code-tree");
    let copied = copy_tree(tree, &work);
    let n_store = root.join("nxdb-code.nxdbp");
    let e_db = root.join("embodb.code");
    let mut body = Body::create(&root.join("nxdb-code-body")).unwrap();

    let t = Instant::now();
    let mut ng = NCode::open(&work, Some(&n_store)).unwrap();
    let ns = ng.index().unwrap();
    let n_index = us(t);
    let t = Instant::now();
    let eg = ECode::open(&work, Some(&e_db)).unwrap();
    let es = eg.index().unwrap();
    let e_index = us(t);

    // Same answers: every file's outline (handle, kind, spans, hash), and references of sampled names.
    let mut files: Vec<String> = Vec::new();
    let mut stack = vec![(work.clone(), String::new())];
    while let Some((d, rel)) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap().flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let r = if rel.is_empty() { name.clone() } else { format!("{rel}/{name}") };
            let ft = e.file_type().unwrap();
            if ft.is_dir() {
                stack.push((e.path(), r));
            } else if ft.is_file() && nxdb::codescan::Lang::from_path(&name).is_some() {
                files.push(r);
            }
        }
    }
    files.sort();
    let key = |h: &str, k: &str, a: usize, b: usize, sh: &str| format!("{h}|{k}|{a}|{b}|{sh}");
    let (mut same_files, mut diff_files) = (0usize, 0usize);
    let mut names: Vec<String> = Vec::new();
    let mut handles: Vec<(String, String)> = Vec::new();
    for f in &files {
        let a: Vec<String> = ng
            .outline(f)
            .unwrap_or_default()
            .iter()
            .map(|s| key(&s.handle, &s.kind, s.start_byte, s.end_byte, &s.sha256))
            .collect();
        let eo = eg.outline(f).unwrap_or_default();
        let b: Vec<String> = eo
            .iter()
            .map(|s| key(&s.handle, &s.kind, s.start_byte, s.end_byte, &s.sha256))
            .collect();
        if a == b {
            same_files += 1;
        } else {
            diff_files += 1;
        }
        for s in eo {
            names.push(s.name.clone());
            handles.push((s.handle.clone(), s.path.clone()));
        }
    }
    names.sort();
    names.dedup();
    let mut rng = Rng(seed ^ 0xC0DE);
    let pick = |rng: &mut Rng, n: usize| (rng.next() % n.max(1) as u64) as usize;
    let (mut same_refs, mut diff_refs) = (0usize, 0usize);
    for _ in 0..300 {
        let nm = &names[pick(&mut rng, names.len())];
        if ng.refs(nm, 2000).unwrap() == eg.refs(nm, 2000).unwrap() {
            same_refs += 1;
        } else {
            diff_refs += 1;
        }
    }
    drop(ng);
    drop(eg);

    // Reopen: the first open after the build, then (NXDB-58.3b) the median of 7 more fresh opens per side, in turn.
    let t = Instant::now();
    let ng = NCode::open(&work, Some(&n_store)).unwrap();
    let n_open = us(t);
    drop(ng);
    let t = Instant::now();
    let eg = ECode::open(&work, Some(&e_db)).unwrap();
    let e_open = us(t);
    drop(eg);
    let (mut n_opens, mut e_opens) = (Vec::new(), Vec::new());
    for _ in 0..7 {
        let t = Instant::now();
        let g = NCode::open(&work, Some(&n_store)).unwrap();
        n_opens.push(us(t));
        drop(g);
        let t = Instant::now();
        let g = ECode::open(&work, Some(&e_db)).unwrap();
        e_opens.push(us(t));
        drop(g);
    }
    let med7 = |mut v: Vec<f64>| {
        v.sort_by(|a, b| a.partial_cmp(b).unwrap());
        v[v.len() / 2]
    };
    let (n_open7, e_open7) = (med7(n_opens), med7(e_opens));
    let mut ng = NCode::open(&work, Some(&n_store)).unwrap();
    let eg = ECode::open(&work, Some(&e_db)).unwrap();
    let reopened_same = ng.stats().symbols as i64 == eg.stats().unwrap().symbols;
    let nxdb_lazy_open = ng.lazy();

    // NXDB-58.3b: one-shot open + find, each in a fresh child process (time inside the child; peak RSS of the
    // child, beside a child that does nothing). 7 random names, the same for both sides; median.
    let exe = std::env::current_exe().unwrap();
    let probe = |side: &str, store: &Path, name: &str| -> Value {
        let o = std::process::Command::new(&exe)
            .args(["--code-probe", side])
            .arg(&work)
            .arg(store)
            .arg(name)
            .output()
            .unwrap();
        assert!(o.status.success(), "probe {side}");
        serde_json::from_slice(&o.stdout).unwrap()
    };
    let (mut one_n, mut one_e, mut rss_n, mut rss_e, mut rss_0) = (vec![], vec![], vec![], vec![], vec![]);
    let mut one_same = 0usize;
    for _ in 0..7 {
        let nm = names[pick(&mut rng, names.len())].clone();
        let a = probe("nxdb", &n_store, &nm);
        let b = probe("embodb", &e_db, &nm);
        let z = probe("none", &n_store, &nm);
        one_same += usize::from(a["handles"] == b["handles"]);
        one_n.push(a["us"].as_f64().unwrap());
        one_e.push(b["us"].as_f64().unwrap());
        rss_n.push(a["peak_rss_kb"].as_f64().unwrap());
        rss_e.push(b["peak_rss_kb"].as_f64().unwrap());
        rss_0.push(z["peak_rss_kb"].as_f64().unwrap());
    }
    let med = |mut v: Vec<f64>| {
        v.sort_by(|a, b| a.partial_cmp(b).unwrap());
        v[v.len() / 2]
    };
    // What a write pays on a lazily opened index: open + decode the whole index (bench() decodes it).
    let t = Instant::now();
    let mut whole = NCode::open(&work, Some(&n_store)).unwrap();
    whole.bench().unwrap();
    let n_decode_whole = us(t);
    drop(whole);

    // Query latency on 1,000 random picks each.
    let (mut nq, mut eq) = (
        [Vec::new(), Vec::new(), Vec::new(), Vec::new()],
        [Vec::new(), Vec::new(), Vec::new(), Vec::new()],
    );
    for _ in 0..1000 {
        let f = files[pick(&mut rng, files.len())].clone();
        let nm = names[pick(&mut rng, names.len())].clone();
        let (h, _) = handles[pick(&mut rng, handles.len())].clone();
        let t = Instant::now();
        let _ = ng.outline(&f);
        nq[0].push(us(t));
        let t = Instant::now();
        let _ = eg.outline(&f);
        eq[0].push(us(t));
        let t = Instant::now();
        let _ = ng.find(&nm, 50);
        nq[1].push(us(t));
        let t = Instant::now();
        let _ = eg.find(&nm, 50);
        eq[1].push(us(t));
        let t = Instant::now();
        let _ = ng.refs(&nm, 200);
        nq[2].push(us(t));
        let t = Instant::now();
        let _ = eg.refs(&nm, 200);
        eq[2].push(us(t));
        let t = Instant::now();
        let a = ng.read(&h).map(|r| r.symbol.sha256);
        nq[3].push(us(t));
        let t = Instant::now();
        let b = eg.read(&h).map(|r| r.symbol.sha256);
        eq[3].push(us(t));
        assert_eq!(a.ok(), b.ok(), "read {h}");
    }

    let lazy_after_queries = ng.lazy();

    // Edits: replace a random symbol (its own text plus a trailing space) and undo it, on each side in turn.
    let (mut n_rep, mut e_rep, mut n_undo, mut e_undo) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let mut edits = 0usize;
    for _ in 0..200 {
        let (h, _) = handles[pick(&mut rng, handles.len())].clone();
        let Ok(r) = ng.read(&h) else { continue };
        if r.text.is_empty() || r.text.contains('\0') {
            continue;
        }
        let new_text = format!("{} ", r.text);
        let t = Instant::now();
        let Ok(e) = ng.replace(&mut body, &h, &r.symbol.sha256, &new_text) else { continue };
        n_rep.push(us(t));
        let t = Instant::now();
        ng.undo(&mut body, e.edit).unwrap();
        n_undo.push(us(t));
        let r2 = eg.read(&h).unwrap();
        let t = Instant::now();
        let e2 = eg.replace(&h, &r2.symbol.sha256, &new_text).unwrap();
        e_rep.push(us(t));
        let t = Instant::now();
        eg.undo(e2.edit).unwrap();
        e_undo.push(us(t));
        edits += 1;
    }
    let undo_bytes = dir_bytes(&root.join("nxdb-code-body").join("code-before"));
    drop(body);
    let v = Body::verify(&root.join("nxdb-code-body")).unwrap();

    // NXDB-58.3c: one-shot edits, each step in a fresh child process (open + replace, open + undo; time inside
    // the child): 7 random symbols, the same for both sides, nxdb's edit undone before embodb's. Checked: the
    // same file bytes after the edit, the same answers afterwards (a fresh open: the edited file's outline and
    // the refs of the symbol's name), the same symbol back, and nxdb's journal record (path, handle, file hashes).
    drop(ng);
    let body_dir = root.join("nxdb-code-body");
    // One writer open first, so a fold the body is due for does not land inside a timed child.
    drop(Body::open_rw(&body_dir).unwrap());
    let edit_probe = |args: &[&str]| -> Value {
        let o = std::process::Command::new(&exe).arg("--code-edit-probe").args(args).output().unwrap();
        assert!(o.status.success(), "edit probe {args:?}");
        serde_json::from_slice(&o.stdout).unwrap()
    };
    let text_file = root.join("one-shot-text");
    let (ws, ns_, es_, bs_, tf) = (
        work.to_str().unwrap(),
        n_store.to_str().unwrap(),
        e_db.to_str().unwrap(),
        body_dir.to_str().unwrap(),
        text_file.to_str().unwrap(),
    );
    let (mut osr_n, mut osr_e, mut osu_n, mut osu_e, mut osm_n, mut osm_e) =
        (vec![], vec![], vec![], vec![], vec![], vec![]);
    let (mut os_same, mut os_lazy, mut os_journal, mut os_restored, mut tries) = (0usize, 0usize, 0usize, 0usize, 0);
    while osr_n.len() < 7 && tries < 200 {
        tries += 1;
        let (h, _) = handles[pick(&mut rng, handles.len())].clone();
        let Ok(r) = eg.read(&h) else { continue };
        if r.text.is_empty() || r.text.contains('\0') {
            continue;
        }
        let path = r.symbol.path.clone();
        let before = std::fs::read(work.join(&path)).unwrap();
        std::fs::write(&text_file, format!("{} ", r.text)).unwrap();
        let answers_n = |path: &str, name: &str| {
            let g = NCode::open(&work, Some(&n_store)).unwrap();
            let o: Vec<String> = g
                .outline(path)
                .unwrap_or_default()
                .iter()
                .map(|s| key(&s.handle, &s.kind, s.start_byte, s.end_byte, &s.sha256))
                .collect();
            (o, g.refs(name, 2000).unwrap_or_default())
        };
        let answers_e = |path: &str, name: &str| {
            let g = ECode::open(&work, Some(&e_db)).unwrap();
            let o: Vec<String> = g
                .outline(path)
                .unwrap_or_default()
                .iter()
                .map(|s| key(&s.handle, &s.kind, s.start_byte, s.end_byte, &s.sha256))
                .collect();
            (o, g.refs(name, 2000).unwrap_or_default())
        };
        let a = edit_probe(&["nxdb", "replace", ws, ns_, bs_, &h, &r.symbol.sha256, tf]);
        if a.get("error").is_some() {
            continue;
        }
        let a_after = std::fs::read(work.join(&path)).unwrap();
        let a_ans = answers_n(&path, &r.symbol.name);
        let id = a["edit"].as_u64().unwrap();
        let rec = Body::open(&body_dir).unwrap().code_edits().unwrap().get(id).cloned().unwrap();
        let journal_ok = rec.path == path
            && rec.handle == h
            && rec.before_sha == nxdb::model::sha256_hex(&before)
            && rec.after_sha == nxdb::model::sha256_hex(&a_after);
        let au = edit_probe(&["nxdb", "undo", ws, ns_, bs_, &id.to_string()]);
        let back_n = std::fs::read(work.join(&path)).unwrap() == before;
        let b = edit_probe(&["embodb", "replace", ws, es_, "-", &h, &r.symbol.sha256, tf]);
        if b.get("error").is_some() {
            continue;
        }
        let b_after = std::fs::read(work.join(&path)).unwrap();
        let b_ans = answers_e(&path, &r.symbol.name);
        let bu = edit_probe(&["embodb", "undo", ws, es_, "-", &b["edit"].as_i64().unwrap().to_string()]);
        let back_e = std::fs::read(work.join(&path)).unwrap() == before;
        os_same += usize::from(a_after == b_after && a_ans == b_ans && a["symbol"] == b["symbol"]);
        os_lazy += usize::from(a["lazy"] == json!(true) && au["lazy"] == json!(true));
        os_journal += usize::from(journal_ok);
        os_restored += usize::from(back_n && back_e);
        osr_n.push(a["us"].as_f64().unwrap());
        osr_e.push(b["us"].as_f64().unwrap());
        osu_n.push(au["us"].as_f64().unwrap());
        osu_e.push(bu["us"].as_f64().unwrap());
        osm_n.push(a["peak_rss_kb"].as_f64().unwrap());
        osm_e.push(b["peak_rss_kb"].as_f64().unwrap());
    }
    let v2 = Body::verify(&body_dir).unwrap();
    let one_shot = json!({
        "edits": osr_n.len(), "same_bytes_answers_symbol": os_same, "nxdb_stayed_lazy": os_lazy,
        "nxdb_journal_ok": os_journal, "restored": os_restored,
        "replace_us_median": {"nxdb": med(osr_n), "embodb": med(osr_e)},
        "undo_us_median": {"nxdb": med(osu_n), "embodb": med(osu_e)},
        "replace_peak_rss_kb_median": {"nxdb": med(osm_n), "embodb": med(osm_e)},
        "nxdb_verify_records_after": v2.records,
    });
    json!({
        "files_copied": copied,
        "nxdb_stats": {"files": ns.files, "symbols": ns.symbols, "refs": ns.refs, "skipped": ns.skipped},
        "embodb_stats": {"files": es.files, "symbols": es.symbols, "refs": es.refs, "skipped": es.skipped},
        "outline_same_files": same_files, "outline_different_files": diff_files,
        "refs_same_names": same_refs, "refs_different_names": diff_refs,
        "nxdb_index_us": n_index, "embodb_index_us": e_index,
        "nxdb_open_us": n_open, "embodb_open_us": e_open, "reopened_same_symbols": reopened_same,
        "reopen_us_median_of_7": {"nxdb": n_open7, "embodb": e_open7},
        "nxdb_lazy_open": nxdb_lazy_open,
        "one_shot_open_find_us_median_of_7": {"nxdb": med(one_n), "embodb": med(one_e), "same_answers": one_same},
        "one_shot_peak_rss_kb_median_of_7": {"nxdb": med(rss_n), "embodb": med(rss_e), "process_baseline": med(rss_0)},
        "nxdb_open_and_decode_whole_us": n_decode_whole,
        "nxdb_lazy_after_queries": lazy_after_queries,
        "nxdb_outline": summary(nq[0].clone()), "embodb_outline": summary(eq[0].clone()),
        "nxdb_find": summary(nq[1].clone()), "embodb_find": summary(eq[1].clone()),
        "nxdb_refs": summary(nq[2].clone()), "embodb_refs": summary(eq[2].clone()),
        "nxdb_read": summary(nq[3].clone()), "embodb_read": summary(eq[3].clone()),
        "edits": edits,
        "nxdb_replace": summary(n_rep), "embodb_replace": summary(e_rep),
        "nxdb_undo": summary(n_undo), "embodb_undo": summary(e_undo),
        "nxdb_index_bytes": file_bytes(&n_store), "nxdb_index_log_bytes": file_bytes(&root.join("nxdb-code.nxdbp.log")),
        "embodb_db_bytes": file_bytes(&e_db),
        "nxdb_undo_bytes": undo_bytes, "nxdb_verify_records": v.records, "nxdb_undo_files_checked": v.undo_files_checked,
        "one_shot_edit": one_shot,
    })
}

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

/// Peak resident memory of this process (`VmHWM`, KiB; Linux), 0 where unknown.
fn peak_rss_kb() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmHWM:"))
                .and_then(|l| l.split_whitespace().nth(1).and_then(|v| v.parse().ok()))
        })
        .unwrap_or(0)
}

/// NXDB-58.3b one-shot probe, run as a child process by the code workload: `--code-probe SIDE WORK STORE NAME`
/// opens the code index of WORK kept at STORE (SIDE `nxdb` or `embodb`; `none` only reports the process
/// baseline), finds NAME once, and prints {us, peak_rss_kb, handles} as one JSON line.
fn code_probe(args: &[String]) {
    let (side, work, store, name) = (&args[1], Path::new(&args[2]), Path::new(&args[3]), &args[4]);
    let t = Instant::now();
    let handles: Vec<String> = match side.as_str() {
        "nxdb" => {
            let g = NCode::open(work, Some(store)).unwrap();
            g.find(name, 50).unwrap().into_iter().map(|s| s.handle).collect()
        }
        "embodb" => {
            let g = ECode::open(work, Some(store)).unwrap();
            g.find(name, 50).unwrap().into_iter().map(|s| s.handle).collect()
        }
        _ => Vec::new(),
    };
    let us = us(t);
    println!("{}", json!({"us": us, "peak_rss_kb": peak_rss_kb(), "handles": handles}));
}

/// NXDB-58.3c one-shot edit probe, run as a child process by the code workload:
/// `--code-edit-probe SIDE replace WORK STORE BODY HANDLE SHA TEXTFILE` or `--code-edit-probe SIDE undo WORK STORE
/// BODY ID` opens the code index of WORK kept at STORE (nxdb: and the body at BODY for writing; embodb keeps its
/// journal in STORE) and makes the one edit; prints {us, peak_rss_kb, edit, symbol, lazy} (or {error}) as one JSON
/// line. The replacement text is read from TEXTFILE before the clock starts.
fn code_edit_probe(args: &[String]) {
    let (side, op, work, store) = (&args[1], &args[2], Path::new(&args[3]), Path::new(&args[4]));
    let body = Path::new(&args[5]);
    let text = (op == "replace").then(|| std::fs::read_to_string(&args[8]).unwrap());
    let t = Instant::now();
    let out: Result<Value, String> = match (side.as_str(), op.as_str()) {
        ("nxdb", "replace") => (|| {
            let mut b = Body::open_rw(body)?;
            let mut g = NCode::open(work, Some(store))?;
            let e = g.replace(&mut b, &args[6], &args[7], text.as_deref().unwrap_or_default())?;
            let sym = e.symbol.map_or(Value::Null, |s| json!([s.handle, s.sha256]));
            Ok(json!({"edit": e.edit, "symbol": sym, "lazy": g.lazy()}))
        })(),
        ("nxdb", "undo") => (|| {
            let mut b = Body::open_rw(body)?;
            let mut g = NCode::open(work, Some(store))?;
            g.undo(&mut b, args[6].parse().map_err(|_| "bad id".to_string())?)?;
            Ok(json!({"lazy": g.lazy()}))
        })(),
        ("embodb", "replace") => (|| {
            let g = ECode::open(work, Some(store)).map_err(|e| e.0.to_string())?;
            let e = g
                .replace(&args[6], &args[7], text.as_deref().unwrap_or_default())
                .map_err(|e| e.0.to_string())?;
            let sym = e.symbol.map_or(Value::Null, |s| json!([s.handle, s.sha256]));
            Ok(json!({"edit": e.edit, "symbol": sym}))
        })(),
        ("embodb", "undo") => (|| {
            let g = ECode::open(work, Some(store)).map_err(|e| e.0.to_string())?;
            g.undo(args[6].parse().map_err(|_| "bad id".to_string())?)
                .map_err(|e| e.0.to_string())?;
            Ok(json!({}))
        })(),
        _ => Err("bad probe".into()),
    };
    let us = us(t);
    match out {
        Ok(mut v) => {
            v["us"] = json!(us);
            v["peak_rss_kb"] = json!(peak_rss_kb());
            println!("{v}");
        }
        Err(e) => println!("{}", json!({ "error": e })),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("--code-probe") {
        code_probe(&args);
        return;
    }
    if args.first().map(String::as_str) == Some("--code-edit-probe") {
        code_edit_probe(&args);
        return;
    }
    let root = std::path::PathBuf::from(arg(&args, "--dir").expect("--dir NEW_SCRATCH_DIR"));
    let n: usize = arg(&args, "--screens").map_or(1000, |v| v.parse().unwrap());
    let m: usize = arg(&args, "--pix").map_or(1000, |v| v.parse().unwrap());
    let tasks: usize = arg(&args, "--tasks").map_or(500, |v| v.parse().unwrap());
    let seed: u64 = arg(&args, "--seed").map_or(58, |v| v.parse().unwrap());
    if args.iter().any(|a| a == "--no-tail-index") {
        NO_TAIL_INDEX.store(true, std::sync::atomic::Ordering::Relaxed);
    }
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
    if let Some(r) = arg(&args, "--mcp") {
        out.insert("I_mcp".into(), mcp_workload(&root, r.parse().unwrap(), seed));
        if args.iter().any(|a| a == "--mcp-only") {
            println!("{}", serde_json::to_string_pretty(&Value::Object(out)).unwrap());
            return;
        }
    }
    if let Some(c) = arg(&args, "--competence") {
        out.insert("K_competence".into(), competence_workload(&root, c.parse().unwrap(), seed));
        if args.iter().any(|a| a == "--competence-only") {
            println!("{}", serde_json::to_string_pretty(&Value::Object(out)).unwrap());
            return;
        }
    }
    if let Some(c) = arg(&args, "--trails") {
        out.insert("L_trails".into(), trails_workload(&root, c.parse().unwrap(), seed));
        if args.iter().any(|a| a == "--trails-only") {
            println!("{}", serde_json::to_string_pretty(&Value::Object(out)).unwrap());
            return;
        }
    }
    if let Some(c) = arg(&args, "--waits") {
        let edges: usize = arg(&args, "--wait-edges").map_or(10, |v| v.parse().unwrap());
        out.insert("M_waits".into(), waits_workload(&root, c.parse().unwrap(), edges, seed));
        if args.iter().any(|a| a == "--waits-only") {
            println!("{}", serde_json::to_string_pretty(&Value::Object(out)).unwrap());
            return;
        }
    }
    if let Some(c) = arg(&args, "--explain") {
        out.insert("O_explain".into(), explain_workload(&root, c.parse().unwrap(), seed));
        if args.iter().any(|a| a == "--explain-only") {
            println!("{}", serde_json::to_string_pretty(&Value::Object(out)).unwrap());
            return;
        }
    }
    if let Some(c) = arg(&args, "--done") {
        out.insert("N_done".into(), done_workload(&root, c.parse().unwrap(), seed));
        if args.iter().any(|a| a == "--done-only") {
            println!("{}", serde_json::to_string_pretty(&Value::Object(out)).unwrap());
            return;
        }
    }
    if let Some(c) = arg(&args, "--skills") {
        out.insert("J_skills".into(), skills_workload(&root, c.parse().unwrap(), seed));
        if args.iter().any(|a| a == "--skills-only") {
            println!("{}", serde_json::to_string_pretty(&Value::Object(out)).unwrap());
            return;
        }
    }
    if let Some(tree) = arg(&args, "--code-tree") {
        out.insert("H_code".into(), code_workload(&root, Path::new(&tree), seed));
        if args.iter().any(|a| a == "--code-only") {
            println!("{}", serde_json::to_string_pretty(&Value::Object(out)).unwrap());
            return;
        }
    }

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
        let a = body.atlas().unwrap().plan(&ids[f], &ids[g], 0.2).unwrap();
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
    let tail = body.status().unwrap().tail_records;
    drop(body);
    drop(emb);
    let goal = n - 1;
    let t = Instant::now();
    let b2 = Body::open(&nd).unwrap();
    let _ = b2.atlas().unwrap().plan(&ids[0], &ids[goal], 0.2).unwrap();
    let n_open_tail = us(t);
    drop(b2);
    let mut bw = Body::open_rw(&nd).unwrap();
    bw.fold().unwrap();
    drop(bw);
    let t = Instant::now();
    let b2 = Body::open(&nd).unwrap();
    let _ = b2.atlas().unwrap().plan(&ids[0], &ids[goal], 0.2).unwrap();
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
        let _ = body.atlas().unwrap().pixel_id("game", hsh).unwrap();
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
        let ra: Vec<u64> = body.ledger().unwrap().next_ready(1).iter().map(|t| t.id).collect();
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
    let same_checklist = body.ledger().unwrap().render_checklist() == led.render_checklist().unwrap();
    out.insert(
        "E_ledger".into(),
        json!({"tasks": tasks, "steps_run": k, "same_checklist": same_checklist,
               "nxdb_add": summary(n_add), "embodb_add": summary(e_add),
               "nxdb_dep": summary(n_dep), "embodb_dep": summary(e_dep),
               "nxdb_start": summary(n_start), "embodb_start": summary(e_start),
               "nxdb_finish": summary(n_fin), "embodb_finish": summary(e_fin)}),
    );

    // ------------------------------------------------------------------ (F) bytes, (G) verify
    let seq = body.status().unwrap().seq;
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

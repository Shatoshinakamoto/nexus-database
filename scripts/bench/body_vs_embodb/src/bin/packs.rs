// =============================================================================
// File: scripts/bench/body_vs_embodb/src/bin/packs.rs
// Purpose: NXDB-58.14 cross-check and benchmark: signed embodied packs written and read by the NXDB body
//          (`nxdb::body_pack`) against nexus-embodb (`pack.rs`), on the same learned atlas and skills.
//          Checks: (1) both writers give byte-identical atlas and skills segments; (2) a pack from either writer
//          imports into the other with equal reports; (3) after import, every sampled plan (route and probability)
//          is equal across all four importer/writer pairs; (4) hybrid packs (Ed25519 + ML-DSA-65) verify across
//          both. Measures export, verify and import time and pack bytes.
// Inputs:  a seed and sizes from the command line (deterministic synthetic data, no personal data).
// Outputs: one JSON object on stdout. Scratch folders under --dir (must not exist; removed at the end).
// Security: a test harness only (never shipped). Keys are created in the scratch folder with the libraries' own
//          owner-only key code and deleted with it.
// Dependencies: nxdb, nexus-embodb (path), serde_json.
// =============================================================================

use std::path::PathBuf;
use std::time::Instant;

use nexus_embodb::atlas::{Action as EAction, Atlas as EAtlas, UiNode as ENode};
use nexus_embodb::pack as epack;
use nexus_embodb::skills::SkillLibrary as ELib;
use nxdb::body::Body;
use nxdb::body_atlas::{Action as NAction, UiNode as NNode};
use nxdb::body_pack::{self as npack, ExportOptions, Policy};
use serde_json::{json, Value};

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
        (self.next() % n as u64) as usize
    }
}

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

fn screen(i: usize) -> Value {
    json!({"role": "window", "name": format!("Screen {}", letters(i)),
           "children": [{"role": "button", "name": format!("Open {}", letters(i * 7 + 3))}]})
}

fn frame(seed: u64) -> Vec<u8> {
    let mut r = Rng(seed | 1);
    (0..64 * 48).map(|_| (r.next() >> 56) as u8).collect()
}

fn arg(name: &str, default: u64) -> u64 {
    let a: Vec<String> = std::env::args().collect();
    a.windows(2)
        .find(|w| w[0] == name)
        .map(|w| w[1].parse().expect("number"))
        .unwrap_or(default)
}

fn ms(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1e3
}

/// Route as comparable JSON: steps (from, action key, to) and the probability rounded to 12 digits.
fn route_n(r: Option<nxdb::body_atlas::Route>) -> Value {
    r.map_or(Value::Null, |r| {
        json!({"steps": r.steps.iter().map(|s| format!("{}|{}:{}|{}", s.from, s.action.kind, s.action.target, s.to))
            .collect::<Vec<_>>(), "p": format!("{:.12}", r.probability)})
    })
}

fn route_e(r: Option<nexus_embodb::atlas::Route>) -> Value {
    r.map_or(Value::Null, |r| {
        json!({"steps": r.steps.iter().map(|s| format!("{}|{}:{}|{}", s.from, s.action.kind, s.action.target, s.to))
            .collect::<Vec<_>>(), "p": format!("{:.12}", r.probability)})
    })
}

fn main() {
    let seed = arg("--seed", 59);
    let n_states = arg("--states", 3000) as usize;
    let n_edges = arg("--edges", 12000) as usize;
    let n_skills = arg("--skills", 50) as usize;
    let n_plans = arg("--plans", 400) as usize;
    let dir: PathBuf = std::env::args()
        .collect::<Vec<_>>()
        .windows(2)
        .find(|w| w[0] == "--dir")
        .map(|w| PathBuf::from(&w[1]))
        .expect("--dir DIR (must not exist)");
    assert!(!dir.exists(), "--dir must not exist");
    std::fs::create_dir_all(&dir).unwrap();
    let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);

    // ---- learn the same atlas on both sides: app `sim` (tree + picture states) and app `aux` (open edges).
    let nb = dir.join("a-nxdb");
    let mut body = Body::create(&nb).unwrap();
    let ea = EAtlas::open(dir.join("a-embodb.atlas")).unwrap();
    let el = ELib::open(dir.join("a-embodb.skills")).unwrap();
    let mut ids: Vec<(String, &str)> = Vec::new();
    let mut id_mismatch = 0usize;
    for i in 0..n_states {
        let app = if i % 10 == 9 { "aux" } else { "sim" };
        let (a, b) = if i % 25 == 24 {
            let f = frame(seed * 1_000_003 + i as u64);
            (
                body.observe_pixels(app, &f, 64, 48).unwrap().id,
                ea.observe_pixels(app, &f, 64, 48).unwrap().id,
            )
        } else {
            let v = screen(i);
            let nt: NNode = serde_json::from_value(v.clone()).unwrap();
            let et: ENode = serde_json::from_value(v).unwrap();
            (
                body.observe_tree(app, &nt).unwrap().id,
                ea.observe_tree(app, &et).unwrap().id,
            )
        };
        id_mismatch += usize::from(a != b);
        ids.push((a, app));
    }
    // A chain through `sim` so skills compile, then random edges (same app, or `open|` across apps).
    let sim: Vec<usize> = (0..n_states).filter(|i| ids[*i].1 == "sim").collect();
    let mut rec = |f: usize, kind: &str, target: String, t: usize, ok: bool| {
        let (na, ea_) = (
            NAction {
                kind: kind.into(),
                target: target.clone(),
            },
            EAction {
                kind: kind.into(),
                target,
            },
        );
        body.record(&ids[f].0, &na, &ids[t].0, ok).unwrap();
        ea.record(&ids[f].0, &ea_, &ids[t].0, ok).unwrap();
    };
    for w in sim.windows(2).take(n_skills * 4) {
        for _ in 0..3 {
            rec(w[0], "click", "button:next".into(), w[1], true);
        }
    }
    for _ in 0..n_edges {
        let f = rng.below(n_states);
        let (kind, target, t) = if rng.below(20) == 0 {
            let t = rng.below(n_states);
            ("open", format!("app:{}", ids[t].1), t)
        } else {
            let same: Vec<usize> = vec![rng.below(n_states), rng.below(n_states), rng.below(n_states)];
            let t = same.into_iter().find(|t| ids[*t].1 == ids[f].1).unwrap_or(f);
            ("click", format!("button:{}", letters(rng.below(40))), t)
        };
        let ok = rng.below(5) != 0;
        rec(f, kind, target, t, ok);
    }
    for (k, i) in sim.iter().step_by(37).enumerate() {
        let l = format!("place {}", letters(k));
        body.label(&ids[*i].0, &l).unwrap();
        ea.label(&ids[*i].0, &l).unwrap();
    }
    let mut skill_mismatch = 0usize;
    for s in 0..n_skills {
        let (f, g) = (sim[s * 4], sim[s * 4 + 4]);
        let a = body
            .skill_compile(&format!("s{s}"), &ids[f].0, &ids[g].0, 2)
            .map(|k| k.steps.len());
        let b = el
            .compile(&ea, &format!("s{s}"), &ids[f].0, &ids[g].0, 2)
            .map(|k| k.steps.len());
        skill_mismatch += usize::from(a.ok() != b.ok());
    }
    let apps = vec!["sim".to_string(), "aux".to_string()];

    // ---- one publisher identity: the same key folder for both writers (same file names).
    let kd = dir.join("keys");
    let ek = epack::load_or_create_key(&kd).unwrap();
    let epq = epack::load_or_create_pq_key(&kd).unwrap();
    let nk = npack::load_or_create_key(&kd, &nb).unwrap();
    let npq = npack::load_or_create_pq_key(&kd, &nb).unwrap();
    let pk = npack::public_key_hex(&nk);
    assert_eq!(pk, epack::public_key_hex(&ek), "same publisher key");
    let trust = vec![pk.clone()];

    // ---- export (labels on), both envelopes.
    let t = Instant::now();
    let pn = npack::export(
        &body,
        &apps,
        ExportOptions {
            include_labels: true,
            ..Default::default()
        },
        &nk,
        Some(&npq),
    )
    .unwrap();
    let export_nxdb_ms = ms(t);
    let t = Instant::now();
    let pe = epack::export(Some(&ea), Some(&el), &apps, true, &ek, Some(&epq)).unwrap();
    let export_embodb_ms = ms(t);
    let same_atlas = pn.segments["atlas"] == pe.segments["atlas"];
    let same_skills = pn.segments["skills"] == pe.segments["skills"];
    let pn_text = serde_json::to_string(&pn).unwrap();
    let pe_text = serde_json::to_string(&pe).unwrap();

    // ---- verify across (hybrid, post-quantum required).
    let pe_as_n: npack::Pack = serde_json::from_str(&pe_text).unwrap();
    let pn_as_e: epack::Pack = serde_json::from_str(&pn_text).unwrap();
    let t = Instant::now();
    let v_n_of_e = npack::verify(&pe_as_n, &trust, None, Policy { require_pq: true }).is_ok();
    let verify_nxdb_ms = ms(t);
    let t = Instant::now();
    let v_e_of_n = epack::verify_head_with(&pn_as_e, &trust, None, nexus_pq_policy()).is_ok();
    let verify_embodb_ms = ms(t);

    // ---- import into fresh stores: 4 pairs (importer x writer).
    let mut imports = serde_json::Map::new();
    let mut nbodies = Vec::new();
    for (wname, text) in [("nxdb", &pn_text), ("embodb", &pe_text)] {
        let d = dir.join(format!("b-nxdb-from-{wname}"));
        let mut b = Body::create(&d).unwrap();
        let p: npack::Pack = serde_json::from_str(text).unwrap();
        let t = Instant::now();
        let r = npack::import(&mut b, &p, &trust, None, None, Policy::default()).unwrap();
        let tm = ms(t);
        imports.insert(
            format!("nxdb<-{wname}"),
            json!({"ms": tm, "atlas": r.atlas, "skills_added": r.skills_added.len(),
            "skills_skipped": r.skills_skipped.len()}),
        );
        nbodies.push(b);
    }
    let mut estores = Vec::new();
    for (wname, text) in [("nxdb", &pn_text), ("embodb", &pe_text)] {
        let a = EAtlas::open(dir.join(format!("b-embodb-from-{wname}.atlas"))).unwrap();
        let l = ELib::open(dir.join(format!("b-embodb-from-{wname}.skills"))).unwrap();
        let p: epack::Pack = serde_json::from_str(text).unwrap();
        let t = Instant::now();
        let r = epack::import(&p, &trust, None, Some(&a), Some(&l), None).unwrap();
        let tm = ms(t);
        imports.insert(
            format!("embodb<-{wname}"),
            json!({"ms": tm, "atlas": r.atlas, "skills_added": r.skills_added.len(),
            "skills_skipped": r.skills_skipped.len()}),
        );
        estores.push((a, l));
    }
    let reports: Vec<Value> = imports
        .values()
        .map(|v| json!({"atlas": v["atlas"], "skills_added": v["skills_added"], "skills_skipped": v["skills_skipped"]}))
        .collect();
    let reports_equal = reports.windows(2).all(|w| w[0] == w[1]);

    // ---- plans after import: every importer answers every sampled pair the same.
    let mut plan_mismatch = 0usize;
    let mut found = 0usize;
    for _ in 0..n_plans {
        let (f, g) = (rng.below(n_states), rng.below(n_states));
        let answers = [
            route_n(nbodies[0].atlas().unwrap().plan(&ids[f].0, &ids[g].0, 0.5).unwrap()),
            route_n(nbodies[1].atlas().unwrap().plan(&ids[f].0, &ids[g].0, 0.5).unwrap()),
            route_e(estores[0].0.plan(&ids[f].0, &ids[g].0, 0.5).unwrap()),
            route_e(estores[1].0.plan(&ids[f].0, &ids[g].0, 0.5).unwrap()),
        ];
        found += usize::from(!answers[0].is_null());
        plan_mismatch += usize::from(answers.windows(2).any(|w| w[0] != w[1]));
    }
    // Peer data is never re-exported: each importer's own export is empty.
    let k2 = dir.join("keys-2");
    let nk2 = npack::load_or_create_key(&k2, nbodies[0].dir()).unwrap();
    let re = npack::export(&nbodies[0], &apps, ExportOptions::default(), &nk2, None).unwrap();
    let reexport_empty =
        re.segments["atlas"] == r#"{"states":[],"edges":[]}"# && re.segments["skills"] == r#"{"skills":[]}"#;
    // Every body is closed before its folder is verified (all of them, not only up to the first failure).
    let dirs: Vec<PathBuf> = nbodies.iter().map(|b| b.dir().to_path_buf()).collect();
    drop(nbodies);
    let nxdb_verify = dirs.iter().filter(|d| Body::verify(d).is_ok()).count() == dirs.len();
    let out = json!({
        "seed": seed, "states": n_states, "edges_recorded": n_edges, "skills": n_skills,
        "state_id_mismatch": id_mismatch, "skill_compile_mismatch": skill_mismatch,
        "segments_byte_identical": {"atlas": same_atlas, "skills": same_skills},
        "pack_bytes": {"nxdb": pn_text.len(), "embodb": pe_text.len()},
        "atlas_segment_bytes": pn.segments["atlas"].len(),
        "export_ms": {"nxdb": export_nxdb_ms, "embodb": export_embodb_ms},
        "verify_hybrid_ms": {"nxdb_of_embodb": verify_nxdb_ms, "embodb_of_nxdb": verify_embodb_ms},
        "verify_across_ok": {"nxdb_of_embodb": v_n_of_e, "embodb_of_nxdb": v_e_of_n},
        "imports": imports, "import_reports_equal": reports_equal,
        "plans": {"sampled": n_plans, "found": found, "mismatch": plan_mismatch},
        "reexport_empty": reexport_empty, "nxdb_bodies_verify": nxdb_verify,
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
    let _ = std::fs::remove_dir_all(&dir);
}

/// nexus-embodb's post-quantum policy with `require_pq` on (its type comes from nexus-pq-sign).
fn nexus_pq_policy() -> nexus_pq_sign::hybrid::Policy {
    nexus_pq_sign::hybrid::Policy { require_pq: true }
}

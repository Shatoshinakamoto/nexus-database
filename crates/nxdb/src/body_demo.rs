// =============================================================================
// File: crates/nxdb/src/body_demo.rs
// Purpose: NXDB-58.26 (EMB-26 of nexus-embodb carried into NXDB, plan section 2.16): demonstration capture -> skill.
//          With explicit consent, a person's (or executor's) UI demonstration is captured as (from state, action,
//          typed text, to state) steps; every typed text is scanned against the fact vault (NXDB-58.17): one stored
//          value found becomes a `{vault:<field>}` handle, several are refused, other text becomes a
//          `{param:text_k}` parameter (its value returned to the caller only, never stored). `compile_to_skill`
//          records the steps as proven atlas transitions and compiles a reusable skill (NXDB-58.5).
//          Same operations, checks, limits, error codes and answers as nexus-embodb `demo_capture.rs`. What NXDB
//          changes: demos are records of the body's hash-chained journal (verified with the body, readable as of
//          a past moment); the atlas, the skill library and the vault are the same body, so one demo, its atlas
//          edges and its skill can never drift apart across files. The steps JSON (up to 200 steps) is kept bytes
//          (`body_saga::keep`: inline when small, else a content-addressed, SHA-256-checked file).
// Inputs:  consent flag (from the person's UI, never a model), demo / app ids, steps and typed text (UNTRUSTED).
// Outputs: [`DemoSession`], the replay argument map, compiled skills ([`Compiled`]).
// Store layout (records kinds):
//   - `demo_trace` key `<demo id>` -> [`DemoRec`] (app, kept steps JSON, compiled skill name, created time)
// Security controls:
//   - Consent gate (NIST AC-3, privacy): `needs_consent` unless `consented` is true.
//   - No secret persistence (CWE-312, CWE-359): every typed text is scanned through `Vault::leak_scan`; a literal
//     vault value is never stored (single hit -> handle, several -> `raw_secret_detected`); the final steps JSON is
//     scanned again before it is written. Plain typed text is replaced by a parameter name; its value is only in
//     the returned map.
//   - Input validation and caps (CWE-20, CWE-400, CWE-770): ids 1..64 of `[A-Za-z0-9._:-]`; states 32 hex; steps
//     1..=200, connected, no self-loops; typed text <= 4,096 printable bytes; <= 5,000 demos.
//   - Fail closed (CWE-703): damaged records and kept bytes are errors (`store`, `damaged_saga_file`).
// Dependencies: serde, serde_json (pinned); crate::body, crate::body_atlas (`Action`), crate::body_skills (`Typing`),
//          crate::body_vault (`Vault::leak_scan`), crate::body_saga (kept bytes), crate::body_records,
//          crate::body_receipts (`printable`, `now_ms`).
// =============================================================================

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::body::Body;
use crate::body_atlas::Action;
use crate::body_receipts::{now_ms, printable};
use crate::body_records::{get_as, to_value, RecSet, RecordsView};
use crate::body_saga::{keep, kept_bytes, Kept};
use crate::body_skills::{check_name, text_beside, Compiled, Typing};
use crate::body_vault::Vault;

/// Demo records (listed in `body_saga::SAGA_FILE_KINDS`: the steps are kept bytes).
pub const KIND_DEMO: &str = "demo_trace";
/// Most steps in one demo.
pub const MAX_STEPS: usize = 200;
/// Most demos in one body.
pub const MAX_DEMOS: usize = 5_000;

/// One demonstrated step with optional typed input (embodb fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DemoStepInput {
    pub from_state: String,
    pub action: Action,
    pub to_state: String,
    /// Optional literal input, `{param:name}`, or `{vault:field.name}`.
    #[serde(default)]
    pub typed_input: Option<String>,
}

/// A stored step: any literal secret removed, typed text replaced by a binding (embodb fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizedStep {
    pub from_state: String,
    pub action: Action,
    pub to_state: String,
    /// `{vault:field}` or `{param:text_k}`.
    pub binding: Option<String>,
}

/// A recorded demonstration (embodb fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DemoSession {
    pub id: String,
    pub app: String,
    pub start_state: String,
    pub goal_state: String,
    pub steps: Vec<SanitizedStep>,
    pub compiled_skill: Option<String>,
}

/// A stored demo.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DemoRec {
    pub app: String,
    /// The steps JSON (embodb's `steps_json` text, byte for byte).
    pub steps: Kept,
    pub compiled_skill: Option<String>,
    pub created_ms: i64,
}

fn check_id(s: &str, code: &str) -> Result<(), String> {
    let ok = !s.is_empty() && s.len() <= 64 && s.chars().all(|c| c.is_ascii_alphanumeric() || "._:-".contains(c));
    if ok {
        Ok(())
    } else {
        Err(code.into())
    }
}

fn check_hex32(s: &str) -> Result<(), String> {
    if s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err("bad_state".into())
    }
}

fn is_vault_handle(raw: &str) -> bool {
    raw.starts_with("{vault:") && raw.ends_with('}')
}

/// Captures a consented demonstration after scrubbing literal vault values; replaces a demo of the same id.
/// Returns the stored session and the replay argument map (`text_k` -> handle or typed value; never a vault value).
///
/// # Errors
/// `needs_consent`, `bad_demo`, `bad_app`, `too_many_demos`, `bad_state`, `disconnected_steps`, `bad_input`,
/// `raw_secret_detected`, vault, saga file and journal errors.
pub fn record_demo(
    body: &mut Body,
    id: &str,
    app: &str,
    consented: bool,
    steps: &[DemoStepInput],
    vault: Option<&Vault>,
) -> Result<(DemoSession, HashMap<String, String>), String> {
    // SECURITY: nothing is captured without the person's consent (NIST AC-3, privacy).
    if !consented {
        return Err("needs_consent".into());
    }
    check_id(id, "bad_demo")?;
    check_id(app, "bad_app")?;
    if steps.is_empty() || steps.len() > MAX_STEPS {
        return Err("bad_demo".into());
    }
    if body.stores()?.count(KIND_DEMO) >= MAX_DEMOS {
        return Err("too_many_demos".into());
    }
    let mut sanitized = Vec::with_capacity(steps.len());
    let mut replay_args = HashMap::new();
    let mut param_idx = 0usize;
    for (i, st) in steps.iter().enumerate() {
        check_hex32(&st.from_state)?;
        check_hex32(&st.to_state)?;
        if st.from_state == st.to_state {
            return Err("bad_demo".into());
        }
        if i > 0 && st.from_state != steps[i - 1].to_state {
            return Err("disconnected_steps".into());
        }
        let binding = match st.typed_input.as_deref() {
            None | Some("") => None,
            Some(raw) => {
                if !printable(raw, 4096) {
                    return Err("bad_input".into());
                }
                let param_name = format!("text_{param_idx}");
                param_idx += 1;
                // SECURITY: a literal vault value is never stored (CWE-312): one hit becomes its handle, more refuse.
                let hits = match vault {
                    Some(v) => v.leak_scan(body, raw)?,
                    None => Vec::new(),
                };
                if hits.len() == 1 {
                    let handle = format!("{{vault:{}}}", hits[0]);
                    replay_args.insert(param_name, handle.clone());
                    Some(handle)
                } else if hits.len() > 1 {
                    return Err("raw_secret_detected".into());
                } else if is_vault_handle(raw) {
                    replay_args.insert(param_name, raw.to_string());
                    Some(raw.to_string())
                } else {
                    replay_args.insert(param_name.clone(), raw.to_string());
                    Some(format!("{{param:{param_name}}}"))
                }
            }
        };
        sanitized.push(SanitizedStep {
            from_state: st.from_state.clone(),
            action: st.action.clone(),
            to_state: st.to_state.clone(),
            binding,
        });
    }
    let json = serde_json::to_string(&sanitized).map_err(|_| "store".to_string())?;
    if let Some(v) = vault {
        // SECURITY: the whole stored text is scanned once more before it is written (defence in depth).
        if !v.leak_scan(body, &json)?.is_empty() {
            return Err("raw_secret_detected".into());
        }
    }
    let rec = DemoRec {
        app: app.to_string(),
        steps: keep(body, json.as_bytes())?,
        compiled_skill: None,
        created_ms: now_ms(),
    };
    body.stores_write(vec![RecSet::put(KIND_DEMO, id, to_value(&rec)?)])?;
    let start_state = sanitized[0].from_state.clone();
    let goal_state = sanitized[sanitized.len() - 1].to_state.clone();
    Ok((
        DemoSession {
            id: id.into(),
            app: app.into(),
            start_state,
            goal_state,
            steps: sanitized,
            compiled_skill: None,
        },
        replay_args,
    ))
}

fn load(body: &Body, id: &str) -> Result<Option<(DemoRec, Vec<SanitizedStep>)>, String> {
    let Some(rec) = get_as::<DemoRec>(body.stores()?, KIND_DEMO, id)? else {
        return Ok(None);
    };
    let steps: Vec<SanitizedStep> =
        serde_json::from_slice(&kept_bytes(body, &rec.steps)?).map_err(|_| "store".to_string())?;
    Ok(Some((rec, steps)))
}

/// Records a demo's steps as proven atlas transitions and compiles skill `skill_name` from its first to its last
/// state (one success needed, as embodb). The states must already be in the body's atlas. `typing` says what happens to
/// text that was typed on those screens at another time and that the demo does not hold ([`Typing`]); the answer names what
/// the skill leaves out.
///
/// # Errors
/// `bad_demo`, `unknown_demo`, `store`, atlas errors (`unknown_state`, `cross_app`, `bad_action`), skill errors
/// (`bad_name`, `skill_exists`, `typing_left_out` with [`Typing::Ask`], `no_route`, ...), journal errors. The first three
/// skill errors come before anything is recorded, so a compile that is tried again does not count the demo twice.
pub fn compile_to_skill(
    body: &mut Body,
    demo_id: &str,
    skill_name: &str,
    typing: Typing,
) -> Result<Compiled, String> {
    check_id(demo_id, "bad_demo")?;
    let (mut rec, steps) = load(body, demo_id)?.ok_or("unknown_demo")?;
    if steps.is_empty() {
        return Err("bad_demo".into());
    }
    check_name(skill_name)?;
    if body.skills()?.get(skill_name).is_some() {
        return Err("skill_exists".into());
    }
    let atlas = body.atlas()?;
    // SECURITY: a skill that would go on without a text is never made without a word (OWASP LLM06).
    if typing == Typing::Ask && steps.iter().any(|s| text_beside(atlas, &s.from_state, &s.action)) {
        return Err("typing_left_out".into());
    }
    for s in &steps {
        body.record(&s.from_state, &s.action, &s.to_state, true)?;
    }
    let start = steps[0].from_state.clone();
    let goal = steps[steps.len() - 1].to_state.clone();
    let made = body.skill_compile_with(skill_name, &start, &goal, 1, None, typing)?;
    rec.compiled_skill = Some(skill_name.to_string());
    body.stores_write(vec![RecSet::put(KIND_DEMO, demo_id, to_value(&rec)?)])?;
    Ok(made)
}

/// Reads back a recorded demonstration.
///
/// # Errors
/// `bad_demo`, `store`, saga file errors.
pub fn get(body: &Body, id: &str) -> Result<Option<DemoSession>, String> {
    check_id(id, "bad_demo")?;
    let Some((rec, steps)) = load(body, id)? else {
        return Ok(None);
    };
    if steps.is_empty() {
        return Err("store".into());
    }
    Ok(Some(DemoSession {
        id: id.into(),
        app: rec.app,
        start_state: steps[0].from_state.clone(),
        goal_state: steps[steps.len() - 1].to_state.clone(),
        steps,
        compiled_skill: rec.compiled_skill,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::body_vault::Policy;

    struct Tmp(std::path::PathBuf);
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn tmp(name: &str) -> Tmp {
        let d = std::env::temp_dir().join(format!("nxdb-demo-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        Tmp(d)
    }
    fn screen(i: usize) -> crate::body_atlas::UiNode {
        // Different structures (the state id ignores changing names): screen i has i + 1 buttons.
        let kids: Vec<_> = (0..=i)
            .map(|k| serde_json::json!({"role": "button", "name": format!("go {k}")}))
            .collect();
        serde_json::from_value(serde_json::json!({"role": "window", "name": "shop", "children": kids})).unwrap()
    }

    #[test]
    fn emb26_consent_scrub_compile_and_reopen() {
        let t = tmp("flow");
        let mut b = Body::create(&t.0).unwrap();
        let v = Vault::new(&[9u8; 32]).unwrap();
        v.put(
            &mut b,
            "card.number",
            "4111 2222 3333 4444",
            &Policy {
                allow: vec!["app:shop".into()],
                ask_first: false,
                max_per_day: 5,
            },
        )
        .unwrap();
        let ids: Vec<String> = (0..3).map(|i| b.observe_tree("shop", &screen(i)).unwrap().id).collect();
        let act = |n: &str| Action {
            kind: "click".into(),
            target: format!("button:{n}"),
        };
        let step = |a: usize, c: usize, text: Option<&str>| DemoStepInput {
            from_state: ids[a].clone(),
            action: act(&format!("go {a}")),
            to_state: ids[c].clone(),
            typed_input: text.map(Into::into),
        };
        let steps = vec![
            step(0, 1, Some("pay with 4111 2222 3333 4444")),
            step(1, 2, Some("blue shoes")),
        ];
        assert_eq!(
            record_demo(&mut b, "d1", "shop", false, &steps, Some(&v)).unwrap_err(),
            "needs_consent"
        );
        let (s, args) = record_demo(&mut b, "d1", "shop", true, &steps, Some(&v)).unwrap();
        assert_eq!(s.steps[0].binding.as_deref(), Some("{vault:card.number}"));
        assert_eq!(s.steps[1].binding.as_deref(), Some("{param:text_1}"));
        assert_eq!(args["text_1"], "blue shoes");
        // The literal never reaches a body file (skip the active Windows lock file while `b` is open, then verify all files after drop).
        for e in std::fs::read_dir(&t.0).unwrap().flatten() {
            if e.path().is_file() && e.file_name() != crate::body::LOCK_FILE {
                let bytes = std::fs::read(e.path()).unwrap();
                assert!(!String::from_utf8_lossy(&bytes).contains("4111 2222"), "{:?}", e.path());
            }
        }
        let bad = vec![step(0, 1, None), step(2, 0, None)];
        assert_eq!(
            record_demo(&mut b, "d2", "shop", true, &bad, None).unwrap_err(),
            "disconnected_steps"
        );
        // Text that was typed on one of the screens before, and that the demo does not hold: asked for, and the refused
        // compile counted nothing.
        let note = Action {
            kind: "type".into(),
            target: "edit:Note".into(),
        };
        b.record(&ids[1], &note, &ids[1], true).unwrap();
        let seq = b.status().unwrap().seq;
        let refused = compile_to_skill(&mut b, "d1", "checkout", Typing::Ask);
        assert_eq!(refused.unwrap_err(), "typing_left_out");
        assert_eq!(b.status().unwrap().seq, seq);
        let sk = compile_to_skill(&mut b, "d1", "checkout", Typing::Skip).unwrap();
        assert_eq!((&sk.skill.name[..], sk.skill.steps.len()), ("checkout", 2));
        assert_eq!(sk.left_out[0].action, note);
        let seq = b.status().unwrap().seq;
        let again = compile_to_skill(&mut b, "d1", "checkout", Typing::Skip);
        assert_eq!(again.unwrap_err(), "skill_exists");
        assert_eq!(b.status().unwrap().seq, seq);
        let nope = compile_to_skill(&mut b, "nope", "x", Typing::Ask);
        assert_eq!(nope.unwrap_err(), "unknown_demo");
        drop(b);
        for e in std::fs::read_dir(&t.0).unwrap().flatten() {
            if e.path().is_file() {
                let bytes = std::fs::read(e.path()).unwrap();
                assert!(!String::from_utf8_lossy(&bytes).contains("4111 2222"), "{:?}", e.path());
            }
        }
        let b = Body::open(&t.0).unwrap();
        let g = get(&b, "d1").unwrap().unwrap();
        assert_eq!((g.compiled_skill.as_deref(), g.steps.len()), (Some("checkout"), 2));
        assert!(get(&b, "nope").unwrap().is_none());
    }
}

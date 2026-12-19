// =============================================================================
// File: crates/nxdb/src/body_curiosity.rs
// Purpose: NXDB-58.31 (EMB-31 of nexus-embodb carried into NXDB, plan section 2.16): budgeted curiosity inside an
//          explicit sandbox. An exploring agent records the states it reaches and the outgoing (action, next state)
//          edges it sees; `next_step` proposes the edge whose target was visited least (ties by action, then target),
//          while the session's step budget lasts. embodb's study winner (100.0 % coverage vs 27.7 % for random
//          exploration on the same budget; re-run as EMB-30b: 100 % vs 93.4 % with a fixed RNG).
//          Same operations, checks, limits, error codes and answers as nexus-embodb `curiosity.rs`. What NXDB changes:
//          sessions, visits and edges are records of the body's hash-chained journal (verified with the body,
//          readable as of a past moment), and one observation is ONE journal record (embodb writes the visit, the
//          budget and each edge as separate autocommit statements, so a bad edge late in the list left a partial
//          observation; NXDB checks every edge first and writes all or nothing).
// Inputs:  sandbox id, the `in_sandbox` flag (must come from the sandbox launcher, not a model), budgets, observed
//          states and edges (UNTRUSTED).
// Outputs: [`ExplorationStats`], [`NextFrontier`].
// Store layout (records kinds):
//   - `cur_sess`  key `<sandbox id>` -> [`Sess`] (budget, steps spent, sandbox bit, states visited, updated time)
//   - `cur_visit` key `{sha256(sandbox)[..32]}/{state}` -> {count, last_ms}
//   - `cur_edge`  key `{sha256(sandbox)[..32]}/{sha256(from)[..32]}/{sha256(action NUL to)[..32]}` -> {action, to}
//     (digests keep keys short and free of separators a state name may hold)
// Security controls:
//   - Hard sandbox gate (OWASP LLM06, NIST AC-3): sessions refuse to start or step unless `in_sandbox` is true; a
//     step needs remaining budget (`steps_spent < max_steps`), else `budget_exhausted`.
//   - Input validation and caps (CWE-20, CWE-400, CWE-770): ids, states and actions 1..128 printable bytes; budget
//     clamped to 1..=5,000 steps; at most 256 edges per observation (each a record set; embodb has no cap).
//   - Fail closed (CWE-703): damaged stored records are errors (`store`), never defaults.
// Dependencies: serde, serde_json (pinned); crate::body, crate::body_records, crate::body_atlas (`sha256_hex`),
//          crate::body_receipts (`printable`, `now_ms`).
// =============================================================================

use serde::{Deserialize, Serialize};

use crate::body::Body;
use crate::body_atlas::sha256_hex;
use crate::body_receipts::{now_ms, printable};
use crate::body_records::{get_as, to_value, RecSet, RecordsView};

/// Largest step budget of one session.
pub const MAX_BUDGET_STEPS: u32 = 5_000;
/// Most outgoing edges in one observation (keeps one observation inside one journal record).
pub const MAX_EDGES_PER_OBSERVATION: usize = 120;

/// Session records.
pub const KIND_SESS: &str = "cur_sess";
/// Visit counts.
pub const KIND_VISIT: &str = "cur_visit";
/// Frontier edges.
pub const KIND_EDGE: &str = "cur_edge";

/// Summary of a sandboxed exploration session (embodb fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExplorationStats {
    pub sandbox_id: String,
    pub max_steps: u32,
    pub steps_spent: u32,
    pub states_visited: usize,
    pub remaining_budget: u32,
}

/// Recommended next unexplored or least-visited transition (embodb fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NextFrontier {
    pub from_state: String,
    pub action: String,
    pub to_state: String,
    pub to_visits: u64,
}

/// A stored session.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Sess {
    max_steps: u32,
    steps_spent: u32,
    in_sandbox: bool,
    states: usize,
    updated_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Visit {
    count: u64,
    last_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Edge {
    action: String,
    to: String,
}

fn check(s: &str, code: &str) -> Result<(), String> {
    if printable(s, 128) {
        Ok(())
    } else {
        Err(code.into())
    }
}

fn d32(s: &str) -> String {
    sha256_hex(s.as_bytes())[..32].to_string()
}

fn visit_key(sid: &str, state: &str) -> String {
    format!("{}/{state}", d32(sid))
}

fn edge_prefix(sid: &str, from: &str) -> String {
    format!("{}/{}/", d32(sid), d32(from))
}

fn sess(r: &dyn RecordsView, sid: &str) -> Result<Option<Sess>, String> {
    get_as::<Sess>(r, KIND_SESS, sid)
}

fn stats_of(sid: &str, s: &Sess) -> ExplorationStats {
    ExplorationStats {
        sandbox_id: sid.to_string(),
        max_steps: s.max_steps,
        steps_spent: s.steps_spent,
        states_visited: s.states,
        remaining_budget: s.max_steps.saturating_sub(s.steps_spent),
    }
}

/// Creates (or re-arms) a budgeted sandbox exploration session; refuses when `in_sandbox` is false. A second start
/// keeps the steps already spent and sets the new budget (embodb's upsert).
///
/// # Errors
/// `sandbox_required`, `bad_sandbox`, journal errors.
pub fn start_session(body: &mut Body, sandbox_id: &str, in_sandbox: bool, max_steps: u32) -> Result<(), String> {
    // SECURITY: exploration only inside a sandbox the launcher vouched for (OWASP LLM06, NIST AC-3).
    if !in_sandbox {
        return Err("sandbox_required".into());
    }
    check(sandbox_id, "bad_sandbox")?;
    let cap = max_steps.clamp(1, MAX_BUDGET_STEPS);
    let now = now_ms();
    body.stores_change(|r| {
        let s = match sess(r, sandbox_id)? {
            Some(mut s) => {
                s.max_steps = cap;
                s.in_sandbox = true;
                s.updated_ms = now;
                s
            }
            None => Sess {
                max_steps: cap,
                steps_spent: 0,
                in_sandbox: true,
                states: 0,
                updated_ms: now,
            },
        };
        Ok(((), vec![RecSet::put(KIND_SESS, sandbox_id, to_value(&s)?)]))
    })
}

/// Records a reached state and its candidate outgoing edges; spends one step of the budget. Returns the stats.
///
/// # Errors
/// `bad_sandbox`, `bad_state`, `bad_action`, `too_many_edges`, `not_found`, `sandbox_required`, `budget_exhausted`,
/// journal errors.
pub fn record_observation(
    body: &mut Body,
    sandbox_id: &str,
    state_id: &str,
    outgoing: &[(&str, &str)],
) -> Result<ExplorationStats, String> {
    check(sandbox_id, "bad_sandbox")?;
    check(state_id, "bad_state")?;
    if outgoing.len() > MAX_EDGES_PER_OBSERVATION {
        return Err("too_many_edges".into());
    }
    // Every edge is checked before anything is written (all or nothing; CWE-20).
    for (a, t) in outgoing {
        check(a, "bad_action")?;
        check(t, "bad_state")?;
    }
    let now = now_ms();
    body.stores_change(|r| {
        let mut s = sess(r, sandbox_id)?.ok_or("not_found")?;
        if !s.in_sandbox {
            return Err("sandbox_required".into());
        }
        if s.steps_spent >= s.max_steps {
            return Err("budget_exhausted".into());
        }
        let vk = visit_key(sandbox_id, state_id);
        let v = match get_as::<Visit>(r, KIND_VISIT, &vk)? {
            Some(v) => Visit {
                count: v.count.saturating_add(1),
                last_ms: now,
            },
            None => {
                s.states += 1;
                Visit { count: 1, last_ms: now }
            }
        };
        s.steps_spent += 1;
        s.updated_ms = now;
        let mut sets = vec![
            RecSet::put(KIND_VISIT, &vk, to_value(&v)?),
            RecSet::put(KIND_SESS, sandbox_id, to_value(&s)?),
        ];
        let pre = edge_prefix(sandbox_id, state_id);
        let mut seen = std::collections::BTreeSet::new();
        for (a, t) in outgoing {
            let k = format!("{pre}{}", d32(&format!("{a}\0{t}")));
            // INSERT OR IGNORE: an edge already known (or repeated in this list) is written once.
            if r.get(KIND_EDGE, &k).is_none() && seen.insert(k.clone()) {
                sets.push(RecSet::put(
                    KIND_EDGE,
                    &k,
                    to_value(&Edge {
                        action: (*a).to_string(),
                        to: (*t).to_string(),
                    })?,
                ));
            }
        }
        Ok((stats_of(sandbox_id, &s), sets))
    })
}

/// Picks the unvisited or least-visited outgoing edge from `current_state` while budget remains (ties: action,
/// then target, byte order). `None` when the budget is spent or no edge is known.
///
/// # Errors
/// `bad_sandbox`, `bad_state`, `not_found`, `sandbox_required`, `store`.
pub fn next_step(body: &Body, sandbox_id: &str, current_state: &str) -> Result<Option<NextFrontier>, String> {
    check(sandbox_id, "bad_sandbox")?;
    check(current_state, "bad_state")?;
    let r = body.stores()?;
    let s = sess(r, sandbox_id)?.ok_or("not_found")?;
    if !s.in_sandbox {
        return Err("sandbox_required".into());
    }
    if s.steps_spent >= s.max_steps {
        return Ok(None);
    }
    let mut best: Option<(u64, String, String)> = None;
    for (_, v) in r.scan(KIND_EDGE, &edge_prefix(sandbox_id, current_state), usize::MAX) {
        let e: Edge = serde_json::from_value(v).map_err(|_| "store")?;
        let vc = get_as::<Visit>(r, KIND_VISIT, &visit_key(sandbox_id, &e.to))?.map_or(0, |v| v.count);
        let cand = (vc, e.action, e.to);
        if best.as_ref().is_none_or(|b| cand < *b) {
            best = Some(cand);
        }
    }
    Ok(best.map(|(vc, action, to_state)| NextFrontier {
        from_state: current_state.to_string(),
        action,
        to_state,
        to_visits: vc,
    }))
}

/// Session stats.
///
/// # Errors
/// `bad_sandbox`, `not_found`, `store`.
pub fn stats(body: &Body, sandbox_id: &str) -> Result<ExplorationStats, String> {
    check(sandbox_id, "bad_sandbox")?;
    let s = sess(body.stores()?, sandbox_id)?.ok_or("not_found")?;
    Ok(stats_of(sandbox_id, &s))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Tmp(std::path::PathBuf);
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn tmp(name: &str) -> Tmp {
        let d = std::env::temp_dir().join(format!("nxdb-cur-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        Tmp(d)
    }

    /// nexus-embodb's EMB-31 flow: gate, frontier order, budget, reopen.
    #[test]
    fn emb31_sandbox_gate_frontier_and_budget() {
        let t = tmp("flow");
        let mut b = Body::create(&t.0).unwrap();
        assert_eq!(start_session(&mut b, "sb", false, 10).unwrap_err(), "sandbox_required");
        assert_eq!(record_observation(&mut b, "nope", "s0", &[]).unwrap_err(), "not_found");
        start_session(&mut b, "sb", true, 3).unwrap();
        let st = record_observation(&mut b, "sb", "s0", &[("b", "s2"), ("a", "s1"), ("a", "s1")]).unwrap();
        assert_eq!((st.steps_spent, st.states_visited, st.remaining_budget), (1, 1, 2));
        let n = next_step(&b, "sb", "s0").unwrap().unwrap();
        assert_eq!((n.action.as_str(), n.to_state.as_str(), n.to_visits), ("a", "s1", 0));
        record_observation(&mut b, "sb", "s1", &[("back", "s0")]).unwrap();
        let n = next_step(&b, "sb", "s0").unwrap().unwrap();
        assert_eq!((n.action.as_str(), n.to_state.as_str()), ("b", "s2"));
        // A bad edge late in the list writes nothing.
        assert_eq!(
            record_observation(&mut b, "sb", "s2", &[("ok", "s0"), ("", "x")]).unwrap_err(),
            "bad_action"
        );
        assert_eq!(stats(&b, "sb").unwrap().steps_spent, 2);
        record_observation(&mut b, "sb", "s2", &[]).unwrap();
        assert_eq!(
            record_observation(&mut b, "sb", "s0", &[]).unwrap_err(),
            "budget_exhausted"
        );
        assert_eq!(next_step(&b, "sb", "s0").unwrap(), None);
        drop(b);
        let mut b = Body::open_rw(&t.0).unwrap();
        start_session(&mut b, "sb", true, 10).unwrap();
        let s = stats(&b, "sb").unwrap();
        assert_eq!((s.steps_spent, s.states_visited, s.remaining_budget), (3, 3, 7));
    }
}

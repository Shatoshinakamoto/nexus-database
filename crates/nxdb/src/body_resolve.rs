// =============================================================================
// File: crates/nxdb/src/body_resolve.rs
// Purpose: ENW-34 "closest name first" for skill replay. When a replayed skill step's control is not on the
//          screen (an app update renamed it: "Export" -> "Export..." / "Open Export" / "Export as"), the executor
//          first tries the visible control whose name is most similar, before asking a model. Measured on the
//          ENW-23 set (P2P-AI docs/research/enw23-hands-benchmark-measurement.md, 217 renamed controls): the
//          closest name alone solved 88 % with no model time, against 42 % for a 3B model and 32 % for a 1.5B
//          model. About 12 % of plain closest-name picks were wrong, so a pick is taken only when it is clearly
//          ahead (see MIN_RATIO / MIN_LEAD); otherwise the executor asks the model or stops.
// Inputs:  the missing step's target selector (from a stored skill, possibly a peer's: UNTRUSTED) and the list of
//          control selectors the agent sees now (UNTRUSTED, from the screen).
// Outputs: a Resolution: a picked target, "ask the model" with the best candidates, or "stop".
// Security controls:
//   - A guess never presses anything irreversible (OWASP LLM06 excessive agency, ENW-12): when the missing step OR
//     the best candidate names an irreversible action (send, pay, delete, ... body_pack::target_irreversible, the
//     list shared with P2P-AI), the answer is Stop and a person must decide.
//   - Fail safe (NIST SI-10): below the minimum similarity or without a clear lead over the runner-up the answer
//     is AskModel, never a pick. Only the same role can match (a button never stands in for a menu item).
//   - Bounds (CWE-400, CWE-20): at most MAX_CONTROLS visible controls, each at most MAX_TARGET bytes, no control
//     characters; the similarity is O(n*m) on names of at most 256 bytes.
//   - Nothing is stored: a picked target changes only the in-memory run (body.rs), never the journaled skill.
// Dependencies: none beyond crate::body_pack (irreversible verb list).
// =============================================================================

use serde::Serialize;

use crate::body_pack::{last_element, target_irreversible};

/// Lowest similarity (0..=1, difflib ratio of the lower-cased names) for a pick. Chosen on the ENW-23 set: with
/// MIN_LEAD it took 156 of 217 items with 0 wrong; plain closest name took 217 with 26 wrong (in-sample choice:
/// the executor still checks the screen after the step, and a miss ends the run as `diverged`).
pub const MIN_RATIO: f64 = 0.6;
/// Lowest lead of the best candidate over the runner-up for a pick.
pub const MIN_LEAD: f64 = 0.15;
/// Most visible controls read.
pub const MAX_CONTROLS: usize = 512;
/// Longest selector accepted, in bytes (the atlas's own limit).
pub const MAX_TARGET: usize = 256;
/// Action kinds whose target is a control on the screen (keys, waits and app opens are not resolved).
pub const CONTROL_KINDS: &[&str] = &["click", "double_click", "right_click", "type", "scroll"];

/// What the executor should do about a step whose control is missing.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(tag = "resolution", rename_all = "snake_case")]
pub enum Resolution {
    /// Use `target` instead of the missing one (similar enough and clearly ahead).
    Matched { target: String, ratio: f64, runner_up: f64 },
    /// Not sure: ask the model which control does the same thing; `candidates` are the best few, best first.
    AskModel {
        reason: String,
        candidates: Vec<(String, f64)>,
    },
    /// Do not guess: a person decides (`irreversible`), or the step has no control to resolve.
    Stop { reason: String },
}

/// Role and lower-cased visible name of the LAST selector element (`role:Name/role:Name`; a name may hold a `/`).
fn role_name(target: &str) -> (String, String) {
    let last = last_element(target);
    match last.split_once(':') {
        Some((r, n)) => (r.to_ascii_lowercase(), n.to_lowercase()),
        None => (String::new(), last.to_lowercase()),
    }
}

/// Longest common block of `a[alo..ahi]` and `b[blo..bhi]`: (i, j, len); earliest in `a`, then in `b`, on ties
/// (the same choice as Python difflib without junk).
fn longest(a: &[char], b: &[char], alo: usize, ahi: usize, blo: usize, bhi: usize) -> (usize, usize, usize) {
    let mut best = (alo, blo, 0);
    // prev[j+1] = length of the common run ending at a[i-1], b[j].
    let mut prev = vec![0usize; b.len() + 1];
    for (i, ai) in a.iter().enumerate().take(ahi).skip(alo) {
        let mut cur = vec![0usize; b.len() + 1];
        for j in blo..bhi {
            if *ai == b[j] {
                let k = prev[j] + 1;
                cur[j + 1] = k;
                if k > best.2 {
                    best = (i + 1 - k, j + 1 - k, k);
                }
            }
        }
        prev = cur;
    }
    best
}

/// Similarity of two strings in 0..=1: 2*M/T where M counts characters in matching blocks found the
/// Ratcliff/Obershelp way (Python `difflib.SequenceMatcher(None, a, b).ratio()` for strings under 200 characters,
/// where difflib's auto-junk heuristic does not apply).
pub fn ratio(a: &str, b: &str) -> f64 {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let total = a.len() + b.len();
    if total == 0 {
        return 1.0;
    }
    let mut matched = 0usize;
    let mut stack = vec![(0, a.len(), 0, b.len())];
    while let Some((alo, ahi, blo, bhi)) = stack.pop() {
        let (i, j, k) = longest(&a, &b, alo, ahi, blo, bhi);
        if k > 0 {
            matched += k;
            if alo < i && blo < j {
                stack.push((alo, i, blo, j));
            }
            if i + k < ahi && j + k < bhi {
                stack.push((i + k, ahi, j + k, bhi));
            }
        }
    }
    2.0 * matched as f64 / total as f64
}

/// Picks a stand-in for the missing control `missing` (an action of kind `kind`) among the `visible` controls.
///
/// # Errors
/// `bad_control` for a selector that is empty, above MAX_TARGET bytes or has control characters;
/// `too_many_controls` above MAX_CONTROLS.
///
/// # Security
/// Never returns `Matched` for an irreversible step or candidate, below MIN_RATIO or without MIN_LEAD (see module).
pub fn resolve(kind: &str, missing: &str, visible: &[String]) -> Result<Resolution, String> {
    if visible.len() > MAX_CONTROLS {
        return Err("too_many_controls".into());
    }
    let ok = |t: &str| !t.is_empty() && t.len() <= MAX_TARGET && !t.chars().any(char::is_control);
    if !ok(missing) || !visible.iter().all(|t| ok(t)) {
        return Err("bad_control".into());
    }
    if !CONTROL_KINDS.contains(&kind) {
        return Ok(Resolution::Stop {
            reason: "not_a_control".into(),
        });
    }
    // SECURITY: a guessed control never stands in for an irreversible step (send, pay, delete ...).
    if target_irreversible(missing) {
        return Ok(Resolution::Stop {
            reason: "irreversible".into(),
        });
    }
    // The control is there after all (the agent asked anyway): use it as is.
    if visible.iter().any(|v| v == missing) {
        return Ok(Resolution::Matched {
            target: missing.to_string(),
            ratio: 1.0,
            runner_up: 0.0,
        });
    }
    let (role, name) = role_name(missing);
    let mut scored: Vec<(String, f64)> = visible
        .iter()
        .filter_map(|v| {
            let (r, n) = role_name(v);
            // SECURITY: only the same role can stand in (a button never replaces a menu item or an edit box).
            (r == role).then(|| (v.clone(), ratio(&name, &n)))
        })
        .collect();
    // Best first; ties keep screen order (stable sort), as the ENW-23 harness does.
    scored.sort_by(|x, y| y.1.total_cmp(&x.1));
    let Some((best, r)) = scored.first().cloned() else {
        return Ok(Resolution::AskModel {
            reason: "no_same_role".into(),
            candidates: Vec::new(),
        });
    };
    let runner_up = scored.get(1).map_or(0.0, |s| s.1);
    // SECURITY: even a clear match is not pressed when it names an irreversible action.
    if target_irreversible(&best) {
        return Ok(Resolution::Stop {
            reason: "irreversible".into(),
        });
    }
    if r >= MIN_RATIO && r - runner_up >= MIN_LEAD {
        return Ok(Resolution::Matched {
            target: best,
            ratio: r,
            runner_up,
        });
    }
    scored.truncate(5);
    let reason = if r < MIN_RATIO {
        "low_similarity"
    } else {
        "no_clear_lead"
    };
    Ok(Resolution::AskModel {
        reason: reason.into(),
        candidates: scored,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(xs: &[&str]) -> Vec<String> {
        xs.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn ratio_equals_python_difflib() {
        // Values from Python 3 difflib.SequenceMatcher(None, a, b).ratio().
        let close = |a: f64, b: f64| (a - b).abs() < 1e-12;
        assert!(close(ratio("export", "export..."), 0.8));
        assert!(close(ratio("export", "open export"), 12.0 / 17.0));
        assert!(close(ratio("abcd", "bcde"), 0.75));
        assert!(close(ratio("", ""), 1.0));
        assert!(close(ratio("save", "store"), 4.0 / 9.0));
    }

    #[test]
    fn renamed_control_is_picked_when_clearly_ahead() {
        let r = resolve(
            "click",
            "menuitem:File/menuitem:Export",
            &v(&["menuitem:Export...", "menuitem:Print", "button:Export..."]),
        )
        .unwrap();
        assert!(matches!(r, Resolution::Matched { ref target, .. } if target == "menuitem:Export..."));
    }

    #[test]
    fn close_runner_up_asks_the_model() {
        let r = resolve("click", "button:Save", &v(&["button:Save as", "button:Save all"])).unwrap();
        assert!(
            matches!(r, Resolution::AskModel { ref reason, ref candidates } if reason == "no_clear_lead" && candidates.len() == 2)
        );
        let r = resolve("click", "button:Save", &v(&["button:Store"])).unwrap();
        assert!(matches!(r, Resolution::AskModel { ref reason, .. } if reason == "low_similarity"));
        let r = resolve("click", "button:Save", &v(&["menuitem:Save..."])).unwrap();
        assert!(matches!(r, Resolution::AskModel { ref reason, .. } if reason == "no_same_role"));
    }

    #[test]
    fn irreversible_steps_and_candidates_stop() {
        let r = resolve("click", "button:Send", &v(&["button:Send now"])).unwrap();
        assert_eq!(
            r,
            Resolution::Stop {
                reason: "irreversible".into()
            }
        );
        // The missing step is harmless but the closest control deletes: stop, do not press.
        let r = resolve("click", "button:Remov", &v(&["button:Remove", "button:Help"])).unwrap();
        assert_eq!(
            r,
            Resolution::Stop {
                reason: "irreversible".into()
            }
        );
        let r = resolve("key", "ctrl+s", &v(&["button:Save"])).unwrap();
        assert_eq!(
            r,
            Resolution::Stop {
                reason: "not_a_control".into()
            }
        );
    }

    #[test]
    fn hostile_input_is_refused() {
        assert_eq!(resolve("click", "", &v(&["button:A"])).unwrap_err(), "bad_control");
        assert_eq!(
            resolve("click", "button:A", &v(&["button:\u{7}"])).unwrap_err(),
            "bad_control"
        );
        assert_eq!(
            resolve("click", &"x".repeat(MAX_TARGET + 1), &[]).unwrap_err(),
            "bad_control"
        );
        let many = vec!["button:A".to_string(); MAX_CONTROLS + 1];
        assert_eq!(resolve("click", "button:B", &many).unwrap_err(), "too_many_controls");
    }
}

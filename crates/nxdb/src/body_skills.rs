// =============================================================================
// File: crates/nxdb/src/body_skills.rs
// Purpose: NXDB-58.5 (EMB-5 carried into NXDB, plan section 2.16): the skill library of an embodied body. Motor
//          skills in the spirit of Soar "chunking": a route through the screen atlas that has proven itself (every
//          edge succeeded at least `min_successes` times) becomes a named, parameterised skill with a start-state
//          precondition and a goal-state postcondition. Running a skill hands out one step at a time and checks the
//          screen after every step; a different screen ends the run (`diverged`) with a fresh route from where the
//          agent really is. Whole-run outcomes are counted, so a skill that stops working loses reliability.
//          Same rules, error codes, answers and export format (`nexus-embodb-skill-v1`, same SHA-256 digest) as
//          nexus-embodb `skills.rs`, so skills move between the two.
//          What NXDB changes: the library is a faculty of the body: `skill_add`, `skill_count` and
//          `skill_forget` records in the body's hash-chained journal (time travel, verify) instead of rows in a
//          separate SQLite file; every record is re-checked against the atlas on replay.
// Inputs:  names, arguments and observed states from an agent or a model (UNTRUSTED); exported skills from a peer
//          (UNTRUSTED). The library never acts on the computer; it hands out steps and checks results.
// Outputs: skills, next steps, run outcomes, exports.
// Security controls:
//   - Privacy (CWE-359): text an agent types comes in as run arguments, lives only in the in-memory run
//     (body_runs.rs) and is never journaled; skills store `{param}` slots instead.
//   - Only proven routes become skills, and every step is checked against the expected screen before the next
//     one is handed out.
//   - Input validation on write and on every replay (CWE-20): name and parameter names 1..64 of
//     `A-Z a-z 0-9 . _ -`; app = the app of the start state; steps chain from the start to the goal through states
//     the atlas knows; actions allow-listed; a parameter only on a `type` step and only one the skill declares.
//   - Integrity (CWE-345): an import must carry the SHA-256 of its canonical content; a mismatch is refused.
//     Canonical JSON sorts every object's keys, so the digest does not depend on a JSON library's key order.
//   - Bounds (CWE-400, CWE-770): <= 64 steps, <= 16 parameters, argument <= 4 KiB, <= 10,000 skills, <= 256 open
//     runs per body.
// Dependencies: serde / serde_json (pinned); crate::body_atlas.
// =============================================================================

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::body_atlas::{sha256_hex, Action, Atlas, Route, TypingDetour};

/// Kind tag of an exported skill (JSON); the same as nexus-embodb's, so exports move both ways.
pub const EXPORT_KIND: &str = "nexus-embodb-skill-v1";
/// Most steps in one skill.
pub const MAX_STEPS: usize = 64;
/// Most parameters in one skill.
pub const MAX_PARAMS: usize = 16;
/// Most skills in a body.
pub const MAX_SKILLS: usize = 10_000;
/// Most runs open at once.
pub const MAX_RUNS: usize = 256;
/// ENW-29: what a whole skill does, one word of the P2P-AI remote-hands intent menu (`embodiedscope.Intents`, the same
/// list in the same order). There is deliberately no pay, send, publish, delete or credential intent (ENW-12). A
/// skill may carry none; exports and packs without it verify exactly as before.
pub const SKILL_INTENTS: &[&str] = &[
    "navigate",
    "read",
    "click",
    "type_handle",
    "select",
    "scroll",
    "edit_document",
    "create_file",
    "move_file",
    "rename_file",
    "print",
    "capture",
    "move_robot",
    "wait",
];

/// Checks an optional skill intent against [`SKILL_INTENTS`] (CWE-20 allow-list).
///
/// # Errors
/// `bad_intent`.
pub fn check_intent(i: Option<&str>) -> Result<(), String> {
    match i {
        Some(x) if !SKILL_INTENTS.contains(&x) => Err("bad_intent".into()),
        _ => Ok(()),
    }
}
/// Largest run argument (bytes).
pub const MAX_ARGUMENT_BYTES: usize = 4096;

/// One step of a skill.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SkillStep {
    /// Screen the step starts on.
    pub expect_from: String,
    pub action: Action,
    /// Screen the step must lead to.
    pub expect_to: String,
    /// For `type` steps: the parameter whose value is typed (never a literal).
    pub param: Option<String>,
}

/// One stored skill (checkpoint form).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SkillRec {
    pub app: String,
    pub start_state: String,
    pub goal_state: String,
    pub steps: Vec<SkillStep>,
    pub params: Vec<String>,
    pub ok: u64,
    pub fail: u64,
    pub created_ms: u64,
    pub updated_ms: u64,
    /// Came from a peer pack: never re-shared (EMB-15). Absent = false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub peer: bool,
    /// ENW-29: what the skill does, one of [`SKILL_INTENTS`]. Absent = untagged (older bodies and packs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct SkillExportBody {
    kind: String,
    name: String,
    app: String,
    start_state: String,
    goal_state: String,
    steps: Vec<SkillStep>,
    params: Vec<String>,
    #[serde(default)]
    intent: Option<String>,
}

// Serde structs accept positional JSON arrays. The Go reader accepts objects only,
// so enforce object shape before typed decoding to keep both readers in lockstep.
fn parse_skill_body(body: &Value) -> Result<SkillExportBody, String> {
    let object = body.as_object().ok_or("bad_export")?;
    let steps = object.get("steps").and_then(Value::as_array).ok_or("bad_export")?;
    for step in steps {
        let step = step.as_object().ok_or("bad_export")?;
        if !step.get("action").is_some_and(Value::is_object) {
            return Err("bad_export".into());
        }
    }
    serde_json::from_value(body.clone()).map_err(|_| "bad_export".into())
}

/// A skill as returned to callers.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Skill {
    pub name: String,
    pub app: String,
    pub start_state: String,
    pub goal_state: String,
    pub steps: Vec<SkillStep>,
    pub params: Vec<String>,
    pub ok: u64,
    pub fail: u64,
    /// Laplace reliability (ok+1)/(ok+fail+2) of whole runs.
    pub reliability: f64,
    /// ENW-29 intent tag, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub intent: Option<String>,
}

/// What a compile does with text that was typed on a screen of the route without changing the screen. Whether such a
/// step belongs to the skill cannot be read from the atlas, and a skill that presses "Send" without the address is worse
/// than none, so nothing is decided silently.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Typing {
    /// Refuse with `typing_left_out`: the person decides.
    #[default]
    Ask,
    /// Put it into the skill, on its screen, in the order in which it was first recorded (a step that a pack brought
    /// first keeps the place it got there); each gets a parameter. Text that opened another screen, from which steps led
    /// back (a list of suggestions), cannot be put in: it is named in [`Compiled::left_out`].
    Include,
    /// Leave it out and name it in [`Compiled::left_out`].
    Skip,
}

impl Typing {
    /// The choice named `word`: `include` or `skip`; none = [`Typing::Ask`].
    ///
    /// # Errors
    /// `bad_typing` for any other word (CWE-20).
    pub fn parse(word: Option<&str>) -> Result<Self, String> {
        match word {
            None => Ok(Typing::Ask),
            Some("include") => Ok(Typing::Include),
            Some("skip") => Ok(Typing::Skip),
            Some(_) => Err("bad_typing".into()),
        }
    }
}

/// A step that worked on a screen of the route and is not in the skill: one that left the screen as it was, or typed text
/// that opened a screen beside the route.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct LeftOut {
    pub state: String,
    pub action: Action,
    /// The screen that the text opened, for example a list of suggestions; absent when the screen stayed as it was.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
}

/// A skill that was just compiled, and what it does not do.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Compiled {
    #[serde(flatten)]
    pub skill: Skill,
    /// The first [`MAX_STEPS`] steps that were left out, typed text first; absent when there were none. Text that was typed
    /// on the last screen is among them: it comes after the skill.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub left_out: Vec<LeftOut>,
    /// How many more there are than `left_out` has room for; absent when it names them all.
    #[serde(skip_serializing_if = "is_zero")]
    pub left_out_more: usize,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// What the agent must do next in a run.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct NextStep {
    pub run: String,
    pub index: usize,
    pub of: usize,
    pub action: Action,
    /// Text to type for a `type` step (from the run's arguments; never stored).
    pub text: Option<String>,
    /// Screen the agent should see after the action.
    pub expect: String,
    /// The run was cut at this action, and the screen does not tell whether it was carried out (it looks the same
    /// before and after): check for its effect before doing it again. Only in the answer of `Body::skill_resume`.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub maybe_done: bool,
}

/// Outcome of reporting the screen after a step.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum RunStatus {
    /// Step matched; here is the next one.
    Next(NextStep),
    /// The goal screen was reached.
    Done { run: String, skill: String },
    /// The screen was not the expected one; the run ended. `replan` is a fresh atlas route to the goal, if any.
    Diverged {
        run: String,
        expected: String,
        observed: String,
        replan: Option<Route>,
    },
    /// Only from `Body::skill_resume`: the run was cut at an action that cannot be undone, and nobody knows whether it
    /// was carried out. A person looks and, if needed, does it; the run then goes on from the screen after it.
    AskPerson(NextStep),
}

/// An open run (memory only: it holds the typed text).
#[derive(Debug)]
pub(crate) struct Run {
    pub(crate) skill: Skill,
    /// SHA-256 of the skill's content, as in its export.
    pub(crate) digest: String,
    pub(crate) index: usize,
    pub(crate) args: BTreeMap<String, String>,
    /// Time in the journaled position that this copy of the run stands at.
    pub(crate) stamp: u64,
}

/// One step of a route: `(from, action, to)`.
pub(crate) type WayStep = (String, Action, String);

/// A skill that is worked out and not stored yet, with what it leaves out ([`Compiled`]).
pub(crate) struct Layout {
    pub(crate) skill: SkillRec,
    pub(crate) left_out: Vec<LeftOut>,
    pub(crate) left_out_more: usize,
}

/// What this machine did with success on screen `from` beside a route's own steps there (`own`): the steps that left the
/// screen as it was, with their counts ([`Atlas::local_loops`]), and the texts that opened another screen for a moment
/// ([`Atlas::local_typing_detours`]). An action of the route, or one that stayed on the screen at another time, is not named
/// twice.
#[allow(clippy::type_complexity)]
fn beside(atlas: &Atlas, from: &str, own: &[&Action]) -> (Vec<(Action, u64, u64)>, Vec<TypingDetour>) {
    let mut loops = atlas.local_loops(from);
    loops.retain(|(a, ..)| !own.contains(&a));
    let mut detours = atlas.local_typing_detours(from);
    detours.retain(|d| !own.contains(&&d.action) && !loops.iter().any(|(l, ..)| *l == d.action));
    (loops, detours)
}

/// Skill and parameter names: 1..64 of `A-Z a-z 0-9 . _ -`.
pub fn check_name(n: &str) -> Result<(), String> {
    if !n.is_empty() && n.len() <= 64 && n.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)) {
        Ok(())
    } else {
        Err("bad_name".into())
    }
}

/// The skill faculty.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Skills {
    pub(crate) skills: BTreeMap<String, SkillRec>,
}

impl Skills {
    /// One skill with its reliability.
    pub fn get(&self, name: &str) -> Option<Skill> {
        self.skills.get(name).map(|r| skill_of(name, r))
    }

    /// Skills, optionally of one app, sorted by name.
    pub fn list(&self, app: Option<&str>) -> Vec<Skill> {
        self.skills
            .iter()
            .filter(|(_, r)| app.is_none_or(|a| r.app == a))
            .map(|(n, r)| skill_of(n, r))
            .collect()
    }

    /// NXDB-69: skills, optionally of one app and / or with one intent tag (ENW-29), sorted by name. An agent
    /// that needs "print" reads the few skills tagged so instead of every skill name.
    ///
    /// # Errors
    /// `bad_intent` when `intent` is not on the menu ([`SKILL_INTENTS`]): a typo answers an error, not an empty
    /// list that reads as "no such skill" (CWE-20).
    pub fn list_by(&self, app: Option<&str>, intent: Option<&str>) -> Result<Vec<Skill>, String> {
        check_intent(intent)?;
        Ok(self
            .skills
            .iter()
            .filter(|(_, r)| app.is_none_or(|a| r.app == a) && intent.is_none_or(|i| r.intent.as_deref() == Some(i)))
            .map(|(n, r)| skill_of(n, r))
            .collect())
    }

    /// NXDB-67: the `(app, intent)` pairs at least one skill is tagged with, each with the time (ms) its newest
    /// such skill was added (compiled here or imported). One pass, borrowed keys: the gap rows ask "does a skill
    /// for this exist now, and since when" for every row.
    pub fn tagged(&self) -> BTreeMap<(&str, &str), u64> {
        let mut m = BTreeMap::new();
        for r in self.skills.values() {
            if let Some(i) = r.intent.as_deref() {
                let t = m.entry((r.app.as_str(), i)).or_insert(0);
                *t = r.created_ms.max(*t);
            }
        }
        m
    }

    /// True when the skill came from a peer pack.
    pub fn is_peer(&self, name: &str) -> bool {
        self.skills.get(name).is_some_and(|r| r.peer)
    }

    pub fn len(&self) -> usize {
        self.skills.len()
    }

    pub fn is_empty(&self) -> bool {
        self.skills.is_empty()
    }

    /// Checks a new skill (on write and on every replay, CWE-20). States must be known to `atlas` at this point
    /// of the journal; with `None` (a checkpoint decoded on its own, NXDB-58.5b) only the shape is checked, in the
    /// same order, and `verify` proves the checkpoint equal to a replay that checked the states.
    pub(crate) fn check_add(&self, name: &str, r: &SkillRec, atlas: Option<&Atlas>) -> Result<(), String> {
        self.check_shape(name, r, atlas)?;
        if r.ok != 0 || r.fail != 0 {
            return Err("bad_export".into());
        }
        Ok(())
    }

    /// [`Skills::check_add`] without its last rule (a new skill has no outcomes yet): a checkpoint's skills carry
    /// their outcome counts and are checked by this in place (NXDB-58.5d: no copy of each record to zero them).
    fn check_shape(&self, name: &str, r: &SkillRec, atlas: Option<&Atlas>) -> Result<(), String> {
        check_name(name)?;
        if self.skills.contains_key(name) {
            return Err("skill_exists".into());
        }
        if self.skills.len() >= MAX_SKILLS {
            return Err("too_many_skills".into());
        }
        if r.steps.is_empty() {
            return Err("bad_export".into());
        }
        check_intent(r.intent.as_deref())?;
        if r.steps.len() > MAX_STEPS || r.params.len() > MAX_PARAMS {
            return Err("too_long".into());
        }
        for (i, p) in r.params.iter().enumerate() {
            check_name(p)?;
            if r.params[..i].contains(p) {
                return Err("bad_export".into());
            }
        }
        if atlas.is_some_and(|a| a.app_of(&r.start_state) != Some(r.app.as_str())) {
            return Err("unknown_state".into());
        }
        let mut prev = r.start_state.as_str();
        for s in &r.steps {
            s.action.key()?;
            let known = |st: &str| atlas.is_none_or(|a| a.app_of(st).is_some());
            if s.expect_from != prev || !known(&s.expect_from) || !known(&s.expect_to) {
                return Err("unknown_state".into());
            }
            if let Some(p) = &s.param {
                if !r.params.contains(p) || s.action.kind != "type" {
                    return Err("bad_export".into());
                }
            }
            prev = &s.expect_to;
        }
        if prev != r.goal_state {
            return Err("bad_export".into());
        }
        Ok(())
    }

    /// Adds a checked skill. `atlas` as in [`Skills::check_add`] (`None` for a journal-tail record applied when
    /// the skills are first used: shape checks only, like a checkpoint).
    pub(crate) fn apply_add(
        &mut self,
        name: &str,
        mut r: SkillRec,
        atlas: Option<&Atlas>,
        t: u64,
    ) -> Result<(), String> {
        self.check_add(name, &r, atlas)?;
        r.created_ms = t;
        r.updated_ms = t;
        self.skills.insert(name.to_string(), r);
        Ok(())
    }

    pub(crate) fn check_known(&self, name: &str) -> Result<(), String> {
        if self.skills.contains_key(name) {
            Ok(())
        } else {
            Err("unknown_skill".into())
        }
    }

    pub(crate) fn apply_count(&mut self, name: &str, ok: bool, t: u64) -> Result<(), String> {
        let r = self.skills.get_mut(name).ok_or("unknown_skill")?;
        if ok {
            r.ok = r.ok.saturating_add(1);
        } else {
            r.fail = r.fail.saturating_add(1);
        }
        r.updated_ms = t;
        Ok(())
    }

    pub(crate) fn apply_forget(&mut self, name: &str) -> Result<(), String> {
        self.skills
            .remove(name)
            .map(|_| ())
            .ok_or_else(|| "unknown_skill".into())
    }

    /// Rebuilds the faculty from a checkpoint, shape checks only (NXDB-58.5b: a skill list must not decode the
    /// atlas). The atlas checks were made when each skill was added (the atlas never forgets a state), and `verify`
    /// proves the checkpoint equal to a replay that makes them again.
    pub(crate) fn from_checkpoint(c: BTreeMap<String, SkillRec>) -> Result<Self, String> {
        if c.len() > MAX_SKILLS {
            return Err("skills checkpoint above the caps".into());
        }
        let mut s = Skills::default();
        for (n, r) in c {
            // SECURITY (CWE-20): every rule of a new skill but its zero outcome counts, checked on the record as
            // stored (the counts, times and peer flag are kept as they are).
            s.check_shape(&n, &r, None)
                .map_err(|_| "skills checkpoint: bad skill".to_string())?;
            s.skills.insert(n, r);
        }
        Ok(s)
    }

    /// The new skill of a compile: the most reliable route `from` -> `goal` with every edge at least
    /// `min_successes` (1..=1000) and reliability >= 0.5; `type` steps get parameters `text_1`, `text_2`, ...
    ///
    /// Also answers the steps that worked on the route's screens, changed none of them and are not in the skill, and typed
    /// text that opened a screen beside the route from which steps led back. Text on the goal screen is named, but not asked
    /// for: the skill ends there. `typing` says what happens to typed text among them; text with a way back of more than one
    /// step is only named. A step with the same action as the route's own one on that screen is that step, not another one.
    ///
    /// # Security
    /// Only successes this machine measured itself count as proof ([`Atlas::local_edge_counts`]). An edge known
    /// only from a peer pack answers `not_proven` until it has been walked here, so a compiled skill, which is
    /// exported under this machine's key, never rests on a peer's claim (EMB-15, CWE-345).
    ///
    /// # Errors
    /// `bad_name`, `bad_min`, `skill_exists`, `too_many_skills`, `no_route`, `already_there`, `too_long`,
    /// `not_proven` (also for typed text to be included), `unknown_state`, `typing_left_out` ([`Typing::Ask`]).
    pub(crate) fn compile(
        &self,
        atlas: &Atlas,
        name: &str,
        from: &str,
        goal: &str,
        min_successes: u64,
        typing: Typing,
    ) -> Result<Layout, String> {
        check_name(name)?;
        if !(1..=1000).contains(&min_successes) {
            return Err("bad_min".into());
        }
        self.check_new(name)?;
        let route = atlas.plan(from, goal, 0.5)?.ok_or("no_route")?;
        let way: Vec<WayStep> = route.steps.into_iter().map(|s| (s.from, s.action, s.to)).collect();
        Self::lay_out(atlas, &way, min_successes, typing, false)
    }

    /// Whether a new skill `name` has a place here.
    ///
    /// # Errors
    /// `bad_name`, `skill_exists`, `too_many_skills`.
    pub(crate) fn check_new(&self, name: &str) -> Result<(), String> {
        check_name(name)?;
        if self.skills.contains_key(name) {
            return Err("skill_exists".into());
        }
        if self.skills.len() >= MAX_SKILLS {
            return Err("too_many_skills".into());
        }
        Ok(())
    }

    /// Works out the skill over exactly the steps of `way`, with the typed text beside it treated as `typing` says. Nothing
    /// is stored.
    ///
    /// * `shown`: the person has just shown these very steps (a demonstration), so they need no earlier proof. Text that is
    ///   put in from beside the way needs `min_successes` in any case.
    ///
    /// # Errors
    /// `already_there`, `typing_left_out`, `not_proven`, `too_long`, `unknown_state`.
    pub(crate) fn lay_out(
        atlas: &Atlas,
        way: &[WayStep],
        min_successes: u64,
        typing: Typing,
        shown: bool,
    ) -> Result<Layout, String> {
        let (start, goal) = match (way.first(), way.last()) {
            (Some((from, ..)), Some((_, _, goal))) if from != goal => (from, goal),
            _ => return Err("already_there".into()),
        };
        let app = atlas.app_of(start).ok_or("unknown_state")?.to_string();
        // The way with the typed text that belongs before its steps: (from, action, to, needs a proof).
        let (mut all, mut typed, mut other) = (Vec::new(), Vec::new(), Vec::new());
        let mut looked_at: Vec<&str> = Vec::new();
        for (from, action, to) in way {
            // A demonstration may come to a screen twice: what was done beside it is asked about and named once.
            if !looked_at.contains(&from.as_str()) {
                looked_at.push(from);
                let own: Vec<&Action> = way.iter().filter(|w| w.0 == *from).map(|w| &w.1).collect();
                let (loops, detours) = beside(atlas, from, &own);
                // SECURITY: a skill that would go on without the text is never made without a word (OWASP LLM06). Text with
                // a longer way back than one step does not count here: a search that opened its results, from which the agent
                // came back later, looks the same, and nearly every screen has such a field. It is named instead.
                let asked = detours.iter().any(|d| d.straight_back) || loops.iter().any(|(a, ..)| a.kind == "type");
                if typing == Typing::Ask && asked {
                    return Err("typing_left_out".into());
                }
                typed.extend(detours.into_iter().map(|d| LeftOut {
                    state: from.clone(),
                    action: d.action,
                    to: Some(d.to),
                }));
                for (action, ok, fail) in loops {
                    let is_text = action.kind == "type";
                    match (is_text, typing) {
                        // The rule of the route itself: reliability of at least 0.5.
                        (true, Typing::Include) if ok < fail => return Err("not_proven".into()),
                        (true, Typing::Include) => all.push((from, action, from, true)),
                        _ => {
                            let list = if is_text { &mut typed } else { &mut other };
                            list.push(LeftOut {
                                state: from.clone(),
                                action,
                                to: None,
                            });
                        }
                    }
                }
            }
            all.push((from, action.clone(), to, !shown));
        }
        // Text on the last screen comes after the skill, so it is no question; but the skill does not type it.
        if !looked_at.contains(&goal.as_str()) {
            let loops = atlas.local_loops(goal).into_iter();
            typed.extend(loops.filter(|(a, ..)| a.kind == "type").map(|(action, ..)| LeftOut {
                state: goal.clone(),
                action,
                to: None,
            }));
        }
        if all.len() > MAX_STEPS {
            return Err("too_long".into());
        }
        let (mut steps, mut params) = (Vec::new(), Vec::new());
        for (from, action, to, prove) in all {
            // Chunk only what has been seen to work repeatedly.
            // SECURITY: seen HERE: a peer's counts are not proof (EMB-15).
            if prove && atlas.local_edge_counts(from, &action, to)?.0 < min_successes {
                return Err("not_proven".into());
            }
            let param = if action.kind == "type" {
                if params.len() >= MAX_PARAMS {
                    return Err("too_long".into());
                }
                let p = format!("text_{}", params.len() + 1);
                params.push(p.clone());
                Some(p)
            } else {
                None
            };
            steps.push(SkillStep {
                expect_from: from.clone(),
                action,
                expect_to: to.clone(),
                param,
            });
        }
        // Typed text first: it is what a person must hear about when the list is cut (CWE-223).
        typed.append(&mut other);
        let left_out_more = typed.len().saturating_sub(MAX_STEPS);
        typed.truncate(MAX_STEPS);
        let skill = SkillRec {
            app,
            start_state: start.clone(),
            goal_state: goal.clone(),
            steps,
            params,
            ok: 0,
            fail: 0,
            created_ms: 0,
            updated_ms: 0,
            peer: false,
            intent: None,
        };
        Ok(Layout {
            skill,
            left_out: typed,
            left_out_more,
        })
    }

    /// Proposes skills: proven multi-step routes between labelled states of `app`. Returns
    /// `(from_label, to_label, steps)`; nothing is stored. "Proven" is the rule of [`Self::compile`]: successes
    /// this machine measured itself, so nothing is proposed that a compile would refuse as `not_proven`. When text was
    /// typed on one of the screens without changing it, the compile still asks what to do with it ([`Typing`]); `steps`
    /// does not count it.
    pub fn suggest(
        &self,
        atlas: &Atlas,
        app: &str,
        min_successes: u64,
    ) -> Result<Vec<(String, String, usize)>, String> {
        let labels = atlas.labels(app);
        let mut out = Vec::new();
        for (fid, fl) in &labels {
            for (tid, tl) in &labels {
                if fid == tid {
                    continue;
                }
                if let Some(r) = atlas.plan(fid, tid, 0.5)? {
                    let mut proven = r.steps.len() > 1;
                    for s in &r.steps {
                        // SECURITY: local evidence only, as in `compile` (EMB-15).
                        if atlas.local_edge_counts(&s.from, &s.action, &s.to)?.0 < min_successes {
                            proven = false;
                        }
                    }
                    if proven {
                        out.push((fl.clone(), tl.clone(), r.steps.len()));
                    }
                }
            }
        }
        Ok(out)
    }

    /// Exports a skill as JSON with a SHA-256 digest over its canonical content (counts excluded); the same bytes
    /// and digest nexus-embodb's `export` gives.
    ///
    /// # Errors
    /// `unknown_skill`.
    pub fn export(&self, name: &str) -> Result<Value, String> {
        let s = self.skills.get(name).ok_or("unknown_skill")?;
        let mut body = serde_json::json!({"kind": EXPORT_KIND, "name": name, "app": s.app, "start_state": s.start_state,
            "goal_state": s.goal_state, "steps": s.steps, "params": s.params});
        // ENW-29: the intent is part of the signed content only when present, so untagged exports keep their digest.
        if let Some(i) = &s.intent {
            body["intent"] = Value::from(i.as_str());
        }
        let digest = sha256_hex(canonical(&body).as_bytes());
        Ok(serde_json::json!({"skill": body, "sha256": digest}))
    }

    /// Checks an exported skill (digest, shape) and returns its name and record (zero counts). The atlas and
    /// library checks follow in [`Skills::check_add`] when it is journaled.
    ///
    /// # Errors
    /// `bad_export`, `digest_mismatch`, `bad_name`, `too_long`.
    pub(crate) fn parse_import(v: &Value) -> Result<(String, SkillRec), String> {
        let body = v.get("skill").ok_or("bad_export")?;
        let want = v.get("sha256").and_then(Value::as_str).ok_or("bad_export")?;
        let b = parse_skill_body(body)?;
        // SECURITY: digest over the canonical re-serialisation of the typed content (CWE-345); the intent is covered
        // when present (a peer cannot add or change it without breaking the digest).
        let mut canon = serde_json::json!({"kind": b.kind, "name": b.name, "app": b.app, "start_state": b.start_state,
            "goal_state": b.goal_state, "steps": b.steps, "params": b.params});
        if let Some(i) = &b.intent {
            canon["intent"] = Value::from(i.as_str());
        }
        if sha256_hex(canonical(&canon).as_bytes()) != want {
            return Err("digest_mismatch".into());
        }
        if b.kind != EXPORT_KIND || b.steps.is_empty() {
            return Err("bad_export".into());
        }
        check_name(&b.name)?;
        check_intent(b.intent.as_deref())?;
        if b.steps.len() > MAX_STEPS || b.params.len() > MAX_PARAMS {
            return Err("too_long".into());
        }
        Ok((
            b.name,
            SkillRec {
                app: b.app,
                start_state: b.start_state,
                goal_state: b.goal_state,
                steps: b.steps,
                params: b.params,
                ok: 0,
                fail: 0,
                created_ms: 0,
                updated_ms: 0,
                peer: false,
                intent: b.intent,
            },
        ))
    }
}

fn skill_of(name: &str, r: &SkillRec) -> Skill {
    Skill {
        name: name.to_string(),
        app: r.app.clone(),
        start_state: r.start_state.clone(),
        goal_state: r.goal_state.clone(),
        steps: r.steps.clone(),
        params: r.params.clone(),
        ok: r.ok,
        fail: r.fail,
        reliability: (r.ok as f64 + 1.0) / ((r.ok + r.fail) as f64 + 2.0),
        intent: r.intent.clone(),
    }
}

/// Compact JSON with every object's keys sorted (the digest input; independent of a JSON library's key order).
pub fn canonical(v: &Value) -> String {
    let mut out = String::new();
    write_canonical(v, &mut out);
    out
}

fn write_canonical(v: &Value, out: &mut String) {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String(k.clone()).to_string());
                out.push(':');
                write_canonical(&m[k.as_str()], out);
            }
            out.push('}');
        }
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(x, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

/// The next step of a run.
pub(crate) fn step_of(id: &str, run: &Run) -> NextStep {
    let s = &run.skill.steps[run.index];
    NextStep {
        run: id.to_string(),
        index: run.index,
        of: run.skill.steps.len(),
        action: s.action.clone(),
        text: s.param.as_ref().and_then(|p| run.args.get(p).cloned()),
        expect: s.expect_to.clone(),
        maybe_done: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_json_sorts_keys_at_every_level() {
        let v = serde_json::json!({"b": [{"z": 1, "a": null}], "a": "x\"y"});
        assert_eq!(canonical(&v), r#"{"a":"x\"y","b":[{"a":null,"z":1}]}"#);
        // Equal to serde_json's own output when its maps are sorted (the default build), as nexus-embodb hashes.
        assert_eq!(canonical(&v), v.to_string());
    }
    #[test]
    fn skill_body_shape_matches_shared_cross_language_vectors() {
        let doc: Value =
            serde_json::from_str(include_str!("../tests/data/embodied-pack-cross-language-vectors.json")).unwrap();
        for case in doc["skill_body_cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let raw = case["body"].as_str().unwrap();
            let body: Value = serde_json::from_str(raw).unwrap();
            let expected = case["valid"].as_bool().unwrap();
            assert_eq!(parse_skill_body(&body).is_ok(), expected, "{name}");
        }
    }
}

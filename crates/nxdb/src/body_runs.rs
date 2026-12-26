// =============================================================================
// File: crates/nxdb/src/body_runs.rs
// Purpose: runs of a skill (NXDB-58.5) and how a run that was cut goes on (NXDB-70, plan section 2.17). Part of
//          body.rs. A run hands out one step at a time and checks the screen after every step. The text it types lives
//          in memory only. Its position (skill, digest of the skill, number of the step handed out) is also journaled,
//          as a record of kind `skill_run`: when the program is restarted or a person takes over, the run goes on at
//          that step after the screen has been read again.
// Inputs:  names, arguments and observed screens from an agent or a model (UNTRUSTED).
// Outputs: the next step, done, diverged (with a fresh route), or `ask_person`.
// Security controls:
//   - Privacy (CWE-359): no typed text in a position; the caller gives it again.
//   - OWASP LLM06, ENW-12: a run is never started or resumed on a step that sends, pays or deletes and that this
//     machine knows only from a peer. A run that was cut at such a step of its own is not handed that step again,
//     because it may already have been carried out: a person looks. The screen after it lets the run go on, or, when the
//     step does not change the screen, the person's word (`Body::skill_step_done`; no tool for an agent does that).
//   - CWE-345: a position counts only for the skill whose digest it names.
//   - CWE-367: the screen is compared with the step again before the run goes on.
//   - CWE-362: two programs may hold the same run (one began it, the other resumed it). The journaled position decides,
//     and its time says who holds the run: a program whose copy is not the last one that was handed a step hands out
//     nothing and lets go of its copy (`run_moved`).
//   - Bounds (CWE-400): 256 open runs and 256 kept positions; the oldest position without an open run gives way.
//   - Run ids come from the system's random generator, so that a model cannot guess another agent's run (CWE-330).
// Dependencies: ring (random run ids), serde (both pinned, already used by body.rs).
// =============================================================================

use super::{hex, Body, Op};
use crate::body_pack::target_irreversible;
use crate::body_records::{get_as, to_value, RecSet, MAX_SETS};
use crate::body_resolve::Resolution;
use crate::body_skills::{step_of, NextStep, Run, RunStatus, Skill, MAX_ARGUMENT_BYTES, MAX_RUNS};
use ring::rand::SecureRandom;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Records kind of a position; the key is the run id.
const KIND: &str = "skill_run";

/// Open skill runs. Debug prints the count only, never the typed text a run holds (CWE-532).
#[derive(Default)]
pub(super) struct Runs(BTreeMap<String, Run>);

impl Runs {
    /// Whether this body holds no open run.
    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Moves every run of `from` into this body and keeps only the runs that `keep` accepts, by the name of the
    /// skill the run was begun with and the digest the skill had then.
    ///
    /// Used when a body is opened again after a fold: the positions live in memory, so they would be lost.
    ///
    /// Security: a skill that the person removed or replaced meanwhile is not replayed any further (OWASP LLM06);
    /// `keep` asks the body being opened whether that skill still has that digest.
    pub(super) fn take_matching(&mut self, from: &mut Runs, keep: impl Fn(&str, &str) -> bool) {
        self.0 = std::mem::take(&mut from.0);
        self.0.retain(|_, r| keep(&r.skill.name, &r.digest));
    }
}

impl std::fmt::Debug for Runs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Runs({})", self.0.len())
    }
}

/// Where a run is.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Position {
    skill: String,
    /// SHA-256 of the skill's content, as in its export.
    digest: String,
    /// The step that was handed out last, or, with `waiting`, the next one.
    step: usize,
    /// When. Later for every record of the same run, so it also says which copy of the run is the last one.
    ms: u64,
    /// The step was not handed out yet: a person said that the one before it is done.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    waiting: bool,
}

/// A run that was begun and did not end.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnfinishedRun {
    pub run: String,
    pub skill: String,
    /// The step that was handed out last, counted from 0.
    pub index: usize,
    pub of: usize,
    /// When it was handed out (milliseconds since 1970).
    pub since_ms: u64,
}

/// Checks a run's arguments for the steps from `step` on.
///
/// # Errors
/// `bad_argument` (a name the skill does not have, above 4 KiB, or a NUL byte), `missing_argument`.
fn check_args(skill: &Skill, step: usize, args: &BTreeMap<String, String>) -> Result<(), String> {
    let bad =
        |(k, v): (&String, &String)| !skill.params.contains(k) || v.len() > MAX_ARGUMENT_BYTES || v.contains('\0');
    if args.iter().any(bad) {
        return Err("bad_argument".into());
    }
    let mut needed = skill.steps[step..].iter().filter_map(|s| s.param.as_ref());
    if needed.any(|p| !args.contains_key(p)) {
        return Err("missing_argument".into());
    }
    Ok(())
}

impl Body {
    /// The skill `name` with its digest, if a run of it may be handed out here.
    ///
    /// # Errors
    /// `read_only` (a run's outcome must be journaled), `unknown_skill`, `irreversible_step`.
    fn runnable(&self, name: &str) -> Result<(Skill, String), String> {
        if self.writer.is_none() {
            return Err("read_only".into());
        }
        let skills = self.fac.0.skills()?;
        let skill = skills.get(name).ok_or("unknown_skill")?;
        // SECURITY: ENW-12 also for what was stored before imports refused it (OWASP LLM06): a peer's skill with such a
        // step, and a skill compiled here over a step that only a peer has shown. Both stay in the body and can be read
        // or forgotten, but are never handed out step by step. The atlas is read only when a step's name asks for it.
        for s in skill.steps.iter().filter(|s| target_irreversible(&s.action.target)) {
            let atlas = self.fac.0.atlas()?;
            if skills.is_peer(name) || atlas.step_blocked(&s.expect_from, &s.action, &s.expect_to) {
                return Err("irreversible_step".into());
            }
        }
        let digest = skills.export(name)?["sha256"].as_str().unwrap_or_default().to_string();
        Ok((skill, digest))
    }

    /// Starts a run of skill `name` from screen `current` with values for its parameters; returns the first step.
    /// The values live only in this in-memory run (never journaled, CWE-359).
    ///
    /// # Errors
    /// `read_only` (a run's outcome must be journaled), `unknown_skill`, `irreversible_step` (a step that sends, pays
    /// or deletes and that this machine knows only from a peer), `wrong_start`, `bad_argument` (unknown name, above
    /// 4 KiB, or a NUL byte), `missing_argument`, `too_many_runs`, journal errors.
    pub fn skill_begin(
        &mut self,
        name: &str,
        current: &str,
        args: BTreeMap<String, String>,
    ) -> Result<NextStep, String> {
        let (skill, digest) = self.runnable(name)?;
        if current != skill.start_state {
            return Err("wrong_start".into());
        }
        check_args(&skill, 0, &args)?;
        if self.runs.0.len() >= MAX_RUNS {
            return Err("too_many_runs".into());
        }
        let mut raw = [0u8; 16];
        // SECURITY: run ids from the OS CSPRNG, so a model cannot guess another agent's run (CWE-330).
        self.rng.fill(&mut raw).map_err(|_| "no randomness".to_string())?;
        let id = hex(&raw);
        let run = Run {
            skill,
            digest,
            index: 0,
            args,
            stamp: 0,
        };
        // SECURITY (CWE-400): positions of runs nobody ever resumed do not pile up.
        let kept = self.positions()?;
        let idle = kept.iter().filter(|(k, _)| !self.runs.0.contains_key(k));
        let oldest = idle.min_by_key(|(_, p)| p.ms).map(|(k, _)| RecSet::del(KIND, k));
        let sets: Vec<RecSet> = oldest.filter(|_| kept.len() >= MAX_RUNS).into_iter().collect();
        self.hand_out(&id, run, 0, sets)
    }

    /// Checks that the open run `run` still stands where the journal says that it stands.
    ///
    /// Another program with the same body may have resumed the run, gone on with it or ended it since this one handed out
    /// its last step. The copy in this memory is then out of date and is let go of; the journal is not changed.
    ///
    /// # Errors
    /// `unknown_run` (no such open run, or it was ended meanwhile), `run_moved` (another program was handed a step of it
    /// since, also when that is the same step, or it belongs to another content of the skill), as [`Body::stores`].
    ///
    /// # Security
    /// Without this check, both programs would hand out steps of one run, and a step could be carried out twice or on
    /// a screen that the other program has left (CWE-362, OWASP LLM06).
    fn still_here(&mut self, run: &str) -> Result<(), String> {
        let (step, digest, stamp) = {
            let r = self.runs.0.get(run).ok_or("unknown_run")?;
            (r.index, r.digest.clone(), r.stamp)
        };
        let gone = match self.position(run) {
            Ok(p) if p.step == step && p.digest == digest && p.ms == stamp => return Ok(()),
            Ok(_) => "run_moved",
            Err(e) if e == "unknown_run" => "unknown_run",
            // A record that cannot be read says nothing about the run: the copy stays.
            Err(e) => return Err(e),
        };
        self.runs.0.remove(run);
        Err(gone.into())
    }

    /// Reports the screen seen after the current step: the next step, done (counted ok), or diverged (counted as a
    /// failure, with a fresh route from `observed` to the goal when the atlas knows one).
    ///
    /// # Errors
    /// `unknown_run`, `run_moved` (another program went on with this run: read the screen and use
    /// [`Body::skill_resume`]), journal errors.
    pub fn skill_observe(&mut self, run: &str, observed: &str) -> Result<RunStatus, String> {
        self.still_here(run)?;
        let r = self.runs.0.get(run).ok_or("unknown_run")?;
        let expected = r.skill.steps[r.index].expect_to.clone();
        if observed != expected {
            let skill = self.end_run(run, false)?;
            let replan = if self.fac.0.atlas()?.app_of(observed).is_some() {
                self.fac.0.atlas()?.plan(observed, &skill.goal_state, 0.2)?
            } else {
                None
            };
            return Ok(RunStatus::Diverged {
                run: run.to_string(),
                expected,
                observed: observed.to_string(),
                replan,
            });
        }
        let next = r.index + 1;
        if next == r.skill.steps.len() {
            let skill = self.end_run(run, true)?;
            return Ok(RunStatus::Done {
                run: run.to_string(),
                skill: skill.name,
            });
        }
        let r = self.runs.0.remove(run).ok_or("unknown_run")?;
        Ok(RunStatus::Next(self.hand_out(run, r, next, Vec::new())?))
    }

    /// Hands out step `step` of `r` and keeps the run open. `with`: records that are written along with its position.
    ///
    /// The position is journaled first: a run that is cut never comes back at an earlier step, and no other program goes
    /// on with a copy of it from before (CWE-362).
    ///
    /// # Errors
    /// Journal errors.
    fn hand_out(&mut self, id: &str, mut r: Run, step: usize, mut with: Vec<RecSet>) -> Result<NextStep, String> {
        let at = self.position_of(&r, step, false);
        with.push(RecSet::put(KIND, id, to_value(&at)?));
        if let Err(e) = self.stores_write(with) {
            // Nothing was handed out: a run that was open stays open where it stood.
            if r.stamp > 0 {
                self.runs.0.insert(id.to_string(), r);
            }
            return Err(e);
        }
        (r.index, r.stamp) = (step, at.ms);
        let next = step_of(id, &r);
        self.runs.0.insert(id.to_string(), r);
        Ok(next)
    }

    /// NXDB-70: goes on with a run that was cut (the program was restarted, or a person took over), on the screen
    /// `observed` that was read just now. `args`: values for the parameters the remaining steps use.
    ///
    /// The step that was handed out last decides. On its starting screen it is handed out again (`maybe_done` when the
    /// step does not change the screen, so that nobody can tell whether it was carried out). On its target screen it was
    /// carried out, and the run goes on after it. Any other screen: diverged, as in [`Body::skill_observe`].
    ///
    /// The program that resumes takes the run over: another one that still has it open is answered `run_moved`.
    ///
    /// # Errors
    /// As [`Body::skill_begin`] without `wrong_start`; `unknown_run`; `skill_changed` (the position belongs to another
    /// content of the skill).
    ///
    /// # Security
    /// A step that sends, pays or deletes is not handed out a second time: the answer is `AskPerson`, and the run
    /// stays unfinished until the screen after that step is reported, or until the person says that it is done
    /// ([`Body::skill_step_done`]) (OWASP LLM06).
    pub fn skill_resume(
        &mut self,
        run: &str,
        observed: &str,
        args: BTreeMap<String, String>,
    ) -> Result<RunStatus, String> {
        let at = self.position(run)?;
        let (skill, digest) = self.runnable(&at.skill)?;
        let step = skill.steps.get(at.step).ok_or("skill_changed")?.clone();
        if digest != at.digest {
            return Err("skill_changed".into());
        }
        // Only texts that will still be typed are asked for; none when the run has diverged.
        let first = match observed {
            o if o == step.expect_from => at.step,
            o if o == step.expect_to => at.step + 1,
            _ => skill.steps.len(),
        };
        check_args(&skill, first, &args)?;
        if self.runs.0.len() >= MAX_RUNS && !self.runs.0.contains_key(run) {
            return Err("too_many_runs".into());
        }
        let r = Run {
            skill,
            digest,
            index: at.step,
            args,
            stamp: at.ms,
        };
        if observed != step.expect_from {
            self.runs.0.insert(run.to_string(), r);
            return self.skill_observe(run, observed);
        }
        if !at.waiting && target_irreversible(&step.action.target) {
            let mut next = step_of(run, &r);
            next.text = None;
            return Ok(RunStatus::AskPerson(next));
        }
        let mut next = self.hand_out(run, r, at.step, Vec::new())?;
        next.maybe_done = !at.waiting && step.expect_from == step.expect_to;
        Ok(RunStatus::Next(next))
    }

    /// The person says that step `index` of the unfinished run `run` is done. Needed for a step that does not change the
    /// screen: for one that sends, pays or deletes, [`Body::skill_resume`] answers `AskPerson` every time, because the
    /// screen never tells. The run then waits at the step after it, which was not handed out yet, and is resumed as
    /// always; after the last step it is done and counted. Answers the run, or none when it is done.
    ///
    /// # Errors
    /// `read_only`, `unknown_run`, `run_moved` (the run stands at another step), `skill_changed`, `irreversible_step` as
    /// [`Body::skill_begin`], `screen_shows_it` (the step leads to another screen: report that one with
    /// [`Body::skill_resume`]), journal errors.
    ///
    /// # Security
    /// For a person only: the command line has it, the tools for agents do not, so a model cannot confirm its own
    /// payment (OWASP LLM06). `index` is asked for so that a command that is given twice does not pass over the next step.
    pub fn skill_step_done(&mut self, run: &str, index: usize) -> Result<Option<UnfinishedRun>, String> {
        let at = self.position(run)?;
        let (skill, digest) = self.runnable(&at.skill)?;
        if digest != at.digest {
            return Err("skill_changed".into());
        }
        if at.step != index || at.waiting {
            return Err("run_moved".into());
        }
        let (step, of) = (skill.steps.get(index).ok_or("skill_changed")?, skill.steps.len());
        if step.expect_from != step.expect_to {
            return Err("screen_shows_it".into());
        }
        // A copy in this memory still stands before the step.
        self.runs.0.remove(run);
        if index + 1 == of {
            self.count_run(run, &at.skill, true)?;
            return Ok(None);
        }
        let r = Run {
            skill,
            digest,
            index,
            args: BTreeMap::new(),
            stamp: at.ms,
        };
        let next = self.position_of(&r, index + 1, true);
        self.stores_write(vec![RecSet::put(KIND, run, to_value(&next)?)])?;
        Ok(Some(UnfinishedRun {
            run: run.to_string(),
            skill: next.skill,
            index: next.step,
            of,
            since_ms: next.ms,
        }))
    }

    /// NXDB-70: runs that were begun and did not end, newest first, open ones included.
    ///
    /// # Errors
    /// As [`Body::stores`].
    pub fn skill_unfinished(&self) -> Result<Vec<UnfinishedRun>, String> {
        let skills = self.fac.0.skills()?;
        let mut out: Vec<UnfinishedRun> = self
            .positions()?
            .into_iter()
            .filter_map(|(run, p)| {
                Some(UnfinishedRun {
                    run,
                    of: skills.get(&p.skill)?.steps.len(),
                    skill: p.skill,
                    index: p.step,
                    since_ms: p.ms,
                })
            })
            .collect();
        out.sort_by(|a, b| b.since_ms.cmp(&a.since_ms).then_with(|| a.run.cmp(&b.run)));
        Ok(out)
    }

    /// ENW-34: the current step's control is not on the screen. Tries the visible control with the most similar
    /// name (same role, `body_resolve::MIN_RATIO`, clear lead `MIN_LEAD`) before the executor asks a model. On a
    /// match the run's current step uses the new target (in memory only; the stored skill is unchanged) and the
    /// updated step is returned with it. Irreversible steps or candidates answer `Stop` (a person decides).
    ///
    /// # Errors
    /// `unknown_run`, `run_moved` (as in [`Body::skill_observe`]), `bad_control`, `too_many_controls`.
    pub fn skill_resolve(&mut self, run: &str, visible: &[String]) -> Result<(Resolution, Option<NextStep>), String> {
        self.still_here(run)?;
        let r = self.runs.0.get_mut(run).ok_or("unknown_run")?;
        let action = r.skill.steps[r.index].action.clone();
        let res = crate::body_resolve::resolve(&action.kind, &action.target, visible)?;
        if let Resolution::Matched { target, .. } = &res {
            // SECURITY: only this in-memory run changes; the journaled skill and its digest stay as recorded.
            r.skill.steps[r.index].action.target = target.clone();
            return Ok((res, Some(step_of(run, r))));
        }
        Ok((res, None))
    }

    /// Abandons a run, open or cut (counted as a failure), wherever another program may have brought it meanwhile.
    ///
    /// # Errors
    /// `unknown_run` (also for a run that another program has ended: it is counted once), `read_only`, journal errors.
    pub fn skill_abort(&mut self, run: &str) -> Result<(), String> {
        // The journal says whether the run is still unfinished, not the copy in this memory (CWE-362).
        let name = match self.position(run) {
            Ok(p) => p.skill,
            Err(e) => {
                if e == "unknown_run" {
                    self.runs.0.remove(run);
                }
                return Err(e);
            }
        };
        self.count_run(run, &name, false)?;
        self.runs.0.remove(run);
        Ok(())
    }

    /// Closes an open run and counts it; answers its skill.
    fn end_run(&mut self, run: &str, ok: bool) -> Result<Skill, String> {
        let r = self.runs.0.remove(run).ok_or("unknown_run")?;
        self.count_run(run, &r.skill.name, ok)?;
        Ok(r.skill)
    }

    /// Drops a run's position, then counts the run. In this order: a crash in between loses one count, and never counts
    /// a run twice.
    fn count_run(&mut self, run: &str, name: &str, ok: bool) -> Result<(), String> {
        self.fac.0.skills()?.check_known(name)?;
        self.stores_write(vec![RecSet::del(KIND, run)])?;
        let name = name.to_string();
        self.commit(&Op::SkillCount { name, ok }, self.next_t())
    }

    /// Ends every run of skill `name`, uncounted (the skill is about to be forgotten).
    pub(super) fn end_runs_of(&mut self, name: &str) -> Result<(), String> {
        self.runs.0.retain(|_, r| r.skill.name != name);
        let of = |(k, p): (String, Position)| (p.skill == name).then(|| RecSet::del(KIND, &k));
        let sets: Vec<RecSet> = self.positions()?.into_iter().filter_map(of).collect();
        for part in sets.chunks(MAX_SETS) {
            self.stores_write(part.to_vec())?;
        }
        Ok(())
    }

    /// The position of `run` at `step`, with a later time than the one that it has now.
    fn position_of(&self, run: &Run, step: usize, waiting: bool) -> Position {
        Position {
            skill: run.skill.name.clone(),
            digest: run.digest.clone(),
            step,
            // Two records within one millisecond must not look like the same one (CWE-362).
            ms: self.next_t().max(run.stamp.saturating_add(1)),
            waiting,
        }
    }

    /// The position of one run.
    ///
    /// # Errors
    /// `unknown_run`; as [`Body::stores`].
    fn position(&self, run: &str) -> Result<Position, String> {
        get_as(self.fac.0.records()?, KIND, run)?.ok_or_else(|| "unknown_run".into())
    }

    /// Every position.
    fn positions(&self) -> Result<Vec<(String, Position)>, String> {
        let all = self.fac.0.records()?.scan_text(KIND, "");
        all.map(|(k, v)| {
            let p = serde_json::from_str(v).map_err(|_| format!("damaged_{KIND}"))?;
            Ok((k.to_string(), p))
        })
        .collect()
    }
}

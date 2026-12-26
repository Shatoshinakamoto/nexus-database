// =============================================================================
// File: crates/nxdb/src/body_ledger.rs
// Purpose: NXDB-58.2 (EMB-2 carried into NXDB, plan section 2.16): the task ledger of an embodied agent, kept in
//          the body spine (body.rs). Tasks form a tree with `needs` dependencies (cycle check on insert);
//          runnable leaves come back from `next_ready`; `start` hands out a lease (128-bit random token, expiry)
//          that `finish` must show; expired leases return to pending (`recover`), so a crash or a context cut loses
//          nothing; failures retry up to `max_attempts`; a parent finishes when all its children are done. The
//          same rules as nexus-embodb `ledger.rs`; the event chain is the body journal itself (every change is one
//          hash-chained record), so the ledger's history can be verified and folded to any moment.
// Inputs:  titles, checks, results and ids from an agent (UNTRUSTED).
// Outputs: tasks, leases, progress counts, a checklist.
// Security controls:
//   - Only the lease holder finishes a task (CWE-639); one writer at a time (the body lock) so two workers cannot
//     both start one step (CWE-362).
//   - Cycles refused (CWE-835); a task cannot wait on its own ancestor.
//   - Bounds (CWE-400): 100,000 tasks, title 1..=512 bytes, check <= 2 KiB, result <= 8 KiB, 1..=20 attempts,
//     lease 1 s..=24 h, checklist depth 32; checklist titles single-line (no injected extra lines).
// Dependencies: serde (pinned).
// =============================================================================

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};

/// Most tasks in one ledger.
pub const MAX_TASKS: usize = 100_000;
/// Lease length of a started step when the caller names none, in seconds. One value for the command line and the MCP
/// tools: until 2026-12-22 they used 600 and 1,800, so the same step came back at different times.
pub const DEFAULT_LEASE_SECS: u64 = 1800;

/// One stored task (checkpoint form).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskRec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<u64>,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check: Option<String>,
    /// `pending`, `running`, `done`, `failed`.
    pub status: String,
    pub attempts: u32,
    pub max_attempts: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_until: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<String>,
    pub created_ms: u64,
    pub updated_ms: u64,
    /// Tasks this one needs done first.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub needs: BTreeSet<u64>,
    /// NXDB-58.32: the task's done type; such a task is finished as done only by a checked finish (a proof that meets
    /// the type's rules, `task_finish_checked`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub done_type: Option<String>,
}

/// One task as returned to callers (the lease token is never part of it).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Task {
    pub id: u64,
    pub parent: Option<u64>,
    pub title: String,
    pub check: Option<String>,
    pub status: String,
    pub attempts: u32,
    pub max_attempts: u32,
    pub result: Option<String>,
    /// For pending tasks: ids of unmet dependencies (own or inherited from ancestors).
    pub waiting_on: Vec<u64>,
    /// True when a dependency failed, so this task can never become ready without a person.
    pub blocked: bool,
    /// NXDB-58.32: the done type whose rules a proof must meet before this task is done (absent = any finish).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub done_type: Option<String>,
}

/// A started task: the lease token is needed to finish it.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Lease {
    pub task: u64,
    pub token: String,
    pub until_ms: u64,
}

/// Status counts.
#[derive(Debug, Clone, Serialize, PartialEq, Eq, Default)]
pub struct Progress {
    pub pending: u64,
    pub running: u64,
    pub done: u64,
    pub failed: u64,
    pub blocked: u64,
}

/// The ledger: tasks by id plus a children index (derived, rebuilt on load).
#[derive(Debug, Default)]
pub struct Ledger {
    pub(crate) tasks: BTreeMap<u64, TaskRec>,
    children: BTreeMap<u64, Vec<u64>>,
}

fn text_ok(s: &str, max: usize) -> bool {
    s.len() <= max && !s.chars().any(|c| c.is_control() && c != '\n' && c != '\t')
}

impl Ledger {
    /// Rebuilds the ledger from a checkpoint, checking every record.
    pub(crate) fn from_checkpoint(tasks: BTreeMap<u64, TaskRec>) -> Result<Self, String> {
        if tasks.len() > MAX_TASKS {
            return Err("ledger checkpoint above the caps".into());
        }
        let mut l = Ledger::default();
        for (&id, t) in &tasks {
            let ok = id >= 1
                && ["pending", "running", "done", "failed"].contains(&t.status.as_str())
                && t.parent.is_none_or(|p| p < id && tasks.contains_key(&p))
                && t.needs.iter().all(|n| tasks.contains_key(n) && *n != id)
                && (t.status == "running") == t.lease.is_some()
                && (1..=20).contains(&t.max_attempts)
                && t.done_type
                    .as_deref()
                    .is_none_or(|d| crate::body_done::check_type(d).is_ok());
            if !ok {
                return Err("ledger checkpoint: bad task".into());
            }
            if let Some(p) = t.parent {
                l.children.entry(p).or_default().push(id);
            }
        }
        l.tasks = tasks;
        Ok(l)
    }

    /// The id the next added task gets.
    pub(crate) fn next_id(&self) -> u64 {
        self.tasks.keys().next_back().map_or(1, |k| k + 1)
    }

    fn status(&self, id: u64) -> Result<&str, String> {
        self.tasks
            .get(&id)
            .map(|t| t.status.as_str())
            .ok_or_else(|| "unknown_task".into())
    }

    /// Checks an add before it is written.
    pub(crate) fn check_add(
        &self,
        parent: Option<u64>,
        title: &str,
        check: Option<&str>,
        max_attempts: u32,
    ) -> Result<(), String> {
        if title.trim().is_empty() || !text_ok(title, 512) || check.is_some_and(|c| !text_ok(c, 2048)) {
            return Err("bad_text".into());
        }
        if !(1..=20).contains(&max_attempts) {
            return Err("bad_attempts".into());
        }
        if self.tasks.len() >= MAX_TASKS {
            return Err("too_many_tasks".into());
        }
        if let Some(p) = parent {
            let st = self.status(p)?;
            // A finished or failed parent cannot get new children (it would silently reopen).
            if st != "pending" && st != "running" {
                return Err("parent_not_open".into());
            }
        }
        Ok(())
    }

    /// Applies an add (journal record `task_add`); `id` must be the next id.
    // The arguments are the journal record's fields, replayed one to one (the repo allows this lint the same way in
    // store.rs and store_edit.rs).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn apply_add(
        &mut self,
        id: u64,
        parent: Option<u64>,
        title: &str,
        check: Option<&str>,
        max_attempts: u32,
        done_type: Option<&str>,
        t: u64,
    ) -> Result<(), String> {
        self.check_add(parent, title, check, max_attempts)?;
        if let Some(d) = done_type {
            crate::body_done::check_type(d)?;
        }
        if id != self.next_id() {
            return Err("task_add: id out of order".into());
        }
        if let Some(p) = parent {
            self.children.entry(p).or_default().push(id);
        }
        self.tasks.insert(
            id,
            TaskRec {
                parent,
                title: title.to_string(),
                check: check.map(str::to_string),
                status: "pending".into(),
                attempts: 0,
                max_attempts,
                lease: None,
                lease_until: None,
                result: None,
                created_ms: t,
                updated_ms: t,
                needs: BTreeSet::new(),
                done_type: done_type.map(str::to_string),
            },
        );
        Ok(())
    }

    fn parent_of(&self, id: u64) -> Option<u64> {
        self.tasks.get(&id).and_then(|t| t.parent)
    }

    fn children_of(&self, id: u64) -> &[u64] {
        self.children.get(&id).map_or(&[], Vec::as_slice)
    }

    /// Checks a dependency before it is written: both known, not itself, not an ancestor, no cycle (CWE-835).
    pub(crate) fn check_dep(&self, task: u64, needs: u64) -> Result<(), String> {
        self.status(task)?;
        self.status(needs)?;
        if task == needs {
            return Err("self_dependency".into());
        }
        let mut a = self.parent_of(task);
        while let Some(p) = a {
            if p == needs {
                return Err("ancestor_dependency".into());
            }
            a = self.parent_of(p);
        }
        // After this edge every task in `task`'s subtree waits on `needs` (children inherit their ancestors'
        // dependencies). It is a cycle when `needs` already waits, transitively, on any task in that subtree.
        // "x waits on y" = y is a dependency of x or of an ancestor of x, or y is a child of x.
        let mut subtree = HashSet::from([task]);
        let mut q = VecDeque::from([task]);
        while let Some(t) = q.pop_front() {
            for &c in self.children_of(t) {
                if subtree.insert(c) {
                    q.push_back(c);
                }
            }
        }
        let mut seen = HashSet::new();
        let mut q = VecDeque::from([needs]);
        while let Some(t) = q.pop_front() {
            if subtree.contains(&t) {
                return Err("cycle".into());
            }
            if !seen.insert(t) || seen.len() > MAX_TASKS {
                continue;
            }
            let mut cur = Some(t);
            while let Some(x) = cur {
                if let Some(r) = self.tasks.get(&x) {
                    q.extend(r.needs.iter().copied());
                }
                cur = self.parent_of(x);
            }
            q.extend(self.children_of(t).iter().copied());
        }
        Ok(())
    }

    /// Applies a dependency (journal record `task_dep`).
    pub(crate) fn apply_dep(&mut self, task: u64, needs: u64) -> Result<(), String> {
        self.check_dep(task, needs)?;
        if let Some(t) = self.tasks.get_mut(&task) {
            t.needs.insert(needs);
        }
        Ok(())
    }

    /// Unmet dependencies of `id` and all its ancestors, and whether any of them failed.
    fn waiting(&self, id: u64) -> (Vec<u64>, bool) {
        let mut out = Vec::new();
        let mut blocked = false;
        let mut cur = Some(id);
        while let Some(t) = cur {
            if let Some(r) = self.tasks.get(&t) {
                for d in &r.needs {
                    let s = self.tasks.get(d).map_or("pending", |x| x.status.as_str());
                    if s != "done" {
                        out.push(*d);
                    }
                    if s == "failed" {
                        blocked = true;
                    }
                }
            }
            cur = self.parent_of(t);
        }
        out.sort_unstable();
        out.dedup();
        (out, blocked)
    }

    /// Reads one task.
    ///
    /// # Errors
    /// `unknown_task`.
    pub fn get(&self, id: u64) -> Result<Task, String> {
        let r = self.tasks.get(&id).ok_or("unknown_task")?;
        let (waiting_on, blocked) = if r.status == "pending" {
            self.waiting(id)
        } else {
            (Vec::new(), false)
        };
        Ok(Task {
            id,
            parent: r.parent,
            title: r.title.clone(),
            check: r.check.clone(),
            status: r.status.clone(),
            attempts: r.attempts,
            max_attempts: r.max_attempts,
            result: r.result.clone(),
            waiting_on,
            blocked,
            done_type: r.done_type.clone(),
        })
    }

    /// The direct children of `id` as `(id, title, status)`, in id order (nexus-embodb explain's `children`), read
    /// from the children index instead of a scan of every task.
    pub fn children_summary(&self, id: u64) -> Vec<(u64, String, String)> {
        self.children_of(id)
            .iter()
            .filter_map(|c| self.tasks.get(c).map(|r| (*c, r.title.clone(), r.status.clone())))
            .collect()
    }

    /// When task `id` was added (Unix ms), if it exists.
    pub fn created_ms(&self, id: u64) -> Option<u64> {
        self.tasks.get(&id).map(|r| r.created_ms)
    }

    /// All tasks in id order.
    pub fn list(&self) -> Vec<Task> {
        self.tasks.keys().filter_map(|&i| self.get(i).ok()).collect()
    }

    /// Runnable leaves: pending, no children, no unmet or failed dependency (own or ancestors'), oldest first.
    pub fn next_ready(&self, limit: usize) -> Vec<Task> {
        let mut out = Vec::new();
        for (&id, r) in &self.tasks {
            if out.len() >= limit {
                break;
            }
            if r.status == "pending" && self.children_of(id).is_empty() && self.waiting(id).0.is_empty() {
                if let Ok(t) = self.get(id) {
                    out.push(t);
                }
            }
        }
        out
    }

    /// Checks a start before it is written: a ready leaf and a lease of 1 s..=24 h.
    pub(crate) fn check_start(&self, id: u64, lease_ms: u64) -> Result<(), String> {
        if !(1_000..=86_400_000).contains(&lease_ms) {
            return Err("bad_lease".into());
        }
        let r = self.tasks.get(&id).ok_or("unknown_task")?;
        if r.status != "pending" || !self.children_of(id).is_empty() || !self.waiting(id).0.is_empty() {
            return Err("not_ready".into());
        }
        Ok(())
    }

    /// Applies a start (journal record `task_start`).
    pub(crate) fn apply_start(&mut self, id: u64, token: &str, until: u64, t: u64) -> Result<(), String> {
        if token.len() != 32 || !token.bytes().all(|b| b.is_ascii_hexdigit()) || until <= t {
            return Err("task_start: bad record".into());
        }
        self.check_start(id, until - t)?;
        let r = self.tasks.get_mut(&id).ok_or("unknown_task")?;
        r.status = "running".into();
        r.lease = Some(token.to_string());
        r.lease_until = Some(until);
        r.attempts += 1;
        r.updated_ms = t;
        Ok(())
    }

    /// Checks a finish before it is written: running, the right lease token (CWE-639), result <= 8 KiB.
    pub(crate) fn check_finish(&self, id: u64, token: &str, result: &str) -> Result<(), String> {
        if !text_ok(result, 8192) {
            return Err("bad_text".into());
        }
        let r = self.tasks.get(&id).ok_or("unknown_task")?;
        if r.status != "running" {
            return Err("not_running".into());
        }
        // SECURITY: only the holder of the lease may finish the step (CWE-639).
        if r.lease.as_deref() != Some(token) {
            return Err("bad_lease".into());
        }
        Ok(())
    }

    /// Checks that a plain finish may close `id` as `ok`: a task with a done type is done only through a checked
    /// finish (NXDB-58.32).
    ///
    /// # Errors
    /// `proof_required`.
    pub(crate) fn check_plain_finish(&self, id: u64, ok: bool) -> Result<(), String> {
        if ok && self.tasks.get(&id).is_some_and(|r| r.done_type.is_some()) {
            return Err("proof_required".into());
        }
        Ok(())
    }

    /// Checks a checked finish's task type against the task's own (when it has one).
    ///
    /// # Errors
    /// `task_type_mismatch`.
    pub(crate) fn check_finish_type(&self, id: u64, task_type: &str) -> Result<(), String> {
        match self.tasks.get(&id).and_then(|r| r.done_type.as_deref()) {
            Some(d) if d != task_type => Err("task_type_mismatch".into()),
            _ => Ok(()),
        }
    }

    /// Applies a plain finish (journal record `task_finish`): done, retry (pending) or failed; parents whose children
    /// are all done become done. A task with a done type is never closed as done here (`proof_required`).
    pub(crate) fn apply_finish(&mut self, id: u64, token: &str, ok: bool, result: &str, t: u64) -> Result<(), String> {
        self.check_plain_finish(id, ok)?;
        self.finish(id, token, ok, result, t)
    }

    /// Applies a checked finish (journal record `task_finish_checked`, NXDB-58.32): the proof met every rule of
    /// `task_type` when it was written (the record keeps the met rules and the proof fields they read); the task's
    /// own done type, if any, must be `task_type`. The task is done as by a plain finish with `ok`.
    pub(crate) fn apply_finish_checked(
        &mut self,
        id: u64,
        token: &str,
        task_type: &str,
        result: &str,
        t: u64,
    ) -> Result<(), String> {
        crate::body_done::check_type(task_type)?;
        self.check_finish_type(id, task_type)?;
        self.finish(id, token, true, result, t)
    }

    fn finish(&mut self, id: u64, token: &str, ok: bool, result: &str, t: u64) -> Result<(), String> {
        self.check_finish(id, token, result)?;
        let r = self.tasks.get_mut(&id).ok_or("unknown_task")?;
        r.status = if ok {
            "done"
        } else if r.attempts >= r.max_attempts {
            "failed"
        } else {
            "pending"
        }
        .into();
        r.lease = None;
        r.lease_until = None;
        r.result = Some(result.to_string());
        r.updated_ms = t;
        if ok {
            // Marks ancestors done when all their children are done.
            let mut cur = self.parent_of(id);
            while let Some(p) = cur {
                let open = self
                    .children_of(p)
                    .iter()
                    .any(|c| self.tasks.get(c).is_none_or(|x| x.status != "done"));
                if open || self.status(p)? == "done" {
                    break;
                }
                if let Some(pr) = self.tasks.get_mut(&p) {
                    pr.status = "done".into();
                    pr.updated_ms = t;
                }
                cur = self.parent_of(p);
            }
        }
        Ok(())
    }

    /// Running tasks whose lease expired before `now` (what `recover` would return to pending).
    pub(crate) fn expired(&self, now: u64) -> Vec<u64> {
        self.tasks
            .iter()
            .filter(|(_, r)| r.status == "running" && r.lease_until.is_some_and(|u| u < now))
            .map(|(&i, _)| i)
            .collect()
    }

    /// Applies a recovery (journal record `task_recover`): each listed task must have expired before `now`.
    pub(crate) fn apply_recover(&mut self, ids: &[u64], now: u64, t: u64) -> Result<(), String> {
        let exp: BTreeSet<u64> = self.expired(now).into_iter().collect();
        if ids.is_empty() || !ids.iter().all(|i| exp.contains(i)) {
            return Err("task_recover: bad record".into());
        }
        for i in ids {
            if let Some(r) = self.tasks.get_mut(i) {
                r.status = "pending".into();
                r.lease = None;
                r.lease_until = None;
                r.updated_ms = t;
            }
        }
        Ok(())
    }

    /// Status counts (blocked = pending with a failed dependency).
    pub fn progress(&self) -> Progress {
        let mut p = Progress::default();
        for t in self.list() {
            match t.status.as_str() {
                "pending" if t.blocked => p.blocked += 1,
                "pending" => p.pending += 1,
                "running" => p.running += 1,
                "done" => p.done += 1,
                _ => p.failed += 1,
            }
        }
        p
    }

    /// The plan as a checklist: ✓ done, ✱ running, ✗ failed, ⊘ blocked, ○ pending; children indented.
    pub fn render_checklist(&self) -> String {
        let all = self.list();
        let mut out = String::new();
        fn rec(all: &[Task], parent: Option<u64>, depth: usize, out: &mut String) {
            for t in all.iter().filter(|t| t.parent == parent) {
                let mark = match t.status.as_str() {
                    "done" => "✓",
                    "running" => "✱",
                    "failed" => "✗",
                    _ if t.blocked => "⊘",
                    _ => "○",
                };
                // Titles are single-line in the checklist (no injected extra lines).
                let title: String = t.title.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
                out.push_str(&format!("{}{} {}\n", "  ".repeat(depth), mark, title));
                if depth < 32 {
                    rec(all, Some(t.id), depth + 1, out);
                }
            }
        }
        rec(&all, None, 0, &mut out);
        out
    }
}

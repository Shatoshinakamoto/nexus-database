// =============================================================================
// File: crates/nxdb/src/body_explain.rs
// Purpose: NXDB-58.34 (EMB-34 of nexus-embodb carried into NXDB, plan section 2.16): "why did you do that?" for one
//          task of an embodied body, answered in one read-only call. The report has nexus-embodb's `ExplainReport`
//          fields and summary line (task, parent title, children, competence advice, matching skills, and the
//          preferences / affordances / saga steps / receipts lists, empty until those faculties reach the body in
//          waves 2-4). NXDB adds what the body keeps and embodb does not: the task's own journal records (added,
//          dependencies, every start, finish and recovery, each with its sequence and time), the done criteria of a
//          typed task with the proof fields that closed it (NXDB-58.32), and the same report as of any past moment
//          (`Body::history_at` + `explain_task_at`).
// Inputs:  a task id and an optional app (from an agent or a model: UNTRUSTED; checked against the ledger and the
//          atlas app allow-list), the body (already hash-checked when opened).
// Outputs: `ExplainReport` (serializable for MCP and the CLI).
// Security controls:
//   - Read-only: nothing is written and no lock is taken (NIST AC-6). The app name is allow-listed before it forms a
//     competence domain (CWE-20).
//   - Journal records are read through the same chain and SHA-256 checks as an open (NIST SI-7, CWE-345); lease ids
//     (hashes of lease tokens) are left out of the events, the tokens themselves are never stored (CWE-200).
//   - Bounded: at most `MAX_EVENTS` events per report (CWE-400); errors are fixed codes (CWE-209).
// Dependencies: serde, serde_json (pinned in Cargo.toml).
// =============================================================================

use crate::body_competence::Assessment;
use crate::body_done::DoneSpec;
use crate::body_ledger::Task;
use crate::body_skills::Skill;
use serde::Serialize;
use serde_json::Value;

/// Most journal events listed for one task (a task has at most 20 attempts, so this is far above a real task).
pub const MAX_EVENTS: usize = 500;

/// One journal record about the task: its sequence, time and operation (`k` = `task_add`, `task_dep`, `task_start`,
/// `task_finish`, `task_finish_checked` or `task_recover`; lease ids left out).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct TaskEvent {
    pub seq: u64,
    pub t: u64,
    pub op: Value,
}

/// The done criteria of a typed task (NXDB-58.32): its type, the rules in force for this report, and, once it was
/// closed by a checked finish, the rule labels met and the proof fields the rules read.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct DoneTrace {
    pub task_type: String,
    /// The type's rules now (or at the report's moment); `None` if the type has no rules any more.
    pub rules: Option<DoneSpec>,
    pub satisfied: Option<Vec<String>>,
    pub evidence: Option<Value>,
}

/// nexus-embodb's `ExplainReport` (same field names and order, same summary line), plus NXDB's `events`, `done`,
/// `at` and `not_on_body`.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ExplainReport {
    pub task: Task,
    pub parent_title: Option<String>,
    /// `[id, title, status]` of each direct child, in id order.
    pub children: Vec<(u64, String, String)>,
    /// The `app:<app>` competence assessment when an app is given.
    pub competence_advice: Option<Assessment>,
    /// Skills of the app (every skill without an app), as embodb.
    pub matching_skills: Vec<Skill>,
    /// Faculties not on the body yet (waves 2-4): always empty, kept so embodb's answer shape holds.
    pub relevant_preferences: Vec<Value>,
    pub affordances: Vec<Value>,
    pub saga_steps: Vec<Value>,
    pub receipts: Vec<Value>,
    pub summary: String,
    /// NXDB: the task's journal records, oldest first (at most `MAX_EVENTS`).
    pub events: Vec<TaskEvent>,
    pub events_truncated: bool,
    /// NXDB: the done criteria and closing proof of a typed or checked task.
    pub done: Option<DoneTrace>,
    /// NXDB: the moment the report is as of (Unix ms), when it was asked for a past moment.
    pub at: Option<u64>,
    /// NXDB: the lists above that stay empty because the body has no such faculty yet.
    pub not_on_body: Vec<&'static str>,
}

/// The joins of embodb's lists that the body has no faculty for yet.
pub const NOT_ON_BODY: [&str; 4] = ["relevant_preferences", "affordances", "saga_steps", "receipts"];

/// The competence domain explain assesses for `app`: `app:<app>`, the domain the atlas seeding writes.
///
/// nexus-embodb assessed the bare app name, which is never a valid domain (a domain needs a `:` that is not its first
/// byte), so its `competence_advice` was empty for every plain app name; found by bench O and fixed there the same
/// day (nexus-engine 1d4dbedbf, row EMB-34b), so both now read the domain the app's outcomes are recorded under.
pub fn app_domain(app: &str) -> String {
    format!("app:{app}")
}

/// The lease id of a task operation is a hash of the lease token: useless to a reader, so it is left out.
pub(crate) fn event_value(mut op: Value) -> Value {
    if let Some(m) = op.as_object_mut() {
        m.remove("lease");
    }
    op
}

/// nexus-embodb's summary line, then NXDB's journal event count.
pub(crate) fn summary(task: &Task, children: usize, events: usize) -> String {
    format!(
        "task #{} '{}' ({}, attempts {}): {} child step(s), {} preference(s), {} affordance(s), {} saga step(s), {} \
         signed receipt(s); {} journal event(s)",
        task.id, task.title, task.status, task.attempts, children, 0, 0, 0, 0, events
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lease_ids_are_left_out_of_events() {
        let v = event_value(serde_json::json!({"k": "task_start", "id": 1, "lease": "ab", "until": 5}));
        assert_eq!(v, serde_json::json!({"k": "task_start", "id": 1, "until": 5}));
        assert_eq!(app_domain("mail"), "app:mail");
        assert!(crate::body_competence::check_domain(&app_domain("mail")).is_ok());
        // embodb's domain (the bare app) is refused, which is why its advice is always empty for plain app names.
        assert!(crate::body_competence::check_domain("mail").is_err());
    }
}

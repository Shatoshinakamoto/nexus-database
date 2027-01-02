# NXDB (nexus-database): how to build the open roadmap goals

Written 2027-01-02 for Google Antigravity (which builds) and Claude (which audits). Rows are in
[NXDB-ARCHITECTURE-PLAN.md](NXDB-ARCHITECTURE-PLAN.md). This page contains no checkboxes on purpose.
Shared folder rules: `docs/WORKING-GUIDE.md` at the top of the monolithic repository (`projects/nexus-database`).

## How completion is checked

The row's "done when" text is met, a test fails without the change, measured results are written to `docs/research/`,
the status cell names the command, the result and the commit, and Claude's audit confirms it. Before a push:

```bash
cargo test --locked -p nxdb --tests --examples          # toolchain 1.97.0, as pinned
cargo clippy --locked -p nxdb --all-targets -- -D warnings
cargo audit --deny warnings
gitleaks detect --no-git --source .
```

A test that uses made-up numbers checks a rule, not a model. Do not mark a model row done with one.

## The open goals, in order

### 1. `NXDB-9b..d`: guard routes, desktop card, measured refusal rate

The guard layer is here (`nxdb guards check / eval`). The engine has no guards route.

1. In `nexus-engine`, add the guards route beside the other `/v1/nexus/nxdb/` routes, behind the local request gate.
2. Add the desktop card: which guards are on, what each refused, switches. Child safety stays locked; other guards are
   switchable safe defaults.
3. Turn `NXDB-9d` and `9h` from a library into a command.
4. Measure refusals on a set of normal and hostile prompts. Report wrong refusals and missed cases.

Check: a route test with an allowed, a refused and an unauthorised request; the card in `claude-ui` tests; archived
measurement. Show a screenshot of the card in the feature page once it exists.

![Mock-up, not the real app: a topic guards card](build-guide/mock-nxdb9b-guards.png)

*Mock-up of the proposed card. Not built. Values are invented.*

### 2. `NXDB-21`: import the real Mathlib corpus

About 200,000 theorems. Check its licence first and record it. Write an importer that reads it into categorised
partitions, resumes after a stop, and keeps each theorem's source. Check: item count equals the source count; a fixed
list of questions finds the right theorem; open time, query time (cold and warm), memory and disk size are recorded.

### 3. `NXDB-8`: focal model against a larger model on real facts

The current test is arithmetic. Make a fact-heavy question set that no model was tuned on, answer it with a real small
model alone, the larger model alone, and small with escalation (`escalate.rs`). Check: accuracy, tokens and time for all
three on the owner's PC. Use the LiveCodeBench harness of the engine for code questions.

### 4. `NXDB-98`: notebook gate with a real 7B-class model (owner's PC)

The harness exists: `scripts/bench/nxdb98_notebook_gate.py`. Start a local model server on loopback, run the script, and
record answered, cited and wrong. Check: `nxdb notebook passage` verifies each cited span.

### 5. `NXDB-11`: expert placement from measured hit rates

Needs the 671B trace on the owner's PC (`NXDB-PC-3`). Without the trace do not build it.

## Not to build

`NXDB-72`, `76`, `89`, `90` are "not planned". `NXDB-79`, `85`, `86` wait for licence and consent labels. Do not start
them without the owner.

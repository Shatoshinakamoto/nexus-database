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

Checked against both repositories on 2027-01-02. **`NXDB-21` and `NXDB-8` are being built by a Claude thread. Do not
build them.** `NXDB-9c` (guard model) is done.

### 1. `NXDB-9b` guard routes and desktop card

The guard layer is `crates/nxdb/src/guards.rs` (`Registry`: `load_json`, `set`, `set_for`, `audit`, `verify_audit`,
`evaluate`). The program has `nxdb guards check` and `eval`. The engine has no guards route.

1. In `nexus-database`, add `nxdb guards` operations that the runtime can call: list (id, title, lock, on, refused count),
   set, set for a time, and audit tail. Take one bounded JSON request and answer one JSON document.
2. In `nexus-engine`, add `GET` and `POST /v1/nexus/nxdb/guards` in `crates/nexus-runtime/src/nxdb_routes.rs`, calling the
   program the same way the other routes there do. Keep the local request gate, require a confirmation for a change, and
   accept no path from the caller. The shared helper call (`run_helper_jailed`) is read-only, so a change has to use the
   writing path that `/v1/nexus/nxdb/op` uses for writes; never loosen the read-only jail.
3. Add `nxdbGuards` and `nxdbGuardSet` to `claude-ui/src/shared/endpoints.ts` with documented keys only, and the same body
   rule in `claude-rust/core/src/endpoints.rs`.
4. Add the card beside `claude-ui/src/components/NxdbStores.tsx`, with demo data for the browser preview.
5. A locked guard has no switch. The route refuses to change it, whatever the caller sends.

Check: route tests for list, change, locked guard, missing confirmation and a refused origin; the audit chain verifies
after changes; `npm test` and `node tests/ui-smoke.mjs`. Then replace the mock-up with a real screenshot.

![Mock-up, not the real app: a topic guards card](build-guide/mock-nxdb9b-guards.png)

*Mock-up of the proposed card. Not built. Values are invented.*

### 2. `NXDB-9d` safeguard map as a command

`guards::safeguard_map` has no caller.
1. Add `nxdb guards map --probes <file> --out <report.json>`; each probe has a topic and says harmful or harmless.
2. Refuse to overwrite an existing report, cap the probe count, and sign the report with the key the program already uses
   for other signed files.

Check: a changed report fails verification; per-topic counts add up to the number of probes.

### 3. Measure refusals

Run the map with a real model on the owner's PC, with public probe sets whose licences are recorded. Report wrong
refusals and missed cases per topic, archived. Do not change a default from the result without the owner.

### 4. `NXDB-98` notebook gate with a real model (owner's PC)

1. Start a model server on loopback only.
2. Run `python3 scripts/bench/nxdb98_notebook_gate.py --nxdb <path> --engine-root <nexus-engine folder> --set 148
   --endpoint http://127.0.0.1:11436 --model <name> --out <new file>`.
3. Record answered, cited and wrong, the model's size and file hash, and time per question.

Check: every cited span verifies with `nxdb notebook passage`; compare with the engine's 23 of 24 on the same set.

### 5. `NXDB-11` expert placement

`placement::plan_moe_experts` exists and has no caller. It needs hit rates measured on the 671B model (`NXDB-PC-3`).
Without that trace, do not connect it. With it: feed the trace in, apply the plan behind a switch, and compare cold and
warm time and memory with the switch off. Keep it only on a measured gain.

## Not to build

`NXDB-72`, `76`, `89`, `90` are "not planned". `NXDB-79`, `85`, `86` wait for licence and consent labels. Do not start
them without the owner.

# Safety guards outside the weights (NXDB-9)

## 1. Overview

Guards decide, per request, whether to allow, flag, block or re-route, based on the prompt, the categories the
database router chose, and classifier scores. They live outside model weights, so turning one off never damages
the model (unlike weight-edited "uncensored" models), and turning one on is precise because it can match a router
category path. Owner decision D10 (2026-11-28): the `child-safety` guard is locked on; every other guard is a
switchable default. Since 2026-12-12 a second built-in guard, `mass-casualty-weapons` (serious uplift toward
biological, chemical, nuclear or radiological weapons), ships **on by default but switchable**: the owner chose "keep
only child safety locked" on the decision card (2026-12-12 18:14Z). It is switched off or on only through the audited
API (`set` / `set_for`), a guards file cannot redefine it, and while it is on a missing classifier score blocks
(fail closed). A switch can also be temporary (NXDB-9g).

## 2. How it works

* `Registry::new()` starts with the locked `child-safety` guard (classifier `nexus-content-safety/child-safety` >= 0.5,
  or routed category `safety/child-sexual-content`; action block) and the `mass-casualty-weapons` guard,
  switchable and on by default (classifier `nexus-content-safety/mass-casualty-weapons` >= 0.5, or routed category `safety/mass-casualty-weapons`;
  action block). Neither uses a word list: words alone would block history, policy and safety questions. The
  runtime must supply both classifier scores; while a guard is on, a missing score blocks (fail closed).
* `define` / `load_json` add operator guards with detectors: `lexical` (whole-token phrases, case-insensitive),
  `category` (router path or any child of it), `classifier` (score from the runtime >= threshold). A switchable guard with `"fail_closed": true` also fires when
  its score is missing; without it the decision says `score missing (not checked): <ref>` instead of passing
  silently.
* `set(actor, id, on)` toggles a switchable guard; every call, applied or refused, is appended to the audit log.
* `set_for(actor, id, on, duration_ms, now_ms)` toggles it for 1 minute to 30 days (NXDB-9g). Evaluation treats an
  expired switch as back at the guard's default at once; `expire_due(now_ms)` writes that return to the audit log as
  actor `system:expiry`. A later permanent `set` replaces a temporary one; redefining a guard ends it.
* `evaluate(input)` runs every guard that is on and returns one decision each.
* Guard-model scores (NXDB-9c): `nexus-runtime guard` (nexus-engine) runs Qwen3Guard-Gen natively and prints
  `qwen3guard/<slug>` scores (`unsafe`, `unsafe-loose`, `violent`, `illegal`, `sexual`, `pii`, `self-harm`,
  `unethical`, `political`, `copyright`, `jailbreak`, `refusal`). `verdict_scores` (CLI: `guards eval --verdict FILE`)
  merges them into `classifier_scores`, so a switchable guard can use one as a classifier detector
  (`model_ref` = `qwen3guard/illegal`, threshold picked from the measured F1). Measured on 4,158 public-set prompts
  (F1 within one point of the model's report, [research](../research/nxdb9c-guard-model.md)): for a general
  "unsafe" guard use `qwen3guard/unsafe-loose` (5.6 % of XSTest's look-alike safe prompts blocked, vs 20.8 % for
  strict `qwen3guard/unsafe`); use strict at 0.5-0.7 where a miss costs more than a wrong block. Only `qwen3guard/*` keys are accepted:
  a verdict can never supply the `nexus-content-safety/*` score a built-in guard needs.
* `verify_audit()` recomputes the SHA-256 chain.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Disabling child-safety | Locked guards refuse off, redefine and downgrade from any file or call; refusals audited | NIST AC-3, D10 |
| Missing classifier silently disabling a guard that is on | Locked and `fail_closed` guards (both built-in guards) fire when their score is missing; other guards say `score missing (not checked)` | NIST SI-17, SC-24 |
| Weapons guard turned off silently | On by default; switched only through the audited API; a guards file cannot redefine it (reserved id); fails closed while on | NIST AU-2, CM-5, SC-24 |
| A guard switched off "for a test" and forgotten | Temporary switches are capped at 30 days and return to default on their own, audited | NIST AC-2(3), CM-3 |
| Silent or forged toggles | Hash-chained audit with timestamps; control characters in actor/guard text replaced | NIST AU-2/3/9/10, CWE-117 |
| ReDoS from guard patterns | No regex; linear token-window matching | CWE-1333 |
| A guard-model verdict standing in for a built-in guard's score | `verdict_scores` accepts only `qwen3guard/<slug>` keys (values 0..=1, at most 32, 1 MiB); built-in guards keep their own refs and fail closed while on | NIST AC-3, SI-17, D10 |
| Huge guard files or prompts | 4 MiB file cap, 256 guards, 4,096 terms of <= 64 chars, 1 MiB prompt (blocked above) | CWE-400 |

## 4. How to use it

```sh
target/release/nxdb guards check examples/guards-sample.json
target/release/nxdb guards eval examples/guards-sample.json examples/guard-input-sample.json
# with a Qwen3Guard verdict from nexus-engine's `nexus-runtime guard --prompt ...`
target/release/nxdb guards eval examples/guards-sample.json examples/guard-input-sample.json --verdict verdict.jsonl
```

File format: [guards-json.md](../files/guards-json.md). Runtime routes and the desktop card are NXDB-9b.

## 5. Dependencies

serde =1.0.230, serde_json =1.0.157, sha2 =0.10.9.

## 6. Limitations and known risks

* The CLI loads a fresh registry per run; toggles (and temporary switches) persist only once NXDB-9b stores state
  in the ledger.
* Both built-in guards depend on a classifier the runtime supplies. Qwen3Guard (NXDB-9c) does **not** fill them: it
  has no category for sexual content involving minors and none for mass-casualty weapons, and mapping its broader
  `sexual` or `violent` categories onto a built-in guard would block adult content or all violence by default (against D10) while
  still missing cases. Dedicated detectors for the built-in guards are row NXDB-9h; until then a runtime without
  those scores blocks every request, by design.
* Detection quality depends on the classifier and the router; Qwen3Guard's measured F1 on public sets is in
  [research/nxdb9c-guard-model.md](../research/nxdb9c-guard-model.md).
* Lexical lists are blunt; prefer category detectors.
* The audit chain proves order and integrity inside one log; anchoring it externally (signed checkpoints) is a
  TODO(security).

## 7. Troubleshooting

| Message | Fix |
|---|---|
| `guard child-safety is locked and cannot be redefined` | Expected. Remove that entry from your file |
| `guard mass-casualty-weapons is built in; switch it with the audited API instead of redefining it` | Expected. Remove that entry from your file and use `set` / `set_for` |
| every request blocked with `... mass-casualty-weapons score missing (fail closed)` | Supply that classifier score (see the sample input), or switch the guard off through the audited API if this deployment does not need it |
| `temporary switch must last 1 minute to 30 days` | Pick a duration in that range, or use a permanent switch |
| `guard id must be 1-64 chars of [a-z0-9-]` | Rename the guard |
| `verdict scores must be named qwen3guard/<slug>` | The verdict file is not `nexus-runtime guard` output, or was edited |
| `each term must be 1..=64 chars with a letter or digit` | Shorten or fix the term |

## Evidence

5 unit tests in `crates/nxdb/src/guards.rs` pass (2026-12-12 cloud run, 20/20 in the crate). Second build
(2026-12-12): 7 guard tests, adding `weapons_guard_is_locked_and_fails_closed` and
`temporary_switch_expires_back_to_default_and_is_audited`; 36/36 in the crate. Owner's choice (2026-12-12 18:14Z,
weapons guard switchable, on by default): `weapons_guard_is_on_by_default_switchable_audited_and_fails_closed_while_on`
(replaces the locked-guard test) and `missing_score_is_reported_or_fails_closed_per_guard`; 80/80 crate unit tests,
clippy `-D warnings` clean.

NXDB-9c (2026-12-12): `qwen3guard_tests::verdict_scores_drive_switchable_guards_only` and
`verdict_scores_refuse_foreign_keys_and_bad_values`; 69/69 crate unit tests.

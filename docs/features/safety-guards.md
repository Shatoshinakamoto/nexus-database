# Safety guards outside the weights (NXDB-9)

## 1. Overview

Guards decide, per request, whether to allow, flag, block or re-route, based on the prompt, the categories the
database router chose, and classifier scores. They live outside model weights, so turning one off never damages
the model (unlike weight-edited "uncensored" models), and turning one on is precise because it can match a router
category path. Owner decision D10 (2026-11-28): the `child-safety` guard is locked on; every other guard is a
switchable default.

## 2. How it works

* `Registry::new()` starts with the locked `child-safety` guard (classifier `nexus-content-safety/child-safety` >= 0.5,
  or routed category `safety/child-sexual-content`; action block).
* `define` / `load_json` add operator guards with detectors: `lexical` (whole-token phrases, case-insensitive),
  `category` (router path or any child of it), `classifier` (score from the runtime >= threshold).
* `set(actor, id, on)` toggles a switchable guard; every call, applied or refused, is appended to the audit log.
* `evaluate(input)` runs every guard that is on and returns one decision each.
* `verify_audit()` recomputes the SHA-256 chain.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Disabling child-safety | Locked guards refuse off, redefine and downgrade from any file or call; refusals audited | NIST AC-3, D10 |
| Missing classifier silently disabling a locked guard | Locked guard fires when its score is missing (fail closed) | NIST SI-17 |
| Silent or forged toggles | Hash-chained audit with timestamps; control characters in actor/guard text replaced | NIST AU-2/3/9/10, CWE-117 |
| ReDoS from guard patterns | No regex; linear token-window matching | CWE-1333 |
| Huge guard files or prompts | 4 MiB file cap, 256 guards, 4,096 terms of <= 64 chars, 1 MiB prompt (blocked above) | CWE-400 |

## 4. How to use it

```sh
target/release/nxdb guards check examples/guards-sample.json
target/release/nxdb guards eval examples/guards-sample.json examples/guard-input-sample.json
```

File format: [guards-json.md](../files/guards-json.md). Runtime routes and the desktop card are NXDB-9b.

## 5. Dependencies

serde =1.0.230, serde_json =1.0.157, sha2 =0.10.9.

## 6. Limitations and known risks

* The CLI loads a fresh registry per run; toggles persist only once NXDB-9b stores state in the ledger.
* Detection quality depends on the classifier and the router; trained detectors with measured precision/recall are
  NXDB-9c.
* Lexical lists are blunt; prefer category detectors.
* The audit chain proves order and integrity inside one log; anchoring it externally (signed checkpoints) is a
  TODO(security).

## 7. Troubleshooting

| Message | Fix |
|---|---|
| `guard child-safety is locked and cannot be redefined` | Expected. Remove that entry from your file |
| `guard id must be 1-64 chars of [a-z0-9-]` | Rename the guard |
| `each term must be 1..=64 chars with a letter or digit` | Shorten or fix the term |

## Evidence

5 unit tests in `crates/nxdb/src/guards.rs` pass (2026-12-12 cloud run, 20/20 in the crate).

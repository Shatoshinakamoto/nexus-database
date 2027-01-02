# Escalation policy and stored temperatures (NXDB-7)

## 1. Overview

Focal execution answers with the smallest model that can. When that model's answer looks unreliable, NXDB asks a
larger model (or routes wider) **once**; if the second answer is still unreliable it is returned marked uncertain,
never looped. "Unreliable" means the decision's confidence (`nexus-runtime decide`, NXDB-27) is below a threshold.

Models are over-confident by different amounts per decision kind, so confidence is read through a temperature fitted
per (model, kind) and stored in a small JSON file. Measured: escalating the least confident answers catches wrong
answers at about twice the rate of random escalation, and the stored temperature makes a threshold honest (answers
kept at ">= 0.9" are right about 90 % of the time instead of 86 %). Results: [research/nxdb7-escalation.md](../research/nxdb7-escalation.md).

## 2. How it works

```mermaid
flowchart LR
  D[decide: logprobs per option] --> T{temperature stored<br/>for model + kind?}
  T -->|no| R[refuse unless --raw]
  T -->|yes| C[confidence = max softmax of logprobs / T]
  C --> S{confidence >= threshold?}
  S -->|yes| A[accept]
  S -->|no, attempt 0| E[escalate once]
  S -->|no, attempt 1| U[uncertain: return, no loop]
```

* `nxdb escalate fit` fits one temperature per (model, kind) by negative log-likelihood on answered decisions
  (at least 20) and stores it in an `nxdb-temperatures-v1` file ([format](../files/nxdb-temperatures.md)).
  A file is refused, with the lines named and nothing written, when a record already carries an `escalation` field:
  `nexus-runtime decide --escalate-below T` writes that field, and there the second model may have answered already.
  Fitting on such a record would measure the policy against itself and store a temperature that looks better than it is
  (asked for by the benchmark thread for NXDB-74, 2026-12-26). The answers of `nxdb escalate decide` have another form
  (`chosen`, `confidence`, `temperature`, `step`) and are no input for `fit` at all.
* `nxdb escalate decide` applies the policy to decision records: per record `chosen`, `confidence`, `temperature`
  and `step` (`accept`, `escalate`, `uncertain`). A record whose numbers cannot be true gets `{id, kind, error}` and no
  step, so a caller sees that this question was not decided. `--attempt 1` marks answers that already came from the escalated
  model, so they can only be accepted or marked uncertain.
* `nxdb escalate eval` measures the policy: per kind a temperature is fitted on the first half, the second halves
  are pooled, and escalation precision / recall / kept accuracy are reported at fixed rates and thresholds, raw vs
  tempered, with a paired-bootstrap interval for the difference.

Code: `crates/nxdb/src/escalate.rs`; CLI in `crates/nxdb/src/bin/nxdb.rs` (`escalate_cmd`).

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Endless escalation loops (cost, denial of service) | at most one escalation per request (`MAX_ESCALATIONS` = 1); attempt > 1 refused | CWE-835, CWE-400 |
| A numeric fault read as "confident" | non-finite confidence counts as 0 | CWE-682, NIST SI-17 |
| Over-confident raw probabilities passing a threshold silently | no stored temperature for (model, kind) = the decision is refused unless `--raw` is given | NIST SI-17 (fail closed) |
| Malformed or hostile temperatures file | 1 MiB cap, 1,024 entries, unknown fields refused, names allow-listed, temperature 0.05..=20, duplicates refused | CWE-20, CWE-400 |
| Half-written or hijacked file on save | new temp file with create_new (0600 on Unix), fsync, rename | CWE-367 |
| Log injection through model names | names allow-listed `[A-Za-z0-9._:/-]`, 1..128; output is JSON-escaped | CWE-117 |
| Impossible numbers in a decision record (a probability of 5, a sum that is not 1, an option that does not exist) read as "confident" | the record is never used: `fit` and `eval` leave it out, `decide` answers with an error for it, and all three count it in `invalid_records` (`decision::is_valid`) | CWE-20, CWE-754, NIST SI-10 |
| Decision files | 64 MiB each, at most 16, records validated (decision.rs) | CWE-400 |

The bootstrap uses a fixed-seed splitmix64 generator for statistics only; no secret depends on it.

## 4. How to use it

```sh
# 1. decisions from the small model (nexus-engine)
nexus-runtime decide small.gguf --items arc-easy.jsonl > arc.decide.jsonl
# 2. measure the policy on that model before trusting a threshold
nxdb escalate eval arc.decide.jsonl boolq.decide.jsonl
# 3. store the temperatures (all kinds found in the file)
nxdb escalate fit arc.decide.jsonl --model qwen2.5-0.5b --temps temps.json
# 4. apply the policy to new decisions
nxdb escalate decide new.decide.jsonl --model qwen2.5-0.5b --temps temps.json --threshold 0.8
```

Every flag: [commands/nxdb.md](../commands/nxdb.md).

## 5. Dependencies

None added (serde, serde_json; decision.rs for the fit).

## 6. Limitations and known risks

* A temperature is only valid for the model, prompt format and decision kind it was fitted on; refit after any
  change. Fitting needs answered decisions (labels) for that kind.
* A temperature does not reorder answers within a kind, so it does not improve escalation at a fixed budget
  (measured); its value is that thresholds keep their meaning across kinds.
* The policy decides **whether** to escalate. Which larger model, and whether it actually fixes the answers, is
  NXDB-8 (needs a second model's answers).
* Thresholds near 1 escalate most answers of a small model; check the eval's escalated counts before choosing one.

## 7. Troubleshooting

| Message | Fix |
|---|---|
| `no stored temperature for this model and kind; run escalate fit or pass --raw` | fit that kind first, or pass `--raw` knowingly |
| `need at least 20 answered <kind> decisions, found N` | run more labelled items through `nexus-runtime decide` |
| `<file>: line(s) N already carry an \`escalation\` field ...` | fit on the decisions of one model: run `nexus-runtime decide` without `--escalate-below` and take that output |
| `give exactly one of --temps FILE or --raw` | pass one of them |
| `--attempt must be 0 or 1` | the policy escalates once; attempt 1 is the escalated answer |
| `rates and thresholds: at most 32 values each, strictly between 0 and 1` | fix `--rates` / `--thresholds` |

## 8. Test evidence

* Unit tests in `escalate.rs`: `policy_escalates_once_and_fails_safe`, `temperatures_round_trip_and_refuse_bad_files`,
  `eval_finds_overconfident_wrong_answers`, `auroc_ranks_and_ties` (2026-12-12 cloud run: 69/69 crate unit tests).
* Measurement: [research/nxdb7-escalation.md](../research/nxdb7-escalation.md), raw report
  [data/nxdb7/escalation-eval.json](../research/data/nxdb7/escalation-eval.json).

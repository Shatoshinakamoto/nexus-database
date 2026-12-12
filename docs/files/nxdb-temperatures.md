# Temperatures file (`nxdb-temperatures-v1`, NXDB-7)

* **What:** stored temperatures per (model, decision kind), read by `nxdb escalate decide` so a confidence
  threshold means the same for every kind ([feature](../features/escalation.md)).
* **Where:** any path the operator passes with `--temps`. Written by `nxdb escalate fit`; the sample fitted in the
  first measurement is [research/data/nxdb7/temperatures.json](../research/data/nxdb7/temperatures.json).
* **Who approves changes:** the operator who owns the model deployment. A wrong temperature makes thresholds over-
  or under-promise; refit instead of editing by hand.

## Format

JSON object; unknown keys anywhere are refused. At most 1 MiB and 1,024 entries.

| Key | Type | Required | Allowed | Meaning |
|---|---|---|---|---|
| `format` | string | yes | `nxdb-temperatures-v1` | Format tag |
| `entries` | array | yes | 0..1,024 | One per (model, kind), no duplicates |
| `entries[].model` | string | yes | 1..128 of `[A-Za-z0-9._:/-]` | Operator name of the model |
| `entries[].kind` | string | yes | `choice`, `score`, `yes_no` | Decision kind (as `nexus-runtime decide` writes it) |
| `entries[].temperature` | number | yes | 0.05..=20 | Log-probabilities are divided by it before the softmax; > 1 softens an over-confident model |
| `entries[].fitted_on` | integer | yes | >= 0 | Answered decisions used for the fit |
| `entries[].nll_raw`, `entries[].nll_tempered` | number | yes | finite | Mean negative log-likelihood before and after, on the fit data |

Example (the first measurement's model):

```json
{
  "format": "nxdb-temperatures-v1",
  "entries": [
    { "model": "qwen2.5-0.5b-instruct-q8_0", "kind": "choice", "temperature": 1.4395, "fitted_on": 200,
      "nll_raw": 0.9115, "nll_tempered": 0.8716 },
    { "model": "qwen2.5-0.5b-instruct-q8_0", "kind": "yes_no", "temperature": 2.3350, "fitted_on": 200,
      "nll_raw": 0.6783, "nll_tempered": 0.5744 }
  ]
}
```

## Entries in the sample file

| Entry | Why | Requested by | Date |
|---|---|---|---|
| `qwen2.5-0.5b-instruct-q8_0` / `choice` | fitted on the NXDB-27 ARC-Easy decisions (200) | NXDB-7 plan row | 2026-12-12 |
| `qwen2.5-0.5b-instruct-q8_0` / `yes_no` | fitted on the NXDB-27 BoolQ decisions (200) | NXDB-7 plan row | 2026-12-12 |

## Risks of misconfiguring

* A temperature copied to another model, prompt format or kind is wrong for it: thresholds then over- or
  under-promise. Refit per model.
* Hand-setting a temperature near 0.05 makes every answer look certain (nothing escalates); near 20 makes every
  answer look uncertain (everything escalates). The range check stops worse values, not wrong ones.
* The file is written with mode 0600 on Unix; keep it with the deployment's other configuration.

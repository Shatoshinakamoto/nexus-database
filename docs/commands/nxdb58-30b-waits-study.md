# `scripts/research/nxdb58_30b_waits_study.py` (NXDB-58.30b study)

**Purpose:** simulates learned settle waits and reports, per scenario, estimator and margin, the share of flaky
steps (the screen settles after the wait) and the mean wait. It is the evidence for
[research/nxdb58-small-sample-waits.md](../research/nxdb58-small-sample-waits.md). It is a research tool, not part of
the product.

**Synopsis:** `python3 -I scripts/research/nxdb58_30b_waits_study.py OUT.json`

**Privileges:** none (an ordinary user). It reads nothing, makes no network calls and writes only `OUT.json`.

| Argument | Type | Default | Meaning |
|---|---|---|---|
| `OUT.json` | path | required | Output file (overwritten): a JSON object `"<scenario>\|<estimator>\|<margin>": [flaky share, mean wait in seconds]`, each the mean over seeds 59, 60 and 61 |

There are no flags and no environment variables.

**Scenarios and estimators** are fixed in the script (`SCEN`, `ESTS`, `ESTS2`, `MARGINS`, `MARGINS2`). The margins
are milliseconds for the additive estimators and percent for the scale-based ones. To study recorded settle times,
add a generator that yields `(app, edge, settle_ms)` to `SCEN`.

**Exit codes:** 0 done; 1 with a usage line when the output path is missing.

**Security:** Python's `random` (a PRNG) only draws simulated times, never secrets (CWE-338 does not apply). Run it
with `-I` so the interpreter ignores the environment and the current folder.

**Examples:**

```
python3 -I scripts/research/nxdb58_30b_waits_study.py /tmp/waits.json      # about 30 s, standard library only
python3 -c "import json; r=json.load(open('/tmp/waits.json')); print(r['bench_M|embodb_p95|15'])"
```

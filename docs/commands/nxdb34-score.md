# `scripts/bench/nxdb34_score.py`

**Purpose:** score the NXDB-34 head-to-head: NXDB and catdb answers to the same known-item and topical questions
([research/nxdb34-vs-catdb.md](../research/nxdb34-vs-catdb.md)). **Synopsis:** `python3 -I
scripts/bench/nxdb34_score.py --eval-known FILE --eval-topical FILE --run NAME:SYSTEM:SET:FILE [--run ...]`.
**Privileges:** normal user; reads local files and prints JSON. Python 3 standard library only.

## Options

| Option | Type | Default | Allowed | What it does |
|---|---|---|---|---|
| `--eval-known` | path | required | `queries-known-eval.jsonl` from [prepare-dbpedia](prepare-dbpedia.md) | Known-item questions with their target document |
| `--eval-topical` | path | required | `queries-topical-eval.jsonl` from prepare-dbpedia | Topical questions with their topic |
| `--run` | `NAME:SYSTEM:SET:FILE` | required, repeatable | SYSTEM `nxdb` or `catdb`; SET `known` or `topical`; FILE the per-question output of `nxdb compose-batch` or nexus-engine `nxdb34_catdb query` | One scored run; NAME labels it in the report |

**Output:** one JSON object on stdout: per run the hit rate with a Wilson 95 % interval (known: the target document is
in the context; topical: a context document comes from the question's topic), leaf precision (share of context
documents from the target topic), latency mean / p50 / p95, context characters, and for NXDB partitions and bytes
read. No document text is printed. (The paired differences in the NXDB-34 page were computed from these per-question
files separately; this script does not print them.)

**Security implications:** files are parsed with `json.loads` only (CWE-502), capped at 256 MiB and 1,000,000 lines
(CWE-400); ids are matched as strings; no shell and no network.

**Environment variables:** none. **Exit codes:** 0 ok; 2 missing options (argparse); 1 with a message when a file
is too large or has a line that is not JSON, or a `--run` names an unknown system or set.

## Examples

```sh
# basic: one NXDB run and one catdb run on known items
python3 -I scripts/bench/nxdb34_score.py --eval-known ~/rb-data/s200/queries-known-eval.jsonl \
  --eval-topical ~/rb-data/s200/queries-topical-eval.jsonl \
  --run nxdb-known:nxdb:known:nxdb-known.jsonl --run catdb-known:catdb:known:catdb-known-k12.jsonl

# full NXDB-34 report (both sets, both systems)
python3 -I scripts/bench/nxdb34_score.py --eval-known K.jsonl --eval-topical T.jsonl \
  --run nxdb-known:nxdb:known:nxdb-known.jsonl --run catdb-known:catdb:known:catdb-known-k12.jsonl \
  --run nxdb-topical:nxdb:topical:nxdb-topical.jsonl --run catdb-topical:catdb:topical:catdb-topical-k12.jsonl \
  > scores.json

# compare composer settings: several NXDB runs of the same set
python3 -I scripts/bench/nxdb34_score.py --eval-known K.jsonl --eval-topical T.jsonl \
  --run pl2:nxdb:topical:nxdb-topical-pl2.jsonl --run pl8:nxdb:topical:nxdb-topical-pl8.jsonl
```

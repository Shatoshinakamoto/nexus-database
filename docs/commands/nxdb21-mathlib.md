# `scripts/bench/nxdb21_prepare_mathlib.py` and `scripts/bench/nxdb21_score.py` (NXDB-21)

Build a large categorized store from Mathlib and measure how NXDB and an SQLite FTS5 index answer the same questions.
Results: [research/nxdb21-mathlib-store.md](../research/nxdb21-mathlib-store.md). Python 3 standard library only; run with `-I`.

## Prepare

```
python3 -I scripts/bench/nxdb21_prepare_mathlib.py --repo DIR --out NEW_DIR [--shard-docs N] [--known N] [--topical N] [--seed N]
```

| Flag | Type | Default | Allowed | What it does |
|---|---|---|---|---|
| `--repo DIR` | path | required | holds a `Mathlib` folder | Checkout of Mathlib (downloaded text, never run or imported) |
| `--out DIR` | path | required | files must not exist | Writes `corpus.jsonl`, `queries-known.jsonl`, `queries-topical.jsonl`, `meta.json` (opened `"x"`) |
| `--shard-docs N` | int | 200 | 50..5000 | Most documents in one partition |
| `--known N` | int | 1000 | 1..100000 | Known-item questions (10 consecutive words of a stored statement) |
| `--topical N` | int | 1000 | 1..100000 | Held-out statements used as topical questions |
| `--seed N` | int | 21 | 0..2^32-1 | Sampling seed |

Security: symlinks and files over 2 MiB are skipped, statements are cut at 4,000 characters and 60 lines, category names are
reduced to `[A-Za-z0-9_]`, no checkout code runs (CWE-94, CWE-59, CWE-400, CWE-22). **Privileges:** normal user; reads the
checkout, writes `--out`. **Exit codes:** 0 done, 2 bad arguments.

## Score

```
python3 -I scripts/bench/nxdb21_score.py --data DIR --store DIR --nxdb BIN --fts NEW_FILE [--limit N] [--budget N]
```

| Flag | Type | Default | Allowed | What it does |
|---|---|---|---|---|
| `--data DIR` | path | required | the prepare output | Corpus and question files |
| `--store DIR` | path | required | built with `nxdb store build` | The store to ask |
| `--nxdb BIN` | path | required | | The `nxdb` program, run with an argument vector (no shell) |
| `--fts FILE` | path | required | must not exist | The SQLite FTS5 index it builds, as the reference |
| `--limit N` | int | 10 | 1..100 | Answers looked at per question |
| `--budget N` | int | 1024 | 64..32768 | `nxdb compose` context budget in estimated tokens |

Prints one JSON report (no document text): per system the known-item and topical shares with 95 % intervals, p50 and p95
latency, and bytes on disk. Security: SQL is parameterized and FTS5 terms are letters and digits, each quoted (CWE-89);
arguments are never passed through a shell (CWE-78). Writes only `--fts` and a temporary questions file. **Exit codes:** 0 done,
2 bad arguments.

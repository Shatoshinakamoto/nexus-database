# `scripts/bench/prepare_dbpedia.py`

**Purpose:** build the NXDB-5 router benchmark store and queries from the DBpedia hierarchical classes CSV files
([research/nxdb5-router-bench.md](../research/nxdb5-router-bench.md)). **Synopsis:**
`python3 -I scripts/bench/prepare_dbpedia.py --raw DIR --out DIR [--shard-docs N] [--known N] [--topical N] [--seed N]`.
**Privileges:** normal user; it only reads the three CSV files and writes new files in `--out`. Python standard
library only; run with `-I` so nothing from the current folder is imported.

## Flags

| Flag | Type | Default | Allowed | What it does |
|---|---|---|---|---|
| `--raw DIR` | path | required | folder holding `DBPEDIA_train.csv`, `DBPEDIA_val.csv`, `DBPEDIA_test.csv` | Input CSV files (untrusted downloads; parsed with `csv` only) |
| `--out DIR` | path | required | folder; created if missing | Where the outputs go; every output file must not exist yet (mode `x`) |
| `--shard-docs N` | int | 200 | 50..5000 | Documents per partition; 200 gives 1,313 partitions |
| `--known N` | int | 2000 | 1..100000 | Known-item evaluation queries (plus 1,000 calibration) |
| `--topical N` | int | 2000 | 1..100000 | Topical evaluation queries from the test split (1,000 calibration from val) |
| `--seed N` | int | 0 | 0..2^32-1 | Seed for shard order and query sampling |

**Outputs:** `corpus.jsonl` (`{id, l1, l2, l3, shard, text}`; `nxdb store build` also takes `{id, topic, shard, text}`
with a 1- to 6-level topic, NXDB-37), `queries-known-{cal,eval}.jsonl`
(`{id, query, target_shard, target_doc}`), `queries-topical-{cal,eval}.jsonl` (`{id, query, target_leaf}`),
`meta.json` (seed, counts, SHA-256 of every input and output). The JSON summary goes to stdout.

**Security implications:** the CSV files are untrusted: fields are capped at 64 KiB and rows at 400,000; topic
labels must match `[A-Za-z0-9_]{1,64}` (they become partition names) and rows that fail are skipped; text is folded
to one line; outputs never overwrite a file. No network access: download the files yourself (see the research page)
and compare their SHA-256 with `docs/research/data/nxdb5/dataset-meta.json`.

**Environment variables:** none. **Exit codes:** 0 ok; 2 bad flag value or too few documents for `--known`;
Python's own error (non-zero) for a missing file or an existing output file.

## Examples

```sh
# basic: the benchmark store used in the research page
python3 -I scripts/bench/prepare_dbpedia.py --raw ~/rb-data/raw --out ~/rb-data/s200
# common: bigger partitions (fewer of them)
python3 -I scripts/bench/prepare_dbpedia.py --raw ~/rb-data/raw --out ~/rb-data/s1000 --shard-docs 1000
# advanced: another sample of queries for a second run
python3 -I scripts/bench/prepare_dbpedia.py --raw ~/rb-data/raw --out ~/rb-data/s200-seed1 --seed 1 --known 5000
```

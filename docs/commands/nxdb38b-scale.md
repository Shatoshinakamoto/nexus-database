# `scripts/bench/nxdb38b_scale.py`: remember cost as the store learns, NXDB vs catdb (NXDB-38b / 38e)

## Purpose

Remembers many distinct research pages into copies of an NXDB store and a catdb file, one database after the other
for each page, through each one's command line. Prints one JSON object with, per block of pages, the median wall
time of one remember for each database, the size of NXDB's edits files (`edits.nxdbp` checkpoint plus, since
NXDB-38e, `edits.journal`) and `research.nxdbp`, and NXDB's partition count. It shows how the cost of one write
grows with what the store has learned. Results:
[research/nxdb38b-one-shot-writes.md](../research/nxdb38b-one-shot-writes.md),
[research/nxdb38e-commit-journal.md](../research/nxdb38e-commit-journal.md).

```
python3 -I scripts/bench/nxdb38b_scale.py --nxdb BIN --catdb BIN --nxdb-store STORE_DIR --catdb-file CATDB_FILE \
  --work NEW_DIR [--pages N] [--words N] [--vocab N] [--block N] [--seed N]
```

**Privileges:** normal user. The store and the catdb file are COPIED into the work folder and only the copies are
written. The work folder must not exist; it is created with mode 0700. No network.

## Flags

| Flag | Type | Default | Allowed | What it does |
|---|---|---|---|---|
| `--nxdb BIN` | path | required | | The `nxdb` program |
| `--catdb BIN` | path | required | | The `nexus-catdb` program (nexus-engine) |
| `--nxdb-store DIR` | path | required | an NXDB store folder | Copied to `WORK/nx` (never written) |
| `--catdb-file FILE` | path | required | a catdb file | Copied to `WORK/cat.catdb` (never written) |
| `--work DIR` | path | required | must not exist | Copies and the current page file |
| `--pages N` | int | 400 | 1..100,000 | Pages remembered |
| `--words N` | int | 2000 | 10..8,000 | Words per page |
| `--vocab N` | int | 60000 | 100..10,000,000 | Size of the made-up vocabulary (`v0`, `v1`, ...) |
| `--block N` | int | 50 | 1..pages | Pages per reported block |
| `--seed N` | int | 7 | any | Seed of the word draws (`random.Random`; not security relevant) |

## What it runs

For page `i`: writes `WORK/page.txt` (words drawn with weight 1/(rank+1), so a few words are common and most are
rare, as in real text), then runs `nxdb store research-remember WORK/nx https://scale.example/p/i --leaf web/scale
--file WORK/page.txt` and `nexus-catdb --db WORK/cat.catdb research-remember https://scale.example/p/i --category
web/scale --file WORK/page.txt`, timing each. The page file is removed at the end.

## Output

```json
{"pages": 400, "words": 2000, "vocab": 60000, "seed": 7,
 "blocks": [{"pages": 50, "nxdb_ms_p50": 10.13, "catdb_ms_p50": 15.17, "nxdb_edits_bytes": 272526,
             "nxdb_journal_bytes": 125395, "nxdb_research_bytes": 42786, "nxdb_partitions": 1321}]}
```

| Key | Meaning |
|---|---|
| `nxdb_ms_p50`, `catdb_ms_p50` | median wall time of one remember over the block's pages (process start included) |
| `nxdb_edits_bytes` | `edits.nxdbp` + `edits.journal` (NXDB-38e; either may be absent, counted as 0). Before NXDB-38e the script counted `edits.nxdbp` only |
| `nxdb_journal_bytes` | `edits.journal` alone (0 right after a fold) |
| `nxdb_research_bytes` | `research.nxdbp` (NXDB-38g: the v3 checkpoint, written by a fold; 0 before the first fold) |
| `nxdb_research_journal_bytes` | `research.journal` (NXDB-38g; 0 right after a fold). Absent in outputs from before NXDB-38g |
| `nxdb_partitions` | `.nxdbp` files in the copy's `parts/` |

**Environment variables:** none read.

**Exit codes:** 0 ok; non-zero with a one-line message when a flag is out of range, the work folder exists, a copy
fails, or either database refuses a remember.

## Security implications

* Every command runs with an argument list, never a shell (CWE-78).
* Only copies are written; the work folder is new and private (mode 0700).
* The pages are synthetic (made-up words, fixed seed): no third-party text is generated or kept.

## Examples

```sh
# Full run (about 1 minute of remembers on the cloud box after the copies)
python3 -I scripts/bench/nxdb38b_scale.py --nxdb target/release/nxdb \
  --catdb ../nexus-engine/target/release/nexus-catdb --nxdb-store ~/stores/dbpedia \
  --catdb-file ~/stores/full.catdb --work /tmp/nx38b-scale > scale.json
# Smoke run
python3 -I scripts/bench/nxdb38b_scale.py ... --pages 20 --block 10
# Bigger pages, smaller vocabulary
python3 -I scripts/bench/nxdb38b_scale.py ... --words 6000 --vocab 5000
```

# `scripts/bench/nxdb36_oneshot.py`

**Purpose:** time a one-shot command (process start + store open + one question) for NXDB and catdb, run interleaved
so both see the same machine state (NXDB-36, [research/nxdb36-fast-open.md](../research/nxdb36-fast-open.md)).
**Synopsis:** `python3 -I scripts/bench/nxdb36_oneshot.py --nxdb BIN --store DIR --catdb BIN --catdb-db FILE
--known FILE --topical FILE [--old-nxdb BIN --old-store DIR] [--per-set N] [--rounds N]`.
**Privileges:** normal user. It only runs read-only commands (`nxdb compose`, `nexus-catdb context`) and prints JSON.
Python 3 standard library only.

## Options

| Option | Type | Default | Allowed | What it does |
|---|---|---|---|---|
| `--nxdb` | path | required | an `nxdb` binary | NXDB build under test |
| `--store` | path | required | a store folder from `nxdb store build` (v2 router) | Store the NXDB rows open |
| `--catdb` | path | required | a `nexus-catdb` binary (nexus-engine `cargo build --release -p nexus-catdb`) | catdb CLI |
| `--catdb-db` | path | required | a catdb database file | Database `nexus-catdb --db` opens |
| `--known` | path | required | JSONL with a `question` field per line (as written for NXDB-34) | Known-item questions |
| `--topical` | path | required | same shape | Topical questions |
| `--old-nxdb` | path | none | an older `nxdb` binary | Optional before/after row (`nxdb_before`); needs `--old-store` |
| `--old-store` | path | none | a store the old binary can read (v1 router) | Store for `--old-nxdb` |
| `--per-set` | int | 5 | 1..100 | Questions taken from the top of each file |
| `--rounds` | int | 7 | 1..100 | Rounds over all questions; every round runs each command once per question |

**Rows:** `nxdb_one_shot` (`nxdb compose STORE Q --budget 1024`, default `--sliced one-shot`), `nxdb_auto_ram` (same
with `--sliced auto`), `catdb_context_k4` (`nexus-catdb --db DB context Q`, catdb defaults), and `nxdb_before` when the
old binary is given.

**Output:** one JSON object on stdout: per row and per question type (`known`, `topical`) the median, minimum and
maximum wall seconds and the run count, plus `all` (median over both types).

**Security implications:** commands run from an argument list, never through a shell (CWE-78); question text is one
argument and is not interpreted; only `--per-set` lines are read from each file (CWE-400); numbers are range-checked.
The question files are bench data from [prepare-dbpedia](prepare-dbpedia.md); do not feed it files you have not
checked, since the questions are passed to both tools.

**Environment variables:** none. **Exit codes:** 0 ok; 2 bad arguments (argparse); non-zero with
`<row> exited <code>` when a timed command fails.

## Examples

```sh
# basic: NXDB vs catdb, defaults (7 rounds x 10 questions)
python3 -I scripts/bench/nxdb36_oneshot.py --nxdb target/release/nxdb --store ~/nx36/store \
  --catdb ~/nexus-engine/target/release/nexus-catdb --catdb-db ~/nx34/full.catdb \
  --known q-known.jsonl --topical q-topical.jsonl > oneshot.json

# with a before/after row from an older nxdb binary on a v1 store
python3 -I scripts/bench/nxdb36_oneshot.py --nxdb target/release/nxdb --store ~/nx36/store \
  --old-nxdb ~/nx34/nxdb-v1-bin --old-store ~/nx34/nxdb-fresh \
  --catdb ~/nexus-engine/target/release/nexus-catdb --catdb-db ~/nx34/full.catdb \
  --known q-known.jsonl --topical q-topical.jsonl

# quick check: 2 rounds over 3 questions per set
python3 -I scripts/bench/nxdb36_oneshot.py ... --per-set 3 --rounds 2
```

Keep the store files in the page cache (run once before timing) or measure cold drives on purpose; do not run other
benchmarks at the same time.

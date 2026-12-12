# `scripts/bench/concurrency_grid.sh`

**Purpose:** run the NXDB-18 shared-partition-cache benchmark grid
([research/nxdb18-partition-cache.md](../research/nxdb18-partition-cache.md)). **Synopsis:**
`scripts/bench/concurrency_grid.sh <nxdb-binary> <store-dir> <query-dir> <new-output-dir>`.
**Privileges:** normal user. It only reads the store and query files and writes JSON reports into a new folder.
Bash and the Python standard library only (`python3 -I` for the summaries).

## Arguments

The script takes four positional arguments and no flags.

| Position | Type | Allowed | What it is |
|---|---|---|---|
| 1 | path | an `nxdb` binary (`target/release/nxdb`) | The binary under test |
| 2 | path | a store folder from `nxdb store build` | The store all agents share (read-only) |
| 3 | path | a folder from [prepare-dbpedia](prepare-dbpedia.md) holding `queries-known-eval.jsonl` and `queries-topical-eval.jsonl` | Query files |
| 4 | path | must not exist | Output folder; created with `mkdir` (no `-p`), so earlier results are never overwritten |

**What it runs** (each is one `nxdb store concurrency` call, see [nxdb](nxdb.md)):

- known-item (400 queries per agent) and topical with `--read-topics` (30 per agent) x 1, 2 and 4 agents x
  `--cache-mb` 0, 64 and 1024, with Zipf(1.0) popularity over the first 500 queries, `--seed 7`;
- with 4 agents, the same three cache sizes with uniform popularity (`--zipf 0`) and with mostly unique queries
  (`--zipf 0 --pool 2000 --seed 11`).

**Outputs:** `<workload>[-uniform|-unique]-t<agents>-c<MiB>.json`, one `nxdb store concurrency` report each, and one
summary line per run on stdout (agents, cache, queries per second, p50 / p95 ms, partitions read, cache share,
bypassed).

**Security implications:** read-only on the store; the output folder must be new; quoted variables and
`set -euo pipefail` (a failed run stops the script). It uses all cores for about 3 minutes; do not run it next to
other benchmarks. Up to 1 GiB of RAM per run for the 1024 MiB cache.

**Environment variables:** none. **Exit codes:** 0 ok; 2 wrong number of arguments; non-zero from `mkdir` (output
exists) or from `nxdb` (bad store or query file).

## Examples

```sh
# basic: the grid on the DBpedia benchmark store
scripts/bench/concurrency_grid.sh target/release/nxdb ~/rb-store ~/rb-data/s200 ~/runs/nxdb18-a
# common: compare two builds on the same store
scripts/bench/concurrency_grid.sh ~/old/nxdb ~/rb-store ~/rb-data/s200 ~/runs/nxdb18-old
scripts/bench/concurrency_grid.sh target/release/nxdb ~/rb-store ~/rb-data/s200 ~/runs/nxdb18-new
# advanced (PC check NXDB-PC-6): store on an HDD with a cold OS cache
scripts/bench/concurrency_grid.sh target/release/nxdb /mnt/hdd/rb-store ~/rb-data/s200 ~/runs/nxdb18-hdd-cold
```

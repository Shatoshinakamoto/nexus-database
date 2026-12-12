#!/usr/bin/env bash
# =============================================================================
# File: scripts/bench/concurrency_grid.sh
# Purpose: Runs the NXDB-18 shared-partition-cache benchmark grid: two workloads (known-item lookups and topical
#          searches that read their topics) x 1, 2 and 4 concurrent agents x cache off / 64 MiB / 1024 MiB, then
#          the 4-agent cases with uniform (not Zipf) query popularity and with mostly unique queries. Each run writes
#          one JSON report (`nxdb store concurrency`) into the output folder and prints a one-line summary.
#
# Inputs:  $1 = nxdb binary, $2 = store folder (from `nxdb store build`), $3 = prepared query folder holding
#          queries-known-eval.jsonl and queries-topical-eval.jsonl (scripts/bench/prepare_dbpedia.py),
#          $4 = NEW output folder (must not exist).
# Outputs: <out>/<workload>-t<threads>-c<cache MiB>.json and the uniform / unique variants.
# Security controls:
#   - set -euo pipefail and quoted variables (no word splitting or globbing of paths).
#   - The output folder must not exist (mkdir without -p), so earlier results are never overwritten.
#   - Read-only on the store: `store concurrency` only reads chunk-verified partitions.
#   - Summaries are printed by `python3 -I` (isolated mode: no user site-packages, no current-folder imports).
# Dependencies: bash, python3 (standard library only).
# =============================================================================
set -euo pipefail

if [ "$#" -ne 4 ]; then
  echo "usage: $0 <nxdb-binary> <store-dir> <query-dir> <new-output-dir>" >&2
  exit 2
fi
BIN="$1"
STORE="$2"
DATA="$3"
OUT="$4"
# SECURITY: refuse an existing output folder instead of mixing or overwriting results.
mkdir "$OUT"

summary() {
  # Prints one line per report: workload, agents, cache, queries per second, latency, cache share, bypasses.
  python3 -I -c 'import json, sys
d = json.load(open(sys.argv[1]))
c = d.get("cache") or {}
print(sys.argv[2], "agents=%d cache=%d qps=%.1f p50=%.2f p95=%.2f read=%.1f share=%.3f bypassed=%s" % (
    d["threads"], d["cache_mb"], d["qps"], d["p50_ms"], d["p95_ms"], d["mean_partitions_read"],
    d["cache_share"], c.get("bypassed")))' "$1" "$2"
}

run() {
  # run <workload> <threads> <cache-mib> <file-tag> [extra flags...]
  local wl="$1" t="$2" mb="$3" tag="$4"
  shift 4
  local q pt
  if [ "$wl" = known ]; then
    q="$DATA/queries-known-eval.jsonl"
    pt=400
  else
    q="$DATA/queries-topical-eval.jsonl"
    pt=30
    set -- "$@" --read-topics
  fi
  local f="$OUT/${wl}${tag}-t${t}-c${mb}.json"
  "$BIN" store concurrency "$STORE" "$q" --threads "$t" --per-thread "$pt" --cache-mb "$mb" "$@" > "$f"
  summary "$f" "$wl$tag"
}

# Main grid: Zipf(1.0) popularity over a pool of 500 queries, fixed seed.
for wl in known topical; do
  for t in 1 2 4; do
    for mb in 0 64 1024; do
      run "$wl" "$t" "$mb" "" --seed 7
    done
  done
done
# Robustness: uniform popularity over 500 queries, and (nearly) unique queries from the whole 2,000-query file.
for wl in known topical; do
  for mb in 0 64 1024; do
    run "$wl" 4 "$mb" "-uniform" --seed 7 --zipf 0
    run "$wl" 4 "$mb" "-unique" --seed 11 --zipf 0 --pool 2000
  done
done

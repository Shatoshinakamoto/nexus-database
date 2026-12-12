#!/usr/bin/env python3
# =============================================================================
# File: scripts/bench/nxdb36_oneshot.py
# Purpose: NXDB-36 benchmark: wall time of a one-shot CLI command (process start + store open + one question) for
#          NXDB and catdb, run interleaved so both see the same machine state; median / min / max per command and
#          question type. Results: docs/research/nxdb36-fast-open.md.
# Inputs:  paths to the binaries, stores and question files (operator-chosen; question files are JSONL with
#          `{"id", "question"}` lines, as written for NXDB-34).
# Outputs: one JSON object on stdout.
# Security: commands run with an argument list (no shell, CWE-78); question text is passed as one argument and never
#          interpreted; only the first `--per-set` lines of each file are read (CWE-400). Runs read-only commands.
# Dependencies: Python 3 standard library only.
# =============================================================================
"""Times one-shot `nxdb compose` against `nexus-catdb context` (NXDB-36)."""

import argparse
import json
import statistics
import subprocess
import time


def questions(path, n):
    """First `n` questions of a JSONL file (`question` field)."""
    out = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if len(out) >= n:
                break
            out.append(json.loads(line)["question"])
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--nxdb", required=True, help="nxdb binary (this build)")
    ap.add_argument("--store", required=True, help="NXDB store folder (v2 router)")
    ap.add_argument("--old-nxdb", help="optional older nxdb binary for a before/after row")
    ap.add_argument("--old-store", help="store folder for --old-nxdb (v1 router)")
    ap.add_argument("--catdb", required=True, help="nexus-catdb binary")
    ap.add_argument("--catdb-db", required=True, help="catdb database file")
    ap.add_argument("--known", required=True, help="known-item questions JSONL")
    ap.add_argument("--topical", required=True, help="topical questions JSONL")
    ap.add_argument("--per-set", type=int, default=5, help="questions per file (default 5)")
    ap.add_argument("--rounds", type=int, default=7, help="rounds over all questions (default 7)")
    a = ap.parse_args()
    if not (1 <= a.per_set <= 100 and 1 <= a.rounds <= 100):
        ap.error("--per-set and --rounds must be 1..100")
    cmds = {
        "nxdb_one_shot": lambda q: [a.nxdb, "compose", a.store, q, "--budget", "1024"],
        "nxdb_auto_ram": lambda q: [a.nxdb, "compose", a.store, q, "--budget", "1024", "--sliced", "auto"],
        "catdb_context_k4": lambda q: [a.catdb, "--db", a.catdb_db, "context", q],
    }
    if a.old_nxdb and a.old_store:
        cmds["nxdb_before"] = lambda q: [a.old_nxdb, "compose", a.old_store, q, "--budget", "1024"]
    qs = [("known", q) for q in questions(a.known, a.per_set)]
    qs += [("topical", q) for q in questions(a.topical, a.per_set)]
    times = {(k, kind): [] for k in cmds for kind in ("known", "topical")}
    for _ in range(a.rounds):
        for kind, q in qs:
            for k, c in cmds.items():
                t0 = time.perf_counter()
                r = subprocess.run(c(q), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
                times[(k, kind)].append(time.perf_counter() - t0)
                if r.returncode != 0:
                    raise SystemExit(f"{k} exited {r.returncode}")
    out = {}
    for (k, kind), v in times.items():
        out.setdefault(k, {})[kind] = {
            "median_s": round(statistics.median(v), 4),
            "min_s": round(min(v), 4),
            "max_s": round(max(v), 4),
            "runs": len(v),
        }
    for k in cmds:
        allv = times[(k, "known")] + times[(k, "topical")]
        out[k]["all"] = {"median_s": round(statistics.median(allv), 4), "runs": len(allv)}
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()

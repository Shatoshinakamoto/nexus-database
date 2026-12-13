#!/usr/bin/env python3
# =============================================================================
# File: scripts/bench/nxdb38b_scale.py
# Purpose: NXDB-38b / NXDB-38e scale check: research remember of many distinct pages, NXDB against catdb, one after
#          the other through each one's CLI on COPIES of the NXDB-34 stores (241k DBpedia documents). Shows how the
#          cost of one remember grows with what the store has learned (edits, research cache). Results:
#          docs/research/nxdb38b-one-shot-writes.md, docs/research/nxdb38e-commit-journal.md.
# Inputs:  paths to the binaries (nxdb, nexus-catdb), an NXDB store and a catdb file to COPY (never written), a new
#          work folder, the page count.
# Outputs: one JSON object on stdout: per block of pages, the median wall time of one remember for each database,
#          the size of NXDB's edits (checkpoint + journal, NXDB-38e) and research files, and its partition count.
#          No page text is printed or kept (the pages are synthetic: made-up words "v<N>" drawn from a fixed-seed
#          Zipf-like list, no third-party text).
# Security: every command runs with an argument list (no shell, CWE-78); the work folder must not exist and is
#          created with mode 0700; only copies are written; development tooling only, nothing here ships.
# Dependencies: Python 3 standard library only.
# =============================================================================
"""NXDB-38b scale check: remember cost as the store learns (see the header)."""

import argparse
import bisect
import itertools
import json
import os
import random
import shutil
import statistics
import subprocess
import time


def timed(argv):
    """Runs argv (no shell), returns (exit code, wall seconds); output discarded."""
    t0 = time.perf_counter()
    p = subprocess.run(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    return p.returncode, time.perf_counter() - t0


def size(path):
    """Bytes of a file, 0 when it does not exist (NXDB-38e: the journal is absent right after a fold)."""
    try:
        return os.path.getsize(path)
    except FileNotFoundError:
        return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--nxdb", required=True)
    ap.add_argument("--catdb", required=True)
    ap.add_argument("--nxdb-store", required=True, help="store folder to COPY (not written)")
    ap.add_argument("--catdb-file", required=True, help="catdb file to COPY (not written)")
    ap.add_argument("--work", required=True, help="new folder (must not exist)")
    ap.add_argument("--pages", type=int, default=400)
    ap.add_argument("--words", type=int, default=2000, help="words per page")
    ap.add_argument("--vocab", type=int, default=60000, help="made-up vocabulary size")
    ap.add_argument("--block", type=int, default=50, help="pages per reported block")
    ap.add_argument("--seed", type=int, default=7)
    a = ap.parse_args()
    if not (1 <= a.pages <= 100_000 and 10 <= a.words <= 8000 and 100 <= a.vocab <= 10_000_000):
        raise SystemExit("--pages 1..100000, --words 10..8000, --vocab 100..10000000")
    if not 1 <= a.block <= a.pages:
        raise SystemExit("--block must be 1..pages")
    # SECURITY: a new folder only (never write into an existing one), private to this user.
    os.makedirs(a.work, mode=0o700)
    nx = os.path.join(a.work, "nx")
    cat = os.path.join(a.work, "cat.catdb")
    shutil.copytree(a.nxdb_store, nx)
    shutil.copyfile(a.catdb_file, cat)
    rng = random.Random(a.seed)
    cum = list(itertools.accumulate(1.0 / (i + 1) for i in range(a.vocab)))
    total = cum[-1]
    page = os.path.join(a.work, "page.txt")
    times = {"nxdb": [], "catdb": []}
    blocks = []
    for i in range(a.pages):
        text = " ".join(f"v{bisect.bisect_left(cum, rng.random() * total)}" for _ in range(a.words))
        with open(page, "w", encoding="utf-8") as fh:
            fh.write(text)
        url = f"https://scale.example/p/{i}"
        c, s = timed([a.nxdb, "store", "research-remember", nx, url, "--leaf", "web/scale", "--file", page])
        if c != 0:
            raise SystemExit(f"nxdb remember failed at page {i}")
        times["nxdb"].append(s)
        c, s = timed([a.catdb, "--db", cat, "research-remember", url, "--category", "web/scale", "--file", page])
        if c != 0:
            raise SystemExit(f"catdb remember failed at page {i}")
        times["catdb"].append(s)
        if (i + 1) % a.block == 0:
            blocks.append({
                "pages": i + 1,
                "nxdb_ms_p50": round(statistics.median(times["nxdb"][-a.block:]) * 1e3, 2),
                "catdb_ms_p50": round(statistics.median(times["catdb"][-a.block:]) * 1e3, 2),
                # NXDB-38e: edits = checkpoint (edits.nxdbp) + journal (edits.journal); either may be absent.
                "nxdb_edits_bytes": size(os.path.join(nx, "edits.nxdbp")) + size(os.path.join(nx, "edits.journal")),
                "nxdb_journal_bytes": size(os.path.join(nx, "edits.journal")),
                "nxdb_research_bytes": size(os.path.join(nx, "research.nxdbp")),
                # NXDB-38g: the research cache journal (folded into research.nxdbp at 256 KiB).
                "nxdb_research_journal_bytes": size(os.path.join(nx, "research.journal")),
                "nxdb_partitions": sum(1 for f in os.listdir(os.path.join(nx, "parts")) if f.endswith(".nxdbp")),
            })
    os.remove(page)
    print(json.dumps({"pages": a.pages, "words": a.words, "vocab": a.vocab, "seed": a.seed, "blocks": blocks},
                     indent=1))


if __name__ == "__main__":
    main()

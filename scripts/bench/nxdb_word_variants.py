#!/usr/bin/env python3
"""Word-variant (stemming) study for `nxdb store query --variants N` (audit 2026-12-19 item 22).

Purpose: measure whether query-time word variants find documents a plain exact-phrase query misses, and what it
costs. Each sample is a 3-word phrase taken from a random document; one word is swapped for an inflected form
(plural/singular, -ies/-y, -ing) that is NOT in the document, so a plain query cannot match it exactly. The script
runs the original phrase and the inflected phrase with --variants 0, 8 and 16 and prints hits (target document in
the first 50 matches), p50 wall time per CLI call and the answer paths.

Inputs: a JSONL corpus of {"id", "text"} lines (the one the store was built from), a built store folder and the
`nxdb` release binary, all given on the command line. Outputs: one JSON line per variants setting on stdout.

Security: throwaway local benchmark. Paths are passed as argv to subprocess.run (no shell, CWE-78); the corpus is
local trusted data; JSON output of the binary is parsed with json.loads only.

Example:
  python3 scripts/bench/nxdb_word_variants.py --corpus corpus.jsonl --store store \
      --nxdb target/release/nxdb --seed 61
"""
import argparse
import json
import random
import re
import statistics
import subprocess
import time


def inflect(w: str) -> str:
    """Return one simple inflected form of `w` (the kind of mismatch a person types)."""
    if w.endswith("ies"):
        return w[:-3] + "y"
    if w.endswith("s") and not w.endswith("ss"):
        return w[:-1]
    if w.endswith("y"):
        return w[:-1] + "ies"
    if w.endswith("ing"):
        return w[:-3]
    return w + "s"


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--corpus", required=True)
    ap.add_argument("--store", required=True)
    ap.add_argument("--nxdb", required=True)
    ap.add_argument("--seed", type=int, default=61)
    ap.add_argument("--n", type=int, default=200)
    a = ap.parse_args()
    random.seed(a.seed)
    with open(a.corpus, encoding="utf-8") as f:
        docs = [json.loads(line) for line in f]
    qs = []
    while len(qs) < a.n:
        d = random.choice(docs)
        w = re.findall(r"[A-Za-z]+", d["text"])
        if len(w) < 8:
            continue
        k = random.randint(0, len(w) - 3)
        ph = [x.lower() for x in w[k : k + 3]]
        if any(len(x) < 4 for x in ph):
            continue
        j = random.randrange(3)
        v = ph[:]
        v[j] = inflect(ph[j])
        q = " ".join(v)
        # Keep only samples where the inflected phrase is NOT in the target text (a real miss for a plain query).
        if q in d["text"].lower():
            continue
        qs.append((d["id"], q, " ".join(ph)))
    for var in (0, 8, 16):
        out = {}
        for key, idx in (("orig", 2), ("inflected", 1)):
            hits, ms, paths = 0, [], {}
            for t in qs:
                t0 = time.time()
                # SECURITY: argv list, no shell (CWE-78).
                o = subprocess.run(
                    [a.nxdb, "store", "query", a.store, t[idx], "--limit", "50", "--variants", str(var)],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                ms.append((time.time() - t0) * 1000)
                r = json.loads(o.stdout)
                hits += any(m["id"] == t[0] for m in r["matches"])
                paths[r["path"]] = paths.get(r["path"], 0) + 1
            out[key] = {"hits": hits, "p50_ms": round(statistics.median(ms), 1), "paths": paths}
        print(a.seed, "variants", var, json.dumps(out))


if __name__ == "__main__":
    main()

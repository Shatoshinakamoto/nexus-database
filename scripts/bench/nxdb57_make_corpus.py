#!/usr/bin/env python3
# =============================================================================
# File: scripts/bench/nxdb57_make_corpus.py
# Purpose: writes the synthetic NXDB-57 bench corpus (200 topics x 60 documents, 80 words each) and 300 two-word
#          questions, each naming one topic, for `nxdb snapshot bench` (docs/research/nxdb57-sharing.md).
# Inputs:  argv: output folder (must exist). Outputs: c.jsonl and q.jsonl in it. Synthetic text only.
# Security: no shell, no network, no deserialisation of input (CWE-78, CWE-502). Run with `python3 -I`.
# Dependencies: Python 3 standard library only.
# Usage:   python3 -I scripts/bench/nxdb57_make_corpus.py /tmp/b57
#          nxdb store build /tmp/b57/c.jsonl /tmp/b57/store && nxdb snapshot create /tmp/b57/store /tmp/b57/snap
#          nxdb snapshot bench /tmp/b57/snap /tmp/b57/q.jsonl --n 300 --work /tmp/b57/work
# =============================================================================
"""Synthetic corpus and questions for the NXDB-57 snapshot benchmark."""
import json
import os
import random
import sys

out = sys.argv[1]
random.seed(57)
W = [f"w{i}" for i in range(400)]
with open(os.path.join(out, "c.jsonl"), "w") as f, open(os.path.join(out, "q.jsonl"), "w") as q:
    n = 0
    for t in range(200):
        tn = f"topic{t:03d}"
        for _ in range(60):
            words = " ".join(random.choice(W) + tn for _ in range(80))
            f.write(json.dumps({"id": n, "l1": "Root", "l2": f"g{t % 20}", "l3": tn,
                                "shard": f"Root/g{t % 20}/{tn}/s000", "text": f"doc{n} {words}"}) + "\n")
            n += 1
    for _ in range(300):
        tn = f"topic{random.randrange(200):03d}"
        q.write(json.dumps({"query": f"{random.choice(W)}{tn} {random.choice(W)}{tn}"}) + "\n")

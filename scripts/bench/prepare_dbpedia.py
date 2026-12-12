#!/usr/bin/env python3
# =============================================================================
# File: scripts/bench/prepare_dbpedia.py
# Purpose: Build the router benchmark store and queries for NXDB-5 from the DBpedia hierarchical classes data
#          (Hugging Face `DeveloperOats/DBPedia_Classes`, card licence CC0-1.0; text from Wikipedia/DBpedia abstracts,
#          CC BY-SA). The train split becomes the store: each of the 219 level-3 topics is split into shards of at
#          most --shard-docs documents (assignment by SHA-256 of the row id, like insertion order), which gives
#          1,000+ partitions. Queries:
#            * known-item: 10 consecutive words from a stored document; the target is that document's shard;
#            * topical: a whole held-out document (val split for calibration, test split for evaluation); the
#              target is its level-3 topic (all of that topic's shards).
# Inputs:  the three CSV files (UNTRUSTED downloads) in --raw; read with the csv module only.
# Outputs: in --out (new files, never overwritten): corpus.jsonl, queries-known-{cal,eval}.jsonl,
#          queries-topical-{cal,eval}.jsonl, meta.json (counts, seeds, SHA-256 of inputs and outputs).
# Security controls: csv parsing only (no eval/pickle, CWE-502); field size capped at 64 KiB and rows at 400,000
#          (CWE-400); labels allow-listed to [A-Za-z0-9_] (they become partition names, CWE-22/CWE-117); text made one
#          line; outputs opened with mode "x" (CWE-367).
# Dependencies: Python 3 standard library only.
# Usage: python3 -I scripts/bench/prepare_dbpedia.py --raw DIR --out DIR [--shard-docs 200] [--seed 0]
# =============================================================================
"""Prepare the NXDB-5 router benchmark from DBpedia hierarchical classes."""

import argparse
import csv
import hashlib
import json
import random
import re
import sys
from collections import defaultdict
from pathlib import Path

LABEL_RE = re.compile(r"^[A-Za-z0-9_]{1,64}$")
MAX_ROWS = 400_000
MAX_FIELD = 64 * 1024


def sha256_file(p: Path) -> str:
    """SHA-256 hex digest of a file, read in 1 MiB blocks (records which download was used)."""
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def read_rows(p: Path) -> list:
    """Rows of (text, l1, l2, l3); invalid rows are skipped."""
    csv.field_size_limit(MAX_FIELD)
    out = []
    with open(p, newline="", encoding="utf-8") as f:
        for i, r in enumerate(csv.DictReader(f)):
            if i >= MAX_ROWS:
                break
            try:
                text = " ".join(r["text"].split())
                labels = (r["l1"], r["l2"], r["l3"])
            except (KeyError, AttributeError):
                continue
            if text and all(LABEL_RE.match(x or "") for x in labels):
                out.append((text,) + labels)
    return out


def write_jsonl(p: Path, rows) -> str:
    """Writes rows as JSON lines to a NEW file and returns the SHA-256 of what was written.

    Security: mode "xb" refuses an existing path, so no file is overwritten or followed (CWE-367).
    """
    data = "".join(json.dumps(x, ensure_ascii=False) + "\n" for x in rows).encode()
    with open(p, "xb") as f:
        f.write(data)
    return hashlib.sha256(data).hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--raw", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--shard-docs", type=int, default=200, help="documents per shard (50..5000)")
    ap.add_argument("--known", type=int, default=2000, help="known-item eval queries")
    ap.add_argument("--topical", type=int, default=2000, help="topical eval queries")
    ap.add_argument("--seed", type=int, default=0)
    a = ap.parse_args()
    # SECURITY: allow-listed ranges for every number (CWE-20, CWE-400).
    if not 50 <= a.shard_docs <= 5000:
        print("--shard-docs must be 50..5000", file=sys.stderr)
        return 2
    if not (1 <= a.known <= 100_000 and 1 <= a.topical <= 100_000 and 0 <= a.seed < 2**32):
        print("--known and --topical must be 1..100000, --seed 0..2^32-1", file=sys.stderr)
        return 2
    a.out.mkdir(parents=True, exist_ok=True)
    meta = {"seed": a.seed, "shard_docs": a.shard_docs, "inputs": {}, "outputs": {}}
    for n in ("DBPEDIA_train.csv", "DBPEDIA_val.csv", "DBPEDIA_test.csv"):
        meta["inputs"][n] = sha256_file(a.raw / n)
    train = read_rows(a.raw / "DBPEDIA_train.csv")
    # Shards: per level-3 topic, documents ordered by SHA-256 of the row id, cut every shard_docs documents.
    by_leaf = defaultdict(list)
    for i, (text, l1, l2, l3) in enumerate(train):
        by_leaf[(l1, l2, l3)].append(i)
    shard_of = {}
    for leaf, ids in by_leaf.items():
        ids.sort(key=lambda i: hashlib.sha256(f"{a.seed}:{i}".encode()).digest())
        for k, i in enumerate(ids):
            shard_of[i] = f"{leaf[0]}/{leaf[1]}/{leaf[2]}/s{k // a.shard_docs:03d}"
    corpus = [
        {"id": i, "l1": l1, "l2": l2, "l3": l3, "shard": shard_of[i], "text": text}
        for i, (text, l1, l2, l3) in enumerate(train)
    ]
    meta["outputs"]["corpus.jsonl"] = write_jsonl(a.out / "corpus.jsonl", corpus)
    meta["docs"] = len(corpus)
    meta["leaves"] = len(by_leaf)
    meta["shards"] = len(set(shard_of.values()))
    rng = random.Random(f"{a.seed}:known")
    eligible = [i for i, r in enumerate(train) if len(r[0].split()) >= 14]
    if len(eligible) < a.known + 1000:
        print("not enough documents for --known", file=sys.stderr)
        return 2
    picks = rng.sample(eligible, a.known + 1000)

    def known(i):
        """A known-item query: 10 consecutive words of stored document i; the target is its shard."""
        w = train[i][0].split()
        s = rng.randrange(0, len(w) - 10 + 1)
        return {"id": f"k{i}", "query": " ".join(w[s : s + 10]), "target_shard": shard_of[i], "target_doc": i}

    meta["outputs"]["queries-known-cal.jsonl"] = write_jsonl(a.out / "queries-known-cal.jsonl", [known(i) for i in picks[:1000]])
    meta["outputs"]["queries-known-eval.jsonl"] = write_jsonl(
        a.out / "queries-known-eval.jsonl", [known(i) for i in picks[1000:]]
    )
    leaf_names = {f"{l1}/{l2}/{l3}" for (l1, l2, l3) in by_leaf}
    for split, n, fname in (("val", 1000, "cal"), ("test", a.topical, "eval")):
        rows = [r for r in read_rows(a.raw / f"DBPEDIA_{split}.csv") if f"{r[1]}/{r[2]}/{r[3]}" in leaf_names]
        rr = random.Random(f"{a.seed}:topical:{split}")
        sample = rr.sample(rows, min(n, len(rows)))
        q = [{"id": f"t{split}{j}", "query": r[0], "target_leaf": f"{r[1]}/{r[2]}/{r[3]}"} for j, r in enumerate(sample)]
        meta["outputs"][f"queries-topical-{fname}.jsonl"] = write_jsonl(a.out / f"queries-topical-{fname}.jsonl", q)
    with open(a.out / "meta.json", "x") as f:
        json.dump(meta, f, indent=2)
    print(json.dumps({k: v for k, v in meta.items() if k != "outputs"}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())

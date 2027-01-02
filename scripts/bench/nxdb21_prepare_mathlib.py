#!/usr/bin/env python3
# =============================================================================
# File: scripts/bench/nxdb21_prepare_mathlib.py
# Purpose: Turns a checkout of Mathlib (https://github.com/leanprover-community/mathlib4, Apache-2.0) into the store
#          corpus and query files of plan row NXDB-21 (a real large categorized store). Every `theorem` / `lemma`
#          statement, with its doc comment, is one document. Categories are the folders: Mathlib / second level /
#          third level (a file or folder), split into shards of at most --shard-docs documents.
#          Queries:
#            * known-item: 10 consecutive words of a stored document; the target is that document's shard;
#            * topical: a held-out statement (not stored); the target is its category (all shards of it).
# Inputs:  --repo: the checkout (UNTRUSTED downloaded text). Files are read as text only; nothing is run.
# Outputs: in --out (new files, never overwritten): corpus.jsonl, queries-known.jsonl, queries-topical.jsonl,
#          meta.json (counts, seed, commit, SHA-256 of the outputs).
# Security controls: no eval / import of the checkout (CWE-94); symlinks and files over 2 MiB skipped (CWE-59,
#          CWE-400); line-based parsing with per-statement caps, no backtracking patterns (CWE-1333); category names
#          reduced to [A-Za-z0-9_] because they become partition names (CWE-22); outputs opened with mode "x".
# Dependencies: Python 3 standard library only.
# Usage: python3 -I scripts/bench/nxdb21_prepare_mathlib.py --repo DIR --out DIR [--shard-docs 200] [--seed 21]
# =============================================================================
"""Prepare the NXDB-21 Mathlib benchmark (theorem statements as a categorized store)."""

import argparse
import hashlib
import json
import os
import random
import re
import sys
from collections import defaultdict
from pathlib import Path

MAX_FILE = 2 << 20
MAX_STATEMENT = 4000
MAX_STATEMENT_LINES = 60
# Keywords that start a declaration, after optional attributes and modifiers.
DECL = re.compile(r"^(?:@\[[^\]]{0,400}\] ?)?(?:(?:private|protected|nonrec|noncomputable) ){0,3}(?:theorem|lemma) ")
LABEL = re.compile(r"[^A-Za-z0-9_]")


def label(s: str) -> str:
    """A folder or file name as a category label ([A-Za-z0-9_]{1,64})."""
    return LABEL.sub("_", s)[:64] or "root"


def statements(text: str):
    """Yields each theorem / lemma as one line: its doc comment (if any) and its statement, without the proof."""
    lines = text.split("\n")
    doc, i, n = [], 0, len(lines)
    while i < n:
        s = lines[i].strip()
        if s.startswith("/--"):
            doc = []
            while i < n:
                t = lines[i].strip()
                doc.append(t.removeprefix("/--").removesuffix("-/").strip())
                i += 1
                if t.endswith("-/"):
                    break
            continue
        if DECL.match(s):
            body = []
            for j in range(i, min(n, i + MAX_STATEMENT_LINES)):
                t = lines[j].strip()
                if j > i and (not t or DECL.match(t)):
                    break
                cut = t.find(":=")
                if cut >= 0:
                    body.append(t[:cut])
                    break
                body.append(t.removesuffix(" where"))
                if t.endswith(" where"):
                    break
            out = " ".join(w for w in " ".join(doc + body).split())
            doc = []
            if out:
                yield out[:MAX_STATEMENT]
        elif s and not s.startswith("@["):
            doc = []
        i += 1


def write_jsonl(path: Path, rows) -> str:
    """Writes one JSON object per line to a new file; returns its SHA-256."""
    h = hashlib.sha256()
    with open(path, "xb") as f:
        for r in rows:
            b = (json.dumps(r, ensure_ascii=False) + "\n").encode("utf-8")
            h.update(b)
            f.write(b)
    return h.hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repo", required=True, type=Path, help="Mathlib checkout")
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--shard-docs", type=int, default=200, help="documents per shard (50..5000)")
    ap.add_argument("--known", type=int, default=1000)
    ap.add_argument("--topical", type=int, default=1000)
    ap.add_argument("--seed", type=int, default=21)
    a = ap.parse_args()
    # SECURITY: allow-listed ranges for every number (CWE-20, CWE-400).
    if not (50 <= a.shard_docs <= 5000 and 1 <= a.known <= 100_000 and 1 <= a.topical <= 100_000
            and 0 <= a.seed < 2**32):
        print("--shard-docs 50..5000, --known/--topical 1..100000, --seed 0..2^32-1", file=sys.stderr)
        return 2
    root = a.repo / "Mathlib"
    if not root.is_dir():
        print("--repo has no Mathlib folder", file=sys.stderr)
        return 2
    docs, seen, files = [], set(), 0
    for base, dirs, names in os.walk(root, followlinks=False):
        dirs.sort()
        for name in sorted(names):
            p = Path(base) / name
            if not name.endswith(".lean") or p.is_symlink() or p.stat().st_size > MAX_FILE:
                continue
            files += 1
            parts = p.relative_to(root).with_suffix("").parts
            leaf = ("Mathlib", label(parts[0]), label(parts[1]) if len(parts) > 1 else "root")
            for s in statements(p.read_text(encoding="utf-8", errors="replace")):
                if s not in seen:  # exact duplicates would make a known-item target ambiguous
                    seen.add(s)
                    docs.append((leaf, s))
    rng = random.Random(a.seed)
    order = list(range(len(docs)))
    rng.shuffle(order)
    per_leaf = defaultdict(int)
    for leaf, _ in docs:
        per_leaf[leaf] += 1
    # Topical queries are held out of the store, and only from categories that keep at least 20 documents.
    held = []
    taken = defaultdict(int)
    for i in order:
        if len(held) == a.topical:
            break
        leaf = docs[i][0]
        if per_leaf[leaf] - taken[leaf] > 20:
            taken[leaf] += 1
            held.append(i)
    held_set = set(held)
    by_leaf = defaultdict(list)
    for i in order:
        if i not in held_set:
            by_leaf[docs[i][0]].append(i)
    corpus, shard_of = [], {}
    for leaf in sorted(by_leaf):
        for k, i in enumerate(by_leaf[leaf]):
            shard_of[i] = f"{'/'.join(leaf)}/s{k // a.shard_docs:03d}"
            corpus.append({"id": i, "l1": leaf[0], "l2": leaf[1], "l3": leaf[2], "shard": shard_of[i],
                           "text": docs[i][1]})
    eligible = [i for i in order if i not in held_set and len(docs[i][1].split()) >= 14]
    known = []
    for i in eligible[: a.known]:
        w = docs[i][1].split()
        s = rng.randrange(0, len(w) - 10 + 1)
        known.append({"id": f"k{i}", "query": " ".join(w[s: s + 10]), "target_shard": shard_of[i], "target_doc": i})
    topical = [{"id": f"t{i}", "query": docs[i][1], "target_leaf": "/".join(docs[i][0])} for i in held]
    a.out.mkdir(parents=True, exist_ok=True)
    meta = {
        "seed": a.seed, "shard_docs": a.shard_docs, "files": files, "statements": len(docs),
        "stored": len(corpus), "categories": len(by_leaf), "shards": len(set(shard_of.values())),
        "known": len(known), "topical": len(topical),
        "outputs": {
            "corpus.jsonl": write_jsonl(a.out / "corpus.jsonl", corpus),
            "queries-known.jsonl": write_jsonl(a.out / "queries-known.jsonl", known),
            "queries-topical.jsonl": write_jsonl(a.out / "queries-topical.jsonl", topical),
        },
    }
    with open(a.out / "meta.json", "x", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)
    print(json.dumps(meta, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

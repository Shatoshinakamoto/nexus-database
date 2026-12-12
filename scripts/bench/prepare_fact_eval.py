#!/usr/bin/env python3
# =============================================================================
# File: scripts/bench/prepare_fact_eval.py
# Purpose: Build the NXDB-8 fact-heavy evaluation ("focal small model + composed context vs a larger model") from
#          the DBpedia bench corpus (scripts/bench/prepare_dbpedia.py). Each item names an entity that is stored in
#          the corpus and asks what it is, with four options: its own level-3 type and three other types from the
#          same level-1 branch (for example mountain pass / river / bridge / lake). Two steps:
#            * `prepare`: samples entities and writes the questions for `nxdb compose-batch`, the decision items
#              without context for `nexus-runtime decide --items`, and the gold file;
#            * `attach`: adds each question's composed context (output of `nxdb compose-batch`) to the decision
#              items, giving the "with context" items.
# Inputs:  corpus.jsonl (local file made by this project; still parsed defensively), compose-batch JSONL.
# Outputs: in --out (a NEW folder) or a NEW file: questions.jsonl, items-nocontext.jsonl, gold.jsonl, meta.json;
#          items-context.jsonl. Text is DBpedia/Wikipedia abstracts (CC BY-SA); outputs stay outside the repository
#          except meta.json and scores.
# Security controls: json parsing only (CWE-502); corpus capped at 4 GiB and 1,000,000 lines, compose file at
#          256 MiB, a line at 64 KiB (CWE-400); ids built here (allow-listed, CWE-117); outputs opened with mode "x"
#          and the output folder must not exist (CWE-367); seeded `random` for sampling only (not security).
# Dependencies: Python 3 standard library only.
# Usage: python3 -I scripts/bench/prepare_fact_eval.py prepare --corpus corpus.jsonl --out NEW_DIR [--n 200] [--seed 0]
#        python3 -I scripts/bench/prepare_fact_eval.py attach --items items-nocontext.jsonl \
#            --contexts contexts.jsonl --out NEW_FILE
# =============================================================================
"""Prepare the NXDB-8 focal-vs-larger fact evaluation."""

import argparse
import hashlib
import json
import random
import re
import sys
from collections import defaultdict
from pathlib import Path

MAX_CORPUS = 4 << 30
MAX_LINES = 1_000_000
MAX_LINE = 64 * 1024
MAX_SIDE = 256 << 20
NAME_CUT = re.compile(r" \(| is | was | are | were |, ")
QUESTION = "What is {name}? Choose the best description."


def sha256_file(p: Path) -> str:
    """SHA-256 hex digest of a file (records exactly which input was used)."""
    h = hashlib.sha256()
    with p.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def read_jsonl(p: Path, max_bytes: int, max_lines: int):
    """Yields parsed JSON lines of a capped file; stops with an error on oversized files or lines (CWE-400)."""
    if not p.is_file() or p.stat().st_size > max_bytes:
        sys.exit(f"missing or too large: {p.name}")
    with p.open(encoding="utf-8") as f:
        for n, line in enumerate(f):
            if n >= max_lines:
                sys.exit(f"{p.name}: too many lines")
            if len(line) > MAX_LINE:
                sys.exit(f"{p.name}: line {n + 1} longer than 64 KiB")
            if line.strip():
                yield json.loads(line)


def label(l3: str) -> str:
    """CamelCase type name -> lower-case words ("MountainPass" -> "mountain pass", "NCAATeamSeason" -> "ncaa team
    season")."""
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", " ", l3).lower()


def entity_name(text: str):
    """The entity's name: the first sentence up to " (", " is ", " was ", ", " ...; None when unusable."""
    m = NAME_CUT.search(text[:300])
    if not m:
        return None
    name = text[: m.start()].strip()
    words = name.split()
    if not (1 <= len(words) <= 8 and 2 <= len(name) <= 80) or not (name[0].isupper() or name[0].isdigit()):
        return None
    return name


def prepare(a) -> int:
    docs, leaves_by_l1 = [], defaultdict(set)
    for d in read_jsonl(a.corpus, MAX_CORPUS, MAX_LINES):
        leaves_by_l1[d["l1"]].add(d["l3"])
        docs.append((d.get("id"), d["shard"], d["l1"], d["l3"], d["text"]))
    rng = random.Random(a.seed)
    order = list(range(len(docs)))
    rng.shuffle(order)
    all_leaves = sorted({d[3] for d in docs})
    a.out.mkdir()
    picked, skipped = 0, 0
    with (a.out / "questions.jsonl").open("x", encoding="utf-8") as fq, (a.out / "items-nocontext.jsonl").open(
        "x", encoding="utf-8"
    ) as fi, (a.out / "gold.jsonl").open("x", encoding="utf-8") as fg:
        for i in order:
            if picked >= a.n:
                break
            doc_id, shard, l1, l3, text = docs[i]
            name = entity_name(text)
            if name is None or doc_id is None:
                skipped += 1
                continue
            same = sorted(x for x in leaves_by_l1[l1] if x != l3)
            pool = same if len(same) >= 3 else sorted(x for x in all_leaves if x != l3)
            opts = [l3] + rng.sample(pool, 3)
            labels = [label(x) for x in opts]
            if len(set(labels)) < 4:
                skipped += 1
                continue
            rng.shuffle(opts)
            rid = f"fact-{picked:05d}"
            fq.write(json.dumps({"id": rid, "question": name}, ensure_ascii=False) + "\n")
            fi.write(
                json.dumps(
                    {
                        "id": rid,
                        "kind": "choice",
                        "question": QUESTION.format(name=name),
                        "options": [label(x) for x in opts],
                        "answer": opts.index(l3),
                    },
                    ensure_ascii=False,
                )
                + "\n"
            )
            fg.write(json.dumps({"id": rid, "doc": doc_id, "shard": shard, "leaf": l3}) + "\n")
            picked += 1
    meta = {
        "corpus_sha256": sha256_file(a.corpus),
        "seed": a.seed,
        "items": picked,
        "skipped": skipped,
        "outputs": {p: sha256_file(a.out / p) for p in ("questions.jsonl", "items-nocontext.jsonl", "gold.jsonl")},
    }
    with (a.out / "meta.json").open("x", encoding="utf-8") as f:
        json.dump(meta, f, indent=1)
    print(json.dumps(meta, indent=1))
    return 0


def attach(a) -> int:
    ctx = {}
    for d in read_jsonl(a.contexts, MAX_SIDE, MAX_LINES):
        if "render" in d:
            ctx[d["id"]] = d["render"]
    n, missing = 0, 0
    with a.out.open("x", encoding="utf-8") as f:
        for d in read_jsonl(a.items, MAX_SIDE, MAX_LINES):
            c = ctx.get(d["id"])
            if c is None:
                missing += 1
                continue
            d["question"] = f"{c}\nUse the retrieved context if it helps.\n{d['question']}"
            f.write(json.dumps(d, ensure_ascii=False) + "\n")
            n += 1
    print(json.dumps({"items": n, "missing_context": missing, "sha256": sha256_file(a.out)}))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("prepare")
    p.add_argument("--corpus", required=True, type=Path)
    p.add_argument("--out", required=True, type=Path)
    p.add_argument("--n", type=int, default=200)
    p.add_argument("--seed", type=int, default=0)
    t = sub.add_parser("attach")
    t.add_argument("--items", required=True, type=Path)
    t.add_argument("--contexts", required=True, type=Path)
    t.add_argument("--out", required=True, type=Path)
    a = ap.parse_args()
    if a.cmd == "prepare":
        if not 1 <= a.n <= 100_000:
            sys.exit("--n must be 1..100000")
        return prepare(a)
    return attach(a)


if __name__ == "__main__":
    sys.exit(main())

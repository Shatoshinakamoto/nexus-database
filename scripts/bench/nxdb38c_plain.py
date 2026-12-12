#!/usr/bin/env python3
# =============================================================================
# File: scripts/bench/nxdb38c_plain.py
# Purpose: NXDB-38c question set: plain questions about stored entities ("Who is Edwin Towler?", "Tell me about
#          Spring Creek.") from the DBpedia bench corpus (scripts/bench/prepare_dbpedia.py), with the bare name as the
#          control form. NXDB-38 showed that a question which is not a phrase of the stored text missed (the sketch
#          path needs every word pair; the topic path is outvoted by big topics), while catdb's full-text search
#          finds it. Each item's target is the document that names the entity, so the files can be scored with
#          scripts/bench/nxdb34_score.py as "known" sets (hit = the target document is in the context) for both
#          `nxdb compose-batch` and nexus-engine's `nxdb34_catdb query`.
# Inputs:  corpus.jsonl (local file made by this project; still parsed defensively).
# Outputs: in --out (a NEW folder): queries-plain.jsonl, queries-name.jsonl ({id, query, target_shard, target_doc},
#          the catdb / scorer format), q-plain.jsonl, q-name.jsonl ({id, question}, the compose-batch format) and
#          meta.json (input and output SHA-256). The questions quote DBpedia/Wikipedia names (CC BY-SA); outputs stay
#          outside the repository except meta.json and the scores.
# Security controls: json parsing only (CWE-502); corpus capped at 4 GiB and 1,000,000 lines, a line at 64 KiB
#          (CWE-400); ids built here (allow-listed, CWE-117); outputs opened with mode "x" and the output folder must
#          not exist (CWE-367); seeded `random` for sampling only (not security).
# Dependencies: Python 3 standard library only.
# Usage: python3 -I scripts/bench/nxdb38c_plain.py --corpus corpus.jsonl --out NEW_DIR [--n 1000] [--seed 38]
# =============================================================================
"""Prepare the NXDB-38c plain-question set (plain question + bare-name control, same targets)."""

import argparse
import hashlib
import json
import random
import re
import sys
from pathlib import Path

MAX_CORPUS = 4 << 30
MAX_LINES = 1_000_000
MAX_LINE = 64 * 1024
# Cut the entity's name off its abstract: the same rule as scripts/bench/prepare_fact_eval.py.
NAME_CUT = re.compile(r" \(| is | was | are | were |, ")
# Plain wordings people type; none of them is a phrase of an abstract, so the exact-phrase path cannot answer them.
TEMPLATES = (
    "What is {name}?",
    "Who is {name}?",
    "Tell me about {name}.",
    "What do you know about {name}?",
    "Give me a short summary of {name}.",
    "Can you describe {name} for me?",
)


def sha256_file(p: Path) -> str:
    """SHA-256 hex digest of a file (records exactly which input was used)."""
    h = hashlib.sha256()
    with p.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def read_jsonl(p: Path, max_bytes: int, max_lines: int):
    """Yields parsed JSON lines of a capped file; exits on oversized files or lines (fail closed, CWE-400)."""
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


def entity_name(text: str):
    """The entity's name: the abstract up to " (", " is ", " was ", ", " ...; None when unusable."""
    m = NAME_CUT.search(text[:300])
    if not m:
        return None
    name = text[: m.start()].strip()
    words = name.split()
    if not (1 <= len(words) <= 8 and 2 <= len(name) <= 80) or not (name[0].isupper() or name[0].isdigit()):
        return None
    return name


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--corpus", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path, help="a NEW folder")
    ap.add_argument("--n", type=int, default=1000)
    ap.add_argument("--seed", type=int, default=38)
    a = ap.parse_args()
    if not 1 <= a.n <= 100_000:
        sys.exit("--n must be 1..100000")
    docs = []
    for d in read_jsonl(a.corpus, MAX_CORPUS, MAX_LINES):
        if isinstance(d.get("id"), int) and isinstance(d.get("shard"), str) and isinstance(d.get("text"), str):
            docs.append((d["id"], d["shard"], d["text"]))
    rng = random.Random(a.seed)
    order = list(range(len(docs)))
    rng.shuffle(order)
    # Names shared by several documents ("Spring Creek") have no single target: count them and skip them.
    names = {}
    for _, _, text in docs:
        n = entity_name(text)
        if n:
            names[n] = names.get(n, 0) + 1
    a.out.mkdir()
    picked = skipped = 0
    files = ("queries-plain.jsonl", "queries-name.jsonl", "q-plain.jsonl", "q-name.jsonl")
    fh = {f: (a.out / f).open("x", encoding="utf-8") for f in files}
    try:
        for i in order:
            if picked >= a.n:
                break
            doc_id, shard, text = docs[i]
            name = entity_name(text)
            if name is None or names.get(name, 0) != 1:
                skipped += 1
                continue
            rid = f"plain-{picked:05d}"
            plain = rng.choice(TEMPLATES).format(name=name)
            for form, q in (("plain", plain), ("name", name)):
                fh[f"queries-{form}.jsonl"].write(
                    json.dumps({"id": rid, "query": q, "target_shard": shard, "target_doc": doc_id},
                               ensure_ascii=False) + "\n")
                fh[f"q-{form}.jsonl"].write(json.dumps({"id": rid, "question": q}, ensure_ascii=False) + "\n")
            picked += 1
    finally:
        for f in fh.values():
            f.close()
    meta = {
        "corpus_sha256": sha256_file(a.corpus),
        "seed": a.seed,
        "items": picked,
        "skipped": skipped,
        "templates": list(TEMPLATES),
        "outputs": {f: sha256_file(a.out / f) for f in files},
    }
    with (a.out / "meta.json").open("x", encoding="utf-8") as f:
        json.dump(meta, f, indent=1)
    print(json.dumps(meta, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())

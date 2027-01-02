#!/usr/bin/env python3
# =============================================================================
# File: scripts/bench/nxdb21_score.py
# Purpose: Runs the NXDB-21 queries (scripts/bench/nxdb21_prepare_mathlib.py) and prints one JSON report:
#            * nxdb_query: one `nxdb store query` process per question (the exact search a tool call runs);
#            * nxdb_compose: `nxdb compose-batch`, the ranked context a chat is given (times are the program's own
#              `compose_ms`, on an open store);
#            * fts5: the same documents and questions in an SQLite FTS5 index (Python standard library), as a
#              reference point. Its time is one in-process query on an open database, so it does not include a
#              program start; the latency columns are not the same kind of time.
#          Known-item: is the stored document first / in the first 10? Topical (the question is a statement that is
#          not stored): is the first answer, or any of the first 10, from the question's category?
# Inputs:  --data: the prepare script's folder; --store: the built store; --nxdb: the binary. The text is from a
#          downloaded repository (UNTRUSTED).
# Outputs: JSON on stdout (no document text); --fts FILE is created new.
# Security: argument vectors only, never a shell (CWE-78); the query follows the store path as one argument; SQL is
#          parameterized and FTS5 terms are letters and digits only, each quoted (CWE-89).
# Dependencies: Python 3 standard library only.
# Usage: python3 -I scripts/bench/nxdb21_score.py --data DIR --store DIR --nxdb BIN --fts NEW_FILE [--limit 10] [--budget 1024]
# =============================================================================
"""Score NXDB-21: known-item and topical retrieval over the Mathlib store."""

import argparse
import json
import math
import re
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

WORD = re.compile(r"[^\W_]+")


def rows(path: Path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f]


def wilson(hits: int, n: int):
    """95 % Wilson interval of a share."""
    if n == 0:
        return [0.0, 0.0]
    z, p = 1.96, hits / n
    d = 1 + z * z / n
    mid = (p + z * z / (2 * n)) / d
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(mid - half, 4), round(mid + half, 4)]


def share(hits: int, n: int):
    return {"hits": hits, "of": n, "share": round(hits / n, 4), "ci95": wilson(hits, n)}


def pct(ms, q):
    return round(sorted(ms)[min(len(ms) - 1, int(q * len(ms)))], 2)


def compose_batch(nxdb: Path, store: Path, questions, budget: int, limit: int):
    """Runs `nxdb compose-batch`; returns {question text: (document ids best first, compose milliseconds)}."""
    with tempfile.TemporaryDirectory() as tmp:
        qf = Path(tmp) / "questions.jsonl"
        qf.write_text("".join(json.dumps({"id": f"q{i}", "question": q}) + "\n" for i, q in enumerate(questions)),
                      encoding="utf-8")
        p = subprocess.run([str(nxdb), "compose-batch", str(store), str(qf), "--budget", str(budget)],
                           capture_output=True, timeout=1800, check=True)
    out = {}
    for line in p.stdout.decode("utf-8").splitlines():
        r = json.loads(line)
        ids = [int(s.rsplit("#", 1)[1]) for s in r.get("sources", [])]
        out[questions[int(r["id"][1:])]] = (ids[:limit], r.get("compose_ms", 0.0))
    return out


def score(ask, known, topical, leaf_of):
    """`ask(text)` returns document ids (best first), or (ids, milliseconds) when the program times itself."""
    ms, top1, top10, cat1, cat10 = [], 0, 0, 0, 0
    for q in known:
        t = time.perf_counter()
        ids, own = timed(ask(q["query"]))
        ms.append(own if own is not None else (time.perf_counter() - t) * 1000)
        top1 += ids[:1] == [q["target_doc"]]
        top10 += q["target_doc"] in ids
    for q in topical:
        t = time.perf_counter()
        ids, own = timed(ask(q["query"]))
        ms.append(own if own is not None else (time.perf_counter() - t) * 1000)
        leaves = [leaf_of[i] for i in ids]
        cat1 += leaves[:1] == [q["target_leaf"]]
        cat10 += q["target_leaf"] in leaves
    return {
        "known_doc_first": share(top1, len(known)),
        "known_doc_in_10": share(top10, len(known)),
        "topical_category_first": share(cat1, len(topical)),
        "topical_category_in_10": share(cat10, len(topical)),
        "p50_ms": pct(ms, 0.50),
        "p95_ms": pct(ms, 0.95),
    }


def timed(answer):
    return answer if isinstance(answer, tuple) else (answer, None)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--data", required=True, type=Path)
    ap.add_argument("--store", required=True, type=Path)
    ap.add_argument("--nxdb", required=True, type=Path)
    ap.add_argument("--fts", required=True, type=Path)
    ap.add_argument("--limit", type=int, default=10)
    ap.add_argument("--budget", type=int, default=1024, help="compose context budget, estimated tokens")
    a = ap.parse_args()
    if not (1 <= a.limit <= 100 and 64 <= a.budget <= 32768):
        print("--limit 1..100, --budget 64..32768", file=sys.stderr)
        return 2
    if a.fts.exists():
        print("--fts must be a new file", file=sys.stderr)
        return 2
    corpus = rows(a.data / "corpus.jsonl")
    known, topical = rows(a.data / "queries-known.jsonl"), rows(a.data / "queries-topical.jsonl")
    leaf_of = {d["id"]: f'{d["l1"]}/{d["l2"]}/{d["l3"]}' for d in corpus}

    t = time.perf_counter()
    db = sqlite3.connect(a.fts)
    db.execute("CREATE VIRTUAL TABLE d USING fts5(text)")
    db.executemany("INSERT INTO d(rowid, text) VALUES (?, ?)", ((d["id"], d["text"]) for d in corpus))
    db.commit()
    fts_build = time.perf_counter() - t

    def ask_nxdb(text):
        p = subprocess.run(
            [str(a.nxdb), "store", "query", str(a.store), text, "--limit", str(a.limit)],
            capture_output=True, timeout=60, check=True,
        )
        return [m["id"] for m in json.loads(p.stdout)["matches"]]

    def ask_fts(text):
        words = list(dict.fromkeys(w.lower() for w in WORD.findall(text)))[:64]
        if not words:
            return []
        expr = " OR ".join(f'"{w}"' for w in words)
        return [r[0] for r in db.execute("SELECT rowid FROM d WHERE d MATCH ? ORDER BY rank LIMIT ?", (expr, a.limit))]

    composed = compose_batch(a.nxdb, a.store, [q["query"] for q in known + topical], a.budget, a.limit)
    report = {"documents": len(corpus), "limit": a.limit, "budget_tokens": a.budget,
              "nxdb_query": score(ask_nxdb, known, topical, leaf_of),
              "nxdb_compose": score(composed.__getitem__, known, topical, leaf_of),
              "fts5": score(ask_fts, known, topical, leaf_of)}
    report["fts5"]["build_s"] = round(fts_build, 2)
    report["fts5"]["bytes"] = a.fts.stat().st_size
    report["nxdb_query"]["bytes"] = sum(p.stat().st_size for p in a.store.rglob("*") if p.is_file())
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

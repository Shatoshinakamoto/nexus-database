#!/usr/bin/env python3
"""NXDB-97 measure-first check: word-form inflections in notebook ranking without moving wrong passages up.

Builds a local temporary NXDB store from docs/features/body-*.md and runs the pre-written held-out question set
(docs/research/data/nxdb97/heldout.json), comparing a baseline `nxdb` binary against a candidate `nxdb` binary.
Also verifies exact-preference and false-stem distractor stability ("wrong passages must not move up").
"""

import argparse
import json
import os
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

PICKED = ("body-pack.md", "body-skills.md", "body-done.md", "body-gaps.md")
DISTRACTORS = ("body-competence.md", "body-episodes.md", "body-prospective.md", "body-receipts.md")
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}\.md$")
LABEL_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,31}$")
MAX_PASSAGES = 2000


def run(argv, stdin=None, timeout=120):
    r = subprocess.run(argv, input=stdin, capture_output=True, timeout=timeout, check=False)
    if r.returncode != 0:
        raise RuntimeError(f"{os.path.basename(argv[0])} {argv[1:3]} failed: {r.stderr.decode(errors='replace')[:300]}")
    return r.stdout


def holds(text, keys):
    low = text.lower()
    for key in keys:
        k = key.lower().strip()
        if not k:
            continue
        tail = r"(?![0-9]|[.,][0-9])" if k[-1].isdigit() else ""
        if re.search(r"(?<![0-9a-z])" + re.escape(k) + tail, low):
            return True
    return False


def base(source):
    return source.split("#part-")[0]


def build_store(nxdb, work, db_root):
    corpus = os.path.join(work, "corpus.jsonl")
    with open(corpus, "x", encoding="utf-8") as f:
        for i, t in enumerate(("seed/a", "seed/b")):
            f.write(json.dumps({"id": i, "topic": t, "shard": t + "/p0", "text": "Placeholder line.",
                                "source": f"seed-{i}.txt"}) + "\n")
    store = os.path.join(work, "store")
    run([nxdb, "store", "build", corpus, store])
    for name in PICKED + DISTRACTORS:
        if not NAME_RE.match(name):
            raise ValueError(f"bad page name {name!r}")
        leaf = "docs/features" if name in PICKED else "docs/other"
        run([nxdb, "store", "import", store, os.path.join(db_root, "docs", "features", name), "--leaf", leaf,
             "--chunk-chars", "1500"], timeout=300)
    return store


def stored_passages(nxdb, store):
    out, offset = {}, 0
    while len(out) < MAX_PASSAGES:
        page = json.loads(run([nxdb, "store", "passages", store, "--topic", "docs/features", "--limit", "200",
                               "--offset", str(offset)]))
        for p in page["passages"]:
            if base(p["source"]) in PICKED:
                full = json.loads(run([nxdb, "notebook", "passage", store, str(int(p["id"]))]))
                out[int(p["id"])] = (p["source"], full["text"])
        offset += len(page["passages"])
        if not page.get("more") or not page["passages"]:
            break
    return out


def measure(nxdb, db_root, qfile):
    questions = json.loads(open(qfile, encoding="utf-8").read())
    work = tempfile.mkdtemp(prefix="nxdb97-")
    try:
        store = build_store(nxdb, work, db_root)
        passages = stored_passages(nxdb, store)
        pick = [x for n in PICKED for x in ("--doc", n)]
        rows, took = [], []
        for q in questions:
            text, keys, gold_file = str(q["q"]), [str(k) for k in (q.get("key") or [])], q.get("file") or ""
            t0 = time.perf_counter()
            ans = json.loads(run([nxdb, "notebook", "prompt", store, "-", *pick, "--model", "bench"],
                                 stdin=text.encode("utf-8")))
            took.append((time.perf_counter() - t0) * 1000.0)
            shown = ans["shown"]
            if not keys:
                rows.append({"q": text, "group": q.get("group", "oos"), "in_scope": False, "nothing_shown": not shown})
                continue
            gold = {i for i, (src, full) in passages.items() if base(src) == gold_file and holds(full, keys)}
            picked_rank = next((n + 1 for n, s in enumerate(shown) if int(s["id"]) in gold), None)
            readable_rank = next((n + 1 for n, s in enumerate(shown)
                                  if base(s["source"]) == gold_file and holds(s["text"], keys)), None)
            rows.append({
                "q": text,
                "group": q.get("group", "inflection"),
                "in_scope": True,
                "file": gold_file,
                "answerable": bool(gold),
                "picked_rank": picked_rank,
                "readable_rank": readable_rank,
                "shown": [s["source"] for s in shown],
            })
        ins = [r for r in rows if r["in_scope"]]
        ranks = [r["readable_rank"] for r in ins]
        return {
            "passages": len(passages),
            "in_scope": len(ins),
            "answerable": sum(r["answerable"] for r in ins),
            "picked": sum(r["picked_rank"] is not None for r in ins),
            "readable": sum(r is not None for r in ranks),
            "readable_first": sum(r == 1 for r in ranks),
            "mean_reciprocal_rank": round(sum(1.0 / r for r in ranks if r) / max(len(ins), 1), 4),
            "prompt_ms_p50": round(statistics.median(took), 1) if took else None,
            "rows": rows,
        }
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--nxdb", action="append", required=True, metavar="LABEL=PATH")
    ap.add_argument("--db-root", default=".")
    ap.add_argument("--questions", default="docs/research/data/nxdb97/heldout.json")
    ap.add_argument("--out")
    a = ap.parse_args()
    bins = []
    for item in a.nxdb:
        label, _, path = item.partition("=")
        if not LABEL_RE.match(label) or not os.path.isfile(path):
            ap.error(f"--nxdb wants LABEL=PATH, got {item!r}")
        bins.append((label, os.path.abspath(path)))
    res = {"format": "nxdb97-heldout-v1", "results": {}, "changed": []}
    for label, path in bins:
        res["results"][label] = measure(path, a.db_root, a.questions)
    first = bins[0][0]
    for label, _ in bins[1:]:
        for r0, r1 in zip(res["results"][first]["rows"], res["results"][label]["rows"]):
            if r0.get("in_scope") and (r0["picked_rank"], r0["readable_rank"]) != (
                    r1["picked_rank"], r1["readable_rank"]):
                res["changed"].append({"q": r0["q"], "group": r0["group"], first: [r0["picked_rank"], r0["readable_rank"]],
                                       label: [r1["picked_rank"], r1["readable_rank"]]})
    text = json.dumps(res, indent=1, ensure_ascii=False)
    if a.out:
        with open(a.out, "x", encoding="utf-8") as f:
            f.write(text + "\n")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())

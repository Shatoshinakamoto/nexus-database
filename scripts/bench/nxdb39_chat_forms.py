#!/usr/bin/env python3
# =============================================================================
# File: scripts/bench/nxdb39_chat_forms.py
# Purpose: NXDB-39 question sets in the shape of real chat messages. The NXDB-38c plain questions ("Who is Edwin
#          Towler?") are wrapped two ways, keeping each item's target document:
#            * options: the question, four lettered options (the target's topic name and three other topic names,
#              as in scripts/bench/prepare_fact_eval.py) and "Answer with the letter of the best option first.";
#            * verbose: the question inside chat small talk ("Hi! ... I'm writing a short report ...").
#          The NXDB-39 chat eval showed that NXDB found the asked-about document for 158 of 200 bare questions but
#          for only 15 of 200 when the options came with it (catdb: 43 and 50); these sets measure that at 1,000
#          questions per form, scored with scripts/bench/nxdb34_score.py as "known" sets for both `nxdb
#          compose-batch` and nexus-engine's `nxdb34_catdb query`.
# Inputs:  queries-plain.jsonl from scripts/bench/nxdb38c_plain.py ({id, query, target_shard, target_doc}; a local
#          file made by this project, still parsed defensively).
# Outputs: in --out (a NEW folder): queries-options.jsonl, queries-verbose.jsonl (scorer / catdb format),
#          q-options.jsonl, q-verbose.jsonl ({id, question}, the compose-batch format) and meta.json (input and output
#          SHA-256). The questions quote DBpedia/Wikipedia names (CC BY-SA); outputs stay outside the repository
#          except meta.json and the scores.
# Security controls: json parsing only (CWE-502); input capped at 64 MiB and 100,000 lines, a line at 64 KiB
#          (CWE-400); ids and shards allow-listed (CWE-20, CWE-117); outputs opened with mode "x" and the output folder
#          must not exist (CWE-367); seeded `random` for sampling only (not security).
# Dependencies: Python 3 standard library only.
# Usage: python3 -I scripts/bench/nxdb39_chat_forms.py --plain queries-plain.jsonl --out NEW_DIR [--seed 39]
# =============================================================================
"""Prepare the NXDB-39 chat-form question sets (options and verbose wrappers of the NXDB-38c plain questions)."""

import argparse
import hashlib
import json
import random
import re
import sys
from pathlib import Path

MAX_INPUT = 64 << 20
MAX_LINES = 100_000
MAX_LINE = 64 * 1024
ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
SHARD_RE = re.compile(r"^[A-Za-z0-9_]+(/[A-Za-z0-9_]+){2}/s[0-9]{3}$")
LETTERS = "ABCD"
# Chat small talk around the question: what people add when they type into a chat box.
VERBOSE = (
    "Hi! {q} I'm writing a short report and need two or three facts, nothing too long. Thanks!",
    "Quick question for my notes: {q} Please keep the answer brief and say where it comes from.",
    "{q} My friend and I were arguing about this yesterday, so a clear answer would really help.",
    "Hello, I hope you're doing well. {q} Explain it simply, like you would to a student.",
)


def topic_words(shard: str) -> str:
    """The shard's leaf topic as words: "Agent/Athlete/SoccerPlayer/s008" -> "soccer player"."""
    leaf = shard.split("/")[2]
    return re.sub(r"(?<=[a-z])(?=[A-Z])", " ", leaf).lower()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--plain", required=True, help="queries-plain.jsonl from nxdb38c_plain.py")
    ap.add_argument("--out", required=True, help="new folder for the outputs")
    ap.add_argument("--seed", type=int, default=39)
    a = ap.parse_args()
    src = Path(a.plain)
    if src.stat().st_size > MAX_INPUT:
        sys.exit("input over 64 MiB")
    rows = []
    with src.open("rb") as f:
        for i, raw in enumerate(f):
            if i >= MAX_LINES or len(raw) > MAX_LINE:
                sys.exit("input over 100,000 lines or a line over 64 KiB")
            r = json.loads(raw)
            # SECURITY: allow-list every field that is written back out (CWE-20, CWE-117).
            if not (isinstance(r.get("id"), str) and ID_RE.match(r["id"]) and isinstance(r.get("query"), str)
                    and isinstance(r.get("target_shard"), str) and SHARD_RE.match(r["target_shard"])
                    and isinstance(r.get("target_doc"), int) and len(r["query"]) <= 4096):
                sys.exit(f"line {i + 1}: unexpected shape")
            rows.append(r)
    topics = sorted({topic_words(r["target_shard"]) for r in rows})
    if len(topics) < 4:
        sys.exit("need at least four topics for the options")
    rng = random.Random(a.seed)
    out = Path(a.out)
    out.mkdir(mode=0o700)
    files = {}
    for form in ("options", "verbose"):
        files[f"queries-{form}.jsonl"] = (out / f"queries-{form}.jsonl").open("x", encoding="utf-8")
        files[f"q-{form}.jsonl"] = (out / f"q-{form}.jsonl").open("x", encoding="utf-8")
    for r in rows:
        right = topic_words(r["target_shard"])
        opts = [right] + rng.sample([t for t in topics if t != right], 3)
        rng.shuffle(opts)
        options = r["query"] + "\n" + "\n".join(f"{LETTERS[i]}) {o}" for i, o in enumerate(opts)) + \
            "\nAnswer with the letter of the best option first."
        verbose = rng.choice(VERBOSE).format(q=r["query"])
        for form, q in (("options", options), ("verbose", verbose)):
            fid = f"{form}-{r['id']}"
            files[f"queries-{form}.jsonl"].write(json.dumps(
                {"id": fid, "query": q, "target_shard": r["target_shard"], "target_doc": r["target_doc"]}) + "\n")
            files[f"q-{form}.jsonl"].write(json.dumps({"id": fid, "question": q}) + "\n")
    for f in files.values():
        f.close()
    meta = {"generator": "nxdb39_chat_forms.py", "seed": a.seed, "items": len(rows),
            "input_sha256": hashlib.sha256(src.read_bytes()).hexdigest(),
            "outputs": {n: hashlib.sha256((out / n).read_bytes()).hexdigest() for n in sorted(files)}}
    with (out / "meta.json").open("x", encoding="utf-8") as f:
        json.dump(meta, f, indent=1)
    print(json.dumps({"items": len(rows), "out": str(out)}))
    return 0


if __name__ == "__main__":
    sys.exit(main())

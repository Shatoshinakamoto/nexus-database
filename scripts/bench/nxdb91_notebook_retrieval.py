#!/usr/bin/env python3
"""NXDB-91 check: does the notebook put the passage that holds the answer in front of the model? (no model needed)

Purpose: plan row NXDB-91 says "check first, fix only if it misses". catdb changed its notebook twice after NXDB
ported it (NTI-146: show the part of a long passage that holds the asked fact; NTI-148: a question word also
matches the parts of hyphen and underscore words). This script measures, for one or more `nxdb` binaries, how often
the passages `nxdb notebook prompt` shows hold the gold fact of a question. It uses the engine's own notebook gate
sets: the same feature pages, the same 1,500-character parts and the same picked/distractor split as the engine's
`scripts/research/nti107_notebook_gate.py`. It is a retrieval measure only: no model answers anything, so a hit
here says "the model could read the fact", not "the model answered right".

Per in-scope question it records:
  answerable  a stored passage of the gold page holds one of the gold facts (what any ranking could reach),
  picked      one of the shown passages is such a passage (the ranking found it),
  readable    the text put in the prompt for a gold-page passage holds the fact (the model can read it).
For out-of-scope questions it records whether nothing was shown (the notebook then refuses without a model).
It also times each `notebook prompt` call (whole process, p50 per set), to compare two builds of the same profile.

Inputs: `--nxdb LABEL=PATH` (one or more binaries), `--engine-root DIR` (a nexus-engine checkout: reads
`docs/features/<page>` and `tests/fixtures/nti<set>/questions.json`), `--sets` (default: all four).
Output: one JSON summary on stdout or in `--out FILE` (created new, never overwritten). Work happens in a fresh
`mkdtemp` folder that is removed at the end.

Security: subprocess calls use argument lists and never a shell (CWE-78); a question reaches `nxdb` on stdin, so
its text can never be read as a flag (CWE-88); page names come from the fixed table below and are checked against
a plain-name pattern before a path is built (CWE-22); inputs are read with size caps (CWE-400); the output file is
opened with "x" (no overwrite, CWE-73). Only the standard library is used (no dependency to audit).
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

# The engine gate's sets: (picked pages, distractor pages). Mirrors `nti107_notebook_gate.py` (sets 65, 114, 146, 148).
OTHER = ("site-learning.md", "browser-agent.md", "agent-memory.md", "nexus-pack.md")
SETS = {
    "65": (("agent-memory.md", "agent-transcripts.md", "document-conversion.md", "nexus-pack.md"),
           ("site-learning.md", "agent-roster.md", "held-tool-calls.md", "browser-agent.md")),
    "114": (("agent-roster.md", "held-tool-calls.md", "develop-converge.md", "hybrid-signatures.md"), OTHER),
    "146": (("lan-tofu-pinning.md", "evidence-gate.md", "guard-override-ttl.md", "mdns-dns-sd.md"), OTHER),
    "148": (("iq-quant-dequant.md", "quantization-drift-bounds.md", "mesh-egress.md", "swarm-grants.md"), OTHER),
}
# SECURITY: a page name must be a plain lower-case file name before it is joined to a folder (CWE-22).
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}\.md$")
LABEL_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,31}$")
MAX_FILE = 1 << 20  # largest page or question file read (bytes)
MAX_QUESTIONS = 200  # most questions taken from one set
MAX_PASSAGES = 2000  # most stored passages read back from one store
CHUNK_CHARS = "1500"  # the engine gate's part size


def run(argv, stdin=None, timeout=120):
    """Runs one command (argument list, no shell) and returns its stdout bytes; raises on a non-zero exit.

    Security: `argv` is a list, so no value is ever parsed by a shell (CWE-78); the run time is bounded.
    """
    r = subprocess.run(argv, input=stdin, capture_output=True, timeout=timeout, check=False)
    if r.returncode != 0:
        raise RuntimeError(f"{os.path.basename(argv[0])} {argv[1:3]} failed: {r.stderr.decode(errors='replace')[:300]}")
    return r.stdout


def read_capped(path):
    """Reads a UTF-8 text file of at most MAX_FILE bytes (CWE-400: a huge or endless file is refused)."""
    with open(path, "rb") as f:
        data = f.read(MAX_FILE + 1)
    if len(data) > MAX_FILE:
        raise ValueError(f"{path}: larger than {MAX_FILE} bytes")
    return data.decode("utf-8")


def holds(text, keys):
    """True when `text` holds one of the gold facts as its own token (case ignored).

    The engine gate matches a key anywhere in the model's short answer. A stored passage is much longer, so a bare
    substring would let the key "50" match "1500". The rule here: no letter or digit right before the key, and for a
    key that ends in a digit, no digit (also not after a "," or ".") right after it. A key that ends in a letter may
    be a word start ("refuse" matches "refused"), as the fixtures intend.
    """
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
    """The document name of a passage source (`name.md#part-3` -> `name.md`)."""
    return source.split("#part-")[0]


def build_store(nxdb, work, engine_root, picked, distractors):
    """Builds one store from the set's pages the way a person would (`store import`); returns its folder.

    A store needs two topics to exist, so two neutral seed lines come first; they are never picked, so they are
    never candidates.
    """
    corpus = os.path.join(work, "corpus.jsonl")
    with open(corpus, "x", encoding="utf-8") as f:
        for i, t in enumerate(("seed/a", "seed/b")):
            f.write(json.dumps({"id": i, "topic": t, "shard": t + "/p0", "text": "Placeholder line.",
                                "source": f"seed-{i}.txt"}) + "\n")
    store = os.path.join(work, "store")
    run([nxdb, "store", "build", corpus, store])
    for name in tuple(picked) + tuple(distractors):
        if not NAME_RE.match(name):
            raise ValueError(f"bad page name {name!r}")
        leaf = "docs/features" if name in picked else "docs/other"
        run([nxdb, "store", "import", store, os.path.join(engine_root, "docs", "features", name), "--leaf", leaf,
             "--chunk-chars", CHUNK_CHARS], timeout=300)
    return store


def stored_passages(nxdb, store, picked):
    """All stored passages of the picked pages: `{id: (source, full text)}` (read back through the CLI)."""
    out, offset = {}, 0
    while len(out) < MAX_PASSAGES:
        page = json.loads(run([nxdb, "store", "passages", store, "--topic", "docs/features", "--limit", "200",
                               "--offset", str(offset)]))
        for p in page["passages"]:
            if base(p["source"]) in picked:
                full = json.loads(run([nxdb, "notebook", "passage", store, str(int(p["id"]))]))
                out[int(p["id"])] = (p["source"], full["text"])
        offset += len(page["passages"])
        if not page.get("more") or not page["passages"]:
            break
    return out


def measure(nxdb, engine_root, set_name):
    """Runs one set against one binary; returns the per-question rows and the counts."""
    picked, distractors = SETS[set_name]
    qfile = os.path.join(engine_root, "tests", "fixtures", f"nti{set_name}", "questions.json")
    questions = json.loads(read_capped(qfile))[:MAX_QUESTIONS]
    work = tempfile.mkdtemp(prefix="nxdb91-")
    try:
        store = build_store(nxdb, work, engine_root, picked, distractors)
        passages = stored_passages(nxdb, store, picked)
        pick = [x for n in picked for x in ("--doc", n)]
        rows, took = [], []
        for q in questions:
            text, keys, gold_file = str(q["q"]), [str(k) for k in (q.get("key") or [])], q.get("file") or ""
            # SECURITY: the question goes in on stdin ("-"), never as an argument (CWE-88).
            t0 = time.perf_counter()
            ans = json.loads(run([nxdb, "notebook", "prompt", store, "-", *pick, "--model", "bench"],
                                 stdin=text.encode("utf-8")))
            took.append((time.perf_counter() - t0) * 1000.0)  # one whole CLI call: open, rank, window, print
            shown = ans["shown"]
            if not keys:
                rows.append({"q": text, "in_scope": False, "nothing_shown": not shown})
                continue
            gold = {i for i, (src, full) in passages.items() if base(src) == gold_file and holds(full, keys)}
            picked_rank = next((n + 1 for n, s in enumerate(shown) if int(s["id"]) in gold), None)
            readable_rank = next((n + 1 for n, s in enumerate(shown)
                                  if base(s["source"]) == gold_file and holds(s["text"], keys)), None)
            rows.append({"q": text, "in_scope": True, "file": gold_file, "answerable": bool(gold),
                         "picked_rank": picked_rank, "readable_rank": readable_rank,
                         "shown": [s["source"] for s in shown]})
        ins = [r for r in rows if r["in_scope"]]
        oos = [r for r in rows if not r["in_scope"]]
        ranks = [r["readable_rank"] for r in ins]
        return {
            "set": set_name, "passages": len(passages), "in_scope": len(ins),
            "answerable": sum(r["answerable"] for r in ins),
            "picked": sum(r["picked_rank"] is not None for r in ins),
            "readable": sum(r is not None for r in ranks),
            "readable_first": sum(r == 1 for r in ranks),
            "mean_reciprocal_rank": round(sum(1.0 / r for r in ranks if r) / max(len(ins), 1), 4),
            "out_of_scope": len(oos), "out_of_scope_nothing_shown": sum(r["nothing_shown"] for r in oos),
            "prompt_ms_p50": round(statistics.median(took), 1) if took else None,
            "rows": rows,
        }
    finally:
        # The scratch store is regenerable; remove it so repeated runs do not fill the disk.
        shutil.rmtree(work, ignore_errors=True)


def main():
    """Parses the arguments, measures every (binary, set) pair and prints the JSON summary."""
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--nxdb", action="append", required=True, metavar="LABEL=PATH",
                    help="an nxdb binary to measure; repeat to compare builds (the first is the baseline)")
    ap.add_argument("--engine-root", required=True, help="a nexus-engine checkout (pages and question sets)")
    ap.add_argument("--sets", nargs="+", choices=sorted(SETS), default=sorted(SETS, key=int))
    ap.add_argument("--out", help="write the JSON here (new file) instead of stdout")
    a = ap.parse_args()
    bins = []
    for item in a.nxdb:
        label, _, path = item.partition("=")
        if not LABEL_RE.match(label) or not os.path.isfile(path):
            ap.error(f"--nxdb wants LABEL=PATH with an existing file, got {item!r}")
        bins.append((label, os.path.abspath(path)))
    res = {"format": "nxdb91-notebook-retrieval-v1", "sets": {}, "totals": {}, "changed": []}
    for label, path in bins:
        tot = {"in_scope": 0, "answerable": 0, "picked": 0, "readable": 0, "readable_first": 0}
        for s in a.sets:
            m = measure(path, a.engine_root, s)
            res["sets"].setdefault(s, {})[label] = m
            for k in tot:
                tot[k] += m[k]
        res["totals"][label] = tot
    # Questions whose outcome differs from the first binary (the baseline), for reading by a person.
    first = bins[0][0]
    for s in a.sets:
        for label, _ in bins[1:]:
            for r0, r1 in zip(res["sets"][s][first]["rows"], res["sets"][s][label]["rows"]):
                if r0.get("in_scope") and (r0["picked_rank"], r0["readable_rank"]) != (
                        r1["picked_rank"], r1["readable_rank"]):
                    res["changed"].append({"set": s, "q": r0["q"], first: [r0["picked_rank"], r0["readable_rank"]],
                                           label: [r1["picked_rank"], r1["readable_rank"]]})
    text = json.dumps(res, indent=1, ensure_ascii=False)
    if a.out:
        with open(a.out, "x", encoding="utf-8") as f:  # SECURITY: "x" never overwrites an existing file (CWE-73)
            f.write(text + "\n")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())

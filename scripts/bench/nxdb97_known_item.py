#!/usr/bin/env python3
"""NXDB-97 check: does the notebook still find a passage when the question uses other forms of its words?

Purpose: the notebook question sets (nxdb91, nxdb97 held-out) are written by people and hold about 100 questions, too
few to choose a weight with. This script makes many "known item" questions: it takes a sentence of a random stored
passage, picks four of its less common words, and swaps none, one or two of them for another word of the same family
(`loading` for `loader`) that the passage does not hold. A question is answered when `nxdb notebook prompt` shows the
passage it was made from. No model is needed, and nothing here says how a model would answer.

Word families come from a stemmer that is not ours, so our own rules are not tested with themselves. Make the file once
from the pages that will be asked about:
  python3 scripts/bench/nxdb97_known_item.py families --engine-root ../nexus-engine --out families.json
Then compare builds (each line: how many of `--n` passages came first, how many were shown at all, mean reciprocal rank):
  python3 -B scripts/bench/nxdb97_known_item.py ask --engine-root ../nexus-engine --families families.json \\
      --nxdb before=old/nxdb --nxdb after=target/release/nxdb --seed 97

Inputs: a nexus-engine checkout (`docs/features/*.md`), one or more `nxdb` binaries, the families file.
Outputs: one text line per binary and number of swapped words on stdout; `families` writes one new JSON file.
Security: the same helpers as nxdb91_notebook_retrieval.py: argument lists and no shell (CWE-78), questions on stdin
(CWE-88), page names checked against a plain-name pattern (CWE-22), capped reads (CWE-400), a scratch folder that is
removed. The families file is parsed as JSON data only.
Dependencies: the Python standard library. `families` alone needs `snowballstemmer` (3.2.1 used, pure Python): install it
in a virtual environment of its own.
"""

import argparse
import collections
import importlib.util
import json
import os
import random
import re
import shutil
import tempfile
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
PAGE_BYTES = (8_000, 40_000)  # pages with several passages, none that outweighs the others
PAGES = 16  # `--doc` picks per run


def helpers():
    """Loads nxdb91_notebook_retrieval.py from this folder (it builds the store and reads its passages)."""
    spec = importlib.util.spec_from_file_location("nxdb91", os.path.join(HERE, "nxdb91_notebook_retrieval.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def words(text):
    """The words of `text`, lower case, letters only."""
    return [w.lower() for w in re.findall(r"[A-Za-z]+", text)]


def feature_pages(b91, engine_root):
    """Names of the engine's feature pages of a usual size, sorted (CWE-22: plain names only)."""
    folder = os.path.join(engine_root, "docs", "features")
    names = [n for n in sorted(os.listdir(folder)) if b91.NAME_RE.match(n)]
    return [n for n in names if PAGE_BYTES[0] < os.path.getsize(os.path.join(folder, n)) < PAGE_BYTES[1]]


def make_families(a):
    """Writes `{word: [other words with the same Snowball stem]}` for the words (4+ letters) of the feature pages."""
    import snowballstemmer  # only here: asking needs no third-party package

    b91, stem, seen = helpers(), snowballstemmer.stemmer("english"), set()
    for name in feature_pages(b91, a.engine_root):
        seen.update(words(b91.read_capped(os.path.join(a.engine_root, "docs", "features", name))))
    by_stem = collections.defaultdict(list)
    for w in sorted(w for w in seen if len(w) >= 4):
        by_stem[stem.stemWord(w)].append(w)
    out = {w: [x for x in v if x != w] for v in by_stem.values() if len(v) > 1 for w in v}
    with open(a.out, "x", encoding="utf-8") as f:  # SECURITY: never overwrites a file (CWE-73)
        json.dump(out, f)
    print(f"{len(seen)} words, {len(out)} with other forms")


def make_questions(passages, families, n, rnd):
    """`{swapped: [(passage id, question)]}` for 0, 1 and 2 swapped words; the same passages and words in all three."""
    held = collections.Counter(w for _, text in passages.values() for w in set(words(text)))
    ids, out, tries = sorted(passages), {0: [], 1: [], 2: []}, 0
    while len(out[0]) < n:
        tries += 1
        if tries > 200 * n:
            raise RuntimeError("the pages hold too few words with other forms")
        i = rnd.choice(ids)
        text = passages[i][1]
        own = set(words(text))
        sentence = rnd.choice(re.split(r"(?<=[.!?])\s+", text))
        # Words that more than a fifth of the passages hold say nothing about this one.
        ws = sorted({w for w in words(sentence) if len(w) >= 4 and held[w] <= len(passages) // 5})
        other = {w: [x for x in families.get(w, []) if x in held and x not in own] for w in ws}
        can = [w for w in ws if other[w]]
        if len(ws) < 4 or len(can) < 2:
            continue
        swap = rnd.sample(can, 2)
        asked = swap + rnd.sample([w for w in ws if w not in swap], 2)
        rnd.shuffle(asked)
        for k in out:
            out[k].append((i, " ".join(rnd.choice(other[w]) if w in swap[:k] else w for w in asked)))
    return out


def ask_all(a):
    """Builds one store, asks every question with every binary and prints the counts."""
    b91, rnd = helpers(), random.Random(a.seed)
    bins = [b.split("=", 1) for b in a.nxdb]
    families = json.loads(b91.read_capped(a.families))
    picked = tuple(rnd.sample(feature_pages(b91, a.engine_root), PAGES))
    work = tempfile.mkdtemp(prefix="nxdb97-")
    try:
        store = b91.build_store(bins[0][1], work, a.engine_root, picked, ())
        passages = b91.stored_passages(bins[0][1], store, picked)
        questions = make_questions(passages, families, a.n, rnd)
        print(f"seed {a.seed}: {len(picked)} pages, {len(passages)} passages, {a.n} questions")
        pick = [x for name in picked for x in ("--doc", name)]

        def rank(nxdb, item):
            """The place of the question's own passage among the shown ones, or None."""
            # SECURITY: the question goes in on stdin ("-"), never as an argument (CWE-88).
            argv = [nxdb, "notebook", "prompt", store, "-", *pick, "--model", "bench"]
            shown = json.loads(b91.run(argv, stdin=item[1].encode("utf-8")))["shown"]
            return next((k + 1 for k, s in enumerate(shown) if int(s["id"]) == item[0]), None)

        for label, nxdb in bins:
            for swapped, items in questions.items():
                with ThreadPoolExecutor(os.cpu_count() or 1) as pool:
                    ranks = list(pool.map(lambda it, nxdb=nxdb: rank(nxdb, it), items))
                mrr = sum(1.0 / r for r in ranks if r) / len(ranks)
                print(f"{label}: {swapped} swapped, first {sum(r == 1 for r in ranks)}, "
                      f"shown {sum(r is not None for r in ranks)}, mean reciprocal rank {mrr:.4f}", flush=True)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main():
    """Parses the arguments and runs `families` or `ask`."""
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("families", help="write the word families of the engine's feature pages")
    f.add_argument("--engine-root", required=True, help="a nexus-engine checkout")
    f.add_argument("--out", required=True, help="new JSON file")
    q = sub.add_parser("ask", help="ask the made questions")
    q.add_argument("--engine-root", required=True, help="a nexus-engine checkout")
    q.add_argument("--families", required=True, help="file made by `families`")
    q.add_argument("--nxdb", action="append", required=True, metavar="LABEL=PATH", help="a binary to ask (repeatable)")
    q.add_argument("--seed", type=int, default=97, help="chooses pages, passages and words")
    q.add_argument("--n", type=int, default=300, help="questions per number of swapped words")
    a = ap.parse_args()
    if a.cmd == "families":
        make_families(a)
    else:
        ask_all(a)


if __name__ == "__main__":
    main()

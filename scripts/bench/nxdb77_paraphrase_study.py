#!/usr/bin/env python3
"""NXDB-77 study: measure hit rate and wrong-page rate on paraphrased teacher Q&As with relevance floor and word variants.

Measures real `nxdb` binary calls (`store teach`, `store query --variants`, `compose --min-overlap`) against the
held-out dataset in docs/research/data/nxdb77/paraphrases.json.
Checks whether any regime yields paraphrase hits at ZERO wrong-page returns across paraphrases and near-miss traps.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

STOP = {
    "a", "about", "after", "all", "also", "an", "and", "any", "are", "as", "at", "be", "been", "before", "being",
    "between", "both", "but", "by", "can", "could", "did", "do", "does", "during", "each", "for", "from", "had", "has",
    "have", "he", "her", "his", "how", "i", "if", "in", "into", "is", "it", "its", "may", "more", "most", "no", "not",
    "of", "on", "one", "only", "or", "other", "our", "out", "over", "she", "so", "some", "such", "than", "that", "the",
    "their", "them", "then", "there", "these", "they", "this", "those", "through", "to", "under", "until", "up", "was",
    "we", "were", "what", "when", "where", "which", "while", "who", "whom", "why", "will", "with", "would", "you", "your",
}


def run(argv, stdin=None):
    r = subprocess.run(argv, input=stdin, capture_output=True, timeout=60, check=False)
    if r.returncode != 0:
        raise RuntimeError(f"{argv[:3]} failed: {r.stderr.decode(errors='replace')[:300]}")
    return r.stdout.decode("utf-8")


def words(text):
    return [w for w in re.findall(r"[a-z0-9]+", text.lower()) if w not in STOP]


def inflects(w):
    out = {w}
    if w.endswith("ies") and len(w) > 4:
        out.add(w[:-3] + "y")
    elif w.endswith("es") and len(w) > 4:
        out.add(w[:-2]); out.add(w[:-1])
    elif w.endswith("s") and not w.endswith("ss") and len(w) > 3:
        out.add(w[:-1])
    if w.endswith("ing") and len(w) > 5:
        out.add(w[:-3]); out.add(w[:-3] + "e")
    if w.endswith("ed") and len(w) > 4:
        out.add(w[:-2]); out.add(w[:-2] + "e")
    if w.endswith("er") and len(w) > 5:
        out.add(w[:-2]); out.add(w[:-2] + "e")
    if len(w) >= 3 and w.isalpha():
        out.update([w + "s", w + "es", w + "ing", w + "ed", w + "er"])
    return out


def overlap_fraction(q_text, doc_text, use_variants=False):
    qt = set(words(q_text))
    dt = set(words(doc_text))
    if not qt:
        return 0.0
    if not use_variants:
        return sum(1 for t in qt if t in dt) / len(qt)
    return sum(1 for t in qt if inflects(t) & dt) / len(qt)


def build_store(nxdb, work, data):
    corpus = os.path.join(work, "corpus.jsonl")
    leaves = ["policy/limits", "policy/timeouts", "storage/packs", "security/guards"]
    with open(corpus, "w", encoding="utf-8") as f:
        for i in range(40):
            leaf = leaves[i % len(leaves)]
            f.write(json.dumps({
                "id": 1000 + i,
                "topic": leaf,
                "shard": f"{leaf}/p{i % 2}",
                "text": f"Background engineering note {i} on {leaf.replace('/', ' ')} operational baselines and defaults.",
                "source": f"bg-{i}.txt",
            }) + "\n")
    store = os.path.join(work, "store")
    run([nxdb, "store", "build", corpus, store])
    id_map = {}
    for row in data["cached"]:
        page = f"{row['q']}\n{row['a']}"
        out = json.loads(run([nxdb, "store", "teach", store, "--leaf", row["leaf"], "--file", "-",
                              "--source", "distil:teacher-7b"], stdin=page.encode("utf-8")))
        id_map[int(out["id"])] = row["id"]
    return store, id_map, {r["id"]: f"{r['q']}\n{r['a']}" for r in data["cached"]}


def eval_regime(queries, runner, filter_fn=None):
    exact_hits = exact_wrong = para_hits = para_wrong = trap_wrong = 0
    details = []
    for item in queries:
        hits = runner(item["q"])
        if filter_fn:
            hits = [h for h in hits if filter_fn(item["q"], h)]
        top_cached = next((h for h in hits if h[1] is not None), None)
        cid = top_cached[1] if top_cached else None
        kind, target = item["kind"], item["target"]
        if kind == "exact":
            if cid == target:
                exact_hits += 1
            elif cid is not None:
                exact_wrong += 1
        elif kind == "paraphrase":
            if cid == target:
                para_hits += 1
            elif cid is not None:
                para_wrong += 1
                details.append(("para_wrong", item["q"], f"wanted={target} got={cid}"))
        elif kind in ("trap", "trap_confusable"):
            if cid is not None:
                trap_wrong += 1
                details.append((kind + "_wrong", item["q"], f"got={cid}"))
    return {
        "exact_hits": exact_hits,
        "exact_wrong": exact_wrong,
        "para_hits": para_hits,
        "para_wrong": para_wrong,
        "trap_wrong": trap_wrong,
        "total_wrong": exact_wrong + para_wrong + trap_wrong,
        "details": details[:8],
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--nxdb", default="target/release/nxdb.exe")
    ap.add_argument("--data", default="docs/research/data/nxdb77/paraphrases.json")
    ap.add_argument("--out")
    a = ap.parse_args()
    data = json.load(open(a.data, encoding="utf-8"))
    work = tempfile.mkdtemp(prefix="nxdb77-")
    try:
        store, id_map, cached_texts = build_store(a.nxdb, work, data)
        # Fetch full text per stored id for client-side overlap measurement.
        def query_fn(var):
            def _run(q):
                r = json.loads(run([a.nxdb, "store", "query", store, q, "--variants", str(var), "--limit", "10"]))
                return [(int(m["id"]), id_map.get(int(m["id"])), m.get("text", "")) for m in r.get("matches", [])]
            return _run

        def compose_fn(ov):
            def _run(q):
                r = json.loads(run([a.nxdb, "compose", store, "-", "--min-overlap", str(ov)], stdin=q.encode("utf-8")))
                res = []
                for ch in r.get("chunks", []):
                    src = ch.get("source", "")
                    m = re.search(r"#(\d+)$", src)
                    raw_id = int(m.group(1)) if m else -1
                    res.append((raw_id, id_map.get(raw_id), ch.get("text", "")))
                return res
            return _run

        q0, q8 = query_fn(0), query_fn(8)
        results = {
            "store_query_variants_0": eval_regime(data["queries"], q0),
            "store_query_variants_8": eval_regime(data["queries"], q8),
            "store_query_variants_8_overlap_0.5_exact": eval_regime(
                data["queries"], q8, lambda q, h: overlap_fraction(q, cached_texts.get(h[1], h[2]), False) >= 0.5
            ),
            "store_query_variants_8_overlap_0.5_inflect": eval_regime(
                data["queries"], q8, lambda q, h: overlap_fraction(q, cached_texts.get(h[1], h[2]), True) >= 0.5
            ),
            "compose_min_overlap_0.0": eval_regime(data["queries"], compose_fn(0.0)),
            "compose_min_overlap_0.5": eval_regime(data["queries"], compose_fn(0.5)),
            "compose_min_overlap_0.67": eval_regime(data["queries"], compose_fn(0.67)),
            "compose_min_overlap_0.8": eval_regime(data["queries"], compose_fn(0.8)),
            "compose_min_overlap_1.0": eval_regime(data["queries"], compose_fn(1.0)),
        }
        # Union: compose_min_overlap + variants fallback (with exact-first and variant overlap check)
        for ov, inf in [(0.5, True), (0.67, True), (0.8, True), (1.0, True), (0.8, False)]:
            key = f"compose_plus_variants8_ov_{ov}_inf_{int(inf)}"
            def combined(q, _ov=ov, _inf=inf):
                hits = [h for h in compose_fn(_ov)(q) if h[1] is not None]
                if not hits:
                    hits = [h for h in q8(q) if h[1] is not None and overlap_fraction(q, cached_texts[h[1]], _inf) >= _ov]
                return hits
            results[key] = eval_regime(data["queries"], combined)

        text = json.dumps({"format": "nxdb77-paraphrase-study-v1", "results": results}, indent=2)
        if a.out:
            with open(a.out, "x", encoding="utf-8") as f:
                f.write(text + "\n")
        else:
            print(text)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())

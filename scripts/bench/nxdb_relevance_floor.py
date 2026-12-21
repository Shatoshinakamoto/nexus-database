#!/usr/bin/env python3
"""Relevance-floor study for `nxdb compose --min-overlap F` (PC check NXDB-PC-20 finding, 2026-12-21).

Purpose: a store bound to a chat model added unrelated passages to off-topic questions ("What is the capital of
France?" got semver.org text; 11.8 s to the first token on CPU). This measures, for several floors, how much
off-topic context is left out and whether on-topic questions lose the document they are about.

Method:
  1. A narrow store is built from the corpus lines whose `l2` is in --topics (a small site-like store).
  2. On-topic questions: for a random document, three of its content words (5+ letters) in random order inside a
     question template, so no document holds the question as written (the topic path, where the floor applies).
     Hit = that document is among the composed sources.
  2b. Phrase questions (added for NXDB-PC-26): four consecutive words of a random document (two of them 5+
     letters) quoted in a question, so the run search finds the document as written. Hit as in 2.
  3. Off-topic questions: general-knowledge questions (below). Measured: share with no context, mean tokens.
Inputs: --corpus JSONL ({id, l1, l2, l3, shard, text}), --nxdb binary, --work empty folder (created).
Outputs: one JSON line per floor on stdout.

Security: local throwaway benchmark; subprocess argv lists, no shell (CWE-78); no network.
"""
import argparse
import json
import os
import random
import re
import statistics
import subprocess

OFF_TOPIC = [
    "What is the capital of France?", "Who wrote Pride and Prejudice?", "How many legs does a spider have?",
    "What is the boiling point of water at sea level?", "Who painted the Mona Lisa?",
    "What is the largest planet in the solar system?", "How do bees make honey?", "What year did World War II end?",
    "What is photosynthesis?", "Who was the first person to walk on the moon?", "What is the tallest mountain on Earth?",
    "How many continents are there?", "What language is spoken in Brazil?", "What is the speed of light?",
    "Who discovered penicillin?", "What is the chemical symbol for gold?", "How long is a marathon?",
    "What is the longest river in Africa?", "Who composed the Four Seasons?", "What causes rainbows?",
    "How many players are on a soccer team?", "What is the currency of Japan?", "Who invented the telephone?",
    "What is the freezing point of water in Fahrenheit?", "What do pandas eat?", "Where is the Great Barrier Reef?",
    "What is the square root of 144?", "Who wrote Hamlet?", "What is the main ingredient of guacamole?",
    "How many bones are in the human body?", "What is the smallest prime number?", "Which ocean is the largest?",
    "What is the capital of Australia?", "Who painted Starry Night?", "What gas do plants absorb from the air?",
    "How many days are in a leap year?", "What is the hardest natural substance?", "Who was Cleopatra?",
    "What instrument has 88 keys?", "What is the largest desert in the world?", "How do volcanoes form?",
    "What is the population of Canada?", "Who developed the theory of relativity?", "What is a haiku?",
    "How far is the Moon from Earth?", "What is the national animal of Scotland?", "Why is the sky blue?",
    "What are the colors of the rainbow?", "Which country hosted the 2016 Olympics?", "How do I bake sourdough bread?",
    "What is the best way to train a puppy?", "How do tides work?", "What is the plot of Moby Dick?",
    "When was the Eiffel Tower built?", "What does DNA stand for?", "How many strings does a violin have?",
    "What is the capital of Kenya?", "Who is the author of the Odyssey?", "How do you make a paper airplane?",
    "What is the deepest point in the ocean?",
    # NXDB-PC-26 (2026-12-21): the two questions that still got semver.org passages on the PC.
    "How long should I boil an egg for a soft yolk?", "Name three rivers.",
]
TEMPLATES = [
    "What does the documentation say about {} {} and {}?",
    "How do {}, {} and {} relate?",
    "Can you explain {} with {} for {}?",
]
STOP = set("about after their there these those which while would could should other where being".split())


def run(nxdb, store, qfile, floor):
    o = subprocess.run(
        [nxdb, "compose-batch", store, qfile, "--min-overlap", str(floor)],
        capture_output=True, text=True, check=True,
    )
    return {d["id"]: d for d in map(json.loads, o.stdout.splitlines())}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", required=True)
    ap.add_argument("--nxdb", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--topics", default="configuration,specs,userguide,security")
    ap.add_argument("--seed", type=int, default=61)
    ap.add_argument("--n", type=int, default=200)
    a = ap.parse_args()
    random.seed(a.seed)
    os.makedirs(a.work)
    keep = set(a.topics.split(","))
    docs = []
    with open(a.corpus, encoding="utf-8") as f, open(os.path.join(a.work, "c.jsonl"), "w", encoding="utf-8") as out:
        for line in f:
            d = json.loads(line)
            if d["l2"] in keep:
                out.write(line)
                docs.append(d)
    store = os.path.join(a.work, "store")
    subprocess.run([a.nxdb, "store", "build", os.path.join(a.work, "c.jsonl"), store], check=True,
                   capture_output=True)
    qs, target = [], {}
    while len(qs) < a.n:
        d = random.choice(docs)
        words = sorted({w.lower() for w in re.findall(r"[A-Za-z]{5,}", d["text"])} - STOP)
        if len(words) < 3:
            continue
        w = random.sample(words, 3)
        q = random.choice(TEMPLATES).format(*w)
        qid = f"on{len(qs)}"
        qs.append({"id": qid, "question": q})
        target[qid] = f"#{d['id']}"
    phrases = 0
    while phrases < a.n // 2:
        d = random.choice(docs)
        ws = re.findall(r"[A-Za-z]+", d["text"])
        if len(ws) < 8:
            continue
        i = random.randrange(len(ws) - 4)
        run4 = ws[i:i + 4]
        if sum(len(w) >= 5 for w in run4) < 2:
            continue
        qid = f"ph{phrases}"
        qs.append({"id": qid, "question": 'What does "{}" mean here?'.format(" ".join(run4))})
        target[qid] = f"#{d['id']}"
        phrases += 1
    for i, q in enumerate(OFF_TOPIC):
        qs.append({"id": f"off{i}", "question": q})
    qfile = os.path.join(a.work, "q.jsonl")
    with open(qfile, "w", encoding="utf-8") as f:
        for q in qs:
            f.write(json.dumps(q) + "\n")
    for floor in (0, 0.01, 0.34, 0.5, 0.67):
        r = run(a.nxdb, store, qfile, floor)
        on = [r[q["id"]] for q in qs if q["id"].startswith("on")]
        off = [r[q["id"]] for q in qs if q["id"].startswith("off")]
        hits = sum(any(s.endswith(target[x["id"]]) for s in x.get("sources", [])) for x in on)
        ph = [r[q["id"]] for q in qs if q["id"].startswith("ph")]
        ph_hits = sum(any(s.endswith(target[x["id"]]) for s in x.get("sources", [])) for x in ph)
        print(json.dumps({
            "seed": a.seed, "min_overlap": floor, "docs": len(docs),
            "on_topic_hits": f"{hits}/{len(on)}",
            "on_topic_mean_tokens": round(statistics.mean(x.get("tokens", 0) for x in on)),
            "phrase_hits": f"{ph_hits}/{len(ph)}",
            "off_topic_empty": f"{sum(not x.get('sources') for x in off)}/{len(off)}",
            "off_topic_mean_tokens": round(statistics.mean(x.get("tokens", 0) for x in off)),
            "off_topic_paths": dict(sorted({p: sum(x.get("path") == p for x in off) for p in
                                           {x.get("path") for x in off}}.items(), key=lambda kv: str(kv[0]))),
        }))


if __name__ == "__main__":
    main()

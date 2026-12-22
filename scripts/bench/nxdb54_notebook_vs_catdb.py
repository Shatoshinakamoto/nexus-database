#!/usr/bin/env python3
"""NXDB-54 bench: `nxdb notebook prompt|check` against `nexus-catdb notebook ask` on the same passages and answers.

Purpose: the done-when check of plan row NXDB-54 for the notebook half ("system-attached citations, same as catdb,
measured"). Both tools get the same paragraphs (one passage each, same topic and source name); every question is
asked of both; one deterministic mock model writes both answers from the prompt it is shown:
  sentence 1 = the first sentence of passage [S1] (supported: it should be cited),
  sentence 2 = a fixed made-up sentence (unsupported: it must NOT be cited).
catdb reaches the mock over a loopback HTTP server (its only model path); NXDB gets the same mock's answer through
`notebook check --answer-file`. The script compares the shown passages (texts, in order), refusals and every
sentence's citation, and times one ask per tool.

NXDB-91 (2026-12-22): both tools now show a chosen part of a passage over 1,000 characters, and NXDB chooses it with
three rules of its own. So the script also counts `same_passages` (the same paragraphs in the same order, whatever
part of each is shown) next to `same_shown` (the same text), and `long_passages` (paragraphs over 1,000 characters).

Inputs: two release binaries and Markdown files (prose paragraphs >= 80 characters, headings dropped, tables and
code blocks skipped, become passages). Output: one JSON
summary (stdout or --out FILE, created new). Work happens in a fresh mkdtemp folder.

Security: the mock server binds 127.0.0.1 only and answers one path; subprocess calls use argument lists (no
shell, CWE-78); questions and answers are passed as single arguments or new files in the work folder.
"""

import argparse
import http.server
import json
import os
import random
import re
import statistics
import subprocess
import sys
import tempfile
import threading
import time

MADE_UP = "The moon base opened in 1850 with forty purple giraffes"


def mock_answer(prompt):
    """The mock model: first sentence of passage [S1] plus a made-up sentence; the refusal when nothing is shown."""
    m = re.search(r"\[S1\] \([^)]*\)\n(.*?)(?:\n\n\[S2\]|\n\nQUESTION:)", prompt, re.S)
    if not m:
        return "Not in the sources."
    first = re.split(r"(?<=[.!?])\s", m.group(1).strip(), maxsplit=1)[0].rstrip(".!?")
    return f"{first}. [S1] {MADE_UP}. [S1]"


class Mock(http.server.BaseHTTPRequestHandler):
    """Loopback OpenAI-style chat endpoint for catdb's LoopbackChat."""

    def do_POST(self):  # noqa: N802 (http.server API)
        if self.path != "/v1/chat/completions":
            self.send_error(404)
            return
        n = min(int(self.headers.get("Content-Length", "0")), 4 << 20)
        body = json.loads(self.rfile.read(n))
        text = mock_answer(body["messages"][-1]["content"])
        out = json.dumps({"model": "mock", "choices": [{"message": {"role": "assistant", "content": text}}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *_):
        pass


def run(cmd, timed=False):
    t = time.perf_counter()
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    dt = time.perf_counter() - t
    if p.returncode != 0:
        raise SystemExit(f"command failed ({p.returncode}): {cmd[:4]} ... {p.stderr[-400:]}")
    out = json.loads(p.stdout) if p.stdout.strip() else None
    return (out, dt) if timed else out


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--nxdb", required=True)
    ap.add_argument("--catdb", required=True)
    ap.add_argument("--docs", nargs="+", required=True, help="Markdown files; each becomes one topic")
    ap.add_argument("--questions-per-doc", type=int, default=10)
    ap.add_argument("--seed", type=int, default=54)
    ap.add_argument("--out")
    a = ap.parse_args()
    rnd = random.Random(a.seed)
    work = tempfile.mkdtemp(prefix="nxdb54nb-")

    # Passages: paragraphs >= 80 characters, at most 40 per file, whitespace folded.
    docs = []
    for i, path in enumerate(sorted(a.docs)):
        text = open(path, encoding="utf-8").read()
        paras = []
        for block in re.split(r"\n\s*\n", text):
            lines = [ln for ln in block.splitlines() if not ln.lstrip().startswith("#")]
            if any(ln.lstrip().startswith(("|", "```")) for ln in lines):
                continue  # tables and code blocks are not prose passages
            p = " ".join(" ".join(lines).split())
            if len(p) >= 80:
                paras.append(p)
        paras = paras[:40]
        if paras:
            docs.append((f"notes/doc{i}", f"doc{i}.md", paras))

    # NXDB: one corpus line per paragraph (topic, source). catdb: one teach per paragraph, same category/source.
    corpus = os.path.join(work, "corpus.jsonl")
    with open(corpus, "x", encoding="utf-8") as f:
        n = 0
        for topic, src, paras in docs:
            for p in paras:
                f.write(json.dumps({"id": n, "topic": topic, "shard": topic + "/p0", "text": p,
                                    "source": src}) + "\n")
                n += 1
    nx_store, cd_db = os.path.join(work, "nx"), os.path.join(work, "nb.catdb")
    run([a.nxdb, "store", "build", corpus, nx_store])
    for topic, src, paras in docs:
        for j, p in enumerate(paras):
            fp = os.path.join(work, f"p-{src}-{j}.txt")
            with open(fp, "x", encoding="utf-8") as f:
                f.write(p)
            run([a.catdb, "--db", cd_db, "teach", "--category", topic, "--file", fp, "--source", src])

    # Questions: the 4 longest distinct words of a random paragraph of the doc; plus off-topic ones (refusals).
    qs = []
    for topic, src, paras in docs:
        for _ in range(a.questions_per_doc):
            words = sorted(set(re.findall(r"[A-Za-z]{4,}", rnd.choice(paras))), key=lambda w: (-len(w), w))[:4]
            qs.append((topic, "What does it say about " + " ".join(words) + "?"))
    for topic, _, _ in docs[:3]:
        qs.append((topic, "What does it say about zebra violin quasar marmalade?"))

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Mock)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    endpoint = f"http://127.0.0.1:{srv.server_address[1]}"

    # Which paragraph a shown text came from: the text itself, or the one paragraph that contains it (a shown part
    # of a long paragraph is a run of its own sentences). Unknown texts keep themselves as their identity.
    all_paras = [p for _, _, paras in docs for p in paras]
    index = {p: n for n, p in enumerate(all_paras)}

    def ident(text):
        t = text.strip()
        if t in index:
            return index[t]
        hits = [n for n, p in enumerate(all_paras) if t and t in p]
        return hits[0] if len(hits) == 1 else t

    res = {"questions": len(qs), "passages": sum(len(p) for _, _, p in docs), "topics": len(docs),
           "long_passages": sum(len(p) > 1000 for p in all_paras),
           "same_shown": 0, "same_passages": 0, "same_refused": 0, "same_citations": 0,
           "nxdb": {"supported_cited": 0, "made_up_cited": 0, "refused": 0},
           "catdb": {"supported_cited": 0, "made_up_cited": 0, "refused": 0}, "diffs": []}
    t_nx, t_cd = [], []
    for k, (topic, q) in enumerate(qs):
        cd, dc = run([a.catdb, "--db", cd_db, "notebook", "ask", q, "--category", topic, "--endpoint", endpoint,
                      "--model", "mock", "--timeout", "30"], timed=True)
        t0 = time.perf_counter()
        pr = run([a.nxdb, "notebook", "prompt", nx_store, q, "--topic", topic, "--model", "mock"])
        ans = os.path.join(work, f"ans-{k}.txt")
        with open(ans, "x", encoding="utf-8") as f:
            f.write("Not in the sources." if pr["refused"] else mock_answer(pr["prompt"]))
        nx = run([a.nxdb, "notebook", "check", nx_store, q, "--topic", topic, "--model", "mock", "--answer-file", ans,
                  "--expect", pr["shown_digest"]])
        t_nx.append(time.perf_counter() - t0)
        t_cd.append(dc)
        from_cd = [(s["text"], s.get("cite")) for s in cd["sentences"]]
        from_nx = [(s["text"], s.get("cite")) for s in nx["sentences"]]
        shown_cd = [p["text"] for p in cd["shown"]]
        shown_nx = [p["text"] for p in nx["shown"]]
        same_shown = shown_cd == shown_nx
        same_passages = [ident(t) for t in shown_cd] == [ident(t) for t in shown_nx]
        res["same_shown"] += same_shown
        res["same_passages"] += same_passages
        res["same_refused"] += cd["refused"] == nx["refused"]
        res["same_citations"] += from_cd == from_nx
        for name, sents, refused in (("catdb", from_cd, cd["refused"]), ("nxdb", from_nx, nx["refused"])):
            r = res[name]
            r["refused"] += bool(refused)
            for text, cite in sents:
                if cite and MADE_UP in text:
                    r["made_up_cited"] += 1
                elif cite:
                    r["supported_cited"] += 1
        if (not same_shown or from_cd != from_nx) and len(res["diffs"]) < 8:
            res["diffs"].append({"q": q, "catdb": from_cd, "nxdb": from_nx, "shown_equal": same_shown,
                                 "passages_equal": same_passages})
    srv.shutdown()
    res["ask_ms_p50"] = {"nxdb_prompt_plus_check": round(statistics.median(t_nx) * 1e3, 2),
                         "catdb_ask_with_mock_http": round(statistics.median(t_cd) * 1e3, 2)}
    res["store_bytes"] = {
        "nxdb": sum(os.path.getsize(os.path.join(r, f)) for r, _, fs in os.walk(nx_store) for f in fs),
        "catdb": os.path.getsize(cd_db)}
    text = json.dumps(res, indent=2)
    if a.out:
        with open(a.out, "x", encoding="utf-8") as f:  # SECURITY: new file only (CWE-73).
            f.write(text + "\n")
    print(text)
    print(f"work folder: {work}", file=sys.stderr)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
# =============================================================================
# File: scripts/bench/nxdb38_bench.py
# Purpose: NXDB-38 benchmark: research cache and document import, NXDB against catdb, through each one's CLI on
#          copies of the NXDB-34 stores (241k DBpedia documents). Measures per call: wall time and peak RAM of the
#          process; per feature: what was written, whether a re-import writes nothing, whether a changed page keeps one
#          copy, and whether the context for a question holds the fact and cites its link or file. Results:
#          docs/research/nxdb38-research-import.md.
# Inputs:  paths to the binaries (nxdb, nexus-catdb, nexus-docconv, pandoc, soffice), COPIES of an NXDB store and
#          a catdb file (this script WRITES to both), a work folder.
# Outputs: one JSON object on stdout (timings, counts, recall). No document text is printed (the documents are
#          synthetic: generated here from a fixed word list and a fixed seed, no third-party text).
# Security: every command runs with an argument list (no shell, CWE-78); the converter is passed by absolute path in
#          NEXUS_DOCCONV_BIN with an otherwise minimal environment; the work folder is created fresh (mode 0700); only
#          files this script wrote are read back. Development tooling only; nothing here ships.
# Dependencies: Python 3 standard library only; pandoc and LibreOffice for the docx / pdf files.
# =============================================================================
"""NXDB-38: research cache + document import, NXDB vs catdb (see the header)."""

import argparse
import json
import os
import random
import re
import statistics
import subprocess
import time

WORDS = (
    "the a of to and in is it that for on with as by at from this be are was or an which their they have has "
    "valve station pump river field engine panel report season member water stone harbor bridge market garden "
    "signal tower canal mill orchard school library council road district north south east west early late "
    "quiet steady bright careful simple modern old new long short heavy light open closed upper lower main "
    "measured checked repaired painted cleaned moved built opened closed planted counted listed noted kept"
).split()


def sentence(rng, n=14):
    """One sentence of `n` words from the fixed list."""
    w = [rng.choice(WORDS) for _ in range(n)]
    return w[0].capitalize() + " " + " ".join(w[1:]) + "."


def fact(i):
    """The unique fact `i`, a question about it, a phrase lookup for it, and the token that answers it."""
    code = f"zq{i:03d}"
    answer = f"{100 + (i * 37) % 800}"
    text = f"The {code} valve at station kelmar{i:03d} opens at {answer} kilopascals."
    q = f"At what pressure does the {code} valve at station kelmar{i:03d} open?"
    phrase = f"{code} valve at station kelmar{i:03d}"
    return text, q, phrase, answer


def make_document(rng, sections, facts_from):
    """Markdown with `sections` sections, one fact each (ids from `facts_from`)."""
    out = ["# Synthetic maintenance handbook", ""]
    qs = []
    for s in range(sections):
        i = facts_from + s
        out.append(f"## Section {s + 1}: {rng.choice(WORDS)} {rng.choice(WORDS)}")
        out.append("")
        paras = [" ".join(sentence(rng) for _ in range(5)) for _ in range(4)]
        f, q, ph, a = fact(i)
        k = rng.randrange(len(paras))
        paras[k] = paras[k] + " " + f
        out.extend(p + "\n" for p in paras)
        qs.append((q, ph, a))
    return "\n".join(out) + "\n", qs


def make_page(rng, i, paragraphs):
    """A research page with one fact at a random paragraph."""
    paras = [" ".join(sentence(rng) for _ in range(6)) for _ in range(paragraphs)]
    f, q, ph, a = fact(i)
    k = rng.randrange(len(paras))
    paras[k] = paras[k] + " " + f
    return "\n\n".join(paras) + "\n", (q, ph, a), k


def run(argv, env=None, cwd=None):
    """Runs argv; returns (exit code, stdout text, wall seconds, peak RSS MiB of the child)."""
    t0 = time.perf_counter()
    p = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, cwd=cwd)
    out, _err = p.communicate()
    wall = time.perf_counter() - t0
    return p.returncode, out.decode("utf-8", "replace"), wall


def run_rss(argv, env=None):
    """Like run(), with the child's own peak RSS (os.wait4 rusage, Linux ru_maxrss in KiB); stderr discarded."""
    t0 = time.perf_counter()
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:  # child
        try:
            os.close(r)
            os.dup2(w, 1)
            dn = os.open(os.devnull, os.O_WRONLY)
            os.dup2(dn, 2)
            os.execve(argv[0], argv, env if env is not None else os.environ)
        finally:
            os._exit(127)
    os.close(w)
    chunks = []
    while True:
        b = os.read(r, 1 << 16)
        if not b:
            break
        chunks.append(b)
    os.close(r)
    _, status, ru = os.wait4(pid, 0)
    wall = time.perf_counter() - t0
    code = os.waitstatus_to_exitcode(status)
    return code, b"".join(chunks).decode("utf-8", "replace"), wall, ru.ru_maxrss / 1024.0


def stats(v):
    v = sorted(v)
    if not v:
        return None
    return {
        "n": len(v),
        "p50": round(statistics.median(v), 4),
        "min": round(v[0], 4),
        "max": round(v[-1], 4),
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--nxdb", required=True)
    ap.add_argument("--catdb", required=True)
    ap.add_argument("--docconv", required=True, help="absolute path of nexus-docconv")
    ap.add_argument("--nxdb-store", required=True, help="a COPY (written to)")
    ap.add_argument("--catdb-file", required=True, help="a COPY (written to)")
    ap.add_argument("--work", required=True, help="new folder for generated files")
    ap.add_argument("--sections", type=int, default=120)
    ap.add_argument("--pages", type=int, default=60)
    ap.add_argument("--paragraphs", type=int, default=30, help="paragraphs per research page (~600 chars each)")
    ap.add_argument("--seed", type=int, default=38)
    a = ap.parse_args()
    if not os.path.isabs(a.docconv):
        raise SystemExit("--docconv must be an absolute path")
    os.makedirs(a.work, mode=0o700, exist_ok=False)
    rng = random.Random(a.seed)
    env = {"PATH": "/usr/bin:/bin", "NEXUS_DOCCONV_BIN": a.docconv}
    res = {"seed": a.seed}

    # ---- documents: synthetic handbook -> docx (pandoc) and pdf (LibreOffice) ----
    md, doc_qs = make_document(rng, a.sections, 0)
    mdp = os.path.join(a.work, "handbook.md")
    with open(mdp, "w", encoding="utf-8") as fh:
        fh.write(md)
    docx = os.path.join(a.work, "handbook.docx")
    subprocess.run(["pandoc", mdp, "-o", docx], check=True)
    prof = os.path.join(a.work, "lo-profile")
    subprocess.run(
        ["soffice", f"-env:UserInstallation=file://{prof}", "--headless", "--convert-to", "pdf", "--outdir",
         a.work, docx],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    pdf = os.path.join(a.work, "handbook.pdf")
    res["document"] = {"markdown_bytes": len(md.encode()), "sections": a.sections,
                       "docx_bytes": os.path.getsize(docx), "pdf_bytes": os.path.getsize(pdf)}
    # Conversion alone (same converter for both databases).
    conv = {}
    for f, label in ((docx, "docx"), (pdf, "pdf")):
        with open(f, "rb") as fh:
            data = fh.read()
        t0 = time.perf_counter()
        p = subprocess.run([a.docconv, "-", "--format", label, "--timeout", "120"], input=data, capture_output=True,
                           env=env)
        conv[label] = {"seconds": round(time.perf_counter() - t0, 3), "ok": p.returncode == 0,
                       "markdown_bytes": len(p.stdout)}
    res["convert_only"] = conv

    imp = {}
    for f, label, topic in ((docx, "docx", "docs/handbook/docx"), (pdf, "pdf", "docs/handbook/pdf")):
        row = {}
        for rep in ("first", "again"):
            c, out, wall, rss = run_rss([a.nxdb, "store", "import", a.nxdb_store, f, "--leaf", topic], env)
            j = json.loads(out) if c == 0 else {}
            row[f"nxdb_{rep}"] = {"exit": c, "seconds": round(wall, 3), "rss_mib": round(rss, 1),
                                  "parts": j.get("parts"), "new": j.get("new"),
                                  "teach_ms": round(j.get("ms", 0.0), 1)}
            c, out, wall, rss = run_rss([a.catdb, "--db", a.catdb_file, "teach", "--category", topic, "--file", f],
                                        env)
            j = json.loads(out) if c == 0 else {}
            row[f"catdb_{rep}"] = {"exit": c, "seconds": round(wall, 3), "rss_mib": round(rss, 1),
                                   "parts": len(j.get("passage_ids", [])), "new": j.get("new")}
        imp[label] = row
    res["import"] = imp

    # Context for each fact of the handbook: does it hold the answer, and cite the file?
    def recall(qs, cite_re, form):
        """Context for each question (form 0: natural question, 1: phrase lookup); default budgets of both."""
        out = {"nxdb": {"answer": 0, "cited": 0, "s": []}, "catdb": {"answer": 0, "cited": 0, "s": []}}
        for item in qs:
            q, ans = item[form], item[2]
            c, o, wall = run([a.nxdb, "compose", a.nxdb_store, q, "--render"])
            out["nxdb"]["s"].append(wall)
            if c == 0:
                txt = json.loads(o).get("render", "") if o.lstrip().startswith("{") else o
                out["nxdb"]["answer"] += f"at {ans} kilopascals" in txt
                out["nxdb"]["cited"] += bool(re.search(cite_re, txt))
            c, o, wall = run([a.catdb, "--db", a.catdb_file, "context", q])
            out["catdb"]["s"].append(wall)
            if c == 0:
                blk = json.loads(o).get("block", "")
                out["catdb"]["answer"] += f"at {ans} kilopascals" in blk
                out["catdb"]["cited"] += bool(re.search(cite_re, blk))
        for k in ("nxdb", "catdb"):
            out[k]["seconds"] = stats(out[k].pop("s"))
            out[k]["questions"] = len(qs)
        return out

    res["document_recall"] = {
        "question": recall(doc_qs[:40], r"handbook\.(docx|pdf)", 0),
        "phrase": recall(doc_qs[:40], r"handbook\.(docx|pdf)", 1),
    }

    # ---- research cache: pages of ~--paragraphs paragraphs, one fact each ----
    pages = []
    for i in range(a.pages):
        text, qpa, k = make_page(rng, 1000 + i, a.paragraphs)
        p = os.path.join(a.work, f"page{i:03d}.txt")
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(text)
        pages.append((f"https://bench.example/page/{i}?utm_source=x", p, qpa, None, k, len(text.encode())))
    res["pages"] = {"count": a.pages, "bytes_p50": statistics.median(x[5] for x in pages),
                    "fact_paragraph_p50": statistics.median(x[4] for x in pages)}
    rem = {"nxdb": [], "catdb": []}
    rss = {"nxdb": [], "catdb": []}
    for url, p, _, _, _, _ in pages:
        c, o, wall, r = run_rss([a.nxdb, "store", "research-remember", a.nxdb_store, url, "--leaf", "web/bench",
                                 "--file", p, "--title", "Bench page", "--ttl-days", "30"], env)
        assert c == 0, o
        rem["nxdb"].append(wall)
        rss["nxdb"].append(r)
        c, o, wall, r = run_rss([a.catdb, "--db", a.catdb_file, "research-remember", url, "--category", "web/bench",
                                 "--file", p, "--title", "Bench page", "--ttl-days", "30"], env)
        assert c == 0, o
        rem["catdb"].append(wall)
        rss["catdb"].append(r)
    look = {"nxdb": [], "catdb": []}
    fresh = {"nxdb": 0, "catdb": 0}
    for url, _, _, _, _, _ in pages:
        clean = url.split("?")[0]
        c, o, wall = run([a.nxdb, "store", "research-lookup", a.nxdb_store, clean])
        look["nxdb"].append(wall)
        fresh["nxdb"] += c == 0 and json.loads(o).get("status") == "fresh"
        c, o, wall = run([a.catdb, "--db", a.catdb_file, "research-lookup", clean])
        look["catdb"].append(wall)
        fresh["catdb"] += c == 0 and json.loads(o).get("status") == "fresh"
    res["research"] = {
        "remember_seconds": {k: stats(v) for k, v in rem.items()},
        "remember_rss_mib": {k: stats(v) for k, v in rss.items()},
        "lookup_seconds": {k: stats(v) for k, v in look.items()},
        "fresh": fresh,
    }
    res["research_recall"] = {
        "question": recall([x[2] for x in pages], r"https://bench\.example/page/\d+", 0),
        "phrase": recall([x[2] for x in pages], r"https://bench\.example/page/\d+", 1),
    }
    # A changed page keeps one copy: change 10 pages, count documents / passages before and after.
    def counts():
        c, o, _ = run([a.catdb, "--db", a.catdb_file, "stats"])
        return json.loads(o)["passages"] if c == 0 else None
    before = counts()
    forgot = 0
    for i, (url, p, _, _, _, _) in enumerate(pages[:10]):
        q = os.path.join(a.work, f"changed{i:03d}.txt")
        with open(q, "w", encoding="utf-8") as fh:
            fh.write("Updated. " + open(p, encoding="utf-8").read())
        c, o, _, _ = run_rss([a.nxdb, "store", "research-remember", a.nxdb_store, url, "--leaf", "web/bench",
                              "--file", q, "--title", "Bench page"], env)
        j = json.loads(o)
        forgot += j["forgotten"] == 1 and j["new"] == 1
        run_rss([a.catdb, "--db", a.catdb_file, "research-remember", url, "--category", "web/bench", "--file", q,
                 "--title", "Bench page"], env)
    res["changed_pages"] = {"nxdb_one_copy": forgot, "catdb_passages_before": before,
                            "catdb_passages_after": counts(), "changed": 10}
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()

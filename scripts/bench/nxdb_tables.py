#!/usr/bin/env python3
# =============================================================================
# File: scripts/bench/nxdb_tables.py
# Purpose: measures the table commands of nxdb (rows OMS-D1, D2, D5 of docs/roadmap/OMASHEET-CONCEPTS.md):
#          (1) a stored calculated table against the same sheet calculated again; (2) the first and second open of a
#          view on a CSV file with a million rows; (3) how many questions about a number get an answer with its unit
#          and uncertainty, when a store learned the table as sentences and when it learned it as a Markdown table.
# Inputs:  --nxdb PROGRAM, optionally --model FILE.gguf (needs llama-cpp-python) for answers by a real model.
# Outputs: one JSON object on stdout; everything else goes into a private temporary folder that is removed.
# Security: programs are started with an argument list, never through a shell (CWE-78); data comes from a seeded
#          generator; the temporary folder is private (CWE-377); no network.
# Dependencies: Python standard library; llama-cpp-python only with --model.
# Usage:   python3 -I scripts/bench/nxdb_tables.py --nxdb target/release/nxdb [--rows 1000000] [--model FILE.gguf]
# =============================================================================
"""Measure stored tables, external views and number answers of nxdb."""

import argparse
import json
import random
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

QUANTITIES = [("Latency", "ms"), ("Memory", "MB"), ("Rate", "tok/s"), ("Startup", "s"), ("Load", "%")]


def run(nxdb: str, *args: str) -> tuple[str, float]:
    """Run nxdb; its stdout and the seconds it took. Raises when it fails."""
    t = time.perf_counter()
    p = subprocess.run([nxdb, *args], capture_output=True, text=True, timeout=600, check=False)
    if p.returncode != 0:
        raise RuntimeError(f"nxdb {args[0]} {args[1]}: {p.stderr[:300]}")
    return p.stdout, time.perf_counter() - t


def best(nxdb: str, *args: str) -> float:
    """Best of five runs, in seconds, rounded to milliseconds."""
    return round(min(run(nxdb, *args)[1] for _ in range(5)), 3)


def stored(nxdb: str, d: Path) -> dict:
    """A 100,000-row sheet with three formula columns: calculated on each open, or read as stored values."""
    rng = random.Random(1)
    rows = "".join(f"| {rng.randint(1, 4096)} | {rng.randint(10, 99999) / 1000} | * | * | * |\n" for _ in range(100_000))
    sheet = ("sheet Runs\nTokens : Number tok\nSeconds : Number s\n\n| Tokens | Seconds | Rate | Total | Good |\n"
             "| --- | --- | --- | --- | --- |\n" + rows +
             "\nRate := Tokens / Seconds\nTotal := prev(Total, 0s) + Seconds\nGood := Rate > 20tok/s\n")
    (d / "runs.nxs").write_text(sheet, encoding="utf-8")
    _, build = run(nxdb, "import", str(d / "runs.nxs"), str(d / "runs.nxdbp"), "--nxs")
    ask = "Runs.Total.max()"
    a, b = (run(nxdb, "table", "eval", str(d / f), ask)[0] for f in ("runs.nxs", "runs.nxdbp"))
    if a != b:
        raise RuntimeError("the stored and the calculated answer differ")
    return {"rows": 100_000, "import_s": round(build, 3), "sheet_bytes": (d / "runs.nxs").stat().st_size,
            "table_bytes": (d / "runs.nxdbp").stat().st_size,
            "answer_from_sheet_s": best(nxdb, "table", "eval", str(d / "runs.nxs"), ask),
            "answer_from_table_s": best(nxdb, "table", "eval", str(d / "runs.nxdbp"), ask)}


def views(nxdb: str, d: Path, rows: int) -> dict:
    """First open (reads the CSV, keeps a copy) and second open of a view."""
    rng = random.Random(2)
    with open(d / "ops.csv", "w", encoding="utf-8") as f:
        f.write("Host,Latency (ms),Bytes,Ok\n")
        for i in range(rows):
            f.write(f"host{i % 50},{rng.randint(100, 99999) / 100},{rng.randint(0, 10**9)},{'true' if i % 7 else 'false'}\n")
    run(nxdb, "view", "new", str(d / "ops.csv"), str(d / "ops.nxs"))
    check = ("view", "check", str(d / "ops.nxs"))
    out = {"rows": rows, "csv_bytes": (d / "ops.csv").stat().st_size, "first_open_s": round(run(nxdb, *check)[1], 3)}
    out["second_open_s"] = best(nxdb, *check)
    out["without_copy_s"] = best(nxdb, *check, "--no-cache")
    out["copy_bytes"] = (d / "ops.nxs.cache.nxdbp").stat().st_size
    return out


def numbers(nxdb: str, d: Path, model: str | None, n: int) -> dict:
    """Questions about one number each, on two stores that learned the same table in two ways."""
    rng = random.Random(3)
    table = [[f"machine{i}", *(f"{rng.randint(100, 9999) / 10}({rng.randint(2, 9)})" for _ in QUANTITIES)] for i in range(80)]
    names = [q for q, _ in QUANTITIES]
    lines = "".join("| " + " | ".join(r) + " |\n" for r in table)
    dashes = "| " + " | ".join(["---"] * (len(names) + 1)) + " |\n"
    types = "".join(f"{q} : Number {u}\n" for q, u in QUANTITIES)
    (d / "bench.nxs").write_text(f"sheet Bench\n{types}\n| Host | {' | '.join(names)} |\n{dashes}{lines}", encoding="utf-8")
    # What a document converter makes of a spreadsheet: a Markdown table with the units in its header line.
    head = " | ".join(f"{q} ({u})" for q, u in QUANTITIES)
    (d / "bench.md").write_text(f"# Bench\n\n| Host | {head} |\n{dashes}{lines}", encoding="utf-8")
    corpus = [{"id": i, "l1": a, "l2": b, "l3": c, "shard": f"{a}/{b}/{c}/s000", "text": t} for i, (a, b, c, t) in
              enumerate([("food", "bread", "rye", "A page about bread."), ("notes", "weather", "rain", "A page about rain.")])]
    (d / "c.jsonl").write_text("".join(json.dumps(x) + "\n" for x in corpus), encoding="utf-8")
    llm = None
    if model:
        from llama_cpp import Llama  # imported only when asked for
        llm = Llama(model_path=model, n_ctx=8192, n_threads=4, seed=0, verbose=False)
    asked = [(r[0], q, r[1 + j], u) for r in table for j, (q, u) in enumerate(QUANTITIES)]
    asked = rng.sample(asked, n)
    out: dict = {"questions": n, "model": Path(model).name if model else None}
    for way, file in (("sentences", "bench.nxs"), ("markdown_table", "bench.md")):
        store = str(d / f"store-{way}")
        run(nxdb, "store", "build", str(d / "c.jsonl"), store)
        run(nxdb, "store", "import", store, str(d / file), "--leaf", "bench/runs", "--chunk-chars", "1000")
        seen = {"context_has_number": 0, "context_line_has_all": 0, "model_number": 0, "model_number_and_unit": 0, "model_all": 0}
        chars = 0
        for host, q, value, unit in asked:
            question = f"What is the {q.lower()} of {host}?"
            text, _ = run(nxdb, "compose", store, question, "--render", "--budget", "512")
            chars += len(text)
            plain = value.split("(")[0]
            hit = [s for s in re.split(r"\n|(?<=\.) ", text) if re.search(rf"\b{host}\b", s) and value in s]
            seen["context_has_number"] += bool(hit)
            full = f"{q} = {value}{'' if unit == '%' else ' '}{unit}"
            seen["context_line_has_all"] += any(full in s for s in hit)
            if llm:
                ask = (f"{text}\n\nQuestion: {question} Answer with the number exactly as written, with its uncertainty "
                       "in brackets if it has one, and its unit. Answer with nothing else.")
                r = llm.create_chat_completion([{"role": "user", "content": ask}], temperature=0, max_tokens=32)
                a = r["choices"][0]["message"]["content"]
                right = re.search(rf"(?<![\d.]){re.escape(plain)}(?!\d)", a) is not None
                has_unit = re.search(rf"[\d) ]{re.escape(unit)}(?![\w/])", a) is not None
                seen["model_number"] += right
                seen["model_number_and_unit"] += right and has_unit
                seen["model_all"] += right and has_unit and value in a
        if not llm:
            seen = {k: v for k, v in seen.items() if k.startswith("context")}
        out[way] = {**seen, "mean_context_chars": round(chars / n)}
    return out


def main() -> int:
    """Run the three measurements and print them."""
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--nxdb", required=True, help="the nxdb program (release build)")
    p.add_argument("--rows", type=int, default=1_000_000, help="rows of the CSV file (default 1000000)")
    p.add_argument("--questions", type=int, default=100, help="questions about numbers, 1..400 (default 100)")
    p.add_argument("--model", help="a GGUF chat model that answers the questions")
    p.add_argument("--only", choices=["stored", "views", "numbers"], help="run one part")
    a = p.parse_args()
    if not (1 <= a.rows <= 10_000_000 and 1 <= a.questions <= 400):
        p.error("--rows takes 1..10000000, --questions 1..400")
    nxdb = str(Path(a.nxdb).resolve(strict=True))
    out = {}
    with tempfile.TemporaryDirectory(prefix="nxdb-tables-") as t:
        for name, job in (("stored", lambda d: stored(nxdb, d)), ("views", lambda d: views(nxdb, d, a.rows)),
                          ("numbers", lambda d: numbers(nxdb, d, a.model, a.questions))):
            if a.only in (None, name):
                d = Path(t) / name
                d.mkdir()
                out[name] = job(d)
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())

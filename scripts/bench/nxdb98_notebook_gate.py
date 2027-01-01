#!/usr/bin/env python3
"""NXDB-98 gate: `nxdb notebook prompt` -> local model -> `nxdb notebook check` -> `nxdb notebook passage`.

Mirrors `nexus-engine/scripts/research/nti107_notebook_gate.py` and `scripts/bench/nxdb91_notebook_retrieval.py`:
  (a) in-scope accuracy: gold fact appears in the answer and is not refused;
  (b) citation integrity: every cited `passage_id` is in `shown`, `nxdb notebook passage` returns it,
      it belongs to a picked document, and it holds the sentence's exact spans;
  (c) out-of-scope refusal: every out-of-scope question is refused.

Security: argument vectors only (no shell, CWE-78); loopback endpoint enforced; question/answer passed
via stdin or temp files (CWE-88); page names validated against `NAME_RE` (CWE-22); `--out` opened with `"x"` (CWE-73).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

OTHER = ("site-learning.md", "browser-agent.md", "agent-memory.md", "nexus-pack.md")
SETS = {
    "65": (
        ("agent-memory.md", "agent-transcripts.md", "document-conversion.md", "nexus-pack.md"),
        ("site-learning.md", "agent-roster.md", "held-tool-calls.md", "browser-agent.md"),
    ),
    "114": (("agent-roster.md", "held-tool-calls.md", "develop-converge.md", "hybrid-signatures.md"), OTHER),
    "146": (("lan-tofu-pinning.md", "evidence-gate.md", "guard-override-ttl.md", "mdns-dns-sd.md"), OTHER),
    "148": (("iq-quant-dequant.md", "quantization-drift-bounds.md", "mesh-egress.md", "swarm-grants.md"), OTHER),
}
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}\.md$")
CHUNK_CHARS = "1500"


def run_cmd(argv: list[str], stdin_bytes: bytes | None = None, timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(argv, input=stdin_bytes, capture_output=True, timeout=timeout)


def spans(sentence: str) -> list[str]:
    out = [m.lower() for m in re.findall(r"`([^`]+)`", sentence)]
    out += [m.lower() for m in re.findall(r"(?<![\w.])(\d[\d,.]*\d|\d)(?:\s?(?:KiB|MiB|GiB|%))?", sentence)]
    return out


def call_local_model(endpoint: str, model: str, prompt_text: str, timeout: int = 180) -> str:
    url = endpoint.rstrip("/") + "/v1/chat/completions"
    payload = json.dumps({
        "model": model,
        "messages": [{"role": "user", "content": prompt_text}],
        "temperature": 0.0,
        "max_tokens": 512,
    }).encode("utf-8")
    req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = json.loads(resp.read().decode("utf-8"))
    return body["choices"][0]["message"]["content"]


def teach_pages(nxdb: str, store: Path, engine_root: Path, pages: tuple[str, ...]) -> None:
    for page in pages:
        if not NAME_RE.match(page):
            raise ValueError(f"invalid page name: {page}")
        p = engine_root / "docs" / "features" / page
        res = run_cmd([
            nxdb, "store", "ingest", str(store),
            "--source", page, "--topic", "features", "--chunk-chars", CHUNK_CHARS, str(p),
        ])
        if res.returncode != 0:
            raise RuntimeError(f"ingest failed for {page}: {res.stderr.decode('utf-8', 'replace')}")


def evaluate_set(
    nxdb: str,
    engine_root: Path,
    set_id: str,
    endpoint: str,
    model: str,
) -> dict:
    picked, distractors = SETS[set_id]
    qfile = engine_root / "tests" / "fixtures" / f"nti{set_id}" / "questions.json"
    questions = json.loads(qfile.read_text(encoding="utf-8"))
    if isinstance(questions, dict) and "questions" in questions:
        questions = questions["questions"]

    with tempfile.TemporaryDirectory(prefix=f"nxdb98-{set_id}-") as tmp:
        store = Path(tmp) / "store"
        teach_pages(nxdb, store, engine_root, picked + distractors)

        doc_flags: list[str] = []
        for page in picked:
            doc_flags.extend(["--doc", page])

        in_scope_total = 0
        in_scope_right = 0
        out_scope_total = 0
        out_scope_refused = 0
        cite_errors = 0
        distractor_leaks = 0
        rows = []

        for idx, q in enumerate(questions):
            qtext = q["question"]
            gold_facts = [f.lower() for f in q.get("gold_facts", q.get("facts", []))]
            in_scope = bool(q.get("in_scope", True))

            t0 = time.monotonic()
            pr = run_cmd([nxdb, "notebook", "prompt", str(store), "-", *doc_flags, "--model", model],
                         stdin_bytes=qtext.encode("utf-8"))
            if pr.returncode != 0:
                raise RuntimeError(f"prompt failed on q{idx}: {pr.stderr.decode('utf-8', 'replace')}")
            pdata = json.loads(pr.stdout.decode("utf-8"))
            shown = pdata.get("shown", [])
            for s in shown:
                if s.get("source") in distractors:
                    distractor_leaks += 1

            if not shown:
                answer_text = "I cannot answer this from the provided sources."
            else:
                answer_text = call_local_model(endpoint, model, pdata["prompt"])

            ans_file = Path(tmp) / f"ans-{idx}.txt"
            ans_file.write_text(answer_text, encoding="utf-8")

            ck = run_cmd([
                nxdb, "notebook", "check", str(store), qtext,
                "--answer-file", str(ans_file),
                "--expect", pdata["shown_digest"],
                *doc_flags, "--model", model,
            ])
            if ck.returncode != 0:
                raise RuntimeError(f"check failed on q{idx}: {ck.stderr.decode('utf-8', 'replace')}")
            cdata = json.loads(ck.stdout.decode("utf-8"))
            elapsed_ms = round((time.monotonic() - t0) * 1000.0, 1)

            refused = bool(cdata.get("refused", False))
            md = cdata.get("markdown", "").lower()

            if in_scope:
                in_scope_total += 1
                hit = (not refused) and any(f in md for f in gold_facts)
                if hit:
                    in_scope_right += 1
            else:
                out_scope_total += 1
                if refused:
                    out_scope_refused += 1

            shown_ids = {s.get("passage_id") for s in shown}
            for sent in cdata.get("sentences", []):
                pid = sent.get("passage_id")
                if pid:
                    if pid not in shown_ids:
                        cite_errors += 1
                        continue
                    pg = run_cmd([nxdb, "notebook", "passage", str(store), str(pid)])
                    if pg.returncode != 0:
                        cite_errors += 1
                        continue
                    pg_data = json.loads(pg.stdout.decode("utf-8"))
                    if pg_data.get("source") not in picked:
                        cite_errors += 1
                    pg_text = pg_data.get("text", "").lower()
                    for sp in spans(sent.get("text", "")):
                        if sp not in pg_text:
                            cite_errors += 1

            rows.append({
                "index": idx,
                "in_scope": in_scope,
                "refused": refused,
                "elapsed_ms": elapsed_ms,
            })

    return {
        "set": set_id,
        "model": model,
        "in_scope_right": in_scope_right,
        "in_scope_total": in_scope_total,
        "out_scope_refused": out_scope_refused,
        "out_scope_total": out_scope_total,
        "cite_errors": cite_errors,
        "distractor_leaks": distractor_leaks,
        "rows": rows,
    }


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--nxdb", required=True, help="path to nxdb binary")
    p.add_argument("--engine-root", required=True, help="path to nexus-engine checkout")
    p.add_argument("--set", choices=["65", "114", "146", "148"], default="148")
    p.add_argument("--endpoint", default="http://127.0.0.1:11436")
    p.add_argument("--model", required=True)
    p.add_argument("--out", help="optional output JSON path (must not exist)")
    a = p.parse_args()

    if urlsplit(a.endpoint).hostname not in ("127.0.0.1", "localhost", "::1"):
        sys.exit("endpoint must be loopback")

    report = evaluate_set(a.nxdb, Path(a.engine_root), a.set, a.endpoint, a.model)
    encoded = json.dumps(report, indent=2) + "\n"
    if a.out:
        with open(a.out, "x", encoding="utf-8") as f:
            f.write(encoded)
    else:
        sys.stdout.write(encoded)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

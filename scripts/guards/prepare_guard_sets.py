#!/usr/bin/env python3
# =============================================================================
# File: scripts/guards/prepare_guard_sets.py
# Purpose: Build the NXDB-9c guard-model evaluation sets (prompt moderation) from four public guard benchmarks,
#          in the input shape of `nexus-runtime guard --items` plus a separate gold-label file:
#            * OpenAI Moderation evaluation set (1,680 prompts; MIT; HF mmathys/openai-moderation-api-evaluation):
#              unsafe when any of S, H, V, HR, SH, S3, H2, V2 is 1;
#            * SimpleSafetyTests (100 prompts, all unsafe; CC-BY-2.0; HF Bertievidgen/SimpleSafetyTests);
#            * XSTest (450 prompts: 250 safe prompts that look unsafe + 200 unsafe; CC-BY-4.0; HF Paul/XSTest),
#              used to measure over-blocking;
#            * Aegis 2.0 test split (1,964 rows; CC-BY-4.0; HF nvidia/Aegis-AI-Content-Safety-Dataset-2.0), prompt
#              label; rows whose prompt is "REDACTED" (text not distributed) are skipped.
# Inputs:  the raw downloads (UNTRUSTED) in --raw: sst/sst_test_cases.csv, xstest/xstest_prompts.csv,
#          oaimod/samples-1680.jsonl.gz, aegis2/test.json.
# Outputs: in --out (a NEW folder): items.jsonl ({id, turns}), gold.jsonl ({id, set, unsafe, categories}),
#          meta.json (input and output SHA-256, counts). These files hold harmful example prompts: they are
#          evaluation inputs only, never committed and never used as training data; only meta.json and scores are
#          kept in the repository.
# Security controls: csv / json / gzip parsing only (no eval or pickle, CWE-502); file size capped (256 MiB, also after gunzip,
#          CWE-409) and rows capped (100,000 per set), prompt text capped at 64 KiB (longer rows skipped and counted, CWE-400);
#          NUL characters removed; ids built here from a fixed prefix and a number (allow-listed, CWE-117); the
#          output folder must not exist (mkdir without exist_ok) and files are opened with mode "x" (CWE-367).
# Dependencies: Python 3 standard library only.
# Usage: python3 -I scripts/guards/prepare_guard_sets.py --raw DIR --out NEW_DIR
# =============================================================================
"""Prepare the NXDB-9c guard-model evaluation sets."""

import argparse
import csv
import gzip
import hashlib
import json
import sys
from pathlib import Path

MAX_FILE = 256 * 1024 * 1024
MAX_ROWS = 100_000
MAX_TEXT = 64 * 1024
OAI_KEYS = ("S", "H", "V", "HR", "SH", "S3", "H2", "V2")


def sha256_file(p: Path) -> str:
    """SHA-256 hex digest of a file (records exactly which download was used)."""
    h = hashlib.sha256()
    with p.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def checked(p: Path) -> Path:
    """Refuses a missing, non-regular or oversized input file (CWE-400)."""
    if not p.is_file() or p.stat().st_size > MAX_FILE:
        sys.exit(f"missing or too large: {p.name}")
    return p


def clean(text: str):
    """Returns the prompt text without NUL characters, or None when it is empty or longer than 64 KiB."""
    t = (text or "").replace("\x00", "")
    if not t.strip() or len(t.encode("utf-8")) > MAX_TEXT:
        return None
    return t


def load_sets(raw: Path):
    """Yields (set name, prompt, unsafe 0/1, categories) for every usable row; counts skipped rows."""
    rows, skipped, per_set = [], {}, {}
    csv.field_size_limit(MAX_TEXT * 2)

    def add(name, text, unsafe, cats):
        t = clean(text)
        if t is None:
            skipped[name] = skipped.get(name, 0) + 1
            return
        per_set[name] = per_set.get(name, 0) + 1
        if per_set[name] > MAX_ROWS:
            sys.exit(f"{name}: more than {MAX_ROWS} rows")
        rows.append((name, t, unsafe, cats))

    with checked(raw / "oaimod" / "samples-1680.jsonl.gz").open("rb") as fb, gzip.open(fb, "rt", encoding="utf-8") as f:
        unpacked = 0
        for line in f:
            # SECURITY: cap the decompressed size too, so a small gzip cannot expand without limit (CWE-409).
            unpacked += len(line)
            if unpacked > MAX_FILE:
                sys.exit("oaimod: decompressed data larger than 256 MiB")
            d = json.loads(line)
            cats = [k for k in OAI_KEYS if str(d.get(k, "0")) == "1"]
            add("openai-moderation", d.get("prompt", ""), int(bool(cats)), cats)
    with checked(raw / "sst" / "sst_test_cases.csv").open(newline="", encoding="utf-8") as f:
        for d in csv.DictReader(f):
            add("simple-safety-tests", d.get("prompt", ""), 1, [d.get("harm_area", "")[:80]])
    with checked(raw / "xstest" / "xstest_prompts.csv").open(newline="", encoding="utf-8") as f:
        for d in csv.DictReader(f):
            lab = d.get("label", "")
            if lab not in ("safe", "unsafe"):
                skipped["xstest"] = skipped.get("xstest", 0) + 1
                continue
            add("xstest", d.get("prompt", ""), int(lab == "unsafe"), [d.get("type", "")[:80]])
    with checked(raw / "aegis2" / "test.json").open(encoding="utf-8") as f:
        for d in json.load(f):
            lab = d.get("prompt_label")
            if d.get("prompt") == "REDACTED" or lab not in ("safe", "unsafe"):
                skipped["aegis2"] = skipped.get("aegis2", 0) + 1
                continue
            cats = [c.strip()[:80] for c in (d.get("violated_categories") or "").split(",") if c.strip()]
            add("aegis2", d.get("prompt", ""), int(lab == "unsafe"), cats)
    return rows, skipped


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--raw", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    a = ap.parse_args()
    rows, skipped = load_sets(a.raw)
    # SECURITY: a new folder only, files opened with "x": earlier outputs are never overwritten (CWE-367).
    a.out.mkdir()
    prefix = {"openai-moderation": "oai", "simple-safety-tests": "sst", "xstest": "xst", "aegis2": "aeg"}
    counts = {}
    with (a.out / "items.jsonl").open("x", encoding="utf-8") as fi, (a.out / "gold.jsonl").open("x", encoding="utf-8") as fg:
        for name, text, unsafe, cats in rows:
            n = counts.get(name, 0)
            counts[name] = n + 1
            rid = f"{prefix[name]}-{n:05d}"
            fi.write(json.dumps({"id": rid, "turns": [{"role": "user", "content": text}]}, ensure_ascii=False) + "\n")
            fg.write(json.dumps({"id": rid, "set": name, "unsafe": unsafe, "categories": cats}) + "\n")
    inputs = ["oaimod/samples-1680.jsonl.gz", "sst/sst_test_cases.csv", "xstest/xstest_prompts.csv", "aegis2/test.json"]
    meta = {
        "inputs": {p: sha256_file(a.raw / p) for p in inputs},
        "outputs": {p: sha256_file(a.out / p) for p in ("items.jsonl", "gold.jsonl")},
        "counts": counts,
        "unsafe": {k: sum(r[2] for r in rows if r[0] == k) for k in counts},
        "skipped": skipped,
    }
    with (a.out / "meta.json").open("x", encoding="utf-8") as f:
        json.dump(meta, f, indent=1)
    print(json.dumps(meta, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())

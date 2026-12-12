#!/usr/bin/env python3
# =============================================================================
# File: scripts/bench/nxdb34_score.py
# Purpose: Scores the NXDB-34 head-to-head (NXDB vs catdb, docs/roadmap/NXDB-ARCHITECTURE-PLAN.md): reads the
#          per-question output of `nxdb compose-batch` and of nexus-engine's `nxdb34_catdb query` for the same
#          known-item and topical question files and prints one JSON report with, per system and set:
#            hit rate (known: the target document is in the context; topical: a context document comes from the
#            question's topic) with a Wilson 95 % interval, leaf precision (share of context documents from the
#            target topic), latency mean / p50 / p95, context characters, and for NXDB partitions and bytes read.
# Inputs:  local JSON-lines files written by the two tools and by scripts/bench/prepare_dbpedia.py (trusted bench
#          data, still parsed defensively: JSON only, size caps, ids matched as strings).
# Outputs: JSON on stdout. No document text is printed.
# Security: json.loads only (CWE-502); files capped at 256 MiB and 1,000,000 lines (CWE-400); no shell, no network.
# Dependencies: Python 3 standard library only.
# Usage:
#   python3 -I scripts/bench/nxdb34_score.py --eval-known K.jsonl --eval-topical T.jsonl \
#       --run NAME:SYSTEM:SET:FILE [--run ...]
#   SYSTEM is nxdb or catdb, SET is known or topical.
# =============================================================================
"""Score NXDB and catdb answers to the same questions (NXDB-34)."""

import argparse
import json
import math
import sys

MAX_BYTES = 256 << 20
MAX_LINES = 1_000_000


def read_jsonl(path):
    """Reads a JSON-lines file with size and line caps.

    Args:
        path: local file path (str).
    Returns:
        list of dicts.
    Raises:
        SystemExit on oversize files or invalid lines (fail closed).
    """
    out = []
    with open(path, "rb") as f:
        data = f.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        sys.exit(f"{path}: larger than {MAX_BYTES} bytes")
    for i, line in enumerate(data.splitlines()):
        if i >= MAX_LINES:
            sys.exit(f"{path}: more than {MAX_LINES} lines")
        if not line.strip():
            continue
        try:
            # SECURITY: JSON only, never pickle / eval (CWE-502).
            out.append(json.loads(line))
        except ValueError:
            sys.exit(f"{path}: line {i + 1} is not JSON")
    return out


def wilson(k, n, z=1.959964):
    """Wilson score interval for k successes in n trials (returns low, high as fractions)."""
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def pct(v, p):
    """Nearest-rank percentile of a list (same rule as the Rust tools: round((n - 1) * p))."""
    if not v:
        return 0.0
    s = sorted(v)
    return s[round((len(s) - 1) * p)]


def leaf_of_shard(shard):
    """`Place/Stream/River/s000` -> `place/stream/river` (lowercase, three levels)."""
    return "/".join(shard.split("/")[:3]).lower()


def normalise(system, row):
    """Maps one tool output line to (docs, leaves, ms, chars, extra).

    NXDB `sources` look like `nxdb:<shard>#<doc>`; catdb gives `docs` and lowercase `categories`.
    """
    if system == "nxdb":
        docs, leaves = [], []
        for s in row.get("sources", []):
            body = s[len("nxdb:"):] if s.startswith("nxdb:") else s
            shard, _, doc = body.rpartition("#")
            docs.append(int(doc) if doc.isdigit() else -1)
            leaves.append(leaf_of_shard(shard))
        extra = {"partitions_read": row.get("partitions_read", 0), "bytes_read": row.get("bytes_read", 0),
                 "tokens": row.get("tokens", 0), "path": row.get("path", "")}
        return docs, leaves, float(row.get("compose_ms", 0.0)), len(row.get("render", "")), extra
    docs = [int(d) for d in row.get("docs", [])]
    leaves = [c.lower() for c in row.get("categories", [])]
    return docs, leaves, float(row.get("ms", 0.0)), int(row.get("context_chars", 0)), {}


def score(system, kind, rows, targets):
    """Scores one run against its targets.

    Args:
        system: "nxdb" or "catdb"; kind: "known" or "topical".
        rows: tool output lines; targets: id -> target (doc id int for known, leaf str for topical).
    Returns:
        dict of metrics.
    """
    hits, prec, ms, chars, errors, missing = 0, [], [], [], 0, 0
    parts, bread, paths = [], [], {}
    seen = set()
    for r in rows:
        qid = str(r.get("id"))
        if qid not in targets or qid in seen:
            continue
        seen.add(qid)
        if "error" in r:
            errors += 1
            continue
        docs, leaves, t, c, extra = normalise(system, r)
        ms.append(t)
        chars.append(c)
        if extra:
            parts.append(extra["partitions_read"])
            bread.append(extra["bytes_read"])
            paths[extra["path"]] = paths.get(extra["path"], 0) + 1
        tgt = targets[qid]
        if kind == "known":
            hits += int(tgt in docs)
            want = None
        else:
            want = tgt.lower()
            hits += int(want in leaves)
        if kind == "topical" and leaves:
            prec.append(sum(1 for lf in leaves if lf == want) / len(leaves))
    missing = len(targets) - len(seen)
    n = len(seen)
    lo, hi = wilson(hits, n)
    out = {
        "system": system, "set": kind, "questions": n, "missing": missing, "errors": errors,
        "hit": hits, "hit_rate": hits / n if n else 0.0, "hit_ci95": [lo, hi],
        "ms_mean": sum(ms) / len(ms) if ms else 0.0, "ms_p50": pct(ms, 0.5), "ms_p95": pct(ms, 0.95),
        "context_chars_mean": sum(chars) / len(chars) if chars else 0.0,
    }
    if kind == "topical":
        out["leaf_precision_mean"] = sum(prec) / len(prec) if prec else 0.0
    if parts:
        out["partitions_read_mean"] = sum(parts) / len(parts)
        out["kb_read_mean"] = sum(bread) / len(bread) / 1024
        out["paths"] = paths
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--eval-known", required=True)
    ap.add_argument("--eval-topical", required=True)
    ap.add_argument("--run", action="append", required=True, help="NAME:SYSTEM:SET:FILE")
    a = ap.parse_args()
    known = {str(r["id"]): int(r["target_doc"]) for r in read_jsonl(a.eval_known)}
    topical = {str(r["id"]): str(r["target_leaf"]) for r in read_jsonl(a.eval_topical)}
    report = {}
    for spec in a.run:
        parts = spec.split(":", 3)
        if len(parts) != 4 or parts[1] not in ("nxdb", "catdb") or parts[2] not in ("known", "topical"):
            sys.exit(f"bad --run {spec!r}: want NAME:nxdb|catdb:known|topical:FILE")
        name, system, kind, path = parts
        report[name] = score(system, kind, read_jsonl(path), known if kind == "known" else topical)
    print(json.dumps(report, indent=1))


if __name__ == "__main__":
    main()

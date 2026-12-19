#!/usr/bin/env python3
"""NXDB-54 bench: `nxdb roles` against `nexus-catdb roles` on the same agency-agents roster and task sets.

Purpose: the done-when check of plan row NXDB-54 ("same role picks as catdb, measured"). Both tools import the
same roster folder, then every task of every set is picked in both modes (search, tree) by both tools; the script
compares the picked division and the ordered slug list per task, the eval scores, import time, store bytes and
per-pick wall time (one process per pick for both tools, so start-up cost is in both numbers).

Inputs (all local, read-only): the two release binaries, a roster folder, JSONL task files of {"task","division"}.
Output: one JSON summary on stdout (or --out FILE, created new). No network, no shell (subprocess lists only).

Security: tasks are passed as one argv element (no shell, CWE-78); work happens in a fresh mkdtemp folder; the
script never deletes anything outside that folder.
"""

import argparse
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time


def run(cmd):
    """Run one command (list form, no shell) and return (parsed JSON stdout, wall seconds). Raises on failure."""
    t = time.perf_counter()
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    dt = time.perf_counter() - t
    if p.returncode != 0:
        raise SystemExit(f"command failed ({p.returncode}): {cmd[:4]} ... {p.stderr[-400:]}")
    return json.loads(p.stdout), dt


def du(path):
    """Total bytes of a file or folder."""
    if os.path.isfile(path):
        return os.path.getsize(path)
    return sum(os.path.getsize(os.path.join(r, f)) for r, _, fs in os.walk(path) for f in fs)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--nxdb", required=True)
    ap.add_argument("--catdb", required=True)
    ap.add_argument("--roster", required=True, help="agency-agents folder (third_party/agency-agents)")
    ap.add_argument("--tasks", action="append", required=True, help="JSONL task file; repeat for more sets")
    ap.add_argument("--out")
    a = ap.parse_args()

    work = tempfile.mkdtemp(prefix="nxdb54-")
    nx_store, cd_db = os.path.join(work, "nx-roles"), os.path.join(work, "roles.catdb")
    nx_imp, nx_t = run([a.nxdb, "roles", "import", a.roster, nx_store, "--upstream", "agency-agents"])
    cd_imp, cd_t = run([a.catdb, "--db", cd_db, "roles", "import", "--from", a.roster])
    out = {
        "import": {
            "nxdb": {"s": round(nx_t, 3), "imported": nx_imp["imported"], "bytes": du(nx_store)},
            "catdb": {"s": round(cd_t, 3), "imported": cd_imp.get("imported"), "bytes": du(cd_db)},
        },
        "sets": {},
    }
    for path in a.tasks:
        rows = [json.loads(line) for line in open(path, encoding="utf-8") if line.strip()]
        name = os.path.basename(path)
        for mode in ("search", "tree"):
            ev_nx, _ = run([a.nxdb, "roles", "eval", nx_store, path, "--mode", mode])
            ev_cd, _ = run([a.catdb, "--db", cd_db, "roles", "eval", "--tasks", path, "--mode", mode])
            same_div = same_slugs = 0
            t_nx, t_cd, diffs = [], [], []
            for i, r in enumerate(rows):
                pn, dn = run([a.nxdb, "roles", "pick", nx_store, r["task"], "--mode", mode])
                pc, dc = run([a.catdb, "--db", cd_db, "roles", "pick", r["task"], "--mode", mode])
                t_nx.append(dn)
                t_cd.append(dc)
                sn = [p["slug"] for p in pn["picks"]]
                sc = [p["slug"] for p in pc["picks"]]
                same_div += pn["division"] == pc["division"]
                same_slugs += sn == sc
                if sn != sc and len(diffs) < 10:
                    diffs.append({"line": i + 1, "nxdb": sn, "catdb": sc})
            out["sets"][f"{name}:{mode}"] = {
                "n": len(rows),
                "nxdb": {k: ev_nx[k] for k in ("accuracy", "correct", "in_suggestions")},
                "catdb": {k: ev_cd[k] for k in ("accuracy", "correct", "in_suggestions")},
                "same_division": same_div,
                "same_slug_list": same_slugs,
                "pick_ms_p50": {
                    "nxdb": round(statistics.median(t_nx) * 1e3, 2),
                    "catdb": round(statistics.median(t_cd) * 1e3, 2),
                },
                "first_diffs": diffs,
            }
    text = json.dumps(out, indent=2)
    if a.out:
        # SECURITY: create a new file only (no overwrite of an existing path, CWE-73).
        with open(a.out, "x", encoding="utf-8") as f:
            f.write(text + "\n")
    print(text)
    print(f"work folder: {work}", file=sys.stderr)


if __name__ == "__main__":
    main()

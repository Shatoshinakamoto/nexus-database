#!/usr/bin/env python3
# =============================================================================
# File: scripts/bench/nxdb56_tiers.py
# Purpose: NXDB-56 bench: builds a 60-topic, 3,600-document store (60 partitions), runs 150 two-word queries that
#          touch only 5 topics (counted by `nxdb store query` because the store has tiers), plans and applies the
#          use-based moves (hot -> warm), checks that 40 answers are identical before and after, seals every
#          partition into an archive, detaches it, refuses a copy with one flipped bit, re-attaches the good copy
#          and verifies. Prints bytes per tier, moves, timings and the wear ledger.
# Inputs:  argv: nxdb binary, output JSON path. Synthetic corpus only.
# Outputs: JSON (numbers only) on stdout and in the output file; temp folders are removed.
# Security: no shell (argv lists, CWE-78); json.loads only (CWE-502); everything stays in a mkdtemp folder.
#           Run with `python3 -I`.
# Dependencies: Python 3 standard library only.
# Limits: in the cloud every tier is a folder on one disk, so latency cannot show the drive gain; that is
#         PC check NXDB-PC-17 (hot on NVMe, warm on HDD).
# Usage: python3 -I scripts/bench/nxdb56_tiers.py target/release/nxdb /tmp/nxdb56.json
# =============================================================================
"""NXDB-56 bench: use-based tiers on a skewed workload (cloud: tiers are folders on one disk)."""
import json, os, subprocess, sys, time, random, tempfile, shutil, statistics
NX, OUT = sys.argv[1], sys.argv[2]
random.seed(56)
tmp = tempfile.mkdtemp(); corpus = os.path.join(tmp, "c.jsonl")
W = "alpha beta gamma delta epsilon zeta eta theta iota kappa lambda mu nu xi omicron pi rho sigma tau upsilon".split()
topics = [f"t{i:02d}" for i in range(60)]
with open(corpus, "w") as f:
    n = 0
    for t in topics:
        for j in range(60):
            text = f"{t}word{j % 7} " + " ".join(random.choice(W) + t for _ in range(60))
            f.write(json.dumps({"id": n, "l1": "Root", "l2": t[:2], "l3": t, "shard": f"Root/{t[:2]}/{t}/s000", "text": text}) + "\n"); n += 1
st = os.path.join(tmp, "store"); run = lambda *a: json.loads(subprocess.run([NX, *a], check=True, capture_output=True, text=True).stdout)
run("store", "build", corpus, st)
def size(d): return sum(os.path.getsize(os.path.join(r, x)) for r, _, fs in os.walk(d) for x in fs)
parts_before = size(os.path.join(st, "parts"))
hot_topics = topics[:5]
qs = [(lambda t: f"{t}word{random.randrange(7)} {random.choice(W)}{t}")(random.choice(hot_topics)) for _ in range(150)]
def answers():
    out, lat = [], []
    for q in qs[:40]:
        t = time.perf_counter(); r = run("store", "query", st, q, "--limit", "5"); lat.append((time.perf_counter() - t) * 1e3)
        out.append([h.get("id") for h in r.get("hits", r.get("results", []))])
    return out, statistics.median(lat)
a0, l0 = answers()
warm, arch = os.path.join(tmp, "warm"), os.path.join(tmp, "arch")
run("store", "tiers", st, "init", "--warm", warm, "--archive", arch, "--warm-after", "100", "--archive-after", "0", "--promote-uses", "2")
for q in qs: run("store", "query", st, q, "--limit", "5")
ledger = os.path.join(tmp, "wear.json")
plan = run("store", "tiers", st, "plan")
t = time.perf_counter(); ap = run("store", "tiers", st, "apply", "--wear-ledger", ledger); t_apply = time.perf_counter() - t
a1, l1 = answers()
hot_after = size(os.path.join(st, "parts")); warm_bytes = size(warm)
# seal everything warm into an archive, detach, re-attach, tamper
t = time.perf_counter(); sealed = run("store", "tiers", st, "move", "--all", "--to", "archive", "--wear-ledger", ledger); t_seal = time.perf_counter() - t
stat = run("store", "tiers", st, "status")
arch_files = [os.path.join(r, x) for r, _, fs in os.walk(arch) for x in fs if x.endswith(".nxar")]
off = os.path.join(tmp, "offline"); os.makedirs(off)
name = os.path.basename(arch_files[0]); run("store", "tiers", st, "detach", name, "--to", off)
bad = os.path.join(tmp, "bad.nxar"); shutil.copy(os.path.join(off, name), bad)
b = bytearray(open(bad, "rb").read()); b[len(b) // 3] ^= 1; open(bad, "wb").write(b)
tam = subprocess.run([NX, "store", "tiers", st, "attach", bad], capture_output=True, text=True)
t = time.perf_counter(); att = run("store", "tiers", st, "attach", os.path.join(off, name)); t_att = time.perf_counter() - t
ver = run("store", "tiers", st, "verify")
res = {"partitions_bytes_before": parts_before, "queries_counted": len(qs), "hot_topics": 5, "topics": 60,
       "moves_done": sum(1 for m in ap.get("moves", []) if m.get("done")), "apply_s": round(t_apply, 3),
       "hot_bytes_after": hot_after, "warm_bytes_after": warm_bytes,
       "answers_identical_after_demote": a0 == a1, "query_ms_p50_before": round(l0, 2), "query_ms_p50_after": round(l1, 2),
       "seal_all_s": round(t_seal, 3), "archive_bytes": os.path.getsize(os.path.join(off, name)),
       "attach_verify_s": round(t_att, 3), "tampered_attach_refused": tam.returncode != 0,
       "verify_ok": ver, "wear_charged": json.load(open(ledger)) if os.path.exists(ledger) else None}
print(json.dumps(res, indent=1)); json.dump(res, open(OUT, "w"), indent=1); shutil.rmtree(tmp)

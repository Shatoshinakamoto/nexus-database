#!/usr/bin/env python3
# =============================================================================
# File: scripts/bench/nxdb55_lessons_vs_catdb.py
# Purpose: NXDB-55 head-to-head: the same experience-memory workload through `nxdb mcp --lessons STORE
#          --allow-write` and `nexus-catdb --db FILE mcp --allow-write` (same MCP tool names): N error shapes over six
#          tools, each failure recorded 3 times, a fix recorded for every shape, half verified (consolidated, raw
#          samples deleted), then every shape looked up again with a whitespace variant of its error. Prints and
#          writes per-call p50 / p99 latency, lookups that returned the fix, protocol errors and bytes on disk.
# Inputs:  argv: nxdb binary, nexus-catdb binary, output JSON path; env N (default 300). Synthetic error text only.
# Outputs: JSON (numbers only) on stdout and in the output file; temp folders are removed.
# Security: no shell (argv lists, CWE-78); json.loads only (CWE-502); servers are local stdio child processes; the
#           workload holds no secrets. Run with `python3 -I` (no user site, no cwd imports).
# Dependencies: Python 3 standard library only.
# Usage: N=300 python3 -I scripts/bench/nxdb55_lessons_vs_catdb.py target/release/nxdb \
#            ../nexus-engine/target/release/nexus-catdb /tmp/nxdb55.json
# =============================================================================
"""NXDB-55 bench: the same lesson workload through nxdb's and catdb's MCP lesson tools (stdio JSON-RPC)."""
import json, os, subprocess, sys, time, statistics, random, tempfile, shutil
NXDB, CATDB, OUT = sys.argv[1], sys.argv[2], sys.argv[3]
N = int(os.environ.get("N", "300"))
random.seed(55)
TOOLS = ["cargo", "pytest", "make", "npm", "git", "docker"]
WORDS = "alpha beta gamma delta epsilon zeta theta kappa lambda sigma omega vector buffer socket parser loader".split()

def shapes():
    out = []
    for i in range(N):
        t = TOOLS[i % len(TOOLS)]
        w = " ".join(random.sample(WORDS, 4))
        out.append((t, f"error[E{1000+i}]: cannot resolve {w} in module 'm{i}::core'"))
    return out

class Mcp:
    def __init__(self, cmd):
        self.p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1)
        self.i = 0
        self.rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "b", "version": "0"}})
        self.p.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
    def rpc(self, m, params):
        self.i += 1
        self.p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": self.i, "method": m, "params": params}) + "\n")
        self.p.stdin.flush()
        return json.loads(self.p.stdout.readline())
    def call(self, name, args):
        t = time.perf_counter(); r = self.rpc("tools/call", {"name": name, "arguments": args}); dt = time.perf_counter() - t
        res = r.get("result", {})
        body = res.get("structuredContent")
        if body is None and res.get("content"):
            try: body = json.loads(res["content"][0]["text"])
            except Exception: body = res["content"][0]["text"]
        return dt * 1e6, body, res.get("isError", False) or "error" in r
    def close(self):
        self.p.stdin.close(); self.p.wait(10)

def sig_of(body):
    if isinstance(body, dict):
        for k in ("signature",):
            if k in body: return body[k]
        for v in body.values():
            s = sig_of(v)
            if s: return s
    return None

def run(name, cmd, folder):
    m = Mcp(cmd); lat = {"record_failure": [], "record_fix": [], "verify": [], "lookup": []}; errs = 0; found = 0
    sh = shapes(); sigs = []
    for rep in range(3):
        for t, e in sh:
            dt, b, er = m.call("lesson_record_failure", {"tool": t, "error": e.replace("cannot", "cannot" if rep == 0 else "cannot")})
            lat["record_failure"].append(dt); errs += er
            if rep == 0: sigs.append(sig_of(b))
    for s in sigs:
        dt, b, er = m.call("lesson_record_fix", {"signature": s, "fix": "add the missing import and rebuild"}); lat["record_fix"].append(dt); errs += er
    for s in sigs[: N // 2]:
        dt, b, er = m.call("lesson_verify", {"signature": s}); lat["verify"].append(dt); errs += er
    for t, e in sh:
        dt, b, er = m.call("lesson_lookup", {"tool": t, "error": e.replace("cannot resolve", "cannot  resolve")}); lat["lookup"].append(dt); errs += er
        if "missing import" in json.dumps(b): found += 1
    m.close()
    size = sum(os.path.getsize(os.path.join(r, f)) for r, _, fs in os.walk(folder) for f in fs)
    q = lambda v, p: sorted(v)[min(len(v) - 1, int(p * len(v)))]
    return {"engine": name, "shapes": N, "errors": int(errs), "lookup_found": found,
            "bytes_on_disk": size,
            **{f"{k}_p50_us": round(statistics.median(v), 1) for k, v in lat.items()},
            **{f"{k}_p99_us": round(q(v, .99), 1) for k, v in lat.items()}}

tmp = tempfile.mkdtemp()
corpus = os.path.join(tmp, "c.jsonl")
with open(corpus, "w") as f:
    for i, (l3, t) in enumerate([("fruit", "red apple fruit"), ("river", "mountain river water")]):
        f.write(json.dumps({"id": i, "l1": "Base", "l2": "Things", "l3": l3, "shard": f"Base/Things/{l3}/s000", "text": t}) + "\n")
nx = os.path.join(tmp, "store")
subprocess.run([NXDB, "store", "build", corpus, nx], check=True, stdout=subprocess.DEVNULL)
base = sum(os.path.getsize(os.path.join(r, f)) for r, _, fs in os.walk(nx) for f in fs)
cdir = os.path.join(tmp, "cat"); os.makedirs(cdir)
res = [run("nxdb", [NXDB, "mcp", "--lessons", nx, "--allow-write"], nx),
       run("catdb", [CATDB, "--db", os.path.join(cdir, "l.catdb"), "mcp", "--allow-write"], cdir)]
res[0]["bytes_on_disk"] -= base
print(json.dumps(res, indent=1)); json.dump(res, open(OUT, "w"), indent=1)
shutil.rmtree(tmp)

#!/usr/bin/env python3
# =============================================================================
# File: scripts/research/nxdb58_30b_waits_study.py
# Purpose: NXDB-58.30b study (plan section 2.16): do small-sample wait estimators give fewer flaky steps than the
#          body's learned wait (nexus-embodb's p95 + 15 ms) for the same total waiting? Simulates settle times,
#          asks each estimator for a wait from an edge's last 64 samples before recording the sample (as the body
#          does), and reports the flaky share (settle later than the wait) and the mean wait per scenario,
#          estimator and margin. Results: docs/research/nxdb58-small-sample-waits.md.
# Inputs:  none (synthetic data from fixed seeds); one argument, the output JSON path.
# Outputs: a JSON object of numbers only.
# Security controls: a research simulation, not product code: `random` (a PRNG) only draws simulated settle times,
#          never secrets (CWE-338 does not apply); it reads nothing and writes only the named output file.
# Dependencies: Python standard library only (3.10+).
# =============================================================================
"""NXDB-58.30b study: learned settle-wait estimators, flaky steps vs total wait.

Each scenario draws episodes (edge, actual settle ms); an estimator gives a wait from the edge's last 64 samples
(and optionally its app's other edges) before the sample is recorded, as the body does. Flaky = actual > wait.
"""
import bisect, math, random, sys
from collections import deque, defaultdict

MAXS = 64

def p95_idx(n):
    return ((n - 1) * 95) // 100

def clamp(w):
    return max(40, min(10_000, int(w)))

class Book:
    def __init__(self):
        self.q = defaultdict(deque)       # edge -> samples in order
        self.s = defaultdict(list)        # edge -> sorted samples
        self.app_edges = defaultdict(set)
    def add(self, app, e, v):
        q, s = self.q[e], self.s[e]
        q.append(v); bisect.insort(s, v)
        if len(q) > MAXS:
            old = q.popleft(); s.pop(bisect.bisect_left(s, old))
        self.app_edges[app].add(e)

def est_embodb(book, app, e, m):
    s = book.s[e]
    if not s: return 250
    return clamp(s[p95_idx(len(s))] + m)

def est_max_small(book, app, e, m, nsmall=20):
    s = book.s[e]
    if not s: return 250
    if len(s) < nsmall: return clamp(s[-1] + m)
    return clamp(s[p95_idx(len(s))] + m)

def est_pred(book, app, e, m):
    """Distribution-free 95 % upper prediction bound where n allows it (k = ceil(0.95 (n+1)) <= n), else the max
    plus the spread scaled by the missing coverage."""
    s = book.s[e]; n = len(s)
    if not s: return 250
    k = math.ceil(0.95 * (n + 1))
    if k <= n: return clamp(s[k - 1] + m)
    spread = s[-1] - s[0]
    return clamp(s[-1] + m + spread * (k - n) / (n + 1))

def app_prior(book, app, e):
    """Median over the app's other edges of their p95 (None when the app has none)."""
    vals = [book.s[x][p95_idx(len(book.s[x]))] for x in book.app_edges[app] if x != e and book.s[x]]
    if not vals: return None
    vals.sort(); return vals[len(vals) // 2]

def with_prior(base):
    def f(book, app, e, m):
        if not book.s[e]:
            p = app_prior(book, app, e)
            return 250 if p is None else clamp(p + m)
        return base(book, app, e, m)
    return f

def run(gen, est, m, seed):
    rnd = random.Random(seed)
    book = Book(); flaky = 0; total = 0; n = 0
    for app, e, actual in gen(rnd):
        w = est(book, app, e, m)
        flaky += actual > w; total += w; n += 1
        book.add(app, e, actual)
    return flaky / n, total / n / 1000.0


def est_mult(book, app, e, m):
    """p95 times (1 + m / 100): a margin that grows with the edge's own scale."""
    s = book.s[e]
    if not s: return 250
    return clamp(s[p95_idx(len(s))] * (1 + m / 100))

def est_mult_small(book, app, e, m):
    """The largest sample under 20 samples, else p95; times (1 + m / 100)."""
    s = book.s[e]
    if not s: return 250
    v = s[-1] if len(s) < 20 else s[p95_idx(len(s))]
    return clamp(v * (1 + m / 100))

def est_spread(book, app, e, m):
    """p95 (the largest sample under 20) plus m % of the edge's own spread p95 - p5, at least 5 ms."""
    s = book.s[e]; n = len(s)
    if not s: return 250
    hi = s[-1] if n < 20 else s[p95_idx(n)]
    lo = s[(n - 1) * 5 // 100]
    return clamp(hi + max(5, (hi - lo) * m / 100))

# Scenarios ---------------------------------------------------------------------------------------------------
def bench_m(episodes=20000, edges=1000):
    def g(rnd):
        for _ in range(episodes):
            e = rnd.randrange(edges)
            yield ('app%d' % (e % 4), e, (45 if e % 2 == 0 else 380) + rnd.randrange(90))
    return g

def bench_m_mixed(episodes=20000, edges=1000):
    """Bench M's two speeds, but slow and fast edges mixed inside every app (no app-wide shortcut)."""
    def g(rnd):
        for _ in range(episodes):
            e = rnd.randrange(edges)
            yield ('app%d' % (e % 4), e, (45 if (e // 4) % 2 == 0 else 380) + rnd.randrange(90))
    return g

def lognormal(episodes=20000, edges=1000, sigma=0.35, app_sd=0.6, edge_sd=0.5, apps=8, seed=7):
    """Right-skewed settle times: per-app median scale, per-edge median around it, log-normal jitter."""
    r = random.Random(seed)
    app_mu = [math.log(150) + r.gauss(0, app_sd) for _ in range(apps)]
    edge_mu = [app_mu[i % apps] + r.gauss(0, edge_sd) for i in range(edges)]
    def g(rnd):
        for _ in range(episodes):
            e = rnd.randrange(edges)
            yield ('app%d' % (e % apps), e, max(1, min(10000, int(math.exp(edge_mu[e] + rnd.gauss(0, sigma))))))
    return g

def zipf_edges(episodes=20000, edges=1000, sigma=0.35, apps=8, seed=9):
    """Few hot edges, many rare ones (Zipf 1.1): most edges stay at small n."""
    r = random.Random(seed)
    app_mu = [math.log(150) + r.gauss(0, 0.6) for _ in range(apps)]
    edge_mu = [app_mu[i % apps] + r.gauss(0, 0.5) for i in range(edges)]
    w = [1 / (i + 1) ** 1.1 for i in range(edges)]
    cum = []; t = 0
    for x in w: t += x; cum.append(t)
    def g(rnd):
        for _ in range(episodes):
            e = bisect.bisect_left(cum, rnd.random() * t)
            yield ('app%d' % (e % apps), e, max(1, min(10000, int(math.exp(edge_mu[e] + rnd.gauss(0, sigma))))))
    return g

SCEN = {'bench_M': bench_m(), 'bench_M_mixed_apps': bench_m_mixed(), 'lognormal': lognormal(),
        'zipf_rare_edges': zipf_edges(), 'lognormal_200ep_per_1k_edges': lognormal(episodes=4000)}
ESTS = {'embodb_p95': est_embodb, 'max_under_20': est_max_small, 'pred_bound': est_pred,
        'embodb_p95+app_prior': with_prior(est_embodb), 'pred_bound+app_prior': with_prior(est_pred)}
MARGINS = [-90, -60, -40, -25, -15, -10, -5, 0, 5, 10, 15, 25, 40, 60, 90, 130, 180]
# Margins of the scale-based estimators (percent).
ESTS2 = {'p95_mult': est_mult, 'max<20_mult': est_mult_small, 'spread': est_spread}
MARGINS2 = {'p95_mult': [-20, -10, -5, 0, 3, 6, 10, 15, 20, 30, 45, 60],
            'max<20_mult': [-20, -10, -5, 0, 3, 6, 10, 15, 20, 30, 45, 60],
            'spread': [0, 5, 10, 20, 30, 45, 60, 90, 130, 200]}
SEEDS = [59, 60, 61]

if __name__ == '__main__':
    import json
    if len(sys.argv) != 2:
        sys.exit('usage: nxdb58_30b_waits_study.py OUT.json')
    res = {}
    for sn, gen in SCEN.items():
        for en, est in ESTS.items():
            for m in MARGINS:
                fs, ws = zip(*(run(gen, est, m, s) for s in SEEDS))
                res[f'{sn}|{en}|{m}'] = (sum(fs) / 3, sum(ws) / 3)
        for en, est in ESTS2.items():
            for m in MARGINS2[en]:
                fs, ws = zip(*(run(gen, est, m, s) for s in SEEDS))
                res[f'{sn}|{en}|{m}'] = (sum(fs) / 3, sum(ws) / 3)
    with open(sys.argv[1], 'w', encoding='utf-8') as f:
        json.dump(res, f)

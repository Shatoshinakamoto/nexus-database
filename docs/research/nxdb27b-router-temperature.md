# NXDB-27b: does a fitted temperature make an adaptive topic router beat flat top-k? (No.)

2026-12-12. Plan row NXDB-27b asks for a stored temperature per model and decision kind, so that "router and guards
read calibrated probabilities". Its test for the router is **recall at equal reads**. The owner's standing rule is to
build only what a benchmark shows to be a real improvement, so this page measures it first.

## Why it looked promising

The NXDB-5 benchmark found the naive-Bayes topic router badly over-confident: the DBA-1 gate calibrated for 95 %
needed a top-1 posterior of 0.984 (topical) and 0.999999 (known-item). An over-confident posterior cannot tell sure
queries from unsure ones, so the gate and any probability-mass rule fall back to fixed budgets. NXDB-27 showed that
one temperature fitted on held-out items halves the calibration error of decision primitives. So the hypothesis
was: temper the router's posterior, then read topics until their calibrated mass reaches `p`. Confident queries
would read few topics and unsure ones more, which should beat a fixed top-k at the same mean reads.

## Method

- Same store and queries as [NXDB-5](nxdb5-router-bench.md): DBpedia, 240,942 documents, 219 topics, 1,313
  partitions; 1,000 calibration + 2,000 evaluation queries per set. The index was loaded from the NXDB-5b store's
  partition files.
- `fit_beta`: the inverse temperature `beta` that minimises the target topic's negative log-likelihood on the
  calibration queries (golden-section search on ln beta; the NLL is convex in beta).
- `RouterCfg::TopP { p, beta, max_k }`: sort topics by `softmax(beta x log scores)` and read them until the mass
  reaches `p`.
- Compared on the evaluation queries against flat top-k for k = 1..50. Flat recall is interpolated linearly at the
  top-p point's mean partitions read ("equal reads").
- Two sets: **topical** (abstracts in new words, target = the topic) and **known-item routed by topics only** (what
  the hybrid does when the sketch path gives up).
- A sweep over beta = 0.02, 0.05, 0.1, 0.2, 0.4, 1 and p = 0.9, 0.95, 0.99, so the result does not depend on the
  NLL-fitted beta alone.
- Command: `nxdb route-calib --dir <prepared> --store <store>` (1 min 51 s for the fitted part, about 3 min with the
  sweep, 1 core). Raw output: [data/nxdb27b/route-calib.json](data/nxdb27b/route-calib.json).

## Results

**Calibration itself improves a lot:**

| Set | Fitted beta | NLL raw -> fitted | Top-1 ECE raw -> fitted |
|---|---|---|---|
| Topical | 0.0825 | 10.22 -> 1.58 | 0.210 -> 0.184 |
| Known-item, topics only | 0.439 | 2.23 -> 1.61 | 0.168 -> 0.072 |

**Routing does not.** Topical, fitted beta, against flat top-k at equal reads:

| p | Mean partitions | Top-p recall | Flat top-k recall at the same reads | Difference |
|---|---|---|---|---|
| 0.5 | 50.3 | 84.5 % | 91.1 % | **-6.7** |
| 0.8 | 148.9 | 89.9 % | 94.9 % | **-5.0** |
| 0.9 | 227.8 | 91.6 % | 96.4 % | **-4.8** |
| 0.95 | 301.3 | 93.2 % | 97.1 % | **-3.9** |
| 0.99 | 446.2 | 95.1 % | 98.1 % | **-3.0** |

The sweep finds no beta that helps in the region where the hybrid works (flat top-20: 95.9 % at 188 partitions):
every point between 40 and 450 partitions loses, by 3.0 to 6.7 points. Top-p wins only at about 10–14
partitions (beta 1 or 0.4), where it amounts to "top-1, plus a second topic when unsure": +1.1 to +2.4 points, but
at 79–82 % recall, far below a usable operating point.

Known-item queries routed by topics only gain a little at high reads: beta 0.4, p 0.9 reads 165 partitions with
93.2 % against 91.4 % for flat (+1.8). At p 0.95 it reads 250 with 95.6 % against 93.8 % (+1.8). Below about 130
partitions it loses (-0.8 to -1.6). In the hybrid, these queries mostly take the sketch path (99.8 % found by the
live store), so this gain applies only to the few that fall back.

## Why

One global temperature changes how spread out every posterior is, but not the order of topics within a query. The
topical errors are mostly confident errors: the right topic sits second to tenth behind a wrong one that looks
certain. Flattening the posterior makes all queries read more topics, not mainly the ones that are wrong, so
probability mass is a worse budget signal than a fixed k. The adaptive rule spends reads on queries that were
already right.

## Decision

- **Router: not built.** The hybrid keeps flat top-20 for its topic path. `TopP` stays in the code as a benchmark
  configuration (like the tree beam), and `route-calib` re-runs the experiment on any new store or router model.
- **Stored temperatures move to NXDB-7 (escalation).** The calibration gain is real (NLL down 85 % topical, ECE
  down 57 % known-item). It matters where a probability is compared with a threshold: "escalate below confidence
  X" (NXDB-7), and guard classifier scores (NXDB-9c). Neither consumer exists yet, so storing a temperature now would
  be unused code. It will be built with NXDB-7, together with its own test (escalation precision at a fixed
  escalation rate).
- An embedding or cross-encoder router could have errors that a temperature does fix; worth re-running
  `route-calib` if one is added.

## Reproduce

```sh
python3 -I scripts/bench/prepare_dbpedia.py --raw ~/rb-data/raw --out ~/rb-data/s200
nxdb store build ~/rb-data/s200/corpus.jsonl ~/stores/dbpedia
nxdb route-calib --dir ~/rb-data/s200 --store ~/stores/dbpedia > route-calib.json
```

# NXDB-58.30b: small-sample learned waits (study, not built; 2026-12-13)

Row NXDB-58.30b (plan section 2.16, accuracy side) asked whether a small-sample bound gives fewer flaky steps than
the learned wait the body shares with nexus-embodb (the edge's p95 + 15 ms; 250 ms with no samples). A flaky step is
one where the screen settles after the wait. The goal was "fewer flaky steps than p95 + 15 for the same or less
total wait", built only if the gain shows. **Result: no estimator tried meets it on every settle-time shape, so
nothing is built and the body keeps embodb's rule (same answers on bench M).**

Script: [scripts/research/nxdb58_30b_waits_study.py](../../scripts/research/nxdb58_30b_waits_study.py) (standard
library only, about 30 s). Data (numbers only): [data/nxdb58/small-sample-waits-58.30b.json](data/nxdb58/small-sample-waits-58.30b.json).

## Method

Each scenario draws 20,000 actions (4,000 in the sparse one) over 1,000 edges with three seeds. Before each action
an estimator gives a wait from the edge's last 64 samples (as the body keeps). The sample is then recorded. Each
estimator is swept over its margin, and its flaky share is read off at the mean wait p95 + 15 ms gives (linear
interpolation along its curve).

Scenarios:

* **bench M**: half the edges settle in 45 ms + 0..90, half in 380 ms + 0..90, uniform jitter, about 20 samples
  per edge.
* **bench M, mixed apps**: the same, with slow and fast edges in every app. In bench M an edge's speed follows its
  app, which would flatter an app prior.
* **log-normal**: right-skewed settle times. App medians are spread around 150 ms, edge medians around their app,
  with multiplicative jitter (sigma 0.35).
* **Zipf**: the log-normal edges, where a few edges get most actions and most edges stay at a few samples.
* **sparse**: log-normal with 4 actions per edge.

Estimators:

* **max under 20**: the largest sample while an edge has fewer than 20, else p95; plus margin.
* **prediction bound**: the distribution-free 95 % upper prediction bound (order statistic ceil(0.95 (n + 1))) where
  n allows it. Otherwise the largest sample plus the spread scaled by the missing coverage.
* **app prior**: an edge with no samples takes the median p95 of its app's other edges instead of 250 ms.
* **scale-based**: p95 times (1 + m), the max under 20 samples times (1 + m), or p95 plus m of the edge's
  p95 - p5 spread.

## Results

Flaky share at the same mean wait as p95 + 15 ms (lower is better):

| Scenario | p95 + 15 (embodb) | max under 20 | prediction bound | + app prior | p95 x (1+m) | max<20 x (1+m) | p95 + spread |
|---|---|---|---|---|---|---|---|
| bench M | 13.30 % at 294 ms | **11.11 %** | 11.46 % | 13.25 % | 14.95 % | 11.88 % | **11.17 %** |
| bench M, mixed apps | 13.30 % at 293 ms | **11.11 %** | 11.46 % | 13.45 % | 15.10 % | 11.88 % | **11.17 %** |
| log-normal | **18.88 %** at 269 ms | 27.61 % | 32.15 % | 18.83 % | 20.80 % | 21.41 % | n/a (always waits longer) |
| Zipf rare edges | **13.26 %** at 323 ms | 14.71 % | 25.57 % | 13.44 % | 14.79 % | 13.84 % | n/a |
| sparse (4 per edge) | 35.81 % at 219 ms | 43.31 % | 46.28 % | **32.92 %** | 38.27 % | 38.66 % | n/a |

* The small-sample rules win only on bench M. Its jitter is bounded and uniform, so the largest sample is close to
  the true worst. With skewed settle times they spend their extra waiting on the wrong steps, and lose by 1-13
  points at the same wait.
* The app prior helps only when edges have very few samples (sparse: 2.9 points) and is level elsewhere.
* Raising the margin of p95 is the efficient way to trade waiting for fewer flaky steps on every shape. On bench M,
  margin 40 gives 5.7 % flaky at 317 ms, against the prediction bound's 6.1 % at 309. On log-normal it gives 12.9 % at
  293 ms; the max-under-20 rule needs 319 ms for 11.2 %. Full curve of p95 + m:

| Scenario | m = 0 | m = 15 (today) | m = 40 | m = 90 |
|---|---|---|---|---|
| bench M | 25.4 % / 279 ms | 13.3 % / 294 | 5.7 % / 317 | 2.5 % / 365 |
| log-normal | 24.4 % / 255 | 18.9 % / 269 | 12.9 % / 293 | 6.7 % / 341 |
| Zipf | 16.8 % / 309 | 13.3 % / 323 | 9.6 % / 347 | 6.0 % / 394 |
| sparse | 42.7 % / 208 | 35.8 % / 219 | 26.9 % / 238 | 16.4 % / 276 |

## Decision

Not built. No rule here is an accuracy gain at equal waiting on every shape. The rule that wins on bench M loses on
skewed times, which is what real UI settle times usually look like, so it would be a bench artifact. The row also
asked for recorded real settle times, and none exist yet. Re-run this study on them once an executor records them
(the script takes any scenario generator).

If a caller wants fewer flaky steps and accepts more waiting, the margin is the knob, for example a runtime setting
like the atlas radius, not journaled. It is not built here because no caller asks for it yet. The body keeps
embodb's p95 + 15 ms, so bench M answers stay identical.

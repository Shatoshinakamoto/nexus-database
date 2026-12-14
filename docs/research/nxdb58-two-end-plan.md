# NXDB-58.1c: plans from both ends, same routes as embodb (2026-12-14)

Row NXDB-58.1c (plan section 2.16) follows NXDB-58.1b, which left a 10,000-screen plan at 2.0 ms p50: the one-end
Dijkstra settled about 4,900 of the 10,000 screens before it reached the goal. Done when "plan p50 under 1 ms at 10k
with route probability equal to embodb's on every bench pair; build only if the gain shows". The row also asked to
decide first whether parity means the same steps or the same probability, since a search from both ends may pick
another route among routes of exactly equal cost. Code: `crates/nxdb/src/body_atlas.rs` (`Atlas::plan_with`,
`goal_floor`, `meet_route`, `step`, `inn`, `MAX_PLAN_POPS`, `PLAN_TIE_SLACK`, `DENSE_PLAN_STATES`). Data (numbers
only): [data/nxdb58/two-end-plan-58.1c.json](data/nxdb58/two-end-plan-58.1c.json).

## Study: a plain two-end search

A throwaway probe built the bench atlas (three-way tree of screens, Back edges, every 7th child edge also failed once,
every 5th screen reachable from home by a flaky shortcut) and ran the bench's 2,000 plan pairs per seed (59, 60, 61)
through the one-end plan and through a textbook two-end Dijkstra (stop when the two frontier costs add up to the best
route seen).

| Screens | One-end: settled p50 | Two-end: settled p50 / p90 | Same probability | Same number of steps |
|---|---|---|---|---|
| 1,000 | 490-515 | 17 / 51-52 | 5,997 / 5,997 | 1,945-1,953 of 1,999 per seed |
| 10,000 | 4,853-5,208 | 47 / 104-106 | 6,000 / 6,000 | 1,980-1,989 of 2,000 per seed |

The two-end search settles a hundred times fewer screens at 10k and finds a route of exactly the same probability
on every pair. But on 0.5-3 % of the pairs it returns another route of that probability. The bench atlas has many
exact ties (2/3 x 1/2 = 1/3, so a shortcut and two tree steps cost the same), and the two-end search breaks them where
the two searches happen to meet, not as embodb does.

## Decision: same steps, not only the same probability

An equally reliable route is still correct, but the body has kept embodb's exact routes since NXDB-58.1 (skills record
routes, packs and the runtime switch compare them), and the bench counts identical routes. So the built plan keeps
the same steps. That costs one more step after the two searches meet:

1. **Meet.** A Dijkstra from the start (edges out, exactly the one-end plan's order) and one from the goal (edges in)
   take turns until the two frontier costs add up to `mu`, the cost of the best route seen through a state both
   reached. No route is cheaper than `mu`.
2. **Finish.** The start's search goes on until it pops the goal, but only into states that can still lie on a best
   route: cost so far plus a lower bound of the cost left (`goal_floor`: the goal search's exact cost where it
   finished the state, its frontier cost elsewhere) must stay within `mu`, plus a relative float slack of 1e-9.

The one-end plan takes, for each state, the first edge (pop order by cost then id, then the state's edge order) that
reaches it at its final cost. Every such edge into a state of a best route starts at a state of a best route, so the
band test never skips it. The states it skips cannot reach anything at a best cost, and skipping them does not change
the pop order of the others. The start's search therefore sees the same edges into the route's states, with the same
costs, in the same order, and keeps the same ones. The slack only keeps more states: the two searches add costs in
different orders, so their sums may differ in the last bits.

Tests: `numbered_plans_match_the_string_plan_dense_sparse_and_after_reload` (random atlas with many ties, 400 plans)
and the new `two_end_plans_keep_the_one_end_route_on_a_tie_heavy_tree` (the bench's atlas at 2,000 screens, 400 pairs
at reliability floors 0.2, 0.4 and 0.5) compare every route with the one-end reference, with dense and hash-map tables.
A plain two-end search (returning the meeting route) fails both. `a_plan_stopped_by_the_pop_bound_is_a_real_route_or_none`
checks that a plan cut short by the pop bound still answers with a real chained route or `None`.

## Trimming the tail

The first built version (above, turns by cheaper frontier) gave a 10k p50 of 135 us in the bench, but p90 829-847 us
and p99 1.30-1.34 ms. Half of the bench pairs start at home, which has about 2,000 shortcut edges. The start's search
pops home first and queues all of them before any route is known, and with the caches cold (the bench runs an embodb
plan between two NXDB plans) each queued edge costs a few cache misses. Two changes:

* **Turns balanced by edges scanned**: the next pop goes to the search that will have scanned fewer edges after it.
  The goal's search now runs until it has done as much work as home's 2,000 edges, which is usually after it has met
  home and `mu` is known. The two-end stopping rule holds for any order of turns.
* **The band test from the first route on**: once `mu` is finite, the start's search no longer queues states outside
  the band (the same test as step 2, with the goal search's current frontier as the floor). Entries queued before
  `mu` was known are dropped in one pass when step 2 starts.

Probe, 10k, 6,000 plans (warm / caches flushed between plans):

| Version | p50 | p90 | p99 |
|---|---|---|---|
| First version, warm | 47.5 us | 187-190 us | 344-358 us |
| Final, dense tables, warm / flushed | 24.2 / 60.0 us | 34.8 / 87.3 us | 57.0 / 134.8 us |
| Final, hash-map tables, warm / flushed | 22.1 / 57.3 us | 33.5 / 83.3 us | 59.8 / 125.6 us |

At 1k the dense tables are still a little faster (warm p50 4.6 vs 5.6 us, flushed 19.8 vs 21.2 us). The plan now
reaches only tens to hundreds of states, so the switch from dense tables to hash maps moved from 65,536 states down
to 4,096: memory per plan then follows the search, not the atlas, for every atlas above that size.

## Results (bench B_plan)

Same session, seeds 59 / 60 / 61, base = main `6edbf77`. Each run plans 1,999 (1k) or 2,000 (10k) pairs on both NXDB
and embodb and counts routes that are identical step for step with equal probability.

NXDB plan time in us as p50 / p90 / p99; embodb p50 from the final runs.

| Screens | Seed | Final: identical routes | Main | First version | Final | embodb p50 |
|---|---|---|---|---|---|---|
| 1,000 | 59 | 1,999 / 1,999 | 81 / 121 / 152 | 27 / 49 / 96 | 21.5 / 35 / 53 | 4.3 ms |
| 1,000 | 60 | 1,999 / 1,999 | 80 / 124 / 153 | 28 / 46 / 78 | 20.7 / 34 / 50 | 4.0 ms |
| 1,000 | 61 | 1,999 / 1,999 | 82 / 128 / 170 | 28 / 45 / 86 | 20.3 / 32 / 47 | 4.0 ms |
| 10,000 | 59 | 2,000 / 2,000 | 2,067 / 2,845 / 3,136 | 135 / 829 / 1,340 | 90.5 / 138 / 208 | 59.2 ms |
| 10,000 | 60 | 2,000 / 2,000 | 1,993 / 2,837 / 3,096 | 135 / 829 / 1,302 | 86.5 / 125 / 170 | 55.6 ms |
| 10,000 | 61 | 2,000 / 2,000 | 2,011 / 2,856 / 3,203 | 135 / 847 / 1,320 | 85.1 / 127 / 178 | 56.2 ms |

Main and the first version also planned identical routes on every pair. The final plan is about 23 times faster than
main at 10k (p50) and 15-18 times at p99; 3.8-4.0 times at 1k. Against embodb: about 650 times at 10k, 200 times at
1k. The bench numbers are higher than the probe's because the bench runs an embodb plan (SQLite) between two NXDB
plans, which leaves the caches cold.

Writes and opens are unchanged within run-to-run noise (record p50 88-94 us both, observe 89-95 us both, 10k open
after a fold 43-53 ms vs main 49-50 ms in one run each). The plan is read-only; the `inn` lists add 4 bytes per edge and
one list per state in memory, nothing on disk.

## Verdict

**Built.** Done-when met: 10k plan p50 85-91 us (main 2.0 ms, embodb 54-59 ms) with every route identical to
embodb's, step for step, on every bench pair, not only of equal probability.

**Reproduce:** see the [command page](../commands/body-vs-embodb.md): `body-vs-embodb --dir "$(mktemp -d)/run"
--screens 10000 --seed 59` (and 1000; seeds 59-61). The probe was a throwaway example and is not kept.

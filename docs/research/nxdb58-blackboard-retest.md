# NXDB-58.9 / 58.12: blackboard and cliché retests (accuracy rule)

Date 2026-12-19. Row NXDB-58.9 (EMB-9 blackboard). The first study (nexus-engine
docs/research/emb9-emb12-studies.md, 24 single-function tasks) found 24/24 vs 23/24 at the ceiling. The owner's rule
of 2026-12-13 says an accuracy gain alone justifies a switchable feature, so the blackboard was retested on a harder
set with LiveCodeBench, the main test method. Evidence: nexus-engine HistoryTest run
`2026-12-19_173702Z_nxdb58-9-board_fa16ac9`; numbers: [data/nxdb58/blackboard-retest-58.9.json](data/nxdb58/blackboard-retest-58.9.json).

## Setup

- LCB v6 easy 40 (seed 1) + v5 easy 40 (seed 2): the same 80 problems as the ACC-1 run that shipped best-of-N
  (nexus-engine run 2026-12-13_085028Z_lcb-accuracy_ce82c54), rebuilt and checked id for id.
- Qwen2.5-Coder-1.5B-Instruct Q4_K_M (Apache-2.0) on the native runtime, greedy, max 1,000 tokens.
- Board: three specialists, each one greedy call with a role line (edge cases, algorithms, tester: "trace the
  example tests by hand first"), asked only where the greedy answer fails its public tests (64 problems), exactly
  where the adaptive best-of-4 drew its three T=0.8 samples. Pick = first candidate that passes the public tests;
  grading on all tests in the sandbox. Greedy and sampled answers reused from the archived run (same model file).

## Results (pass@1, 80 problems; paired McNemar)

| Arm | Solved | vs compute-matched sampling |
|---|---:|---|
| greedy | 11 | |
| best-of-4 sampling (shipped ACC-1) | 34 | |
| board3: greedy + edge + algo + tester | 27 | -8.75 pts, CI [-18.75, 0], p 0.12; 2.25x tokens |
| board2: greedy + edge + algo | 18 | vs best-of-3 31: -16.25, CI [-26.25, -7.5], p 0.002 |
| greedy + tester | 24 | vs greedy + 1 sample 17: +8.75, CI [0, 18.75], p 0.12; 3.4x tokens |
| best-of-4 with the tester in place of one sample | 33 | vs 34: -1.25, p 1 |

On the 64 problems greedy fails, the specialists alone solve: edge 4, algo 3, tester 13 (one T=0.8 sample: 6-17).

## Decision

**Not built.** Role prompts at temperature 0 give answers too close to the greedy one; plain sampling gives more
different candidates for the public tests to choose from. The one useful role (tester) does not add to best-of-4
either. Best-of-N with public-test selection (`nexus-develop work --candidates N`, ACC-1) stays the accuracy mode.
Limits: one small model; model seconds are not compared (the board ran on a different runtime build).

## NXDB-58.12: cliché library, fitting tasks only

The row asks for a retest only on tasks a cliché fits, as a switchable mode. The edit study
(nexus-engine scripts/research/emb12_study.py, 24 tasks, 16 cliché-shaped) was run again with the same 1.5B model
(HistoryTest `2026-12-19_180009Z_nxdb58-12-cliche_bd9b634`, numbers
[data/nxdb58/cliche-retest-58.12.json](data/nxdb58/cliche-retest-58.12.json)); it reproduced the first study exactly.

| Fitting tasks (16) | Solved |
|---|---:|
| free rewrite | 14 |
| cliché | 15 |
| best of 3 samples | 15 |
| cliché, then free when the test fails (2 calls) | 16 |
| free, then one T=0.8 sample (2 calls) | 15 |

On the 8 other tasks clichés solve 0 (free 8), and the model never answered "none" (0 of 24), so the mode cannot
tell by itself when a task fits. **Not built**: +1 task of 16 at the ceiling is noise, and test-checked best-of-N
(shipped) already reaches 15-16 of 16. Revisit only with a harder fitting task set or a gate that knows the task kind.

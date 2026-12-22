# NXDB-58.W2, W3, W5, W13: network records, measured

Date: 2026-12-22.

**Question.** Are the four network records fast and small enough for one small server, and does the consensus rule
give the right answer when publishers slip?

**Answer.** Yes. Every write is durable in 0.1 to 0.2 ms (p50), every read of the directory or a score takes 0.07 to
0.33 ms at the size limits, and all sampled answers were right. The whole-list consensus rule found every real agreement
and never reported a false one. The position-by-position rule the P2P-AI gateway used missed 24 % of them when 10 % of
publishers slip.

## Method

`scripts/bench/body_vs_embodb/src/bin/network.rs`, release build, cloud container (4 vCPU), seeds 59, 60, 61, about 10 s
each. Raw numbers: `data/nxdb58/network-records-seed{59,60,61}.json`. nexus-embodb has none of these records, so there is
no side-by-side; the accuracy part rebuilds the gateway's rule from `embodied_consensus.go` as of 2026-12-21.

Accuracy: 20,000 simulated skills per slip rate and seed, 5 to 12 publishers, 3 to 10 steps. One publisher in five uses a
second, equally valid route. A slip changes one step, drops one, or adds one at the end. k = 5.

## Accuracy of consensus (mean of 3 seeds)

| Publishers who slip | Real agreements | Gateway rule: found / false | NXDB rule: found / false | Shows the usual route: gateway / NXDB |
|---|---|---|---|---|
| 0 % | 16,983 | 100 % / 0 | 100 % / 0 | 98.0 % / 98.0 % |
| 10 % | 15,198 | 76.0 % / 441 | 100 % / 0 | 73.3 % / 97.6 % |
| 25 % | 11,925 | 50.4 % / 914 | 100 % / 0 | 47.5 % / 97.2 % |
| 50 % | 4,979 | 26.3 % / 1,005 | 100 % / 0 | 21.5 % / 93.5 % |

"Found" and "false" follow from the definition (at least k publishers published that whole list), so 100 % is what the
rule must give. The last column is independent of the definition: it asks whether the list shown is the route most
publishers meant. This is a simulation; real packs from many publishers do not exist yet.

The two gateway faults behind the numbers: one publisher with a longer list made `agreeing` 0, and majorities from
different lists could add up to an "agreed" list nobody published. The gateway now uses the same rule; the shared vector
holds one case of each.

## Speed and size (range over 3 seeds)

| Record | Operation | p50 | p99 |
|---|---|---|---|
| Directory, 4,096 machines | store an advert (signature checked, durable) | 131-150 us | 0.29-0.58 ms |
| | find by app and OS | 153-332 us | 232-454 us |
| Consensus, 2,000 packs of 20 skills | all skills, index warm | 13.8-16.3 ms | 14.6-16.8 ms |
| | one skill, index warm | 2.3-2.8 ms | 2.4-3.0 ms |
| | first answer after a start | 272-281 ms (once) | |
| Witnessed done | attach a verdict | 152-171 us | 0.31-2.3 ms |
| | checked finish without / with the rule | 104-121 / 161-179 us | 0.17-0.25 / 0.31-1.2 ms |
| Reputation, 4,096 outcomes | record an outcome | 102-111 us | 0.25-0.38 ms |
| | prove it is in the log | 92-103 us | 0.21-0.28 ms |
| | read a score over 512 outcomes | 72-97 us | 130-162 us |

| Resource | Value |
|---|---|
| Directory, 4,096 machines | 6.5 MB on disk (adverts 2.0 MB), 16.6-16.8 MB of memory, reopen with every signature checked again 188-192 ms |
| Reputation, 4,096 outcomes | 4.6 MB on disk, reopen to the first score 8 ms |
| Consensus index, 2,000 packs (47.6 MB) | 14.1-14.5 MB of memory |

Correctness: 1,500 of 1,500 directory answers and 1,200 of 1,200 scores equal to a separate count; 900 of 900 finishes
without a witness refused.

## Limits of this study

* One process, no network time. Fsync cost depends on the disk; a cloud disk was used.
* The witness rule adds about 55 us to a finish: one Ed25519 check plus reading the receipt.
* Consensus cost grows with the number of packs, because the pack folder is listed on every request.

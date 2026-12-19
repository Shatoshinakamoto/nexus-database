# NXDB-58.26 / 27 / 31: demo capture, world atlas and curiosity against nexus-embodb

Date 2026-12-19. Rows NXDB-58.26 demonstration capture ([feature](../features/body-demo.md)), 58.27 world atlas
([feature](../features/body-world.md)), 58.31 curiosity ([feature](../features/body-curiosity.md)). Same bench as
parts [1](nxdb58-stores-wave3a.md), [2](nxdb58-stores-wave3b.md) and [3](nxdb58-stores-wave3c.md) (`stores`, new
`--only` switch), seeds 59-61, release build, 4-core cloud container. Raw numbers:
[data/nxdb58/stores-wave3d.json](data/nxdb58/stores-wave3d.json).

## Method

* **Curiosity:** a hidden 30 x 30 grid world (east / west / north / south, plus a random "jump" edge one time in
  ten). Three sandbox sessions of 1,500 steps each: the explorer observes its state and the edges it sees, asks
  `next_step`, and follows the proposal. Every observation's stats, every proposal and the final stats must be equal;
  the refusal without a sandbox must give the same code.
* **World atlas:** 6 devices (all four domains) x 60 states with attributes of 10 B to 12 KiB; 2,000 transitions
  with only 4 action names and 5 costs, so equal-cost routes are common; then 1,000 `find_route` queries. Every
  route must be equal step by step (ties included), then the full state list (times removed).
* **Demo capture:** 40 screens observed on both atlases (same state ids), 6 vault values on both vaults, 200 demos
  of 1-6 steps whose typed text is a vault value, two vault values, a `{vault:...}` handle or plain text; three of
  four demos scanned against the vault. Every session and replay map (or refusal code) must be equal; every third
  recorded demo is compiled into a skill (60 names, so some collide) and the skill or refusal must be equal, then
  `get`.

## Results

All answers equal on all three seeds: 4,500 observations and proposals (the first session covered 809-873
of 900 states), 991-995 of 1,000 routes found and identical, 78-89 of 200 demos recorded
(the rest refused with the same codes) and 14-17 skills compiled alike.

| Store | Operation | NXDB p50 (us) | embodb p50 | NXDB p99 | embodb p99 |
|---|---|---|---|---|---|
| curiosity | observe | 167-177 | 2,775-2,948 | 1,105-1,167 | 7,578-7,890 |
| curiosity | next step | 18-19 | 69-77 | 49-52 | 158-163 |
| world | record transition | 94-105 | 509-579 | 404-614 | 1,720-1,816 |
| world | find route | 178-187 | 227-233 | 320-349 | 402-472 |
| demo | record demo | 32-38 | 40-51 | 707-1,954 | 1,100-2,578 |
| demo | compile to skill | 404-581 | 2,239-3,670 | 867-1,741 | 5,383-7,692 |

Folder bytes: curiosity NXDB 5.22-5.31 MB vs embodb 0.91-0.91; world
1.73-1.84 vs 0.63-0.75; demo 0.22-0.25 vs 0.20-0.21
(embodb counted over its four files: demos, atlas, skills, vault).

## Reading

* The first `find_route` measured 363-373 us p50 against embodb's 233-241: every route decoded each edge record
  twice (stored text -> `serde_json::Value` -> edge). A new `Records::scan_text` hands the stored text straight to the
  edge decoder; routes are now faster than embodb (table above). Answers did not change.
* Observations and transitions are 5-17x faster at p50 (one body record against a SQLite transaction); recording a
  demo is 1.2-1.6x faster (both sides spend most of it scanning the vault); compiling a demo into a skill is
  5-6x faster because atlas, skills and demos are one body (embodb opens and commits three databases).
* Disk is the open gap again: curiosity writes the session record and long digest keys on every observation (5.2-5.3
  MB vs 0.9 MB). Follow-up on the plan rows: shorter keys and fewer, larger records.

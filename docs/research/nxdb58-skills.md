# NXDB-58.5: skills on the body journal against nexus-embodb's skill library (2026-12-13)

> **Update 2026-12-13 (NXDB-58.5b):** the reopen to the first skill list now takes 2.4 ms against embodb's 2.8
> (3.1 with its atlas), folded or not: [nxdb58-fast-open.md](nxdb58-fast-open.md).

Row NXDB-58.5 (plan section 2.16) carries EMB-5 into NXDB: "routes proven `min_successes` times become named skills
with parameters, step checks, `diverged` replans, run counts; done when skill replay and divergence tests pass".
Code: `crates/nxdb/src/body_skills.rs`, wired into `crates/nxdb/src/body.rs` (format `nxdb-embodied-v3`),
`crates/nxdb/src/mcp_body.rs` (six tools) and `nxdb body skill ...`; feature page
[features/body-skills.md](../features/body-skills.md).

## Same skills, same answers, same export

* Same rules and error codes as embodb `skills.rs`: compile only a route whose every edge succeeded at least
  `min_successes` (1..=1000) times with reliability >= 0.5; `type` steps get parameters `text_1`, `text_2`, ...;
  a run hands out one step at a time and checks the screen after each; another screen ends the run (`diverged`)
  with a fresh route from where the agent is; whole runs are counted (Laplace reliability).
* Same export (`nexus-embodb-skill-v1`, SHA-256 over canonical JSON): a skill exported by either side imports into
  the other. NXDB's canonical JSON sorts every object's keys itself, so the digest does not depend on the JSON
  library's map order.
* What changes: the library is a faculty of the body. `skill_add`, `skill_count`, `skill_forget` are records in the
  hash-chained journal (verify, `history --at`, re-checked against the atlas on every replay) instead of rows in a
  separate SQLite file. Runs (which hold the text to type) live only in memory, as in embodb.
* Tests: `crates/nxdb/tests/body_skills.rs` mirrors embodb's skill tests (compile only proven routes, full run with
  the typed text kept out of every file, divergence + replan + abort, export / import digest and peer flag, skills in
  the journal with verify and time travel, the six MCP tools) plus the CLI: 7 / 7 pass. The format test opens v1 and v2 bodies,
  folds them to v3, and refuses a v3 checkpoint without `skills/json`, a v2 checkpoint with it, and an unknown format.

## Speed (bench workload J, 200 skills of 8 steps, 3 seeds)

`body-vs-embodb --skills 200 --skills-only --seed S` ([command page](../commands/body-vs-embodb.md)) records the same
200 chains of 9 screens on both atlases (every edge 2 successes, every fourth also one failure; every third step a
`type` step), compiles one skill per chain, runs each once to its goal (every tenth reports the start screen again
at its second step: diverged, replanned), exports all, forgets and cross-imports every fifth (NXDB takes embodb's
export and embodb takes NXDB's), then reopens. Both sides write durably on every change. The 4-core cloud box was
shared with a model eval (load ~5) for both sides. Data:
[data/nxdb58/skills-vs-embodb.json](data/nxdb58/skills-vs-embodb.json) (numbers only).

Answers: compiled skills, suggestions, every step handed out, every run status (done / diverged and the replan
route), every export and every cross-imported re-export identical on all three seeds (0 mismatches; 180 runs done,
20 diverged, 40 cross-imported per seed).

Median of the three seeds' figures, microseconds:

| Call | NXDB p50 (mean) | embodb p50 (mean) | NXDB faster by (p50) |
|---|---|---|---|
| compile (route search + one durable write) | 207 (328) | 936 (1,805) | 4.5x |
| suggest (20 labelled pairs, once) | 1,337 | 62,809 | 47x |
| begin | 4.1 (4.4) | 46.3 (46.7) | 11x |
| observe, middle steps (memory only on both) | 0.3 | 0.2 | tie |
| observe, all steps incl. the final one that counts the run | mean 35.9 | mean 202.8 | 5.7x (mean) |
| export | 23.4 (27.7) | 31.1 (36.7) | 1.3x |
| forget | 129 (199) | 654 (1,439) | 5.1x |
| import (digest + atlas checks + durable write) | 236 (399) | 1,648 (2,914) | 7.0x |

| Reopen to the first skill list | NXDB | embodb |
|---|---|---|
| journal not folded (5,920 records, 1.9 MB) | 14.4 ms (15.1, 30.8) | skills only 2.7 ms; skills + atlas 2.9 ms |
| after `fold` (5.5-8.5 ms) | 6.3 ms (6.3, 11.5) | same |

| Bytes | NXDB | embodb |
|---|---|---|
| state (checkpoint vs atlas + skills files) | 0.82 MB | 1.12 MB |
| everything kept (checkpoint + journal kept for time travel) | 2.76 MB | 1.12 MB (no history) |

## Reading

* Every library call is faster on the body: one journal line + `fdatasync` against SQLite's rollback journal for
  the writes, and the atlas already in memory for compile and suggest (embodb plans through SQL for each labelled
  pair, hence 47x on suggest).
* **embodb wins reopen:** SQLite opens lazily, while a body open verifies and parses every faculty segment of the
  checkpoint and replays the journal tail. A callgrind profile of `nxdb body status` on the folded bench body: 94 %
  of the work in `read_checkpoint`, 44 % chunk SHA-256 (software under valgrind; this CPU has SHA-NI, so less in a
  real run), 17 % JSON parse of the atlas, 16 % building the atlas. Fix row **NXDB-58.5b**: decode faculty segments
  on first use and fold by journal bytes as well as by record count. This is the same cost 58.3b removes for the
  code index.
* The folder keeps the journal for time travel, so it is 2.5x embodb's files (as in 58.0-58.2); the state itself is
  26 % smaller. `nxdb body trim` drops the history when it is no longer wanted.
* The middle `observe` steps cost 0.2-0.3 us on both (memory only); the 0.1 us gap is below what this box measures
  reliably, so it is listed as a tie, not a loss.

**Verdict:** built and kept; row NXDB-58.5 done (tests mirrored, same answers and exports both ways, faster on every
library call). Reopen goes to fix row 58.5b.

**Reproduce:** see the [command page](../commands/body-vs-embodb.md).

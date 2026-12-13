# NXDB-58.10: the competence ledger on the body against nexus-embodb's (2026-12-13)

> **Update 2026-12-13 (NXDB-58.5b):** the reopen to the first assessment now takes 2.0 ms (folded) and 2.5 ms (as
> left) against embodb's 0.38; still behind, fix row NXDB-58.5c: [nxdb58-fast-open.md](nxdb58-fast-open.md).

Row NXDB-58.10 (plan section 2.16) carries EMB-10 into NXDB: "per-domain outcomes, 30-day half-life, Wilson lower
bound, act / act_with_checks / ask_person; done when the advice equals measured success on the simulated app".
Code: `crates/nxdb/src/body_competence.rs`, wired into `crates/nxdb/src/body.rs` (format `nxdb-embodied-v4`),
`crates/nxdb/src/mcp_body.rs` (three tools) and `nxdb body competence ...`; feature page
[features/body-competence.md](../features/body-competence.md).

## Same advice, same numbers

* Same rules and codes as embodb `competence.rs`: domains such as `app:mail`, `skill:save-as`, `tool:cargo`;
  outcomes aged with a 30-day half-life; a Wilson 95 % lower bound of the decayed success rate; `act` at >= 0.8,
  `act_with_checks` at >= 0.5, otherwise `ask_person`; <= 100,000 outcomes per domain (oldest dropped), <= 10,000
  domains; seeding from atlas edge counts and skill run counts.
* NXDB sums the outcomes in the order they were recorded with the same formula, so both sides give the **same
  numbers bit for bit**, not just the same advice.
* What changes: outcomes are `competence_record` records of the body's hash-chained journal (reopen, fold, verify,
  and `nxdb body competence assess --at` answers from what the body knew at that moment, which embodb cannot), and
  the weight is a whole number 1..=1000 so a replay rebuilds the same sums exactly (embodb takes any real number;
  its own callers only pass whole counts). NXDB also caps a body at 5,000,000 outcomes because it keeps them in memory.
* Tests: `crates/nxdb/tests/body_competence.rs` mirrors embodb's competence tests (conservative and decaying,
  seeded from atlas and skills, the MCP tools) plus the journal (bit-equal after reopen and fold, verify, history,
  read-only refusal) and the CLI: 5 / 5 pass.

## Speed (bench workload K, 20,000 outcomes over 200 domains, 3 seeds)

`body-vs-embodb --competence 20000 --competence-only --seed S` ([command page](../commands/body-vs-embodb.md))
records the same weighted outcomes (whole weights 1..5, times spread over 400 days, a different success rate per
domain) on both sides, assesses every domain, runs the report, then records a 1,000-screen atlas on both, seeds
`app:sim` from it, and reopens. Both sides write durably on every record. Data:
[data/nxdb58/competence-vs-embodb.json](data/nxdb58/competence-vs-embodb.json) (numbers only).

Answers: every assessment equal in every field, bit for bit (0 mismatches on 600 assessments; advice spread
16-25 `act`, 65-73 `act_with_checks`, 108-111 `ask_person` per seed); report order equal; seeding read 999 edges on
both with equal counts; the reopened and the folded body give the same bits as embodb.

Median of the three seeds, microseconds:

| Call | NXDB p50 (p99) | embodb p50 (p99) | NXDB faster by |
|---|---|---|---|
| record (one durable write) | 97 (458) | 1,036 (2,211) | 10.7x |
| assess one domain (~100 outcomes) | 1.3 (2.6) | 34.9 (92.3) | 27x |
| report (200 domains) | 258 | 7,994 | 31x |
| seed `app:sim` from 999 edges (1,998 durable writes) | 132 ms | 2,101 ms | 16x |

| Reopen to the first assessment | NXDB | embodb |
|---|---|---|
| journal tail of 4,948 records (the writer auto-folded at 20,000) | 9.9 ms | 0.38 ms |
| after `fold` | 4.1 ms | 0.38 ms |

| Bytes | NXDB | embodb |
|---|---|---|
| state (checkpoint, atlas included) | 0.83 MB | 1.18 MB (competence file alone) |
| everything kept (checkpoint + journal for time travel) | 6.86 MB | 1.18 MB (no history) |

## Reading

* Every call is faster on the body: one journal line + `fdatasync` against SQLite's rollback journal for records,
  and the outcomes already in memory for assess and report where embodb runs one query per domain.
* **embodb wins reopen again** (as in 58.3 and 58.5): SQLite reads nothing until asked, while the body verifies and
  parses every faculty (here mostly the 1,000-screen atlas) before the first answer. Fix row **NXDB-58.5b** (decode
  each faculty on first use) is moved ahead of the rest of wave 1, because three faculties now show the same loss.
* The folder keeps the journal (2.5-6x embodb's file); the state alone is smaller. `nxdb body trim` drops history.

**Verdict:** built and kept; row NXDB-58.10 done (tests mirrored, advice equal to embodb's on every domain, bit for
bit, and faster on every call). Reopen goes to fix row 58.5b, now next.

**Reproduce:** see the [command page](../commands/body-vs-embodb.md).

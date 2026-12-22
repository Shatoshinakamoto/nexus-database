# Competence ledger on the body (NXDB-58.10)

## 1. Overview

The competence ledger is the agent's measured self-model: how reliably has it done this kind of thing before? It
answers with a conservative estimate and one of three pieces of advice, so an agent knows when to go ahead, when to
go ahead but check, and when to stop and ask the person. It is EMB-10 of nexus-embodb carried into NXDB (owner ask
2026-12-13 09:32Z, plan section 2.16), with the same rules and the same numbers.

* **Domains** name what was tried: `app:mail`, `skill:save-as`, `tool:cargo`, `task:refactor`.
* **Outcomes** (success or failure, a whole weight 1..1000, a time) are aged with a half-life (30 days by default),
  so old luck fades.
* **Assessment**: decayed successes and total, the rate, the Wilson 95 % lower bound, and the advice: `act` at
  >= 0.8, `act_with_checks` at >= 0.5, otherwise `ask_person`. A new domain always starts at `ask_person`.
* **Seeding**: from the body's own atlas (edge counts become `app:<app>` outcomes) and skills (run counts become
  `skill:<name>` outcomes). Only what this machine did itself is counted: an edge whose counts still come from a
  pack of another machine seeds nothing.

What NXDB changes: outcomes are records of the body's hash-chained journal ([embodied-body.md](embodied-body.md)), so
they verify with the rest of the body and can be read as of any moment ("how sure was the agent last week?").

## 2. How it works

```mermaid
flowchart LR
  A[agent / executor] -->|competence_record domain ok| C[check: domain, weight, caps]
  C -->|refused: nothing written| A
  C -->|competence_record op| J[body journal]
  J --> M[outcomes per domain<br/>in recording order]
  S[atlas edges / skill runs] -->|seed| J
  M -->|assess domain now| W["decay 0.5^(age / half-life)<br/>Wilson lower bound"]
  W --> V[act / act_with_checks / ask_person]
```

* Each outcome is one journal record `competence_record {domain, ok, weight, at}` (weight a whole number so a replay
  rebuilds the same sums exactly). The checkpoint segment is `competence/kb` (since format `nxdb-embodied-v5`,
  NXDB-58.5c): the map `{domain: [[ok, weight, at], ...]}` cut into keyed blocks of about 4 KiB behind a block index,
  so one domain is read without the others; since NXDB-58.11 each block carries its own SHA-256 in the index (keyed
  blocks v2), so a read hashes that one block; since NXDB-58.11b (format v9) the blocks are about 2 KiB behind a top
  index of pages (KB4), so the first read after an open hashes the top, one page and one block (reopen to the first
  assessment 33-43 us after a fold, was 47-53); v4 bodies hold it as one `competence/json` object
  ([format page](../files/nxdb-embodied.md)).
* Assessing sums `weight x 0.5^(age / half-life)` over the domain's outcomes in recording order (the order embodb's
  index returns them), then takes the Wilson 95 % lower bound; outcomes later than the moment asked about count
  fully, as in embodb.
* The half-life is a runtime setting (`set_competence_half_life`), never journaled: changing it changes future
  assessments, not the record.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Hostile domain names or weights | Domain 1..128 bytes of `A-Z a-z 0-9 . _ : / -` with a `:` not first; weight 1..1000; checked before anything is written and again on every replay and checkpoint load | CWE-20 |
| Memory or disk exhaustion | <= 100,000 outcomes per domain (oldest dropped), <= 10,000 domains, <= 5,000,000 outcomes per body; journal record <= 32 KiB | CWE-400, CWE-770 |
| Overflow on extreme times | Ages use saturating subtraction; sums are bounded floats | CWE-190 |
| Forged or edited history | Hash-chained journal and chunk-verified checkpoint; verify replays every record | NIST SI-7, AU-10, CWE-345 |
| A model writing its own track record | Over MCP `competence_record` exists only with `--allow-write`; read-only servers offer assess and report | NIST AC-6, OWASP LLM06 |
| Another machine's counts raising this machine's advice | Seeding from the atlas reads `Atlas::local_edge_counts`: peer edges count as 0 of 0, so an imported pack cannot move an app from `ask_person` to `act` (NXDB-92) | CWE-345, OWASP LLM04 |
| Advice taken as permission | The advice never grants anything: approval gates stay where they are | NIST AC-3 |
| Leaking internals in errors | Allow-listed codes only (`bad_domain`, `bad_weight`, `too_many_domains`, `too_many_outcomes`) | CWE-209 |

## 4. How to use it

```sh
nxdb body competence record ~/agent-body tool:cargo --ok              # one success now
nxdb body competence record ~/agent-body app:mail --fail --weight 3   # three failures
nxdb body competence assess ~/agent-body tool:cargo                   # {domain, successes, total, rate, lower, advice}
nxdb body competence assess ~/agent-body tool:cargo --at 2026-12-01T00:00:00Z   # what the body knew then
nxdb body competence report ~/agent-body                              # every domain, weakest first
nxdb body competence seed ~/agent-body --app editor                   # from the atlas's edge counts
nxdb body competence seed ~/agent-body --skills                       # from skill run counts
```

MCP (`nxdb mcp --body ~/agent-body [--allow-write]`): `competence_assess {domain}`, `competence_report {}`,
`competence_record {domain, ok}` (write). From Rust: `Body::{competence_record, competence_record_weighted,
competence_record_at, competence_assess, competence_assess_at, competence_report, competence_seed_from_atlas,
competence_seed_from_skills, set_competence_half_life}` and `body.competence()`.

## 5. Dependencies

No new dependency: `serde` / `serde_json` as pinned in `crates/nxdb/Cargo.toml` (OSV check 2026-12-12, clean).

## 6. Limitations and known risks

* Weights are whole numbers (1..1000); embodb also takes fractions. Exports between the two are not affected (the
  competence ledger has no export format); seeded counts are whole numbers on both.
* `assess --at` reads the history (a replay up to that moment): slower than a plain assess on a large journal.
* Open cost: fixed. 4.1 ms against embodb's 0.38 ms at first (NXDB-58.10), 2.0 ms after NXDB-58.5b; since NXDB-58.5c
  an assessment after a reopen reads one keyed block. Median of 7 opens after NXDB-58.11: 51 us folded and 78 us as
  the writer left it, against embodb's 112; 111 us in the worst case while a writer still runs (embodb 129); same
  answers bit for bit ([research](../research/nxdb58-keyed-blocks.md)).
* Domain names are stored in clear text (owner-only files): keep secrets out of them.

## 7. Troubleshooting

| Code | Cause | Fix |
|---|---|---|
| `bad_domain` | not `kind:name`, too long, or a character outside the allow-list | Use names such as `app:mail`, `tool:cargo` |
| `bad_weight` | weight outside 1..1000 | Split a larger count into several records |
| `too_many_domains` | 10,000 domains already | Reuse broader domains |
| `too_many_outcomes` | 5,000,000 outcomes in the body | Merge or retire domains; open an issue if this is reached in real use |
| `read_only` | the body was opened read-only (or the MCP server lacks `--allow-write`) | Write through a writer |

## 8. Test evidence

* `cargo test --release -p nxdb` (2026-12-13): `tests/body_competence.rs` 5 / 5 (embodb's competence tests mirrored,
  journal bit-equality after reopen and fold, verify, history, read-only refusal, MCP tools, CLI),
  `body_competence::tests::caps_and_checks`, the format test for v1..v3 bodies, `tests/mcp_body.rs` (27 tools).
* Bench K against nexus-embodb, same numbers bit for bit: [research/nxdb58-competence.md](../research/nxdb58-competence.md).

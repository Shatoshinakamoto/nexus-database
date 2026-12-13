# NXDB-58.4: the body tools in `nxdb mcp` against nexus-embodb's MCP server (2026-12-13)

Row NXDB-58.4 (plan section 2.16) carries EMB-4 / 4b into NXDB: "body tools in `nxdb mcp` (read-only default,
`--allow-write`), same tool names as embodb; done when the MCP tests are mirrored". Code:
`crates/nxdb/src/mcp_body.rs`, wired into `crates/nxdb/src/mcp.rs`; feature page
[features/mcp-server.md](../features/mcp-server.md#body-tools-nxdb-584).

## Same tools, same answers

* The 18 tools of embodb's MCP server for the faculties NXDB has built (atlas, ledger, code graph) are offered with
  the same names, descriptions, input schemas and answer shapes. Later faculties (skills, competence, trails, vault,
  journal, ...) add their tools with their rows.
* embodb's MCP tests (`crates/nexus-embodb/tests/mcp.rs`: deny by default, the end-to-end agent flow, the stdio CLI
  with a parse error and an oversized line) are mirrored in `crates/nxdb/tests/mcp_body.rs` with the same inputs and
  expected answers, plus: code edits need the body, a writing server holds the body lock, a read-only server sees
  another writer's change, everything verifies afterwards (4 / 4 pass). One answer differs on purpose: an action of
  an unknown kind is refused by the schema check (`bad_arguments`) before the faculty would say `bad_action`.

## Speed (bench workload I, 300 rounds)

`body-vs-embodb --mcp 300 --mcp-only` ([command page](../commands/body-vs-embodb.md)) builds both servers in one
process over two copies of one generated 40-file Rust project and sends each the same JSON-RPC calls; each figure is
a whole `tools/call` (parse, schema check, act durably, build the answer). The 4-core cloud box was shared with a
model eval (about 2.5 cores busy) for both sides. Data:
[data/nxdb58/mcp-vs-embodb.json](data/nxdb58/mcp-vs-embodb.json) (numbers only). Answers: state ids, routes, task
ids, ready lists, handles, symbol text and the final checklist identical on every call (0 mismatches); both trees
back to the original after every replace was undone.

| Tool | NXDB p50 us (p99) | embodb p50 us (p99) | NXDB faster by |
|---|---|---|---|
| `atlas_observe` | 252 (2,897) | 1,143 (9,727) | 4.5x |
| `atlas_record` | 234 (4,410) | 1,075 (10,009) | 4.6x |
| `atlas_plan` | 620 (1,351) | 1,813 (6,343) | 2.9x |
| `task_add` | 320 (4,788) | 1,862 (13,321) | 5.8x |
| `task_next` | 92 (167) | 1,329 (2,297) | 14.5x |
| `task_start` | 243 (4,867) | 1,768 (14,079) | 7.3x |
| `task_finish` | 218 (2,313) | 3,117 (15,225) | 14.3x |
| `task_status` (once, 300 tasks) | 650 | 9,686 | 14.9x |
| `code_find` | 74 (115) | 320 (452) | 4.3x |
| `code_read` | 91 (151) | 275 (467) | 3.0x |
| `code_replace` | 1,685 (11,267) | 3,428 (22,399) | 2.0x |
| `code_undo` | 870 (10,472) | 3,216 (17,200) | 3.7x |
| Start (open + index the 40 files) | 8.8 ms | 174 ms | 19.7x |

## Reading

* Every tool is faster through NXDB's server, 2.0-14.9x at the median. The gaps follow the earlier rows: one
  journal line + `fdatasync` per write against SQLite's rollback journal (58.0-58.2), in-memory lookups (58.3), and
  `task_next` / `task_status` answered from memory where embodb runs SQL over the ledger (both first look for
  expired leases; neither writes when none expired).
* `atlas_plan` here plans to the newest screen of a growing chain, so its cost grows with the rounds on both sides.
* No embodb win in this workload, so no fix row from it. The code index's reopen (58.3b) does not show here because
  both servers index at start.

**Verdict:** built and kept; row NXDB-58.4 done (tests mirrored, measured against embodb, no loss).

**Reproduce:** see the [command page](../commands/body-vs-embodb.md).

# Tool routing and tool-result cache (NXDB-43)

Module `crates/nxdb/src/tools.rs`. Evidence: `docs/research/nxdb43-tool-routing.md`.

## 1. Overview
A tool-calling model gets every tool schema in every prompt. With 60 to 200 tools that costs thousands of tokens and
hurts the choice. Tool cards are stored as `tool` segments (`tools.nxdbp`, one `tool/<name>` segment per card, from MCP
`tools/list` or OpenAI `tools[]`); a router offers only the cards a request needs; results of tools the operator marked
cacheable are remembered with a time limit. Held tool calls stay with the runtime: this module never runs or holds one.

## 2. How it works
`ToolCatalog::route(request, called, mode)` scores cards by IDF-weighted word matches (stems, a small action-verb
table, name words weigh 1.5x), keeps tools already called, and a mode sets how many: `All` (baseline), `Lean`
(scores >= 50 % of best, 3..12 cards), `Recall` (>= 15 %, 8..40 cards, more when scores are close). A best score under
2.5 keeps ALL tools (fail open). `ResultCache` key = SHA-256(tool, NUL, canonical JSON of args); TTL per tool, entry and
byte caps, LRU eviction.

## 3. How it is secure
Names allow-listed (CWE-20); size, depth and count caps (CWE-400, CWE-674); a tool server cannot opt itself into
caching (the `cacheable` key in its JSON is ignored; only `set_cacheable` by the operator) (CWE-345/639); errors never
cached (CWE-524); catalog file read chunk-verified and cards re-validated (NIST SI-7); routing only chooses what is
offered, the runtime still authorises every call. Formal compliance needs assessment.

## 4. How to use it
`let cat = ToolCatalog::from_json_array(&tools_json)?; cat.set_cacheable("get_invoice", 300)?;`
`let sel = cat.route(user_text, &called, RecallMode::Recall);` offer `sel.names` to the model. Cache:
`cache.get(&cat, tool, &args, now)`, on `Missing`/`Stale` run the tool, then `cache.put(...)`.
`write_catalog` / `read_catalog` store and load `tools.nxdbp`. On the command line: `nxdb tools route tools.json --request
TEXT`, with `--mode recall` as the default and at most 64 tools (`--max-tools`, 0 = no cap; NEXUS refuses more than 64).
`all_kept: true` says that every tool of the catalog is offered. After a cut by `--max-tools` it is false and `capped` is
true, also when no tool matched the request.

## 5. Dependencies
None new: serde_json, sha2 =0.10.9 (already pinned). CVE status: no new crate; last live OSV check of the pinned set is
recorded by the lead in SECURITY-LOG.

## 6. Limitations
Word matching: a request naming no tool noun ("who owes us money") relies on the fail-open rule. Token numbers are
estimates (bytes / 4). The large test catalog is synthetic; with real models only five calls per model were tried (section 8 of
this page). Cache hit rate unmeasured.
Cacheable flags are the operator's duty: never flag a tool with side effects.

## 7. Troubleshooting
`tool name not allowed`: use 1..64 of A-Z a-z 0-9 _ . -. `duplicate tool name`: a name must be unique in a catalog.
Everything offered: the request matched no tool well (lower scores than 2.5). Name the thing that the tool works on ("invoice",
"calendar"). `Recall` is the default already, so choosing it changes nothing. If all tools are offered, the answer is still
right; it only costs more tokens.

## 8. Test evidence
- Synthetic catalog of 120 tools: [research/nxdb43-tool-routing.md](../research/nxdb43-tool-routing.md).
- Three real models on a processor (0.8B, coder 1.5B, coder 7B; PC-NXDB-43-1b, 2026-12-20): `recall` gave the same calls and
  answers as all tools, 5 of 5 per model, with 59 % fewer prompt tokens. `lean` saved 70 % but one call of the 7B model came
  back in a form that the runtime does not read, so `recall` became the default. This repository has no `HistoryTest/`
  folder; the result is recorded in [the change log](../CHANGELOG.md) and the plan row NXDB-43.

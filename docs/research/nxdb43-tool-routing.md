# NXDB-43 tool routing and result cache: measurement

Test: `cargo test -p nxdb --lib tools:: -- --nocapture` (`crates/nxdb/src/tools.rs`). 120-tool synthetic catalog
(30 nouns x list/get/create/delete, OpenAI schema), 79 labelled requests (72 single-tool in two wordings, 3 two-tool,
4 hard requests that name no noun). Prompt tokens are ESTIMATED as bytes / 4 (the real tokenizer is a PC check).

| mode | needed tool kept | mean tools offered | est. prompt tokens per request | requests that fell back to all tools |
|---|---|---|---|---|
| all (baseline) | 79/79 | 120.0 | 8,973 | 79 |
| lean | 79/79 | 13.0 | 997 (-89 %) | 4 |
| recall | 79/79 | 36.5 | 2,695 (-70 %) | 4 |

Accuracy of the choice never fell below all-tools on this set. The 4 hard requests are caught only because a request
whose best score is under 2.5 keeps every tool (fail open); they cost the full tokens. Results: the 120-tool catalog is
templated, so word overlap is cleaner than in a real catalog; the numbers show the mechanism works, not a real-world
saving.

**Real models (PC-NXDB-43-1b, 2026-12-20, processor only, 0.8B / coder 1.5B / coder 7B).** With catalogs of 36 and 120 tools,
`recall` matched all-tools on every model (5 of 5 calls, the same answers) with 59 % fewer prompt tokens. `lean` saved 70 % and
lost one call of the 7B model. Since then `nxdb tools route` uses `recall` by default and caps the list at 64 tools.

Cache: tested rules only (operator flag, TTL, byte cap with LRU, errors never stored, key order independent). No hit
rate was measured: it depends on the agent's repeat calls, which synthetic data cannot show. Studied: no speed claim.

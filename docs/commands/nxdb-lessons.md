# `nxdb lessons` (NXDB-55)

Experience memory of one store. Runs as the normal user (writes only inside the store folder). Output: JSON on
stdout; errors: one line on stderr, exit 1 (what the store refuses, for example `store_needs_two_topics`, or `store_part_away` when a part of it is in an archive) or 2 (a missing
argument or an unknown sub-command; the help follows).

```
nxdb lessons <sub> <store-dir> ...
```

| Sub | Arguments | What it does |
|---|---|---|
| `record-failure` | `<tool> <error> [--context TEXT]` | record one failure; prints the lesson (with `signature`). `summary_not_updated` with a code, and a warning on stderr, when the store's own text about a lesson whose fix failed could not be changed; the failure is recorded, so the exit code stays 0. Do not record it again: the next `record-failure` or `verify` of this lesson brings the text up to date, and `lookup` shows the right one at once |
| `record-fix` | `<signature> <fix> [--source LABEL]` | add a fix candidate; LABEL is 1-16 lower-case letters: `person` starts at confidence 0.6, `peer` 0.2, anything else (e.g. `agent`) 0.3. A fix over the size limit is refused (`text_too_long`), not cut: the end of a fix is often the step that makes it safe |
| `verify` | `<signature>` | the call succeeded after the fix: consolidate, teach `lessons/<tool>`, delete samples |
| `lookup` | `<tool> <error>` | the lesson for this error's shape, or nothing |
| `similar` | `<tool> <error>` | up to 5 near shapes (hints) |
| `fixes` | `<signature>` | the fix candidates, best first |
| `list` | `[--tool T] [--status S]` | up to 200 lessons |
| `stats` / `digest` | | counts; the last 7 days |
| `compact` | | settle old open lessons (unresolved), cap samples |
| `fold` | | fold the journal into `lessons.nxdbp` now |
| `delete` | `<signature>` | delete a lesson and its samples; a warning on stderr names an archive that may still hold its taught summary ([tiers](../features/tiers.md#forgetting-a-document)) |
| `merge-families` | | merge shapes of one tool that share a fix |
| `import-history` | `<runs-dir>` | learn from a HistoryTest `runs/` folder |
| `query` | `<query>` | the older `lessons::quick` notes; read-only, and a folder that does not exist is refused, not made |

Security: error and fix text are untrusted: capped and scrubbed of secrets before storage (CWE-532); no flag here
is dangerous. MCP: `nxdb mcp --lessons STORE` offers the read tools; `--allow-write` adds the write tools.

Examples: see [features/experience-memory.md](../features/experience-memory.md).

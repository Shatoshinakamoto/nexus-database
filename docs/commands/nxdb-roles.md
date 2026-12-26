# `nxdb roles` (NXDB-54)

Specialist roles from an agent roster. Runs as the normal user. Output: JSON on stdout; errors one line on stderr,
exit 1 (runtime) or 2 (usage).

```
nxdb roles import <roster-dir> <store-dir> [--upstream LABEL] [--out NEW-roster.json]
nxdb roles pick   <store-dir> <task | -> [--mode search|tree] [--k 1..50]
nxdb roles eval   <store-dir> <tasks.jsonl> [--mode search|tree] [--k 1..50]
```

| Flag | Type | Default | What it does |
|---|---|---|---|
| `--upstream LABEL` | string | empty | provenance label stored with the roster |
| `--out FILE` | new path | none | write the roster JSON (`nexus-roster-v1`) to a NEW owner-only file |
| `--mode` | `search` \| `tree` | `search` | BM25 vote over roles, or catdb's tree walk (beam 3) |
| `--k` | 1..50 | 5 | roles that vote in `search` mode |

`import` builds a new store when `<store-dir>` does not exist, else teaches the roles into it. A new store needs at least
two roles, because a store with one topic cannot route. `import` does not charge a wear ledger.
Roster files are untrusted: read with caps, symlinks skipped, never executed; requested tools are reported in
`tools_requested_by`, never granted. `eval` reads JSONL rows `{"task": ..., "division": ...}` (64 MiB cap) and
prints accuracy, in-suggestion rate, per-division counts and misses.

Example: see [features/notebook-and-roles.md](../features/notebook-and-roles.md).

# Experience memory (NXDB-55)

## Overview
An NXDB store remembers what went wrong and what fixed it, like catdb's lessons (LRN): failures of tools, tests
or queries are grouped by the shape of their error, a fix is recorded and verified, then the lesson is consolidated
into a short summary that is taught to the store under topic `lessons/<tool>` (so composed context and the chat
hook bring it into prompts) and the raw error samples are deleted. Code: `crates/nxdb/src/lessons.rs`,
`lessons_text.rs`, `mcp_lessons.rs`. (`lessons::quick` is the older single-folder note store the runtime's
`/v1/nexus/nxdb/lessons/op` route uses; it is unchanged.)

## How it works
```mermaid
stateDiagram-v2
  [*] --> open: failure recorded
  open --> learned: fix recorded
  learned --> verified: same call succeeds (summary taught, samples deleted)
  verified --> regressed: fails again
  regressed --> learned: new fix
  open --> unresolved: too old (summarised, samples deleted)
```
- Shape and signature: the error is scrubbed of secrets, numbers, paths, ids and quoted values are replaced by
  placeholders (test and symbol names kept), and the signature is SHA-256 over tool + shape (same rules as catdb).
- Files in the store folder: `lessons.nxdbp` (checkpoint partition, every chunk SHA-256 checked, Merkle root),
  `lessons.journal` (hash-chained changes since the checkpoint, folded at 256 KiB), `lessons-samples.journal`
  (scrubbed raw samples, rewritten without a lesson's samples when it is consolidated).
- Fix candidates carry success / failure counts; the best by posterior mean is shown. Shapes of one tool that share
  a fix merge into a family; near shapes are offered as hints (off by default in MCP, as in catdb).

## How it is secure
| Threat | Control | Reference |
|---|---|---|
| Secrets in error text | scrubbed before storage; text caps | CWE-532, CWE-200 |
| Storms of failures | per-lesson and global sample caps, lesson cap with eviction, 8 candidates per lesson | CWE-400, CWE-770 |
| Bad labels or tampered files | allow-lists; journal hash chain; checkpoint chunks checked; changed byte refused | CWE-20, CWE-345, NIST SI-7 |
| Two writers | edit lock and re-read before every write; torn last line cut | CWE-362, CWE-662 |
| Model running a fix | fixes are reference text with a confidence; MCP write tools only with `--allow-write` | OWASP LLM01, LLM06 |
| File access | owner-only files | CWE-732 |

## How to use it
```
nxdb lessons record-failure STORE cargo "error[E0433]: failed to resolve: use of undeclared crate 'serde'"
nxdb lessons record-fix STORE <signature> "add serde to Cargo.toml" --source person
nxdb lessons verify STORE <signature>
nxdb lessons lookup STORE cargo "error[E0433]: failed to resolve: use of undeclared crate 'tokio'"
nxdb mcp --lessons STORE [--allow-write]      # lesson_lookup, lessons_list, lesson_record_failure, ...
```
All commands: [commands/nxdb-lessons.md](../commands/nxdb-lessons.md).

## Dependencies
serde / serde_json, sha2 (already pinned in Cargo.lock; no new crate). OSV check of the lock file: unchanged.

## Limitations and known risks
- Bytes on disk 17 % above catdb on the 300-shape bench until the store's edit journal is compacted.
- The runtime route still uses `lessons::quick`; moving it to `Lessons` is open (NXDB-52 follow-up).

## Troubleshooting
- `not_a_store`: the folder has no NXDB store (`nxdb store build` first).
- `damaged`: the journal or checkpoint failed its check; restore from backup; nothing is guessed.
- `no_fix`: verify needs a recorded fix first.

## Evidence
[research/nxdb55-lessons-vs-catdb.md](../research/nxdb55-lessons-vs-catdb.md); tests `crates/nxdb/tests/lessons.rs`.

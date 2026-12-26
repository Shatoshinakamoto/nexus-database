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
  verified --> regressed: fails again (summary taught again, it says so)
  regressed --> learned: new fix
  open --> unresolved: too old (summarised, samples deleted)
```
- Shape and signature: the error is scrubbed of secrets, numbers, paths, ids and quoted values are replaced by
  placeholders (test and symbol names kept), and the signature is SHA-256 over tool + shape (same rules as catdb).
- Files in the store folder: `lessons.nxdbp` (checkpoint partition, every chunk SHA-256 checked, Merkle root),
  `lessons.journal` (hash-chained changes since the checkpoint, folded at 256 KiB), `lessons-samples.journal`
  (scrubbed raw samples, rewritten without a lesson's samples when it is consolidated).
- When a verified fix fails again, the lesson becomes `regressed` and its taught summary is written anew at once: its first
  sentence names the lower confidence and says "status regressed: the error came back", so composed context does not go on
  praising the fix. When another fix is shown from then on that did not fail itself, the sentence says "not tried yet" (or
  "not tried since") and that an earlier fix failed; when a fix recorded after that fails too, it says "failed: the error
  came back". Further failures write the summary again at most once for each untried fix and once more. When the store
  cannot be edited, the failure is counted all the same and the summary follows at the next failure or `verify`. The `summary` that
  `lookup` and `list` show is always the one for the present state.
- A lesson forgets only a document whose source is this lesson (`lesson:<signature>`). When its summary was forgotten by
  hand and the number now belongs to another document, that document stays.
- At `max_lessons` the least useful lesson makes room for a new failure. One whose summary cannot be forgotten at that
  moment (its partition is archived or damaged) is passed over; without another one the memory goes over the limit for a
  while.
- Fix candidates carry success / failure counts; the best by posterior mean is shown. Shapes of one tool that share
  a fix merge into a family; near shapes are offered as hints (off by default in MCP, as in catdb).

## How it is secure
| Threat | Control | Reference |
|---|---|---|
| Secrets in error text | scrubbed before storage; text caps | CWE-532, CWE-200 |
| Storms of failures | per-lesson and global sample caps, lesson cap with eviction, 8 candidates per lesson | CWE-400, CWE-770 |
| A fix that failed stays recommended in the store's own text | when the text of a lesson cannot be brought up to date, `record-failure` says so (`summary_not_updated`) and warns; the lesson itself is right, and `lookup` and `list` show its text for the state that it is in | CWE-754 |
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
- `store_part_away`: a part of the store that this step needs is in an archive, or on a warm drive that is not connected.
  Nothing is damaged. `nxdb store tiers STORE status` shows where it is. An archived part comes back with `move --to hot`; for a warm
  drive, connect it ([tiers](tiers.md)).
- `summary_not_updated` in the answer of `record-failure`, with a warning on stderr: the failure is recorded, but the store's text about
  this lesson could not be changed, for the reason that the code names (often `store_part_away`). Questions to the store can get the old
  text, which still calls the fix good. `lessons lookup` gives the right state and text. The next `record-failure` or `verify` of this
  lesson tries again. Do not record the same failure a second time for it: it would count twice.
- `no nxdb store there: ...`: the folder is missing or holds no `router.nxdbp`. Check the path.
- `store`: the store did not take the step (a damaged file, or a disk that is full or read-only).
- `no_fix`: verify needs a recorded fix first.
- `store_needs_two_topics`: the store has one topic. Such a store cannot route, and nothing can be taught to it. Build a
  new store from a corpus with two or more topics (`nxdb store build` refuses fewer since 2026-12-22).

## Evidence
[research/nxdb55-lessons-vs-catdb.md](../research/nxdb55-lessons-vs-catdb.md); tests `crates/nxdb/tests/lessons.rs`.

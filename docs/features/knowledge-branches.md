# Knowledge branches (`nxdb branch`, UNXDB-1)

## Overview
Git-style branches over a document catalog: snapshot what a store holds, try changes on a branch (speculative facts,
new learned pages), compare branches, and merge back only when the changes are wanted. Replaces the in-memory demo
in `branch_proof.rs` (audit 2026-12-19: "Zero-Copy Catalog Branching" and "Three-Way Verified Catalog Merge" were
STUB). Code: `crates/nxdb/src/knowledge_branch.rs`; command: [commands/nxdb-branch.md](../commands/nxdb-branch.md).

## How it works
A repository is a folder:

| Path | Holds |
|---|---|
| `commits/<id>.json` | one immutable commit: `parents` (0, 1 or 2), `docs` (document key -> SHA-256 of its text), `message`, `unix_ms`; `<id>` is the SHA-256 of the file's exact bytes |
| `refs/<branch>` | the commit id the branch points at |
| `lock` | present while a writer changes refs |

```mermaid
graph LR
  R[root] --> A[snapshot of store] --> B[main: operator note]
  A --> C[learned: snapshot after teach]
  B --> M[merge commit, parents B and C]
  C --> M
```

- **Zero copy:** creating a branch writes one ref file; no commit, catalog or document is copied.
- **Snapshot:** `snapshot` reads every verified partition of a routed store and commits its catalog
  (`"<topic>#<doc id>"` -> text digest). A partition that fails its check refuses the snapshot.
- **Three-way merge:** the merge base is the common ancestor nearest to both heads. Per key: a side that did not
  change it takes the other side's version (including a delete); identical changes are kept; different changes are
  conflicts. Two keys that no store can hold together are conflicts too: one document number in two topics, or the same
  text under two numbers of one topic. That is normal when both sides taught something new, because `store teach` takes
  the next free number on each side. With `--strategy fail` (default) a conflict refuses the merge and writes nothing;
  `ours` / `theirs` resolve it: of such a pair the key of the other side is dropped, or goes back to the text it had. A document
  that one side only moved to another topic or number keeps its old key when its new one loses, so a merge never drops a text
  that no side deleted. A fast-forward moves the ref; merging an ancestor reports `up_to_date`.
- **Ancestry proof:** a commit id hashes its parents' ids, so one id pins the whole history; `verify` re-checks it.

## How it is secure
| Threat | Control | Standard |
|---|---|---|
| Edited commit file | every read hashes the file and compares with its name; mismatch refuses the read, `verify` fails | NIST SI-7, CWE-345 |
| Path traversal through names | branches `[A-Za-z0-9._-]{1,64}` not starting with `.`; ids 64 lowercase hex; keys 1..256 bytes, no control characters | CWE-22, CWE-20, CWE-117 |
| Huge or growing files | reads capped through `take(cap+1)` (256 MiB commits, 128 B refs); at most 1,000,000 keys and 100,000-commit walks | CWE-400, CWE-367 |
| Two writers racing | `lock` file created exclusively; refs move only if they still hold the commit read (compare-and-swap) | CWE-362 |
| Torn writes | temp file, `sync_all`, rename, folder sync | CWE-662 |
| Link planted at the repository path | `init` refuses an existing path; `open` refuses links for the folder and its subfolders | CWE-59 |
| Apply with a forged or missing text | every taught text is found by its digest and re-hashed; preflight refuses missing texts, bad keys, repeated ids before any write; sources read only from verified partitions; result re-checked from a fresh open | NIST SI-7, CWE-345, CWE-20 |
| Other local users | folders 0700, files 0600 (Unix); owner-only inherited ACL (Windows) | NIST AC-3, AC-6 |

## How to use it
```bash
nxdb branch init repo
nxdb branch snapshot repo main ./store -m "before learning"
nxdb branch create repo learned
nxdb store teach ./store --leaf rust/systems/nvme --file new.txt
nxdb branch snapshot repo learned ./store
nxdb branch diff repo main learned
nxdb branch merge repo learned main          # exit 1 and nothing written on conflicts
nxdb branch merge repo learned main --strategy theirs
nxdb branch apply repo main ./other-store --from ./store   # make another store match main
nxdb branch log repo main --limit 5
nxdb branch verify repo
```

## Dependencies
No new crate: `serde`/`serde_json` (pinned in Cargo.lock) for commit files, `sha2 =0.10.9` for ids. RustSec audit of
the lock file clean on 2026-12-20 (`cargo audit --deny warnings`).

## Limitations & known risks
- A branch records which documents (by digest) a catalog holds; it does not store the texts. `nxdb branch apply`
  (2026-12-21, `branch_apply.rs`) changes a store to match a catalog, taking texts from the store itself and
  `--from` stores by digest; a text that is in none of them refuses the apply. An apply is many edits, not one
  transaction: if it stops midway (crash, edit error) the store is partial and the report's `matches` is false;
  running it again finishes it. Document sources (citations) are not carried over by an apply.
- The lock is a plain file: a crashed writer leaves it behind; remove `lock` after checking no writer runs.
- Commits are not signed; integrity is against accidental or local edits, not against someone who can rewrite the
  whole folder. `nxdb sign` signs partition files (`.nxdbp`), not commit ids: to share a state with a signature, make a
  snapshot of the applied store with `nxdb snapshot create --key-dir DIR`.

## Troubleshooting
| Message | Fix |
|---|---|
| `another writer holds the branch repository lock` | wait, or remove `<repo>/lock` if no `nxdb branch` runs |
| `commit … does not match its hash` | the file was changed; restore it from a copy (`verify` lists the first bad one) |
| `branch … changed while this command ran` | run the command again |
| `partition … failed its check` on snapshot | run `nxdb verify <store>/parts/<file>` on the file that is named, and restore it from a copy |
| `partition … is in archive …` or `… is on the warm drive …` on snapshot or apply | nothing is damaged: bring the partition back with the command in the message (`nxdb store tiers STORE move --to hot`), then run it again |
| `nothing changed` | the commit would not change the catalog |
| `N conflicting keys; nothing merged` | `conflicts` lists them. Keep one side with `--strategy ours` or `theirs`. To keep both of two new documents with the same number: forget one in its store, teach it again with another `--id`, take a new snapshot of that store, merge again |
| `two catalog keys use id N` or `would hold the same text twice` on apply | a catalog merged before 2026-12-26 or written by hand; remove one of the two keys with `nxdb branch commit REPO BRANCH --delete KEY`. Keys like `notes#5` made by hand with `commit --put` count as document 5 of topic `notes` |
| `no source store holds the text of KEY` on apply | add `--from STORE` with the store that branch was snapshotted from |

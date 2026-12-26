# `nxdb branch`

Persistent knowledge branches (feature page: [features/knowledge-branches.md](../features/knowledge-branches.md)).
No privileges needed; run as the user who owns the repository folder. Output is JSON on stdout; errors one line on
stderr. Exit codes: 0 ok, 1 runtime error or refused merge (conflicts), 2 usage error. No environment variables.

## Synopsis
```
nxdb branch init     <repo>
nxdb branch list     <repo>
nxdb branch verify   <repo>
nxdb branch create   <repo> <name> [--from BRANCH]
nxdb branch delete   <repo> <name>
nxdb branch commit   <repo> <branch> [--put KEY FILE ...] [--delete KEY ...] [-m MSG]
nxdb branch snapshot <repo> <branch> <store> [-m MSG]
nxdb branch diff     <repo> <base> <head>
nxdb branch merge    <repo> <from> <into> [--strategy fail|ours|theirs] [-m MSG]
nxdb branch apply    <repo> <branch|commit> <store> [--from STORE ...] [--dry-run]
nxdb branch log      <repo> <branch|commit> [--limit N]
```

## Subcommands
| Subcommand | Does | Writes |
|---|---|---|
| `init` | creates `<repo>` (must not exist) with `main` on an empty root commit | new folder |
| `list` | `{branch: head}` | no |
| `verify` | re-hashes every commit, checks parents and refs; `{commits, branches}` | no |
| `create` | new branch at the head of `--from` (default `main`); copies nothing | one ref |
| `delete` | removes a ref (not `main`); commits stay | one ref |
| `commit` | one commit changing the listed keys | commit + ref |
| `snapshot` | the store's whole catalog becomes the branch's catalog (one commit) | commit + ref |
| `diff` | `{added, modified, removed}` from base to head (names or commit ids) | no |
| `merge` | three-way merge of `<from>` into `<into>`; conflicts are different changes of one key, one document number in two topics, and the same text under two numbers of a topic | commit + ref, or nothing on conflicts |
| `apply` | makes `<store>` hold exactly the catalog (keys `<topic>#<id>`): forgets documents not in it, teaches new or changed ones with their id; texts the store lacks come from `--from` stores, found by digest and re-hashed. Refused before any write if a text is missing, a key is bad, an id repeats or a topic would get the same text twice (the message names the keys and the way out). Prints `{added, modified, removed, dry_run, matches}`; exit 1 if the store does not match afterwards (run again to finish) | the store (through its own edit path), or nothing with `--dry-run` |
| `log` | first-parent history, newest first | no |

## Flags
| Flag | Type | Default | Allowed | Meaning / security note |
|---|---|---|---|---|
| `--from` | branch | `main` | existing branch | start point of `create` |
| `--from STORE` (apply) | path, repeatable | none | at most 16 store folders | stores read (verified partitions only) for texts the target lacks; never written |
| `--dry-run` (apply) | switch | off | | print the plan, write nothing |
| `--put KEY FILE` | key, path | none | key 1..256 bytes, no control chars | sets KEY to the SHA-256 of FILE (streamed; contents never printed) |
| `--delete KEY` | key | none | a key on the branch | removes the key; an absent key is an error |
| `-m` | text | `""` | at most 1,024 bytes, no control chars except newline | commit message |
| `--strategy` | word | `fail` | `fail`, `ours`, `theirs` | `ours`/`theirs` silently pick a side for every conflict; of two keys that cannot live together the other side's is dropped or goes back to its old text. Review `conflicts` in the output |
| `--limit` | number | 20 | 1..100,000 | log length |

## Examples
```bash
# Basic
nxdb branch init kb && nxdb branch create kb exp
# Common: record an operator document and compare
nxdb branch commit kb exp --put policies/retention retention.md -m "draft policy"
nxdb branch diff kb main exp
# Advanced: snapshot a store before and after learning, merge, keep main's side of conflicts
nxdb branch snapshot kb main ./store && nxdb store teach ./store --leaf a/b/c --file page.txt
nxdb branch create kb learned && nxdb branch snapshot kb learned ./store
nxdb branch merge kb learned main --strategy ours -m "keep reviewed versions"
# Apply the merged main catalog to a second store, taking new texts from the learning store
nxdb branch apply kb main ./prod-store --from ./store --dry-run
nxdb branch apply kb main ./prod-store --from ./store
```

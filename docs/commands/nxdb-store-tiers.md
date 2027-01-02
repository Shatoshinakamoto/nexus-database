# `nxdb store tiers` (NXDB-56)

```
nxdb store tiers <store-dir> <init|claim|policy|status|plan|apply|move|detach|attach|deleted|verify> [options]
```
Runs as the normal user; needs write access to the store and tier folders only. JSON on stdout; exit 1 runtime
error, a refused move, copies kept because of damage (`kept_copies`), or a `verify` that found an error; 2 usage error.

| Sub | Options | What it does |
|---|---|---|
| `init` | `--warm DIR --archive DIR` + policy flags | create `tiers.nxdbt` with a random tag; folders created, canonical, not links. Each tier folder gets a note that names this store as its owner |
| `claim` | | make this store the owner of its tier folders. Needed once after the store was moved, and then before any other command of the tiers, because only the owner removes older copies; also for tiers that a program from before 2026-12-22 made, and when a drive is gone for good (missing folders are made again, empty). Refused in a copy while the original is still there. `unlisted_warm` (only when there are any) names files in the warm folder that the store does not use; nothing deletes them without `apply --remove-unlisted` |
| `policy` | policy flags | change the policy (only the flags given) |
| `status` | | tiers, bytes per tier, seals; `uses_counted` says which programs count uses; `warm_folder` and `archive_folder` say whose files lie there: `own`, `unclaimed`, `not connected` or `belongs to PATH` |
| `plan` | | the moves `apply` would make (dry run), with `uses_counted`: a partition that only an uncounted program reads looks unused ([which readers count](../features/tiers.md#which-readers-count)) |
| `apply` | `--wear-ledger FILE` or `--dry-run`, `--remove-unlisted` | make the planned moves. `--remove-unlisted` also deletes the files of `unlisted_warm` whose partition is whole in `parts/` and lists them in `removed_unlisted`; for a partition that is in an archive, run `move --to hot` first. **Look first** (`--dry-run --remove-unlisted`): after an older backup of the store was put back, these files may be the only copy of newer data ([why](../features/tiers.md#troubleshooting)). Exit 1 when a planned move was refused, also when others were made; the next `apply` tries it again; `not_removed` (only when there are any) lists outdated copies that could not be deleted, with their paths; `left_in_place` says how many copies were left because the folder is not this store's own, and what to do; `kept_copies` (exit 1) lists warm copies that were kept because the file in `parts/` is damaged |
| `move` | `--to hot\|warm\|archive` (`--part FILE` ... or `--all`), `--wear-ledger FILE` or `--dry-run` | move chosen partitions; `not_removed`, `left_in_place`, `kept_copies` and `unlisted_warm` as for `apply`. Exit 1 when any move was refused, so a script stops before it deletes an archive |
| `detach` | `<aNNNNNN.nxar> --to DIR` | move an archive to offline media; also the first step to get rid of an archive ([forgetting a document](../features/tiers.md#forgetting-a-document)). `only_here` is the number of partitions that are in this archive and nowhere else; while it is not 0, keep the file |
| `deleted` | `<aNNNNNN.nxar>` | say that you deleted a detached archive file, so that forgets stop naming it. Deletes nothing itself. Refused while the archive is attached or holds the only copy of a partition |
| `attach` | `<archive-file> [--wear-ledger FILE]` | bring an archive back; every byte checked first |
| `verify` | | check warm copies and every archive and the seal chain; exit 1 when `errors` is not empty; `outdated_warm` (only when there are any) names partitions whose warm copy is older than the hot one, and `unlisted_warm` files in the warm folder that the store does not use. Both are no error, but they can hold text that was forgotten since: `apply` removes the first kind, `apply --remove-unlisted` the second, for partitions that are in `parts/`. `unlisted_archives` (only when there are any) names archives in the archive folder that the store does not know, for example after an older backup of it was put back; nothing in the program deletes them ([why](../features/tiers.md#troubleshooting)) |

`nxdb tiers verify-seals <dir>` (without `store`) is another command. It is read-only and checks the chain of seals of the earlier, generic kind of tier
folder, the one with a `tiers.json`, and prints `{verified_seals}`. A folder that does not exist or has no `tiers.json` is refused, so that "0 seals"
never reads like a passed check. For a store with tiers use `nxdb store tiers <store-dir> verify`.

Policy flags (u64): `--warm-after N` (queries without a use before hot goes warm; default 2,000; 0 never),
`--archive-after N` (20,000; 0 never), `--promote-uses N` (3), `--hot-max-bytes N` (0 = no cap).

Security notes: `--dry-run` writes nothing. Without `--wear-ledger`, `apply` and `move` refuse (no unbudgeted
writes). A store that is a copy of another one (`cp -r`) never writes to or deletes from the other's tier folders.
`attach` reads untrusted media and refuses any changed byte. `not_removed` prints full paths, so that you can
delete the files: do not paste the report where the folder names are private.

## Messages
| Message | Meaning and what to do |
|---|---|
| `the store has no tiers: run ...` | every sub-command except `init` needs tiers; run the `init` line that the message shows |
| `N of M moves were refused (see "refused" above)` | the report names the reason for each: the wear budget of the day (with the size of the move), a folder that is not connected, or one that belongs to another store |
| `N partitions in parts/ are damaged, so their copies in the warm folder were kept ...` | check both files with `nxdb verify FILE` and put the good one into `parts/` |
| `the warm folder holds another file of this name, which this store does not use ...` | a move to warm was refused, because the file there may be the only copy of another state of the store; see `--remove-unlisted` |
| `the archive folder already holds aNNNNNN.nxar, which this store does not know ...` | another state of the store made that archive, and an older backup was put back since; nothing was written. Move the file out of the folder or delete it yourself when no state of the store needs it |
| `no nxdb store there: ...` | the folder is missing or holds no `router.nxdbp`: check the path |
| `N problems were found (see "errors" above)` | `verify` found a damaged or missing copy or a broken seal chain; restore the file from a copy and run it again |
| `this use is missing in the counts of the tiers: ...` | a warning of the asking command: its answer stands, but another program was editing the store or the folder cannot be written |

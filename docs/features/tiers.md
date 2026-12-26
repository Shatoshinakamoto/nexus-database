# Store tiers: hot, warm, archive (NXDB-56)

## Overview
A store's partitions live on one of three tiers: **hot** (the store's own `parts/` folder; put the store on the
fastest drive), **warm** (`<warm>/<tag>/`, a bigger or slower drive, still read by queries) and **archive** (sealed
`.nxar` files in `<archive>/<tag>/`, not read until restored). Partition uses are counted, and a planner turns the counts
into moves (see [Which readers count](#which-readers-count)); every move is charged to the destination drive's
wear budget. Archives form a hash chain and can be detached to offline media and re-attached after every byte is
checked. Matches catdb / `.dbrt` DBA-2 and DBA-4.
Code: `crates/nxdb/src/store_tiers.rs` (module `nxdb::store::tiers`). (The separate `nxdb::tiers` module and the
`nxdb tiers verify-seals` command are an earlier generic tier store and are unchanged.)

## How it works
```mermaid
flowchart LR
  Q[store query] -->|uses| U[tiers-uses.json]
  U --> P[plan: warm_after / archive_after / promote_uses / hot_max_bytes]
  P --> M[move: copy -> fsync -> verify chunks + root -> wear charge -> state -> remove old]
  M --> H[hot parts/]
  M --> W[warm folder]
  M --> A[archive aNNNNNN.nxar, seal = SHA-256 over manifest naming previous seal]
  A -->|detach| O[offline media]
  O -->|attach: seal, chain, tag, every entry SHA-256| A
```
State: `tiers.nxdbt` (`nxdb-tiers-v1`, written atomically under the store's edit lock), `tiers-uses.json`.
In each `<tier folder>/<tag>/` lies `store-owner.json` (`{"format":"nxdb-tier-owner-v1","store":"/path/of/the/store"}`).
It says which store the files belong to; `init` and `claim` write it. A copy of a store (`cp -r`) has the same tag and
reads the same tier folders, but the note names the original, so the copy never changes or deletes anything there.
A partition moved while a reader has the store open is found again at its new place and its root checked.

### Which readers count
The planner knows only the uses that were counted. A partition that only an uncounted program reads looks unused and can go
to the archive, where that program cannot read it any more.

| Program | Counts |
|---|---|
| `nxdb store query` | always, when the store has tiers |
| `nxdb compose`, `compose-batch`, `explain`, `sweep-slices`, `serve`, `mcp` | when started with `--count-uses`. Without it they write no counts, because some callers run them where they cannot write (`serve` still writes its access log `audit.jsonl` there) |
| `store batch`, the benchmarks, `notebook`, other programs that open the store through the library | no (the library: `Store::count_uses`) |

So start every program that answers questions with `--count-uses` before you plan with `--archive-after`. `status`, `plan`
and `apply` repeat the rule in `uses_counted`. A program that stays open writes its counts every 64 questions or once a
minute. `serve` looks at the clock each second, so one that is stopped or killed loses the questions of its last minute at
most (of up to 64). `mcp` looks at the clock when a question comes and writes what is left when its input ends; one that is
killed loses its last 63 questions at most. A question that would have needed an archived partition
counts as a use of it, so a later `apply` brings it back after `--promote-uses` of them; `move --to hot --part FILE` does it
at once.

## How it is secure
| Threat | Control | Reference |
|---|---|---|
| Changed or swapped partition / archive | chunks + Merkle root checked before the state names a copy; attach checks seal, chain, tag and every entry over the bytes copied in (no check-then-use window) | NIST SI-7, CWE-345, CWE-367 |
| Losing data in a crash | copy to temp, fsync, publish without clobber, state replaced atomically, source removed last | CWE-459, CWE-662 |
| Path tricks | only `pNNNNNN.nxdbp` / `aNNNNNN.nxar` names inside `<tier>/<tag>`; tier folders canonical, not links; `O_NOFOLLOW` | CWE-22, CWE-59 |
| Drive wear | every real move charged to the wear ledger first and refused over budget; the CLI requires `--wear-ledger` | NIST SC-5 |
| Readers write into a store that they should only read | counting is off for them unless `--count-uses` is given; it writes one file of numbers, takes the edit lock without waiting, and never holds up or refuses an answer | NIST AC-6, CWE-400 |
| Hostile state files | size caps before parsing, strict JSON, saturating counters | CWE-400, CWE-190, CWE-20 |
| Races with teach / forget / compact | moves, seals, detach and attach hold the store's edit lock | CWE-362 |
| A copied store deletes partitions the original still needs | the owner note: without it naming this store, nothing in a tier folder is written or removed; `claim` needs the person's word and is refused while the original is there | CWE-459, NIST AC-3 |
| An archive is deleted that holds the only copy | `detach` and the forget's steps say how many partitions are only in it, `deleted` refuses then, and a `move` with a refused partition ends with exit 1 | CWE-754, NIST CP-9 |
| Forgotten text living on in an older copy | `forget` removes the outdated warm copy at once and names every place that may still hold the text; an old copy that `apply` or `move` cannot remove is listed in `not_removed`. A store that was moved keeps its record of the older copies until `claim`, and `apply`, `move`, `claim` and `verify` list files in the store's own warm folder that it does not use (`unlisted_warm`). After an older backup was put back, `forget` also names an archive of the newer state that holds this partition, and `verify` lists such archives (`unlisted_archives`) | CWE-212, CWE-459 |
| The only good copy of a partition is deleted | a warm copy goes only after the file in `parts/` passed a full check (`kept_copies` otherwise, exit 1). A warm copy counts as an older one only when it is the very copy that this store made (same Merkle root as noted). Every other file, for example after a backup of the store was put back, is never deleted or replaced without `apply --remove-unlisted`, also not by `forget`; an archive that the store does not know is never replaced or deleted | CWE-354, CWE-459, NIST CP-9 |

## How to use it
```
nxdb store tiers STORE init --warm /mnt/hdd/nxdb-warm --archive /mnt/hdd/nxdb-archive --warm-after 2000
nxdb store query STORE "some question"              # counts uses once tiers exist
nxdb serve STORE --count-uses                       # a server that shall count too
nxdb store tiers STORE plan                         # dry run
nxdb store tiers STORE apply --wear-ledger ~/.nxdb/wear.json
nxdb store tiers STORE detach a000001.nxar --to /media/offline
nxdb store tiers STORE attach /media/offline/a000001.nxar --wear-ledger ~/.nxdb/wear.json
nxdb store tiers STORE verify
```
All commands: [commands/nxdb-store-tiers.md](../commands/nxdb-store-tiers.md).

## Forgetting a document
`nxdb store forget` works on the partition file that queries read. With tiers there can be older copies of the same
partition. What happens to them:

| Where | What forget does | What stays readable |
|---|---|---|
| hot (`parts/`) | the file is replaced without the document | nothing |
| warm folder | the outdated copy is removed at once | nothing, unless the drive is not connected, refuses the removal, or the folder belongs to another store: the report then says `warm`, and the next `store tiers apply` tries again. A file that this store did not put there (an older backup of the store was put back) stays too, and the steps say why |
| sealed archive `aNNNNNN.nxar` | never changed: it is your own sealed file and may hold the only copy of other partitions | **the whole text**, in every archive that was made from this partition while it still held the document, also in archives that were detached |
| edits files of the store | see [store-edits](store-edits.md#what-stays-readable-after-a-forget) | single words until `store compact` |

The report lists these places in `text_may_remain_in`, and the command prints the steps on stderr. The same holds for
`store research-remember` (a page that changed), `branch apply` and `lessons delete`. A text that was taught after the
last compaction was never in an archive, so none is named for it. A partition that is on the archive tier cannot be
edited: the refusal names the archive and the command that brings it back.

To remove the text from an archive as well (this gives up the archived copies of the other partitions in it, so
bring everything back first):

```
nxdb store tiers STORE move --to hot --all --wear-ledger ~/.nxdb/wear.json   # go on only when it ends without an error
nxdb store forget STORE 100                                # if not done yet
nxdb store tiers STORE detach a000001.nxar --to DIR        # for each archive named in the report; only_here must be 0
rm DIR/a000001.nxar                                        # and any other copy you made of it
nxdb store tiers STORE deleted a000001.nxar                # later forgets do not name it any more
nxdb store compact STORE                                   # clears the words left in the edits files
```
Snapshots, backups and replicas made earlier are separate copies; NXDB does not know them. SSDs can keep deleted
blocks for a while: use an encrypted drive when that matters.

## Dependencies
serde / serde_json, sha2, ring (tag CSPRNG), libc (`O_NOFOLLOW`); all already pinned. No new crate.

## Limitations and known risks
- Cloud runs put every tier on one disk, so they show bytes moved and same answers, not the drive speed gain
  (NXDB-PC-17).
- Counting uses in a one-shot CLI query costs about 1 ms (state read + flush).
- Questions of programs that do not count are not known to the planner ([Which readers count](#which-readers-count)).
- Sealed archives keep forgotten text until you delete them (see [Forgetting a document](#forgetting-a-document)).
- After an older backup of a store was put back, the store knows nothing of what was moved later. A forget then finds later copies only in
  tier folders that are connected at that moment, and never an archive that was detached. Connect the drives of the tiers before you
  forget, and look through your detached archives.
- `nxdb notebook` refuses an answer (`source_unreadable`) when an archived partition is in a topic that holds a part of the
  picked sources, or when a picked document was found nowhere. One in another topic is left out, and the answer says so.
  Bring it back with `move --to hot`, or pick other sources.
- Split on size cap (DBA-5) is covered by `hot_max_bytes` (least-used go warm first); splitting one partition is not.

## Troubleshooting
- `the store has no tiers`: run the `init` command in the message first.
- `N of M moves were refused` (exit 1 of `apply`): see `refused` in the report; the other moves were made. The next `apply`
  tries the refused ones again: a partition keeps its count of uses until its move is done.
- `N problems were found` (exit 1 of `verify`): see `errors` in the report.
- `refused: wear budget`: the destination drive's daily NXDB share is used; `nxdb wear status`.
- `the warm folder does not say which store it belongs to`: a program from before 2026-12-22 made the tiers. If no
  copy of this store uses the folder, run `nxdb store tiers STORE claim` once. Until then queries work, but nothing is
  moved to that folder and older copies in it stay.
- `the warm folder belongs to the store at ...`: this store is a copy, or it was moved. After you moved a store, run `claim`
  once, before any other command of the tiers: only the owner removes older copies, and they can hold text that was
  forgotten since. In a copy, bring the partitions back with `move --to hot --all`; the original keeps its files.
- `unlisted_warm` in a report: partition files in the store's own warm folder that this store does not use. There are two ways to
  get them, and only you know which one it was:
  - Older copies. An nxdb before 2026-12-26 could leave them behind when a moved store brought its partitions back before `claim`.
    They can hold text that was forgotten since.
  - Files of another state of this store: you put back an older backup of the store folder, and the warm folder is newer. Then they
    may be the only copy of what was moved after the backup. This is also so when the store has a warm copy of that name noted:
    it compares the file with its note.

  So nothing deletes them on its own. In the first case run `nxdb store tiers STORE apply --dry-run --remove-unlisted`, read the list,
  then run it with `--wear-ledger FILE` instead of `--dry-run`. It removes each file whose partition is whole in `parts/` and lists it in
  `removed_unlisted`; for a partition that is in an archive, bring it back first (`move --to hot`). In the second case
  keep them and restore the matching state of the store. If you moved a store with an older nxdb and then forgot a text, run `claim`,
  these two commands and `verify` once.
- `the warm folder holds another file of this name, which this store does not use`: the same files, met by a move to warm. The move is
  refused until you decided as above.
- `unlisted_archives` in the report of `verify`, or `the archive folder already holds aNNNNNN.nxar, which this store does not know`: archives
  of another state of this store, made after the backup that you put back. The program never changes them. Restore the matching state of
  the store, or, when no state needs them, move them out of the folder or delete them yourself. They can hold text that you forgot since.
- `N partitions in parts/ are damaged, so their copies in the warm folder were kept` (exit 1 of `apply` and `move`): the paths are in
  `kept_copies`. Check both files with `nxdb verify FILE` and put the good one into `parts/`.
- `not_removed` in the report of `apply` or `move`: an outdated warm copy could not be deleted (drive not connected,
  or no permission). Connect the drive and run `apply` again, or delete the file named there. It may hold text that
  was forgotten since.
- `outdated_warm` in the report of `verify`: the partition was edited after it was moved to warm. Not an error;
  queries read the newer hot copy and the next `apply` removes the old one, once the hot copy passed its check.
- `partition ... is in archive ...`: bring it back with the command in the message, then teach or forget again.
- `store_part_away` from `nxdb lessons`, or the message above from `nxdb branch snapshot | apply`: the same cause and the same way
  back; when the partition is on a warm drive that is not connected, connect the drive. Before 2026-12-26 these commands called such a partition damaged.
- attach refused: the archive changed, is from another store (tag) or breaks the seal chain; use the original copy.

## Evidence
[research/nxdb56-tiers.md](../research/nxdb56-tiers.md); tests `store::tiers::tests` (19: three follow a forgotten text through the
warm folder, an archive and a drive that was taken away, one checks that a copied store leaves the original's files
alone, one that the printed steps never cost another partition, four that files and archives the store does not use and copies of a damaged
partition are kept) and two in `tests/fail_closed_cli.rs`.

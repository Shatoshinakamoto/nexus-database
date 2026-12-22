# Store tiers: hot, warm, archive (NXDB-56)

## Overview
A store's partitions live on one of three tiers: **hot** (the store's own `parts/` folder; put the store on the
fastest drive), **warm** (`<warm>/<tag>/`, a bigger or slower drive, still read by queries) and **archive** (sealed
`.nxar` files in `<archive>/<tag>/`, not read until restored). `nxdb store query` counts partition uses (`compose`,
`mcp` and `serve` do not yet); a planner turns the counts into moves; every move is charged to the destination drive's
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
A partition moved while a reader has the store open is found again at its new place and its root checked.

## How it is secure
| Threat | Control | Reference |
|---|---|---|
| Changed or swapped partition / archive | chunks + Merkle root checked before the state names a copy; attach checks seal, chain, tag and every entry over the bytes copied in (no check-then-use window) | NIST SI-7, CWE-345, CWE-367 |
| Losing data in a crash | copy to temp, fsync, publish without clobber, state replaced atomically, source removed last | CWE-459, CWE-662 |
| Path tricks | only `pNNNNNN.nxdbp` / `aNNNNNN.nxar` names inside `<tier>/<tag>`; tier folders canonical, not links; `O_NOFOLLOW` | CWE-22, CWE-59 |
| Drive wear | every real move charged to the wear ledger first and refused over budget; the CLI requires `--wear-ledger` | NIST SC-5 |
| Hostile state files | size caps before parsing, strict JSON, saturating counters | CWE-400, CWE-190, CWE-20 |
| Races with teach / forget / compact | moves, seals, detach and attach hold the store's edit lock | CWE-362 |

## How to use it
```
nxdb store tiers STORE init --warm /mnt/hdd/nxdb-warm --archive /mnt/hdd/nxdb-archive --warm-after 2000
nxdb store query STORE "some question"              # counts uses once tiers exist
nxdb store tiers STORE plan                         # dry run
nxdb store tiers STORE apply --wear-ledger ~/.nxdb/wear.json
nxdb store tiers STORE detach a000001.nxar --to /media/offline
nxdb store tiers STORE attach /media/offline/a000001.nxar --wear-ledger ~/.nxdb/wear.json
nxdb store tiers STORE verify
```
All commands: [commands/nxdb-store-tiers.md](../commands/nxdb-store-tiers.md).

## Dependencies
serde / serde_json, sha2, ring (tag CSPRNG), libc (`O_NOFOLLOW`); all already pinned. No new crate.

## Limitations and known risks
- Cloud runs put every tier on one disk, so they show bytes moved and same answers, not the drive speed gain
  (NXDB-PC-17).
- Counting uses in a one-shot CLI query costs about 1 ms (state read + flush).
- Split on size cap (DBA-5) is covered by `hot_max_bytes` (least-used go warm first); splitting one partition is not.

## Troubleshooting
- `refused: wear budget`: the destination drive's daily NXDB share is used; `nxdb wear status`.
- attach refused: the archive changed, is from another store (tag) or breaks the seal chain; use the original copy.

## Evidence
[research/nxdb56-tiers.md](../research/nxdb56-tiers.md); tests `store::tiers::tests` (6).

# `nxdb store tiers` (NXDB-56)

```
nxdb store tiers <store-dir> <init|policy|status|plan|apply|move|detach|attach|verify> [options]
```
Runs as the normal user; needs write access to the store and tier folders only. JSON on stdout; exit 1 runtime
error, 2 usage error.

| Sub | Options | What it does |
|---|---|---|
| `init` | `--warm DIR --archive DIR` + policy flags | create `tiers.nxdbt` with a random tag; folders created, canonical, not links |
| `policy` | policy flags | change the policy (only the flags given) |
| `status` | | tiers, bytes per tier, seals |
| `plan` | | the moves `apply` would make (dry run) |
| `apply` | `--wear-ledger FILE` or `--dry-run` | make the planned moves |
| `move` | `--to hot\|warm\|archive` (`--part FILE` ... or `--all`), `--wear-ledger FILE` or `--dry-run` | move chosen partitions |
| `detach` | `<aNNNNNN.nxar> --to DIR` | move an archive to offline media |
| `attach` | `<archive-file> [--wear-ledger FILE]` | bring an archive back; every byte checked first |
| `verify` | | check warm copies and every archive and the seal chain |

Policy flags (u64): `--warm-after N` (queries without a use before hot goes warm; default 2,000; 0 never),
`--archive-after N` (20,000; 0 never), `--promote-uses N` (3), `--hot-max-bytes N` (0 = no cap).

Security notes: `--dry-run` writes nothing. Without `--wear-ledger`, `apply` and `move` refuse (no unbudgeted
writes). `attach` reads untrusted media and refuses any changed byte.

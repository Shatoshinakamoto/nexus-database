# Wear ledger (`nxdb-wear-ledger-v1`)

**What it is.** A JSON file that records, per drive and per UTC day, how many bytes NXDB wrote, together with each
drive's endurance rating and NXDB's share of it ([feature](../features/wear-budget.md), plan row NXDB-25).

**Where it lives.** Anywhere the operator chooses; it is named by `--wear-ledger FILE` (writers) or as the first
argument of `nxdb wear status|set`. Suggested: `~/.local/state/nxdb/wear.json` on Linux,
`%LOCALAPPDATA%\nxdb\wear.json` on Windows. Keep one ledger per machine, on a local drive.

**What reads and writes it.** `nxdb pack`, `gguf import`, `gguf export`, `store build` and `probe-write` (with
`--wear-ledger`), `nxdb wear set` (writes), and `nxdb wear status` (reads only). Every write takes `<FILE>.lock`
(created with create_new), loads, changes, prunes days older than 31, and replaces the file through a new temp file
(0600 on Unix) + fsync + rename. A missing file means an empty ledger.

**Format.**

| Key | Type | Allowed | Meaning |
|---|---|---|---|
| `format` | string | `nxdb-wear-ledger-v1` | Format tag |
| `drives` | object | at most 256 entries; keys 1..64 of `[A-Za-z0-9._-]` | Drive key -> drive entry. Keys: kernel device name (`nvme0n1`), `fs-<type>` (tmpfs, network), `vol-<letter>` (Windows), `unknown` |
| `drives.*.class` | string | `ram`, `nvme`, `ssd`, `hdd`, `network`, `unknown` | Drive class seen when the entry was created |
| `drives.*.capacity_bytes` | integer or null | | Capacity from /sys when known |
| `drives.*.rating` | object or null | null only for RAM | Endurance rating; null means no limit |
| `drives.*.rating.endurance_tb` | number | 0.001..1,000,000 | Terabytes (10^12 bytes) the drive is rated to take |
| `drives.*.rating.over_years` | number | 0.1..50 | Years that endurance is spread over (usually the warranty) |
| `drives.*.rating.source` | string | `typical`, `operator` | Class default, or set with `nxdb wear set` |
| `drives.*.rating.basis` | string | <= 200 chars | Note on where the number comes from |
| `drives.*.share_pct` | number | 0.1..100 (default 10) | Share of the rated daily endurance NXDB may use |
| `drives.*.days` | object | at most 32 entries; keys real `YYYY-MM-DD` dates | UTC day -> use |
| `drives.*.days.*.background` | integer | 0..2^64-1 | Bytes from background writers (caches, compaction) |
| `drives.*.days.*.operator` | integer | 0..2^64-1 | Bytes from jobs the operator started |

Unknown keys anywhere are refused; files over 1 MiB are refused.

**Example** (values from the 2026-12-12 cloud run; `docs/research/data/nxdb25-26/ledger-after.json`):

```json
{
  "format": "nxdb-wear-ledger-v1",
  "drives": {
    "vda": {
      "class": "network",
      "capacity_bytes": 274877906944,
      "rating": {
        "endurance_tb": 82.4633720832,
        "over_years": 5.0,
        "source": "typical",
        "basis": "medium hidden: SATA SSD assumption, 300 TBW per TB, 5 years"
      },
      "share_pct": 10.0,
      "days": { "2026-12-12": { "background": 0, "operator": 346235546 } }
    }
  }
}
```

**Entries: why each is there.** Entries are created by NXDB itself the first time a writer charges a drive
(2026-12-12 onward, plan row NXDB-25, requested by the owner's "Database LLM" prompt: adapt to drive write speeds
and reduce strain). Ratings change only through `nxdb wear set` or a hand edit.

**Changing it safely.** Prefer `nxdb wear set` (it validates and locks). A hand edit must keep the format above;
a broken file makes every writer that names it refuse with `bad_ledger_entry` or `bad_ledger_json` until it is fixed
or moved aside. Only the machine's operator should change ratings or shares.

**Risks of misconfiguring it.** A rating set too high or a share near 100 % lets NXDB use more of the drive's life;
a rating set too low makes background writers (caches) stop early, which costs speed but not data. Deleting the file
resets today's count, so the day's budget starts over.

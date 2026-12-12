# 04. Filesystem types and write speeds, not only read speeds

2026-12-12. The owner asked for adaptation to "filesystem type and capability like NVMe, SSD, HDD write speeds and read
speeds". Pass 1 handled drive class and read speed. This page adds the filesystem and the write path. Built today:
`nxdb detect` now reports the filesystem type and its traits (`storage::fs_traits`, 1 new test, 21/21 pass).

## 1. Why the write path matters for a database model

NXDB writes in five places: teach/forget journals, research cache, lessons, KV/answer caches, and compaction (merging
small partitions, splitting large ones, sealing archives). Each has a different write pattern:

| Writer | Pattern | Best medium | Worst medium |
|---|---|---|---|
| Teach / forget journal | small appends, fsync per commit | SSD/NVMe (low latency) | HDD on CoW fs (each fsync rewrites metadata) |
| Caches (answers, KV pages) | large sequential writes, can be lost | NVMe, or HDD if big and cold | FAT/exFAT (no journal, 4 GiB cap) |
| Compaction / split | large sequential read + write | any, at idle time | the drive the user is working on, during work |
| Sealing archives | one sequential write + hash | HDD fine | none |
| Lessons / ledger rows | small transactional writes (SQLite WAL) | SSD/NVMe | network filesystems (SQLite locking on NFS/SMB is unsafe) |

## 2. Write facts per medium (planning values; probe to confirm)

| Medium | Sequential write | Small random write | Wear |
|---|---|---|---|
| NVMe (PCIe 4, TLC) | 3-7 GB/s burst, often 1-2 GB/s after the SLC cache fills | fast, but each 4 KiB write may cost a 16 KiB+ flash page program (write amplification) | rated in TBW (e.g. 600 TBW per 1 TB): budget it |
| SATA SSD | ~500 MB/s, QLC drops to ~100 MB/s after cache | fast | same; QLC endures far less |
| HDD (7,200 rpm) | 150-250 MB/s | ~100 IOPS: avoid | mechanical; sequential is kind |
| SMR HDD | sequential fine; random writes collapse to a few MB/s during band rewrites | avoid entirely | — |
| Network (NFS/SMB) | link-bound | latency-bound | — ; no SQLite writes |

## 3. Filesystem traits that change the plan

| Filesystem | What NXDB does |
|---|---|
| ext4, xfs, f2fs | default: in-place page writes allowed for catalogs; partitions append-only |
| btrfs, zfs, bcachefs, apfs (copy-on-write) | partition files written append-only, sealed, then only read (CoW makes random in-place writes fragment and amplify); never disable CoW on sealed data, because checksumming protects it |
| NTFS | fine; do not enable NTFS compression on partition files (random reads decompress whole units); Defender real-time scanning can slow first opens of many small files, so batch partitions into fewer, larger files on Windows (PC check NXDB-PC-1) |
| exFAT / FAT32 | read-mostly archives only; write via temp file + rename; 4 GiB file cap on FAT32 splits big partitions |
| tmpfs | hot tier only; lost on reboot |
| NFS / SMB / sshfs / 9p | remote tier: read-only partitions; never host SQLite catalogs (locking is unreliable) |

## 4. Strain and wear budgets (ties to nexus-engine drive safeguards, DRV rows)

* **Read strain:** already in `nxdb plan` (`max_tier_load`, default 50% of a drive's measured throughput).
* **Write wear (new row NXDB-25):** a per-drive daily write budget derived from the drive's TBW rating (SMART
  `Data Units Written` on NVMe, read-only query) and the user's chosen lifetime, e.g. 600 TBW over 5 years = ~330 GB
  per day; NXDB caches and compaction stop writing to that drive when the day's budget is used and fall back to
  another tier or skip caching. Default: 10% of the computed daily budget, so NXDB never becomes the main wear source.
* **Idle-only compaction:** compaction runs only when the drive's busy share is low (the same signal the strain guard
  uses) and pauses on user I/O (DRV-16 auto-throttle).
* **Write probe:** built 2026-12-12 as NXDB-26 (`nxdb probe-write`): at most 64 MiB plus 256 fsync'd 4 KiB appends
  to a new scratch file the operator names, deleted afterwards, never run automatically. The wear budget is built
  too (NXDB-25, `nxdb wear`, `--wear-ledger`). See [the feature page](../../features/wear-budget.md).

## 5. For catdb today

1. catdb partition files on a CoW filesystem: write once, then read; avoid `UPDATE` patterns on big partitions.
2. Never place a catdb SQLite catalog on a network mount; refuse with a clear message (small change in nexus-catdb).
3. Record `fs_type` next to each partition in the catalog so `nxdb plan` and the desktop can show it.

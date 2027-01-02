# Write-wear budget and write probe (NXDB-25, NXDB-26)

## 1. Overview

NXDB reads most of the time, but it also writes: partitions, GGUF imports and exports, routed stores, and later
caches and compaction. Flash drives wear out by the bytes written to them, and hard disks have a yearly workload
rating. Two pieces keep NXDB's writes visible and small:

- **Wear budget (NXDB-25).** Each drive gets a daily byte budget for NXDB: by default **10 %** of what its rated
  endurance allows per day. A ledger file counts what NXDB wrote per drive per UTC day. Background writers (disk
  caches, compaction: NXDB-32/30) are refused once the day's budget is used. The NXDB-18 partition cache lives in
  RAM and writes nothing. Jobs you start yourself are counted, and they
  warn when they go over. They are refused only with `--enforce-wear`.
- **Write probe (NXDB-26).** `nxdb probe-write` measures how fast a drive takes writes on a scratch file you name.
  It reports buffered and durable sequential MB/s, and the latency of one small append made durable with fdatasync
  (what a journal commit costs). It then deletes the file. It is never run automatically.

## 2. How it works

```mermaid
flowchart LR
  J[writer: pack / gguf import / export / store build / probe-write] -->|planned bytes| C{charge}
  C -->|lock, load| L[(wear ledger JSON)]
  C -->|within budget or operator job| W[write]
  C -->|background over budget, or --enforce-wear| R[refuse: nothing written]
  W -->|bytes really written| S[settle]
  S -->|lock, load, save atomically| L
```

**Budget.** `daily budget = endurance_tb x 10^12 / (over_years x 365.25) x share_pct / 100`.

| Drive class | Default rating (replace with the datasheet value) | Budget at 10 % |
|---|---|---|
| NVMe | 600 TB per TB of capacity over 5 years (Samsung 990 PRO 1 TB datasheet: 600 TBW, 5-year warranty) | 1 TB: 32.9 GB/day |
| SATA SSD | 300 TB per TB over 5 years. **Assumption**: half the NVMe figure, because QLC SATA drives endure less | 1 TB: 16.4 GB/day |
| HDD | 55 TB/year over 2 years, any size (Seagate BarraCuda 4/8 TB datasheet: 55 TB/year workload rate, 2-year warranty) | 15.1 GB/day |
| Network / unknown | the SATA SSD assumption (the medium is hidden) | 1 TB: 16.4 GB/day |
| RAM (tmpfs) | no limit | none |

Capacity comes from `/sys/class/block/<dev>/size` on Linux. When it is unknown, the drive counts as 1 TB. HDD
workload ratings count reads too; NXDB only counts its own writes, so the HDD budget is generous by that measure.

**Charging.** With `--wear-ledger FILE`, a writer that makes something new first checks that its output does not exist
yet, so a job that cannot start is never charged. It then charges its planned bytes to the drive that will hold the
output. The commands that change a store in place (`store teach`, `forget`, `import`, `research-remember` and `compact`)
charge the drive that holds the store. The moves of `store tiers` are background writes: they need `--wear-ledger`, charge the
drive they go to, and are always refused over the budget:

| Writer | Planned bytes | Settled to |
|---|---|---|
| `pack` | input files + manifest reserve | output file size |
| `gguf import`, `convert import` | size of the model file + 1 % + 16 MiB | output file size |
| `gguf export`, `convert export` | partition size | output file size |
| `model import` | size of the GGUF + 1 % + 16 MiB | sum of the model's files |
| `model export` | size of the original model file | output file size |
| `store build` | 1.6 x corpus file + 16 MiB (measured 1.24 x on DBpedia) | sum of the store's files |
| `store teach`, `store forget` | 2 MiB + twice the store's edits files | all bytes written: the partition file as a whole, journal, checkpoint and edit log; a text that is there already writes no partition |
| `store research-remember`, `store import` | the same for every part of the text (research-remember: also for every old part, and the research file) | all bytes written: every partition file as a whole, the research cache or the import list, journal, checkpoint and edit log. A partition file also holds its sketch and hashes, so this is more than the `bytes_written` of the report |
| `store compact` | 1.5 times the router, the id index and the sliced sketch, + 16 MiB | the new files and the new line of the edit log |
| `store slice` | a quarter of the store's folder + 16 MiB | size of the new sketch file |
| `store tiers apply`, `move`, `attach` | the size of each partition or archive that is copied | the bytes copied |
| `probe-write` | sequential bytes + appends x 4 KiB | bytes written |

After the job, the charge is replaced by the bytes really written, also when the job ended with an error. A request that was
refused before it wrote anything (an unknown document number, a text that is not UTF-8) costs nothing. A job that failed
half-way is charged what it had written by then as partitions, archives or exported files, because a half-written temporary
file wore the drive too. Small records (a few KiB of journal) of a failed job are not counted. Two cases keep the planned
bytes, which errs towards more wear: a program that was killed, and a `probe-write` that failed. (Until 2026-12-26 every
failed job kept its planned bytes, so a few typing mistakes could use up the budget of a day.)

**Drive keys.** The kernel device name (`nvme0n1`, `sda`, `vda`). Otherwise `fs-<type>` for RAM and network
filesystems. On Windows the physical disk number (`pd1`; `pd0_1` for a volume that spans two disks), so every volume
on one SSD shares one budget: the NXDB-PC-8 run found A: and C: on one SSD getting two budgets when keys were drive
letters (fixed 2026-12-12). Only when Windows does not answer is the drive letter used (`vol-A`). A ledger written
before physical-disk keys is carried over: every `vol-X` entry whose letter is now on the same physical disk is
folded into the `pd<N>` entry (day counters added, an operator-set rating and its share kept, a class-default rating
replaced by today's class default). `wear status` shows the merged view and lists the old keys in `migrated_from`
without writing; the next charge or `wear set` saves the merge and prints `moved entry vol-X to pd<N>` on stderr
(`Ledger::adopt_legacy`, found by the NXDB-PC-8 rerun).

**Default rating on Windows.** Detection now gives the class (NVMe / SATA SSD / HDD) and the disk size, so a 4 TB
NVMe defaults to 2,400 TBW over 5 years instead of the "SATA SSD, 300 TBW" guess the NXDB-PC-8 run saw (unknown
class and unknown size counted as 1 TB). The datasheet rating set with `wear set` still wins.

**The ledger file** is described in [files/nxdb-wear-ledger.md](../files/nxdb-wear-ledger.md). Days older than 31
are pruned on every save.

**Write probe.**
1. Create the scratch file with `create_new` (mode 0600 on Unix).
2. Write N MiB of incompressible data in 1 MiB blocks. The payload is generated before timing starts, and each
   block stamps its number into every 4 KiB page so no page repeats.
3. Time until the OS accepted the bytes (buffered), then until `fsync` returned (durable).
4. Run M appends of 4 KiB, each followed by `fdatasync`, and record p50 / p95 / max latency.
5. Delete the file on every exit path.

## 3. How it is secure

**Threat model.** The writes themselves are the asset at risk (drive lifetime). The ledger is a local state file
that may be edited by hand or damaged, so it is untrusted input. The probe's scratch path is operator input. It must
never overwrite or follow into another file.

| Control | How | Standard |
|---|---|---|
| Fail safe on wear | Background writes over budget are refused; a failed job is charged what it had written, a killed one what it had planned; RAM is the only class without a limit | NIST SC-5 |
| Refused requests cannot use up the day | A command that ends with an error gives back what it did not write | CWE-400 |
| Bounded probe | At most 64 MiB sequential, 256 appends of 4 KiB, and 60 s; defaults 16 MiB, 32 appends, 10 s; never automatic | CWE-400, NIST SC-5 |
| No overwrite, no symlink follow | The scratch file is created with O_CREAT\|O_EXCL: an existing file, folder or symlink (even a dangling one) is refused and left untouched | CWE-59, CWE-367 |
| Cleanup | The scratch file is removed on every path, including errors (a guard's Drop) | CWE-459 |
| Ledger parsing | 1 MiB cap; strict JSON (unknown keys refused); drive keys `[A-Za-z0-9._-]` 1..64; day keys must be real dates; ratings finite and in range; share 0.1..100; at most 256 drives and 32 days | CWE-20, CWE-400 |
| Ledger writes | Lock file created with create_new (a regular lock file older than 10 minutes counts as stale; a symlink is never removed as stale). Then a new temp file (0600), fsync and rename, so a crash never leaves half a ledger | CWE-362, CWE-367, CWE-59 |
| Counters | Saturating arithmetic | CWE-190 |
| Read-only system data | Capacity, writes since boot and uptime come from `/sys/class/block` and `/proc/uptime`: device names allow-listed, reads capped, no privileges needed | CWE-22, CWE-400, NIST AC-6 |
| Payload | xorshift64* is used only to make data incompressible; it is not used for anything secret | (not a security RNG) |

## 4. How to use it

```sh
# 1. See the drive's default rating and today's use (read-only).
nxdb wear status ~/.local/state/nxdb/wear.json /data
# 2. Put in the datasheet rating, e.g. a 2 TB NVMe rated 1,200 TBW over 5 years; keep the 10 % share.
nxdb wear set ~/.local/state/nxdb/wear.json /data --endurance-tb 1200 --over-years 5
# 3. Let writers charge it; refuse jobs over budget.
nxdb gguf import model.gguf /data/model.nxdbp --wear-ledger ~/.local/state/nxdb/wear.json --enforce-wear
# 4. Measure write speed and commit latency on that drive (16 MiB, 32 appends, then deleted).
nxdb probe-write /data/nxdb-probe.tmp --wear-ledger ~/.local/state/nxdb/wear.json
```

`wear status` also prints what the whole system wrote to that device since boot (`os.bytes_per_day_since_boot`), so
you can compare NXDB's budget with the drive's real daily load.

All flags are listed on the [command page](../commands/nxdb.md).

## 5. Dependencies

No new dependency: std, serde and serde_json (already pinned, OSV-clean 2026-12-12).

## 6. Limitations and known risks

- Ratings are defaults until you set the datasheet value. The SATA SSD figure is an assumption, not a datasheet value.
- NXDB counts the bytes it hands to the filesystem. The drive also writes filesystem metadata and journal data, and
  its own write amplification, so real flash wear is higher. The 10 % share leaves room for that.
- The ledger only sees NXDB jobs that are given `--wear-ledger`. Background writers will pass it by default when
  they are built (NXDB-30/32; the NXDB-18 partition cache is RAM-only).
- A 16 MiB probe fits inside a drive's fast write cache (SLC cache on NVMe), so it reports burst speed, not
  sustained speed. Use `--max-mib 64` for a slightly longer look; sustained speed needs a long write and costs wear.
- On a virtual disk (cloud `vda`) the probe measures the host's storage stack, not a physical drive.
- Windows: physical-disk keys, class and size come from query-only IOCTLs (2026-12-12; first real run is the
  NXDB-PC-8 rerun); `wear status` shows no OS write counters there yet.
- Two machines must not share one ledger file over a network share; the lock is local.

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `wear budget: drive ... has used X of Y today and this job plans Z` (in tier moves `and this move writes Z`) | `--enforce-wear`, or a tier move, and the job does not fit; wait for the next UTC day, raise `--share-pct`, set the real rating, or drop `--enforce-wear` |
| `wear ledger: ledger_locked` | Another nxdb process is updating the ledger; retry. A lock left by a crash clears itself after 10 minutes |
| `wear ledger: bad_ledger_entry` / `bad_ledger_json` | The ledger was edited or damaged; fix it by hand or move it aside (a missing ledger starts empty) |
| `write probe failed: File exists` | The scratch path exists (or is a symlink); pick a new name |
| `--max-mib must be in 1..=64` | The probe caps are fixed; larger probes need code review because they wear the drive |
| Drive key `unknown` | Detection could not name the device; on Linux check `/sys/dev/block`; on Windows the key should be `pd<N>` (or `vol-X` when Windows did not answer the disk queries) |
| `nxdb probe-write --help` printed the usage | Expected since 2026-12-12: `--help`/`-h` anywhere prints the usage and does nothing else; a scratch name starting with `-` is refused (use `./-name`) |

## 8. Test evidence

- Unit tests (`wear.rs`, `write_probe.rs`): dates (including leap day and invalid dates), class ratings against the
  datasheet figures, budget rules (background refused and not charged, operator allowed and flagged, enforce refuses,
  settle, next day fresh, RAM unlimited, saturation, pruning), ledger file (round trip, 0600, no temp files left,
  hostile entries refused, size cap, lock wait and stale lock), Windows volume keys, and the probe (bytes, cleanup,
  existing file and symlink and dangling symlink refused and untouched, caps refused before any file is created,
  zero time cap).
- Process test (`tests/wear_cli.rs`): probe-write charges exactly the bytes it wrote; `wear status` leaves the
  ledger byte-identical; flags over the caps exit 2; with a tiny rating, `pack --enforce-wear` is refused with no
  output file and no charge, and without it the job is written, warned and settled to the file size; an existing
  output is refused before charging. `store_edits_are_charged_to_the_ledger`: the five store commands that write in place
  are charged, a repeated text is not, and an edit over the budget is refused with nothing written. An edit that is refused
  for another reason costs nothing, and the sizes in the messages have a unit that shows them.
- `store::tiers::tests::moves_refused_over_wear_budget_and_nothing_lost`: a move over the budget is refused, a finished one is
  charged its bytes, and a copy that failed its check is charged, too.
- Cloud measurements 2026-12-12 (ext4 on a virtio disk `vda`, classed network; tmpfs), raw JSON in
  [data/nxdb25-26](../research/data/nxdb25-26/):

| Target | Size | Buffered MB/s | Durable MB/s | Final fsync | 4 KiB append + fdatasync p50 / p95 / max |
|---|---|---|---|---|---|
| ext4 (vda), 3 runs | 16 MiB | 3,148 / 5,143 / 5,019 | 1,590 / 1,890 / 1,926 | 5.2-5.6 ms | 87-97 / 199-464 / 397-855 us |
| ext4 (vda) | 64 MiB | 1,569 | 1,020 | 23.0 ms | 96 / 176 / 1,734 us |
| tmpfs, 3 runs | 16 MiB | 2,905-3,082 | same (no device) | 0 | 1-2 / 3 / 3-4 us |
| tmpfs | 64 MiB | 2,994 | same | 0 | 1 / 2 / 4 us |

  The first version generated the payload inside the timed loop, which capped every result near 2 GB/s (tmpfs even
  looked slower than the disk). Fixed before commit; the table is from the fixed code.

- `store build` of the 1,313-partition DBpedia store with `--wear-ledger`: planned 1.6 x 183 MB, settled to the
  real 227,353,242 bytes. Ledger after the session: 346,235,546 bytes on `vda` (probes + store). The default rating
  for this 275 GB virtual disk gives 45.2 GB/day rated and a 4.5 GB/day NXDB budget. Over the same uptime, the whole
  machine wrote at 366.6 GB/day (mostly compiler builds), so NXDB's share stays small.
- PC check NXDB-PC-8 (owner's NVMe, SATA and HDD drives) is still to do: see the plan.

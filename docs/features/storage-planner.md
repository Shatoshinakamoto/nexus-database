# Storage-aware detection, probing and tier placement (NXDB-2, NXDB-3)

## 1. Overview

NXDB keeps data in many small partition files. Where each file lives (RAM, NVMe, SATA SSD, HDD, network) decides how
fast a routed query is. This feature tells NXDB what each drive is, how fast it really is, and where each partition
should go, while keeping every drive under a load cap so the machine and its disks are not strained.

## 2. How it works

```mermaid
flowchart LR
  P[path] --> D[detect: /proc/mounts + /sys/dev/block -> class]
  F[existing file] --> PR[probe: O_DIRECT sequential + random 4 KiB reads, capped]
  D --> PF[DeviceProfile]
  PR --> PF
  PF --> T[tiers + capacities]
  PARTS[partitions: bytes, heat, bytes per touch, pattern] --> PL[plan]
  T --> PL
  PL --> OUT[assignments, predicted read us per query, per-drive load, warnings]
```

* **detect** (`storage::detect_class`): tmpfs/ramfs -> RAM; NFS/SMB/9p/virtiofs -> network; otherwise the block device
  under the path: `nvme*` -> NVMe, `queue/rotational` 1 -> HDD, 0 -> SSD; virtio/xen/nbd/rbd -> network (medium
  hidden). Device-mapper and md are followed to their first slave. Anything unreadable -> `unknown`, which uses the most
  careful defaults. The profile also records the **filesystem type** from `/proc/mounts` (sanitised to at most 32
  characters of `[A-Za-z0-9._]`), and `nxdb detect` prints its traits (`storage::fs_traits`): copy-on-write,
  crash-consistent metadata, O_DIRECT support, largest file (4 GiB on FAT32). Writers use these to choose their write
  pattern; see [perspectives/04](../research/perspectives/04-filesystems-and-writes.md).
* **probe** (`storage::probe_reads`): opens the file read-only with O_DIRECT when the filesystem allows it, reads up to
  a byte cap sequentially, then does up to N random block reads, all within a time cap. Buffered fallbacks are marked
  `measured_buffered`, because page-cache hits can inflate them.
* **profile_from_probe**: uncached numbers replace the class guess; buffered numbers can only make the profile more
  careful (fail safe).
* **plan** (`placement::plan`): greedy. Tiers are ordered by the cost of a reference 64 KiB random read. Partitions
  are ordered by benefit density = heat x (cost on slowest tier - cost on fastest tier) / bytes. Each partition takes
  the fastest tier that has room, is not seek-bound for random partitions, and stays under the strain cap. Greedy is
  not optimal knapsack; it is predictable and O(n log n).

Cost of one touch: sequential = latency + bytes / throughput; random = reads x latency + bytes / throughput.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Probe used to wear or hang a disk | Read-only open, byte cap (1 MiB..16 GiB), read-count cap, time cap (1..600 s) | CWE-400, NIST SC-5, AC-6 |
| Crafted device names / symlinks walking out of /sys | Device names allow-listed `[A-Za-z0-9-_]`, max 64 | CWE-22 |
| Oversized or hostile sysfs content | 256-byte read cap per attribute | CWE-400 |
| Hostile plan JSON (NaN, negative, huge counts, overflowing sizes) | Typed parse, finite/range checks, name allow-list, 16 tiers / 1M partitions max, checked adds | CWE-20, CWE-190, CWE-1284 |
| Drive strain from the plan itself | Strain guard caps each tier's planned busy share (`max_tier_load`, default 0.5) | Owner drive safeguards (DRV rows) |

The only `unsafe` is the page-aligned buffer O_DIRECT needs; allocation and free use the same layout and the slice
never outlives the buffer.

## 4. How to use it

```sh
cargo build --release
target/release/nxdb detect /path/on/the/drive
target/release/nxdb probe /path/to/a/large/existing/file --max-mb 512 --max-reads 1000 --max-secs 20
target/release/nxdb plan examples/placement-sample.json
```

Input format of `plan`: see [placement-input.md](../files/placement-input.md).

## 5. Dependencies

std, serde =1.0.230, serde_json =1.0.157 (see SECURITY-LOG for the check).

## 6. Limitations and known risks

* Detection on Linux (/sys) and, since 2026-12-12, Windows (`src/windisk.rs`): the path's volume, its physical
  disk number(s) (`IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`), the disk's bus type and seek penalty
  (`IOCTL_STORAGE_QUERY_PROPERTY`; NVMe bus = `nvme`, seek penalty = `hdd`, none = `ssd`, SD/MMC/virtual =
  `unknown`), its size (`IOCTL_DISK_GET_DRIVE_GEOMETRY_EX`) and the volume's file system; UNC shares are `network`.
  Devices are opened with no access rights (query only), so no administrator is needed and nothing is read from or
  written to the disk. The device name is `pd<N>` (`pd0_1` for a volume spanning disks). The Windows code had its
  first real run on 2026-12-12 and passed (row NXDB-PC-1 in the
  [architecture plan](../roadmap/NXDB-ARCHITECTURE-PLAN.md)); each change to it is only compiled in the cloud.
  Other platforms return `unknown`.
* A probe on a file smaller than RAM without O_DIRECT measures the page cache. Use a file larger than RAM or a
  filesystem with O_DIRECT.
* Virtio disks hide the medium; the cloud box measured 38 us random reads, faster than the `network` default.
* Typical figures are planning defaults, not promises.

## 7. Troubleshooting

| Message | Cause | Fix |
|---|---|---|
| `probe failed: file smaller than one probe block` | file < 4 KiB | probe a bigger file |
| `source: measured_buffered` | filesystem refused O_DIRECT | treat numbers as an upper bound |
| `partition ... only fits on seek-bound tier` | random partition had to go to HDD | add NVMe capacity or mark it sequential |
| `N partitions did not fit any tier` | capacities too small or strain cap too low | raise capacity or `max_tier_load` |

## Evidence

Cloud run 2026-12-12: 20 unit tests pass (`cargo test`); probe of the 5.35 GB TwIL GGUF on the cloud virtio disk:
1,468 MB/s sequential, p50 38 us / p95 57 us random 4 KiB, O_DIRECT; sample plan: 65 ms predicted reads per query
vs 3.5 s all-HDD.

---
name: benchmarks-and-drive-safeguards
description: benchmark archive, drive safeguards DRV-1..16 (incl. auto-throttle), PC soak results, opt-in diagnostics plan; status and next steps
metadata:
  type: project
  modified: 2026-12-06T08:50:00.000Z
---
Started 2026-12-02 (thread "Archive benchmarks and protect drives"), owner's request. Plan with ids:
docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md. Since 2026-12-05 commit straight to main.

- Benchmarks: `HistoryTest/benchmarks/<run id>/` via `python3 -I scripts/bench_archive.py add --from-run <id> --category ...`
  (record the run first with `history_test.py run --kind bench`). 81 backfilled 2026-12-02; next review after 10 new entries.
- Safeguards (nexus-ollama storage_guard / write_guard / auto_throttle; registry category "storage health", 21 entries now; DRV-14 resource_guard (RAM/CPU, resource_monitor.rs, 281ff94a)
  OFF by default; 9router thread now notifies me when PC is free (order 2026-12-07 03:28Z):
  read cool-down, volume warning, HDD single reader, write free floor 16 GiB, write slowdown pause: ON by default;
  read-rate cap and storage_auto_throttle: OFF by default. Reads: slice-run only. Writes: slice-fuse, and since
  2026-12-06 (cd524aa7, DRV-15) conversion, growth and native merge via write_guard::enter_scope + GuardedWrite,
  config from registry.drive_write_config(). Part 2 (21573b5f): composite store copies/compact and .nxu
  sign/pack/unpack too. Not covered: LoRA checkpoints, mmap per-token reads (DRV-5/6).
  Owner chose (card) single-reader check, no reboot/memtest. Single-reader PC run (HistoryTest 114800Z_..._acfd9f9):
  0/363 wrong (not conclusive). 2c7dc1b2: slice-run workers now open own file handles. Next: 4-worker 3-sweep PC run
  with that build, queued by the coordinator (who sets PC order; 2026-12-07: STUN, 9router GPU, NNS 671B timing, me,
  network-training verify, Develop, OGEC). NNS thread notifies me; meanwhile keep doing cloud work. 4-worker run sent to PC 2026-12-07 03:40Z (report
  <pc-path>). Held 03:41Z (stopped after 1 min; build ready: worktree <pc-path>, exe in
  <pc-path>, commit a87466f0). 9router GPU run goes first and messages me;
  after my run, message "Brainstorm faster parallel runtime methods"
  (<internal-id>), per coordinator 03:42Z.
  desktop_tasks_server hard-link test fails pre-existing in the cloud container; gitleaks is not installed in cloud.
- Owner 2026-12-06 asked for an auto-throttle (80 -> 50 % with full-speed bursts, auto-chosen level, usage monitor) =
  DRV-13, built 2026-12-06 (1faf6b47). Owner also wants a later resource guard (RAM, CPU) on the same monitor = DRV-14.
- PC run 2026-12-05 (DRV-12, <drive>, DeepSeek-V3-0324 Q4_K_M 671B, 2 x 1.9 TB): drive_kind right on <drive>/C: NVMe and <drive> HDD;
  NVMe fell 2.6 -> ~0.3 GB/s; fixed cool-downs did not help; temperature needs admin. Both runs had 2-3 of 484 slices
  with a different sha256 in one sweep = DRV-16. PC check 2026-12-06 (<pc-path>): file
  fine (10/10 same hash), slice-run's odd sweep wrong; no WHEA/disk events; RAM = 4 mixed non-ECC DIMMs at XMP 3200,
  so RAM bit errors are the lead (reader code looks correct). Owner to decide on MemTest86/TestMem5 or XMP off;
  next PC check = slice-run --workers 1 once RAM is free. Treat 671B outputs/speeds from that PC as suspect until then. Results in <pc-path>
  (not yet archived in the repo). Another job (<pc-path>, network-training thread) was using the drive.
- Diagnostics must stay off by default, local first, separate yes per upload (owner asked opt-in only).

Related: [[long-runs]], [[native-runtime]], [[sweep-modes]]

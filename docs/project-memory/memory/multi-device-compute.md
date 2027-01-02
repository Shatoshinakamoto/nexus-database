---
name: multi-device-compute
description: Multi-GPU / GPU farm / NUMA CPU plan (MDC ids) and the deferred alternative-language-runtimes plan (ALR); owner wants Rust options first
metadata:
  type: project
  modified: 2026-12-02T06:25:22.306Z
---

Plan PR #457 (2026-12-02, branch claude/project-thread-e3ygov): docs/roadmap/MULTI-DEVICE-COMPUTE-PLAN.md (`MDC-0`..`MDC-19`)
and docs/roadmap/ALTERNATIVE-RUNTIMES-PLAN.md (`ALR-0`..`ALR-12`). Both registered in FEATURE_PLANS of scripts/master-roadmap-inventory.py.

Owner 2026-12-02: "Don't need to start alternative language runtimes yet if there is something else we can utilize in rust".
So ALR is DEFERRED; don't start Python/C++ engines or C ABI plugins until the owner restarts it.

**Why:** owner worried wgpu (pinned 0.20.1, current 30.x) can't reach enough GPUs/OSes; wants Rust kept.
**How to apply:** Rust GPU path = CubeCL (cubecl-cuda/-hip/-wgpu, 0.11.4 MIT/Apache, pre-1.0), cudarc (cuBLAS/NCCL), candle cuda/metal
features. Next task MDC-19: CubeCL spike (Q8 matvec + attention) on both owner GPUs under gpu_safety rules. MDC-D5 (per-device GPU
locks instead of one global lock = change to GPU safety rule 5) needs the owner's written approval before code.
PR #457 MERGED 2026-12-05 (squash e8d0c2b): crate nexus-gpu-backends + nexus-gpu-bench (wgpu default, cubecl-wgpu/cuda/hip features).
PC results: 7900 XT passes Vulkan + DX12; DX12 cubecl-wgpu fastest (32000x4096 1.1 ms). RX 580 PARKED by owner 2026-12-05 until
they do a fresh AMD driver install (Vulkan device lost; card then vanished from Windows, CM_PROB_PHANTOM). When owner says it's
back: read-only `list` (device indexes shift!), then one small DX12 run, then Vulkan, one backend at a time. MDC-19 `[~]`; go/no-go
MDC-D9 waits on the 580. Pre-existing clippy errors in nexus-ternary-kernels on main (is_multiple_of, doc indent) — not ours.
Facts: inference is CPU-only except one Q8 tensor; matvec threads default min(cpus,8), max 16; probe sees one GPU.
Sibling thread "Archive benchmarks and protect drives" owns benchmark archive, drive-wear safeguards, diagnostics.
See [[gpu-safety]], [[native-runtime]], [[peer-swarm]].

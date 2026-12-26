---
name: gpu-safety
description: Owner rule 2026-12-01 after the desktop GPU check stalled the Windows display - all GPU work must protect the display GPU; where the rules and helpers live
metadata:
  type: feedback
  modified: 2026-12-01T11:02:39.319Z
---

On 2026-12-01 the NEXUS Desktop GPU check (Runtime › GPU, click-through on the owner's PC) froze the Windows display
until the test was stopped. Owner: precautions must always be planned for GPU work so NEXUS never interrupts the GPU's
main work for the screen.

**Why:** most desktop GPUs also draw the screen; a long or hung GPU job (or the OpenGL backend's hidden contexts) can
trigger a Windows TDR / frozen display for the end user.

**How to apply:**
- Follow docs/security/gpu-safety-rules.md and the "GPU work" block in nexus-engine CLAUDE.md section 3.
- Use `nexus_ternary_kernels::gpu_safety` (instance/enumerate without OpenGL, `lock()`, `check_submission()` 256 Mi
  MAC cap, `wait_for_map()` 1.5 s deadline, `device_limits()`, `is_hardware()`); never `Instance::default()`,
  `Backends::all()` or `Maintain::Wait`.
- No GPU work without consent: desktop List GPUs (`gpuAdapters`) runs nothing; Test GPUs / benchmark are sensitive
  actions and the runtime needs `confirmed: true`.
- Any GPU change gets a Windows PC run (<drive> drive) before merge; warn the owner first that the run touches the GPU.
Owner 2026-12-06 (native runtime thread): "you can do gpu test runs on my pc as you need" = standing yes for GPU test runs on the PC; still keep the bounded/cancellable precautions and stop on any display event.
PC re-run 2026-12-01 at 90c2060 passed 15/15 with no display-driver events (7900 XT passes; RX 580 fails strict parity, cause not investigated). Fix shipped in PR #417 (docs/features/gpu-safety.md). See [[desktop-parity-2]], [[long-runs]].

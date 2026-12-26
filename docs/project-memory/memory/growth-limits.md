---
name: growth-limits
description: Growth size caps (PR #332 merged 2026-11-30): param cap, storage cap, free-disk floor; where enforced, how set, what's missing
metadata:
  type: project
---

Owner asked 2026-11-30 for max growth sizes (params AND disk). Built in PR #332 (merged 2026-11-30).

- Code: `crates/nexus-runtime/src/growth_limits.rs` (policy, free_disk_bytes, DiskWatch). Defaults: no caps, keep 10 GiB free.
- Set via `growth-limits.json` (%APPDATA%\nexus or ~/.config/nexus, or NEXUS_GROWTH_LIMITS), NEXUS_GROWTH_MAX_PARAMS_B /
  _MAX_STORAGE_GIB / _MIN_FREE_GIB, `nexus-runtime growth-limits --set-*`, `grow --max-params-b/--max-storage-gib/--min-free-gib`,
  `GET/POST /v1/nexus/growth/limits` (POST = management token), desktop Model Workshop "Growth limits" card (growthLimitsGet/Set).
- Enforced: grow (before + during write, counts --into .nxm), determined-size sweep growth, distributed/grow, CAT
  `trigger_expert_mitosis_within`, train/fine-tune production jobs (disk budget).
- Missing: no passive background trainer exists in the engine; a future one must call check_training_disk/check_live_b.
  determined-size is still not a management route (TODO(security)). Not yet tested on the Windows PC.

**Why:** owner wants growing models bounded. **How to apply:** any new growth/training path must use GrowthLimits. See [[model-growth]].

---
name: serving-wiring
description: What of paged KV, batching, batched forward, speculative, prefix sharing, sharding and supervisor is on the served path (PRs #267 #268 #275 #280 #288 #290 #292), env flags, what is still not wired
metadata:
  type: project
  modified: 2026-11-28T17:11:04.558Z
---

RRW1-09 work, merged 2026-11-28 ([[unx-implementation]] context). Details: `docs/features/serving-runtime.md` (sections 1-8).

- #267 row-sharded matvec (`NEXUS_MATVEC_THREADS`, on by default). #268 paged KV + `GenSession` + opt-in greedy prompt-lookup speculation (`NEXUS_SPECULATIVE=prompt-lookup`). #275 continuous batching (`NEXUS_BATCHING=1`, `NEXUS_BATCH_KV_TOKENS`). #280 supervisor routes (`NEXUS_SUPERVISOR_DIR`, management token).
- #288 batched multi-sequence weight pass (`forward_batch`, on by default, `NEXUS_BATCHED_FORWARD=0` off): bit-identical, prefill x3.3, speculation x2.9, 8 concurrent x1.4-1.9 on real models. #290 opt-in supervisor health probe (`health_probe` in start request) + finished-counter race fix. #292 prefix sharing (`NEXUS_PREFIX_CACHE=<entries>`, off by default, copy-on-write Arc pages; warm system prompt ~5x faster; timing side channel accepted/logged).
- Real tests: `tests/real/runtime/test_serving_real.py`, `test_batching_real.py`, `test_supervisor_real.py`, `test_batched_forward_real.py`, `test_prefix_sharing_real.py`. Models: `NEXUS_REAL_MODELS=/tmp/nexus-real-models` in the cloud container; server refuses symlinked models (hard-link into models dir).

**Why:** user wanted batching and speculation to give real speedups, measured on real models.
**How to apply:** still not wired: `decode_loop`, `paged_attention` f64 kernel, `tensor_shards`/`shard_buffer`, model-based or stochastic speculation, batched prefill across requests in the scheduler tick, speculation inside the scheduler. Opt-ins stay off by default.

Update 2026-11-29 (PR #311): supervisor `isolation` on the start route (cpu-parser/gpu-helper, fail closed off Linux x86_64) and an identity-checked orphan sweep (start tick + machine boot, at start and `POST /v1/nexus/supervisor/sweep`, `NEXUS_SUPERVISOR_SWEEP=0` off) are wired; helper_lifetime.rs sweep also identity-checked. Docs: serving-runtime.md section 9.

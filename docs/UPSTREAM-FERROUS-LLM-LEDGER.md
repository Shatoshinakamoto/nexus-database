# Upstream Sync Ledger — `ferrous-llm` (`Apache-2.0`)

- **Upstream repository:** `https://github.com/rohitrppatil9188/ferrous-llm.git`
- **Upstream license:** `Apache-2.0` (`Cargo.toml` verified at HEAD `d24d19d8208e6fc594790e34d53990738bd957f5`)
- **Inspected range:** `b1efbd996203..d24d19d8208e` (`6` commits; base `b1efbd996203` was `v0.4.1`, tip `d24d19d8208e` is post-`v0.5.0`)
- **Local inspection checkout:** `$env:TEMP\ferrous-llm-sync` (not committed into this repository)
- **Wave / date:** Wave N6 (`2027-01-01`)
- **Porting policy:** Clean-room design adaptation only; zero external dependencies added to `crates/nxdb/Cargo.toml`; zero CUDA/Win32 subprocess code imported into `nxdb`.

## Inspected Commits (`b1efbd996203..d24d19d8208e`)

| Commit | Author Date | Subject | Diff Summary | Classification | Disposition in `nxdb` |
| --- | --- | --- | --- | --- | --- |
| `0f10689b7fa5` | `2027-01-01` | Ship the local inference server, coding tools and adaptive memory in v0.5.0 | 39 files (`+8819 / -302`) | Mixed: adaptive RAM/window sizing worth clean-room porting; inference server/CUDA/thermal/MoE predictor out of scope | **Partial clean-room port** into `crates/nxdb/src/four_bucket_ram_guard.rs` (see triage below) |
| `54f5f0308a7b` | `2027-01-01` | Use Cargo's reported build output directory to locate CUDA modules in CI | `.github/workflows/linux.yml` (`+6 / -4`) | CI-only (CUDA PTX path lookup) | **Skipped** — `nxdb` does not compile CUDA PTX modules |
| `94d312320d2f` | `2027-01-01` | Read Cargo's full JSON stream before checking for a single kernel output directory | `.github/workflows/linux.yml` (`+1 / -1`) | CI-only (`jq -ser`) | **Skipped** — same reason |
| `af8acf05761a` | `2027-01-01` | Document v0.5.0 setup, tested client paths, Linux CI and remaining roadmap work | 6 docs/templates (`+150 / -65`) | Docs-only | **Skipped** — no runtime/I/O/cache change |
| `4e2808df4137` | `2027-01-01` | Restore the low-VRAM Rust introduction and explain the v0.5.0 features in the README | `README.md` (`+28 / -6`) | Docs-only | **Skipped** — no runtime/I/O/cache change |
| `d24d19d8208e` | `2027-01-01` | Lead with how FerrousLLM uses VRAM, system RAM and SSD before laptop benchmarks | `README.md` (`+17 / -3`) | Docs-only | **Skipped** — no runtime/I/O/cache change |

## File-Level Triage for `0f10689b7fa5` (`v0.5.0`)

| Upstream Path(s) | Summary | Decision | Rationale |
| --- | --- | --- | --- |
| `src/tiered/elastic.rs` (`RamExpertCache::target`) | Treats unfilled slots as future RAM liabilities (counts only populated bytes as recoverable), adds asymmetric shrink/grow hysteresis (`128 MiB` / `192 MiB` slack) plus OS pressure override (`reserve + 256 MiB`) and optional byte cap | **Clean-room ported** | Added `plan_elastic_cache_slots`, `ElasticBudgetInput`, `ElasticAction`, `ElasticBudgetDecision` in `crates/nxdb/src/four_bucket_ram_guard.rs` with checked `u64` arithmetic (`CWE-190`) and fail-closed clamping to `MIN_FREE_OS_RAM_MIB = 1024` (`FLM-05`). |
| `src/elastic.rs` (`target`, host RAM floor) | Power-of-two elastic buffer/window sizing (grow on demand, shrink only on explicit reset) and scaled host RAM floor (`1536 MiB` `< 24 GiB`, `2048 MiB` `>= 24 GiB`) | **Clean-room ported** | Added `scaled_host_ram_floor_mib` and `next_elastic_window_capacity` in `crates/nxdb/src/four_bucket_ram_guard.rs`. |
| `src/tiered.rs` | Elastic per-slot page vec, isolated prediction staging page, VRAM-backup copy elision; **no changes** to `DirectNvmeReader` / `FILE_FLAG_NO_BUFFERING` / `O_DIRECT` | **Skipped** | `crates/nxdb/src/direct_io.rs` already implements opt-in sector-aligned overlapped direct I/O wave reading with `BufferedFallback` and symlink refusal (`CWE-59`). MoE GPU expert staging does not apply to `nxdb`. |
| `src/policy.rs` (`RamRanks`, `Hints`, `Trial`, `ExpertStats`) | Decode-weighted aging eviction score, 2-hop MoE layer-expert prefetch predictor, speculative suffix verification backoff, CPU-vs-PCIe promotion margin | **Skipped** | `crates/nxdb/src/cache.rs` already provides scan-resistant TinyLFU byte-frequency admission with periodic aging halving. MoE layer prefetch, speculative decoding, and GPU promotion margins are outside `nxdb`'s scope. Revisit decode-vs-scan asymmetric weighting only if `nxdb` introduces distinct prefill vs. decode callers. |
| `src/server/thermal.rs` | Windows-only continuous `System32\nvidia-smi.exe` reader via Job Object (81 C pause / 76 C resume / 86 C stop, 1.5 s staleness guard) | **Skipped** | `nxdb` is a cross-platform storage/routing/guard crate with zero GPU driver subprocess execution surface; keeping background monitors out honors `CCR-5` idle budgets and minimal attack surface. |
| `src/server/{api,engine,http,json,mod,output,tools,verify,agent_tests}.rs`, `kernels/attention.cu`, `src/cuda.rs`, `src/deepseek.rs`, `src/dspark.rs`, `src/gpu_ops.rs`, `src/main.rs`, `src/model.rs`, `src/profiler.rs`, `src/quant.rs`, `src/qwen35.rs`, `src/qwen4.rs`, `src/spec.rs`, `scripts/*.py`, `docs/*.md` | Local OpenAI/Anthropic HTTP server, coding-agent tool execution, CUDA attention kernels, LLM architecture executors, DSpark sidecar inspector, Python API tests | **Out of scope** | Belongs to an LLM inference server runtime, not `nxdb` storage/partition/guard primitives. |

## Verification Notes

- Unit tests added directly in `crates/nxdb/src/four_bucket_ram_guard.rs`:
  - `elastic_cache_budget_handles_unfilled_liabilities_hysteresis_and_flm05_clamp`
  - `elastic_window_capacity_grows_on_demand_and_shrinks_only_on_reset`
- Earlier `ferrous-llm` I/O design reference remains intact in `crates/nxdb/src/direct_io.rs` and `crates/nxdb/src/colibri_northpole_tiering.rs` (`FLM-04`, `FLM-06`).

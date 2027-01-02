---
name: mock-audit
description: 2026-11-29 codebase mock audit (docs/qa/mock-audit-2026-11-29.md, MA-01..MA-20): what was fixed, what is open, pitfalls
metadata:
  type: project
  modified: 2026-11-30T06:25:00.000Z
---

Owner asked 2026-11-29 to remove all mock/fake features and make convert/fuse fully real. Ledger: `docs/qa/mock-audit-2026-11-29.md` (update the Status column as findings close).

- PR #316 merged 2026-11-29: MA-01..04. 16,860 Fourth Mode CAP ticks reset (were all fake). `scripts/verify-fourth-mode-checklist.py` now FAILS on any tick without a run in `docs/track2/fourth-mode-cap-evidence.json`. Desktop default `mockUpstream: false`.
- PR #317 merged: real N-model fuse route `POST /v1/nexus/jobs/fuse` (MA-05 backend, MA-11, MA-12). PR #318 merged: Workshop wired to real jobs (MA-05..09, MA-18); bridge actions modelsFuse/jobGet/jobResult.
- PRs #319 (MA-17 model card), #320 (MA-19 detect .nxm), #321 (MA-10 real PyTorch converter `nexus-runtime --sandboxed-converter-v1`, zip+legacy torch.save; MA-20 SentencePiece tokenizer.model) merged.
- PR #322 merged: Windows S2 profile (AppContainer + Job Object, `sandbox_windows.rs`), small `nexus-s2-converter` bin pinned from runtime folder. Windows pitfalls: AppContainer needs USERPROFILE/APPDATA/LOCALAPPDATA env; GUI/GL imports and CREATE_NO_WINDOW (conhost child) both give 0xC0000142 under the 1-process job -> use DETACHED_PROCESS.
- Open: no TorchScript/Keras-H5 converter; macOS refused; licence not carried into .nexus manifest.
- Local-model run: `tests/real/production/live_local_models.py <bin> --tmp <pc-path>... --scan-ollama DIR --scan-lmstudio DIR --max-gib N --convert ... --fuse A B` (originals by absolute path, no links). Owner PC: ~316 GB Ollama models, 96 GB RAM.
- 2026-11-29 (PR after #323): Phi-3/4, Gemma 1/2/3, Granite 3 via `ArchVariant` in manifest (MA-22/23/28); cloud models named (MA-26); LM Studio scan (MA-27); granitehybrid refused (MA-25). Still open: Gemma safetensors.
- PR #326 merged: gpt-oss (MA-24 fixed): MXFP4, sinks, YaRN, biased experts, Harmony chat. Real gpt-oss-20b: `fetch_models.py fetch gpt-oss-20b-gguf --allow-large` (12 GB), q4_0 `.nexus` compile 6 min, needs ~13.5 GB free; delete target/debug first in the cloud. Cloud test models: `fetch_models.py fetch --set arch-families --accept-licence gemma-3-270m-it-gguf`. llama.cpp clone/build was denied by auto mode; no reference build.
- PR #330 merged: Granite 4 hybrid (Mamba-2, shared expert), Gemma 4 dense 12B/31B, GLM-4; MA-29..31 from owner PC run. Open: MA-32 (BERT embed, LFM2.5 shortconv), Gemma 4 E2B/E4B + MoE. llama.cpp source can be READ via raw.githubusercontent.com as reference (clone/build denied). Cloud disk is tight: delete .nexus outputs/caches after each run.
- PR #333 merged 2026-11-30: vision-language GGUFs convert as text (v./mm./a. skipped), mistral3 YaRN, qwen3vl NeoX RoPE, dense MLP biases; refusals for Ollama legacy `gptoss` (re-pull fixes it), qwen35 (Gated DeltaNet), embedding models (MA-33..35). Still open: LFM2 shortconv, DeepSeek-V2 MLA, embeddinggemma-2, laya (LayerNorm biases), Qwen3.5. Ollama registry blobs are fetchable in the cloud (registry.ollama.ai/v2/library/NAME/manifests/TAG) to test Ollama layouts.
- PR #358 merged 2026-11-30: read-back verification of every conversion + 1 job retry (MA-37, intermittent PC digest failures), Harmony for template-less Ollama gpt-oss (MA-38), LM head < vocab padded -inf (MA-39, Ollama gemma3:12b). PC runs 3-5 archived.
- "Grow .nxm models to 600B" thread (separate) owns model growth; it can be messaged.

**How to apply:**
- Runtime job ids are `job_` + 24..48 hex (nanos grow), not fixed 24.
- `history_test.py run --env` only LABELS a run; export real env vars before running, or the run silently skips (mark such runs invalid).
- S2 real run: `tests/real/production/live_torch_convert_real.py` after fetch_models `--allow-pickle-for-sandbox`.
- A 600B build thread exists ("Build and load a 600B nxm model"); it is a person's own session, so `message_thread` to it fails.

---
name: native-format-loading
description: Direct (no-conversion) loading of GGUF/safetensors/Ollama/LM Studio in nexus-runtime; NFL plan, PR #364 merged 2026-11-30, next stages
metadata:
  type: project
---
Owner asked 2026-11-30: nexus-runtime must run other formats natively (no .nxm conversion, no Ollama/llama.cpp), with a desktop choice next to the Chat mode (middleware proxy) picker.

- Plan: docs/roadmap/NATIVE-FORMAT-LOADING-PLAN.md (stages NFL-1..NFL-8). Copy in /mnt/project-files/native-format-loading/.
- NFL-1 + desktop switch merged as PR #364 (2026-11-30). Code: crates/nexus-ollama/src/direct.rs (TensorSink shared with compiler.rs), crates/nexus-runtime/src/direct_load.rs, claude-ui/src/components/DirectLoad.tsx. Setting: <models dir>/direct-load.json, routes /v1/nexus/direct-load(/models).
- Zero-copy for F32/F16/Q8_0/Q4_0; other types transcoded into RAM (Q8_0 default).
- Split GGUF sets (*-00001-of-0000N.gguf) load whole, zero-copy per shard: PR #372 merged 2026-12-01 (GgufFile::open_split), for the native runtime thread's 9-shard 671B DeepSeek-V3 Q4_0 run on PC <drive>.
- Next: NFL-2 native Q4_K/Q6_K/BF16 kernels (owned by this work, agreed with the native runtime thread), NFL-3 70B on PC <drive>, NFL-4 FP8/GPTQ/AWQ, NFL-5 HF cache/split GGUF, NFL-6 adapter id for direct models.
- The native runtime thread owns arch.rs classify (LFM2, Gemma 4, Qwen3.5, BERT); direct loading inherits its refusals.
Related: [[unx-implementation]], [[sweep-modes]].

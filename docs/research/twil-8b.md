# TwIL-8B: facts, licence and conversion track (TWL rows)

## Facts (verified 2026-12-12)

| Item | Value | Source |
|---|---|---|
| Publisher | webAI (`webAI-Official/TwIL-8B` on Hugging Face), released 2026-11-04 | HF card, MarkTechPost |
| Architecture | `GraniteForCausalLM`, dense, 40 layers, hidden 4096, 32 heads / 8 KV heads, FFN 12,800, vocab 100,352, RoPE theta 1e7, 131,072 context | `config.json` |
| Parameters | 8,791,592,960 | HF card |
| Base | IBM `granite-4.2-8b` (Apache-2.0) | HF card |
| Licence | **webAI Non-Commercial License 1.0**: non-commercial research and education only; redistribution must include the licence; derivatives inherit the use limit | `LICENSE.md` |
| Variants | balanced (default, length-aware RL) and verbose (GRPO/DAPO RL, longer reasoning) | HF card |
| Files | bf16 safetensors 17.58 GB; GGUF balanced Q4_K_M (imatrix), verbose Q4_K_M / Q8_0 / F16 | HF tree API |
| Eval settings | thinking on, temperature 1.0, top-p 0.95, up to 32,768 new tokens, pass@1, measured on bf16 | HF card |
| LiveCodeBench | **81.6**, verbose variant only, LCB version and date window **not recorded** | HF card |
| Claude Opus 4.8 (max) LiveCodeBench | **87.8**, copied from public sources, not re-run (competitors on LCB v6) | HF card |
| Other | MATH-500 98.2, AIME 2026 88.3, GPQA Diamond 70.2, IFBench 74.4, HumanEval+ 88.3 | HF card |
| Independent reproduction | none found as of 2026-12-12 | explainx.ai, DEV Community |

Caveats from the card and reviews: the default balanced GGUF has no published LCB number; code-data decontamination
is not recorded; short output budgets truncate reasoning and score much lower; Q4_K_M "may deviate slightly".

## Downloaded file

`TwIL-8B-Q4_K_M-verbose.gguf`, 5,347,917,248 bytes, SHA-256
`5646abbb98f6ab81cfb9f7590aef894011ba50a259fb5d5aac8284d154e64ef0`, equal to the Hugging Face LFS object id.
Kept outside git (`/home/user/models/twil/` on the cloud box, ephemeral). Not redistributed.

## What "the same score" means

Exact equality is testable only as **bit-identical logits**: if `.dbrt` and NXDB copies give the same logits as the
reference path for the same tokens, any benchmark with the same sampler and seed scores the same. Matching the
vendor's 81.6 additionally needs their setup (verbose, bf16 or near-lossless Q8_0, thinking on, 32k budget, recorded
LCB version).

## Results

| Check | Result | Evidence (nexus-engine `HistoryTest/runs/`) |
|---|---|---|
| Native NEXUS CPU run (TWL-2) | coherent; 1.46 tokens/s on 4 vCPU; 15.2 s to first token | `2026-12-12_124403Z_twil-dbrt_3589a9e` |
| `.dbrt` pack (TWL-3) | 9,344,401,408 bytes, 363 tensors, 2 min 01 s | same run |
| `.dbrt` vs GGUF logits (TWL-3) | bit-identical: 2,408,448 logits, 0 differ | `2026-12-12_124348Z_twil-dbrt_3589a9e` |
| Thinking prefix | **gap**: NEXUS renders no `<think>\n` generation prefix, so TwIL answers with thinking off (TWL-4b) | TWL-2 run output |

Run costs, variants and the LiveCodeBench plan: [perspectives/12](perspectives/12-twil-8b-deep.md).

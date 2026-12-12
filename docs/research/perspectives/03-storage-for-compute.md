# 03. Trading storage for compute: where "far fewer weights per answer" really comes from

2026-12-12. Pass 1 said, correctly, that no file layout makes a dense 671B model instant on a laptop. This page is the
other half the first pass missed: there are well-studied ways to **spend disk instead of FLOPs and RAM**, and a
database architecture is the natural home for all of them. Labels: Proven (measured, published or in NEXUS),
Prototype, Speculative.

## 1. Memoize answers and partial results (the cheapest compute is none)

| Technique | What is stored | What it saves | Evidence | NXDB |
|---|---|---|---|---|
| Exact answer cache | prompt hash -> answer | whole generation, for repeats | trivially Proven | `cache` partition keyed by normalised prompt + model + settings hash |
| Semantic answer cache | embedding -> answer, with a similarity threshold | generation for near-repeats | Proven in production systems (GPTCache class); wrong-hit risk grows as the threshold drops | Only with a verifier (typed output, tests) and a per-category threshold; never for safety-relevant categories |
| Prefix / KV cache | KV pages of shared prefixes (system prompts, documents) | prefill compute | Proven (vLLM PagedAttention, SGLang RadixAttention; NEXUS paged KV + compressed KV pages RTM-8) | KV pages as `cache` partitions on NVMe: a 100k-token document prefilled once, reused by every later question about it ("CacheBlend", "prompt cache" literature) |
| NEXUS exact reuse caches | repeated layer inputs -> outputs | repeated matvecs | Prototype in NEXUS (NNS-4) | Persist across sessions as partitions |
| Diffusion step cache | intermediate denoiser features | repeated steps | Proven (DeepCache, NEXUS NNS-7) | `cache` partition per model/prompt family |

**Disk vs compute arithmetic.** Prefilling 100k tokens on TwIL-8B costs ~1.8 PFLOP (2 x 8.8B x 100k), minutes on a CPU.
The KV for those tokens (40 layers x 8 KV heads x 128 dims x 2 (K,V) x 2 bytes) is ~16 GB at fp16 or ~4 GB at int8,
which an NVMe reads in about 1-3 s. For long shared documents, reading the cache beats recomputing it by two orders of
magnitude. That is a real "database makes LLMs faster" result.

## 2. Read only the rows of a dense FFN that will fire (activation sparsity)

Pass 1 said dense FFN weights can't be routed. That is true for knowledge *categories*, but not for **neurons**:

| Work | Idea | Result | Caveat |
|---|---|---|---|
| Deja Vu (Liu et al. 2023) | a small predictor guesses which FFN neurons / heads matter for this token | 2x+ decode speed-up on OPT at no quality loss | OPT uses ReLU; most modern models use SiLU/GELU (dense activations) |
| LLM in a flash (Alizadeh et al., Apple 2023) | weights on flash; load only predicted-active rows; "row-column bundling" so each read is one contiguous chunk; sliding window keeps recent rows in RAM | models up to 2x DRAM size, 4-5x (CPU) and 20-25x (GPU) faster than naive loading | relies on ReLU-level sparsity |
| PowerInfer (Song et al. 2023) | power-law: a few "hot" neurons fire for most tokens; keep hot on GPU, cold on CPU | up to 11x over llama.cpp on a consumer GPU | needs sparse-activation models |
| ProSparse / TurboSparse (2024) | fine-tune SiLU models into ReLU-like sparsity (~90% zeros) | keeps most benchmark quality | needs a training run; scores move |
| NEXUS Neuro-Synaptic gate (NNS-1..3) | activation gate inside the runtime | Prototype | same model-type caveat |

**NXDB consequence (new row NXDB-22, Speculative until measured):** store a dense model's FFN as *bundled neuron
extents* (row of up + column of down, as in LLM in a flash), keep the per-neuron firing frequency from `.nxn` profiles
in the catalog, place hot bundles in RAM and cold ones on NVMe with `nxdb plan`, and read only predicted bundles.
This turns "dense" into "sparse by measurement". **TwIL-8B is Granite with SiLU, so its natural sparsity is low; the
gain must be measured on it before anything is promised.** Expected realistic outcome: worthwhile for models with
ReLU-family activations or after sparsification training, small for stock SiLU models.

## 3. Replace parameters with lookups (memory layers, product keys, n-gram tables)

| Work | Idea | Evidence |
|---|---|---|
| Product-key memory (Lample et al. 2019) | a huge key-value table, top-k lookup per token with sub-linear search | a 12-layer model with a memory layer matched a 24-layer model |
| Memory layers at scale (Berges et al., Meta 2024) | scaled product-key memory to 128B memory params | beat dense models with 2x+ compute on factual QA |
| kNN-LM (Khandelwal et al. 2020), RETRO (Borgeaud et al. 2022) | nearest-neighbour lookup over a datastore of contexts | RETRO with 2T-token datastore matched GPT-3 class at 25x fewer params on some tasks |
| Engram-style n-gram memory (2025-2026 conditional memory papers) | hashed n-gram embeddings looked up in O(1), added to the residual stream | reported gains at equal FLOPs; verify per paper before building |

These are the clearest published evidence for the owner's intuition: **parameters that are looked up, not multiplied,
can live on disk, be sharded into files, and be read sparsely.** A memory-layer table is exactly an NXDB partition set:
huge, mostly cold, read a few rows per token, placeable by heat. The catch: the model must be *trained* with the memory
layer; it cannot be added to TwIL-8B without training (NXDB-23, study).

## 4. Learned indexes (models as the index)

Kraska et al. 2018 ("The Case for Learned Index Structures") replaced B-tree lookups with small models that predict a
key's position, using up to 70% less space and up to 3x speed on some data. NXDB already routes with a model (the
category router). Next step (NXDB-24, study): a learned index *inside* each partition for postings and vector IDs,
compared against B-tree/FST on the DBA-3 benchmark data.

## 5. Spend fewer layers per token

| Technique | Evidence | NXDB role |
|---|---|---|
| Early exit (CALM, Schuster et al. 2022; LayerSkip 2024) | up to ~3x fewer layers on easy tokens with calibrated exits | the focal executor stops when confidence (NEXUS answer-confidence) is high |
| Mixture-of-Depths (Raposo et al. 2024) | tokens skip blocks by a learned router | model must be trained with it |
| Speculative decoding (Leviathan et al. 2023; Medusa, EAGLE) | 2-3x wall-clock at identical outputs | already in NEXUS (draft-model speculation, RTM-16 auto policy) |
| Recursive tiny models (TRM, Jolicoeur-Martineau 2025: 7M params, strong on ARC-AGI puzzles) | depth by iteration, not parameters | proof that "fewer weights" can work for structured reasoning; does not transfer to open-domain chat |

## 6. What this means for the 671B question

* Generation from a 671B MoE on a laptop stays ~0.3 tok/s at best (page physics bounds).
* But many *requests* never need generation from it: repeats (exact cache), shared long documents (KV partitions),
  factual lookups (routed memory, small core), easy tokens (early exit, speculation). A system that answers those from
  storage and calls the big model only for the remainder will **feel** much faster. The measurable target is the
  share of requests answered without touching the big model at equal LiveCodeBench / QA score (NXDB-8).

## 7. For catdb today

1. Add an exact answer cache keyed by (normalised prompt, model SHA-256, settings hash) in the catdb store (cheap,
   safe, measurable).
2. Store KV pages for catdb-routed documents so repeated questions over the same partition skip prefill.
3. Measure firing frequency of TwIL-8B FFN neurons on LiveCodeBench prompts with the NNS profiler before deciding
   on NXDB-22.

## Sources

Deja Vu arXiv:2310.17157; LLM in a flash arXiv:2312.11514; PowerInfer arXiv:2312.12456; ProSparse arXiv:2402.13516;
TurboSparse arXiv:2406.05955; Product-key memory arXiv:1907.05242; Memory layers at scale arXiv:2412.09764;
kNN-LM arXiv:1911.00172; RETRO arXiv:2112.04426; Learned indexes arXiv:1712.01208; CALM arXiv:2207.07061;
LayerSkip arXiv:2404.16710; Mixture-of-Depths arXiv:2404.02258; speculative decoding arXiv:2211.17192;
TRM arXiv:2510.04871; vLLM arXiv:2309.06180. Figures quoted are the papers' own; NEXUS has not reproduced them. All 16 arXiv ids were checked against the arXiv API on
2026-12-12. The n-gram "conditional memory" row is a pointer to a 2025-2026 line of work and must be read from the
primary paper before any build.

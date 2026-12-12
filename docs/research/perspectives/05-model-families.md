# 05. Model families: what each one stores, and what a database can do for it

2026-12-12, second pass. The prompt names Mamba, spatial graphs, ternary, ONNX, brute-force, precision, agentic,
cogentic and swarming models, diffusion, audio and "jev" models, "and any other model types". The first pass had
eleven rows ([plan 2.5](../../roadmap/NXDB-ARCHITECTURE-PLAN.md#25-layer-4-family-executors)). This page covers
about thirty, including families released after the prompt's list was written. Every paper id below was checked
against the arXiv API on 2026-12-12.

## 1. Correction: "jev" is TypeSafe's Jev, not JEPA

The first pass guessed that "jev" meant JEPA. The prompt's own link list settles it: `browser-use/jev-ultrafast` is
"a browser agent with a dynamic, indexed action space" in which "TypeSafe's Jev picks an operation and an element"
(MIT licence, Python). Jev is a **decision model** from TypeSafe AI: unstructured state in, typed answers out, with
three primitives: Choice (one of up to 255 options, with probabilities), Score (ordered levels) and a yes/no
probability. TypeSafe calls it a "System One" model and a "foundation model for classification", trained to give
calibrated probabilities. Its maker's own text says it "is not very good as a standalone agent".

What is known and what is not:

| Fact | Status |
|---|---|
| Decision primitives, up to 255 options, 64k context, API model `jev-latest` | Stated by TypeSafe / Browserbase |
| "20-200x faster and 40-400x cheaper than LLMs" | Vendor claim, not checked |
| Architecture, size, open weights, licence of the model | **Not published.** NEXUS cannot run it natively |

Why it matters for NXDB: the two hottest decisions in this design are decisions of exactly this shape.

* The router (plan Layer 3) picks k partitions out of a few hundred.
* The guard layer (Layer 7) answers "does this text belong to category X" with a probability.

Neither needs a model to *write* text. One forward pass over the prompt, then reading the probabilities of a fixed
label set, gives a Choice. NEXUS already has every part needed: prefill, full-vocabulary logits (the TwIL parity
test reads them) and categories. New row **NXDB-27, decision primitives**:

* `choice`, `score` and `yes_no` from one prefill of a local model;
* calibration measured as expected calibration error on a held-out set;
* latency compared with generating the answer.

The open-weight path is to train or adapt a small model for this. Calling TypeSafe's API stays a user option and is
never the default, because state would leave the machine.

## 2. The one number every family changes: tokens per weight pass

The physics bound (plan 1.2) assumes one token per read of the weights. Several families get more than one token
out of one read. `nxdb bound --tokens-per-pass K` now models that (added today, 3 new tests). It divides the reads
of always-resident weights by K. It does not divide compute, and it does not divide MoE expert reads.

TwIL-8B at Q4, aggregate tokens/s across all K streams:

| Machine | K=1 | K=2 | K=4 | K=8 | Bound by at K=8 |
|---|---|---|---|---|---|
| Low-end laptop (150 GFLOP/s, 40 GB/s) | 8.1 | 8.5 | 8.5 | 8.5 | compute |
| Desktop 5900X (400 GFLOP/s, 45 GB/s) | 9.1 | 18.2 | 22.8 | 22.8 | compute |
| 24 GB GPU (900 GB/s) | 182 | 364 | 728 | 1456 | memory |

The honest lesson for low-end devices: on a weak CPU, an 8B model is already close to compute bound. Batching,
speculation and diffusion decoding barely help there. Only fewer **active** parameters help: smaller models, MoE,
early exit, sparse activation, or a looked-up memory instead of a multiplied one.

## 3. Families

"Partition" means a unit NXDB stores and routes (plan section 2.2).

| Family (example, arXiv id) | What it stores per answer | What NXDB can hold for it | Tokens per weight pass | NEXUS today | Row |
|---|---|---|---|---|---|
| **Dense transformer** (TwIL-8B, Llama, Qwen, Granite) | all weights each token; KV cache grows with context | KV pages of long documents (03 §2), adapters, retrieval | 1 (more with batching / speculation) | native | NXDB-10 |
| **MoE** (DeepSeek-V3, Qwen-MoE, GPT-OSS) | shared weights + top-k experts | expert extents placed by measured hit rate | 1; experts differ per token | DBA-7 extents | NXDB-11 |
| **Latent-compressed attention** (MLA, DeepSeek-V2 2405.04434) | small latent KV per token | much smaller KV pages, so more of them stay cached | 1 | deepseek2 in runtime | NXDB-10 |
| **Sparse attention** (NSA 2502.11089) | selected KV blocks per step | KV pages read *selectively*: the first attention design that suits storage tiers | 1 | none | study in NXDB-10 |
| **SSM / linear recurrent** (Mamba-2 2405.21060, Gated DeltaNet 2412.06464, RWKV-7 2503.14456, xLSTM 2405.04517, LFM2) | fixed-size state, no KV | **state snapshots**: the state after reading a document is a few MB and can be saved and resumed in place of re-reading the document | 1 | mamba2, qwen35 DeltaNet, lfm2 in runtime | NXDB-28 (new) |
| **Hybrids** (Jamba 2403.19887, Granite 4) | some KV layers + state | KV pages for attention layers, snapshots for the rest | 1 | Granite 4 hybrid | NXDB-28 |
| **Memory layers** (Memory Layers at Scale 2412.09764, product keys) | a huge key-value table, few rows read per token | the table itself: these weights are **looked up, not multiplied**, so they can live on NVMe like a database index | 1 | none | NXDB-23 |
| **Test-time memory** (Titans 2501.00663) | a memory module that updates while reading | per-session memory snapshots; reversible, so lessons can be undone | 1 | none | study |
| **Associative memory** (Hopfield 2008.02217) | patterns | attention viewed as retrieval: the theory behind treating a store as part of the model | n/a | theory | plan §3 |
| **Adaptive depth** (Mixture-of-Depths 2404.02258, early exit) | only some layers per token | nothing extra; cuts compute | 1 | NNS gate; early exit lab measured a 0.25x slowdown on the PC | NXDB-6 |
| **Looped / recurrent depth** (Huginn 2502.05171, Inkling 2 Mini looped MoE) | a few layers reused many times | weights stay hot, so a small file does deep work | 1 | none | study |
| **Tiny recursive reasoners** (HRM 2506.21734, TRM 2510.04871: 7M params) | tiny weights, many iterations | ideal "focal" executors for narrow puzzle-like tasks; one per category | n/a | none | NXDB-6 study |
| **Latent / concept models** (Coconut 2412.06769, LCM 2412.08821, BLT 2412.09871) | thoughts as vectors, sentences as embeddings, byte patches | concept-embedding partitions: the stored unit becomes a sentence, not a token | 1 or more | none | study |
| **Diffusion LMs** (LLaDA 2502.09992) | full sequence refined in steps | none special | **many tokens per step**; quality vs step count must be measured | none | study via `--tokens-per-pass` |
| **Low-bit** (BitNet b1.58 2402.17764, ternary) | ~1.58 bits per weight | 3.5x more weights per byte of RAM | 1 | nexus-ternary-kernels | NXDB-13 |
| **Spiking** (SpikeGPT 2302.13939) | event-driven activations | nothing new | n/a | none | **skip**: energy gains need neuromorphic chips; on CPU/GPU no measured win |
| **KAN** (2404.19756) | learned splines per edge | nothing new | n/a | none | **skip**: not shown at LLM scale |
| **ONNX graphs** | op graph + initialisers | initialisers as extents | 1 | nexus-ir | NXDB-14 |
| **Graph / spatial** (GNNs, weather graph models) | adjacency + node features | partition by community or geohash | n/a | EMB atlas, code graph | NXDB-15 |
| **Diffusion image / video** (UNet, DiT) | dense weights, LoRAs, latents | style and LoRA partitions, latent caches | steps x 1 | OGEC, SD 2.1 runtime | NXDB-16 |
| **Audio** (ASR, TTS, codecs) | weights, voices, codec tokens | voice and language packs | 1 | OGEC TTS, EMB-7 | NXDB-16 |
| **JEPA / world models** (V-JEPA 2 2506.09985) | encoder + predictor in latent space | latent caches | n/a | none | NXDB-17 study |
| **Decision models** (TypeSafe Jev) | one pass, label probabilities | the label sets themselves (categories, guard topics) | 1 pass per decision | none | NXDB-27 (new) |
| **Embeddings / rerankers** | small weights | nothing; they are the router's eyes | batchable | native | Layer 3 |
| **Agentic / cogentic / swarm** | many short calls sharing knowledge | shared partition cache; peers own partitions | **K = concurrent agents**: the real gain of "multi-concurrency" | swarm, mesh, coordinator | NXDB-18 |

"Brute-force" and "precision" models in the prompt are read as dense full-precision models (brute force) and
narrow high-accuracy models (precision). The first is the dense row. The second is what the focal executor and the
tiny recursive reasoners aim at.

## 4. What changed in the plan

* Row NXDB-17 keeps the JEPA study. "Jev" moves to the new row NXDB-27.
* New row **NXDB-28, state snapshots** for SSM and hybrid models. Save the recurrent state after a document, keyed by
  the document hash and model hash. Measure the bytes against KV pages of the same document, and the time to resume
  against re-reading.
* New row **NXDB-29, tokens per weight pass** in `nxdb bound`: **done** 2026-12-12.
* Spiking and KAN are recorded as skips with the reason, per the owner's rule to build only what measures better.

## 5. For catdb today

* The catdb router's category choice is a Choice decision. Its calibration can be measured today with the existing
  routing logs (expected calibration error per category), before any new model exists.
* Concurrent catdb queries that hit the same category should share one read of that category file (NXDB-18). This
  is the batching gain applied to storage, not weights.

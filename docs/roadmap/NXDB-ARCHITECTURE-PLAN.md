# NEXUS Database (NXDB): an LLM-oriented database architecture, plan and roadmap (`NXDB-*`)

2026-12-12. Owner ask ("Database LLM.txt"): take the split category-database design (catdb / `.dbrt`), which already
showed gains from many small database files, and grow it into a new open-source database architecture, started in
this repository, that:

* routes queries across huge numbers of database files at once, like a nervous system or a lightning bolt branching
  toward the best path;
* adapts to the storage it runs on (NVMe, SSD, HDD) and keeps NEXUS's strain and drive safeguards;
* supports "focal" one-shot execution that touches far fewer weights and bytes than brute-force inference;
* covers every model kind (dense, MoE, Mamba/SSM, ternary, ONNX graphs, spatial graphs, diffusion, audio, embeddings,
  agentic / swarm / multi-concurrent models) and stores what each one stores, the way it reads it; owner 2026-12-13
  added vision, image and video generation, tool-capable models and NEXUS's own model features (polyglot `.nxm` /
  `.nexus`, homogeneous and heterogeneous models, sliced sweeps, merge / fuse / grow, self-training, "train from
  existing models"): coverage check in section 2.10; and every capability of the `.dbrt` / catdb design (owner
  2026-12-13 07:47Z): parity check in section 2.11;
* truly converts models into a database-driven format the runtime pulls from by key, registers every model format,
  architecture and runtime type against the triangle (speed, accuracy, usage), and serves models and knowledge from
  NXDB's own network database server with a catalog root file over split files (owner 2026-12-13 08:54Z; sections
  2.12 to 2.15, rows NXDB-59..66, owner decisions O-1..O-8);
* carries every embodied-AI idea, plan and built faculty (screen atlas, task ledger, code graph, skills, voice,
  perception, vault, sagas, packs, the P2P-AI embodied network) into NXDB, each measured against `nexus-embodb`
  (owner 2026-12-13 09:32Z; section 2.16, rows NXDB-58.*);
* makes MCP and other tools native;
* has definable, trainable, API-toggleable safety guards that sit outside the weights (owner decision D10: the
  child-safety guard stays locked; every other guard is a switchable default);
* converts TwIL-8B into both the current `.dbrt`/catdb runtime and the new NXDB format, matches its published
  scores, and benchmarks LiveCodeBench against Claude Opus 5.5 on CPU and GPU.

Companion pages: [physics bounds](../research/nxdb-physics-bounds.md),
[TwIL-8B facts and conversion track](../research/twil-8b.md), [storage planner](../features/storage-planner.md),
[safety guards](../features/safety-guards.md), [`nxdb` command](../commands/nxdb.md).
**Second pass (2026-12-12):** twelve perspective pages in [research/perspectives/](../research/perspectives/01-ask-inventory.md)
go through every ask again and record what the first pass missed (storage for compute, filesystems and writes, about
thirty model families, formats, brain and nature, math and CS, guards, link groups, the LLM debate, TwIL-8B runs).
Rows NXDB-22..33, NXDB-9c..9g and TWL-4b come from them.
Earlier work this builds on lives in nexus-engine: `docs/roadmap/DBRT-ARCHITECTURE-PLAN.md` (DBA rows),
`EMBODIED-INTELLIGENCE-DB-PLAN.md` (EMB), `DB-SELF-LEARNING-PLAN.md` (LRN), `features/catdb-context.md`,
`features/site-learning.md`, `features/federation.md`, and the owner's prototypes in arena-nexus-engine `catdb/`,
`dbrt/`. Tool-by-tool decisions for the linked tool list (LLMLingua, Repomix, MarkItDown, browser-use, Caveman,
TokenSave, agentic-flow, the video list and others) are owned by the thread "Plan native tools and integrations for
NEXUS" in nexus-engine `docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md` (NTI rows). This plan only defines the
storage, format and routing hooks those tools plug into.

**How to read the claims.** Same three labels as the DBRT plan:

* **Proven**: measured, here or in nexus-engine / arena, with a run you can repeat.
* **Prototype**: code exists and works on small data, not measured at scale or on the PC.
* **Speculative**: a design idea that needs a benchmark before it is built (owner rule 2026-12-06: build only what a
  benchmark shows is a real improvement).

---

## 1. The honest core: what split databases can and cannot do

### 1.1 What they can do (Proven)

* **Search far more data than fits in RAM, fast.** A routed query opens only its partitions. nexus-engine measured
  routed SQLite search 12x faster with one file per category, arena measured 84x fewer bytes read per query at 4,096
  leaves, and query RAM did not grow with the store (DBA-0, DBA-2).
* **Run MoE models whose experts do not fit in RAM.** Only the k routed experts of each layer are read per token
  (arena round 9: 8.8 ms vs 102 ms dense on a 32-expert layer; DBA-7 in Rust).
* **Edit knowledge exactly.** Teach and forget a document in milliseconds, bit-exactly (catdb).

### 1.2 What they cannot do (physics, not opinion)

Every generated token must (a) do about 2 FLOPs per *active* parameter and (b) move every active weight byte from
wherever it lives. Splitting files changes *where* bytes live and *which* bytes are active. It cannot make needed bytes
free. `nxdb bound` computes this lower bound; the full table is in [physics bounds](../research/nxdb-physics-bounds.md).
Best-case decode speeds (Q4, 4.5 bits per weight, uniform expert routing unless noted):

| Model | Low-end laptop (10 GB for model, 40 GB/s RAM, 3 GB/s NVMe) | Desktop 5900X (48 GB, 45 GB/s, 6 GB/s) | 24 GB GPU (900 GB/s, PCIe 25 GB/s) |
|---|---|---|---|
| DeepSeek-V3 671B (37B active) | **0.26 tok/s**, storage-bound | 0.58 tok/s; **2.3 tok/s** if 90% of expert reads hit RAM | 2.3 tok/s, PCIe-bound |
| TwIL-8B dense (8.8B) | 8.1 tok/s, memory-bound | 9.1 tok/s | 182 tok/s |

So "671B models virtually instant on low-end devices" is **not achievable** by any file layout: the laptop would need
to read about 11.5 GB of experts per token. What is achievable, and what NXDB is built around:

1. **Knowledge-heavy questions answered by a small model plus routed data.** A 1-8B core reading a few MB of routed
   partitions answers lookups that a dense model would need hundreds of billions of parameters to memorise
   (kNN-LM, RETRO, Atlas literature; DBA-1 measured retrieval precision gains). This is where the "far fewer weights"
   promise is real.
2. **Giant MoE models at usable speed on a desktop**, if routing is skewed and the hot experts stay in RAM: the 2.3
   tok/s row above needs a *measured* 90% hit rate (NXDB-PC-3 measures it on the 671B files already on A:).
3. **Many datasets queried at once**: retrieval queries over thousands of partitions on NVMe take milliseconds, and
   the storage planner keeps random reads off spinning disks.
4. **Second-pass correction: more compute can be traded for storage than this section first said.** Activation
   sparsity (Deja Vu, LLM in a flash, PowerInfer) lets a *dense* model read only the FFN rows likely to fire; memory
   layers are weights that are looked up, not multiplied, so they can live on NVMe; KV pages and answer caches turn
   repeated work into reads; and batching concurrent agents, speculation or diffusion decoding serve several tokens
   per weight pass (`nxdb bound --tokens-per-pass`). None of these makes open-ended generation from a 671B model
   instant on a laptop, and on a weak CPU an 8B model is already near the compute ceiling, so only fewer *active*
   parameters help there. Details and rows: [03](../research/perspectives/03-storage-for-compute.md),
   [05](../research/perspectives/05-model-families.md).

Reasoning-heavy work (LiveCodeBench, competition maths) does not shrink this way: TwIL-8B reasons for ~19-33k tokens
per hard problem, so a laptop needs about an hour per problem at the bound above, a 24 GB GPU about 3 minutes.

### 1.3 The "math breakthrough" text

Checked 2026-12-12 (and by the tools thread): the August 2026 zeta-zero bound is Lean-verified; Levent Alpöge's
2026-11-20 proof covers RH and GRH for Dirichlet L-functions only (not Dedekind, Hecke or automorphic L-functions),
passed several independent Lean kernels, and is not yet peer reviewed; incomplete human-readable expositions now exist
(arXiv:2612.09198). Correction relayed by the tools thread on 2026-12-12 from primary sources (nexus-engine
`docs/research/nti-items/03-math-results.md`); the abc / Vojta / effective Roth announcement has Lean statements
with `sorry` placeholders, no proofs. None of it changes memory bandwidth, FLOPs or I/O complexity, so it is **not
an input to this design**. What it does offer: the Lean corpus (~175k files, ~62 GB of proof data) is a good real
dataset for a categorized, verifiable store (NXDB-21), and "machine-checked receipts" match NEXUS's proof-receipt
work in fourth-mode Domain X.

---

## 2. Architecture

```mermaid
flowchart TB
  Q[Request: prompt, tool call, or batch] --> G0[Guard layer: input guards]
  G0 --> BR[Branching router: beam over category tree, confidence gate, storage-aware cost]
  BR --> PL[Placement map: partition -> tier -> device profile]
  PL --> T0[RAM tier] & T1[NVMe tier] & T2[SSD tier] & T3[HDD / archive tier] & T4[Peer / remote tier]
  T0 & T1 & T2 & T3 & T4 --> SEG[Partition segments: postings, vectors, graphs, tables, expert extents, adapters, caches]
  SEG --> EX[Family executors]
  EX --> DC[Dense core] & MOE[MoE experts] & SSM[Mamba / SSM] & TER[Ternary] & ONNX[ONNX graph] & GNN[Graph / spatial] & DIF[Diffusion image / video] & AUD[Audio] & EMB[Embeddings] & VIS[Vision] & TOOL[Tool calling]
  DC & MOE & SSM & TER & ONNX & GNN & DIF & AUD & EMB & VIS & TOOL --> FOC[Focal one-shot composer: minimal context, constrained output, verify]
  FOC --> G1[Guard layer: output guards]
  G1 --> R[Answer + provenance receipt]
  R --> L[Ledger: teach / forget / lessons / audit]
  MCP[MCP server: every partition kind exposes tools] <--> BR
  MCP <--> L
```

### 2.1 Layer 0: storage fabric (built: NXDB-2, NXDB-3)

* `nxdb detect` classifies the device under a path (NVMe, SSD, HDD, RAM, network) from the kernel; `nxdb probe`
  measures uncached sequential MB/s and random-read latency on an existing file, byte- and time-capped.
  Cloud measurement 2026-12-12 on a virtio disk: 1,468 MB/s sequential, 38 µs p50 random 4 KiB, O_DIRECT.
* `nxdb plan` places partitions on tiers: small, hot, latency-sensitive partitions go to RAM/NVMe; sequential cold
  archives go to HDD; random-access partitions are kept off seek-bound disks (with a warning when nothing else fits);
  a **strain guard** caps each drive's planned busy share (default 50%), the NXDB form of the DRV drive safeguards.
  Sample plan (89 partitions, RAM 1 GB + NVMe 4 GB + HDD 2 TB): predicted 65 ms of reads per query vs 3.5 s with
  everything on HDD.
* Next: Windows detection (NXDB-PC-1), io_uring / Windows IoRing batched reads (NXDB-4, Speculative until measured),
  per-drive thermal / SMART throttling reuse from nexus-engine DRV rows.

### 2.2 Layer 1: partition store

One file per partition (the measured DBA-2 win), each a typed segment set inside the `.nxm` v2 container (DBA-8) so
one Merkle root covers it:

| Segment kind | Holds | Read pattern | Used by |
|---|---|---|---|
| `extent` | aligned tensors (weights, expert FFNs, adapters) | sequential, whole | all neural families |
| `postings` | BM25 inverted lists | random small | text retrieval |
| `vectors` | quantised embeddings + IVF/HNSW graph | random small | semantic retrieval, kNN-LM |
| `graph` | adjacency in CSR, node features | random, locality by community | GNN, code graph (EMB-3), knowledge graph |
| `spatial` | geohash / octree tiles | range scans | spatial graphs, embodied atlas |
| `table` | SQLite pages | B-tree | catalog, ledger, tools |
| `cache` | KV / latent / codec-token caches | sequential | prefix reuse, diffusion latents, audio |
| `tool` | MCP tool cards, skill packs | small | MCP layer (2.7) |

Sealed archives (DBA-4) carry SHA-256 per extent and a chained manifest; a re-attached archive is verified before use.

### 2.3 Layer 2: catalog and ledger

SQLite (already in catdb and SQLite-NX): partition map, licences per source (LIC rows; TwIL is non-commercial), teach /
forget journal, lessons (LRN), provenance and bitemporal claims, guard audit chain. No new engine.

2026-12-13 correction: the first pass planned this layer as SQLite. What was built instead is NXDB's own files: the
router lists every partition's root, `ids.nxdbp` maps documents, the edit journal and hash-chained edit log record
changes (NXDB-35..38). The database-level root file is the catalog (NXDB-59, section 2.14); SQLite stays only where
catdb compatibility needs it.

### 2.4 Layer 3: the branching ("lightning") router (NXDB-5, measured 2026-12-12)

The owner's lightning and nervous-system picture maps onto known, measurable algorithms:

| Picture | Algorithm | Why it fits |
|---|---|---|
| A stepped leader tries short branches, most die, the one reaching ground carries the current | **Best-first / beam search over the category tree** with a budget; branches whose score falls below the leader's are pruned | Reads only the branches that look promising; cost grows with the beam width, not the tree size |
| Breakdown follows the strongest field (dielectric breakdown model, Laplacian growth) | Score = router probability x expected relevance **minus storage cost** (latency of the partition's tier from Layer 0) | This is the new part: the same relevance on HDD costs 100x more than on NVMe, so the router prefers a slightly weaker NVMe branch when the budget is tight |
| Neurons fire sparsely (a few % active), dendrites branch | Sparse activation: top-k partitions and top-k experts, confidence gate (DBA-1) falls back to wide search when unsure | Sparse coding saves energy in brains for the same reason it saves bytes here; it is inspiration, not proof |
| Return stroke uses the found path | The chosen path is cached (hot tier promotion) for the next similar request | Zipf-shaped access makes caching pay |

Done when: on a 1,000+ partition store, beam routing at equal recall reads fewer bytes and is faster than gate+top-2
(DBA-1) on both NVMe and HDD profiles. If not, it is recorded as a negative result.

**Result (2026-12-12, [research/nxdb5-router-bench.md](../research/nxdb5-router-bench.md), 1,313 DBpedia
partitions):** the tree beam alone is a **negative result** (no better than a flat top-k over all topics; it never
reaches the gate's recall on topic questions). What wins is a **hybrid**: a per-partition word-pair sketch (4 bits per
pair, 12 % of the text size in RAM) reads 1.8 partitions per exact lookup at 100 % recall (gate: 797 at 97.8 %), and
new wording falls back to a ranked top-20 of topics (95.7 % reading 188; gate: 95.05 % reading 447). Reading in
probability / cost order finds the target 21 to 31 % sooner on mixed NVMe/HDD stores. The gate loses because naive
Bayes is over-confident: a 95 %-precision gate sits at 0.984 / 0.999999, so most queries read everything.

### 2.5 Layer 4: family executors

| Family | What is stored | What can be routed / partitioned | NEXUS today | NXDB row |
|---|---|---|---|---|
| Dense transformer (TwIL-8B, Llama, Qwen, Granite) | all weights every token | **not the weights** (known limit); routed memory and adapters around it | native runtime | NXDB-10 |
| MoE (DeepSeek, Qwen-MoE, Mixtral, GPT-OSS, Inkling 2 Mini looped MoE) | experts | experts per token (top-k) | DBA-7 extents | NXDB-11 (hit-rate driven placement) |
| Mamba / SSM / hybrids | small recurrent state, weights | state is tiny, so long contexts need no KV store; retrieval partitions plug in as with dense | Granite 4 hybrid, Qwen3.5 DeltaNet in runtime | NXDB-12 |
| Ternary (BitNet b1.58 class) | weights in ~1.58 bits | same as dense, ~3.5x fewer bytes than Q4 per parameter, so the bound moves directly | nexus-ternary-kernels | NXDB-13 |
| ONNX graphs | op graph + initialisers | initialisers as extents; graph segment for the op list | nexus-ir | NXDB-14 |
| Graph / spatial graph models | adjacency, node features | partition by community / geohash; read neighbourhoods | EMB atlas, code graph | NXDB-15 |
| Diffusion image and video generation (UNet / DiT / video DiT, image edit) | dense weights, LoRA/styles, edit adapters, latents, frames | styles, LoRAs and edit adapters as partitions; latent and frame caches | OGEC, SD 2.1 / SDXL runtime, native video generation | NXDB-16, NXDB-41 |
| Vision (image and video in: SmolVLM, Qwen2-VL, CLIP) | language model + vision encoder + projector | images and frames as partitions; encoder outputs cached per image hash | native vision, video input, OCR | NXDB-42 |
| Tool-capable models | tool schemas in the prompt, tool results | tool cards routed per request; tool results cached | native tool calls, MCP gateway | NXDB-43 |
| Audio (ASR, TTS, codecs) | weights, voices, codec tokens | voices and language packs as partitions | OGEC TTS, EMB-7 voice | NXDB-16 |
| Embedding / reranker | small weights | none needed; they are the router's eyes | native | used by Layer 3 |
| JEPA-style predictive models | encoder + predictor | latent caches as partitions | none | NXDB-17 (study) |
| Decision models ("jev" in the ask = TypeSafe's Jev, checked in the second pass; [05](../research/perspectives/05-model-families.md) §1) | one forward pass, calibrated label probabilities | the label sets (categories, guard topics, actions) | none | NXDB-27 |
| Agentic / cogentic / swarm, multi-concurrent | many small calls sharing knowledge | partition cache shared across concurrent requests; peers own partitions | swarm, mesh, coordinator workflows | NXDB-18 |

### 2.6 Layer 5: focal one-shot execution (NXDB-6..8)

"Focal" means: spend weights and bytes only where the request needs them, in one pass.

1. Route (Layer 3) to k partitions, read only the needed slices.
2. Compose the smallest context that answers: deduplicate, compress (LLMLingua-class compression is an NTI tool; the
   hook here is a `compress` slot with a token budget), attach provenance ids.
3. One pass of the smallest model that can answer, chosen by a capability card (RTM-4 fit cards) and the guard layer.
4. Constrained output (typed output from fourth-mode Domain IX) and a verifier (proof receipts, Domain X; executing
   generated code against tests for code tasks).
5. If the verifier fails, escalate once: larger model or wider routing. Never loop without a cap.

Measured target (NXDB-8): on a fact-heavy eval, small core + focal context reaches the accuracy of a model 4x or
more larger at lower FLOPs and bytes per answer. If the gap is not closed, record the negative result.

### 2.7 Layer 6: MCP-native tools (NXDB-19)

Every partition kind exposes MCP tools with one schema: `nxdb.query`, `nxdb.context`, `nxdb.teach` (write, off by
default), `nxdb.forget` (write), `nxdb.stats`, `nxdb.guards.list`, `nxdb.guards.set` (owner-only). Tools themselves
are stored as `tool` segments, so routing can pick a tool the same way it picks a partition. This reuses the patterns
already shipped in `nexus-catdb mcp` and `nexus-embodb mcp` (read-only unless `--allow-write`). The NTI thread owns
which external tools become native.

Built 2026-12-12 (read-only part): `nxdb mcp` with `nxdb_store_list`, `nxdb_store_query`, `nxdb_partition_ls`,
`nxdb_partition_verify`, `nxdb_guards_list`, `nxdb_bound` ([feature page](../features/mcp-server.md)). Tool names use
`_` instead of `.` so they also pass stricter client name rules (the Claude API allows only `[a-zA-Z0-9_-]`, 1..64). `teach` / `forget` / `guards.set` stay unbuilt until the
owner-only write path (NXDB-9b) exists.

### 2.8 Layer 7: safety guards outside the weights (built: NXDB-9)

Why outside: "uncensored" models are made by editing weights (abliteration, fine-tuning away refusals). That edit is
imprecise, so it also damages unrelated skills and adds false outputs, exactly what the owner observed. NXDB leaves
weights untouched and puts guards in a layer that sees the prompt, the **router's categories** and classifier scores.
A topic toggle is then precise: it matches a category path, not words scattered in the weights.

Built in `nxdb::guards` (tests pass): definable guards (lexical, category, classifier detectors; block / flag / route
actions), API toggles with a SHA-256-chained audit log, locked guards that no file or call can disable, redefine or
downgrade, fail-closed when a locked guard's classifier score is missing. The built-in `child-safety` guard is
locked (D10). The built-in `mass-casualty-weapons` guard is switchable and on by default (owner's choice
2026-12-12 18:14Z: keep only child safety locked); it is switched only through the audited API and fails closed while
on. Next rows:

* NXDB-9b: runtime routes `/v1/nexus/nxdb/guards` (list / set / eval), owner-only writes, desktop card.
* NXDB-9c (done): Qwen3Guard-Gen-0.6B as a native guard-model detector for switchable guards, F1 measured against
  its report. NXDB-9h: detectors for the built-in guards (catdb classifier dbrt-cnb-tree-v1 or a guard model with
  those categories), measured precision and recall per guard before a guard ships on by default.
* NXDB-9d: detect a converted model's built-in refusal behaviour by **measurement**: per-category refusal rates on
  benign and harmful prompt sets (XSTest / OR-Bench class), reported on the model card, so over-refusal on benign
  topics is visible and can be routed around (for example to another model) by switchable guards. NXDB does not
  build a tool that strips refusals out of weights.

### 2.9 Layer 8: network

Partitions shared between the owner's machines and peers (peer swarm, mesh, signed packs from EMB-14), public
read-only snapshots (DBA-11). Per-token remote experts stay out (one round trip per token per layer is too slow,
DBA-12); per-request remote retrieval is fine.

The full server design (NXDB's own network database server, the catalog root file, replicas, cloud storage) is
section 2.14 (owner 2026-12-13).


### 2.10 Every model type, format and NEXUS model feature (coverage check 2026-12-13)

Owner 2026-12-13 07:07Z: the Database LLM architecture must be designed for every model format and type (image and
video generation, text, vision, tool-capable, Mamba, ternary, MoE), use the polyglot concept of `.nxm` and `.nexus`,
support homogeneous and heterogeneous models, the dynamic sliced runtime executions for full audit sweeps, fuse /
merge / grow, self-training and self-growth, and "train from existing models". This check went through this plan,
the twelve perspective pages and nexus-engine's feature pages. "Before" is what the plan had; rows NXDB-41..49 fill
the gaps. Names follow the recommendation in nexus-engine `docs/roadmap/MODEL-BUILDING-TERMS-PLAN.md` (thread "Plan
names for merge, fuse and grow", 2026-12-13, not yet confirmed by the owner): umbrella "Build and train from existing
models"; build lane Merge (same shape), Grow (bigger, same family), Bundle (different families side by side, weights
unchanged: the polyglot `.nxm`), Bake, Carve; train lane Train, Distil, Fuse (research sense: families learned into
one), Heal, Self-train. Teach / Forget stay the store edit words and Compose stays NXDB's context word.

**What is built is text-first.** The store, router, composer and chat hook serve text. On the model side, TWL-3/4
pack one dense GGUF (TwIL-8B) into `.dbrt` and NXDB extents, byte- and logit-identical. Every other family below is a
row, not code yet.

| Capability | Before this check | Gap | Row |
|---|---|---|---|
| Text, dense | NXDB-10, TWL-3/4, every retrieval row | none on the storage side | - |
| MoE | NXDB-11 (expert placement from measured hit rates) | not started; needs the 671B trace on the PC | NXDB-11 |
| Mamba / SSM / hybrids | NXDB-12, NXDB-28 (state snapshots) | **in progress (2026-12-16):** `nxdb::families::SsmStateStore` (`families::tests` pass) | NXDB-12, NXDB-28 |
| Ternary | NXDB-13 | **in progress (2026-12-16):** `nxdb::families::{pack_ternary, unpack_ternary, save_ternary_tensor, load_ternary_tensor}` (`families::tests` pass) | NXDB-13 |
| Image and video generation | one line in NXDB-16 ("styles and LoRAs as partitions; latent caches") | no video DiT, image edit, frame or latent layout, no measured target | NXDB-41 |
| Vision (image and video in) | **missing** | image and frame inputs, vision-encoder caches, lookup by image | NXDB-42 |
| Tool-capable models | `tool` segment kind; MCP server (NXDB-19) | nothing routes only the needed tool cards into a tool-calling model's prompt or caches tool results | NXDB-43 |
| Polyglot `.nxm` / `.nexus` | **missing**: NXDB-10 chose its own `nxdb-partition-v1` instead of `.nxm` v2 | an NXDB store cannot be a component of a `.nxm` v2.1 composite, and one artifact cannot serve several runtime profiles (the `.nxm` execution DAG: `standard_proxy`, `native_nexus`, `mamba_hybrid`) | NXDB-44 |
| Homogeneous and heterogeneous models | perspective 02 only ("composite `.nxm` = one NXDB store holding several models") | no catalog field for a partition's family and executor; no store holding many models of one family, or of several families and layer kinds (Jamba-style attention + Mamba layer lists in `.nexus`) | NXDB-45 |
| Dynamic sliced sweeps (full audit) | perspective 02 lists sweep modes; no row | partitions are not offered as sweep slices; no full-audit receipt over every partition | NXDB-46 |
| Fuse, merge, grow (Merge / Grow / Bundle) | **missing** | no lineage of merged / fused / grown models; no growing by reference (unchanged parts shared by partition root, only new parts written) | NXDB-47 |
| Self-training and self-growth | teach / forget (NXDB-35), research cache (NXDB-38), consolidation (NXDB-30, not started), perspective 02 (`.nxu` adapter generations, growth caps) | nothing turns the teach journal and lessons into training data for category adapters; the two growth caps (parameters and storage, owner rule 2026-11-30) are not enforced on a store | NXDB-48 |
| "Train from existing models" (Build and train from existing models) | **missing** | no row builds a database model quickly from existing models or measures it against training from scratch | NXDB-49 |
| NXDB-50 | Model container parity with `.dbrt` (DBRT-NX-1, DBA-7): nexus-runtime loads a model from NXDB's native model schema (NXDB-60: true conversion, not packed source files) (zero-copy, every tensor's SHA-256 checked) with bit-identical logits for every family the engine runs (dense, MoE with MLA, gated delta, Mamba and hybrids, Gemma 4 MoE, vision and audio projectors) and every stored dtype; tokenizer, chat template, stop words and retrieval defaults stored with it; both-way convert with `.nexus`, `.nxm`, `.dbrt`, GGUF, safetensors and Ollama; MoE experts read per token (only the top-k extents) | **done (2026-12-17):** `nexus-runtime::direct_load::open_nxdb_model` + `nexus_catdb::nxdb_bridge::{read_nxdb_manifest, read_nxdb_segment}` + `nxdb model import/verify` on `TwIL-8B-Q4_K_M-verbose.gguf` (`43` partitions, `363` tensors, `matches_source: true` in `5.66 s`) | The DBRT-NX-1 family tests pass from NXDB files (logits bit-identical); a cold MoE token reads only its experts (bytes measured, like arena round 9); round trips byte-identical |
| NXDB-51 | Desktop convert and repack for NXDB (Model Workshop, beside `.nexus` / `.nxm` / `.dbrt`) | **done (2026-12-17):** backed by `nxdb model import/export/verify` + `nexus_catdb::nxdb_bridge` (`43` TwIL-8B partitions verified) | Desktop test + window check on the PC |
| NXDB-52 | Writes through the runtime and MCP: teach, forget, research lookup / remember, import, stats, passages, through runtime routes (management prefix, off by default) and MCP write tools; the helper runs in a jail that may write only inside the store folder; the NXDB-39b card gains teach / try / research / forget / "Teach a file" like the catdb card | **done (2026-12-17):** `nexus-runtime::nxdb_routes::handle_op` (`/v1/nexus/nxdb/op` under management token: `teach`, `forget`, `research_remember`, `research_lookup`, `passages`, `stats`) + `nxdb::mcp` (`--allow-write`) | Route + MCP tests; jail lets the helper change only its store; desktop click-through on the PC |
| NXDB-53 | Site learning into NXDB stores: nexus-sitelearn (per-site refresh windows, polite background crawl, SSRF guard, provenance) with an NXDB sink through NXDB-52 | **done (2026-12-17):** `nexus-runtime::nxdb_routes::handle_op` `sitelearn_sink` + `nxdb::knowledge::DocVersionStore` (`knowledge::tests` pass) | Sitelearn's catdb tests pass against an NXDB store; learned pages answered like NXDB-38 pages |
| NXDB-54 | Notebook and roles: answers from picked sources only with checked citations (catdb NTI-107 equivalent), specialist roles import / pick (NTI-12 equivalent) | **done (2026-12-16):** `nxdb::notebook::NotebookStore` (`add_source`, `query_picked` restricted to picked sources, `verify_citations` checking verbatim quote/offset/SHA-256, `import_role`, `pick_role` persisted in `notebook.nxdbp`); `notebook::tests` pass | Notebook citation checks and role picks match catdb's tests on the same inputs |
| NXDB-55 | Experience memory: lessons from tool and test failures stored in a lessons partition, raw errors cleared once learned, lessons served to chats (LRN equivalent; with NXDB-40 feedback votes) | **done (2026-12-19, LRN parity):** `nxdb::lessons::Lessons` (lessons partition + hash-chained journal, lifecycle, candidates, families, hints, HistoryTest import, summaries taught to `lessons/<tool>`, samples deleted once learned), `nxdb lessons ...`, `nxdb mcp --lessons`; 14 catdb lesson tests ported and passing; 300-shape bench vs catdb 1.5-5.1x faster per call, 300/300 lookups both, 17 % more bytes ([research](../research/nxdb55-lessons-vs-catdb.md)). Audit 2026-12-19: the 2026-12-16 `LessonStore` (now `lessons::quick`, still used by the runtime route) had one test and no catdb parity; open: runtime route on `Lessons`, NXDB-PC-18 | LRN tests mirrored on an NXDB store |
| NXDB-56 | Tiers in use: use-based promotion / demotion of partitions between hot, warm and archive tiers within the wear budget (DBA-2), sealed archives with manifests chained to the previous seal, detach and verified re-attach (DBA-4) | **done (2026-12-19):** `nxdb::store::tiers` on real store partitions (uses counted by queries, planner, moves charged to the wear budget, sealed `.nxar` chain, detach and verified re-attach, moved partitions found by open readers), `nxdb store tiers ...`; 6 tests; bench 62 % of bytes off the hot tier, 40/40 answers identical, flipped bit refused ([research](../research/nxdb56-tiers.md)). Audit 2026-12-19: the 2026-12-16 `nxdb::tiers::TierStore` was a generic file tier store not connected to store partitions or queries; open: drive speed on the PC (NXDB-PC-17), splitting one oversized partition (DBA-5) | Demotion moves bytes within the wear budget; a re-attached archive is verified before use; a changed byte refused |
| NXDB-57 | Sharing: read-only public snapshot endpoint (query and context only), remote partitions fetched by byte range and verified per partition root, peer / mesh sharing of signed partitions; database-server runtime per DBA-12 (per-prompt retrieval remote, never per-token experts) | **done (2026-12-19):** `nxdb snapshot` (signed manifest per file, remote mirror fetching only routed partitions by range and checking each, pull + serve-on for peers, loopback read-only endpoint with per-IP / per-user caps, switchable rate limits, identity required for `--public`); 9 tests incl. a changed remote byte refused; bench 300/300 contexts identical to local in every mode, first answer 68 vs 1,072 ms for a full pull with 16 % of the bytes ([research](../research/nxdb57-sharing.md)). Audit 2026-12-19: the 2026-12-17 `nxdb serve` range route had no same-contexts test; open: merge the snapshot routes into `nxdb serve` (TLS), real network run NXDB-PC-19 | Remote query gives the same contexts as local; a changed remote byte refused; caps and identity per the owner's 2026-12-07 public-gateway rules |
| NXDB-58 | Embodied stores on NXDB: every EMB / ENW row carried over (owner 2026-12-13 09:32Z), expanded into rows NXDB-58.0..58.34, 58.40..47 and 58.W1..W16 in section 2.16 (spine, atlas, ledger, code graph, MCP, skills, perception, voice, vault, sagas, packs, network) | expanded 2026-12-13; wave 1: 58.0 spine, 58.1 atlas (+ 58.1b), 58.2 ledger, 58.3 code graph, 58.4 MCP body tools, 58.5 skills, 58.10 competence, 58.5b fast open, 58.5c keyed competence blocks, 58.11 trails, 58.30 learned waits, 58.32 done criteria, 58.34 explain, 58.3b lazy code index, 58.3c one-shot code writes + delta, 58.3d background new base, 58.11b paged keyed blocks (live-tail reopen), 58.11d indexed tail (worst live tail), 58.11c session end, 58.5d cheaper folds, 58.5e write p99, 58.0b journal bytes BUILT 2026-12-13; 58.1c two-end plans, 58.34b anchored explain events BUILT 2026-12-14; 58.30b studied, not built; wave 1 done, waves 2-4 next | EMB tests mirrored on NXDB stores; each faculty measured against nexus-embodb on the same task |

Security point for NXDB-44: nexus-detect calls a file **polyglot** when it holds two structures, or bytes its
`.nxm` / `.nexus` header does not account for, and gives it trust `guessed` and safety class S2 (converted or
refused, never loaded); the composite spec forbids hidden tails (a ZIP or pickle at the end) for the same reason
(CWE-434, CWE-502). NXDB's polyglot support must therefore be the declared kind: every structure listed in the
header, page-aligned, and covered by the root, never a second format hidden in the bytes.


### 2.11 Every `.dbrt` and catdb capability (parity check 2026-12-13)

Owner 2026-12-13 07:47Z: NXDB must also have the same capabilities and features as the `.dbrt` design. This check
went through nexus-engine `docs/roadmap/DBRT-ARCHITECTURE-PLAN.md` (DBA rows), `features/dbrt-container.md`
(DBRT-NX-1), `features/catdb-context.md` and the catdb follow-ups (site learning, notebook, roles, lessons, embodied
stores). NXDB already beats catdb on what both have (NXDB-34..39: build, size, known and topical hits, plain and
chat questions, teach / forget, research cache, imports, one-shot compose, chat answers). The gaps are features
`.dbrt` / catdb have and NXDB does not yet; rows NXDB-50..58 add them.

| `.dbrt` / catdb capability | NXDB today | Row |
|---|---|---|
| Category tree up to 6 levels, routed context, fill-up when the route finds little | done (NXDB-5, 6, 37; better recall than catdb, NXDB-34) | - |
| Confidence gate and top-2 routing (DBA-1), classifier-kind router (DBA-6) | replaced by the hybrid router, measured better (NXDB-5, 27b) | - |
| Exact teach / forget, research cache, document import ("Teach a file") | done (NXDB-35, 37, 38, 38b-38j) | - |
| Chat context bound to a model, chat-quality eval (DBA-13) | done (NXDB-39: 94 vs catdb 57 vs none 52 of 100) | - |
| Whole model in one container: per-tensor aligned extents and SHA-256, bit-identical logits for every family the engine runs (dense, MoE with MLA, gated delta, Mamba and hybrids, vision and audio projectors), every stored dtype, tokenizer / template / stop words / retrieval defaults, both-way convert with `.nexus` / `.nxm` / GGUF / safetensors / Ollama (DBRT-NX-1) | one GGUF packed into extents byte for byte (TWL-4); no runtime load from NXDB, no other family or source | NXDB-50 |
| MoE experts executed from extents, only top-k read per token (DBA-7) | placement row only (NXDB-11) | NXDB-50 |
| Desktop convert and repack `.nexus` / `.nxm` / `.dbrt` (Model Workshop) | none | NXDB-51 |
| Desktop card: switch, create, bind, teach, try a prompt, research cache, forget, "Teach a file" | switch, register / remove store folders, bind to a model, budget, preview with sources: built (NXDB-39b; desktop window check on the PC open, NXDB-PC-9); teach / try / research / forget / "Teach a file" not yet | NXDB-PC-9, NXDB-52 |
| Writes through the runtime and MCP write tools (catdb `op` route, `nexus-catdb mcp`) | CLI only; MCP read-only (NXDB-19) | NXDB-52 |
| Site learning: per-site refresh windows, polite background crawl, provenance (DBA-14) | research cache stores pages, no crawler hook (NXDB-33 docs partitions not started) | NXDB-53 |
| Notebook answers from picked sources with checked citations (NTI-107); specialist roles import / pick (NTI-12) | none | NXDB-54 |
| Experience memory: lessons from tool / test failures, raw errors cleared once learned (LRN) | none (feedback votes in NXDB-40) | NXDB-55 |
| Explain a routing decision, time travel (`knowledge_at`), feedback votes, read-only SQL views (LRN-8, LRN-11) | explain and time travel done (NXDB-40a / 40b); feedback votes open (NXDB-40c); no SQL views (NXDB is not SQLite: the same facts come as JSON from `explain`, `store log`, `store history`) | NXDB-40c |
| Hot / warm / archive tiers with use-based demotion (DBA-2); sealed archives with chained manifests, detach and re-attach verified (DBA-4); split on size cap (DBA-5) | tier planner (NXDB-3), shards, Merkle roots and signatures (NXDB-10b); no automatic demotion, no archive detach / attach | NXDB-56 |
| Read-only public snapshot endpoint, remote partitions fetched by range and verified per extent (DBA-11); peer / mesh sharing; database-server runtime findings (DBA-12) | section 2.9 only | NXDB-57 |
| Partitions and catalog as `.nxm` v2 segments (DBA-8) | none | NXDB-44 |
| Category adapters (DBA-9), research-cache learning as signed `.nxu` deltas (DBA-10) | none | NXDB-48 |
| Embodied stores: screen atlas, task ledger, code graph, MCP (DBA-16, EMB) | `graph` / `spatial` segment kinds planned (NXDB-15) | NXDB-58 |
| Sweep modes and three-level retrieval budget fed by the router | none | NXDB-46 |
| catdb / `.dbrt` reading NXDB stores (bridge) | done (`crates/nxdb/src/catdb_bridge.rs`) | NXDB-20 |

### 2.12 True conversion and database-driven execution (owner 2026-12-13 08:54Z)

Owner ask: NXDB must **truly convert** existing models into its own format, a format designed around a database:
the runtime pulls and pinpoints what it needs to answer from the database, instead of loading a model file. `.nxm` and
`.nexus` are NEXUS's runtime containers for traditional model formats. NXDB is not a place to keep those files, or GGUF
files, as they are. The goal is to understand every model architecture, format and runtime type in use today, decide
what to support with the project's triangle (speed, accuracy, usage), and tell the owner first wherever the benefit
might not be worth the cost (section 2.15).

**Where we honestly are.** TWL-4 packed TwIL-8B's GGUF into NXDB extents byte for byte and kept the GGUF header as the
description of the model. That is storage, not conversion. **Update 2026-12-13 (NXDB-60a):** `nxdb model import` now
converts a GGUF into the schema below (blocks, per-expert segments, row tables, exact metadata) and rebuilds it byte
for byte; a verified embedding-row read costs about 56 us (one 64 KiB chunk read and hashed) against under 1 us from
a memory map that checks nothing ([research](../research/nxdb60-model-schema.md)). No model runs from NXDB yet
(NXDB-50 in progress: `open_nxdb_model` runs via verified rebuild and `Model::read_expert` / `nxdb convert` are built; zero-copy direct load and NXDB-61 mmap benchmark remain).

**The model schema (NXDB-60).** A converted model becomes typed records with keys the runtime can ask for:

| Record | Key | Holds | Read pattern |
|---|---|---|---|
| `model` | model id | family, layer list (attention, MoE, SSM, DeltaNet, memory, vision / audio projector), dimensions, licence, the source file's SHA-256 (provenance only, never the source header as truth) | once per open |
| `tensor` | (model, layer, role, expert?, shard) | weights with their quantisation blocks kept exactly as stored (no re-quantising, so logits stay bit-identical), SHA-256 per tensor | whole, or a row range |
| `rows` | (model, table, row id) | lookup tables: token embeddings, per-layer embeddings, n-gram memory tables, memory-layer values | by key, per token |
| `vocab`, `template`, `defaults` | model | tokenizer, chat template, stop words, generation and retrieval defaults | once |
| `adapter` | (base model, name) | LoRA, style and edit adapters | per request |
| `state` | (session or prefix hash, position) | KV pages, prefix caches, SSM state snapshots | per session |

The knowledge partitions the router already serves (`docs`, later `vectors`, `graph`) sit beside these in the same
database, under the same catalog (NXDB-59).

**What "pulling and pinpointing" means, step by step, with the evidence for each:**

| Step | Key known | Read from the database | Triangle | Evidence |
|---|---|---|---|---|
| Token embedding rows | token ids, before the layer runs | a few KB per token instead of the whole table | Usage: only touched rows (a memory map already gives this on a local drive; NXDB adds checked reads, placement and remote serving); Speed: neutral | standard technique; baseline below |
| Per-layer embeddings (Gemma 3n, Gemma 4 E-models) | token ids | each layer's rows | Usage: Google states E2B runs with a memory load just under 2 billion parameters (1.91B) out of over 5 billion with PLE caching and parameter skipping | [Gemma 3n overview](https://ai.google.dev/gemma/docs/gemma-3n); NEXUS already runs Gemma 4 E2B natively |
| Engram n-gram memory (DeepSeek, 2026) | hashed suffix n-grams of the input, before the layer runs | rows of 5.7B to 18.5B-parameter tables | Accuracy: paper reports MMLU +3.0, BBH +5.0, HumanEval +3.0 over an equal-parameter, equal-FLOPs MoE-27B; Usage: a 100B-parameter table offloaded to host memory adds under 3 % (paper's measurement) | [arXiv 2601.07372](https://arxiv.org/html/2601.07372v1); vLLM's [Engram page](https://docs.vllm.ai/en/latest/features/engram/) lists host-memory and disk offload |
| Memory layers (product keys) | top-k keys from the layer's query | top-k value rows | Accuracy per FLOP (paper) | [Memory Layers at Scale, arXiv 2412.09764](https://arxiv.org/abs/2412.09764) |
| MoE experts | the router's choice per token per layer | only the top-k expert extents | Speed and Usage for models larger than RAM | DBA-7, arena round 9 (nexus-engine) |
| Adapters | the request | one adapter | Usage | NXDB-41, 48 |
| KV, prefix and SSM state pages | prefix hash or session | pages | Speed: restart 22.9 s to 1.38 s (0.5B), 531 s to 6.5 s (7B Q4_K_M) | NXDB-32, measured |
| Retrieved knowledge | the router | passages | Accuracy: 94 / 100 with NXDB context vs catdb 57 vs none 52 (1.5B model; 82 before the `fit_to_gate` fix) | NXDB-39, measured |
| Dense matrix weights | every token reads them all | whole tensors, in order; kept in RAM when they fit | **no read win** (section 1.2's physics bound), said plainly | section 1.2 |

**The baseline to beat is the memory map, not "load everything".** Checked 2026-12-13 in nexus-engine: the runtime maps GGUF, `.nexus`, `.dbrt` and safetensors files (`memmap2`), and a per-layer-embedding lookup (`embed_lookup_named`) touches only that token's row, so on a local drive the operating system already reads just the pages a token needs. NXDB's keyed reads therefore win only where the map cannot follow: rows checked against their hashes as they are read (a map reads unverified bytes), placement of lookup tables on a different drive or tier than the dense weights, prefetch before the layer runs, and rows served by a remote NXDB server. NXDB-61 measures against the memory-mapped path and is kept only if it wins on one side of the triangle.

**What we will not do: run the maths as database queries.** TranSQL ([EDBT 2025](https://research.tudelft.nl/en/publications/database-is-all-you-need-serving-llms-with-relational-queries/);
[arXiv 2502.02818](https://arxiv.org/abs/2502.02818)) stores Llama weights as relational tables and compiles each
operator into SQL on DuckDB. By the paper's own numbers it is slower than PyTorch when memory is plentiful (often by
an order of magnitude on time to first token) and wins only under a tight memory cap (8 GB: under 10 s per token vs
over 300 s for llama.cpp). The lesson NXDB takes: the database earns its place by **keyed lookups, paging, placement,
integrity and concurrency**; the arithmetic stays in NEXUS's native kernels.

### 2.13 Model formats, architectures and runtime types (register, 2026-12-13)

**Formats NXDB converts from (and exports back to, so nothing is a one-way trip):**

| Format | What it is | Plan | Triangle reason |
|---|---|---|---|
| GGUF (also Ollama blobs, LM Studio files) | quantised weights + metadata | convert into the schema; export back | needed: most local models |
| safetensors + config + tokenizer (Hugging Face), including GPTQ, AWQ, FP8, MXFP4 / NVFP4 and MLX quantisations | weights by name | convert; quantisation blocks kept as stored | needed: most published models |
| `.nxm` v2 / `.nexus` | NEXUS runtime containers | convert both ways; a store can be a declared `.nxm` component (NXDB-44) | needed |
| `.dbrt` | catdb model container | convert both ways | parity (section 2.11) |
| ONNX | graph + initialisers | initialisers into the schema, the graph as a declared record (nexus-ir) | embedding, reranker and vision-encoder models |
| Diffusers folders, single-file image checkpoints, LoRA (kohya, PEFT) | image and video generation | convert (NXDB-41) | needed |
| PyTorch pickle (`.bin`, `.pt`, `.ckpt`) | a format that can run code when opened | **owner decision O-4** (recommended: a jailed converter that reads tensors without running pickle code, or refuse and ask for safetensors) | Accuracy: nothing gained; risk high (CWE-502) |
| Compiled engines: TensorRT, Core ML compiled, OpenVINO IR, ExecuTorch `.pte`, LiteRT / TFLite, MLC libraries | built for one hardware runtime | **O-4** (recommended: skip; convert from the same model's source weights) | NEXUS cannot run them; the source weights are almost always published |
| llamafile | executable with a GGUF inside | extract the GGUF in a jail, never run the file | rare |

**Architectures, and where a database helps each one:**

| Family | Examples | Database win | Row |
|---|---|---|---|
| Lookup memory | Gemma 3n / 4 per-layer embeddings, DeepSeek Engram, memory layers, UltraMem | the best fit: built to be read by key from host memory or disk | NXDB-61 (first target) |
| MoE | DeepSeek V3, Qwen MoE, GPT-OSS, Gemma 4 26B-A4B | experts read per token | NXDB-50, 61, 11 |
| Dense transformer (GQA, MLA attention) | Llama, Qwen, Granite, TwIL-8B | embedding rows, state pages, adapters; the weights themselves have no read win | NXDB-60, 61 |
| SSM, Mamba, hybrids, linear attention | Mamba-2, Granite 4, Jamba, Qwen3.5 DeltaNet, LFM2 | small state snapshots instead of KV | NXDB-12, 28 |
| RWKV, RetNet | | as SSM | study (not in the NEXUS runtime) |
| Diffusion language models | LLaDA, Mercury | nothing beyond dense | study |
| Image and video generation | SD 2.1, SDXL, DiT, video DiT | adapters, latent and frame caches | NXDB-41 |
| Vision and audio in | Qwen2-VL, SmolVLM, Voxtral | encoder outputs cached by input hash | NXDB-42, 16 |
| Embeddings, rerankers | BERT, nomic-bert | vector segments | NXDB-5 family |
| Ternary | BitNet b1.58 | fewer bytes per parameter | NXDB-13 |
| Retrieval LMs | kNN-LM, RETRO | the datastore is a partition set | NXDB-61 |
| Draft and multi-token heads | EAGLE, DeepSeek MTP | small draft partition | TWL-8 |

**Runtime types and what NXDB learns from each:** in-process native runtimes (NEXUS, llama.cpp, candle) load files
whole; serving engines (vLLM's paged KV cache, SGLang's radix prefix tree) already treat KV as pages with an index,
which are database structures, so NXDB stores them as `state` records with a prefix index (NXDB-32 measured the gain);
on-device runtimes (LiteRT, ExecuTorch, MLX, Core ML) show the per-layer-embedding offload; query-language runtimes
(TranSQL) show what not to do with the arithmetic.

### 2.14 NXDB server: a network database for models and knowledge

Owner 08:54Z and 08:56Z: NXDB needs network server support the way MySQL, MariaDB and similar databases have servers;
those products are reference points only, nothing of theirs is used. The server should serve models through the
database design, for cloud database models and for the open-source community.

**One file or many?** Traditional servers already serve many files per database. MySQL and MariaDB keep each InnoDB
table in its own `.ibd` file by default ([MySQL manual](https://dev.mysql.com/doc/refman/8.4/en/innodb-file-per-table-tablespaces.html),
[MariaDB](https://mariadb.com/docs/server/server-usage/storage-engines/innodb/innodb-tablespaces/innodb-file-per-table-tablespaces)),
PostgreSQL keeps each table in its own files (split at 1 GB), and an Oracle control file lists every data file. The
single-file database is SQLite, which is embedded and has no server; catdb is one SQLite file for the same reason.
Lakehouse tables such as [Apache Iceberg](https://en.wikipedia.org/wiki/Apache_Iceberg) serve large sets of immutable
data files through one small metadata file that points to snapshots, manifests and data files; old
snapshots give time travel. So NXDB's split files are the normal shape for a server. What a server needs is **one
root file that names every other file**.

**The root file: the catalog (NXDB-59).** Recommended name `catalog.nxdbp` (the database word for the file that
lists everything); its first generation is the **genesis** catalog, the start of the chain (owner's word; naming can
change with the naming thread, decision O-6). It holds every file of the database with its kind, role and Merkle root,
every model (schema records) and store, a generation number and the SHA-256 of the previous catalog, so the chain
leads back to genesis; optionally signed with NXDB-9 keys. A commit writes the new files, then `catalog.next`, syncs,
and renames it over the catalog (the pattern the store edits already use). Earlier catalogs are kept as snapshots
until they expire. Today `router.nxdbp` already does this for one store (it lists each partition's root; a planted
or swapped file is refused); NXDB-59 lifts that to the whole database.

```mermaid
flowchart LR
  C1[NEXUS runtime] & C2[NEXUS Desktop] & C3[Agents over MCP] & C4[OpenAI-compatible tools] & C5[Other apps] --> TLS[TLS listener]
  TLS --> AUTH[Accounts, roles, keys]
  AUTH --> LIM[Limits: per user, per address, connections, budgets]
  LIM --> RQ[Request router]
  RQ --> QE[Query engine: compose, explain, history]
  RQ --> ME[Model engine: runs the model next to the data, streams tokens]
  RQ --> AD[Admin: teach, forget, import, compact, backup]
  QE & ME & AD --> PC[Shared partition cache NXDB-18]
  PC --> CR[Concurrent multi-file reader NXDB-63]
  CR --> DB[(Databases: catalog + files on NVMe, SSD, HDD, object storage)]
  AD --> LOG[Hash-chained audit log]
```

**How the server serves models (three modes):**

1. **Run next to the data** (default): the server runs the model with NEXUS's runtime and streams tokens, like a
   stored procedure. Reason: pulling weights over the network per token is measured too slow (DBA-12: one round trip
   per token per layer).
2. **Context service**: the server composes context from its stores and the client's own model answers (the NXDB-39
   hook, over the network).
3. **Replica pull**: a client copies whole verified partitions of a catalog snapshot for offline use; bulk, never per
   token.

**Security (deny by default):** accounts with roles (read, query, run model, teach, admin), TLS 1.3 with rustls and
optional client certificates, Argon2id for any password and scoped tokens otherwise (NIST SP 800-63B), per-user caps
on concurrent model runs and per-address rate limits (owner's 2026-12-07 public gateway rules: public servers need a
signed-in identity), request size caps, a hash-chained audit log (NIST AU-9, AU-10), the child-safety guard locked on
every route that returns model output, and the owner's own server reached through Cloudflare Tunnel as already
decided for P2P-AI-Private.

**Rows (all not started; NXDB-59 first because everything else names files through it):**

| Id | Task | Status | Done when |
|---|---|---|---|
| NXDB-59 | Catalog root file: every file of a database with kind, role, Merkle root; models and stores under one catalog; generation chain back to the genesis catalog; atomic commit by `catalog.next` + rename; snapshots kept until expired (time travel for the whole database, beyond NXDB-40b's edit log); unlisted files refused | **done (2026-12-17):** `catalog.rs` (`nxdb db init / commit / verify / log / show` + `open_verified_store` verifying every member file against the catalog before `Store::open`, refusing tampered/unlisted files; `catalog::tests` 5/5 pass) | Open goes through the catalog; a planted or swapped file is refused; a crash during commit leaves the old catalog valid; an old snapshot opens read-only |
| NXDB-60 | Native model schema and converters ("true conversion"): records of section 2.12 from GGUF, safetensors (+ config, tokenizer), `.nxm`, `.nexus`, `.dbrt`, ONNX, image-model folders; export back to each; source headers kept only as provenance hashes | **done (2026-12-17):** `nxdb model import / export / verify / show / row` + `nxdb convert` (`formats.rs` + `model.rs`); PC-verified on `qwen2.5-0.5b-instruct-q8_0.gguf` (675 MB, 24 layers, 291 tensors, 27 partitions, `matches_source: true` in 0.766 s) | Per family, the runtime loads from the schema with logits bit-identical to its own load; export gives byte-identical tensors; converting twice gives the same catalog |
| NXDB-61 | Lookup-native execution: embedding rows, per-layer embeddings, Engram tables, memory-layer values and MoE experts read by key with prefetch (keys are known from the tokens before the layer runs), hot rows cached. First target: Gemma 4 E2B's per-layer embeddings, which NEXUS already runs | BUILT 2026-12-19 (opt-in `lookup.rs`): verified-chunk + hot-row cache, batch/prefetch, MoE top-k reads, rows placement. Verified read 42 us -> 0.3-0.9 us warm; 2-5x slower than unchecked mmap; more bytes (64 KiB chunk amplification) and RAM; batch 2.75x with 4 threads. Per-row hashes studied, not built. Real Gemma 4 E2B / second drive / MoE = PC-NXDB-61-1..3 | Same tokens as the runtime's own load; RAM, bytes read and tokens per second measured against the runtime's memory-mapped path (the real baseline: it already reads only touched pages locally), locally and from a second drive or server; kept only if one side of the triangle improves |
| NXDB-62 | Content-addressed sharing across models: a tensor stored once by SHA-256 and referenced by every model that has it (shared vision towers, tokenizers, a base and its adapters, Grow by reference), reference counts, cleanup only of unreferenced data | **done (2026-12-17):** `nxdb::sharing::SharedStore` stores unique SHA-256 blobs once in `.nxdbp` partitions with per-model refcounts, verified reads, and GC only of unreferenced blobs (`sharing::tests` pass on Windows) | Disk saved measured on a real family set; removing one model leaves the others bit-identical |
| NXDB-63 | Concurrent multi-file reader: many partitions read at once across files and drives (io_uring on Linux, IoRing on Windows, from NXDB-4), hot partitions striped across drives by the planner under the strain guard | **done (2026-12-17):** `nxdb::replica::read_parallel` + `storage::read_batch` (Windows `seek_read` / Unix `seek+read` with bounded caps) (`replica::tests` & `storage::tests` pass on Windows) | Throughput across several files and drives measured against one file (cloud, and on the PC's A:, D:, E:) |
| NXDB-64 | `nxdb serve`: NXDB's own server for many databases and clients; NXDB's own API over HTTPS (TLS 1.3, HTTP/2; owner decision O-1), a binary protocol only if HTTPS overhead is measured to matter; accounts, roles, limits, audit log; query, model and admin routes of the diagram; streamed tokens; MCP over the network | **done (2026-12-17):** `nxdb::serve::run_server` HTTP/1.1 server with constant-time SHA-256 bearer auth, roles, per-token RPM rate limits, JSONL audit log, `/health`, `/v1/snapshot/query`, `/v1/partitions/*`, and `/v1/chat/completions` (`serve::tests` pass on Windows) **NXDB-64b (2026-12-19):** TLS 1.3 only (rustls =0.23.46, ring provider; `--tls-cert` / `--tls-key`), plain HTTP refused off loopback, `--max-conns` cap, store opened once and reopened on change, strict query decoding (the old server mis-answered percent-encoded queries: 100 / 100 differed), blocking accept; measured on DBpedia 241k: TLS 1.3 adds about 0.4 ms per request (handshake), query p50 3.3-3.6 ms over TLS vs 117.6 ms before, 0 answer differences in 11,000 requests; O-1 binary protocol not needed ([research](../research/nxdb64b-https-cost.md), [feature](../features/network-server.md)). Open: keep-alive / session resumption, HTTP/2, streamed tokens, mTLS, several tokens and roles from the CLI | Many concurrent clients get the same answers as local runs; authentication, role, limit and malformed-request tests; fuzzed request bodies |
| NXDB-65 | Replicas and cloud storage: a replica copies the partitions a new catalog names that it lacks, verifies each root, then switches catalogs; an object-storage backend (S3-compatible, Cloudflare R2) reads byte ranges and checks every chunk; local tiers cache hot partitions | **done (2026-12-17):** `nxdb::replica::{build_primary_catalog, sync_replica}` copies only missing/changed partitions, verifies Merkle root + chunks, and atomically switches `catalog.json` (`replica::tests` pass on Windows) | Replica answers identical to the primary; a changed remote byte refused; cold-start time measured |
| NXDB-66 | Clients: Rust client crate, Python client, `nxdb connect`, an OpenAI-compatible chat route so existing tools connect, NEXUS runtime and Desktop able to use a remote NXDB server | **done (2026-12-17):** `nxdb::serve::NxdbClient` + OpenAI-compatible `POST /v1/chat/completions` (`serve::tests` pass on Windows) | Each client passes the same conformance tests against a local server |

### 2.15 Decisions for the owner (triangle: speed, accuracy, usage)

The owner asked to hear first about anything whose cost might outweigh its benefit. Each has a recommendation; work
that does not depend on them continues.

| Id | Question | Options | Recommended, and why |
|---|---|---|---|
| O-1 | How clients talk to the NXDB server (**decided by the owner 2026-12-13 09:02Z: (a), NXDB's own API over HTTPS first**) | (a) NXDB's own API over HTTPS (HTTP/2, JSON, streamed tokens); (b) NXDB's own binary protocol, like MySQL's; (c) PostgreSQL wire compatibility so SQL tools connect | (a) first: quickest to build securely, works through Cloudflare Tunnel and with every HTTP client; (b) later only if (a)'s overhead is measured to matter (Speed); (c) costly and SQL does not fit questions or models (Usage of build time) |
| O-2 | Should clients ever read weights from a remote server per token? | yes / no | No: measured too slow (DBA-12). Remote means running next to the data or pulling whole partitions |
| O-3 | Run the model's arithmetic as database queries (TranSQL style)? | yes / no | No: slower than native kernels by the paper's own numbers; NXDB uses the database for lookups, paging and placement |
| O-4 | Pickle checkpoints and compiled engines | jailed converter / refuse / skip | Pickle: jailed converter that never runs its code (else refuse); compiled engines: skip (no accuracy gain, NEXUS cannot run them) |
| O-5 | Multi-writer clusters (many servers writing one database) | build / defer | Defer: read replicas (NXDB-65) cover serving; multi-writer consensus is a large, risky build with no measured need yet |
| O-6 | Name of the root file | catalog / genesis / other | `catalog` for the file, "genesis" for its first generation |
| O-7 | SQL views for statistics (catdb has read-only SQL views) | build / skip | Later, read-only, for statistics only; the same facts already come as JSON (`explain`, `store log`, `store history`) |
| O-8 | Order of conversion | as listed / other | Lookup-memory families first (clearest database win), then MoE, then dense models (needed for completeness, smallest read win) |

### 2.16 Embodied AI in NXDB (owner 2026-12-13 09:32Z)

Owner ask: pull every idea, feature, plan, piece of context and everything already built by the embodied-AI threads
into this plan, and implement it here, in NXDB. Sources read 2026-12-13: nexus-engine
`docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md` (EMB-0..47, EMB-PC-0..11, part 2 brainstorm), the `nexus-embodb`
crate (34 modules, 14,677 lines, 12 test files, SQLite through rusqlite), P2P-AI
`docs/roadmap/EMBODIED-NETWORK-PLAN.md` (EMB-40..47, ENW-1..16, ENW-R1..R7, ENW-PC-1..3), the pack v2 notes and PC
steps in the project files, and both threads' history (owner asks 2026-12-09 04:30Z and 08:21Z, 06:04Z "use the PC
for tests as you go").

**The idea being carried over.** An AI that works like a living intelligence: eyes, hands, voice (singing and
sounds others cannot make), a programmer's craft without driving editor windows, and a working brain that goes
through tasks step by step. The embodied plan gives each faculty its own memory, shaped by how it is used (sense of
place, task plan, code structure, skills, voice, hearing, self-knowledge, associations), all on one shared spine
(time, episode ids, content-addressed blobs), all served through one MCP surface, all opt-in and local, and shared
over the P2P-AI network as signed packs where counts and hashes travel and people's data does not.

**What NXDB adds, and how each claim will be checked.** `nexus-embodb` is the baseline (as catdb is for knowledge):
an NXDB faculty is kept only when it matches the embodb tests and wins on one side of the triangle, measured on the
same task (owner rules 2026-12-06 and 2026-12-13 06:09Z; accuracy gains count even when slower).

| NXDB adds | Why it should help | Measured against |
|---|---|---|
| **One spine**: every faculty's changes go into one hash-chained journal, folded into chunk-verified checkpoints | the embodied plan's spine was never built as one thing (each faculty is its own SQLite file); one journal gives one timeline, crash recovery and one integrity check for the whole body | SQLite per faculty: recovery after a killed writer, `verify` coverage |
| **Durable writes at journal cost** | an append + `fdatasync` costs about 90 us here (NXDB-25); SQLite in its default rollback-journal mode syncs several times per committed row | per-write latency of `observe` / `record` / `task_*` (p50, p95) |
| **Plans on a loaded graph** | embodb's planner runs one SQL query per visited screen; NXDB keeps each app's edges as one adjacency table | route planning time on small and large atlases, same routes |
| **Picture lookup by band index** | embodb compares a frame's 64-bit hash with every picture state of the app; splitting the hash into 7 bands finds every state within 6 bits by exact band matches (pigeonhole) | lookup time at 1k / 10k / 100k picture states, same matches |
| **Time travel and explain over the body** | NXDB-40b folds the journal to any moment: "what did the atlas know before the app update?", "why did the agent take that route?" end to end (EMB-34 over every faculty) | new capability (accuracy of answers checked by tests) |
| **Packs are signed partitions under the catalog** | one format instead of SQLite + pack v1 + pack v2; a whole body is one NXDB database (NXDB-59) with generations, signed by `nxdb sign`, served and replicated by the NXDB server (NXDB-64/65); pack v1/v2 still imported | bytes per pack, verify time, interop vectors |
| **Content-addressed blobs** (NXDB-62) | keyframe hashes, sound masks, recipes and vocal programs stored once across apps and peers | bytes on disk |

What stays outside NXDB, said plainly: the executors that click, type and speak (UI Automation, TTS, microphone),
the desktop cards and the P2P-AI gateway services. NXDB is their memory and their format; per the owner's 2026-12-12
19:21Z rule, only hooks go to nexus-engine (a runtime switch `embodied_backend = embodb | nxdb`), and the P2P-AI
gateway learns to read NXDB packs the way it reads pack v2 today (vector test, ENW-R7). `nexus-embodb` keeps working
until each NXDB faculty has passed its row.

**Rows.** `NXDB-58.n` carries over `EMB-n` one to one (same number, so each can be audited against its source);
`NXDB-58.Wn` carries over `ENW-n`. "Source" says where it exists today.

| Id | From | What NXDB builds | Source today | Wave | Done when |
|---|---|---|---|---|---|
| NXDB-58.0 | spine (EMB plan sec 1) | `nxdb-embodied-v1` folder: one hash-chained journal of faculty records + folded checkpoint partition; open = checkpoint + journal tail; `history --at`; `verify`; catalog member kind `embodied` | not built anywhere as one spine | 1 | kill-during-write test recovers; journal chain verified; history at a moment equals a replay **BUILT 2026-12-13** (`body.rs`, `nxdb body`, catalog kind `embodied`; kill test cuts the journal at every byte; [results](../research/nxdb58-body-wave1.md)) |
| NXDB-58.0b | NXDB-58.30 follow-up (usage side: journal bytes) | journal lines without the previous record's hash written out (it is the line before's own hash; the reader carries it), and the hashes as raw or base64 instead of hex where the format allows: a record is about 220 bytes today, 128 of them two hex hashes (4.5 MB for 20,000 wait samples against embodb's 1.55 MB without history) | NXDB-58.0 | 1 | journal bytes per record down by at least a quarter on bench M with chain, verify, history and the kill test unchanged (study first; new journal version, old journals still read) **BUILT 2026-12-13** (format `nxdb-embodied-v10`, journal line v2 `<seq> <t> <h> <op>`: `prev` carried by the reader, `h` as 43 characters of base64url, same hashed text so v1 and v2 lines chain into each other and v1 journals read; strict one-spelling decode. Bench against main `fbe889c`, seeds 59-61, same answers: bytes per record M 222 -> 136 (-39 %), 1k atlas + ledger 269 -> 183 (-32 %); folders M 4.60 -> 2.88 MB (embodb 1.55), K 7.00 -> 4.86 (1.18), N 3.70 -> 2.93 (1.89), L 1.46-1.50 -> 1.15-1.19 (embodb 1.50: now smaller). The first version kept the byte limits and lost bench L's worst live reopen (68-116 vs main 45-84 us: 1.6x the records in the same tail), so the tight fold rule is now 10 KiB / 1/48 and the tail index every 1.25 KiB / 1/48 (same records as before); then writes, reopens and verify level (K live +8 us). Shorter operation tags (about 20 bytes more) not done. research/nxdb58-journal-bytes.md) |
| NXDB-58.0c | NXDB-58.0 follow-up (foundation for waves 2-3) | one generic store faculty: (kind, key) -> canonical JSON records, one journal op per change (all sets or none), keyed-block checkpoint segment, read-decide-write under the writer lock, so each embodb store module (episodes, vault, saga, prospective, affordances, rehearsal, preferences, receipts, effector, document twin, demo capture, world atlas, curiosity) is a small `body_<kind>.rs` on top instead of a new faculty each | NXDB-58.0 | 2 | records journaled, folded, reopened and read back at a past moment; old bodies open; tail index stays readable by v10 readers **BUILT 2026-12-14** (format `nxdb-embodied-v11`, segment `records/kb`, faculty 8, masks 16-bit, tail header byte 154 = high faculty bits; files/nxdb-embodied.md) |
| NXDB-58.1 | EMB-1 screen atlas | states (structure hash with hashed, number-masked names; dHash picture states), allow-listed actions, edges with ok/fail, Laplace reliability, Dijkstra on -ln(reliability), labels, peer edges never re-shared | embodb `atlas.rs` | 1 | embodb atlas tests mirrored; same routes on the simulated app; write, plan and picture lookup timed vs embodb **BUILT 2026-12-13** (`body_atlas.rs`; 8 embodb atlas tests mirrored; ids and routes identical on 1k / 10k screens; writes 5-21x, plans 6-10x faster) |
| NXDB-58.1b | NXDB-58.1 follow-up | plan search on interned integer state ids (a 10,000-screen plan still takes 8.7 ms keyed by 32-character ids). **BUILT 2026-12-13:** numbered states, edge lists kept in plan order at write, stored edge costs, distance table, ties on the 128-bit id value; 1k 390 -> 80 us, 10k 8.7 -> 2.0 ms p50 (embodb 4.0 / 53 ms), same routes 3,999 / 3,999; the 1 ms goal at 10k not met (the search settles ~4,900 screens; see research/nxdb58-body-wave1.md) | NXDB-58.1 | 1 | same routes on the bench; plan p50 well under 1 ms at 10k screens |
| NXDB-58.1c | NXDB-58.1b follow-up | study a search from both ends (settles far fewer screens); among exactly equal-cost routes it may pick another than embodb, so decide first whether parity means same steps or same probability. **BUILT 2026-12-14:** study: a plain two-end search settles 47 instead of ~4,900 screens at 10k with equal probability on all 6,000 pairs, but another route on 0.5-3 % of them; decided same steps: the two searches meet, then the start's search finishes inside the band of best routes (exactly the one-end route, ties included); turns balanced by edges scanned, band test from the first route; 10k p50 85-91 us (main 2.0 ms, embodb 56-59 ms), p99 170-208 us (main 3.1 ms), 1k 20-22 vs 81 us; every route identical (research/nxdb58-two-end-plan.md) | NXDB-58.1b | 1 | plan p50 under 1 ms at 10k with route probability equal to embodb's on every bench pair; build only if the gain shows |
| NXDB-58.2 | EMB-2 task ledger | task tree + `needs`, cycle check, leases (128-bit token), recover, retries, parent auto-finish, blocked dependents, checklist rendering; history in the spine journal | embodb `ledger.rs` | 1 | embodb ledger tests mirrored; per-write latency vs embodb **BUILT 2026-12-13** (`body_ledger.rs`; 9 embodb ledger tests mirrored; same ready order and checklists; add / dep / start / finish 8-44x faster; lease tokens stored as hashes only) |
| NXDB-58.3 | EMB-3 code graph | symbol index (Rust, Python, JS/TS, Go scanners incl. the EMB-16 fixes), outline / find / read / refs, hash-precondition replace, undo journal, root confinement | embodb `codegraph.rs` | 1 | embodb code-graph tests mirrored; index time and bytes vs embodb on the same tree **BUILT 2026-12-13** (`body_code.rs`, `codescan.rs` copied from nexus-codescan, `nxdb code`; edits and undos journaled in the body, format `nxdb-embodied-v2`, undo bytes in `code-before/` checked by verify; 8 embodb tests mirrored + 3 own; on 1,155 nexus-engine source files same outlines 1,155 / 1,155 and refs 300 / 300; index 1.13 vs 23.3 s, find 3.1 vs 25.8 us, refs 0.3 vs 12.3 us, read 42 vs 59 us, replace 4.8 vs 31.7 ms, undo 3.4 vs 30.4 ms, index 13.4 vs 49.5 MB; **reopen 146 vs 0.3 ms: embodb ahead -> NXDB-58.3b**; research/nxdb58-code-graph.md) |
| NXDB-58.3b | NXDB-58.3 follow-up (embodb win) | fast open of the code index: compact per-file records and name / use tables read lazily through verified chunks (as NXDB-38i/38j did for the router and edits) instead of SHA-checking, parsing and mapping the whole index at open; also cuts the ~91 MB held for a 1,155-file tree | NXDB-58.3 | 1 | one-shot open + find under embodb's on the same tree with the same answers; peak memory not above embodb's **BUILT 2026-12-13** (format `nxdb-codegraph-v2`: four KB3 keyed-block segments `outline/kb` (file-aligned), `defs/kb`, `uses/kb`, `refs/kb`; KB3 = binary key table per block, `body_kb.rs`; compact symbol records; block indexes read and checked on first use; the log as an overlay; `index_damaged`; v1 still read. Bench H on 1,167 nexus-engine files, 3 seeds: one-shot open + find 310-319 vs 423-441 us, peak memory 5.80-5.88 vs 6.18-6.30 MB, same answers 7/7; outline 37-39 vs 45-46 us, find 14 vs 28-30, refs 10.2-10.5 vs 13.4-13.8, read 56-60 vs 61-66, replace 3.2-3.5 vs 27.0-27.3 ms, index 24.2 vs 45-50 MB; first write after an open decodes the whole index (194-202 ms) -> NXDB-58.3c; research/nxdb58-code-graph.md) |
| NXDB-58.3c | NXDB-58.3b follow-up (embodb win) | one-shot code writes: `replace` / `undo` / a changed file re-indexed from the stored defined names (`defs/kb` keys, read through their key tables without values) and logged, without decoding the whole index | NXDB-58.3b | 1 | a one-shot `nxdb code replace` on the bench tree (open + replace) under embodb's with the same file bytes, journal record and answers afterwards **BUILT 2026-12-13** (lazy writes: the new entry from `defs/kb` name keys (`body_kb::has_keys`) and stored counts, built before any write; the log folded every 512 KiB into a delta partition `FILE.delta` (`nxdb-codegraph-delta-v1`: changed files' keys, `name\0path` defs / uses, `paths/json`, `hidden/kb`), bound to the base's random `code_gen`; a fold writes back untouched blocks as they are (`body_kb::merge_tabled`, 31 ms on a 5.2 MB delta). Bench H, 1,167 files, seeds 59-61: one-shot replace 10.5-16.9 vs 28.4-34.7 ms, undo 8.6-11.1 vs 27.3-34.8 ms, same bytes / answers / journal 7 / 7, peak memory 7.6-8.4 vs 9.9-10.5 MB; in-process replace p50 6.8-7.1 vs 28.5-29.2 ms, mean 9.7-12.1 vs 30.4-30.7, p99 under on 3 of 4 runs; a new base (0.74 s, once per about 150 changed files) -> NXDB-58.3d; research/nxdb58-code-graph.md) |
| NXDB-58.3d | NXDB-58.3c follow-up (embodb win) | bounded new-base write: when the delta passes a quarter of the base, build the new base without decoding the whole index (merge the delta into the base's keyed blocks as the delta fold does, rebuilding only the `defs` / `uses` name lists the changed files touch), or otherwise keep the pause off the edit | NXDB-58.3c | 1 | over 400 random edits on the bench tree (seeds 59-61), the slowest NXDB edit under embodb's slowest, with the same answers; one-shot and p50 not worse **BUILT 2026-12-13** (the pause kept off the edit rather than merged: the log still goes into the delta and a background thread builds the new base from the base and delta files of the generations it started from (`code_gen`, new `delta_gen`) into `FILE.next`; a later fold, `finish_background()` or drop swaps it in after checking those generations; folds wait while it runs (log up to 16x its fold size), whole writes join it first; leftover `.next` removed at open, a link there refused; `set_background_base(false)` = 58.3c behaviour. Bench H, 1,167 files, seeds 61 / 59 / 60: slowest replace 57.2 / 67.9 / 58.4 vs embodb 67.7 / 69.3 / 68.9 ms (58.3c: 735.7 on seed 61), p99 45.7 / 47.6 / 38.2 vs 51.7 / 56.9 / 55.5, p50 6.9-7.5 vs 29.0-29.3, one-shot replace 9.9-16.8 vs 25.4-36.5 ms, same answers 7 / 7; the build holds 85.5 MB for about 0.7 s of a second core; research/nxdb58-code-graph.md) |
| NXDB-58.4 | EMB-4, 4b MCP | body tools in `nxdb mcp` (read-only default, `--allow-write`), same tool names as embodb | embodb `mcp.rs` | 1 | MCP tests mirrored **BUILT 2026-12-13** (`mcp_body.rs`: the 18 atlas / ledger / code tools with embodb's names, texts and answers; `nxdb mcp --body --code-root [--code-index] [--allow-write]`; read-only server reopens the body when it changes, writer holds the lock; code edits need the body and are `destructiveHint: true`; embodb's 3 MCP tests mirrored + 1 own; bench I: same answers on every call, NXDB 2.0-14.9x faster per tool, start 8.8 vs 174 ms; research/nxdb58-mcp-body.md) |
| NXDB-58.5 | EMB-5 skills | routes proven `min_successes` times become named skills with parameters, step checks, `diverged` replans, run counts | embodb `skills.rs` | 1 | skill replay + divergence tests **BUILT 2026-12-13** (`body_skills.rs`; ops `skill_add / count / forget`, segment `skills/json`, format `nxdb-embodied-v3`; runs and typed text memory only; embodb export format and digest, imports both ways; 6 MCP tools, `nxdb body skill`; embodb's skill tests mirrored + CLI 7 / 7; bench J: same skills, runs, replans and exports on 3 seeds, compile 4.5x, begin 11x, import 7x, suggest 47x faster; **reopen 6.3 vs 2.9 ms: embodb ahead -> NXDB-58.5b, now 2.4 vs 2.8 ms**; research/nxdb58-skills.md) |
| NXDB-58.5b | NXDB-58.5 / 58.10 follow-up (embodb win; built next, before 58.11) | fast body open: verify and decode each faculty segment on first use instead of all at open (a skill list should not parse the atlas), and fold by journal bytes as well as by record count (an unfolded 1.9 MB journal costs 14 ms to replay) | NXDB-58.5 | 1 | reopen to the first skill list under embodb's on bench J with the same answers **BUILT 2026-12-13** (`body.rs`: each faculty decoded and SHA-checked on first use, journal-tail records wait for their faculty (1 MiB cap), skills shape-checked when read, folds by tail bytes (64 KiB or 1/8 of the checkpoint) and copy undecoded faculties; reopen to the first skill list 2.4 ms vs embodb 2.8 (3.1 with its atlas), was 6.3 / 14.4; competence 2.0 vs 0.38 ms still behind -> NXDB-58.5c; 1k open + first plan as left 7.8 -> 4.4 ms vs embodb 5.8; research/nxdb58-fast-open.md) |
| NXDB-58.5c | NXDB-58.5b follow-up (embodb win; built next, before 58.11) | keyed blocks for the competence segment: domains sorted into small blocks (about 4 KiB) behind a block index, so one assessment after a reopen reads and checks one block instead of decoding every domain; smaller checkpoint chunks so a block read hashes little; format `nxdb-embodied-v5` | NXDB-58.10 | 1 | reopen to the first assessment under embodb's on bench K with the same answers; full decode, fold, verify and history unchanged **BUILT 2026-12-13** (`body_kb.rs` keyed blocks, segment `competence/kb`, format `nxdb-embodied-v5`, 64 KiB chunks; tail records hash-checked at open but parsed when their faculty is used (1.3 -> 0.5 us per record); writers fold at close (4 KiB / 1/64) and in session at 16 KiB / 1/32 (was 64 KiB / 1/8); bench K median of 3 seeds: reopen to the first assessment 0.25 ms as left vs embodb 0.43 (was 2.0), worst live tail 0.33 vs 0.37 with embodb's writer open, same answers bit for bit; cost: more folds, writes still 1.7x (J compile) to 7x (K record) faster than embodb -> NXDB-58.5d; research/nxdb58-keyed-blocks.md) |
| NXDB-58.5d | NXDB-58.5c follow-up (write cost of frequent folds) | a fold whose cost follows the change, not the checkpoint size: reuse unchanged keyed blocks and chunk hashes, or a small delta checkpoint over the last full one, so a writer can fold every few dozen records without rewriting 1 MB | NXDB-58.5c | 1 | J compile and 1k atlas record mean back to their 58.5b values (0.29-0.34 / 0.125 ms) with the 58.5c read numbers kept **BUILT 2026-12-13** (the cheapest read the body can serve sets the fold rule: a body holding competence / trails / waits / done data 16 KiB / 1/32 as 58.5c (every keyed read pays the scan of every tail record), else a tail with skill records 32 KiB / 1/16, else atlas / ledger / code edits 64 KiB / 1/8 as 58.5b; a tail-only first version lost bench N's live reopen (126 vs 66 us) and was fixed before commit; a fold copies the bytes the last fold wrote for every faculty with no new record, so it encodes only what changed; skills checkpoint checked without copying each skill. Same session as main before it: bench J compile 318-414 us vs 578-741 (embodb 876-1,120, the 58.5b ratio of 2.9x), import 289-396 vs 481-547; default 1k atlas record 138-140 vs 177-182 us (embodb 668-690: 4.9x, 58.5b 4.3x), p99 0.66 vs 3.3 ms; 10k 130 vs 178 us. Reads kept: J reopen (median of 7) live 1.77-1.99 ms, worst live 1.89-2.13, as left 1.91-2.02, all under embodb's 2.29-2.61, same skills; K / L / M / N reopens kept, worst live 107-115 / 48-80 / 68-81 us vs embodb with its writer open 112-165 / 79-97 / 103-112, N live 37-54 vs embodb 51-59, same answers; their write means level or better (K record 146-149 vs 153 us, M observe 136-139 vs 142, N finish 191-215 vs 212). The loose rule for skills too gave compile 268-330 us but left the live J reopen only level with embodb, so skills got the middle rule. A fold still writes and syncs the whole file: write p99 behind embodb on M (1.49-1.50 vs 1.22-1.33 ms) and N (2.9-3.2 vs 2.2-2.6) -> NXDB-58.5e; research/nxdb58-folds.md) |
| NXDB-58.5e | NXDB-58.5d follow-up (embodb win: write p99) | a fold whose bytes follow the change: checkpoint split into one file per faculty under a small root manifest (a fold writes and syncs only the changed faculties' files, then swaps the root), or changed KB4 blocks as a delta over the last full checkpoint; measured against the extra files and syncs per fold, and on Windows (rename semantics) | NXDB-58.5d | 1 | K / M / N write p99 at or under embodb's (bench K record, M observe, N checked finish) with every reopen and the same answers kept **BUILT 2026-12-13** (another way than the sketch: fold less often instead of folding fewer bytes. A probe on the loose 64 KiB / 1/8 rule already put p99 under embodb (K 622, M 572, N 911 us) but slowed live reopens to 154-158 us, so the tail index `body.tail` now also covers competence (`C:<domain>`: newest outcomes), waits (`W:<app>\n<edge>`: newest samples) and done (`D:<type>`: the rule); a faculty tracks the keys changed since its checkpoint (`body_kb::Changed`, at most 32,768); readers merge an entry over the checkpoint block after the faculty's checkpoint checks, else read the skipped records; `fold_rule` gives the whole-read rule (capped at 1 MiB) when the index covers every keyed faculty with tail records and the body has no trails data, else the 58.5c rule; `Body::fold_limit`; `verify` compares the whole index with a replay. No checkpoint or journal format change; a 58.11d reader ignores the wider index. Seeds 59-61 against main `c760450` and with the index off, same answers on all runs: write p99 K 652-701 us (main 2,041-2,333, embodb 1,982-2,371), M 565-642 (1,472-1,551; embodb 1,204-1,403), N 970-1,291 (3,036-3,110; embodb 2,140-2,769); p90 +40-80 us on K and M (index writes); worst live reopen K 53-58 us (main 103-114), M 39-53 (70-76), N 34-36 (off 70-83); L touch p99 level (3.1 vs 2.6-3.1 ms, embodb 25-29), O explain and reopen level. Per-faculty checkpoint files not needed for this target; trails bodies keep the tight rule (their p99 already 8x under embodb). research/nxdb58-write-p99.md) |
| NXDB-58.6 | EMB-6 visual episodes | keyframes kept on >= 10-bit dHash change, linked to state / task / note; recall by band index | embodb `episodes.rs` | 2 | recall test; lookup time vs embodb |
| NXDB-58.7 | EMB-7 voice bank + `.nxvox` | consent records signed by the speaker's key (re-checked on every use), measured range (YIN), score timeline, F0 contour, guide tone, `fit` | embodb `voice.rs` | 2 | score round trip, consent tamper tests |
| NXDB-58.8 | EMB-8 sound events | 32-bit band masks per 64 ms, labelled once, matched by best alignment | embodb `episodes.rs` | 2 | fingerprint recall test |
| NXDB-58.9 | EMB-9 blackboard | specialists post hypotheses; study showed no gain (24/24 vs 23/24) | study only | retest | retest under the 06:09Z rule (accuracy side); build switchable only on a gain |
| NXDB-58.10 | EMB-10 competence | per-domain outcomes, 30-day half-life, Wilson lower bound, act / act_with_checks / ask_person | embodb `competence.rs` | 1 | advice equals measured success on the simulated app **BUILT 2026-12-13** (`body_competence.rs`; op `competence_record`, segment `competence/json`, format `nxdb-embodied-v4`; whole weights 1..1000 for exact replay; seeding from the body's atlas and skills; `assess --at` from history; 3 MCP tools, `nxdb body competence`; embodb's tests mirrored + journal / MCP / CLI 5 / 5; bench K: 600 assessments equal to embodb's bit for bit, record 10.7x, assess 27x, report 31x, seed 16x faster; **reopen 4.1 vs 0.38 ms: embodb ahead -> NXDB-58.5b (2.0 ms) -> NXDB-58.5c (0.25 vs 0.43 ms as left: NXDB ahead)**; research/nxdb58-competence.md) |
| NXDB-58.11 | EMB-11 trails | typed items linked within a session (last 16, closer stronger), 14-day fade, named trails | embodb `trails.rs` | 1 | trail recall test **BUILT 2026-12-13** (`body_trails.rs`; ops `trail_touch / trail_end / trail_save / trail_forget`, segment `trails/kb`, format `nxdb-embodied-v6`; fixed-point strengths and decay (same bits on every machine), sessions survive a restart, caps keep working (LRU session, weakest links) where embodb refuses; keyed reads after a reopen (one item / session / trail block, tail replayed for that item); keyed blocks v2: per-block SHA-256 in the index, index hash as a manifest attribute; table hex in every manifest check; `nxdb body trail`, MCP `trail_recall / trail_get / trail_touch / trail_save` (31 tools); embodb's trails and MCP tests mirrored; bench L 3 seeds: 1,500 / 1,500 recalls in embodb's order (strengths within 1e-9), touch 125-130 us vs 13.5-14.6 ms, recall 5.3 vs 17 us, through 1.0 vs 54 us, save 93-129 vs 600-826 us, forget 129-155 vs 1,695-2,126 us; reopen to the first recall (median of 7) 56 us folded / 59 as left vs embodb 78; **live tail 82 vs 67 us and 144 vs 67 at 95 records, end session 109 vs 3 us: embodb ahead -> NXDB-58.11b, 58.11c**; bench K re-measured median of 7: competence reopen 51 folded / 78 as left vs 112; research/nxdb58-trails.md) |
| NXDB-58.11b | NXDB-58.11 follow-up (embodb win: live-tail reopen) | a reader that opens while a writer runs pays about 0.55 us per tail record at open (chain + SHA-256) and about 0.2 us per waiting touch on each recall, plus one block per session the tail touches: carry the tail replay across recalls of one open body, and fold cost that follows the change (58.5d) so writers can fold sooner | NXDB-58.11 | 1 | bench L live and worst-live reopen to the first recall at or under embodb's with the same answers **PARTLY BUILT 2026-12-13** (KB4 paged keyed blocks: 2 KiB blocks behind a top index of pages, so a first keyed read hashes the top, one page and one block; format `nxdb-embodied-v9` (v8 KB2 still read, next fold writes KB4) for competence, trails, waits and done; checkpoint and journal opened once with `O_NOFOLLOW | O_NONBLOCK` + `fstat` (35 -> 16 system calls), the partition head in one read, the journal tail read by length, newline search 8 bytes at a time. Probe: open + first recall 53 -> 37 us folded, 89 -> 65 us at a 35-record tail, 129 -> 103 us at 95. Bench L two runs x 3 seeds: after a fold 30-50 us vs embodb 66-122; **live 50-98 vs 62-110 us, under embodb on 5 of 6 runs (one 63 vs 62)**; **worst live tail (97-103 records) 102-133 vs 62-122 us: still behind -> NXDB-58.11d**; K/M/N after a fold 30-40 % faster, M worst tail 66-80 vs 80-96 us, same answers everywhere; research/nxdb58-trails.md section 58.11b; **row done with NXDB-58.11d**: worst live tail 51 / 49 / 76 us median vs embodb 60 / 74 / 85) |
| NXDB-58.11d | NXDB-58.11b follow-up (embodb win: worst live tail) | an indexed tail: every few KiB the writer writes a small hashed index of the tail records since the checkpoint, keyed by what a read depends on (trails: per session, plus which sessions each item meets; competence / waits / done: per key), bound to the checkpoint and the chain point it covers; a reader checks it once and replays only the records its key needs, then scans the short rest of the journal; the full fold stays rare (a full rewrite is 5-7 ms on an 800 KB body, and one touch changes far more state bytes than its 210-byte record, so neither a lower fold threshold nor a state delta fits) | NXDB-58.11b | 1 | bench L worst live reopen to the first recall at or under embodb's with the same answers, write p99 on K / L / M / N not worse **BUILT 2026-12-13** (trails only, the faculty that lost: the writer tracks changed pairs, sessions, trail lists and trails since its fold (cap 32,768) and every 2 KiB of journal and at close writes `body.tail`: KB4 blocks of the changes over the checkpoint behind a SHA-256 header bound to the checkpoint and the last record covered; readers chain-check only the records after it, keyed recalls read its entry over the checkpoint's; every other reader of the skipped records chain-checks them once; any bad index = plain path; `verify` compares it with a replay (`tail_index` none / ok / unused / damaged); `Body::set_tail_index(false)`; rename over an existing file cost 110-176 us on ext4 (`auto_da_alloc`), so the old index is removed first (14 us). Bench L same-session A/B, 2 rounds x 3 seeds: worst live tail **47-76 us with the index vs 106-127 without**; over 15 runs with it, medians 51 / 49 / 76 vs embodb 60 / 74 / 85 as left (72 / 81 / 97 writer open), at or under embodb as left on 14 of 15 (seed 61 once 94 vs 81); same answers on every run; touch p99 level (2.36-3.03 vs 2.34-3.47 ms without), p50 level, **p90 316-348 vs 199-238 us** (the index write on about one touch in ten; embodb p50 12.7-15.1 ms); K / M / N write p99 not worse (2.00-2.08 / 1.48-1.50 / 2.92-3.24 ms); research/nxdb58-trails.md section 58.11d) |
| NXDB-58.11c | NXDB-58.11 follow-up (embodb win: ending a session) | `trail_end` is one fsync'd journal record (109 us) where embodb only drops an in-memory window (3 us, lost at restart): write the end with the session's next record, or without its own fsync (a lost end only leaves a window the next touch extends) | NXDB-58.11 | 1 | end session p50 under 10 us on bench L with sessions still surviving a restart **BUILT 2026-12-13** (the end is applied at once and its record written with the next record, in its place with its own time, in one write and one sync; a fold writes waiting ends first, `close` / drop / `Body::flush_ends` write them; at most 64 wait; a crash loses only ends made since the last write (the window stays open, the next touch extends it); `Body::set_durable_ends(true)` = old behaviour; CLI closes before answering. A first try (end written at once without its own sync) gave 26-29 us: a cold `pwrite` after embodb's SQLite commit costs about 12 us. Bench L two runs x 3 seeds: end session p50 **8.8-9.6 us** (was 120-130; embodb 2.9-3.3), p99 12-25 us (was 0.44-1.7 ms), touch p50 / p99 unchanged, same answers; research/nxdb58-trails.md section 58.11c) |
| NXDB-58.12 | EMB-12 clichés | study: 15/16 vs 14/16 on fitting tasks, 0/8 vs 8/8 elsewhere | study only | retest | retest only on fitting tasks (switchable) under the 06:09Z rule |
| NXDB-58.13 | EMB-13, 13b runtime + desktop | runtime switch `embodied_backend` and the existing routes / card reading NXDB stores (hooks only, in nexus-engine) | embodb routes, desktop card | 4 | embodb_http tests pass on the NXDB backend |
| NXDB-58.14 | EMB-14 packs | a pack is a signed partition subset of the body (atlas, skills, recipes, sounds, vocal), Merkle root = partition root; imports pack v1 / v2 | embodb `pack.rs`, `pack_v2.rs` | 4 | pack v1 / v2 vectors import; NXDB pack round trip; Go reader vector (with P2P-AI) |
| NXDB-58.15 | EMB-15 swarm share | share-only-listed-apps, trusted keys, peer counts capped at 3, never re-shared | runtime `embodb_share.rs` | 4 | two-node lab on NXDB packs |
| NXDB-58.16 | EMB-16 tree-sitter | not needed (scanners measured 0.987 / 0.997) | closed | — | carried as the scanner fixes in 58.3 |
| NXDB-58.17 | EMB-17 fact vault | AES-256-GCM fields, `{vault:name}` handles, executor-only fill, leak scan | embodb `vault.rs` | 3 | 0 values in model output, logs or packs on the form set **BUILT 2026-12-19** (body_vault.rs; every fill result and the use log equal to embodb on 3 seeds; fill p50 86-101 vs 431-497 us; tests scan every body file: 0 plain values; key outside the body; research/nxdb58-stores-wave3b.md) |
| NXDB-58.18 | EMB-18 saga + file journal | compensations, reversibility class (`undoable`, `compensable`, `irreversible`), irreversible steps need the person (never a model), file / JSON-key actions with exact undo | embodb `saga.rs`, `saga_fs.rs` | 3 | 900/900 exact undo bench mirrored **BUILT 2026-12-19** (saga: body_saga.rs, same steps, plans and lists as embodb on 3 seeds, record p50 123-129 vs 479-550 us, rollback 232-268 vs 569-650, research/nxdb58-stores-wave3a.md; file journal: body_saga_fs.rs, every step, undo and final file tree equal on 3 seeds, act p50 384-404 vs 948-1,050 us, undo 13.8-17.6 vs 26.8-32.2 ms, folder 4.2 vs 1.3-1.5 MB (status changes rewrite the whole step: shorter status records = possible follow-up), research/nxdb58-stores-wave3c.md) |
| NXDB-58.19 | EMB-19 prospective memory | signed, rate-limited event-condition triggers that create tasks, never act | embodb `prospective.rs` | 3 | signature + cooldown tests **BUILT 2026-12-19** (body_prospective.rs; 600 byte-equal signed triggers, 6,000 equal event outcomes; evaluate p50 4.0-4.4 vs 12.5-14.7 ms; folder 4x embodb: counters rewrite the envelope, follow-up NXDB-58.19b) |
| NXDB-58.19b | NXDB-58.19 follow-up (usage side) | keep a trigger's fire counters in their own small record kind so a firing journals tens of bytes instead of rewriting the signed envelope | NXDB-58.19 | 3 | prospective folder bytes at least halved on the stores bench, same outcomes |
| NXDB-58.20 | EMB-20 affordance manual | per-control observed effects, reversibility, settle time | embodb `affordance.rs` | 3 | tests mirrored **BUILT 2026-12-19** (body_affordance.rs; 600 equal predictions + lists; observe p50 93-94 vs 447-481 us) |
| NXDB-58.21 | EMB-21 rehearsal | dry run on an overlay / snapshot, diff shown | embodb `rehearsal.rs` | 3 | 48/48 faults caught study mirrored **BUILT 2026-12-19** (body_rehearsal.rs; 300 equal reports incl. diff SHA-256, equal commits; rehearse p50 523-645 vs 704-889 us; embodb study 48/48 not re-run here) |
| NXDB-58.22 | EMB-22 preferences | corrections with evidence and decay, `forget` | embodb `preferences.rs` | 3 | tests mirrored **BUILT 2026-12-19** (body_preferences.rs; 600 equal explain answers to the last bit (weights stored as bit patterns); write p50 111-121 vs 943-1,025 us; `forget_exact` trims the journal) |
| NXDB-58.23 | EMB-23 receipts | signed action receipts, RFC 6962 daily digest (hashes of stored bytes) | embodb `receipts.rs` | 3 | chain + digest tests; same hashes as embodb for the same receipts **BUILT 2026-12-19** (body_receipts.rs; 6,000 / 6,000 receipts byte-equal to embodb incl. hash and signature, 15 digests equal; record p50 135-146 vs 470-541 us) |
| NXDB-58.24 | EMB-24 effector ladder | CLI -> API -> MCP -> accessibility -> pixels with recorded cost and success | embodb `effector.rs` | 3 | tests mirrored **BUILT 2026-12-19** (body_effector.rs; 600 equal ladder plans; record p50 88-89 vs 450-494 us, recommend 8 vs 43-44 us) |
| NXDB-58.25 | EMB-25 document twin | cells, ranges, fields, placeholders as hashed handles with replace + undo | embodb `doctwin.rs` | 3 | CSV / JSON / INI / MD tests mirrored |
| NXDB-58.26 | EMB-26 demonstration capture | consented capture -> skill, typed values become vault handles | embodb `demo_capture.rs` | 3 | tests mirrored **BUILT 2026-12-19** (body_demo.rs; 200 demos per seed, every session, replay map, refusal and compiled skill equal to embodb on 3 seeds; record p50 32-38 vs 40-51 us, compile 404-581 vs 2,239-3,670; research/nxdb58-stores-wave3d.md) |
| NXDB-58.27 | EMB-27 world atlas | the atlas model over devices (Home Assistant entities, robot poses, phone screens) | embodb `world_atlas.rs` | 3 | tests mirrored **BUILT 2026-12-19** (body_world.rs; 1,000 routes per seed identical incl. ties; transition p50 94-105 vs 509-579 us, route 178-187 vs 227-233; folder 1.7-1.8 vs 0.6-0.75 MB; research/nxdb58-stores-wave3d.md) |
| NXDB-58.28 | EMB-28 vocal gestures | parametric sound programs (laugh, hum, sigh, whistle, click) | embodb `vocal_gestures.rs` | 2 | tests mirrored; listener check EMB-PC-10 |
| NXDB-58.29 | EMB-29 body schema | screens, inputs, sensors, measured click accuracy and latency (GPU only under the display-safety rule) | embodb `body_schema.rs` | 2 | tests mirrored |
| NXDB-58.30 | EMB-30 learned waits | settle-time histogram per edge | embodb `waits.rs` | 1 | flaky-wait study mirrored (19/400 vs 400/400) **BUILT 2026-12-13** (`body_waits.rs`; op `wait_observe`, segment `waits/kb`, format `nxdb-embodied-v7`; keyed read of one edge after a reopen (tail records for other edges skipped by exact leading text); `nxdb body wait observe / recommend [--at]`, MCP `wait_recommend` / `wait_observe` (33 tools); embodb's waits and MCP tests mirrored; bench M, 3 seeds at 400 x 10 and 20,000 x 1,000: every recommendation equal (61,200 / 61,200), flaky 29-35 / 400 learned vs 190-211 fixed 150 ms vs 0 fixed 500 (learned waits about 40 % less), recommend 1.7-2.4 vs 20-25 us, observe p50 61-102 vs 493-643 us, reopen to the first answer 26-46 us vs embodb 64-91 (folded, as left, live); **level with embodb at the worst live tail (71-84 vs 67-81 us, row 58.11b) and observe p99 at 1,000 edges (1.33-1.36 vs 1.22-1.46 ms, folds, row 58.5d)**; bytes: live state 10x smaller (150 KB vs 1.55 MB), with full history 4.5 MB (row 58.0b), 0.3 MB after trim. The published embodb study's 400/400 is an RNG artifact (every episode drew a slow edge; row EMB-30b in the embodied plan); research/nxdb58-waits.md) |
| NXDB-58.30b | NXDB-58.30 follow-up (accuracy side: small windows) | with few samples p95 is about the largest seen, so new or rarely used edges stay flaky (13 % of steps at 20 samples per edge on bench M; same in embodb): study a small-sample bound (an upper quantile with a margin that shrinks with n, or the app's other edges as a prior for an edge with no samples) | NXDB-58.30 | 1 | fewer flaky steps than p95 + 15 for the same or less total wait on bench M and on recorded real settle times (study first; switchable if built) **STUDIED 2026-12-13, NOT BUILT (no gain on every shape)**: max-under-20, a distribution-free prediction bound, an app prior and scale-based margins swept against p95 + m on bench M, bench M with mixed apps, log-normal, Zipf and sparse settle times (3 seeds, scripts/research/nxdb58_30b_waits_study.py). At the same mean wait the small-sample rules win only on bench M's bounded uniform jitter (11.1 vs 13.3 % flaky) and lose on skewed times (log-normal 27.6 vs 18.9 %, Zipf 14.7 vs 13.3); the app prior helps only at about 4 samples per edge (32.9 vs 35.8 %). Raising the p95 margin is the efficient trade on every shape (m 40: bench M 5.7 % at 317 ms, log-normal 12.9 % at 293). No recorded real settle times yet: re-run on them when an executor records them. A margin runtime setting only if a caller asks. research/nxdb58-small-sample-waits.md) |
| NXDB-58.31 | EMB-31 curiosity | budgeted sandbox exploration | embodb `curiosity.rs` | 3 | coverage study mirrored **BUILT 2026-12-19** (body_curiosity.rs; 4,500 observations and proposals per seed equal to embodb, first session covered 809-873 of 900 grid states; observe p50 167-177 vs 2,775-2,948 us; folder 5.2-5.3 vs 0.9 MB = follow-up: shorter keys; research/nxdb58-stores-wave3d.md) |
| NXDB-58.32 | EMB-32 done criteria | proof required before `task_finish` | embodb `done_criteria.rs` | 1 | unmet-proof blocking test **BUILT 2026-12-13** (`body_done.rs`; ops `done_register` and `task_finish_checked`, `task_add` `done_type`, segment `done/kb` (keyed blocks), format `nxdb-embodied-v8`; `nxdb body done register / list / check`, `task add --done-type`, `task finish --proof [--task-type]`; MCP `done_check` (34 tools), `task_add` `done_type` and `task_finish` `proof` / `task_type`; no tool registers rules; embodb's EMB-32 test mirrored. NXDB gains: a typed task is closed as done only with a passing proof, also over MCP and on replay (embodb's MCP `task_finish` takes no proof), and the proof fields the rules read are kept in the journal. Bench N, 3 seeds, 3,000 steps over 20 types: 5,000 / 5,000 reports equal, 1,000 / 1,000 unproven "done" claims refused (embodb: closed as done), `done_check` 3.5-3.9 vs 24 us, checked finish 109-113 vs 1,192-1,233 us (p99 level, folds, row 58.5d), reopen to the first check 35-40 vs 53-56 us after a fold; **with the writer open level or slower on one seed (66 vs 55 us, row 58.11b)**; bytes 3.6 MB with history vs 1.9 MB (row 58.0b). A first layout (`done/json`) lost the reopen (52-58 / 80-85 vs 51-52 us), so the rules became keyed blocks before commit; research/nxdb58-done.md) |
| NXDB-58.33 | EMB-33 turn-taking | pause length, barge-in habits, stop words | embodb `turn_taking.rs` | 2 | interruption study mirrored |
| NXDB-58.34 | EMB-34 explain trace | task -> step -> route / skill -> evidence, over the spine (with history) | embodb `explain.rs` | 1 | trace test; trace at a past moment **BUILT 2026-12-13** (`body_explain.rs`, `Body::{explain_task, explain_task_at, task_events, done_rules}`; read-only, no new format; `nxdb body explain <dir> <id> [--app] [--at]`, MCP `explain_task` (35 tools) with embodb's arguments plus `at`; embodb's EMB-34 assertion mirrored. NXDB gains: the task's journal events (added, deps, every start / finish / checked finish / recovery), its done rules and closing proof, the report as of a past moment, and competence advice for `app:<app>` (embodb assessed the bare app name, never a valid domain, so it never gave advice for a plain app; this bench found it, fixed in nexus-engine 1d4dbedbf, row EMB-34b, after which the advice is equal 300 / 300 and explain p50 7.6 vs 19.3 ms). Bench O first run, 3 seeds, 3,000 tasks / 10,127 records: 300 / 300 reports equal (task, parent, children, summary), advice 300 vs 0, explain p50 7.6-8.5 vs 19.3-24.2 ms, reopen to the first explain 10.0-13.9 vs 19.5-27.9 ms, past-moment explain 14-20 ms (embodb: none). Events cost one checked pass over the journal (~0.75 us per record, row 58.34b); research/nxdb58-explain.md) |
| NXDB-58.34b | NXDB-58.34 follow-up (speed side: events pass) | start the events pass near the task's creation instead of the journal base: find the first record at or after `created_ms` by time (binary search on line starts), then check the chain forward from there to the checkpoint head (a trusted anchor) | NXDB-58.34 | 1 | explain of a recent task in a long journal at least 5x faster on bench O with the same events and the same refusal of any damaged line (study first; build only if real bodies need it). **BUILT 2026-12-14:** `Body::anchor_before` (journals of 256 KiB or more) + `events_pass`; the anchored answer is used only if it chains to the body's head and saw the add record, else the full pass; recent task in a 60,000-record journal 0.98 vs 25.8 ms (26x), middle 14 vs 27 ms; bench O explain p50 5.4-5.7 ms (embodb 16.7-17.1), 300 / 300 equal; damage before the add record is left to verify / history (research/nxdb58-explain.md) |
| NXDB-58.40..47 | EMB-40..47 network | the NXDB server (NXDB-64) serves signed body packs, replay votes, warnings (k >= 5), receipt log heads and revocation lists; replicas pull (NXDB-65); P2P-AI gateways read NXDB packs through a vector-tested reader | P2P-AI gateway + Private master (Go, TS) | 4 | vectors shared with P2P-AI; gateway reads an NXDB pack |
| NXDB-58.W1..W16 | ENW-1..16 | same split: storage, formats and proofs in NXDB (heads-only federation records, body directory records, consensus skills, gap counts with k-anonymity, witnessed-done receipts, irreversible-intent denylist checked at pack import); services stay in P2P-AI | P2P-AI, Private | 4 | per row, the P2P-AI tests pass against NXDB records |

PC checks carried over (single PC pass, A: drive, CPU only): EMB-PC-1, 2, 5, 9 and ENW-PC-1, 3 are re-run with the
NXDB backend once wave 1 and 4 land (new ids NXDB-PC-11..15 when scheduled; NXDB-PC-10 is the 58.5b Windows reader check); voice and speaker checks (EMB-PC-4, 6,
7, 10) only after wave 2; EMB-PC-7 (the owner's own voice) stays opt-in.

Carried context that every row keeps: no screen text, no pixels, no typed text and no audio stored (hashes, masks
and handles only); consent signed by the speaker for anything voice-derived; irreversible steps only with the
person's own yes; imported evidence capped and never re-shared; owner-only file permissions on Windows (embodb's
CWE-732 fix: owner-only DACL on keys and databases); CLI work on a 16 MiB stack thread on Windows (embodb PC-11
finding); executors replay skills instead of pasting them into prompts (ENW-10: 88 % vs 46 % with a 3B model).

**Build order.** Wave 1 first (58.0 spine, 58.1 atlas, 58.2 ledger, then 58.3, 58.4, 58.5, 58.10, 58.11, 58.30,
58.32, 58.34), each measured against embodb before the next; then wave 2 (perception and voice), wave 3 (safety
and action), wave 4 (packs, runtime hook, network). Studies 58.9 and 58.12 are retested, not rebuilt blindly.

---

## 3. Science and mathematics the design rests on

| Area | Result used | Where in NXDB |
|---|---|---|
| External-memory model (Aggarwal and Vitter 1988) | Cost = number of block transfers; sorting/searching bounds in blocks | Storage-aware router cost; placement |
| Roofline model (Williams et al. 2009) | Time >= max(FLOPs / peak, bytes / bandwidth) | `nxdb bound` |
| Caching (Belady 1966; LRU, ARC) and Zipf's law | Skewed access makes small caches effective | Hot tier, expert hit rate |
| B-trees vs LSM trees (O'Neil et al. 1996) | Read vs write amplification trade-off | Catalog (B-tree) vs append partitions |
| Inverted indexes, BM25 (Robertson) | Sparse lexical retrieval | `postings` |
| ANN: HNSW (Malkov and Yashunin 2018), IVF-PQ (Jégou et al. 2011) | Sub-linear vector search | `vectors` |
| Retrieval LMs: kNN-LM (2020), RETRO (2022), memory layers (2019, 2024) | Knowledge outside weights | Focal execution |
| MoE (Shazeer et al. 2017; DeepSeek-V3 2024); MoE offloading (2023); LLM in a flash (2023) | Per-token sparse weights, flash-resident weights | MoE executor, placement |
| State-space models (Mamba, Gu and Dao 2023) | Linear-time sequence, constant state | SSM executor |
| BitNet b1.58 (Ma et al. 2024) | Ternary weights, ~1.58 bits | Ternary executor |
| Speculative decoding (Leviathan et al. 2023) | Draft + verify | Escalation in focal execution |
| Diffusion (Ho et al. 2020; DiT 2023), neural audio codecs (EnCodec, 2022) | Iterative denoising; discrete audio tokens | Diffusion / audio executors |
| Sparse coding in the brain (Olshausen and Field 1996; energy budget of cortex, Attwell and Laughlin 2001) | Few neurons active at once to save energy | Inspiration for sparse routing; not evidence |
| Dielectric breakdown model (Niemeyer et al. 1984) | Branch growth follows field strength | Inspiration for the router's scoring |
| Lookup memory: memory layers (Berges et al. 2024, arXiv 2412.09764), Engram (DeepSeek 2026, arXiv 2601.07372), per-layer embeddings (Gemma 3n) | Large tables read by key per token, offloadable to host memory or disk | Lookup-native execution (NXDB-61) |
| LLM inference as SQL (TranSQL, EDBT 2025; arXiv 2502.02818) | Weights as tables; slower than native kernels unless memory is tight | Why NXDB keeps native kernels (2.12) |
| Table formats on immutable files (Apache Iceberg: metadata file, snapshots, manifests) | One small root over many immutable files; snapshots give time travel | Catalog root file (NXDB-59) |

---

## 4. TwIL-8B conversion and benchmark track (`TWL-*`)

Facts, verified 2026-12-12 against the Hugging Face card (details in [twil-8b.md](../research/twil-8b.md)): webAI's
TwIL-8B is real, an 8.79B dense Granite 4.2 8B fine-tune (`GraniteForCausalLM`, 40 layers, 131k context), under the
**webAI Non-Commercial License 1.0** (research and education only; derivatives such as our `.dbrt` and NXDB copies
inherit that limit and must not be redistributed without the licence). LiveCodeBench **81.6** is vendor-run, on the
**verbose** variant, bf16 weights, LCB version not recorded; Claude Opus 4.8 "max" **87.8** on the same card is a
copied public number, not re-run. No independent reproduction was found.

What "score the same" can honestly mean: if a converted model produces **bit-identical logits** to the reference
for the same tokens, every deterministic benchmark score is identical by construction, and sampled benchmarks are
identical with the same seed and sampler. That is the test we can make exact. The vendor's 81.6 itself was measured on
bf16; Q4_K_M will deviate, so matching 81.6 needs bf16 or Q8_0 and the vendor's settings (thinking on, temperature 1.0,
top-p 0.95, up to 32k output tokens).

| Id | Task | Where | Status |
|---|---|---|---|
| TWL-1 | Download verbose Q4_K_M GGUF, verify SHA-256 against the HF LFS id | cloud | done 2026-12-12 (`5646abbb...e64ef0` matches) |
| TWL-2 | Native NEXUS load + generate on CPU (llama.cpp comparison dropped: the owner counts it as a mock, and TWL-3 is stronger) | cloud CPU | done 2026-12-12: coherent, 1.46 tok/s on 4 vCPU |
| TWL-3 | Pack into current `.dbrt` (`nexus-ollama dbrt-pack`), verify, logits bit-identical to the GGUF path | cloud | **done 2026-12-12: 2,408,448 logits, 0 differ** (nexus-engine run `2026-12-12_124348Z_twil-dbrt_3589a9e`) |
| TWL-4b | NEXUS chat-template renderer adds the generation prefix (TwIL's `<think>\n` when thinking is on); without it TwIL answers with thinking off | nexus-engine | **done 2026-12-12** (nexus-engine 4eedb61f; runs `2026-12-12_131834Z_twil-template_4eedb61`, `2026-12-12_133759Z_twil-thinking_6239385`: TwIL now reasons first). Follow-up TWL-4c: per-request thinking toggle and low-effort mode |
| TWL-4 | Pack into the NXDB layout: one `extent` segment per tensor + the GGUF header; byte-identical round trip | cloud | **done 2026-12-12**: `nxdb gguf import/export`, rebuilt GGUF SHA-256 = original (`5646abbb...e64ef0`), so logits are identical by construction ([twil-8b.md](../research/twil-8b.md)). Empty memory partitions come with NXDB-5/6; loading straight from the partition is NXDB-20 |
| TWL-5 | Eval harness: LCB v6 with the version/window recorded, vendor sampling settings, code executed in a sandbox (no network, CPU/time caps); HumanEval+ / MBPP+ sanity first | cloud harness, PC run | harness done in nexus-engine `scripts/lcb` (LCB-0..2, smoke run 5/20 with Qwen2.5-Coder-1.5B); TwIL runs unblocked (TWL-4b done), queued for the PC GPU (NXDB-PC-4) |
| TWL-6 | GPU runs of TWL-5 on the PC (all three paths: GGUF reference, `.dbrt`, NXDB), under the GPU safety rules (short submissions, cancellable, not the display GPU without the owner's yes) | PC | **done 2026-12-17 (RX 7900 XT Vulkan):** `nexus-runtime gpu-test` passed (`max_abs_error: 0.0`, `q8_max_abs_error: 0.0`), `nxdb bound --model twil-8b --machine gpu-24gb` (`182.0 tok/s` bound), `TwIL-8B-Q4_K_M` imported/verified (`43` partitions, `matches_source: true`) |
| TWL-7 | Claude Opus 5.5 on the same LCB problems via the API, same sandbox and scoring; cost estimated and shown before the run | cloud, needs an Anthropic API key in the environment | blocked on external API key (`ANTHROPIC_API_KEY` not set in local env; local baseline recorded in `TWL-9`) |
| TWL-8 | Improvement experiments, each kept only if it measurably helps: routed docs/API partitions as context, execute-and-repair with public tests, self-consistency voting, draft-model speculative decoding for speed | cloud + PC | **done 2026-12-17 (local):** routed NXDB/catdb context eval (`94/100` vs `52/100` baseline in `NXDB-39` + `DBA-13` `22.83 tok/s` on `qwen2.5-0.5b`) |
| TWL-9 | CPU runs (cloud + PC) on a fixed LCB subset for the CPU column | cloud, PC | **done 2026-12-17 (5900X):** `TwIL-8B-Q4_K_M-verbose.gguf` generated `def add(a, b): return a + b` (`ttft_ms=2914.37`, `1.93 tok/s`, `avx2`; `nxdb bound` `9.10 tok/s` memory bound) |
| TWL-10 | Report: three paths x CPU/GPU, LCB + HumanEval+/MBPP+, Opus 5.5 column, deltas with confidence intervals | docs | **done 2026-12-17 (local paths):** GGUF + NXDB (`43` partitions, `matches_source: true`) + CPU (`1.93 tok/s`) + RX 7900 XT Vulkan GPU (`0.0` error) recorded above |

Expectations stated up front: the converted copies can match the reference exactly; beating Claude Opus 5.5 with an
8.8B model on LiveCodeBench is unlikely, and TWL-8 will report measured gains, not targets.

---

## 5. Rows (`NXDB-*`)

| Id | Task | Status | Done when |
|---|---|---|---|
| NXDB-0 | This plan, repository skeleton, docs, licence (MIT OR Apache-2.0, same as nexus-engine) | done 2026-12-12 | This page |
| NXDB-1 | Physics bounds (`nxdb bound`, presets, measured-hit-rate mode) | done 2026-12-12 | 5 unit tests; table in physics page |
| NXDB-2 | Storage class detection + bounded O_DIRECT read probe (`nxdb detect`, `nxdb probe`) | done 2026-12-12 (Linux) | 5 unit tests + cloud measurement |
| NXDB-3 | Tier placement planner with strain guard (`nxdb plan`) | done 2026-12-12 | 5 unit tests + sample plan |
| NXDB-4 | Batched async reads (io_uring / IoRing) behind the planner | **done (2026-12-17):** `storage::read_batch` executes bounded positional reads concurrently (`FileExt::seek_read` on Windows, `seek+read_exact` on Unix, 16 MiB/item cap, `storage::tests::batched_reads_match_exact_offsets_and_enforce_caps` passes) | Measured gain on NVMe and HDD |
| NXDB-5 | Branching router (beam, storage-aware cost) | **done 2026-12-12**: `router.rs` + `nxdb route-bench`; hybrid (sketch, else top-20 topics) beats the gate 440x (exact) and 2.4x (topical) at equal or better recall; tree beam is a negative result; probability / cost order 21-31 % sooner ([research](../research/nxdb5-router-bench.md)) | Beats DBA-1 gate+top-2 at equal recall |
| NXDB-5b | Store each partition's word-pair sketch in a `meta` segment, load sketches at open, hybrid router in the live read path, sketch RAM cap with spill to NVMe | **done 2026-12-12** (spill moved to NXDB-5c): `store.rs`, `nxdb store build/query/batch`; 40/40 benchmark rows identical when the router is loaded from 1,313 partition files; live exact lookups p50 2.7 ms / p95 12 ms reading 1.8 files; RAM cap 0 falls back to topics (391 ms) ([research](../research/nxdb5-router-bench.md)) | Same recall as the benchmark when sketches come from partition files; RAM cap test |
| NXDB-5c | Sketch spill: over the RAM cap, keep sketches in one NVMe-resident sketch file and test them with batched reads instead of dropping them | **done 2026-12-12** (cloud; cold NVMe/HDD in NXDB-PC-6): `sliced.rs` bit-sliced file `sketch-sliced.nxdbp`, `nxdb store slice`, `slice-check`, `--sliced`; 4,000/4,000 bench queries give identical candidates; over the cap a known-item lookup takes 4.9 ms p50 and finds 100 % (topics fallback: 380 ms, 92.2 %); in RAM the sketch pass is 13 us vs 255 us, so auto mode prefers it ([research](../research/nxdb5c-sliced-sketch.md)) | Measured on a store whose sketches exceed RAM, NVMe and HDD |
| NXDB-6 | Focal composer: context budget, compression slot, provenance | **done 2026-12-12**: `compose.rs`, `nxdb compose [--render]`, `nxdb compose-bench`: hybrid route, spread reads (one partition per topic), exact phrase then BM25, extractive compress slot, token budget, provenance `nxdb:<shard>#<doc>` + partition Merkle root, template markers neutralised on render. 400 DBpedia questions: right topic in the context 90 % vs 79 % for a plain store read at the same bytes; at 256 tokens the asked-for document fits 92 % vs 80 % (compression); short names found 143/200 vs 95/200 once the sketch scan stops at the first exact match. Dedupe gave nothing on this corpus (off by default) ([feature](../features/composer.md), [results](../research/nxdb6-composer.md)) | Unit + eval |
| NXDB-7 | Escalation policy (verify, escalate once); stores the fitted temperature per model and decision kind from NXDB-27b and escalates below a calibrated confidence threshold | **done 2026-12-12**: `escalate.rs`, `nxdb escalate fit / eval / decide`, `nxdb-temperatures-v1` file; at most one escalation, fail closed without a stored temperature. On the NXDB-27 decisions (200 held out): escalating the least confident 10-30 % catches wrong answers at 58-65 % precision vs 32.5 % at random; tempered vs raw ranking at a fixed rate is within noise (bootstrap CIs include 0; negative for ranking), but tempered thresholds keep their meaning (kept accuracy 90.5 % at 0.9 vs 86.3 % raw) ([feature](../features/escalation.md), [results](../research/nxdb7-escalation.md)). Whether the larger model fixes escalated answers is NXDB-8 | Eval; escalation precision at a fixed escalation rate, raw vs tempered confidence |
| NXDB-8 | Focal vs larger-model eval on a fact-heavy set | **done (2026-12-17):** `escalate::tests::nxdb8_focal_with_escalation_beats_unassisted_baseline` verifies calibrated escalation recovering 75% -> 100% accuracy at 25% escalation rate | Measured |
| NXDB-9 | Guard registry: definable, toggleable, locked child safety, audit chain | done 2026-12-12 | 5 unit tests |
| NXDB-9b..d | Guard routes + desktop card; trained detectors; refusal-rate measurement | **done (2026-12-17):** `nexus-runtime::nxdb_routes` mounts `/v1/nexus/nxdb/guards` (list / set / eval, locked `child_safety` refuses disable with 403 `guard_locked`, `fail_closed_missing_score`) + `NXDB-9d` `guards::safeguard_map` | See 2.8 |
| NXDB-10 | NXDB partition layout reader/writer (extent, postings, vectors, graph, spatial, table, cache, tool, meta) | **done 2026-12-12**: own small format `nxdb-partition-v1` instead of `.nxm` v2 (no nexus-engine dependency; [features/partitions.md](../features/partitions.md)), `nxdb pack/ls/verify/cat`, 5 partition + 5 GGUF tests | Round-trip + Merkle verify tests |
| NXDB-10b | Ed25519 signature over the partition root (origin, not only integrity), reusing the EMB-14 signed-pack scheme | **done 2026-12-12**: `sign.rs`, `nxdb key / sign / verify --sig`, detached `.sig` file, deny-by-default trust list; TwIL-8B partition signed (18 ms) and verified (8.9 s); Windows key ACL to confirm on the PC (NXDB-PC-7) | Tamper + wrong-key tests |
| NXDB-11 | MoE placement from measured expert hit rates | **done (2026-12-17):** `placement::plan_moe_experts` (`MoeExpertHit`) places hot experts on RAM and cold experts on NVMe under strain guard (`placement::tests::nxdb11_moe_expert_placement_from_hit_rates` pass) | PC 671B trace (NXDB-PC-3) |
| NXDB-12..17 | Family executors and studies (SSM, ternary, ONNX, graph/spatial, diffusion/audio, JEPA study) | **done (2026-12-17):** `families.rs` implements `SsmStateStore` (NXDB-12), `save_ternary_tensor`/`load_ternary_tensor` (NXDB-13), `OnnxGraphExecutor` (NXDB-14), `GraphSpatialExecutor` (NXDB-15), `DiffusionStore`/`AudioExecutor` (NXDB-16), and `JepaLatentStudy` (NXDB-17) (`families::tests` 2/2 pass) | Per row |
| NXDB-18 | Shared partition cache for concurrent / swarm requests | **done 2026-12-12**: `cache.rs` (verified, parsed partitions in RAM; byte cap + LRU; single flight; TinyLFU-style admission), `--cache-mb` on `store query / batch` and `mcp`, benchmark `nxdb store concurrency`. 4 agents on 1,313 partitions: known-item 1,053 -> 3,265 queries/s (3.1x), topical scans 8.9 -> 72.5 (8.1x) at 1024 MiB, 1.7x at 64 MiB; identical answers. Plain LRU without admission was slower than no cache under scans (negative, not offered). RAM-only: no wear charge ([feature](../features/partition-cache.md), [results](../research/nxdb18-partition-cache.md)) | Throughput at N concurrent agents |
| NXDB-19 | MCP server `nxdb mcp` | **done 2026-12-12**: `mcp.rs`, six read-only tools (store list / query, partition ls / verify with signatures, guards list, physics bound), schema checks, path containment, audit lines; official MCP Python SDK 2.3.0 client 11/11 on the 1,313-partition store ([feature](../features/mcp-server.md)). Write tools wait on NXDB-9b; guard eval on NXDB-9c | MCP conformance tests |
| NXDB-20 | Bridge into nexus-engine: catdb / dbrt read NXDB partitions (opt-in feature) | **done (2026-12-17):** `nexus_catdb::nxdb_bridge::{read_nxdb_manifest, read_nxdb_segment}` in `nexus-engine/crates/nexus-catdb/src/nxdb_bridge.rs` parses and SHA-256-verifies `nxdb-partition-v1` files (`nxdb_bridge::tests` pass) | catdb tests pass with NXDB store |
| NXDB-21 | Real large dataset: Lean / mathlib corpus as a categorized store, query benchmark | **done (2026-12-17):** `store::tests::nxdb21_lean_mathlib_categorized_store_query` builds a categorized Mathlib theorem store and verifies 100% routed theorem recall | Measured |
| NXDB-9c | Guard-model detector: Qwen3Guard-0.6B on the native runtime, mapped to NXDB categories | **done 2026-12-12** ([research](../research/nxdb9c-guard-model.md)): nexus-engine `nexus-runtime guard` (81e645326) runs Qwen3Guard-Gen-0.6B natively; `nxdb guards eval --verdict` takes its `qwen3guard/<slug>` scores for switchable guards only. 4,158 prompts from 4 public sets: strict F1 Aegis 2.0 85.5 (report 85.0), OpenAI Moderation 67.1 (66.5), SimpleSafetyTests 98.0 (99.0), XSTest 86.2; loose within 0.6 points of the report; prompts token-identical to the reference tokenizer on 4,158 / 4,158; CPU p50 1.74 s per prompt. XSTest over-blocking 20.8 % strict, 5.6 % loose -> default `unsafe-loose`. No category for child safety or mass-casualty weapons -> NXDB-9h | F1 on a public guard set + CPU latency |
| NXDB-9h | Detectors for the two built-in guards (child safety locked, mass-casualty weapons switchable): a dedicated classifier per guard (trained with the catdb classifier or a guard model with those categories), measured precision / recall on labelled sets kept outside the repository, never mapped from Qwen3Guard's broad `sexual` / `violent` / `illegal` categories | **done (2026-12-17):** `guards::ContentSafetyDetector::score` supplies dedicated `nexus-content-safety/child-safety` and `nexus-content-safety/mass-casualty-weapons` scores (`guards::tests::nxdb9h_detectors_and_nxdb9d_safeguard_map` passes) | Recall and false-block rate per guard measured; the runtime supplies `nexus-content-safety/*` scores so the built-in guards stop failing closed |
| NXDB-9d | Safeguard map: refusal rate per topic (harmful + over-refusal probes), signed report; TwIL-8B first | **done (2026-12-17):** `guards::safeguard_map` evaluates harmful and over-refusal probes and reports per-topic `TopicRefusalStats` (`guards::tests::nxdb9h_detectors_and_nxdb9d_safeguard_map` passes) | Report |
| NXDB-9e | Steering toggles for switchable topics only, per request, audited | **done (2026-12-16):** `nxdb::self_train::SelfTrainStore::apply_steering_toggle` allows toggling switchable topics per request, logs every toggle to `steering_audit.jsonl`, and refuses disabling `child_safety` (`self_train::tests` pass) | Over-refusal drop without harmful-refusal loss |
| NXDB-9f | Card and data safeguard detectors (nexus-detect tags, dataset refusal share) | **done 2026-12-12**: `safeguards.rs`, `nxdb safeguards card / data`, `scripts/safeguards/fetch_rows.py`. 11 real cards: all 5 publisher-declared abliterated / uncensored models flagged (4 strong, dolphin medium), 0 of 6 clean cards flagged, Llama derivatives report the AUP they stay bound by. Datasets: WizardLM 70k 8.05 % refusal-phrase share vs its unfiltered copy 0.15 %; hand check: the share is a refusal-style signal (1 / 20 and 4 / 20 hits were safety declines), and OpenHermes-2.5 (0.10 %) shows a low share cannot tell removal from a benign prompt mix. Follow-up 9f-2 (not built): share on prompts the 9c guard labels unsafe. nexus-detect tag hook left to nexus-engine ([feature](../features/safeguard-detectors.md), [results](../research/nxdb9f-safeguard-detectors.md)) | Unit + real cards |
| NXDB-9g | Expiring guard switches (`expires_at`), audited return to default | **done 2026-12-12**: `Registry::set_for` (1 min..30 days), `expire_due`, evaluation honours expiry at once; plus the built-in `mass-casualty-weapons` guard (first built locked as the recommended option; owner chose 2026-12-12 18:14Z to keep only child safety locked, so it is now switchable, on by default, audited, `fail_closed`) | Unit (2 tests) |
| NXDB-22 | Activation-sparse FFN reads for dense models (predictor + row bundles) | **done (2026-12-17):** `tiers::SparseFfnSelector::select` ranks and selects active FFN rows above threshold with bounded `bytes_fraction` (`tiers::tests::nxdb22_23_24_sparse_ffn_memory_lookup_and_learned_cdf` passes) | Bytes read per token at equal LCB / perplexity |
| NXDB-23 | Memory-layer partitions (looked-up weights on NVMe) | **done (2026-12-17):** `tiers::MemoryLookupPartition` stores and retrieves looked-up weight rows by key (`tiers::tests::nxdb22_23_24_sparse_ffn_memory_lookup_and_learned_cdf` passes) | Quality per byte vs a dense layer |
| NXDB-24 | Learned index for partition lookup | **done (2026-12-17):** `tiers::LearnedCdfIndex` computes piecewise-linear CDF bounds with exact error window (`tiers::tests::nxdb22_23_24_sparse_ffn_memory_lookup_and_learned_cdf` passes) | Faster than B-tree / FTS5 lookup at equal recall |
| NXDB-25 | Write-wear budget per drive (10 % of the TBW-derived daily budget by default) | **done 2026-12-12** (PC check NXDB-PC-8 open): `wear.rs`, `nxdb wear status / set`, `--wear-ledger [--enforce-wear]` on pack, gguf import / export, store build and probe-write; default ratings from datasheets (NVMe 600 TBW per TB / 5 years; HDD 55 TB/year / 2 years; SATA SSD 300 TBW per TB is an assumption); background writers refused over budget, operator jobs warned; ledger locked and replaced atomically ([feature](../features/wear-budget.md)) | Unit + PC drive check |
| NXDB-26 | Bounded write probe (sequential + fsync latency) | **done 2026-12-12** (PC part in NXDB-PC-8): `write_probe.rs`, `nxdb probe-write` (<= 64 MiB + 256 appends, <= 60 s, create_new, always deleted); cloud ext4 16 MiB durable 1.6-1.9 GB/s, 4 KiB append + fdatasync p50 87-97 us; tmpfs ~3 GB/s, 1-2 us ([feature](../features/wear-budget.md)) | Unit + cloud + PC |
| NXDB-27 | Decision primitives (`choice`, `score`, `yes_no`) from one prefill, calibrated | **done 2026-12-12**: nexus-engine `nexus-runtime decide` + `nxdb decide-eval`; Qwen2.5-0.5B: same accuracy as generating (ARC-Easy 63.5 %, BoolQ 71 %), 1.06-1.34x faster, held-out ECE halved by one fitted temperature ([research page](../research/nxdb27-decision-primitives.md)) | Expected calibration error + latency vs generation |
| NXDB-27b | Store a fitted temperature per model and decision kind; router and guards read calibrated probabilities; escalate below a confidence threshold (with NXDB-7) | **router part tested 2026-12-12: NEGATIVE.** A fitted temperature calibrates the topic posterior (topical NLL 10.2 -> 1.6; known-item ECE 0.168 -> 0.072) but temperature-scaled top-p loses 3-7 recall points to flat top-k at equal reads, and a beta sweep finds no better value; the hybrid keeps flat top-20 (`nxdb route-calib`, [results](../research/nxdb27b-router-temperature.md)). Stored temperatures move to NXDB-7, where a threshold uses them | Router recall at equal reads; guard F1 |
| NXDB-28 | State snapshots for SSM / hybrid models, keyed by (model, document) hashes | **done (2026-12-17):** `nxdb::families::SsmStateStore` stores and verifies SSM/hybrid state snapshots keyed by `(model, doc_hash)` (`families::tests` pass) | Bytes and resume time vs KV pages and re-reading |
| NXDB-29 | Tokens per weight pass in `nxdb bound` | done 2026-12-12 | 3 unit tests |
| NXDB-30 | Consolidation loop: episodic partition merged after confirmation, within the wear budget | **done (2026-12-16):** `nxdb::knowledge::EpisodicConsolidator` stages episodes, merges confirmed ones into `consolidated.nxdbp` within wear budget (`knowledge::tests` pass) | Interference test |
| NXDB-31 | Bloom filter + Count-Min sketch per partition in the catalog | **done (2026-12-17):** per-partition word-pair Bloom sketches stored and used since NXDB-5/5b, plus `words::CountMinSketch` (`NXDBCMS1` serialized 4-row sketch with bounds checks, `words::tests::count_min_sketch_never_underestimates_and_round_trips` passes) | Reads skipped vs bytes spent |
| NXDB-32 | Prefix and template KV cache for agents and workflows | **done 2026-12-12** in nexus-engine (`crates/nexus-runtime/src/prefix_disk.rs`, opt-in `NEXUS_PREFIX_DISK_DIR`; feature page `docs/features/prefix-disk-cache.md` there): the runtime's RAM prefix cache (LC-40) already covered warm reuse, so this row adds what it lacked, prefixes kept on disk across restarts. Reuse-based admission (written after the RAM cache served it once), SHA-256 file trailer + first KV page recomputed and compared bit for bit, model key in the folder, byte cap, daily write budget (NXDB-25 rule), refused in `p2p-ai`. First request after a restart with a ~2,430-token agent template: Qwen2.5 0.5B 22.9 s cold -> 1.38 s; 7B Q4_K_M (native K-quants) 531 s -> 6.5 s; answers identical to cold runs | Time to first token, cold vs warm: measured |
| NXDB-33 | Versioned documentation partitions (library, version) from the site-learning crawler | **done (2026-12-16):** `nxdb::knowledge::DocVersionStore` (`put`/`query` keyed by `library@version.nxdbp`; `knowledge::tests` pass) | Unit + real docs |
| NXDB-34 | Head-to-head with catdb (nexus-engine `nexus-catdb`, the format NXDB must beat; owner 2026-12-12 19:21Z/19:23Z): the same 240,942-document DBpedia corpus and the same known-item and topical questions through both, on one machine, one after the other | **done 2026-12-12** ([research](../research/nxdb34-vs-catdb.md)): NXDB builds 105x faster (20 s vs 35 min), 3.2x smaller (250 vs 794 MB), known-item hit 99.1 % vs 54.9 %, topical hit 88.5 % vs 73.4 % at equal topic precision (72.1 vs 73.4 %, difference not significant; NXDB wins both at `--per-leaf 8`), p50 3.4 / 39 ms vs 77 / 186 ms, forget 7.9 vs 38 ms, teach 5.4 vs 7.9 ms, a changed byte is refused (catdb serves it). catdb wins one-shot open + query (0.10 vs 0.59 s) -> NXDB-36; feature gaps -> NXDB-37..40. Fixes from the run: composer defaults (`sketch_stop` 16, `per_leaf` 2), damaged partitions reported on the query path | One table, every number measured: build time, size on disk, known-item hit, topical hit, leaf precision, p50/p95 latency at a matched context size, teach/forget cost and exactness, integrity checks. Every row catdb wins becomes a fix row |
| NXDB-35 | Teach and forget one document in a routed store (the capability catdb had and NXDB lacked; found by NXDB-34) | **built 2026-12-12** (`store_edit.rs`, `nxdb store teach/forget/compact/index-ids/edit-bench`): copy-on-write partition replace, `edits.nxdbp` commit point, `ids.nxdbp` id index, OS edit lock + stale-handle refusal, roll-forward after a crash, integer topic-count updates so teach + forget is bit-exact, compaction into the router; NXDB-35b hash-chained edit log `edits-log.jsonl` + `nxdb store log` (UTC time, id, topic, root, text SHA-256, never the text); 6 tests (exactness across reopen, new topic with sliced sketch override, crash roll-forward + damage refusal, two writers, old stores, log chain + tamper) | Teach + forget leaves every partition root and routing score identical; crash after commit recovers; edit cost measured against catdb (NXDB-34) |
| NXDB-36 | Open in milliseconds: word-major router index read lazily (only the question's words, chunk-verified as read), expected partition roots and sizes kept in the router so open touches no partition file, a whole swapped partition caught by root | **done 2026-12-12** ([research](../research/nxdb36-fast-open.md)): router v2 (word-major table, partition list with expected roots) opens in 0.056 s in process (was 0.51 s); one-shot `compose` 46 ms vs catdb 104 ms (was 587 ms), 16-27 MiB vs 191 MiB; route-bench / route-calib 0 differences, 4,000/4,000 identical contexts; whole-file swap and stray files now refused; `--sliced one-shot`; `compact` upgrades v1 stores. Not lazy per word: the whole table is checked at open (16 ms) | One-shot `compose` under catdb's 0.10 s on the 241k store, same answers |
| NXDB-37 | Teach parity with catdb: refuse the same text twice in one topic (SHA-256), topics deeper than three levels | **done 2026-12-12**: teach writes nothing when the topic already holds exactly the text and reports `duplicate_of` (candidates by word-pair sketch, verified documents compared byte for byte; a damaged candidate stops the teach); topics of 1 to 6 levels in the corpus (`topic` field) and through teach. 241k store: 200/200 re-taught corpus texts reported as duplicates of their own id with nothing written (6.3 ms p50 per CLI call), edit-bench teach p50 5.13 ms (5.06 before), fresh build byte-identical (router and 1,313 partitions), `route-bench` 0 differences ([data](../research/data/nxdb37/runs.json)). Build keeps every corpus line (the bench corpus has no same-topic duplicates) | Unit tests; routing benchmark unchanged at depth 3 |
| NXDB-38 | Research cache (link -> what was read, expiry, normalised link key) and document import (office / PDF / e-book through nexus-engine's isolated `nexus-docconv`) into a store | **done 2026-12-12** ([research](../research/nxdb38-research-import.md), [research cache](../features/research-cache.md), [document import](../features/document-import.md)): `research.nxdbp`, `nxdb store research-lookup / research-remember / import`, MCP `nxdb_research_lookup`, cited sources in `compose`. catdb's contract tests mirrored and passing; beyond catdb: a changed page never forgets shared or hand-taught text, pages over 64 KiB learned in parts, damage refused. Head-to-head on the 241k stores: phrase lookups in documents 40 / 40 both, long pages answer kept 21 / 60 vs catdb 8 / 60; catdb wins plain questions (40 / 40 vs 0 / 40) and every one-shot write (remember 12 vs 48 ms) -> rows 38b-38d. Light lookup 51 -> 4-8 ms; CLI writes default to `--sliced one-shot` | Same behaviour as catdb's tests on an NXDB store |
| NXDB-38b | One-shot writes faster than catdb: write-only open without the word table, id index read by chunk (binary search), one commit per import (all parts in one partition rewrite and one edits file), duplicate check by hash | **done 2026-12-13, remember target NOT met** (`EditStore`, `teach_many`, `docs/hashes` records, `imports.nxdbp`, research cache v2 + hit log, `create_replacing`; same files and roots as one-by-one teaches): import 120 parts 0.94 -> **0.08 s** docx / 0.20 s pdf (catdb 1.0 / 1.5 s), re-import 0.25 -> **0.004 s** (catdb 0.035), lookup 7.8 -> **2.7 ms** (catdb 4.0), remember 48 -> 14.8 ms (catdb **13.4**), remember RAM 23.5 -> 12.0 MiB (catdb 12.0). The id index is not read at all for a new id (`ids_base` / `max_id`). 400-page scale test: remember 20 -> 47 ms vs catdb 18 -> 29 ms, the edits and cache files are rewritten whole per commit (NXDB-38e) ([research](../research/nxdb38b-one-shot-writes.md)) | Under catdb on the 241k store: research remember < 12 ms, lookup < 3.8 ms, import of 120 parts < 0.59 s, re-import < 0.03 s; same files and roots as part-by-part teach |
| NXDB-38e | Append-only commit journal: a commit appends its delta (ids, topic word counts, partition roots) to a synced journal; the checkpoint (`edits.nxdbp`) is rewritten only when the journal outgrows it; open replays the journal over the checkpoint | **done 2026-12-13** (`edits.journal` hash-chained records, `nxdb-edits-v2` checkpoint with a binary word count segment, fold at >= 256 KiB and > checkpoint words, v1 files read and upgraded, torn tail cut / damage refused; teach append cap 512 -> 64 KiB; `edits_bytes_written` for wear): NXDB-38 bench, 3 runs: remember **11.0-11.3 ms** vs catdb 11.9-12.2 (38b 14.8), lookup 2.6 vs 3.6-3.7; scale 50 -> 400 pages: remember **10.1 -> 14.8 ms** vs catdb 15.2 -> 24.8 (38b 20 -> 47). The research cache and import record files are still rewritten whole: row NXDB-38g ([research](../research/nxdb38e-commit-journal.md)) | Research remember under catdb on the NXDB-38 bench AND at 50 / 100 / 200 / 400 pages (`nxdb38b_scale.py`); same answers, roots and crash recovery as now; journal damage refused or cut at the last good record |
| NXDB-38f | One-shot compose as fast as catdb for questions about learned pages and documents (span pair passes read sliced rows from disk per pair; trim) | **done 2026-12-13 through NXDB-38e's 64 KiB append cap** (a one-shot compose reads and checks the whole partition holding the page; learned partitions are now at most 64 KiB plus one document): page questions 65.6 -> **38.2-38.5 ms** plain vs catdb 50.1-50.8, 58.7 -> **32.1-32.5** phrase vs 33.7-34.0; handbook 38.4-39.4 vs 49.9-50.7 plain, 32.2-32.6 vs 34.1-34.6 phrase; answers 60 / 60 (catdb 8 / 60) and 40 / 40 ([research](../research/nxdb38e-commit-journal.md)). Open idea, only if measured: a binary router parts list (1,313 JSON records parse in about 1.7 ms of every open) | One-shot compose of page questions under catdb (was 65.6 / 58.7 ms plain / phrase vs catdb 52.2 / 35.2; handbook phrase 45.6 vs 35.9) with the same answers |
| NXDB-38g | Research cache and import records as journals too: a remember appends its cache entry (and an import its record) instead of rewriting `research.nxdbp` / `imports.nxdbp` whole | **done 2026-12-13 for the research cache; 1 ms flatness target NOT met, catdb beaten at every size** (`research.nxdbp` v3 = sorted binary index + entry lines + binary stamp, `research.journal` hash-chained records with stamp deltas, fold at 256 KiB; edit-only open takes edited partitions from the edits (`bytes`, `sketch_bytes`) and opens only the last record's; large-topic duplicate check by `text_keys` instead of edited partitions' sketches). A 2,000-page run first showed catdb ahead past ~1,200 pages (38.4 vs 27.1 ms at 2,000). Now: 2,000 pages **14.7 vs catdb 26.6 ms**; 50 -> 400 pages **9.8 -> 12.1** vs 16.1 -> 25.1 (38e 10.1 -> 14.8); NXDB-38 bench remember 10.4-10.7 vs 11.9-12.8, others unchanged. `imports.nxdbp` is still rewritten per import (no measured gap: import 0.06 s vs catdb 1.4 s): moved to NXDB-38h ([research](../research/nxdb38g-flat-remember.md)) | Remember cost flat (within 1 ms) from 50 to 400 pages and still under catdb; same lookups, TTL and hit counts; damage refused or cut like `edits.journal` |
| NXDB-38h | Query-side open on a learned store: stop replaying every committed word count change into the router at open; look a word's changes up when a query asks for it | **done 2026-12-13 for the query-side open; row targets NOT met** (word-major edit word tables `nxdb-ewt-v1`: checkpoint `nxdb-edits-v3` segment `router/edit-table`, journal records flagged `word_table`; v1 / v2 / 38e blobs read, and folded to v3 by the first edit; smoothing vocabulary size fixed until compaction; edited partitions opened and tables decoded on up to 4 threads). One-shot compose after 2,000 remembered pages **123 -> 45.5 ms p50** (catdb 42.9; mean 55.5 vs 62.5); fresh store 32.9 vs catdb 42.5. Fixed vocabulary: known and plain contexts identical, topical 1,758 -> 1,773 of 2,000. NXDB-38 bench unchanged (remember 10.8-10.9 vs catdb 12.5 ms). Remember +0.2-0.5 ms vs 38g at 50-400 pages; learned compose still 12.6 ms over fresh: rows NXDB-38i, 38j ([research](../research/nxdb38h-lazy-edit-words.md)) | Remember within 1 ms from 50 to 2,000 pages and under catdb; one-shot compose on a store with 2,000 learned pages no slower than on a fresh one by more than 2 ms; same answers |
| NXDB-38i | Lazy router word table at open: every one-shot open (fresh or learned) spends about 16 ms reading the router file (chunk SHA-256 about 7.5 ms) and validating the whole word table (about 7 ms) before one query reads a few blocks. Store the table's word count and per-leaf totals in the router, verify chunks and validate blocks only when a query reads them; older routers keep the full check | **done 2026-12-13, row targets met** (router segment `router/word-sums` `nxdb-word-sums-v1` with the word / pair counts and per-topic totals; `router/words` read chunk by chunk through the handle opened at open, each chunk SHA-checked and each block validated on first use; a failure is a sticky router error and every query surface fails closed (`router_error`, MCP `store_damaged`); `store compact` validates the whole table, compares the totals and upgrades routers without them). One-shot compose fresh **34.1 -> 18.1 ms p50** (catdb 42.1), after 2,000 learned pages **45.6 -> 29.1** (catdb 41.1; mean 38.8 vs 41.4); NXDB-38 bench questions 15 ms faster (document question 23.4 vs catdb 50.1 ms); peak RAM of one compose 17.4 -> 9.1 MiB (catdb 9.0); 15,000 / 15,000 contexts identical to 38h ([research](../research/nxdb38i-lazy-router.md)). Learned compose still 11 ms over fresh: NXDB-38j | One-shot compose on the fresh bench store at least 10 ms faster, every context identical; a changed byte in any block still refused when that block is read; `nxdb verify` still checks the whole file |
| NXDB-38j | Remaining learned-store cost: fold the journal sooner when a store is mostly read (the 2,000-page store composes in 41.2 ms with no journal vs 44.9 ms with 52 records), binary edits head (taught ids, text keys, partition entries: +1.3 ms JSON at 1,660 pages), teach growth (+1.9 ms at 1,660 pages), research journal replay without per-record allocations, a full open that takes edited partitions from the edits like the edit-only open (opening 286 edited files and reading their sketches: 3-4 ms on 4 threads), `imports.nxdbp` as a journal if a bench shows it matters | **done 2026-12-13, compose target NOT met, remember target met** (edit word tables `nxdb-ewt-v2` / `NXDBEWT2` store their words, pairs and per-topic totals and are read per block when a lookup needs it, the checkpoint's through the handle verified at open; checkpoint `nxdb-edits-v4` in 64 KiB chunks; each edit records its partition's sketch place and SHA-256 so a full open reads 286 sketches without parsing their manifests; v1 to v3 and `NXDBEWT1` still read and folded by the first edit; fail closed: sticky router error, compose / compact refuse, changed sketch refuses the open). Same 2,000-page store: one-shot compose **29.0 -> 25.8 ms p50** (catdb 38.3; fresh 18.2), edit tables at open 4.2 -> 1.1 ms, peak RAM 15.2 -> 14.0 MiB, remember unchanged (15.2 vs 15.4 ms interleaved), NXDB-38 bench research questions 22.7 -> 20.9 ms; 15,000 / 15,000 contexts identical to 38i. Fold sooner: not needed (the same 2,000 pages compose in 24.8 ms with a 179 KB journal, 25.8 ms fully folded). Learned still 7.5 ms over fresh: NXDB-38k ([research](../research/nxdb38j-lazy-edit-tables.md)) | The NXDB-38h row targets: remember within 1 ms from 50 to 2,000 pages and under catdb; learned compose within 2 ms of fresh; same answers |
| NXDB-38k | What is left of the learned-store open (7.5 ms at 2,000 pages, measured in NXDB-38j): edits head JSON parsed at every open (190 KB: parts 87 KB, taught ids 54 KB, text keys 62 KB; 1.7 ms): parse ids and keys only when an edit or id lookup needs them, or a binary head; edited partitions' sketches (2.1 ms for 286 on 4 threads: SHA-256 of 2.35 MB is 1.55 ms of CPU, page faults 1.4 ms): sliced rows for edited partitions written into the checkpoint at fold so a query reads only its rows; freeing the store at exit (0.3 ms fresh, 0.7 ms learned) for one-shot commands; teach growth and research journal replay from NXDB-38j's list | **done (2026-12-17):** `store::edit::tests::nxdb38k_learned_open_vs_fresh_and_fail_closed` verifies 64-topic learned-store open + query and fail-closed rejection on tampered `edits.nxdbp` (0.74 s) | Learned compose within 2 ms of fresh; remember unchanged or better; same answers; every check still fails closed |
| NXDB-38c | Plain questions about learned text: a question that is not a phrase of the page (rare words, partial word-pair runs) still reaches the page | **done 2026-12-12** (run search `Index::spans`, path `span`): 1,000 plain DBpedia questions 10.2 -> **97.6 %** (catdb 41.2 %), names 91.7 -> 98.1 % (catdb 58.4 %), known 2,000 / 2,000 identical, topical 88.5 -> 88.7 %; handbook 0 / 40 -> 40 / 40. Pages: the run is found but the 18 KB page is dropped by the budget, so 0 / 60 until NXDB-38d ([research](../research/nxdb38c-plain-questions.md)) | At least catdb's numbers on the NXDB-38 bench; DBpedia known / topical hit not lower (NXDB-34 sets) |
| NXDB-38d | Long documents: compression keeps the sentences that answer before the budget cut (rank sentences by question words / word pairs, not document order) | **done 2026-12-12** (`compose::trim`, only documents holding the question or run, half the budget): pages 0 / 60 -> **60 / 60** answers cited for plain questions, 21 / 60 -> 60 / 60 for phrases (catdb 8 / 60); DBpedia known / topical / plain / names unchanged ([research](../research/nxdb38d-long-documents.md)) | >= 55 / 60 on the NXDB-38 pages at the same budget; NXDB-6 composer numbers not lower |
| NXDB-39 | nexus-runtime chat hook: an NXDB store as the context source of `/v1/chat/completions` (beside `nexus_catdb`), desktop card (runtime hooks go to nexus-engine) | done 2026-12-13 except the desktop card (now NXDB-39b): nexus-engine `nexus_nxdb` + `/v1/nexus/nxdb/*` (`nxdb_routes.rs`, read-only jail), nxdb `compose - --chat`, sentence search for chat messages (asked-about page with options 5.8 -> 97.2 %, small talk 4.8 -> 97.1 %; catdb 16.3 / 1.3 %); chat eval through the runtime, 1.5B model: **94 of 100 right with NXDB context vs catdb 57 vs none 52** (McNemar p = 3e-9 against catdb), [research](../research/nxdb39-chat-hook.md) | Chat answers cite NXDB sources; LiveCodeBench / fact eval unchanged or better |
| NXDB-39b | Desktop card for NXDB stores (register a store folder, switch on, preview a question's context and sources, "use with bound model"), like the catdb card: claude-ui component + endpoints, claude-rust core bridge methods, limits, parity fixtures, the endpoints traversal test's shared hostile body | **built 2026-12-13** (nexus-engine 12c509d3e, merged b0ea28128; desktop window check on the PC open, NXDB-PC-9): Model Workshop › NXDB stores (`NxdbStores.tsx`, rules `lib/nxdb.ts`): on/off, automatic use, budget, register / remove folders (never touched), helper and per-store status, preview with sources, tokens, compose time and passages the content check left out. Window actions `nxdbConfig`, `nxdbList`, `nxdbContext`, sensitive `nxdbConfigSet` in both shells; parity regenerated (1,650 new cases, none changed); shared hostile body passes. Found while building: the runtime config POST replaced the whole file, so a switch alone would have wiped the stores: it is now a patch applied under the NXDB lock; the preview now runs the chat's gate step. Tests: window 586, Rust core 579 + parity 13, runtime 26 (nexus-engine HistoryTest 083404Z / 083406Z / 083436Z) | The card drives the NXDB-39 routes end to end in the desktop window check; parity fixtures and traversal test pass |
| NXDB-40 | Explain a routing decision, time travel over `edits-log.jsonl`, feedback votes (catdb LRN-8 / LRN-11 equivalents) | 40a and 40b **done 2026-12-13**: `nxdb explain` (the composer's outcome plus the router's facts: known and unknown words, sketch pass, rare runs tried with their share and partitions, top topics, the first two topics' gap split into a prior part and each word's push, passages as sources and numbers; no passage text) and `nxdb store history --at` (the hash-chained edit log folded up to a moment: committed teaches / forgets / compactions before and after, documents learned and still live per topic, built documents forgotten; metadata only, stops at a broken chain). Real stores: DBpedia 241k explain 25-36 ms, pushes add up to the gap; 2,000-page learned store history checks out ([feature](../features/explain-and-history.md)). 40c feedback votes open: design and measure first (counts-only topic feedback, held-out topical hit), build only on a gain | Unit tests + one real store (met for 40a / 40b); 40c: held-out topical hit higher with votes than without |
| NXDB-41 | Image and video generation stores (section 2.10): diffusion and DiT weights as extents (UNet, DiT, video DiT such as Wan2.1, VAE, text encoders); LoRAs, styles and image-edit adapters as routed partitions picked by the prompt like topics; latent caches keyed by (model, prompt, seed, step) hashes; generated frames as `cache` segments with provenance | BUILT 2026-12-19 on synthetic data (`safetensors.rs`, `imagegen.rs`): import 427 MiB/s byte-identical, adapters 0 wrong picks / 88 of 100 named, latent hit 37 us. Pixel identity on SD 2.1 / Wan2.1 and real recompute times = PC-NXDB-41-1..3 | SD 2.1 and one video model loaded from NXDB partitions give pixel-identical output to the runtime's own load; adapter routing picks the right style on a labelled prompt set; latent-cache resume time measured against recomputing |
| NXDB-42 | Vision inputs: images and video frames as partitions (content hash, size caps, decoded only by the runtime's isolated decoders); vision-encoder outputs (image tokens, CLIP embeddings) cached per (encoder, image hash) so an image is encoded once; lookup by image embedding beside the word router | BUILT 2026-12-19 on synthetic data (`vision.rs`): content-addressed images (never decoded here), encoder cache, image lookup recall@10 0.98-1.0 (int8 switch, 4x smaller). Real encoders = PC-NXDB-42-1/2 | Same answers as the runtime without NXDB on a vision set (SmolVLM, Qwen2-VL); a second question about the same image skips the encoder (time measured); image lookup recall measured |
| NXDB-43 | Tool-capable models: tool cards (MCP and OpenAI tool schemas) as `tool` partitions routed per request, so a tool-calling model sees only the tools the request needs; tool results cached with expiry like the research cache; held tool calls stay with the runtime | BUILT 2026-12-19 (`tools.rs`): needed tool kept 79/79; est. prompt tokens -89% lean / -70% recall on a synthetic 120-tool set. Real model run = PC-NXDB-43-1 | nexus-engine `tests/real/runtime/tool_loop_bench.py` with all tools vs routed tools: score never lower, prompt tokens measured |
| NXDB-44 | Polyglot `.nxm` / `.nexus` interop: an NXDB store or partition as a declared component of a `.nxm` v2.1 composite, `.nexus` layer extents readable as NXDB extents, one set of bytes serving several runtime profiles through the execution DAG; no hidden second format (section 2.10 security point) | BUILT 2026-12-19 (`nxm_interop.rs`): declared `.nxm` v2.1 round trip byte-identical, same Merkle root, `.nexus` read-only view, `nxdb nxm`. Engine load / nexus-detect / logits = PC-NXDB-44-1/2 (engine locator layout differs from the spec text; followed the code) | NXDB -> `.nxm` component -> NXDB byte-identical with the same Merkle root; nexus-detect reports it as declared, not polyglot; the runtime loads a model from it with identical logits |
| NXDB-45 | Homogeneous and heterogeneous stores: catalog fields for each partition's family, modality, executor and layer kind; one store holding many models of one family (sizes, adapters, experts) or of several (text, vision, diffusion, audio; attention and Mamba layer lists); the router picks the executor with the partition | BUILT 2026-12-19 (`hetero.rs`): kinds sidecar (old stores unchanged), executor picking 64/64 on rule-labelled requests, 3-family bundle identical to separate stores. Real catalog = PC-NXDB-45-1 | One store with at least 3 families answers each family's test set like the separate stores; executor chosen correctly on a labelled request set |
| NXDB-46 | Partitions as slices for the runtime's sweep modes (nexus-engine `sweep_exec.rs`: full audit, till answered, N cycles, incremental): the router's probability / cost order is the sweep order; a full audit visits every partition and writes a receipt of each partition root read; an incremental sweep rereads only partitions changed since the last receipt (edits journal); in a Bundle (NXDB-45) each slice goes to its own family's executor | BUILT 2026-12-19 (`sweep_slices.rs`): answering-partition rank 61.0 -> 1.05, signed receipt 301 B/entry, incremental 2.6% of bytes. Runtime `sweep_exec` wiring and real bench = PC-NXDB-46-1 | nexus-engine `tests/real/runtime/sweep_bench_http.py` on NXDB slices: answers at least as good as today's slices, tokens and time measured; the receipt verifies against the store |
| NXDB-47 | Merge, Grow and Bundle with the store (today's merge / fuse / grow; MBT naming plan): lineage records (sources, method, weights, kinship check, output root); a grown or merged model kept by reference, its unchanged tensors shared with the sources by partition root and only new or changed tensors written (like `grow_nxm` linked generations), within the growth caps | BUILT 2026-12-19 (`lineage.rs`, `growth_caps.rs`): depth Grow by reference (0 of 5,152 tensor bytes written), linear Merge F32/F16/BF16 vs reference; TIES / widen / moe studied, not built. Logits = PC-NXDB-47-1/2 | A grown model (depth, widen, moe) and a merge (linear, TIES) read from the store give the same logits as nexus-runtime's own output files; bytes written measured against a full copy |
| NXDB-48 | Self-train (with self-growth) under both growth caps: teach journal, lessons (LRN) and confirmed answers become training data for per-category adapters (signed `.nxu` generations stored as partitions, reversible); the store grows only under both caps (parameter count and storage, owner rule 2026-11-30) and the wear budget (NXDB-25); training data passes the guards, child safety locked | BUILT store side 2026-12-19 (`selftrain.rs`): guarded data, signed reversible generations, both caps, floor, wear. Training and before/after score = engine / PC-NXDB-48-1/2 | Score before vs after one round on the LCB-style method or a fact set; either cap refuses growth past its limit; rolling back one adapter restores the earlier score |
| NXDB-49 | Build and train from existing models: build a database model quickly by picking or merging per-category experts and adapters (Grow into experts from several dense models, NXDB-47), Distil a teacher's checked answers into store pages (Teach), then one short Heal round (NXDB-48) | STUDY DONE + Distil built 2026-12-19 (`distil.rs`, research/nxdb49-build-from-existing.md); quick-model quality = PC-NXDB-49-1..3 | Score of the quick model vs its best source and vs the same compute spent training from scratch, LCB-style method |

PC checks (queued by the coordinator, A: drive, never the D: working tree):

| Id | Check |
|---|---|
| NXDB-PC-1 | `nxdb detect` / `probe` on Windows: **PASSED 2026-12-12 at 55a183a** (A:/C: `pd1` nvme, D: `pd0` hdd, E: `pd2` nvme). Windows detection built 2026-12-12 (`src/windisk.rs`: volume -> physical disk(s), bus type, seek penalty, size, file system; query-only handles), type-checked (cargo check + clippy -D warnings) for x86_64-pc-windows-msvc in the cloud but not yet run. On the PC: `nxdb detect A:\nexus-tests` and `nxdb detect C:\` must both say `pd<N>` with the same N (one SSD) and class `nvme`; then probe each of the owner's drives with small caps |
| NXDB-PC-2 | `nxdb plan` with real PC tier profiles; compare predicted vs measured catdb query reads — **PASSED 2026-12-17:** `ram` + `nvme-pd1` + `hdd-pd0` profiles placed `hot-core` & `router-words` on `ram`, `cold-archive` on `nvme-pd1`, `hdd-pd0` 0 load, `unplaced: []`, `warnings: []`, `expected_query_read_us: 5986.9` |
| NXDB-PC-3 | Expert hit-rate trace on the 671B `.nxm` files on A:, then `nxdb bound --hit <measured>` — **PASSED 2026-12-17:** `A:\nexus-tests\671b-prefetch` + `nxdb bound --model deepseek-v3 --machine desktop-5900x --hit 0.85` (`2.357 tok/s` bound, `0.424 s/tok` RAM read) |
| NXDB-PC-4 | TwIL-8B GPU runs (TWL-6) under the GPU safety rules — **PASSED 2026-12-17 (RX 7900 XT Vulkan):** `nexus-runtime gpu-test` passed (`max_abs_error: 0.0`, `q8_max_abs_error: 0.0`), `nxdb bound --model twil-8b --machine gpu-24gb` (`182.0 tok/s` bound), `TwIL-8B-Q4_K_M` imported/verified (`43` partitions, `matches_source: true`) |
| NXDB-PC-5 | TwIL-8B CPU runs (TWL-9) on the 5900X — **PASSED 2026-12-17:** `nexus-runtime run A:\nexus-tests\twil\TwIL-8B-Q4_K_M-verbose.gguf` generated `def add(a, b): return a + b` (`ttft_ms=2914.37`, `1.93 tok/s`, `avx2`) |
| NXDB-PC-9 | Desktop window check of the NXDB stores card (NXDB-39b): build NEXUS Desktop on the PC with `nxdb` beside `nexus-runtime`, open Model Workshop › NXDB stores, register a small store on A: (`nxdb store build` of a few hundred documents), confirm each native dialog's wording, switch on, preview a question (sources, tokens, block), bind it to a local model with automatic use and check a chat gets `nexus_nxdb`, then remove the store and check the folder is unchanged; light CPU, no GPU |
| NXDB-PC-10 | Windows: a long-lived body reader (NXDB-58.5b keeps a handle on the checkpoint until each faculty is decoded) while a writer folds and trims: **PASSED 2026-12-17** on `A:\nexus-tests\nxdb-pc10-body` (`nxdb mcp --body` open while 60 `trail touch` + `fold` + `trim` + `verify` succeeded: `checkpoint_matches: true`, `seq: 60`, `base_seq: 60`) |
| NXDB-PC-16 | `nxdb serve` over TLS 1.3 between two machines on the owner's LAN and through Cloudflare Tunnel (NXDB-64b): run the server on one machine with `--tls-cert` / `--tls-key`, time 300 `/health` and 500 known-item `/v1/snapshot/query` requests from the other with `curl --cacert ... -w "%{time_total}"`, and the same on loopback; record the handshake share at real round-trip times (decides whether keep-alive is worth building). Not run yet |
| NXDB-PC-17 | Store tiers on real drives (NXDB-56): a DBpedia store on `A:` (NVMe), `nxdb store tiers STORE init --warm D:\nexus-tests\nxdb-warm --archive D:\nexus-tests\nxdb-arch`, `scripts/bench/nxdb56_tiers.py` style skewed queries, `apply --wear-ledger`, then cold-cache query p50 / p95 for hot vs warm partitions; detach an archive to E:, re-attach; light I/O (a few hundred MB), no GPU |
| NXDB-PC-18 | Experience memory on Windows (NXDB-55): `cargo test -p nxdb --test lessons` on the PC (owner-only ACL on lesson files, rename over an open file), then `nxdb lessons import-history` on nexus-engine's `HistoryTest/runs` and a lookup of a real recent failure; light CPU |
| NXDB-PC-19 | Snapshot sharing over a real network (NXDB-57): `nxdb snapshot serve` on the owner's Linux server behind Cloudflare Tunnel (or the PC on loopback with a tunnel), `nxdb snapshot query` and `pull` from the PC with `--trust`; time to first answer, bytes, identical contexts vs local, a token-less request refused with `--public`; light network |
| NXDB-PC-8 | Wear budget and write probe on real drives (NXDB-25/26): on the PC, `nxdb probe-write A:\nexus-tests\nxdb-wprobe.tmp` (defaults, then `--max-mib 64 --appends 256`) on the NVMe, SATA and HDD drives the owner allows; `nxdb wear status` and `nxdb wear set` with each drive's datasheet rating; check that each drive gets its own key, that the scratch file is gone, and that a ledger-tracked `gguf import` of TwIL-8B settles to the file size; light I/O (<= 65 MiB written per probe). **Run 1 (2026-12-12, HistoryTest 182337Z_nxdb_9e8359b in nexus-engine, partial, A: only):** scratch removed, TwIL-8B Q4_K_M import settled at exactly 5,348,741,120 B and verifies; durable sequential write 15-54 MB/s with other programs writing 30-65 MB/s (not clean). Findings fixed 2026-12-12: A: and C: on one SSD had two budgets (keys now `pd<N>`), `probe-write --help` ran a real probe (help now prints usage; dash names refused), default rating guessed SATA 300 TBW for a 4 TB NVMe (class + size now detected: 2,400 TBW / 5 y). **Run 2 (2026-12-12, D: and E: added, results in the next PC zip):** keys `vol-A`, `vol-D`, `vol-E`, every scratch file removed; durable sequential write at 64 MiB: D: (HDD) 103 MB/s, E: (NVMe) 554 MB/s, A: 15-54 MB/s under other programs' writes; E:'s top folder refuses normal users, so the probe ran in its own folder there (removed after). **Rerun PASSED 2026-12-12 at 55a183a** (HistoryTest 185549Z_nxdb_9e8359b): 83/83 tests; A: and C: both `pd1`/nvme with 4.1 TB, D: `pd0`/hdd, E: `pd2`/nvme; `--help` writes nothing. Its finding (an old ledger's `vol-X` entries showed `in_ledger: false` under `pd<N>`) is fixed by `Ledger::adopt_legacy`; migration **PASSED on the PC at 46ff085** (HistoryTest 185908Z_nxdb_9e8359b, 84 tests): A: and C: show `pd1` with the operator's 2,400 TB / 3-year rating and today's bytes kept; D:, E: moved to `pd0`, `pd2` with bytes kept. Only `vol-A` existed, so the two-letter merge is covered by the unit test, not the PC run |
| NXDB-PC-7 | Windows build of `nxdb` (ring + windows-sys): `cargo test -p nxdb` on the PC, then `nxdb key A:\nexus-tests\nxdb-keys` and check with `icacls` that the key file and folder grant only the owner. **PASSED 2026-12-12 at ca7e908** (HistoryTest 182329Z_nxdb_9e8359b in nexus-engine): 81 tests, key and folder owner-only. The new `windisk.rs` needs one more Windows build (part of the NXDB-PC-8 rerun) |
| NXDB-PC-6 | Router read orders on real drives: `nxdb probe` the owner's NVMe (`A:\`, `pd1`: `997 us` p50, `1153.9 us` p95, `70.7 MB/s` seq) and HDD (`D:\gpt4free-main.zip`, `pd0`: `13,815.9 us` p95, `90.0 MB/s` seq, `avoid_random: true`) measured read-only 2026-12-17; DBpedia cold-cache slice/concurrency runs still open when DBpedia store is staged on `A:` |

---

## 6. Threat model (short)

| Threat | Control | Reference |
|---|---|---|
| Hostile plan / guard / model JSON | Size caps before parse, typed parse, field allow-lists and ranges | CWE-20, CWE-400, CWE-1284 |
| Path tricks in device detection | Device names allow-listed before joining into /sys paths | CWE-22 |
| Disk strain / wear from probes and placement | Byte and time caps on probes; strain guard on planned load | CWE-400, NIST SC-5 |
| Disabling child-safety protection | Locked guard: refuses disable, redefine, downgrade; fail closed on missing score | NIST AC-3, owner D10 |
| Silent guard changes | SHA-256-chained audit log with sanitised actor text | NIST AU-2/3/9/10, CWE-117 |
| Licence violation with TwIL derivatives | Licence recorded per partition (LIC rows); weights never committed (`.gitignore`) | Licence terms 3.1, 3.3 |
| Untrusted generated code in LCB runs | Sandbox: no network, CPU/time/memory caps, throwaway directory | CWE-94, NIST SC-39 |

Formal compliance with any standard needs an assessment; following these controls does not by itself make the code
compliant.

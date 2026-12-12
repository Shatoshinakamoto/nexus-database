# 06. Formats: weights, adapters, datasets, indexes and caches

2026-12-12, second pass. The prompt asks NXDB to cover "all LLM model kinds, their dataset and stored formats, what
they store, how they process and pull". The first pass only covered model families.

**Weight formats are already mapped in depth** in nexus-engine
[`docs/roadmap/universal-nxm/02-model-format-landscape.md`](https://github.com/Shatoshinakamoto/nexus-engine/blob/main/docs/roadmap/universal-nxm/02-model-format-landscape.md).
That page covers byte signatures, safety classes and support tiers for about 40 formats, including GGUF, safetensors,
`.nxm`, ONNX, PyTorch pickle and TensorRT. This page reuses its two scales instead of making new ones:

* **Safety class.** S0 is data only. S1 is data plus a graph an interpreter runs. S2 can run code when loaded.
* **Support tier.** T1 native, T2 passthrough to an isolated backend, T3 inspect only, T4 refuse and explain.

What was missing is everything around the weights. A database built for LLMs stores far more adapters, datasets,
indexes and caches than weights.

## 1. Adapters and steering files

| Format | What it holds | Class | NXDB partition kind | Notes |
|---|---|---|---|---|
| LoRA / PEFT in safetensors | low-rank deltas per layer + `adapter_config.json` | S0 | `extent` + a small `table` row (base model hash, rank, target modules) | Routable per category: the plan's "adapters around a dense model" |
| GGUF LoRA | the same, GGUF-typed | S0 | `extent` | llama.cpp format |
| PEFT in `.bin` (pickle) | the same, pickled | **S2** | refused (T4), convert route only | Same rule as pickled weights |
| Control / steering vectors (GGUF `control_vector`, repeng-style) | one vector per layer | S0 | `vectors` | The basis for runtime topic toggles: see [09](09-safety-guards.md) |
| BitDelta-style 1-bit deltas | sign bits + scales | S0 | `extent` | RTM-11 lab measured KL 0.055 per-row fitted |

## 2. Dataset formats

| Format | Layout | Class | How NXDB reads it | Notes |
|---|---|---|---|---|
| JSONL / JSON | rows as text | S0 | streamed with a line cap, typed parse | LiveCodeBench, most eval sets |
| Parquet | columnar, compressed pages, footer metadata | S0 (complex parser) | through DuckDB in nexus-federation (CAP-263), never a new parser | Hugging Face's default storage |
| Arrow IPC / Feather | columnar, zero-copy | S0 | `arrow` crate `ipc` only (already pinned in nexus-federation) | Best for mmap |
| Lance | columnar with vector indexes and versions | S0 | study only | Closest existing format to an LLM database; no new dependency unless a benchmark shows a gain (DBA-0 benchmark left LanceDB out of the embedded runtime) |
| WebDataset tar shards | one sample per file group, sequential tar | S0, but tar paths are hostile | sequential read; member names validated (no `..`, no absolute paths, CWE-22) | **Best fit for HDD**: built for sequential streaming |
| MosaicML MDS, TFRecord | sequential shards with an index | S0 | sequential read | Same HDD advantage |
| HF `datasets` cache (Arrow files + scripts) | Arrow plus an optional loading script | **S2 if a script is present** | Arrow files only; never run the script | Script-based datasets are deprecated on the Hub for this reason |
| CSV / TSV | text | S0 | DuckDB | |
| Lean / mathlib sources | `.lean` text files, ~175k files, ~62 GB | S0 | text partitions per module namespace | Row NXDB-21 |
| LiveCodeBench private tests | base64(zlib(pickle(JSON string))) | **S2 wrapper** around S0 data | `scripts/lcb/nexus_lcb.py` opcode allow-list + no-globals unpickler | Built today; see the LiveCodeBench method page in nexus-engine |

## 3. Index formats

| Index | What it is | Medium it suits | NEXUS today | NXDB stance |
|---|---|---|---|---|
| SQLite FTS5 | inverted index inside SQLite | any; small random reads | catdb routed context | keep; one file per category measured 12x faster routed (DBA-2) |
| Tantivy | Lucene-style segments | NVMe, sequential merges | DBA-3 re-measure | candidate `postings` segment writer |
| HNSW (graph) | small-world proximity graph | **RAM**: many random hops | catdb vectors | in RAM tier only; the planner marks it random-access |
| IVF-PQ / product quantisation | coarse clusters + compressed codes | NVMe: read a few cluster lists | none | candidate `vectors` segment for big stores |
| DiskANN-style graph on SSD | graph laid out for few SSD reads per query | **NVMe / SSD** | none | the right design for large vector stores on low-RAM machines; study row |
| FAISS index files | binary index dump | any | none | **S0 with an unsafe native parser**: only read files NEXUS wrote itself; signed packs otherwise |
| Bloom / cuckoo filters | "is this key maybe here" bits | RAM | catdb lesson ids | cheap pre-check before any HDD read: see [08](08-math-and-cs.md) |
| Learned index (RMI) | a tiny model that predicts a key's position | RAM | none | NXDB-24 |

## 4. Caches

| Cache | What it holds | Size | NXDB stance |
|---|---|---|---|
| Prompt / prefix KV cache | attention keys and values per token | about 0.16 MB per token for an 8B GQA model in fp16 (TwIL: 40 layers x 8 KV heads x 128 x 2 x 2 bytes) | KV page partitions keyed by (model hash, prefix hash); see [03](03-storage-for-compute.md) |
| Recurrent state snapshots | SSM / RWKV state | fixed, a few MB, independent of length | NXDB-28 |
| Answer / memo cache | exact or normalised prompt to answer | small | first tier of the focal path; guard decisions are cached with it (a cached answer is re-checked if the guard set changed) |
| Embedding cache | text hash to vector | 1.5-6 KB per entry | `vectors` |
| Expert residency | which MoE experts stay in RAM | n/a | RTM-9 residency budget; NXDB-11 placement |

## 5. Rules carried into NXDB

1. Every imported file is sniffed by bytes and classed S0/S1/S2 with the existing nexus-detect logic before any
   parse. S2 is never loaded, only converted through an isolated path or refused.
2. Every partition records its source format, the source file's SHA-256 and its licence (LIC rows). A partition
   with an unknown licence is stored but not shared (network layer).
3. Formats with a sequential layout (tar shards, Parquet row groups, WebDataset) are the ones the planner may place
   on HDD. Formats needing random access (HNSW, FTS5 with small pages) are pinned to RAM or NVMe. The
   `AccessPattern` field in `nxdb plan` already carries this.

## 6. For catdb today

* catdb imports JSONL and plain text. Adding Parquet and Arrow through the DuckDB path already in nexus-federation
  costs no new dependency.
* The catdb research cache can use a Bloom filter per category file to skip opening files that cannot hold a key.
  This matters most on HDD.

# 01. Every ask in "Database LLM.txt", and where it is answered

2026-12-12, second pass. The owner asked for the prompt to be read again in full, item by item, looking for
anything the first pass missed. Each row is one ask from the prompt, in the prompt's order, with where it is now
answered and what the first pass had missed.

| # | Ask (owner's words, shortened) | First pass | Second pass |
|---|---|---|---|
| 1 | Split category DB files showed gains; make them the main focal point and structure | Plan section 1.1, 2.2 | Unchanged; [02](02-nexus-engine-capability-map.md) shows how every NEXUS part plugs in |
| 2 | "True more neural-like and immediate query of massive datasets and massive numbers of DB files" | Plan 2.4 (router) | [07](07-brain-and-nature.md): hippocampal indexing, small-world graphs, complementary learning systems as concrete designs |
| 3 | Make 671B safetensors models "virtually immediate even on lower-end devices" via distributed small files | Plan 1.2: not possible by layout alone | **Missed:** the ways compute *can* be traded for storage (memoized answers, activation-sparse dense FFNs, PowerInfer hot/cold neurons, LLM-in-a-flash bundling, learned indexes). See [03](03-storage-for-compute.md). Still not instant for open-ended generation, but much more is cacheable than pass 1 said |
| 4 | Adapt to filesystem type and capability: NVMe, SSD, HDD, **read and write** speeds | Read speeds only | **Missed:** filesystem *type* (ext4, NTFS, btrfs, ZFS, exFAT, network) and *write* behaviour (endurance, write amplification, journaling). Code now records the filesystem type. See [04](04-filesystems-and-writes.md) |
| 5 | Follow NEXUS safety guards and strain reduction | Strain guard in planner | [04](04-filesystems-and-writes.md) adds write-wear budgets tied to the DRV drive safeguards |
| 6 | Fixed, focal, precise one-shot execution with far fewer weights and computations than brute-force models | Plan 2.6 | [03](03-storage-for-compute.md) and [05](05-model-families.md): recursive tiny models, early exit, mixture-of-depths, memory layers give the "fewer weights" path real evidence |
| 7 | Route and pull from huge datasets simultaneously | Plan 2.4, 2.9 | [08](08-math-and-cs.md): concurrent query scheduling (buffer pool, shared scans), consistent hashing across drives and peers |
| 8 | Use the math/science breakthrough | Plan 1.3 (status only) | [08](08-math-and-cs.md) section 4: what a verified-proof corpus and proof-carrying answers give NXDB today |
| 9 | Nervous system / lightning hierarchy, most optimal path | Plan 2.4 table | [07](07-brain-and-nature.md): constructal law, Murray's law, stepped leaders, myelination, pruning, each mapped to a mechanism and a test |
| 10 | A whole new database architecture without the limits of existing ones, but capturing **everything** nexus-engine is and was | Mentioned | **Missed:** a full capability map. See [02](02-nexus-engine-capability-map.md) |
| 11 | For all LLM model kinds, their dataset and stored formats, what they store, how they process and pull | Plan 2.5 (families) | **Missed:** formats. See [06](06-formats.md) (weights, adapters, datasets, indexes, caches) |
| 12 | MCP tools and other tools natively supported | Plan 2.7 | [10](10-link-groups.md): what each tool group needs from storage; tool decisions stay with the tools thread (NTI) |
| 13 | Make the existing catdb runtime better too, with many DBs handled concurrently | Not separated | Each perspective page ends with "for catdb today" items |
| 14 | References: Mamba, spatial graphs, ternary, ONNX, brute-force, precision, agentic, cogentic, swarming (multi-concurrency), any others | Plan 2.5 | [05](05-model-families.md) covers about 30 families, including newer ones the prompt did not name |
| 15 | Safety guards: easy to define, trainable, API on/off, better than weight-edited "uncensored" models | Built (NXDB-9) | [09](09-safety-guards.md): training loop, guard models (Granite Guardian, Llama Guard class), measured refusal maps, runtime steering toggles, and one decision for the owner |
| 16 | Convert existing datasets / model files, **detect their safeguards**, give topic toggles | Measurement row only | [09](09-safety-guards.md) section 3: detection at four levels (card, data, behaviour, representation) |
| 17 | All known science, math, CS, advanced math; models down to diffusion, audio, "jev" models | Plan 3 (table) | [05](05-model-families.md), [08](08-math-and-cs.md); "jev" checked in [05](05-model-families.md) |
| 18 | AI, sentience, brain science, medical science as inspiration; foundation of the future with lower compute than thought possible | Partly | [07](07-brain-and-nature.md), with an honest note on what "sentient" can and cannot mean for software |
| 19 | The LLM debate: what is worth noting | Not covered | **Missed.** See [11](11-debate-lessons.md) |
| 20 | Every link in both lists, for the new DB and the existing catdb | Delegated to tools thread | [10](10-link-groups.md): database view of every group |
| 21 | Convert TwIL-8B into the current runtime and the new format, same scores, HF-grade tests | TWL rows | [12](12-twil-8b-deep.md): variants, per-benchmark harnesses, a thinking-template gap found, `.dbrt` parity run |
| 22 | Extensive tests, CPU and GPU | TWL-6, TWL-9 | [12](12-twil-8b-deep.md): run budget per machine |
| 23 | LiveCodeBench vs Opus 5.5; improve toward it; match 81.6 vs Opus 4.8 87.8 | TWL-7, TWL-8 | [12](12-twil-8b-deep.md): what is comparable and what is not |

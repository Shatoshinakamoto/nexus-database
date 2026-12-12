# 07. Brain, nervous system and nature: designs worth taking, and how to test them

2026-12-12, second pass. The prompt asks for "true more neural-like and immediate query", a "nervous system /
lightning" hierarchy, and brain and medical science "for inspiration", with "sentient being capabilities". Each
row below takes one established finding, says what it maps to in NXDB, and names the measurement that decides
whether it stays. Per the owner's rule (2026-12-06), only what measures better gets built.

## 1. Memory systems

| Finding (established science) | What it means | NXDB mechanism | Test |
|---|---|---|---|
| **Hippocampal indexing theory** (Teyler and DiScenna, 1986): the hippocampus stores a small index pointing at cortical traces, not the memories themselves | A small, fast index addresses a large slow store | The L2 catalog is the "hippocampus": a small RAM-resident index of partition ids, summaries and Bloom filters. Partitions on NVMe/HDD are the "cortex" | Catalog size per TB of partitions; queries answered without touching a partition that was not needed |
| **Complementary learning systems** (McClelland, McNaughton and O'Reilly, 1995): fast episodic learning plus slow consolidation into the general network, to avoid catastrophic interference | Learn new facts fast in a separate store; fold them into the main store slowly and carefully | New facts land in a small "episodic" partition (catdb teach, LRN lessons). A background job consolidates them into category partitions only after they are confirmed or used N times | Interference test: accuracy on old questions before and after adding new facts |
| **Sleep consolidation and replay** | Replay recent memories offline, keep what matters, drop noise | Idle-time compaction: re-cluster partitions, merge small ones, summarise, drop expired. LRN already clears raw errors after learning; this generalises it. Must respect the drive wear budget ([04](04-filesystems-and-writes.md)) | Store size and recall before vs after compaction |
| **Forgetting curve / spacing** | Memories decay unless reused | Heat in the placement planner decays over time; cold partitions move down a tier | Placement churn vs hit rate |
| **Reconsolidation**: recalled memories become editable for a while | Every read is a chance to correct | When a partition is used and the answer is marked wrong, the partition is flagged for review (links to LRN feedback) | Error rate per partition over time |

## 2. Wiring

| Finding | What it means | NXDB mechanism | Test |
|---|---|---|---|
| **Small-world networks** (Watts and Strogatz, 1998): mostly local links plus a few long-range ones give short paths | Few hops to anything | Category graph with a few cross-links; HNSW is a small-world graph by design | Mean hops from query to answer partition |
| **Constructal law** (Bejan, 1996): flow systems evolve to give easier access to what flows | Tree-shaped branching where the flow is | The router's tree should follow query traffic: split heavy branches, merge empty ones | Routing cost per query as the tree adapts |
| **Murray's law** (1926): vessel radius cubed at a branch is conserved, minimising transport plus upkeep cost | Size each branch by the flow it carries, not evenly | Give each branch a read budget proportional to its traffic share; cap total "upkeep" (RAM) | Same accuracy at a lower total read budget |
| **Lightning stepped leader**: many short exploratory steps, one wins and becomes the return stroke | Explore several branches cheaply, then commit to one fully | Beam search in the router: score k branches with cheap signals (Bloom, summary embedding), commit to the best one or two (NXDB-5) | Recall at a fixed read budget vs single-path routing |
| **Myelination**: frequently used axons get insulated and conduct faster | Speed up the paths that are used most | Hot routes get cached shortcuts (direct query-pattern to partition links) and their partitions move up a tier | Latency of the top 10 % query patterns |
| **Synaptic pruning** | Remove unused connections | Drop cross-links and shortcuts that are never taken | Index size vs recall |
| **Sparse coding**: only a small share of neurons fire at once | Activate little per input | Activation-sparse FFNs and MoE ([03](03-storage-for-compute.md), [05](05-model-families.md)) | Active parameters per token at equal quality |
| **Predictive coding**: the brain predicts input and processes mainly the error | Spend compute on what is surprising | Answer cache and speculation: cheap prediction first, full model only on mismatch (escalate once, NXDB-7) | Share of queries answered by the cheap path at equal accuracy |

## 3. Protection

| Finding | NXDB mechanism |
|---|---|
| **Blood-brain barrier**: a selective barrier decides what reaches the brain | Guards sit **outside** the weights and check what enters and leaves ([09](09-safety-guards.md)) |
| **Immune system**: recognise foreign material, quarantine it, remember it | Imported partitions start quarantined (peer confidence 0.2 in LRN, signed packs, nexus-airlock). A partition that caused a bad answer is remembered and blocked on re-import |
| **Pain / nociception**: a fast signal that stops harm before thought | The locked child-safety guard fails closed before any model runs |
| **Homeostasis**: keep variables in a safe range | Strain guard, wear budget, GPU display-safety rules, size caps |

## 4. Medicine

* **Triage**: decide quickly how much attention a case needs. This is the escalation policy (NXDB-7): small model
  first, larger one only when the verifier says so.
* **Differential diagnosis**: keep several hypotheses and rule them out with cheap tests. This is the beam router
  with Bloom filters as the cheap tests.
* **Evidence grading** (randomised trials above case reports): partitions carry provenance and a confidence that
  depends on where they came from (own, verified, peer).

## 5. An honest note on "sentient"

Nothing in this design, or in any current model, gives software sentience, and no test exists that would show it.
What the design can give is the behaviour people usually mean:

* memory that persists and is corrected;
* attention to what matters;
* fast reflexes for danger;
* learning without forgetting old skills;
* knowing what it does not know: calibrated confidence ([05](05-model-families.md) §1).

Each of these is measurable. Claims beyond that would not be honest.

## 6. New rows

* **NXDB-30, consolidation loop.** An episodic partition is merged into the main partitions after confirmation or
  N uses, on the idle schedule and within the wear budget. Measured with the interference test above.
* The router rows (NXDB-5) take the stepped-leader beam, the Murray read budget and myelinated shortcuts as three
  variants to benchmark against the DBA-1 gate. Only the variants that win are kept.

## 7. For catdb today

* catdb teach/forget already acts as a fast episodic store. The consolidation rule above can run on catdb first,
  before any NXDB store exists.
* Per-category Bloom filters ([06](06-formats.md) §6) are the "cheap tests" of the differential-diagnosis router.

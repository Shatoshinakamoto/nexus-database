# 08. Mathematics and computer science the design rests on

2026-12-12, second pass. The prompt asks to "utilize all the known to date science and math and computer science",
including "existing mathematics and science backing today's database architectures", and to use the math
breakthrough summary. Plan section 3 lists the main results. This page adds the ones the first pass left out and
says where each one is used.

## 1. Cost models: knowing what a query costs before running it

| Result | Statement | Where NXDB uses it |
|---|---|---|
| **External-memory model** (Aggarwal and Vitter, 1988) | Count block transfers between fast and slow memory, not operations. Sorting N items costs about (N/B) log_{M/B}(N/B) transfers | The placement planner's cost is transfers x device cost. Every partition read is a block read, never a byte read |
| **B-trees vs LSM trees** (Bayer and McCreight 1972; O'Neil et al. 1996) | B-trees are optimal for point lookups in that model. LSM trees trade read cost for sequential, batched writes | Read-mostly partitions (weights, indexes) use B-tree / sorted layouts. Write-heavy stores (lessons, ledgers, episodic memory) use log-structured appends, which also suits HDD and limits SSD write amplification ([04](04-filesystems-and-writes.md)) |
| **Roofline model** (Williams, Waterman and Patterson, 2009) | Speed is the minimum of compute peak and bandwidth x arithmetic intensity | `nxdb bound` is a three-level roofline (compute, RAM, storage) |
| **Cost-based optimisation** (Selinger et al., System R, 1979) | Pick the cheapest plan from statistics | The router picks branches by expected cost from partition statistics (size, heat, tier). NXDB-5 |
| **Little's law** | concurrency = throughput x latency | To reach an NVMe drive's rated random IOPS you need many reads in flight. One query at a time leaves most of the drive idle. This is why NXDB-4 (batched async reads) matters more than any layout trick |
| **Elevator / shortest-seek scheduling** | Sorting reads by position cuts HDD seek time | On HDD, NXDB-4 sorts the batch by offset before issuing it |

## 2. Probabilistic structures: cheap "maybe" answers

| Structure | What it answers | Cost | Use |
|---|---|---|---|
| **Bloom filter** (Bloom, 1970) | "is key maybe in this set?" with no false negatives | about 10 bits per key for a 1 % false-positive rate | per-partition pre-check before any read; the router's cheap test ([07](07-brain-and-nature.md)) |
| **Count-Min sketch** (Cormode and Muthukrishnan, 2005) | approximate counts of frequent items | fixed small table | partition heat and query-pattern frequency without storing every query (privacy too: no raw queries kept) |
| **HyperLogLog** (Flajolet et al., 2007) | approximate distinct count | about 1.5 KB for 2 % error | distinct-query and distinct-token counts per partition |
| **MinHash / LSH** (Broder, 1997) | approximate set similarity | small signatures | near-duplicate detection when importing datasets; LRN-10 similar-lesson hints already use Jaccard |
| **Reservoir sampling** | uniform sample of a stream | k items | eval sampling, log sampling |

## 3. Distribution and integrity

| Result | Use |
|---|---|
| **Consistent hashing** (Karger et al., 1997) and **rendezvous hashing** | Assigning partitions to drives and to peers so that adding a drive moves only about 1/n of the data. Applies to the owner's multi-drive PC as much as to swarm peers |
| **CRDTs** (Shapiro et al., 2011) | Merging partition metadata (heat counters, tags) from peers without coordination. Grow-only counters for heat; last-writer-wins only for fields that tolerate it |
| **Merkle trees** (Merkle, 1979) | Already used in signed packs (EMB-14) and lesson bundles (LRN-9). Every NXDB segment gets a Merkle root so a partial read can be verified |
| **Hash chains** | The guard audit log (NXDB-9) is a SHA-256 chain: removing or editing an entry breaks `verify_audit` |

## 4. Information theory

* **Entropy bound**: no lossless compression beats the entropy of the source. Model weights at Q4 are close to
  their entropy. The NXWP weight codec measured only small gains on real weights (arena AR rows). Storage tricks
  cannot shrink weights much further without changing the model.
* **Rate-distortion**: lossy compression (quantisation) trades bits for error. The right measure is the model's own
  quality (perplexity, KL divergence, LiveCodeBench), never only bits.
* **Zipf's law**: access to knowledge is heavily skewed. The sample plan in the main plan uses Zipf heat. Caching
  only works because of this skew, so NXDB must measure the real skew (NXDB-PC-2) instead of assuming it.

## 5. What the math news actually offers

Plan section 1.3 records the status of the claims:

* The Aug 2026 zeta-zero bound is verified in Lean.
* Alpöge's proof (2026-11-20) covers RH and GRH for Dirichlet L-functions only. It passed several independent Lean
  kernels and is not peer reviewed. Incomplete human-readable expositions exist (arXiv:2612.09198). Source: the tools
  thread's primary-source page, nexus-engine `docs/research/nti-items/03-math-results.md`.
* The abc / Vojta announcement has Lean statements with `sorry` only, so it is unproven.

None of them changes the complexity of any database operation: storage bandwidth, latency and FLOPs are the
limits. What they do offer:

1. **A large, verified, structured dataset.** The Lean corpus (about 175k files, about 62 GB) is the best real test
   for NXDB-21. Every statement has a name, dependencies (a graph), and a machine check. Routing quality can be
   scored exactly: did the router fetch the lemmas the proof actually uses?
2. **Proof-carrying answers.** For questions that can be stated formally, the answer comes with a proof that a
   small checker verifies. The checker is trusted; the model is not. This is the verifier slot of the focal path
   (NXDB-7) in its strongest form. NEXUS Domain X proof receipts are the existing hook.
3. **A lesson in honesty.** The same week produced one verified result, one checked-but-unreviewed claim and one
   unproven announcement. NXDB's provenance fields (verified, own, peer, unverified) exist for exactly this.

## 6. New rows

* **NXDB-31, sketches in the catalog**: a Bloom filter and a Count-Min sketch per partition, rebuilt on compaction.
  Measure reads skipped and the cost in bytes.
* **NXDB-4** gains two concrete targets: queue depth tuned by Little's law per device class, and offset-sorted
  batches on HDD.

## 7. For catdb today

* The catdb route already scores categories. Adding the expected read cost (size x tier) to the score turns it into
  a small cost-based optimiser.
* Heat counters for catdb categories can be Count-Min sketches, so no raw query text is kept (privacy, CWE-359).

# Optional NEXUS Workflow Storage Adapter

**Status:** evaluation proposal, not built. NEXUS Engine's runtime uses NXDB for chat context, model folders and embodied bodies, but no workflow storage uses it.

## Candidate use

Evaluate NXDB as an optional backend for durable workflow artifacts, event partitions, and retrieval-heavy research data. Keep transactional job state and authorization decisions in the established NEXUS trusted state store until parity and failure-mode review prove an alternative safe.

## Requirements before adoption

- Tenant/project isolation enforced in storage queries and filesystem layout.
- Atomic commit semantics for state transitions and artifact metadata.
- Content integrity hashes and provenance for imported artifacts.
- Explicit retention, deletion, backup, and recovery behavior.
- Bounded probes and resource caps; storage placement must not starve inference.
- Crash consistency and concurrent-writer tests across supported filesystems.
- No secrets in indexes, embeddings, filenames, or diagnostics.

## Evaluation sequence

1. Define storage adapter interface in NEXUS Engine, not inside NXDB.
2. Benchmark SQLite baseline versus NXDB using representative job/event/artifact workloads.
3. Test crash recovery, corruption, partial writes, disk-full, permission denial, and concurrent access.
4. Measure p50/p95 latency, throughput, memory, disk amplification, and CPU.
5. Adopt only if measurable benefit does not weaken transactional guarantees.

Reference: [NEXUS shared workflow contract](https://github.com/Shatoshinakamoto/nexus-engine/blob/main/docs/research/cross-project-agent-workflows-and-world-models.md).

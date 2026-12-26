# nexus-database (NXDB)

An open-source, LLM-oriented database architecture for NEXUS Engine: many small partition files, routed like a
branching nervous system, placed by what each drive can really do (RAM, NVMe, SSD, HDD), read by family executors for
every model kind, with tools exposed over MCP and safety guards that live outside the weights.

Start here: [architecture plan and roadmap](docs/roadmap/NXDB-ARCHITECTURE-PLAN.md) and the [docs index](docs/README.md).

## What works today (`crates/nxdb`)

The `nxdb` command has 48 command groups. The ones below are the entry points; every group and every option is in
[docs/commands/nxdb.md](docs/commands/nxdb.md), and `nxdb help` prints the full list.

| Command group | What it does |
|---|---|
| `nxdb detect` / `probe` / `plan` / `bound` | Drive kind, capped read measurement, partition placement, physics lower bound on tokens per second |
| `nxdb store` | Build, query, teach, forget and compose a categorized store; tiers, snapshots, replicas |
| `nxdb model` / `convert` / `gguf` / `nxm` | Models as verified partition folders; both-way conversion with GGUF, safetensors, `.nxm`, `.nexus`, `.dbrt` |
| `nxdb lineage` | Merge, grow, export and show models built from other models, with score evidence |
| `nxdb body` | Embodied bodies: screen atlas, task ledger, code graph, skills, gaps, sagas, packs, fork |
| `nxdb notebook` / `roles` / `lessons` | Answers from picked sources with checked citations, specialist roles, lessons from failures |
| `nxdb guards` / `safeguards` / `topic-guard` | Definable guards outside the weights; the child-safety guard is locked on |
| `nxdb serve` / `mcp` | The HTTP database server (store, packs, embodied, consensus, votes, witness) and the MCP server |
| `nxdb escalate` / `decide-eval` / `route-calib` | Confidence, escalation policy and routing calibration |
| `nxdb key` / `sign` / `verify` / `snapshot` | Keys, signatures, partition verification, signed read-only snapshots |

```sh
cargo test --locked -p nxdb --tests --examples   # 763 tests, 3 of them measurements that run only when asked
cargo clippy --locked -p nxdb --all-targets -- -D warnings
cargo build --release
target/release/nxdb bound --model deepseek-v3 --machine low-end-laptop
```

NEXUS Engine uses this crate for model folders, chat context, lessons, notebook answers and embodied bodies
(`crates/nexus-nxdb` re-exports it; see the engine's `docs/features/nxdb-model-runtime.md`). Rows marked
**library, nothing calls it yet** in the [plan](docs/roadmap/NXDB-ARCHITECTURE-PLAN.md) are code with unit tests
that no program calls; they are connected only where a benchmark shows a gain.

## Honest limits

Splitting files cannot make needed bytes free. A 671B model is not instant on a laptop (about 0.26 tokens per
second at best); routed retrieval over terabytes is. See [physics bounds](docs/research/nxdb-physics-bounds.md).

## Licence

MIT OR Apache-2.0, same as nexus-engine. Model weights are never stored in this repository; converted models keep
their own licences (TwIL-8B: webAI Non-Commercial License 1.0).


## Optional NEXUS workflow storage evaluation

NXDB is not currently integrated into NEXUS Engine. The evaluation requirements for an optional artifact/event storage adapter are documented in [NEXUS Workflow Storage Adapter](docs/integration/nexus-workflow-storage-adapter.md). Transactional state and authorization remain in the established trusted store unless parity, isolation, and failure-mode tests prove otherwise.

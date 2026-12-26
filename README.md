# nexus-database (NXDB)

An open-source, LLM-oriented database architecture for NEXUS Engine: many small partition files, routed like a
branching nervous system, placed by what each drive can really do (RAM, NVMe, SSD, HDD), read by family executors for
every model kind, with tools exposed over MCP and safety guards that live outside the weights.

Start here: [architecture plan and roadmap](docs/roadmap/NXDB-ARCHITECTURE-PLAN.md) and the [docs index](docs/README.md).

## What works today (`crates/nxdb`, opt-in, not linked into nexus-engine yet)

| Command | What it does |
|---|---|
| `nxdb detect <path>` | Which kind of drive holds a path |
| `nxdb probe <file>` | Gentle, capped measurement of real read speed and latency |
| `nxdb plan <input.json>` | Places partitions on tiers, keeps drives under a load cap |
| `nxdb bound --model M --machine H` | Physics lower bound on tokens per second |
| `nxdb guards check/eval` | Definable guards; child-safety guard locked on |

```sh
cargo test          # 20 unit tests
cargo build --release
target/release/nxdb bound --model deepseek-v3 --machine low-end-laptop
```

## Honest limits

Splitting files cannot make needed bytes free. A 671B model is not instant on a laptop (about 0.26 tokens per
second at best); routed retrieval over terabytes is. See [physics bounds](docs/research/nxdb-physics-bounds.md).

## Licence

MIT OR Apache-2.0, same as nexus-engine. Model weights are never stored in this repository; converted models keep
their own licences (TwIL-8B: webAI Non-Commercial License 1.0).


## Optional NEXUS workflow storage evaluation

NXDB is not currently integrated into NEXUS Engine. The evaluation requirements for an optional artifact/event storage adapter are documented in [NEXUS Workflow Storage Adapter](docs/integration/nexus-workflow-storage-adapter.md). Transactional state and authorization remain in the established trusted store unless parity, isolation, and failure-mode tests prove otherwise.

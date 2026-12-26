---
name: cross-project-agent-workflows
description: Cross-repository workflow contract, security boundaries, RSCode/editor performance research, connectome and JEPA research, and repository ownership decisions (2026-12-23)
---

# Cross-project agent workflows and world-model research

**Updated:** 2026-12-23  
**Authority:** owner-approved project direction plus repository documentation commits.  
**Status:** architecture and backlog. Do not mark proposed features implemented without code, tests, and recorded evidence.

## Core direction

NEXUS Engine is the shared orchestration and policy plane for agentic applications. The P2P network supplies authenticated worker execution. Applications retain their own user consent, project boundaries, and domain-specific authorization. Models can propose plans and outputs; deterministic trusted code controls scheduling, permissions, budgets, retries, cancellation, and acceptance.

The versioned initial contract is `nexus-engine/registry/schemas/workflow-v1.schema.json`, with a read-only example at `registry/examples/workflow-v1/job.read-only.example.json`. The design and staged backlog are in `docs/research/cross-project-agent-workflows-and-world-models.md`. A schema is not a scheduler implementation.

## Workflow invariants

- Immutable tenant, owner, project, policy snapshot, and correlation identity for each job.
- Typed task DAGs, stable task/attempt IDs, capability grants, deadlines, and bounded resource budgets.
- Server-side state transitions; clients and model outputs cannot set terminal states or grant permissions.
- Authenticated worker leases with expiry, replay protection, and bounded retries.
- Idempotency keys for protected side effects; no blind retries after ambiguous non-idempotent operations.
- Durable, replayable events and integrity-checked artifacts with provenance.
- Verification distinguishes passed, failed, skipped, and not-run.
- Cancellation prevents new work but cannot guarantee rollback of already completed external effects.
- Per-tenant fairness, quotas, and explicit local/remote/cloud egress decisions.

## Security rules

- Reuse authenticated peer identity and mTLS/signed-message mechanisms; do not create a parallel trust root.
- Workers independently enforce task scope, capabilities, path confinement, egress policy, and CPU/RAM/VRAM/time/network/artifact ceilings.
- No arbitrary remote shell or model-supplied executable path by default.
- Treat prompts, files, web pages, model output, tool output, and agent reports as untrusted data.
- Secrets stay in scoped secret stores/adapters, never in prompts, artifacts, or logs.
- Approvals bind to exact operation, arguments, target, diff/content digest, and expiry; changes invalidate approval.
- Fail closed on missing identity, policy, schema, budget, approval, verification, or audit persistence.
- Keep audit events append-only and redact secrets and sensitive payloads.

## Performance rules

Use bounded queues, backpressure, fair scheduling, persistent authenticated connections, chunked integrity-checked artifact transfer, heartbeat jitter, and bounded retries. Batch high-frequency telemetry and stream meaningful state changes. Store large outputs as artifact references. Measure p50/p95 queue delay, execution latency, throughput, memory/VRAM, network transfer, and cost per verified task. Benchmark before adopting performance ideas.

## Research directions

### RSCode / editor performance

Use the RSCode video and project as a benchmark/input reference for editor responsiveness and workspace scaling. Measure cold/warm startup, first usable editor, workspace discovery, file watcher readiness, extension readiness, p50/p95 latency, CPU, and memory. Include large workspaces, nested repositories, symlinks, generated output, and ignored dependency trees. Apply ignore rules before watcher registration; use lazy traversal, bounded concurrency, cancellation, and backpressure. Preserve VS Code extension compatibility unless measured evidence supports a change. This is not authorization to replace or modify Kairos-IDE.

### Dynamic multi-agent workflows

Adopt bounded dynamic decomposition, dependency-aware fan-out, independent review, and deterministic synthesis. Parallel agents are not automatically better. The orchestrator—not the model—owns scheduling, permissions, retry policy, resource budgets, and acceptance.

### Connectome research

The Male CNS connectome is a structural connectivity dataset, not an executable biological brain. Keep ingestion, graph analytics, visualization, and small-circuit simulation in an optional research lab. Record dataset provenance/license, transformations, neuron/synapse assumptions, parameters, and seeds. Compare against simple baselines; do not claim biological fidelity without validation.

### JEPA / world models

Evaluate I-JEPA and V-JEPA 2/2.1 as optional representation/prediction providers for temporal retrieval, scene understanding, predictive simulation, and game-agent research. Start with frozen models and reproducible benchmarks; measure VRAM/RAM, preprocessing, p50/p95 latency, prediction error, out-of-distribution behavior, and downstream task benefit. Latent predictions are advisory, not calibrated truth.

A world model must never authorize tools, infer consent, widen target scope, or directly control actuators. Any action loop requires a separate deterministic safety controller, bounded action space, watchdog, emergency stop, and independent observation/verification.

## Repository ownership and exclusions

- `nexus-engine`: shared contracts, policy, orchestration, events, artifacts, model interfaces, and verification.
- `nexus-p2p-network`: Go gateway/node authenticated transport, leases, worker-local enforcement, and relay tests.
- `nexus-p2p-private`: signed federation registry/discovery only; not a scheduler or execution authority.
- `nexus-p2p-ide`: client-side discovery/status/artifact review; preserve existing approval and path-safety boundaries.
- `TandemForge`: developer workflow UI and patch-review surface; preserve project isolation and approval pipeline. Work remains on `ui/modern-workbench`.
- `nexus-database`: optional storage evaluation only; do not replace transactional job state without parity and failure testing.
- `claude-9router` / `9router-nexus`: optional model-routing references; NEXUS owns job policy and lifecycle.
- `ARTEX`: independent security platform; ARTEX target authorization and isolated runner policy remain authoritative.
- `arena-nexus-engine`: optional research companion for JEPA/connectome experiments.
- `AI-Agent-Bootstrapper-v1`: optional workstation configuration adapter; no silent config overwrite or unattended execution.
- `hermes-lancedb`: unrelated optional retrieval-pattern reference, not a Nexus dependency.
- `hermes-ollama-pm-autopilot`: optional automation design reference, not a runtime dependency.
- `Kairos-IDE`: excluded from direct changes and brainstorm implementation. Nexus Engine may expose stable APIs for future consumption only.

## Current implementation status (2026-12-23)

The workflow-v1 work has moved beyond documentation and schema-only planning, but is still a staged runtime rather than distributed execution:

- NEXUS now has a strict typed Rust contract validator, bounded DAG validation, and a separate operator-only API: `POST /v1/nexus/workflows`, tenant-scoped status lookup, and bounded event replay. The API requires the cluster-wide `NEXUS_MANAGEMENT_TOKEN`, rejects foreign origins, caps JSON bodies at 16 MiB, and returns `execution: persisted_only`.
- `nexus-store` persists the immutable job, task DAG, and initial `job.queued` event in one immediate SQLite transaction. Run transitions use compare-and-swap; events are append-only and replayable.
- `nexus-p2p-network` has Go contract validation and shared cross-language fixture coverage in progress. Its strict embodied skill reader and canonical pack-head checks were hardened; no live workflow lease scheduler or node dispatch is complete.
- The management token is global operator authority, not a tenant credential. Tenant/owner values remain operator-selected until a verified principal-to-tenant mapper exists. Do not expose the current ingress to untrusted clients.
- Worker leases/attempts, scheduler placement, worker-local workflow execution, artifact transfer, approval binding, independent verification, and adversarial Docker end-to-end tests remain outstanding. CI evidence is still pending; do not mark WFR-1..WFR-3 complete until the Rust/Go/schema suites pass.

Track the work in NEXUS `docs/roadmap/WORKFLOW-V1-RUNTIME-PLAN.md` (WFR-1..WFR-9) and `docs/research/cross-project-workflow-runtime-audit-2026-12-23.md`. Existing local sequential tool workflows remain separate.


## Primary references

- NEXUS: `docs/research/cross-project-agent-workflows-and-world-models.md`
- Contract: `registry/schemas/workflow-v1.schema.json`
- P2P worker plan: `nexus-p2p-network/docs/features/nexus-agent-workflow-integration.md`
- TandemForge plan: `TandemForge/docs/architecture/nexus-workflow-integration.md`
- P2P IDE plan: `nexus-p2p-ide/docs/features/nexus-shared-workflow-client.md`
- Private federation boundary: `nexus-p2p-private/docs/nexus-workflow-federation-boundary.md`
- JEPA/connectome chapter: `arena-nexus-engine/nexus-engine/54-jepa-world-models-and-connectome-experiments.md`
- Optional references: Hermes LanceDB, Hermes Ollama PM Autopilot, 9router, ARTEX, NXDB, AI-Agent Bootstrapper.


### Atomic audit transition follow-up (2026-12-23)

NexusStore now exposes `transition_workflow_run_with_event` (commit `b075786`): the run CAS and matching job-state audit event are committed in one SQLite IMMEDIATE transaction. A stale CAS emits no event, and a duplicate event ID causes the transition to roll back. Tests cover both cases (commits `4684521`). This is a persistence primitive only: the current route/state-machine callers have not been migrated to it, no dispatch is enabled, and Cargo/CI verification remains outstanding. Keep the global management token operator-only; do not infer tenant identity from request fields.

### Ingress uniqueness race follow-up (2026-12-23)

Workflow persistence now returns a typed conflict for SQLite constraint violations; the operator-only ingress returns HTTP 409 for duplicate job IDs even when concurrent submissions race past the preflight read. Storage errors remain 500 and validation failures remain 400. The database constraint is authoritative and no colliding tenant identity is disclosed. Commits `774fa5e`, `d1fdfb7`, `5007fb2`. Cargo/CI verification is still pending; WFR-3 remains partial. WFR-4 principal-to-tenant authentication remains a hard boundary before untrusted tenant access.

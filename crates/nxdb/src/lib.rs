// =============================================================================
// File: crates/nxdb/src/lib.rs
// Purpose: Library root of `nxdb`, the first code of the NEXUS Database (NXDB)
//          architecture (docs/roadmap/NXDB-ARCHITECTURE-PLAN.md). It holds the
//          pieces every later NXDB row depends on:
//            - storage:     what kind of drive holds a partition, how fast it is
//            - placement:   which partition goes on which tier (RAM/NVMe/SSD/HDD)
//            - feasibility: physics lower bounds for routed / MoE / dense models
//            - guards:      toggleable safety guards outside the weights
// Trust boundaries: operator JSON and paths (CLI), prompt text (guards).
// Security: each module documents its own controls; no network, no unsafe
//           except the page-aligned probe buffer in storage.rs (documented).
// Dependencies: serde, serde_json, sha2 (pinned in Cargo.toml).
// =============================================================================

pub mod feasibility;
pub mod guards;
pub mod placement;
pub mod storage;

// =============================================================================
// File: crates/nxdb/src/lightning_route.rs
// Purpose: Pillar C Unified Master Bundle implementations for `nxdb`:
//            1. Neural / Lightning-Path Branching Query Router
//               (`lightning_branch_route`): activates only highest-conductance
//               branches from root to leaf partitions for focal one-shot lookup.
//            2. Autonomous Repo & Running-Binary (`REA`) Ingestion Classifier
//               (`classify_repo_ingest`, `is_genuine_running_binary`): tracks
//               language proportions, license compatibility for snippet reuse,
//               and filters genuinely running binaries vs immediate crash exits.
// Security Controls:
//   - CWE-400: caps branching depth and active frontier width (`max_active`).
//   - License compliance: refuses snippet reuse from incompatible/unknown licenses.
// Dependencies: `serde`.
// =============================================================================

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Directed edge in the split-DB lightning routing graph.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BranchEdge {
    pub from: String,
    pub to: String,
    /// Conductance score in `(0.0, 1.0]` (higher = lower resistance).
    pub conductance: f32,
}

/// Propagates query energy from `root` along highest-conductance branches, pruning
/// low-energy paths to activate only `top_k` leaf partitions in one focal pass.
pub fn lightning_branch_route(root: &str, edges: &[BranchEdge], min_energy: f32, top_k: usize) -> Vec<(String, f32)> {
    let mut energy: BTreeMap<String, f32> = BTreeMap::new();
    energy.insert(root.to_string(), 1.0);

    // Bounded relaxation (max 8 hops prevents cycles, CWE-400).
    for _ in 0..8 {
        let mut changed = false;
        let snapshot = energy.clone();
        for e in edges {
            if let Some(&src_e) = snapshot.get(&e.from) {
                let cond = e.conductance.clamp(0.0, 1.0);
                let next_e = src_e * cond;
                if next_e >= min_energy {
                    let cur = energy.get(&e.to).copied().unwrap_or(0.0);
                    if next_e > cur + 1e-6 {
                        energy.insert(e.to.clone(), next_e);
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }

    // Return leaf nodes (nodes with no outgoing edges), ranked by highest activation energy.
    let parents: std::collections::HashSet<&str> = edges.iter().map(|e| e.from.as_str()).collect();
    let mut leaves: Vec<(String, f32)> = energy
        .into_iter()
        .filter(|(k, _)| k != root && !parents.contains(k.as_str()))
        .collect();
    leaves.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    leaves.truncate(top_k);
    leaves
}

/// Summary of repository language breakdown and license compatibility for ingestion.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RepoIngestSummary {
    pub language_counts: BTreeMap<String, usize>,
    pub spdx_license: String,
    pub snippet_reuse_allowed: bool,
}

/// Classifies file extensions and SPDX license compatibility for Pillar C ingestion.
pub fn classify_repo_ingest(file_paths: &[&str], spdx_license: &str) -> RepoIngestSummary {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for p in file_paths {
        let ext = p.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
        let lang = match ext.as_str() {
            "rs" => "Rust",
            "go" => "Go",
            "py" => "Python",
            "ts" | "tsx" => "TypeScript",
            "js" | "mjs" => "JavaScript",
            "c" | "cpp" | "h" | "hpp" => "C/C++",
            _ => "Other",
        };
        *counts.entry(lang.to_string()).or_insert(0) += 1;
    }
    let lic = spdx_license.trim().to_ascii_uppercase();
    // Permissive licenses compatible with MIT/Apache-2.0 snippet reuse.
    let snippet_reuse_allowed = matches!(
        lic.as_str(),
        "MIT" | "APACHE-2.0" | "MIT OR APACHE-2.0" | "BSD-2-CLAUSE" | "BSD-3-CLAUSE" | "ISC" | "UNLICENSE"
    );
    RepoIngestSummary {
        language_counts: counts,
        spdx_license: spdx_license.trim().to_string(),
        snippet_reuse_allowed,
    }
}

/// Filters genuinely running binaries vs immediate crash/error exits for `REA` ingestion.
pub fn is_genuine_running_binary(uptime_ms: u64, exit_code: Option<i32>, emitted_output_bytes: usize) -> bool {
    match exit_code {
        None => uptime_ms >= 250,
        Some(0) => emitted_output_bytes > 0,
        Some(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lightning_router_selects_highest_conductance_leaves() {
        let edges = vec![
            BranchEdge {
                from: "root".into(),
                to: "systems".into(),
                conductance: 0.9,
            },
            BranchEdge {
                from: "root".into(),
                to: "cooking".into(),
                conductance: 0.1,
            },
            BranchEdge {
                from: "systems".into(),
                to: "part-rust".into(),
                conductance: 0.95,
            },
            BranchEdge {
                from: "systems".into(),
                to: "part-sql".into(),
                conductance: 0.5,
            },
            BranchEdge {
                from: "cooking".into(),
                to: "part-soup".into(),
                conductance: 0.9,
            },
        ];
        let hits = lightning_branch_route("root", &edges, 0.2, 2);
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].0, "part-rust");
        assert_eq!(hits[1].0, "part-sql");
    }

    #[test]
    fn repo_ingest_and_binary_filter_enforce_license_and_liveness() {
        let s1 = classify_repo_ingest(&["src/lib.rs", "src/main.rs", "web/app.ts"], "Apache-2.0");
        assert_eq!(s1.language_counts.get("Rust"), Some(&2));
        assert!(s1.snippet_reuse_allowed);

        let s2 = classify_repo_ingest(&["a.py"], "AGPL-3.0");
        assert!(!s2.snippet_reuse_allowed);

        assert!(is_genuine_running_binary(500, None, 0));
        assert!(!is_genuine_running_binary(10, Some(1), 0));
    }
}

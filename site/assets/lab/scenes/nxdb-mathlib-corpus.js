import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "NXDB-21 \u00b7 Categorized Lean / Mathlib Corpus",
  "metricLabel": "recall%",
  "formula": "recall_at_k(mathlib_theorems) == 100%",
  "controls": [
    {
      "id": "theorems",
      "label": "Theorems",
      "min": 100,
      "max": 10000,
      "step": 500,
      "value": 2000
    },
    {
      "id": "k",
      "label": "Top-k",
      "min": 1,
      "max": 16,
      "step": 1,
      "value": 4
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Read/Write",
      "ops": [
        "Normalize & Tokenize Query",
        "Probe Theorems Index",
        "Rank Top Candidates (Top-k)",
        "Verify Partition Chunks",
        "Compose Provenance Output"
      ]
    },
    {
      "id": "tamper",
      "label": "Fail-Closed Guard Path",
      "ops": [
        "Low-Confidence / Cold Miss",
        "Trigger Fallback / Escalation",
        "Bound Read Amplification",
        "Verify Candidate Roots",
        "Return Calibrated Result"
      ]
    }
  ],
  "archetype": "tree",
  "nodes": [
    "Query Tokenizer",
    "Theorems Filter",
    "Top-k Scorer",
    "Verified Partitions"
  ]
});

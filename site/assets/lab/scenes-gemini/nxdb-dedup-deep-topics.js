import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "NXDB-37 \u00b7 SHA-256 Same-Topic Dedup & Depth-6",
  "metricLabel": "ms/teach",
  "formula": "dup iff text_key in topic && bytes_equal",
  "controls": [
    {
      "id": "depth",
      "label": "Tree depth",
      "min": 1,
      "max": 6,
      "step": 1,
      "value": 4
    },
    {
      "id": "docs",
      "label": "Topic docs",
      "min": 10,
      "max": 1000,
      "step": 50,
      "value": 200
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Read/Write",
      "ops": [
        "Normalize & Tokenize Query",
        "Probe Tree depth Index",
        "Rank Top Candidates (Topic docs)",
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
    "Tree depth Filter",
    "Topic docs Scorer",
    "Verified Partitions"
  ]
});

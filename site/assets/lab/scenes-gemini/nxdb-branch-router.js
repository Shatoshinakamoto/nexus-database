import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "NXDB-5 \u00b7 Hybrid Word-Pair Branch Router",
  "metricLabel": "ms p50",
  "formula": "route = exact_sketch(q) or top_k_topics(q, 20)",
  "controls": [
    {
      "id": "k",
      "label": "Top-k",
      "min": 2,
      "max": 32,
      "step": 2,
      "value": 20
    },
    {
      "id": "bits",
      "label": "Sketch bits",
      "min": 1024,
      "max": 8192,
      "step": 1024,
      "value": 4096
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Read/Write",
      "ops": [
        "Normalize & Tokenize Query",
        "Probe Top-k Index",
        "Rank Top Candidates (Sketch bits)",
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
    "Top-k Filter",
    "Sketch bits Scorer",
    "Verified Partitions"
  ]
});

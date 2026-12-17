import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "NXDB-34 \u00b7 241k DBpedia Head-to-Head vs CatDB",
  "metricLabel": "ms p50",
  "formula": "speedup_build = 2100s / 20s = 105x",
  "controls": [
    {
      "id": "docs",
      "label": "Docs (k)",
      "min": 10,
      "max": 250,
      "step": 10,
      "value": 241
    },
    {
      "id": "top",
      "label": "Top-k",
      "min": 1,
      "max": 16,
      "step": 1,
      "value": 2
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Read/Write",
      "ops": [
        "Normalize & Tokenize Query",
        "Probe Docs (k) Index",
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
    "Docs (k) Filter",
    "Top-k Scorer",
    "Verified Partitions"
  ]
});

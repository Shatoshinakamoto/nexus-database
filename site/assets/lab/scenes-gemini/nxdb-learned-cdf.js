import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "NXDB-24 \u00b7 Piecewise-Linear Learned CDF Index",
  "metricLabel": "ns/op",
  "formula": "pos in [pred - err_max, pred + err_max]",
  "controls": [
    {
      "id": "segs",
      "label": "CDF segs",
      "min": 4,
      "max": 128,
      "step": 4,
      "value": 32
    },
    {
      "id": "err",
      "label": "Max err",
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
        "Probe CDF segs Index",
        "Rank Top Candidates (Max err)",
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
    "CDF segs Filter",
    "Max err Scorer",
    "Verified Partitions"
  ]
});

import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "NXDB-5c \u00b7 Bit-Sliced NVMe Sketch Spill",
  "metricLabel": "ms p50",
  "formula": "P(fp) = (1 - e^{-kn/m})^k; 4.9 ms p50 on NVMe",
  "controls": [
    {
      "id": "groups",
      "label": "Groups",
      "min": 4,
      "max": 64,
      "step": 4,
      "value": 16
    },
    {
      "id": "ram",
      "label": "RAM MiB",
      "min": 0,
      "max": 256,
      "step": 16,
      "value": 0
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Read/Write",
      "ops": [
        "Normalize & Tokenize Query",
        "Probe Groups Index",
        "Rank Top Candidates (RAM MiB)",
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
    "Groups Filter",
    "RAM MiB Scorer",
    "Verified Partitions"
  ]
});

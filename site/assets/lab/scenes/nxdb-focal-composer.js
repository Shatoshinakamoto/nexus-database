import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "NXDB-6 \u00b7 Focal Context Composer & Provenance",
  "metricLabel": "recall%",
  "formula": "score(s) = BM25(s, q) + span_bonus(s)",
  "controls": [
    {
      "id": "budget",
      "label": "Budget tok",
      "min": 128,
      "max": 4096,
      "step": 128,
      "value": 512
    },
    {
      "id": "leaves",
      "label": "Per-leaf",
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
        "Probe Budget tok Index",
        "Rank Top Candidates (Per-leaf)",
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
    "Budget tok Filter",
    "Per-leaf Scorer",
    "Verified Partitions"
  ]
});

import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "NXDB-36 \u00b7 Word-Major Router v2 Fast Open",
  "metricLabel": "ms",
  "formula": "open_ms = 56 ms; one_shot_compose = 46 ms",
  "controls": [
    {
      "id": "kb",
      "label": "RAM MiB",
      "min": 8,
      "max": 256,
      "step": 8,
      "value": 16
    },
    {
      "id": "docs",
      "label": "Corpus k",
      "min": 10,
      "max": 250,
      "step": 10,
      "value": 241
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Read/Write",
      "ops": [
        "Normalize & Tokenize Query",
        "Probe RAM MiB Index",
        "Rank Top Candidates (Corpus k)",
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
    "RAM MiB Filter",
    "Corpus k Scorer",
    "Verified Partitions"
  ]
});

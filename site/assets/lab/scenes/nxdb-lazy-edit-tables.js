import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "NXDB-38h/i/j/k \u00b7 Lazy Router & Edit Word Tables",
  "metricLabel": "ms",
  "formula": "verify_only(touched_blocks) && fail_closed",
  "controls": [
    {
      "id": "words",
      "label": "Query words",
      "min": 1,
      "max": 24,
      "step": 1,
      "value": 6
    },
    {
      "id": "pages",
      "label": "Learned pgs",
      "min": 50,
      "max": 2000,
      "step": 100,
      "value": 2000
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Read/Write",
      "ops": [
        "Normalize & Tokenize Query",
        "Probe Query words Index",
        "Rank Top Candidates (Learned pgs)",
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
    "Query words Filter",
    "Learned pgs Scorer",
    "Verified Partitions"
  ]
});

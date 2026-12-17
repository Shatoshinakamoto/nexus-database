import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "NXDB-5b \u00b7 Partition Meta-Segment Sketches",
  "metricLabel": "ms open",
  "formula": "ram_used <= sketch_ram_mb * 1024 * 1024",
  "controls": [
    {
      "id": "parts",
      "label": "Partitions",
      "min": 100,
      "max": 2000,
      "step": 100,
      "value": 1313
    },
    {
      "id": "ram",
      "label": "RAM MiB",
      "min": 16,
      "max": 512,
      "step": 16,
      "value": 64
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Read/Write",
      "ops": [
        "Normalize & Tokenize Query",
        "Probe Partitions Index",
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
    "Partitions Filter",
    "RAM MiB Scorer",
    "Verified Partitions"
  ]
});

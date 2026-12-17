import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "NXDB-8 \u00b7 Focal + Escalation Accuracy Gain",
  "metricLabel": "acc%",
  "formula": "acc_total = acc_local*(1-r) + acc_large*r",
  "controls": [
    {
      "id": "rate",
      "label": "Esc rate %",
      "min": 5,
      "max": 50,
      "step": 5,
      "value": 25
    },
    {
      "id": "probes",
      "label": "Probes",
      "min": 50,
      "max": 500,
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
        "Probe Esc rate % Index",
        "Rank Top Candidates (Probes)",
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
    "Esc rate % Filter",
    "Probes Scorer",
    "Verified Partitions"
  ]
});

import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "NXDB-39/39b \u00b7 Runtime Chat Hook & Desktop Card",
  "metricLabel": "acc%",
  "formula": "acc_nxdb = 94% vs catdb = 57% vs none = 52%",
  "controls": [
    {
      "id": "tok",
      "label": "Budget tok",
      "min": 128,
      "max": 2048,
      "step": 128,
      "value": 512
    },
    {
      "id": "stores",
      "label": "Stores",
      "min": 1,
      "max": 16,
      "step": 1,
      "value": 3
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Read/Write",
      "ops": [
        "Normalize & Tokenize Query",
        "Probe Budget tok Index",
        "Rank Top Candidates (Stores)",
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
    "Stores Scorer",
    "Verified Partitions"
  ]
});

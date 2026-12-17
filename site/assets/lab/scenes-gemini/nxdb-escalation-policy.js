import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "NXDB-7 \u00b7 Calibrated Escalation Policy",
  "metricLabel": "prec%",
  "formula": "p_cal = softmax(z / T); escalate if max(p) < tau",
  "controls": [
    {
      "id": "temp",
      "label": "Temp T",
      "min": 0.5,
      "max": 3.0,
      "step": 0.1,
      "value": 1.2
    },
    {
      "id": "tau",
      "label": "Threshold",
      "min": 0.5,
      "max": 0.95,
      "step": 0.05,
      "value": 0.8
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Read/Write",
      "ops": [
        "Normalize & Tokenize Query",
        "Probe Temp T Index",
        "Rank Top Candidates (Threshold)",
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
    "Temp T Filter",
    "Threshold Scorer",
    "Verified Partitions"
  ]
});

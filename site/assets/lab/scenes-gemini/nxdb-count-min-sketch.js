import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "NXDB-31 \u00b7 Bloom + Count-Min Sketch (NXDBCMS1)",
  "metricLabel": "skips%",
  "formula": "est(x) = min_r CMS[r, h_r(x)] >= true(x)",
  "controls": [
    {
      "id": "width",
      "label": "Width",
      "min": 256,
      "max": 4096,
      "step": 256,
      "value": 1024
    },
    {
      "id": "rows",
      "label": "Rows",
      "min": 2,
      "max": 8,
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
        "Probe Width Index",
        "Rank Top Candidates (Rows)",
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
    "Width Filter",
    "Rows Scorer",
    "Verified Partitions"
  ]
});

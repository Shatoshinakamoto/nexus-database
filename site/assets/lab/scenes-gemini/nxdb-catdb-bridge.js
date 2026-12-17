import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "NXDB-20 \u00b7 nexus-catdb / .dbrt NXDB Bridge",
  "metricLabel": "MB/s",
  "formula": "read_nxdb_segment(path, seg, max_bytes)",
  "controls": [
    {
      "id": "segs",
      "label": "Segments",
      "min": 1,
      "max": 32,
      "step": 1,
      "value": 8
    },
    {
      "id": "mb",
      "label": "Max MiB",
      "min": 1,
      "max": 64,
      "step": 1,
      "value": 16
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Read/Write",
      "ops": [
        "Normalize & Tokenize Query",
        "Probe Segments Index",
        "Rank Top Candidates (Max MiB)",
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
    "Segments Filter",
    "Max MiB Scorer",
    "Verified Partitions"
  ]
});

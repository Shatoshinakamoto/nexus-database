import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "NXDB-1 \u00b7 Physics Bounds & Roofline",
  "metricLabel": "tok/s",
  "formula": "t_tok = max(t_compute, t_ram, t_storage)",
  "controls": [
    {
      "id": "hit",
      "label": "Hit rate",
      "min": 0.1,
      "max": 1.0,
      "step": 0.05,
      "value": 0.85
    },
    {
      "id": "pass",
      "label": "Tokens/pass",
      "min": 1,
      "max": 16,
      "step": 1,
      "value": 4
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Read/Write",
      "ops": [
        "Probe Hit rate Profile",
        "Evaluate Roofline & Strain",
        "Place Across Tiers (Tokens/pass)",
        "Stream Positional Reads",
        "Verify Chunk SHA-256"
      ]
    },
    {
      "id": "tamper",
      "label": "Fail-Closed Guard Path",
      "ops": [
        "Simulate Memory / Wear Pressure",
        "Engage Strain & TBW Guard",
        "Spill Cold Extents Safely",
        "Throttle Background Writes",
        "Preserve SLA Latency"
      ]
    }
  ],
  "archetype": "tiers",
  "nodes": [
    "L1 Hot RAM/VRAM",
    "L2 NVMe / PCIe",
    "L3 Cold Archive",
    "Budget (Hit rate)"
  ]
});

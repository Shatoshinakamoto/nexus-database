import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "NXDB-11 \u00b7 MoE Hit-Rate Expert Placement",
  "metricLabel": "tok/s",
  "formula": "tier(e_i) = argmin_t cost(e_i, t) s.t. load <= cap",
  "controls": [
    {
      "id": "experts",
      "label": "Experts",
      "min": 8,
      "max": 128,
      "step": 8,
      "value": 64
    },
    {
      "id": "hit",
      "label": "Hit %",
      "min": 50,
      "max": 99,
      "step": 5,
      "value": 85
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Read/Write",
      "ops": [
        "Probe Experts Profile",
        "Evaluate Roofline & Strain",
        "Place Across Tiers (Hit %)",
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
    "Budget (Experts)"
  ]
});

import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "NXDB-38 \u00b7 Research Cache & PDF/Docx Import",
  "metricLabel": "ms",
  "formula": "lookup = 2.6 ms; import_120_parts = 0.08 s",
  "controls": [
    {
      "id": "parts",
      "label": "Doc parts",
      "min": 10,
      "max": 240,
      "step": 10,
      "value": 120
    },
    {
      "id": "ttl",
      "label": "TTL hrs",
      "min": 1,
      "max": 168,
      "step": 12,
      "value": 24
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Read/Write",
      "ops": [
        "Probe Doc parts Profile",
        "Evaluate Roofline & Strain",
        "Place Across Tiers (TTL hrs)",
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
    "Budget (Doc parts)"
  ]
});

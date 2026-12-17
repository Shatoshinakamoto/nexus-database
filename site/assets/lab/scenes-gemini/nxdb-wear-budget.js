import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "NXDB-25 \u00b7 TBW Write-Wear Budget & Ledger",
  "metricLabel": "MB/day",
  "formula": "daily_cap = (TBW / (years * 365)) * 0.10",
  "controls": [
    {
      "id": "tbw",
      "label": "Drive TBW",
      "min": 300,
      "max": 4800,
      "step": 300,
      "value": 2400
    },
    {
      "id": "pct",
      "label": "Cap %",
      "min": 5,
      "max": 25,
      "step": 1,
      "value": 10
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Read/Write",
      "ops": [
        "Probe Drive TBW Profile",
        "Evaluate Roofline & Strain",
        "Place Across Tiers (Cap %)",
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
    "Budget (Drive TBW)"
  ]
});

import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "NXDB-18 \u00b7 TinyLFU Shared Partition Cache",
  "metricLabel": "qps",
  "formula": "admit iff freq(new) > freq(victim)",
  "controls": [
    {
      "id": "agents",
      "label": "Agents",
      "min": 1,
      "max": 16,
      "step": 1,
      "value": 4
    },
    {
      "id": "mb",
      "label": "Cache MiB",
      "min": 64,
      "max": 2048,
      "step": 64,
      "value": 1024
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Read/Write",
      "ops": [
        "Probe Agents Profile",
        "Evaluate Roofline & Strain",
        "Place Across Tiers (Cache MiB)",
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
    "Budget (Agents)"
  ]
});

import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "NXDB-23 \u00b7 NVMe Memory-Layer Partitions",
  "metricLabel": "us/op",
  "formula": "read_bytes = topk * row_bytes",
  "controls": [
    {
      "id": "rows",
      "label": "Memory rows",
      "min": 1000,
      "max": 100000,
      "step": 5000,
      "value": 20000
    },
    {
      "id": "topk",
      "label": "Top-k",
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
        "Probe Memory rows Profile",
        "Evaluate Roofline & Strain",
        "Place Across Tiers (Top-k)",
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
    "Budget (Memory rows)"
  ]
});

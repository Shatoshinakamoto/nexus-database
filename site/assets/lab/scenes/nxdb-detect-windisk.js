import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "NXDB-2 \u00b7 Windows Physical Disk Detection",
  "metricLabel": "us p50",
  "formula": "pd(A:) == pd(C:) => shared_wear_budget(pd1)",
  "controls": [
    {
      "id": "disks",
      "label": "Disks",
      "min": 1,
      "max": 8,
      "step": 1,
      "value": 3
    },
    {
      "id": "mb",
      "label": "Probe MiB",
      "min": 4,
      "max": 64,
      "step": 4,
      "value": 16
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Read/Write",
      "ops": [
        "Probe Disks Profile",
        "Evaluate Roofline & Strain",
        "Place Across Tiers (Probe MiB)",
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
    "Budget (Disks)"
  ]
});

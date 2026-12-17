import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "NXDB-26 \u00b7 Bounded Write & Fsync Probe",
  "metricLabel": "MB/s",
  "formula": "bytes <= 64 MiB && appends <= 256 && delete_on_exit",
  "controls": [
    {
      "id": "mb",
      "label": "Write MiB",
      "min": 4,
      "max": 64,
      "step": 4,
      "value": 16
    },
    {
      "id": "app",
      "label": "Appends",
      "min": 16,
      "max": 256,
      "step": 16,
      "value": 64
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Read/Write",
      "ops": [
        "Probe Write MiB Profile",
        "Evaluate Roofline & Strain",
        "Place Across Tiers (Appends)",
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
    "Budget (Write MiB)"
  ]
});

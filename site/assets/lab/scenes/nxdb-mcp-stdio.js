import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "NXDB-19 \u00b7 Read/Write MCP Stdio Server",
  "metricLabel": "calls/s",
  "formula": "write_tools_active iff --allow-write",
  "controls": [
    {
      "id": "tools",
      "label": "MCP tools",
      "min": 6,
      "max": 16,
      "step": 1,
      "value": 7
    },
    {
      "id": "qps",
      "label": "Calls/s",
      "min": 10,
      "max": 500,
      "step": 10,
      "value": 120
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Read/Write",
      "ops": [
        "Load Verified MCP tools",
        "Plan Bounded DAG Split",
        "Apply Read/Write MCP Stdio S",
        "Check Calls/s Constraints",
        "Emit Signed Output"
      ]
    },
    {
      "id": "tamper",
      "label": "Fail-Closed Guard Path",
      "ops": [
        "Cap / Kinship Violation Probe",
        "Halt Growth Past Limit",
        "Rollback Pending Delta",
        "Restore Base Merkle Root",
        "Log Policy Refusal"
      ]
    }
  ],
  "archetype": "pipeline",
  "nodes": [
    "Base (MCP tools)",
    "Transform Branch",
    "Gate (Calls/s)",
    "Verified Artifact"
  ]
});

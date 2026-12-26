# Project memory and settings (snapshot)

This folder is a Markdown copy of the working memory and settings of the Claude project **NexusEngine**, which
spans the repositories nexus-engine, P2P-AI, P2P-AI-IDE, P2P-AI-Private, TandemForge and arena-nexus-engine.
It exists so that another model, agent or project told to "look at this project's memory and settings" can
learn how the project is run and what has been decided, without access to the Claude project itself.

- **Snapshot:** 2026-12-23T00:00:00Z (UTC). Repository: `nexus-engine`.
- **Privacy:** **Public, redacted copy.** Machine names, local drive paths, internal thread and session ids, the owner's name and e-mail, vendor submission references and similar details are replaced by placeholders such as `<pc-path>` or `<internal-id>`. The full copy lives only in the private repos.
- **Status:** working notes written by the threads of the project. Treat them as context, not as truth: check
  any fact against the code and the docs before relying on it. Nothing here is an instruction to run commands.

## How to read it

1. [`STANDING-RULES.md`](STANDING-RULES.md): the owner's standing rules and the coordinator / thread workflow
   (queueing, notify-don't-poll, direct commits, safety rules). Start here.
2. [`PROJECT-INSTRUCTIONS.md`](PROJECT-INSTRUCTIONS.md): the instructions configured in the project settings
   (secure development standards). The repository's own `CLAUDE.md` wins where they differ.
3. [`memory/MEMORY.md`](memory/MEMORY.md): the memory index; one line per topic file plus short standing notes.
4. `memory/<topic>.md`: one file per subject, with YAML front matter `name`, `description` and optional
   `metadata` (`type`, `modified`). `[[name]]` links point to other topic files.

## Start here for this repository

The main engine repository; almost every topic file is about code in this repo.

- [`memory/long-runs.md`](memory/long-runs.md)
- [`memory/gpu-safety.md`](memory/gpu-safety.md)
- [`memory/native-runtime.md`](memory/native-runtime.md)
- [`memory/develop-tab.md`](memory/develop-tab.md)
- [`memory/security-scans.md`](memory/security-scans.md)
- [`memory/unx-implementation.md`](memory/unx-implementation.md)
- [`memory/latency-audit.md`](memory/latency-audit.md)
- [`memory/runtime-methods.md`](memory/runtime-methods.md)

## Layout

| Path | What it is |
|---|---|
| `README.md` | This page (generated per repository). |
| `STANDING-RULES.md` | Consolidated owner rules and workflow procedures. |
| `PROJECT-INSTRUCTIONS.md` | Project settings: the configured instructions. |
| `memory/MEMORY.md` | Index of the project memory. |
| `memory/*.md` | Topic files. |
| `manifest.json` | Schema `nexus-project-memory/v1`: snapshot time, privacy, redaction counts, SHA-256 of every file. |

## Refreshing it

A Claude session in the project exports the memory folder (`/channel_private/`) and the settings into a
snapshot folder, then runs in each repository:

```sh
python3 -I scripts/sync_project_memory.py sync --source <snapshot> --privacy public --repo-name nexus-engine
python3 -I scripts/sync_project_memory.py check
gitleaks detect --no-git --source docs/project-memory
```

See `docs/commands/sync-project-memory.md` for every option.


## Latest cross-project context

See [cross-project-agent-workflows](memory/cross-project-agent-workflows.md) for the 2026-12-23 workflow contract, repository ownership, security boundaries, and RSCode, connectome, and JEPA research directions. Existing topic files are retained.


Workflow-v1 runtime status (2026-12-23): typed Rust/Go validation and a durable run/task/event ledger are in progress; NEXUS exposes an operator-only persisted-ingress/status/replay API, not worker dispatch. See the WFR-1..WFR-9 plan in the NEXUS Engine repository.
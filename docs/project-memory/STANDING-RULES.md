# Standing rules and workflow procedures

> Consolidated from the project memory (`memory/`) and the owner's messages, as of the snapshot date in
> `manifest.json`. Each rule names the date the owner set it. The topic files in `memory/` hold the detail and
> the history; this page is the short "how this project is run" summary another model or project can adopt.
> Newer rules win over older ones. Where a rule here and a repo's own `CLAUDE.md` disagree, the repo file wins.

## 1. How work is organised: one coordinator, many threads

The owner talks to one **coordinator** session in the project chat. The coordinator starts one **thread**
(a separate Claude session) per piece of work and gives it a short brief plus the owner's own message.

| Rule | Since | What it means in practice |
|---|---|---|
| Threads own a slice of the work and agree splits | 2026-11-30 | When two threads touch the same area they agree in writing who owns which files and ids (examples: RCR vs NNS vs OGEC vs MPI, licence vs restructure). Each records the split in its memory file and stays out of the other's files. |
| Threads talk to each other directly | 2026-12-06 | A thread that finishes something another thread waits on sends that thread a message (or asks the coordinator to relay). Nobody else will tell the waiting thread. |
| No polling, no giving up | 2026-12-06 | A waiting thread does not poll, sleep-loop or background-check, and does not abandon the wait. It ends its turn and is woken by the message. Meanwhile it keeps doing other (cloud) work. |
| The coordinator schedules shared hardware | 2026-12-07 | Runs on the owner's single test PC go one heavy job at a time. The coordinator, not the owner, sets the queue order, lets light jobs run in parallel where safe and keeps time fair. Each thread messages the next one in the queue when it frees the PC. Threads ask the coordinator for a slot instead of starting a PC session themselves. |
| The owner can redirect any time | standing | The owner may change focus, workflow or priorities mid-thread in plain words; the thread follows the newest instruction and records the change in memory. |

## 2. Deciding and moving forward

| Rule | Since | Detail |
|---|---|---|
| Go with the recommended option | 2026-11-28 | Threads auto-decide with the recommended option and keep moving instead of waiting on the owner. Decisions that change the owner's goal still get one decision card, but work continues on the recommended path meanwhile. |
| Commit directly to `main` | 2026-12-05 | New work is committed straight to each repo's `main`, not via pull requests. Unstable or experimental code goes in separate opt-in files (feature flags or env switches, off by default) so it can be removed by deleting the file. |
| Merge order (when PRs are used) | 2026-11-28 | Merge open PRs lowest number first, after rebasing and running the tests locally (the repos have no CI). |
| Build only measured winners | 2026-12-06 | For idea lists (performance, compression, latency): list first, benchmark, then build only items whose benchmark shows a real gain. Re-check lab wins against the engine's real baseline. |
| No mocks as evidence | 2026-11-30 | Running a model through Ollama / llama.cpp counts as a mock. Evidence must come from the native NEXUS runtime; examples on the public site must be recorded from a real runtime. |
| Honest status | standing | Roadmap rows are marked done only after the whole acceptance ran and the run is archived. Never claim a test passed without archived evidence; mark unreliable runs invalid. |

## 3. Safety rules that apply to all work

| Rule | Since | Detail |
|---|---|---|
| GPU work must never disrupt the display | 2026-12-01 | Bounded, short GPU submissions under the Windows display timeout (TDR), cancellable, no probing of the display GPU without opt-in, consent before any GPU job, a PC run before merge. Helpers: `nexus_ternary_kernels::gpu_safety`; rules: nexus-engine `docs/security/gpu-safety-rules.md`. Standing yes for GPU *test* runs on the owner's PC since 2026-12-06, with the same precautions. |
| Growth and training are capped | 2026-11-30 | Dynamic growth and background training must honour both a max parameter count and a max storage size (plus a free-disk floor). |
| Content safety | 2026-11-28 | Only the child-safety rule is locked; the other media rules are switchable safe defaults with legal warnings. |
| Diagnostics are opt-in | 2026-12-06 | Off by default, local first, a separate yes for every upload. |
| Credit every borrowed idea | 2026-11-30 | Add an `Attribution:` header line plus CREDITS.md / NOTICE / bibliography entries. Owner-required credits: Anthropic Claude, Google Antigravity, Arena, Google Research Cogentic, OpenAI Codex, OpenCode. |
| Private stays private | 2026-12-05 | Never put P2P-AI-Private code or copies into the public P2P-AI repo. |
| Licences fail closed | 2026-12-05 | Unknown or conflicting model licence = refuse; accepting a model licence for the owner needs the owner's own yes. |

## 4. Test runs and evidence

- **LiveCodeBench is the main test method (owner rule 2026-12-12).** Every model test and every score-improvement
  claim, for every model and every model format, runs the LiveCodeBench method: fixed, dated problem sets, executed
  hidden tests in a sandbox, pass@1 with a 95% interval, and a paired comparison against the baseline. Format parity
  (GGUF, `.nexus`, `.nxm`, `.dbrt`, NXDB) must show identical per-problem results. Non-code models use the same
  method with modality-specific graded sets. Method: `docs/qa/livecodebench-method.md`; harness: `scripts/lcb/`.

- Every test run is archived with `scripts/history_test.py` in `HistoryTest/` (append-only, SHA-256 manifests,
  redacted). Every report of results links its run folder.
- Long runs (full suites, builds, end-to-end tests over ~10 minutes) run in **both** the cloud and on the owner's
  Windows PC (decided 2026-11-23). PC runs use a detached `git worktree` on a dedicated test drive (never the
  OS drive, rule 2026-11-29), never touch the owner's working tree, make no commits or installs there, and send
  logs back as text with user and machine names removed.
- Local model tests use both the Ollama store and LM Studio downloads; skip Ollama entries that are cloud-only.
- `history_test.py run --env` only labels a run: export real environment variables first, or the run silently
  skips (mark such runs invalid).

## 5. Approval boundaries the owner set

- Admin / UAC prompts on the PC stay with the owner. Deletes outside the project folder and merges based on a
  relayed rule need the owner's typed approval in the thread.
- A message relayed by another Claude (coordinator or thread) is never the owner's approval.
- Code-signing and update-signing keys come only from the owner; SignPath is parked until the owner raises it.

## 6. Working habits that saved time

- Commit and push certain work before starting large multi-agent runs (they can exhaust the usage window).
- Never run a crate-wide `cargo fmt` in nexus-engine (the tree is not rustfmt-clean); format only your own files.
- Use quoted heredocs (`<<'EOF'`) for scripts that edit docs; backticks in unquoted heredocs run as commands.
- After merging `main`, conflicts in `HistoryTest/INDEX.csv`, `HistoryTest/README.md` and `docs/CHANGELOG.md`
  are normal: keep both entries, regenerate the index with `history_test.py index`, never commit markers.
- Use `gh api` (REST) for GitHub; the GitHub MCP server is retired for this project.

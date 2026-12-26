# `site/assets/lab/specs/<id>.js`: the Visual Lab spec files

Supporting-file page. Feature: [features/site-visual-lab.md](../features/site-visual-lab.md). Checker:
[commands/site-check-labs.md](../commands/site-check-labs.md).

## What it is

One file per lab. It holds everything a lab says: its title, summary, status, the source files it follows, its
formula, its sliders and cases, a `model` function, and hand-worked examples. It is JavaScript, not JSON, because
the model is code.

| Question | Answer |
|---|---|
| Where it lives | `site/assets/lab/specs/<id>.js`. The file name is the lab id |
| What reads it | The site builder (`site/tools/build.mjs` through `labs.mjs`), the checker, and the reader's browser through the two generated scene files |
| What it may contain | Constants, arithmetic and text. No `import`, no page, network, clock or random-number access. The checker refuses those |
| Who approves a change | The repository owner, like any source change. A change to the model needs the cited source read again |

## Format

The file's default export is one object.

| Field | Type | Limits | Required | Meaning |
|---|---|---|---|---|
| `id` | string | lower-case letters, digits, dashes; 3 to 64 characters; equals the file name | yes | Lab id |
| `title` | string | 70 characters | yes | Plain title, no plan row numbers |
| `summary` | string | 320 characters | yes | What the feature does, in plain words |
| `status` | string | `on`, `opt-in`, `experimental`, `planned` | yes | Whether the feature is on by default, off by default, experimental, or not built yet |
| `statusNote` | string | 240 characters | yes | How it is switched on, or what is missing |
| `sources` | list | 1 to 6 entries | yes | Each entry is `{ path, symbols }`: a repository-relative file and 1 to 8 plain names (functions, types, constants) that the file contains |
| `formula` | string | 240 characters | yes | The rule the model follows, as text |
| `archetype` | string | `tiers` (4 nodes), `tree` (4), `mesh` (6), `matrix` (4), `journal` (5), `shield` (4), `wave` (4), `pipeline` (4) | yes | The shape the steps view draws |
| `nodes` | list of strings | exactly the node count of the archetype; 22 characters each | yes | Names of the drawn nodes |
| `controls` | list | 1 to 3 | yes | Sliders: `{ id, label (28), min, max, step, value, unit (12, optional) }`; write a unit in the plural (`slots`), the lab shows the singular for exactly 1. With `min < max`, `step > 0`, at most 4,000 positions |
| `modes` | list | 1 to 3 | yes | Cases the reader can pick: `{ id, label (28) }` |
| `model` | function `(p, mode)` | see below | yes | Works the result out from the clean slider values `p` and the case id `mode` |
| `checks` | list | at least 2 different ones | yes | Hand-worked examples: `{ params, mode, metric, states (optional) }` |

`model` returns `{ metric, steps }`:

- `metric`: `{ label (28), value (a finite number, 0 or more), unit (12), limit (optional number) }`. This is the
  lab's main number. The chart view plots it against the first slider.
- `steps`: 2 to 8 entries of `{ title (60), text (260), node, state, kv, meter, table }`. `node` is the index of
  the node the step lights up. `state` is `ok`, `warn` or `bad`. `kv` is up to 8 rows of
  `[label (28), value (44), class]` with class `hot`, `good`, `warn` or `bad` (optional). `meter` (optional) is
  `{ title, total, parts: [{ value, cls }], marks: [{ value }], left, right }`. `table` (optional) is
  `{ title, head, rows: [{ cells, cls }] }` with at most 8 rows and 4 columns of 44 characters.

A check passes when the model's main number is within one part in a thousand of `metric` and, when `states` is
given, each step has exactly that state.

Short example (the full one is `site/assets/lab/specs/nxdb-wear-budget.js`):

```js
export default {
  id: 'example-lab',
  title: 'Daily write budget for a drive',
  summary: 'What the feature does, in one or two plain sentences.',
  status: 'opt-in',
  statusNote: 'Used only when a command is given --wear-ledger FILE.',
  sources: [{ path: 'crates/nxdb/src/wear.rs', symbols: ['DEFAULT_SHARE_PCT'] }],
  formula: 'budget = daily wear x share / 100',
  archetype: 'tiers',
  nodes: ['Drive rating', 'Wear per day', 'Database share', 'Write decision'],
  controls: [{ id: 'share', label: 'Share of daily wear', min: 1, max: 50, step: 1, value: 10, unit: '%' }],
  modes: [{ id: 'background', label: 'Background writer' }],
  model(p, mode) {
    const budget = 328.54 * p.share / 100;
    return {
      metric: { label: 'Budget per day', value: budget, unit: 'GB' },
      steps: [
        { title: 'Rate the drive', text: 'Why this step exists.', node: 0, state: 'ok', kv: [['Wear per day', '328.54 GB']] },
        { title: 'Take the share', text: 'What the share does.', node: 2, state: 'ok', kv: [['Budget', budget]] },
      ],
    };
  },
  checks: [
    { params: { share: 10 }, mode: 'background', metric: 32.854 },
    { params: { share: 50 }, mode: 'background', metric: 164.27 },
  ],
};
```

## Every lab that has a spec

54 lab(s). Each was written for the owner's request of 2026-12-22 to go through every visual lab and
replace made-up numbers with models taken from the code (project thread "Update all project sites and visual
labs"). The cited files are why each lab exists: the lab explains that code.

| Lab id | Title | Status | Follows | Added |
|---|---|---|---|---|
| `nxdb-batched-reads` | Reading many file ranges in one batch, with caps | experimental | `crates/nxdb/src/storage.rs`, `docs/roadmap/NXDB-ARCHITECTURE-PLAN.md` | 2026-12-22 |
| `nxdb-bounded-probe` | Read probe with caps on bytes, reads and time | opt-in | `crates/nxdb/src/storage.rs`, `crates/nxdb/src/bin/nxdb.rs` | 2026-12-22 |
| `nxdb-branch-router` | Hybrid router: word-pair sketch first, topics second | on | `crates/nxdb/src/router.rs`, `crates/nxdb/src/compose.rs`, `crates/nxdb/src/store.rs`, `crates/nxdb/src/bin/nxdb.rs` | 2026-12-22 |
| `nxdb-bundle-sweep` | Audit receipts: read again only what changed | experimental | `crates/nxdb/src/sweep_slices.rs`, `docs/features/sweep-slices.md` | 2026-12-26 |
| `nxdb-card-safeguards` | What a model card says about removed refusals | opt-in | `crates/nxdb/src/safeguards.rs`, `crates/nxdb/src/bin/nxdb.rs` | 2026-12-22 |
| `nxdb-catdb-bridge` | One-file export of a store for catdb, by category | opt-in | `crates/nxdb/src/catdb_bridge.rs`, `crates/nxdb/src/bin/nxdb.rs` | 2026-12-26 |
| `nxdb-chat-hook-desktop` | Leaving out passages that do not fit a chat question | opt-in | `crates/nxdb/src/compose.rs`, `crates/nxdb/src/bin/nxdb.rs`, `docs/commands/nxdb.md` | 2026-12-26 |
| `nxdb-commit-journal` | Edits are added to the end of a journal file | on | `crates/nxdb/src/store_journal.rs`, `crates/nxdb/src/store_edit.rs`, `crates/nxdb/src/store_research_view.rs` | 2026-12-26 |
| `nxdb-consolidation-loop` | Merging confirmed notes within a write budget | experimental | `crates/nxdb/src/knowledge.rs` | 2026-12-26 |
| `nxdb-content-safety` | Phrase check that scores the two built-in guards | experimental | `crates/nxdb/src/guards.rs` | 2026-12-22 |
| `nxdb-count-min-sketch` | Count-Min sketch: a count that is never too low | experimental | `crates/nxdb/src/words.rs` | 2026-12-22 |
| `nxdb-decision-primitives` | Checking whether a model's confidence can be trusted | opt-in | `crates/nxdb/src/decision.rs`, `crates/nxdb/src/bin/nxdb.rs` | 2026-12-22 |
| `nxdb-dedup-deep-topics` | The same text is stored only once in a topic | on | `crates/nxdb/src/store_edit.rs`, `crates/nxdb/src/store.rs`, `crates/nxdb/src/router.rs` | 2026-12-26 |
| `nxdb-detect-windisk` | Finding the physical disk under a Windows path | on | `crates/nxdb/src/windisk.rs`, `crates/nxdb/src/storage.rs`, `crates/nxdb/src/wear.rs` | 2026-12-22 |
| `nxdb-ed25519-sign` | Signed partition files: the checks in order | opt-in | `crates/nxdb/src/sign.rs`, `crates/nxdb/src/bin/nxdb.rs`, `crates/nxdb/src/partition.rs` | 2026-12-26 |
| `nxdb-escalation-policy` | When a small model's answer goes to a larger model | opt-in | `crates/nxdb/src/escalate.rs`, `crates/nxdb/src/decision.rs`, `crates/nxdb/src/bin/nxdb.rs` | 2026-12-22 |
| `nxdb-expiring-guards` | Guard switches that end by themselves | experimental | `crates/nxdb/src/guards.rs` | 2026-12-22 |
| `nxdb-explain-timetravel` | What a store had learned at an earlier moment | opt-in | `crates/nxdb/src/store_edit.rs`, `crates/nxdb/src/bin/nxdb.rs` | 2026-12-22 |
| `nxdb-fast-open-v2` | Opening a store without parsing every word | on | `crates/nxdb/src/store.rs`, `crates/nxdb/src/words.rs`, `crates/nxdb/src/router.rs`, `crates/nxdb/src/store_edit.rs` | 2026-12-22 |
| `nxdb-focal-composer` | Fitting ranked documents into a token budget | on | `crates/nxdb/src/compose.rs`, `crates/nxdb/src/bin/nxdb.rs` | 2026-12-22 |
| `nxdb-focal-vs-large` | Scoring which answers to send to a larger model | experimental | `crates/nxdb/src/escalate.rs`, `crates/nxdb/src/bin/nxdb.rs` | 2026-12-22 |
| `nxdb-guard-registry` | A guard list with child safety locked on | opt-in | `crates/nxdb/src/guards.rs`, `crates/nxdb/src/bin/nxdb.rs`, `examples/guard-input-sample.json` | 2026-12-22 |
| `nxdb-lazy-edit-tables` | Checking only the blocks a question touches | on | `crates/nxdb/src/words.rs`, `crates/nxdb/src/router.rs`, `crates/nxdb/src/edit_table.rs`, `crates/nxdb/src/partition.rs`, `crates/nxdb/src/store.rs`, `crates/nxdb/src/store_edit.rs` | 2026-12-22 |
| `nxdb-learned-cdf` | Learned index: guess a key's place with one straight line | experimental | `crates/nxdb/src/tiers.rs` | 2026-12-22 |
| `nxdb-mathlib-corpus` | Limits when building a store from many theorems | experimental | `crates/nxdb/src/router.rs`, `crates/nxdb/src/store.rs` | 2026-12-26 |
| `nxdb-mcp-stdio` | What a model may write through the MCP server | opt-in | `crates/nxdb/src/mcp.rs`, `crates/nxdb/src/bin/nxdb.rs` | 2026-12-26 |
| `nxdb-memory-layers` | A key-and-value table on disk for looked-up model memory | opt-in | `crates/nxdb/src/engram_nvme_table.rs`, `crates/nxdb/src/bin/nxdb.rs` | 2026-12-26 |
| `nxdb-merge-grow-train` | Building a model from others and writing only what is new | opt-in | `crates/nxdb/src/lineage.rs`, `crates/nxdb/src/growth_caps.rs`, `crates/nxdb/src/selftrain.rs`, `crates/nxdb/src/bin/nxdb.rs` | 2026-12-26 |
| `nxdb-moe-hit-placement` | Placing model experts by how often they are used | experimental | `crates/nxdb/src/placement.rs`, `crates/nxdb/src/storage.rs` | 2026-12-22 |
| `nxdb-notebook-lessons-tiers` | When a sentence of an answer gets a source label | opt-in | `crates/nxdb/src/notebook.rs`, `crates/nxdb/src/bin/nxdb.rs` | 2026-12-26 |
| `nxdb-onnx-spatial-audio` | One checked file per model tensor or audio frame | experimental | `crates/nxdb/src/families.rs`, `crates/nxdb/src/partition.rs` | 2026-12-26 |
| `nxdb-partition-sketches` | Word-pair sketches per partition and their RAM cap | on | `crates/nxdb/src/router.rs`, `crates/nxdb/src/store.rs`, `crates/nxdb/src/bin/nxdb.rs` | 2026-12-22 |
| `nxdb-partition-v1` | Partition file: content in chunks, each with its own hash | on | `crates/nxdb/src/partition.rs`, `crates/nxdb/src/bin/nxdb.rs`, `crates/nxdb/src/store.rs` | 2026-12-26 |
| `nxdb-physics-bounds` | Least possible time per token on a given machine | opt-in | `crates/nxdb/src/feasibility.rs`, `crates/nxdb/src/bin/nxdb.rs` | 2026-12-22 |
| `nxdb-polyglot-nxm` | Packing model folders into one file with no hidden bytes | opt-in | `crates/nxdb/src/nxm_interop.rs`, `crates/nxdb/src/bin/nxdb.rs` | 2026-12-26 |
| `nxdb-qwen3guard` | Guard-model scores for the guards you define | opt-in | `crates/nxdb/src/guards.rs`, `crates/nxdb/src/bin/nxdb.rs` | 2026-12-22 |
| `nxdb-research-import` | Learning a document or a web page in parts | opt-in | `crates/nxdb/src/store_import.rs`, `crates/nxdb/src/store_research.rs`, `crates/nxdb/src/store_edit.rs` | 2026-12-26 |
| `nxdb-safeguard-map` | Refusal rate per topic for the guard layer | experimental | `crates/nxdb/src/guards.rs` | 2026-12-22 |
| `nxdb-serve-snapshot` | Reading a shared store piece by piece, with checks | opt-in | `crates/nxdb/src/snapshot.rs`, `crates/nxdb/src/snapshot_server.rs`, `crates/nxdb/src/bin/nxdb.rs` | 2026-12-26 |
| `nxdb-shared-lru-cache` | Keeping busy partitions in memory under a size cap | opt-in | `crates/nxdb/src/cache.rs`, `crates/nxdb/src/store.rs`, `crates/nxdb/src/bin/nxdb.rs` | 2026-12-26 |
| `nxdb-sliced-sketches` | Sliced sketch: filter rows read from disk when RAM is short | opt-in | `crates/nxdb/src/sliced.rs`, `crates/nxdb/src/store.rs`, `crates/nxdb/src/router.rs`, `crates/nxdb/src/bin/nxdb.rs`, `crates/nxdb/src/partition.rs` | 2026-12-22 |
| `nxdb-span-and-trim` | Finding a page from a plain question, then cutting it to fit | on | `crates/nxdb/src/compose.rs`, `crates/nxdb/src/router.rs`, `crates/nxdb/src/bin/nxdb.rs` | 2026-12-22 |
| `nxdb-sparse-ffn` | Picking the active rows of a model layer | experimental | `crates/nxdb/src/tiers.rs` | 2026-12-26 |
| `nxdb-ssm-snapshots` | Saved model state: one file per session and step | experimental | `crates/nxdb/src/families.rs`, `crates/nxdb/src/partition.rs` | 2026-12-26 |
| `nxdb-steering-toggles` | Per-request guard toggles with child safety locked | experimental | `crates/nxdb/src/self_train.rs` | 2026-12-22 |
| `nxdb-teach-forget` | Add one text to a store, and take it out exactly | opt-in | `crates/nxdb/src/store_edit.rs`, `crates/nxdb/src/bin/nxdb.rs`, `crates/nxdb/src/mcp.rs` | 2026-12-26 |
| `nxdb-ternary-extents` | Three-value weights packed four to a byte | experimental | `crates/nxdb/src/families.rs`, `crates/nxdb/src/partition.rs` | 2026-12-26 |
| `nxdb-tier-planner` | Placing partitions on drives under a load cap | opt-in | `crates/nxdb/src/placement.rs`, `crates/nxdb/src/storage.rs`, `crates/nxdb/src/bin/nxdb.rs` | 2026-12-22 |
| `nxdb-tool-router` | Offering a model only the tools a request needs | opt-in | `crates/nxdb/src/tools.rs`, `crates/nxdb/src/bin/nxdb.rs` | 2026-12-22 |
| `nxdb-twil-8b-eval` | Turning a language model file into database files | opt-in | `crates/nxdb/src/model.rs`, `crates/nxdb/src/gguf.rs`, `crates/nxdb/src/partition.rs`, `crates/nxdb/src/bin/nxdb.rs`, `docs/research/twil-8b.md` | 2026-12-26 |
| `nxdb-versioned-docs` | Library documentation kept apart per version | experimental | `crates/nxdb/src/knowledge.rs`, `crates/nxdb/src/partition.rs` | 2026-12-26 |
| `nxdb-vs-catdb-bench` | Scoring two databases on the same search questions | experimental | `scripts/bench/nxdb34_score.py`, `scripts/bench/prepare_dbpedia.py` | 2026-12-26 |
| `nxdb-wear-budget` | Daily write budget for a drive | opt-in | `crates/nxdb/src/wear.rs`, `crates/nxdb/src/bin/nxdb.rs` | 2026-12-22 |
| `nxdb-write-probe` | Write probe with fixed caps and automatic cleanup | opt-in | `crates/nxdb/src/write_probe.rs`, `crates/nxdb/src/bin/nxdb.rs` | 2026-12-22 |

`site/tools/fixtures/example-lab.js` is a copy of one spec used only by the tests. It is not a lab of this site.

## How to change it

- Add a lab: follow [features/site-visual-lab.md](../features/site-visual-lab.md#4-how-to-use-it), then
  add its row to the table above.
- Change a model: read the cited source again, change the model, work the examples in `checks` again by hand, and
  run `node site/tools/check-labs.mjs --write --only <id>`.
- Remove a lab: delete the spec, both scene files, the id in both allow-lists in `boot.js` and the row in
  `site/tools/labs.json`, and remove its row from the table above.
- The two scene files of a lab are generated. Never edit them by hand.

## Risks of getting it wrong

- A model that does not follow the code tells readers something false about the project. The checks reduce this
  risk. They do not remove it: a reviewer has to compare the model with the cited source.
- A status of `on` for a feature that is off by default, or anything but `planned` for a feature that has no
  code, misleads readers about what ships.
- A spec is code that runs in every reader's browser. It must stay pure arithmetic and text. The checker refuses
  the obvious ways out, and review has to catch the rest.
- A lab id added to the allow-lists in `boot.js` without a scene file gives a lab page that cannot load.

# Changelog

All notable changes, [Keep a Changelog](https://keepachangelog.com) format, newest first.

## 2027-01-02 — NXDB-21: a real large store from Mathlib

### Added
- `scripts/bench/nxdb21_prepare_mathlib.py` and `nxdb21_score.py` ([commands/nxdb21-mathlib.md](commands/nxdb21-mathlib.md)) and the
  measurement [research/nxdb21-mathlib-store.md](research/nxdb21-mathlib-store.md): 187,997 Mathlib statements as a categorized store
  against SQLite FTS5. Known-item questions: NXDB first 0.81 to 0.83, FTS5 0.57. Topical questions: NXDB loses (0.785 against 0.884).

### Changed
- Plan row NXDB-21 is done; NXDB-9b stays open.
- Plan row NXDB-81: the PC check on a real DeepSeek-style model passed in all three prefix formats (single runs, short answers).

## 2027-01-02 — Build guide for the open roadmap goals

### Added
- `docs/roadmap/BUILD-GUIDE.md`. Documentation only; no row states changed.

## 2026-12-26 — A file held for a moment no longer fails a write on Windows

### Fixed
- **Windows:** when a virus scanner, the search indexer or a reader holds a file for some milliseconds, finishing a partition
  or an edit journal waits up to 2 seconds for it. Before, only the store's edits did, so `PartitionWriter::finish` and a new
  journal could fail with "access denied". All of them now use `partition::rename_atomic`.
- `scripts/sync_project_memory.py` and its test, which the entry of 2026-12-23 below names, had not reached this repository.
- Plan row NXDB-20 said that nexus-engine has a module `nxdb_bridge.rs`. It does not, so the row is "partial" again.

## 2026-12-26 — `nxdb share`: model files with each identical tensor kept once (NXDB-62)

### Added
- `nxdb share add, list, export, remove` for GGUF and safetensors files ([commands/nxdb-share.md](commands/nxdb-share.md)).
  Three quantisations of one small model take 19.3 % less disk; a fine-tune shares nothing
  ([research/nxdb62-shared-tensors.md](research/nxdb62-shared-tensors.md)).

### Fixed
- The shared-blob library, which no program called yet: two writers could drop each other's references, a removal
  deleted blobs before it saved the index, registering an id twice left its old blobs for ever, and an existing blob
  was shared without being checked.

## 2026-12-26 — Public site: a guide for tables, and skills that send stay here

### Added
- Guide "Tables with formulas and units" (`site/content/learn/tables.page`): sheets, table files, views over CSV and Parquet files, where a
  value comes from, and tables in a store. Every command was run with a program built from main
  ([features/tables.md](features/tables.md)).

### Changed
- The pages on skills and on sharing say that a pack leaves out skills that send, pay or delete, and that text typed on the last
  screen is named. The library, command and MCP pages are built from the current source.
- After #61: a copy of a server copies the signed votes, `GET /v1/pack-votes-export` is listed, and the roadmap shows
  NXDB-24 as built without a gain and NXDB-78 as not used yet in this repository.
## 2026-12-26 — NXDB-24 measured: a learned index needs 100,000 evenly spread keys, which nothing here has

### Added
- `crates/nxdb/tests/nxdb24_learned_index.rs` (ignored, a measurement) and
  `docs/research/nxdb24-learned-index.md`: `tiers::LearnedCdfIndex` against `binary_search` at equal recall, 1,000
  to 1,000,000 keys, uniform and clustered. It pays only from about 100,000 keys and only when the keys are spread
  evenly (+22 % at 100k, +20 % at 1M); it is 43 to 60 % slower at 1,000 keys and loses at every size on clustered
  keys, where one straight line fits badly (window 121,343 of 970,632).

### Changed
- `docs/roadmap/NXDB-ARCHITECTURE-PLAN.md` row NXDB-24 from "library, nothing calls it yet" to "library, measured,
  no gain here", with the two conditions that would have to hold and the lookups that do not meet them (router
  postings are bounded by the leaf count, keyed-block first keys are prefixed names, partition files are found by
  name). The row also said the index computes a piecewise-linear fit; it fits one line, and the row now says so.

## 2026-12-26 — Replay votes keep their signature, so a replica can mirror them (NXDB-105)

### Added
- `GET /v1/pack-votes-export?after=&limit=`: the stored votes as their voters signed them (pack, app version,
  counts, time, voter key, signature), ordered by `pack|voter|version`, at most 500 a page with a cursor.
  `NxdbClient::export_votes` is the client side.
- `nxdb replica pull-packs` now mirrors votes as well as packs, and prints `votes_kept` and `votes_skipped`. Every
  vote goes through `serve_votes::record` on the replica, the same path a node's vote takes, so the signature, the
  counts, the time window, the publisher-cannot-vote rule and every cap are checked there and not taken from the
  primary. At most 64 pages a pull, and the cursor must move forward.

### Changed
- `serve_votes::Stored` keeps the counts and the signature of the vote it came from. Entries written before today
  have neither (both fields default), still score where they are, and are never handed to a replica: a server
  cannot prove they were ever signed, so `export` leaves them out.

### Fixed
- The plan's note on rows NXDB-58.40..47, "votes are not replicated (stored unsigned)", was the last open gap in the
  pack commons. A replica could copy every pack but no vote, so it could not show a pack's score or an app-update
  warning without asking the primary.

## 2026-12-26 — NXDB-88 design: body read replicas by journal shipping

### Added
- `docs/research/nxdb88-body-read-replicas.md`: the design for read replicas of a body inside one owner's fleet.
  One writer, several readers; a replica bootstraps from a signed checkpoint, catches up by journal records since
  its own head, refuses a batch whole if it does not chain onto that head, carries how far behind it is in every
  answer, and refuses every write with the writer's address. It names the four things that must land first,
  starting with SHP-N1 (a signed fleet list, which does not exist), and the three things the design refuses: no
  multi-writer, no automatic failover, no partial batches. Nothing is built; the row stays open.

## 2026-12-26 — NXDB-81: prefix files in the KV cache's own format, 7.2 times smaller for DeepSeek-style models

### Added
- `docs/research/nxdb81-latent-prefix-bytes.md`: bytes and times per prefix for every KV page format, measured through
  nexus-engine's own caches, writer and reader. A latent prefix takes 639 bytes a token a layer in `int8c`; as `f32`
  it took 4,608, because the row was written twice. Sessions with `int8c` or `k8v5` pages got no prefix file at all
  before. The code is in nexus-engine pull request 603.

### Changed
- `docs/roadmap/NXDB-ARCHITECTURE-PLAN.md` row NXDB-81 from "study" to built, with the check on a real DeepSeek-style
  model still open.

## 2026-12-26 — Plan row NXDB-78 is true again: something writes the distillation id

### Changed
- `docs/roadmap/NXDB-ARCHITECTURE-PLAN.md` row NXDB-78. The row was ticked DONE on 2026-12-24 because
  `EvidenceRec.distillation_id` exists in `crates/nxdb/src/lineage.rs`, but a caller search over this repository and
  over nexus-engine found that nothing ever wrote one: the engine's merge probe filled in `None` and only unit tests
  set a value. `nexus-runtime merge-probe --distillation-id ID` in nexus-engine now writes the `nexus-distil`
  record's content id into every evidence record it attaches, so the row describes something a program does. The row
  says plainly that it was ticked early.

## 2026-12-26 — Skills hold what was shown, and skills that send stay here

### Changed
- `body pack export` leaves out own skills with a step that sends, pays or deletes and names them (`skills_left_out`). Imports skip
  such skills already, and a commons server refuses a pack with one ([features/body-pack.md](features/body-pack.md)).

### Fixed
- A skill made from a demonstration holds exactly the steps that were shown. Before, a shorter way that the screen atlas knew
  could take their place, also one without the typed text ([features/body-demo.md](features/body-demo.md)).
- Text that was typed on the last screen of a skill is named in `left_out`. The list names typed text first, and `left_out_more`
  counts what it has no room for ([features/body-skills.md](features/body-skills.md)).
- Merging lessons keeps the error samples of a lesson whose fix is not verified at the moment.
- The test that compares the help text with the program passes on Windows, where git can write other line ends. `.gitattributes`
  now gives every checkout the same ones ([configuration/gitattributes.md](configuration/gitattributes.md)).

## 2026-12-26 — Tables with formulas, units and exact numbers (OMS-D1 to D6)

### Added
- `nxdb import SHEET.nxs TABLE.nxdbp --nxs` keeps a plain-text sheet with its calculated columns in one checked file, and
  `nxdb export TABLE.nxdbp SHEET.nxs --nxs` gives the same sheet back byte for byte.
- `nxdb table show | check | eval` reads a sheet, a table or a view. All problems of a sheet come at once, with their place.
- `nxdb view new | check`: formulas over rows that stay in a CSV or Parquet file. The first open packs the rows into a copy,
  later opens read the copy. Columns that only one side has are reported.
- `nxdb explain FILE CELL --table` shows which cells a calculated value was made from.
- `nxdb store import` takes `.nxs` and `.nxdbp` files and writes one sentence per row, so that a number that reaches a model
  keeps its unit and its uncertainty.
- Guide with measurements: [features/tables.md](features/tables.md). Format: [files/nxdb-table-format.md](files/nxdb-table-format.md).
  Idea source credited in [CREDITS.md](../CREDITS.md). No new dependency.

## 2026-12-26 — The secret scan judges the change, not the branches of others

### Changed
- CI: the secret scan fails for a finding in the history of the tested commit or in its files. A finding on another branch is a
  warning in the log. Before, a made-up test token on one unfinished branch failed all pull requests
  ([commands/ci.md](commands/ci.md)).

## 2026-12-26 — A release holds the licence texts

### Fixed
- `release.yml` adds `LICENSE-MIT` and `LICENSE-APACHE` to the files of a release. Until now the programs were published without
  them. The next release has them; published releases are unchanged ([commands/ci.md](commands/ci.md)). The licences of the
  packages inside the program are named in its SBOM file (`nxdb-*.cdx.json`), without their full texts.

## 2026-12-26 — Public site: pages and labs follow the database code of 26 December

### Added
- A guide for engram tables (`site/content/learn/engram-tables.page`): what they are for, the commands, and what is checked when.

### Changed
- 35 guides, tutorials, examples and library pages and 12 labs of the public site were compared with the entries of 26 December
  below and corrected. Examples: typed text in skills, runs that were cut, older copies in the warm folder, the vault without its key,
  damaged records, snapshots of stores with tiers, waiting for a busy server, and the answers to replay reports. A second reader
  tried the changed commands with a program built from main.
- The roadmap page shows plan rows that are a library without a caller as "Built, not used yet". It reads the code to check this,
  and does not count unit tests as callers ([features/site-home-and-roadmap.md](features/site-home-and-roadmap.md)).
- The pages on sharing between agents, on skills and on the MCP server name the answers of the last repairs of the day: skills that a
  pack leaves out (`skills_left_out`), typed text whose way back took several steps, and the option of a missing folder.

## 2026-12-26 — Data of any size is kept, damage is always named, and a body keeps to its own names, keys and approvals

### Fixed
- **Stores of the library that keep one block of data** (model states, three-value tensors, ONNX and audio parts, documentation
  versions, consolidated lists, tool cards, vision indexes, `.nxm` export) take data of any size up to their limit. Before,
  anything over 1 MiB was refused unless its size was an exact power of two, or the file ended at about 3 MB. What their reader
  would refuse is refused by the writer too, before anything is changed.
- **A damaged edit journal** (`edits.journal`) is always refused. Before, a changed mark or length in one record was read
  as the end of the file, so that record and every later edit were left out without a word. An append that a crash
  interrupted is still recognised and cut ([files/nxdb-store-edits.md](files/nxdb-store-edits.md)).
- **Fractions are read back exactly.** Before, about 6 of 100 long fractions came back one last bit off. A body that held one was
  called damaged after a fold, and some recipes of model mixes could not be built again. `nxdb body verify` counts the
  values that an older nxdb stored so (`values_rounded`); such a body is sound.
- **`nxdb store teach`** with a text that is one word of exactly 65,536 bytes no longer makes the store unreadable. A store that
  was, can be read again.
- **`nxdb snapshot query | pull`** wait when the server is busy and ask again, at most 75 seconds for one request, instead of
  failing the whole question ([features/snapshot-sharing.md](features/snapshot-sharing.md)). `nxdb snapshot create` refuses a store with
  partitions on the warm or archive tier, because the snapshot would look complete and is not.
- **`nxdb body vault`** and `mcp --vault-key-dir` refuse a key that opens none of the body's fields (`wrong_key`). Before, the key
  folder of another body was taken without a word, and the body then held values under two keys. `vault_check` names a
  field that the key does not open. `list` and `forget` open no value, so they also work when the key is lost or its file is damaged.
- **`nxdb body pack export --labels`** also leaves out names from other machines in a body that an older nxdb wrote, and
  says how many (`names_left_out`). `nxdb body verify` no longer calls such a body damaged. A step into a screen of an app that is
  not exported is left out, because no import takes a pack with one end of a step, and an app named twice counts once.
- **`nxdb body pack export`** also leaves out a skill that touches a screen of an app that was not named with `--app`, and says which ones
  (`skills_left_out`, and a line on stderr). Before, the pack named a screen of that app, and no import could use the skill
  ([features/body-pack.md](features/body-pack.md)).
- **`nxdb body fork`:** an approval that was given and not used yet stays with the source; the copy asks again
  (`approvals_withdrawn`).
- **`nxdb serve --packs`** checks the screen map of a pack like its skills: a step that cannot be undone refuses the pack.
- **`nxdb lineage kinship`** says `compatible` only for a pair that a merge takes. It names what needs `--soft-metadata`
  (`soft_metadata_keys`) and why a merge would refuse the pair (`refused_because`).
- **`nxdb store research-lookup`** also finds pages on the warm tier.
- **A part of a store in an archive**, or on a warm drive that is not connected, is no longer called damaged by `nxdb branch snapshot |
  apply`, `store teach`, `store research-remember` and `nxdb lessons` (`store_part_away`). They name the command that brings it back.
- **`nxdb catdb-bridge export`** refuses a file over the 64 MiB that its reader takes, instead of writing one that nobody can
  open, and its digest covers the excerpts (format `catdb-dbrt-bridge-v2`; `v1` is still read).
- **`nxdb serve`** refuses a folder that does not exist. Before, it started without a store or made the folder.
- **Usage errors that a command finds late** show the help of that command instead of all 230 lines, also for a line that ends in the
  middle of a command (`nxdb store tiers`, `nxdb body skill`). `explain` and `compose-batch` name themselves when their question is missing.
- **`nxdb engram put`** refuses a table whose records overlap or whose keys do not rise, and **`engram get`** answers with an error
  instead of "not found" when a record beside the place of the key is damaged.
- **`nxdb store tiers`** in a store that was moved: older copies of its partitions on the warm drive stay known until `claim`. Files in
  the warm folder that the store does not use are listed (`unlisted_warm`), and `apply --remove-unlisted` deletes them. Before, a text
  that was forgotten could stay in such a copy without a word. A warm copy is deleted only after the file in `parts/` passed a full
  check; if that one is damaged, the copy stays (`kept_copies`, exit 1)
  ([features/tiers.md](features/tiers.md#troubleshooting)).
- **`nxdb store tiers` after an older backup of the store was put back**: a file in the warm folder counts as an outdated copy only when it is
  the very copy that the store noted. Before, a newer file of the same name was deleted by the next `apply` or `store forget`, although it could
  be the only copy of newer data. Archives that the store does not know are listed by `verify` (`unlisted_archives`), named by `store forget`
  when they hold the forgotten partition, and never replaced.
- **`nxdb code index --index FILE`** and `mcp --code-index FILE` never write over a file that is no code index (`not_a_code_index`).
  Before, a mistyped name destroyed the file.
- **`nxdb verify`** and every other check of a whole partition file find data that was added behind or between its segments.
- **The wear ledger** gives back what a command did not write. Before, a refused `store forget` or `compact` kept its planned
  bytes, so a few typing mistakes could use up a day. The messages show small sizes as bytes, KB or MB, not as "0.00 GB".
- **`nxdb compose --render`** warns when files of the store could not be read.
- **`nxdb store import`** of a document that was cut at 1,024 parts is answered from the import record the next time. Before,
  it was converted again each time.
- **`nxdb topic-guard define`** refuses a topic that is on and has no word (`guard_needs_words`), and all four commands warn
  about one that is in the file already.
- **`nxdb serve --count-uses`** writes the counts of the last minute without waiting for the next question, so a stopped server
  no longer loses them.
- **`nxdb replica pull-packs`** ends with exit 1 when packs were refused or could not be fetched.
- **A folder without a store, database or body** is named in words by every command that opens one (`no nxdb store there: ...`, also
  `snapshot create`), a project folder that does not exist too, and `nxdb mcp` says for each of its folders which option it is about.
  `lessons query`, `db commit` and `body journal --root` do the
  same, `db show | verify --generation N` name the current generation, and `tiers verify-seals` refuses a folder that has no such
  seals. Before, the message was "entity not found", or for `store tiers` the advice to run `init`.
- **Two programs with one body do not go on with the same skill run side by side.** Before, two MCP servers that had both opened a run
  could each hand out its next step. The position in the journal now decides, also between two that stand at the same step; the other
  program answers `run_moved`. The one step that a run waits at is handed out again to a program that takes the run over with
  `skill_resume`, so do that only when the other program has stopped. A step that sends, pays or deletes is never handed out again: a
  person is asked ([features/body-skills.md](features/body-skills.md#2-how-it-works)).
- **A skill never leaves out typed text without a word.** Text that was typed without changing the screen, such as a filled field, was
  not on the compiled route, so the skill pressed "Save" on an empty form. `body skill compile` and `skill_compile` now stop with
  `typing_left_out` and ask for `--typing include` or `--typing skip`. Text that opens another screen for a moment, such as a list of
  suggestions, cannot be part of a skill: it is named in `left_out`, with a warning. When the way back has more than one step (pick,
  then confirm), the skill is compiled without a question, and the text is named in the same way
  ([features/body-skills.md](features/body-skills.md#2-how-it-works)).
- **A lesson whose fix failed**: when the store's own text about it cannot be changed, `nxdb lessons record-failure` says so
  (`summary_not_updated`) and warns. Before, the store went on recommending the fix without a word. `lessons lookup` and `list` always show
  the text for the present state of the lesson.
- **Replay reports** (`POST /v1/packs/{id}/replays`): a malformed report is answered with 400, an old one and an unknown pair with 409.
  Before, all three were 500. The tally in the answer uses `--warn-k` as the board does.
- `nxdb notebook passage` says in words what `source_unreadable` means.

### Added
- **`nxdb body skill runs`** lists the skill runs that were cut, and **`nxdb body skill step-done`** lets the person say that the step a run
  waits at was done. It is needed for a step that sends, pays or deletes and does not change the screen: `skill_resume` asks a person about it,
  and there was no way to answer. In Rust: `Body::skill_step_done`. There is no tool for agents.
- Rust programs that keep links and document numbers beside a store can call the store's own two checks: `store::link_secret` names the
  part of a link that lets its holder in, and `EditStore::forget_from` / `Store::forget_from` forget a document only when it came from the
  named source (the parts of a long document count as that source). Both are held by `tests/shared_checks.rs`.
- A page for engram tables, which had commands and no page ([features/engram-table.md](features/engram-table.md), plan row
  NXDB-103). `nxdb snapshot serve` sends the seconds to wait (`Retry-After`) with 429 and 503 `busy`.

### Changed
- The pages say who writes the `escalation` field of a decision record (`nexus-runtime decide --escalate-below`), when a cut run answers
  `unknown_run` and when `skill_changed`, and that number words in an answer are also read behind "each".
- The pages say what the hash chain of the edit log cannot show: a log that someone with write access to the folder wrote anew
  ([features/store-edits.md](features/store-edits.md)). The pages on the notebook, wear budget, tiers, tool routing, document
  import and store history follow the program again.
- Plan rows NXDB-28 (the key of a saved state), NXDB-46 (audit receipts), NXDB-48 (self-training) and NXDB-78 (distillation ids in the evidence of a model) say
  what is a library function without a command.

### Upgrade notes
- An older nxdb opens every store and replica that this version writes, and every body with one exception: a body with names whose old
  history was removed with `body trim`. Once this version has folded it, the released older versions cannot open it any more, and
  builds of 24 to 26 December call it damaged in `verify`. Keep a copy if you may go back. A bridge file needs a reader for `v2`. The
  import record of a document that was cut is not read by an older nxdb: it converts the document again.
- A script that compiles skills can now get `typing_left_out` (exit 1). Decide once whether the texts belong into the skill and add
  `--typing include` or `--typing skip`. Look at skills that you compiled before: one that fills in a form may lack the text.
- Rust programs: `body_demo::compile_to_skill` takes a `Typing` and answers a `Compiled` (`skill`, `left_out`).
- If you moved a store with tiers and forgot a text since, run `nxdb store tiers STORE claim` once, then `apply --dry-run
  --remove-unlisted` to see what is left over, the same with `--wear-ledger FILE` instead of `--dry-run` to delete it, and `verify`. Do
  not delete these files if you put back an older backup of the store: then they may be the only copy of newer data.
- A script that keeps a stricter replica (`NEXUS_REQUIRE_PQ=1`) with `pull-packs` gets exit 1 as long as the primary lists packs that
  the replica refuses.
- `nxdb serve` no longer makes its folder: make it first (`mkdir`) for a new pack commons.
- A store whose journal was damaged in a way that was silent before does not open now. Restore it from a copy; the edits
  after the damaged record were already missing.
## 2026-12-26 — The gap board says which pack closed a gap (NXDB-104)

### Added
- `nxdb serve --embodied --packs` answers `GET /v1/embodied/gaps/board?app=&intent=&status=open|closed`: the asked
  "cannot do yet" rows (NXDB-68) with the published packs that answer them, counts only, at most five answers per row.
- `POST /v1/packs/{id}/replays`: a replay report that names one app, app version and intent of that pack, signed with
  the node's Ed25519 key (`nxdb-intent-replay-v1`). A gap counts as closed once k distinct keys say the pair worked on
  that app version and the keys that say it failed do not outnumber them. `GET` on the same route lists the pairs of
  that pack that have reports. The pack's own score (`/votes`) is untouched: a pack's overall vote says nothing about
  one of its skills.
- `body_pack::skill_pairs(segment, apps)`: the `(app, intent)` pairs a publisher signed. The pack summary keeps them
  as `pairs`, so the board does not open every pack, and a report can only name a pair the pack really carries.
- Client calls `NxdbClient::gap_board` and `NxdbClient::replay_intent`; module `serve_intents.rs`.
  Page: [features/body-gaps.md](features/body-gaps.md) section 2. Plan row NXDB-104.

### Changed
- `PackSummary` has a `pairs` field. Summaries written before today have none and are read as "no pairs known"; the
  next publish of the same pack writes the summary again, so nothing has to be migrated.

## 2026-12-26 — A decision file that was already escalated is refused by `escalate fit`

### Changed
- `nxdb escalate fit` refuses a decision file in which a record carries a top-level `escalation` field, names the
  file and the lines (at most 8), and writes nothing. Such a record comes from `nexus-runtime decide --escalate-below`, where
  the second model may have answered already, so its probabilities say nothing about the first model's confidence:
  fitting a temperature on it measures the policy against its own output and stores a temperature that looks better
  than it is. Asked for by the benchmark thread for NXDB-74. `escalate eval` and `escalate decide` are unchanged.
  New: `decision::escalated_lines` and `decision::MAX_ESCALATED_REPORTED`.
  Pages: [features/escalation.md](features/escalation.md), [commands/nxdb.md](commands/nxdb.md).

### Fixed
- `site/content/learn/notebook-and-roles.page`: the word-forms row quoted "`readable_first` rose from `55 -> 57` of
  88", which the research page no longer says since the measurement was redone; it now quotes "the 88 questions
  written by people it came first 58 times instead of 55" and reads 58 with, 55 without
  ([docs/research/nxdb97-notebook-inflections.md](research/nxdb97-notebook-inflections.md)). Reported by the sites
  thread, whose checker compares every quoted result with the page it names.

## 2026-12-26 — Public site: every page and lab compared with the program after the fixes of the day

### Changed
- **39 of 52 pages and 9 of 54 Visual Labs** follow the program of `efd636a5` (the entry below). All commands on the pages were run again
  with a build of that commit; a second reader compared each change with the code. Among the changes: approving a step beside a running
  server, `missing_edits` and `--head` for cut logs, tasks that stay reserved for 30 minutes, stores that need two topics, the
  stricter check of notebook answers, exit code 1 for work that was done in part, and servers that follow edits of other programs.
- The reference pages are rebuilt from the documents of the same commit.
- `site/examples/files/mcp_client.py` counts the length of a question in characters, as the server does, not in bytes.

## 2026-12-26 — Commands that work as their help says, exit codes that tell the truth, and a body that two programs can write

### Fixed
- **`nxdb mcp --allow-write`** holds the lock of a body only while a tool runs. Before, it kept the lock until it ended, so
  `nxdb body journal approve`, the only way to approve an irreversible step, could not run while the agent that asked for
  it was running. Two servers can now write one body in turn. A call that waits more than 5 seconds for another writer
  answers `body_busy`.
- **`nxdb store build`** and **`nxdb roles import`** refuse a corpus or roster with fewer than two topics before they write
  anything. Before, they built a store that no command could open. `nxdb lessons` says what to do about such a store.
- **`--wear-ledger`** works for `store teach`, `forget`, `import`, `research-remember` and `compact`. Before, each of them
  failed, because the flag asked for a new output while they change a store that is there.
- **`nxdb replica catalog | sync`** refuse a store folder. A copy of a store held no texts, was still reported as good, and
  a sync into a store could delete its router. The messages name `nxdb snapshot` instead. A sync also finds and repairs a
  file of the copy whose bytes changed while its size stayed the same, and so does **`nxdb replica pull-packs`**.
- **`nxdb body history --at`** with a moment before the last checkpoint no longer ends in a crash.
- **`nxdb store log` and `store history`** report edits and compactions that have no entry (`missing_edits`, exit 1), so a cut
  or deleted log no longer passes as whole, also in a store that was pulled from a snapshot. They end with exit 1 when the
  state of the store cannot be read, count every entry whose edit did not take effect, and refuse a folder without a
  store. An entry after a line that lost its line end keeps the chain, also in the logs of `nxdb serve`.
- **`nxdb escalate fit | eval | decide`** no longer use a record with impossible numbers (a probability of 5, an option that
  does not exist). `decide` answers with an error that names the wrong field, and all three count it in `invalid_records`.
- **Commands that could do only a part of their work end with exit 1**, after they printed their report: `store import` of a
  document with more than 1,024 parts, `roles import` with refused, unusable or cut roles, `escalate decide` with records that
  were not decided, `compose-batch` with questions that got an error, and `store tiers apply` with a refused move. Before, a
  script that reads only the exit code took them as done.
- **`nxdb store import`** says `truncated` only when text was left out. Before, a document of exactly
  1,024 parts was called truncated. **`nxdb roles import`** names the roles whose text was cut (`cut`).
- **`nxdb ... | head`** no longer ends in a crash, and neither does a full disk. `nxdb cat --out` writes the new file only when every
  byte passed its check, so a damaged segment leaves no half file.
- **`nxdb branch merge`** reports two new documents with the same number, and the same text under two numbers of a topic, as
  conflicts. Before, it said `merged`, and only `branch apply` refused the result. With `--strategy ours | theirs` a
  document that one side only moved to another topic keeps its old place when its new one loses. Before, it was in neither.
- **Tiers:** the questions of `compose`, `compose-batch`, `explain`, `sweep-slices`, `serve` and `mcp` can count for the
  planner (`--count-uses`, below). Before, only `store query` counted, so partitions that a server read every day were planned
  for the archive. `status`, `plan` and `apply` say in `uses_counted` which programs count. `store query --variants N` counts as one question,
  and a partition whose move was refused keeps its count, so the next `apply` tries again.
- **The wear budget** is charged with every byte that `store teach`, `forget`, `import`, `research-remember` and `compact` really
  write: whole partition files, journal, checkpoint and edit log. Before, it counted a part of them.
- **`nxdb store tiers`** without tiers names the `init` command. `verify` ends with exit 1 when it found an error.
- **`nxdb body task start`** has the same default lease as the MCP tool: 1,800 seconds instead of 600.
- **`nxdb code outline | find | refs | callers | read | replace | bench`** without `--index` read the folder instead of
  answering with nothing. A file given with `--index` that is missing, damaged or of another folder ends with exit 1, also for
  `code undo`, which no longer writes into such a file. A warning counts the files that were not read.
- **`nxdb convert export | tensor`** also read the partitions that the image and adapter stores make, and find a tensor whose
  name holds a space or another unusual character.
- **`nxdb mcp`** writes one audit line instead of two for a refused store write, and no longer ends when nobody reads its
  error output. After a failed write it gives the lock of the body back and reads the body again.
- **`nxdb lessons record-fix`** refuses a fix that is too long (`text_too_long`) instead of keeping its beginning, and so does the
  MCP tool `lesson_record_fix` (`bad_arguments`).
- **`nxdb replica sync`** with a damaged `catalog.json` in the replica checks and copies everything again. Before, it could
  not go on. It names partitions of the replica that the primary does not list. **`replica pull-packs`** and publishing a
  pack again repair a pack whose summary cannot be read; such a pack was in no list.
- **`nxdb lessons`** with a missing argument ends with exit 2 and the help, like every other command.
- **`GET /v1/partitions/<name>/range`** answers 404 for a partition that is not there. Both partition routes no longer hand
  out the files that a store keeps for its owner: lesson memory, research cache, import list, edits and id index.

### Added
- `--count-uses` for `compose`, `compose-batch`, `explain`, `sweep-slices`, `serve` and `mcp`: off by default, because these
  commands promise to write nothing.
- `--head HEX` for `nxdb serve-audit verify` and `nxdb body verify`: checks that a log or journal still holds the line whose
  hash was noted earlier. This shows lines that were cut off the end, which the chain alone cannot.

### Upgrade notes
- Scripts can meet exit code 1 in new places: `store log` and `store history` with edits that have no entry (also of a store
  that was edited before the log existed), `store tiers apply | verify`, `code ... --index FILE` with an unusable file,
  `branch merge` with the conflicts above, `replica` on a store folder, and the commands above that did only a part.
- A client that fetched `lessons.nxdbp` or another of a store's own files through the partition routes gets 404 now.
- `escalate decide` can return entries with `error` instead of `step`. `store log`, `store history`, `body verify` and `serve-audit
  verify` have new fields.
- An agent's server from before this version still keeps the lock of its body until it ends.

## 2026-12-26 — Answers name only what the sources say, and running servers follow a changed store

### Fixed
- **`nxdb notebook check`** gives a sentence a source only when every value in it equals a value of the passage: numbers
  with sign, unit and currency, dates and clock times, names with digits, `code` and quotations. Before, "8 bar" and
  "1 bar" got the source of a passage that says "1.8 bar", "2 inch" that of "1/2 inch", "5 minutes" that of "5 seconds" and
  "SHA-256" that of "AES-256". What an amount is counted by belongs to it ("5 mg per day" is not "5 mg per hour", "every 4 hours" not
  "every hour"). The same value in another common spelling is found: "10ms", "10 ms" and "10 milliseconds", "1,200" and "1200", "$5 million" and "5,000,000
  dollars", "2026-12-22", "22 December 2026", "Dec. 22, 2026" and "22.12.2026", also with months and units of time in German,
  French and Spanish. On a hard set that we made ourselves, 122 of 130 wrong values now get no source (29 before), and 103 of
  121 true sentences get theirs (85 before). [What it still does not see](features/notebook-and-roles.md#limitations-and-known-risks).
- **`nxdb notebook check`** reads each item of a list, each row of a table, each heading and each paragraph of an answer as
  a sentence of its own, so one unproven item no longer takes the source from the others. The number of a list item is not
  compared.
- **`nxdb notebook check`** no longer drops a sentence that claims something and also says "not in the sources". The part it
  shows of a long passage never ends inside a word or value.
- **`nxdb notebook` with `--doc`:** one unreadable file in a topic where no part of the documents was found no longer refuses
  every answer. It is counted in `partitions_unreadable`, and the text of the answer says that parts may be missing.
- **`nxdb serve` and `nxdb mcp`** see a teach, forget or compact by another program from the next request on. Before, the
  texts of the changed file were missing until a restart, `nxdb mcp` could still answer with a forgotten text from its
  cache, and its own writes were refused as `store_busy`. The lesson tools of `nxdb mcp` follow the same rule.
- **Search in a store:** a plain question finds its text also when partitions were already read for the whole question
  (`read_topics`, `GET /v1/snapshot/query`, `POST /v1/chat/completions`). A hit shows up to 200 characters around the match
  when that lies behind the first 200, with `... ` in front.
- **`nxdb serve`** no longer answers "no hits" when it could not search: 503 when the store does not open, and the names
  (topic and shard) of the partitions that could not be read. It refuses to start on a folder without a usable store. `POST /v1/chat/completions` answers
  400 when the last message has no text.
- **`nxdb compose`** marks with ` ... ` exactly the places where text was left out, also at the start and the end. Before,
  neighbouring sentences looked as if something was missing between them, and a cut end was not marked.
- **Lessons:** when a verified fix fails again, the taught summary says so at once, also after a new fix was recorded.
  Before, composed context went on naming the old confidence. A fix shown next that nobody tried yet is called that.
- **Lessons:** a lesson never forgets a document that is not its own summary. Before, it went by the document number alone,
  and that number could belong to another document after the summary was forgotten by hand and the store compacted.
- **Lessons:** a full memory records new failures also when a taught summary cannot be removed at that moment.
- **Pack warnings** compare the numbers in an app version as numbers, so 10.0 is newer than 9.0; the versions of a tally are
  sorted that way.
- **`nxdb mcp`** counts characters for `maxLength`, as its schema says, so text in other scripts is no longer refused by that
  check. The byte limits of single tools still apply (`nxdb_import` 1 MiB, `lesson_record_fix` 4,096 bytes, `nxdb_teach`
  64 KiB).
- **`nxdb bound`** refuses `--bpp` together with a model file, checks `--hit` for every model, and says when it is not used.
  **`nxdb bandwidth-plan`** names the listed devices and the missing room instead of one fixed three-way split.
- **`nxdb lineage`** says that compressed files cannot be compared instead of calling them unrelated. They stay refused.
- **`nxdb tools route`** no longer says `all_kept` after a cut, and **`nxdb branch merge`** lists nothing under `taken` when
  the merge was refused.
- Opening a store while another program edits it reads a whole state, instead of now and then an error or a store without
  its latest edits.

### Added
- `Store::refresh` and `Store::is_current` for programs that keep a store open.

### Upgrade notes
- `nxdb serve` on a folder without a store ends with exit code 1. It still starts, with a warning, with `--packs`,
  `--embodied`, `--tenants`, `--receipt-log-key` or `--revocations-key`, or when loose partition files are in the folder. A
  store in the server's own folder that does not open, or whose router file fails its check, always stops the start.
  Partition files are not read at that time: one that cannot be read is named in the answers. A client has to allow for
  status 503 on the two search routes.
- `GET /v1/snapshot/query` has the new field `partitions_unreadable`. `nxdb_store_list` shows `error` for a store that does
  not open.

## 2026-12-26 — Public site: search engines find the site map

### Added
- `site/robots.txt` names the site map. Two tests check that every address in the site map is a page, and that the title and
  the description of every page are filled in (`site/tools/browse.test.mjs`).

### Changed
- `site/tools/browse.mjs --live` opens one page at a time with a pause of two seconds, and stops after the host of the site
  refused three pages in a row. A refused page is reported as `refused` instead of as three faults of the page.

## 2026-12-26 — The next Linux release starts on systems from 2024 on

### Fixed
- `release.yml` builds the Linux binary on Ubuntu 24.04 and stops when it needs a glibc newer than 2.39. It used
  `ubuntu-latest`, which GitHub moved to Ubuntu 26.04, so the next release could have asked for glibc 2.43 and refused to
  start on most installed systems. Published releases are unchanged ([commands/ci.md](commands/ci.md)).

## 2026-12-26 — Public site: every Visual Lab follows the code

### Changed
- The last 25 labs that were drawn by the two old engines are written new: each has a small model that follows named
  functions and constants of this repository, worked examples that the site check runs, links to the files, and a mark that
  says whether the part is on, off until it is switched on, or an experiment. All 54 labs have this form now. A second
  reader compared every lab with the source. List: [files/site-lab-specs.md](files/site-lab-specs.md).
- The lab list is in seven groups named in plain words, and says what a lab shows and what it does not.
- The site check fails for a lab that has no spec (`LAB_STRICT` in `site/tools/check.mjs`), and the build stops when the
  lab list and the specs do not name the same labs.

### Removed
- The two old lab engines, whose numbers were made up (`_claude_studio.js`, `_gemini_studio.js`).
- The lab about a disk cache for prompt starts: that part belongs to the NEXUS engine, not to this repository. Its old
  address leads to the lab list ([configuration/site-vercel.md](configuration/site-vercel.md)).

## 2026-12-26 — Public site: the pages follow the changes of 22 to 25 December, and old addresses work again

### Added
- Guides: merge recipes, closeness of two models and test results on the record (lineage); a copy of a body from an earlier
  moment; the list of skills that agents lack; notes for an interrupted skill run; word forms in the notebook; what
  rows with few bits cost to read; and what a study says about answers to reworded questions.
- Command line page: what `nxdb` answers to a mistyped option, and `nxdb body fork`, which the help text does not list.
- HTTP page: `GET` and `POST /v1/embodied/gaps`, and the shortest token for an address that other computers can reach.

### Changed
- All 52 guides, tutorials, examples and API pages were compared with the program of 25 December. Commands whose answer
  had changed were run again, and a second reader checked every page against the code.
- `site/tools/serve.mjs` does the slash step before the redirects, as the public host does
  ([configuration/site-vercel.md](configuration/site-vercel.md)).

### Fixed
- Old addresses without `.html`, such as `/architecture` or `/wiki`, and folders under `/site/` ended at "not found".
  They lead to the new pages again. A test follows every old address in `site/vercel.json` to a page.

## 2026-12-26 — Records are read from named fields only, and nine rows of the plan are built or corrected

### Fixed
- **Every signed record (CWE-436):** a record written as a bare JSON list instead of named fields is refused, at every
  depth, as the Go and JavaScript readers already refuse it. This covers packs and all their segments, votes, tree
  heads, revocation lists, adverts, reputation events and gap reports. Before, the Rust reader accepted the list form,
  so the same signed bytes could count here and not elsewhere. The hole was real: a shared skill, its body, a step or
  an action written as a list was not seen by the check for steps that cannot be undone, so the pack commons stored
  and served a pack with a "Send" step. Checked against a build from before the fix, which stored all four such packs
  ([features/embodied-network.md](features/embodied-network.md)). A pack whose skills are malformed in any other way
  is now skipped at import as `bad_export` instead of being read as a skill without steps.
- **`nxdb body fork` (NXDB-87):** the options of the command are checked against the shared table, so a mistyped
  option is a usage error instead of being ignored.
- **Word forms in the notebook (NXDB-97):** a form of a word is never counted as rarer than the word itself, and a
  label line still scores nothing.

### Added
- **`nxdb lineage evidence` (NXDB-73):** stores measured scores beside a model's lineage and shows them, reading the
  lines that nexus-engine's `nexus-bench evidence` writes. Only results from the same benchmark and settings are
  compared ([features/lineage.md](features/lineage.md)).
- **`skill_resume` (NXDB-70):** an interrupted skill run goes on at the right step after a restart, and an action
  that cannot be undone is never repeated ([features/body-skills.md](features/body-skills.md)).
- **Signed gap reports and the gap board (NXDB-68):** every report is signed by the machine that made it, and the
  database server and the P2P-AI gateway answer alike on one shared test file ([features/body-gaps.md](features/body-gaps.md)).
- **`nxdb body fork` (NXDB-87):** copies a body up to a chosen moment, works on a body whose history was trimmed,
  takes the kept files along, and leaves nothing behind when it fails ([features/embodied-body.md](features/embodied-body.md)).
- **One key is one voice (NXDB-102):** pack scores count voters, not messages, and the answer carries `reporters` and
  `more_versions` ([features/embodied-network.md](features/embodied-network.md)).
- **Word forms (NXDB-97):** search and notebook answers follow every form of a word both ways. With two of four
  question words in another form the right passage comes first for 697 of 900 test questions (389 before); plain
  questions stay within 6 of 900 ([research/nxdb97-notebook-inflections.md](research/nxdb97-notebook-inflections.md)).
- **The needs list (NXDB-93) and peer labels (NXDB-99):** a body names the features its reader must know, and a label
  that came from another machine's pack is never published as this body's own.
- Fourteen pages that the index did not link, and new pages for the measurements and bench scripts of NXDB-77,
  NXDB-82 and NXDB-97.

### Changed
- **Votes:** the version order of the entry above this one is kept (a pre-release is older than its release), and the
  score still counts voters, not messages. The two changes met in one file, and only one order is left in the code.
- **Roadmap honesty (asked for through the coordinator by the project-sites thread, checked 2026-12-26):** sixteen
  rows marked done are relabelled **library, nothing calls it yet** after searching for callers in this crate and in
  nexus-engine (NXDB-4, 11, 12..17, 22, 23, 24, 28, 30, 33, 62, 63, 9d, 9e, 9h). Nothing was deleted, and the plan now
  says what each status word means. Three rows were corrected: NXDB-9b..d is open again, because nexus-engine does not
  mount `/v1/nexus/nxdb/guards`; NXDB-8's proof is arithmetic over made-up confidences, not a model evaluation; and
  NXDB-21 stores four theorem lines, not the Mathlib corpus.
- **README.md:** it still said "20 unit tests" and listed five commands. It now names the 48 command groups, the real
  test commands and 831 tests, and says which rows are libraries.

## 2026-12-25 — Work of 23 to 25 December that had no entry

Other parts of these days are in the entry "Records are read from named fields only" of 26 December.

### Added
- **`nxdb lineage merge --recipe-only` and `lineage materialize` (NXDB-83):** a mix of models can be kept as a recipe of a few
  KiB and built later from the same sources; the result must equal the recorded one ([features/lineage.md](features/lineage.md)).
- **`nxdb lineage kinship` (NXDB-84):** tells before a merge whether two models are fine-tunes of one parent.
- **`scripts/win_cross_check.py` (NXDB-94):** checks from Linux that the crate builds for Windows
  ([commands/win-cross-check.md](commands/win-cross-check.md)). A shared file of difficult skill steps for every executor (NXDB-71).

### Fixed
- **Signed packs:** the head must have a creation time above 0 and its one canonical form, steps and actions of a skill must be
  objects, and unknown fields in an action are refused, as in the Go reader.
- **Windows:** `nxdb` no longer runs out of stack in a debug build, and replacing a file that another program holds for a moment
  is tried again.

## 2026-12-22 — NXDB-49 is measured on the PC in full

### Added
- The last PC result (49-3, Qwen2.5-1.5B) in
  [research/nxdb49-build-from-existing.md](research/nxdb49-build-from-existing.md): a model that the store grows from an
  existing one is far ahead of a start from random numbers after the same short training (loss 2.43 against 11.15) and
  close to its source, but not better (2.24). Plan row NXDB-49 carries the three results.

## 2026-12-22 — Records from other computers are tested like a stranger wrote them, and seven faults are fixed (NXDB-92)

### Fixed
- **Packs, app ids:** every app named in a pack's signed head must be an app id (1 to 64 of `A-Z a-z 0-9 . _ : -`), for
  every reader, for the server's commons and for `nxdb body pack export` (`bad_app`). Before, only the number of apps
  was checked, so a head could carry 70,000 characters of free text as an "app id".
- **Pack commons (`nxdb serve --packs`):** a pack whose recipes hold values such as a phone number, or whose voice items
  lack a valid consent, is refused at upload with the same code its readers use. Before, the server stored and counted
  packs that no reader could import.
- **Skills and competence:** a route that is known only from another machine's pack no longer counts as this machine's
  proof. `skill_compile` answers `not_proven` for it, `skill_suggest` does not offer it, and it does not raise the
  advice of `competence`. Planning still uses it as a hint.
- **Revocation lists:** a list dated more than 2 minutes ahead of the clock is refused (`list_from_future`, HTTP 400;
  also in `nxdb replica pull-packs`). Before, such a list was kept, and every later list was then "older" and refused.
- **Revocation lists and votes:** what is posted to a running server counts from the next request on. Before, a new list
  or vote could be missed when its file had the length and the time of the one before (two writes within one tick of the
  file system's clock).
- **Consensus:** a tie between two step lists is broken by what the steps say, as in the P2P-AI gateway. Before, it
  depended on the order in which the server had read the packs, so the answer could change after a restart.

### Added
- `tests/fuzz_network_records.rs`: nine fuzz tests and six fixed tests for packs, the commons, votes, skill files,
  adverts, reputation events, revocation lists and tree heads. Each answer is compared with a second program written
  from the documented rules. The harness is shared with `tests/fuzz_untrusted_bytes.rs`
  ([commands/ci.md](commands/ci.md#fuzzing-untrusted-bytes)).
- Plan rows NXDB-99, NXDB-100 and NXDB-101 for what the tests showed and this change leaves open.

### Changed
- `NXDB_FUZZ_SEED`: every seed gives its own cases. Before, a seed and the next one could give the same.
- `serve_witness::post_revocations` (Rust library) takes the time as a fourth argument, milliseconds since 1970.

### Upgrade notes
- A skill compiled earlier from a peer's route stays. Forget it (`nxdb body skill forget`) and compile it again after the
  route has worked on this machine.
- Packs already in a commons are not checked again. Pull them into a new store with `nxdb replica pull-packs` to keep
  only those that pass today's rules.

## 2026-12-22 — A browser check for the documentation site

### Added
- `site/tools/browse.mjs`: opens every page of the site in Chromium, at desktop and at phone size, and reports errors, files
  that do not load, pages wider than the screen, pictures without a description, layout marks left in the text, Visual
  Labs that do not run or whose labels overlap, and a search, menu or theme button that does nothing. With `--live` it
  looks at the public site. Command page: [commands/site-browse.md](commands/site-browse.md).
- `site/tools/serve.mjs`: shows the built site on your own computer with the headers and redirects of the public one.

### Changed
- `site/tools/check-labs.mjs` counts every Visual Lab without a spec as old, also one that was drawn by hand.
- The reference pages follow the new help text and documents of `nxdb`.

## 2026-12-22 — A mistyped option stops the command, and the network server logs what it refuses

### Fixed
- **Every `nxdb` command** refuses an option it does not have, an option without its value, and a word too many, with
  exit code 2, one line that says what is wrong, and the help of that command only. Before, most commands skipped such a
  word silently, so a mistyped safety option was lost while the command still said it was done. Six options that do
  nothing on their own are refused without their partner: `--enforce-wear`, `--server-name`, `--label` of `safeguards`,
  `--comp-target` and `--comp-payload` of `body saga record`, and `--warn-k`. A message never repeats a value or a word
  too many, because it may be a password.
- **`cat --offset` without `--len`, `store build --compress` and `replica pull-packs --revocations-key` with a wrong
  value** are refused before anything is written. Before, an empty file, a charge to the wear ledger or copied packs were
  left behind.
- **`nxdb serve` and `nxdb snapshot serve`** log requests that they refuse while they read them (broken, too large, no
  text, a TLS handshake that breaks off) and connections refused because the server is full. The second kind is counted:
  at most one line per 10 seconds.
- **`nxdb serve`** answers a request that begins with an empty line. Before, its thread ended without an answer or a line
  in the log. A broken TLS handshake no longer holds a connection place while the server waits to say goodbye.
- **`nxdb snapshot serve`** no longer writes the part of an address after `?` to its log, as `nxdb serve` already did not.
  Both servers go on when stderr cannot be written.
- **`nxdb serve`:** the method and the path in an audit line are cut to 16 and 512 characters. Before, a client without a
  token could make a line so long that `serve-audit verify` reported a broken chain and the server did not start again
  with that log. Logs that hold such a line are read and continued now.
- **`NxdbClient` (Rust library):** the client without TLS sends its token only to an address on the same machine. Any
  other address is an error before a connection is opened; use `NxdbClient::with_tls`.

### Added
- `nxdb serve` checks the length of its tokens. Under 16 characters it does not start on an address that other machines
  can reach, and it prints a warning on this machine. `serve-tenants digest` warns too.
- One table of all commands and their options (`crates/nxdb/src/cli_options.rs`,
  [features/command-options.md](features/command-options.md)). Tests compare it with `nxdb help` in both directions.
- The help names options it left out before: `--sliced` and `--sketch-ram-mb` of the store editors, `--sketch-ram-mb` of
  `store concurrency`, and `--token` of `serve`. The options of `safeguards` and the caps of `lineage` moved to the lines
  of their commands.

### Upgrade notes
- A script with a mistyped or unknown option stops now with exit code 2. Look at the message, then correct or remove the
  option; it had no effect before. The scripts, tests and documents of the NEXUS repositories were checked: none has such
  an option.
- A server on a LAN address with a token shorter than 16 characters does not start after the upgrade. Make a new token
  with `openssl rand -hex 32` and give it to the clients.
- `audit.jsonl` has new kinds of lines: `"role":"none"` with status 400 or 413, `-` for a method or path that was not
  read, and `count` on a line with status 503. A program that reads the log should allow for them.

## 2026-12-22 — Checks that could be passed by or read wrongly now fail closed

This change fixes nine places where a safety check did less than the guide pages said. Each has a test that fails on
the version before.

### Fixed
- **Topic guards:** the word list of the locked child-safety topic can only grow. It can no longer be defined without
  words, and words given earlier are kept. All other topics are replaced as a whole and stay switchable, as before.
  Two changes at the same time both count, and a word list that could not be read again is refused before it is saved.
- **`nxdb verify`, `safeguards verify`, `snapshot verify`, `pull` and `query`, `db verify`, `body pack verify` and
  `import`, `topic-guard define` and `toggle`:** an unknown option, an option without its value, a second option of a
  kind that counts once, or a second path is refused (exit 2) instead of skipped. `verify` refuses trust options
  without `--sig`.
- **Pack inbox of `nxdb mcp`:** `NEXUS_REQUIRE_PQ=1` holds there too, whatever a request says.
- **Body packs:** the rule that a shared skill never sends, pays or deletes now covers the shared screen map as well.
  Such steps are left out on import (`edges_refused`) and on export, and ones imported earlier are never planned,
  listed or handed out by a skill. `body skill import --peer` follows the same rule. Names with a `/` in them ("Pay
  $4.99/month") are read whole.
- **`store build`, `teach`, `import`, `research-remember` and the `url:` items of trails:** a link that carries a token,
  key, password or signature is refused instead of stored in clear.
- **`store forget` with tiers:** the older warm copy is removed at once. The report names every place that may still hold
  the text (`text_may_remain_in`), with the steps on stderr; so do `research-remember`, `branch apply` and `lessons
  delete`. Old copies that `store tiers apply` or `move` cannot delete are listed in `not_removed`; messages of the
  tiers commands name commands that exist.
- **A copy of a store (`cp -r`)** no longer changes or deletes files in the tier folders of the original.
- **`store tiers verify`** no longer reports an edited partition's older warm copy as an error (`outdated_warm`), and
  **`store tiers move`** ends with exit code 1 when a move was refused.
- **Signing:** `nxdb sign` checks the whole file first and refuses a damaged one (`damaged_partition`).
- **Keys on Linux and macOS:** the signing key and the vault key are refused when others can read or change the file or
  another account owns it (`key_not_private`). New key folders are made with mode 0700, and a new key is never put
  inside the body folder, also not through a link.
- **`nxdb mcp --vault-key-dir`** pointed at a wrong folder stops with `no_key` instead of making a second vault key.

### Added
- `store tiers claim` makes a store that was moved the owner of its tier folders again; `store tiers deleted ARCHIVE`
  records that you deleted a detached archive, so that forgets stop naming it
  ([commands/nxdb-store-tiers.md](commands/nxdb-store-tiers.md)). `detach` says how many partitions exist only in the
  archive (`only_here`), `status` whose files lie in the tier folders.
- `snapshot verify` takes `--pin-root HEX`.

### Changed
- Reports say what they did not check: `nxdb verify` prints `signature_checked` and `not_checked`; `snapshot verify` and
  the quick `db verify` print `not_checked`. The field `ok` keeps its meaning.
- A snapshot without a signature is named as such when a key was given.
- `topic-guard define` prints `words` (how many the topic has now). The guard's change log records the number of words
  and their SHA-256 before and after each change, and refused changes of the locked topic. A guards file whose locked
  topic has no words gives a warning in every `topic-guard` command.
- `snapshot serve` refuses a users file that group or others can write. `nxdb serve` warns when every user of the
  machine can read the TLS key; it still starts.
- `nxdb sign` takes about as long as `nxdb verify`, because it reads the whole file.

### Upgrade notes
- A script that passed an option these commands do not know, or trust options without `--sig`, now stops with exit
  code 2.
- `snapshot serve --users FILE` does not start while group or others can write FILE. Many systems make new files
  group-writable, so look before you upgrade: check its lines, then run `chmod 600 FILE`.
- A key file with open permissions is refused until you decide what to do with it; the message and
  [files/nxdb-partition-signature.md](files/nxdb-partition-signature.md) give the steps. This also concerns keys that a
  Kubernetes pod mounts with `fsGroup`.
- Tiers made before this version: run `nxdb store tiers STORE claim` once per store. Until then queries work, but
  nothing is moved to the tier folders and older copies there stay.
- A program that teaches pages it found by itself gets `bad_url` or `bad_source` for a link with a secret: skip that page.
- Nothing you already have is rewritten or deleted by the upgrade: stores, archives, keys, guard files and logs stay as
  they are. What a forget cannot clear is listed in [features/tiers.md](features/tiers.md#forgetting-a-document) and
  [features/store-edits.md](features/store-edits.md#what-stays-readable-after-a-forget).

## 2026-12-22 — Public site: guides, tutorials, examples and API pages rewritten from the code

### Added
- Hand-written pages are text files in `site/content/` ([features/site-pages.md](features/site-pages.md)). Command help,
  tool lists, constants and measured figures on them are read from the source files while the site is built.
- `site/tools/check-pages.mjs` ([commands/site-check-pages.md](commands/site-check-pages.md)): refuses a page that names
  a command, flag, link, constant or figure that does not exist, or that has no plain-words and no honest-status box.
- `site/tools/package.json` and its lock file: the pinned packages of the site builder
  ([configuration/site-tools-package.md](configuration/site-tools-package.md)).
- A partition reader for the browser: it opens a `.nxdbp` file, draws it and checks every chunk
  ([features/partition-reader-web.md](features/partition-reader-web.md)).
- The partition format page describes compressed segments (`frames`) and says how the segment kind is hashed
  ([files/nxdb-partition-format.md](files/nxdb-partition-format.md)).

- 27 guides, 10 tutorials, 3 example programs ([files/site-example-programs.md](files/site-example-programs.md)), and new
  pages for the command line, the HTTP and MCP servers, the Rust library, the measurements and the tests. Every command
  on them was run with a real build, and a second reviewer checked each page against the code.
- `docs/commands/nxdb.md` describes `convert`, `lineage`, `nxm`, `store stats`, `store passages`, `sweep-slices`, `engram`
  and `bandwidth-plan`, and lists the environment variables.

### Removed
- The example apps `guards-console` and `snapshot-explorer`. They called web routes that do not exist or a server that
  answers no page of another origin. Their addresses lead to the examples page.

### Fixed
- All diagrams of the reference pages are drawn. Before, 56 of them showed as raw text. The site check now refuses a
  diagram that could not be drawn. One diagram of [features/lineage.md](features/lineage.md) had unquoted labels.
- `scripts/mcp/conformance_client.py` expected exactly six tools and failed since the server lists nine. It now asks for the
  basic six and that every listed tool only reads ([commands/mcp-conformance-client.md](commands/mcp-conformance-client.md)).
- Documents that no longer matched the code: key revocation in [features/partitions.md](features/partitions.md), the writing
  store tools in [features/mcp-server.md](features/mcp-server.md), packs of replicas in
  [features/network-server.md](features/network-server.md), the Windows run in
  [features/storage-planner.md](features/storage-planner.md), and three comments in the source.
- The error text for an unknown `nxdb store` command names `history` and `tiers` too.
- The old address `/screenshots` led to a page that does not exist. It now leads to the Visual Lab.
- Long file paths in the previous and next links made five reference pages scroll sideways on a phone. They wrap now.
  All 336 pages were opened in Chromium at desktop and phone size.

### Security
- The builder's scripts and the page sources are no longer published with the site
  ([configuration/site-vercelignore.md](configuration/site-vercelignore.md)).
- Pages may connect to this site only (`connect-src 'self'`) and no page may be framed. The exceptions for the two
  removed example apps are gone, and the site check refuses a looser rule for a sub-folder
  ([configuration/site-vercel.md](configuration/site-vercel.md)).

## 2026-12-22 — Public site: home and roadmap pages from checked sources, and no private repository names

### Changed
- The home page is rewritten. Every measured figure names its study and the build stops when the study no longer holds
  it. The commands on it were run with a real build. Removed from it: a guards web route that does not exist, two
  timings without a source, "297 tests passing" from an old run, and the idea-list totals
  ([features/site-home-and-roadmap.md](features/site-home-and-roadmap.md)).
- The roadmap page reads the status from the column with that name. It used to take the third column of every table, so
  several rows showed another column as their status. It now also says which built parts no command uses yet (14 rows)
  and which rows missed their goal. The totals of the generated idea lists ("1,652,200 goals") are gone: the audit note
  of 2026-12-19 in those lists says that "verified" there only means that the rows were counted.
- Code blocks, code tabs and tutorial steps on all pages use the markup that the style sheet knows. Before, the title
  bar, the copy button, the tabs and the step numbers had no style.
- Visual Labs show a unit in the singular for exactly 1, and slider values with thousands separators. The steering
  toggles lab says "1 = on" in the label.

### Security
- Pages and data files of the public site no longer name a private NEXUS repository. The shared file
  `site/tools/ecosystem.mjs` has a new function `hidePrivate()`; the builder writes every page through it, and the
  site check fails when such a name is left ([files/site-ecosystem.md](files/site-ecosystem.md)). The documents in
  the repository are unchanged.

### Added
- `site/tools/ecosystem.test.mjs`: 8 tests of the shared cross-site rules (all spellings, paths, anchors, a long
  hostile text, and a stand-in site that breaks each rule).
- `site/tools/roadmap.mjs`, `site/tools/home.mjs` and `site/tools/roadmap.test.mjs` (8 tests).

## 2026-12-22 — FocusQueue planning rows corrected: ideas only, no licence (FQK-1)

### Fixed
- `docs/roadmap/universal-500k-wave2/E01.tsv`: the 2,500 generated FocusQueue rows said `verified_contract`, 250 of them
  as `NativePort`. FocusQueue publishes no licence and nothing of it was ported. The rows now say
  `ideas_only_no_licence`, as in nexus-engine since its pull request 530, and
  [the index page](roadmap/UNIVERSAL-500K-WAVE2-ECOSYSTEM-INDEX.md) explains it.

Documentation only. No code, `LICENSE` or `NOTICE` file changed.

## 2026-12-22 — Visual Lab: 28 more labs follow the code, one removed

### Changed
- 28 labs moved from the old generic engines to the spec format, so their numbers are worked out from a rule in a
  named source file. The full list with files and names: [files/site-lab-specs.md](files/site-lab-specs.md). Each
  spec was written from the source and then checked against it a second time.
- The lab side panel no longer shows the main number twice, and long table heads wrap instead of being cut off
  (`site/assets/lab/studio-model.js`, `scenes-gemini/_chart_studio.js`, `site/assets/site.css`).

### Removed
- The lab `nxdb-runtime-guards`. It showed guard routes of a web server that are not in this repository. Its address
  now leads to the guard registry lab, which shows the guards that are in the code.

### Known limits
- 26 labs still use the two old generic engines. `node site/tools/check-labs.mjs` prints the count.

## 2026-12-22 — NXDB-49 PC results: the quick merged model does not beat its best source (49-1); distil savings hold with a 7B teacher (49-2)

### Added
- PC results in [research/nxdb49-build-from-existing.md](research/nxdb49-build-from-existing.md) and on plan row
  NXDB-49. No code changed. 49-1 (Qwen2.5-1.5B, LiveCodeBench v6 easy 40): base 1/40, Instruct 14/40 (35.0 %), the
  store's linear merge 0.5 / 0.5 of the two 10/40 (25.0 %); merged minus Instruct -10.0 points (95 % interval -22.5 to
  +2.5). Decision: the linear merge stays a checked reference with lineage records and is not offered as a way to make
  a better model. 49-2 (7B teacher): exact repeats 12/12 from distilled store pages in 1.04 ms instead of 115 teacher
  tokens / 236 s; paraphrases 0/12; 0 wrong pages. Evidence: nexus-engine HistoryTest runs
  `2026-12-22_135016Z_lcb-nxdb49-quick-model-pc_3a42f9f` and `2026-12-22_135016Z_runtime-nxdb49-distil-real-pc_3a42f9f`.

## 2026-12-22 — Visual Lab: labs run a model taken from the code

### Added
- A lab format with one file per lab (`site/assets/lab/specs/<id>.js`): title, summary, honest status, cited
  source files, formula, sliders, cases, a `model` function and hand-worked examples. Docs:
  [features/site-visual-lab.md](features/site-visual-lab.md), [files/site-lab-specs.md](files/site-lab-specs.md).
- `site/assets/lab/studio-model.js` (shared rules), `scenes/_structure_studio.js` (steps view) and
  `scenes-gemini/_chart_studio.js` (chart view). Both views of a lab now show the same numbers.
- `site/tools/labs.mjs` and the command `site/tools/check-labs.mjs` (`--strict`, `--write`, `--json`, `--only`).
  Docs: [commands/site-check-labs.md](commands/site-check-labs.md). `site/tools/check.mjs` runs the same checks.
- `site/tools/labs.test.mjs` (13 tests) and `site/tools/fixtures/example-lab.js`.
- First lab on the new format: `nxdb-wear-budget`, following `crates/nxdb/src/wear.rs`.

### Changed
- A lab page with a spec shows its status, its formula and links to the source files it follows.
- The view switcher says "Claude view: the steps" and "Gemini view: the numbers" on every lab.
- `site/assets/site.css`: long file paths and formulas in the lab side panel wrap on a phone.

### Known limits
- 55 labs still use the two old generic engines, which show numbers that come from no measurement. They are
  converted or removed next. `check-labs.mjs` prints the count.

## 2026-12-22 — Public site: only real site changes are deployed

### Added
- `.github/workflows/site-live.yml`: when a push to `main` changed a file under `site/`, the branch `site-live` is
  moved forward to that commit. Docs: [configuration/site-live-workflow.md](configuration/site-live-workflow.md).
- `site/tools/site-live.test.mjs`: 8 tests that run the workflow's script against a stand-in for the GitHub command.

### Changed
- `site/vercel.json`: Vercel deploys `site-live` and `site-preview/...` branches, and no longer `main`. The Vercel
  project's Production Branch has to be set to `site-live` in the dashboard.

### Removed
- `ignoreCommand` in `site/vercel.json`. A deployment it skips still counts toward Vercel's limit of 100 a day.

### Fixed
- [configuration/site-vercel.md](configuration/site-vercel.md) said it was not documented whether a skipped
  deployment counts. Vercel documents it: it counts. On 2026-12-22 the allowance ran out and new deployments were
  refused; of 134 first-parent commits on the four `main` branches in 24 hours, 3 changed a site.

## 2026-12-22 — Notebook finds and shows the asked fact more often (NXDB-91)

### Changed
- `nxdb notebook prompt | check` (`crates/nxdb/src/notebook.rs`), two catdb changes ported and three NXDB rules
  added. Measured without a model on four nexus-engine question sets (88 questions): the asked fact is readable in
  the shown passages for 86 (73 before) and stands in the first shown passage for 55 (32 before).
  [research/nxdb91-notebook-retrieval.md](research/nxdb91-notebook-retrieval.md).
  - Ranking (catdb NTI-148): a word with a hyphen or an underscore also counts as its parts, so "section" finds
    "per-section" and "records" finds `MAX_RECORDS`.
  - Shown part (catdb NTI-146): a passage over 1,000 characters is no longer cut at its start. The shown part is
    built around the sentence that best matches the question (`notebook::window`).
  - NXDB's own rules for the shown part: sentences are compared with the ranking words; a question word counts
    more the fewer sentences of the passage hold it; the importer's two label lines (`name › heading`,
    `Source: name`) never score. Each closes a miss seen in the measurement or in a unit test.
- Against catdb's newest build (nexus-engine c6c56bffc) the notebook shows the same passages in the same order on
  263 of 263 questions (170 before this change). The shown text of a long passage differs on 12 of them, by the
  three NXDB rules.
- `shown_digest` now covers the shown part, which depends on the question. A digest from an older build does not
  match for a store with passages over 1,000 characters: `check --expect` answers `sources_changed` and `prompt`
  has to run again. Stores are unchanged (no format change).
- `scripts/bench/nxdb54_notebook_vs_catdb.py` also counts `same_passages` (same paragraphs, same order, whatever
  part is shown) and `long_passages`.

### Added
- `scripts/bench/nxdb91_notebook_retrieval.py`: the model-free measure used above (answerable, picked, readable,
  first passage, time per call) for one or more `nxdb` builds.
  [commands/nxdb91-notebook-retrieval.md](commands/nxdb91-notebook-retrieval.md).
- [commands/nxdb54-notebook-vs-catdb.md](commands/nxdb54-notebook-vs-catdb.md): the page the side-by-side script
  did not have yet.
- Plan rows NXDB-97 (other word forms in the notebook ranking, measure first) and NXDB-98 (a notebook gate with a
  real model on NXDB).

### Fixed
- The doc comment of `prepare_ask` said "BM25 top 4"; the notebook has shown up to six passages since 2026-12-19.

## 2026-12-22 — "Cannot do yet" counts with gap reports (NXDB-67), skills found by intent (NXDB-69)

### Added
- `crates/nxdb/src/body_gaps.rs` (NXDB-67, plan section 2.17; the body side of NXDB-58.W8 / ENW-8): the body
  counts what it could not do, per app and intent (records kind `gap`, value
  `[no_skill, no_route, diverged, gave_up, first_ms, last_ms]`, at most 4,096 rows, no format change). `note`,
  `list`, `reports`, `forget`. A gap is closed while a skill tagged with its intent arrived at or after its last
  note, and opens again on the next note. [features/body-gaps.md](features/body-gaps.md).
- `reports` builds the exact bodies the P2P-AI gateway's `POST /v1/embodied/gaps` takes: one `cannot_do` per open
  gap noted at least `min_count` times, and one `a11y` summed over the screens whose every control reported
  reachability. It prints them; nothing is sent.
- CLI `nxdb body gap list | note | reports | forget`; MCP store name `gaps` with `gap_list`, `gap_reports` and the
  write tool `gap_note` (44 store tools; `--stores all` now names fourteen stores). The MCP validator understands
  the gateway's app version pattern.
- `Atlas::a11y_measured(app, max_controls)`: accessibility sums over fully measured screens only, taken in state-id
  order within a control cap, with the number of screens left out.
- NXDB-69: `Skills::list_by(app, intent)`, MCP `skill_list {intent}` (each listed skill shows its `intent` when
  tagged), CLI `nxdb body skill list --intent WORD`; an off-menu word is refused instead of answered with an empty
  list. `Skills::tagged()` gives the `(app, intent)` pairs the library covers and when each newest tagged skill
  arrived.
- NXDB-69: `body_pack::skill_intents(segment)`: the sorted distinct intent words of a pack's skills, for a hub's
  search index; a malformed segment or an off-menu word answers `bad_skills_segment`.

### Changed
- `Atlas::apply_state` takes what a sighting measured as one `Sighting` value (picture hash, node count,
  accessibility counts) instead of three arguments. No behaviour change.
- Docs: `--intent` on `nxdb body skill compile` (built with ENW-29) is now in
  [commands/nxdb.md](commands/nxdb.md).

### Fixed
- Clippy 1.97 (`cargo clippy --locked -p nxdb --all-targets -- -D warnings`, the CI gate) failed on three lines
  from earlier commits of this thread: `body_resolve.rs` (a range loop that indexed a slice, from ENW-34),
  `body_atlas.rs` (`apply_state` had eight arguments, from NXDB-58.W7) and `bin/nxdb.rs` (a needless borrow in
  `body a11y`). All three are fixed; the gate passes locally with the pinned toolchain.

## 2026-12-22 — Public site: served from its root, linked with the other NEXUS sites

### Added
- One list of the public NEXUS sites, `site/tools/ecosystem.json`, read by `site/tools/ecosystem.mjs`. The same
  files are kept in the four repositories that publish a site. The builder writes from it: a project bar under the
  page header, the "NEXUS projects" row of the footer, the project cards and table on the home page and the
  repository table on the credits page. Docs: [files/site-ecosystem.md](files/site-ecosystem.md).
- `site/tools/check-ecosystem.mjs` and the same rules inside `site/tools/check.mjs`: this site keeps the pages it
  promises to the other sites, links only to pages they promise, and links to no repository outside a public
  allow-list. `--live` asks the other sites over HTTPS. Docs:
  [commands/site-check-ecosystem.md](commands/site-check-ecosystem.md).
- [configuration/site-vercel.md](configuration/site-vercel.md): every key of `site/vercel.json`.

### Changed
- `site/vercel.json`: Vercel deploys only `main` and branches named `site-preview/...`, and skips a deployment
  when nothing under `site/` changed. On 2026-12-22 the four site projects had made 76 deployments in 24 hours,
  against an account limit of 100 a day.
- Visual Lab (`site/assets/lab/core.js`, `site/assets/site.css`): labels are placed each frame so they do not cover
  each other or leave the stage (a label first drops its second line, then moves a little, and is hidden only when
  no place is free); a narrow stage fits the scene by its shape instead of its width; smaller label type on phones.
- The date in the page footer is the date of the last commit, not a fixed text.
- The Vercel project's root folder is `site` (was the repository root). Old `/site/...` addresses redirect.

### Fixed
- The site's home address answered "not found": pages were only reachable under `/site/`, and the headers in
  `site/vercel.json` were not sent. Fixed by the root folder setting above; it takes effect with the next
  deployment.
- Phone layout: wide tables and code blocks scroll inside their own box instead of widening the page. The home page was 146 pixels wider than a 390 pixel screen.

### Removed
- The hand-written project lists on the home page, the credits page and in the footer.

## 2026-12-22 — Plan: what the newer capabilities open up for NXDB (NXDB-67..96)

### Added
- Roadmap section 2.17 (owner ask 2026-12-22 11:41Z): 30 rows that connect NXDB to the sharing hub, benchmark
  scores, distillation and LoRA records, the big-model kernels, the embodied network and the IDE, each with a
  worth-it verdict on speed, accuracy and usage, plus parity and hardening rows. 18 judged worth building, 4 to
  measure first, 4 for later (they wait on a licence label or another thread's row), 4 judged not worth it (kept
  listed with the reason).

## 2026-12-22 — MCP write budget without a deprecated call

### Changed
- `mcp.rs` takes a write from the session's `--max-writes` budget with a compare-exchange loop instead of
  `AtomicU64::fetch_update`, which newer Rust toolchains report as deprecated (warning seen in nexus-engine's CI;
  not reproduced on the local 1.97 toolchain). Same behaviour: atomic, refuses at the cap (`write_budget_spent`),
  builds without the warning on the workspace's minimum Rust (1.89) and on newer ones. Tests: `tests/mcp_stdio.rs`.

## 2026-12-22 — NXDB-58.W7 / ENW-30: accessibility counts per screen state in the atlas

### Added
- `body_atlas::A11y`, `a11y_of`, `CONTROL_ROLES`, `Atlas::a11y(app)` (`A11yReport`, `A11yState`), `Atlas::a11y_stored`;
  optional `UiNode.focusable`; optional `a11y` (`[controls, unlabeled, unreachable, reach_reported]`) on the stored
  state and on the journal record `atlas_state`. CLI `nxdb body a11y <body-dir> --app APP`, MCP tool `atlas_a11y`
  (read-only; 37 body tools). Counts come from the tree's structure only and are what the P2P-AI gateway's `a11y`
  gap report takes (ENW-7). Docs: features/embodied-body.md, features/mcp-server.md, files/nxdb-embodied.md,
  commands/nxdb.md.

### Changed
- `Body::observe_tree` records the counts with a new state or when they change; a repeated sighting writes the
  same bytes as before. The state id, packs and every other answer are unchanged. Bodies that carry counts need an
  `nxdb` from this date or later to read (older builds refuse the unknown field).

## 2026-12-22 — ENW-29: optional intent tag per skill (packs)

### Added
- `body_skills::SKILL_INTENTS` / `check_intent`, `SkillRec.intent`, `Skill.intent`, `Op::SkillAdd.intent` (all
  optional), `Body::skill_compile_tagged`, MCP `skill_compile` `intent`, CLI `body skill compile --intent`. Exports and
  packs carry the tag inside the skill digest only when present; untagged ones are byte-identical to before. Shared
  vector `crates/nxdb/tests/data/enw29-intent-pack-vectors.json` (test `enw29_intent_tag_in_packs`). Docs:
  features/body-skills.md, files/nxdb-embodied.md.

## 2026-12-22 — ENW-27: shared reputation vector for the P2P-AI gateway

### Added
- `crates/nxdb/tests/data/embodied-reputation-vector.json` + test `reputation_vector_with_the_p2p_ai_gateway`
  (tests/embodied_network.rs): 21 reputation events with clocks and exact answers, so `nxdb serve --embodied` and the
  gateway's `embodied_trust.go` cannot drift. `.gitleaksignore` lists its public test keys. Docs:
  features/embodied-network.md.

## 2026-12-22 — ENW-34: closest name first when a skill step's control is missing

### Added
- `crates/nxdb/src/body_resolve.rs` + `Body::skill_resolve` + MCP tool `skill_resolve`: a replayed skill step whose
  control was renamed tries the visible control with the most similar name (same role, ratio >= 0.6, lead >= 0.15)
  before a model is asked; irreversible steps or candidates stop for a person. 156 of 217 ENW-23 items picked with 0
  wrong (shared vector `tests/data/enw34-resolve-vectors.json`). Docs: features/body-skills.md, features/mcp-server.md.

## 2026-12-22 — NXDB-58.W2, W3, W5, W13: network records of embodied bodies

### Added
- `body_directory.rs` (W2): signed, coarse machine adverts and a directory; `nxdb body advert`; `GET/POST /v1/bodies`.
- `serve_consensus.rs` (W3): skills and recipes at least k publishers share, `GET /v1/pack-consensus` (with `--packs`).
- `body_witness.rs` (W5): second-machine verdicts over receipts, `nxdb body witness sign|attach|list`, done rule `witnessed`.
- `body_reputation.rs` (W13): counts and score from receipts proven in the witnessed log, `GET/POST /v1/reputation`.
- `nxdb serve --embodied` (off by default), `NxdbClient::{advertise, find_bodies, pack_consensus, report, reputation}`,
  `serve_witness::{verify_inclusion, root_at, revoked_keys}`.
- Shared vector `crates/nxdb/tests/data/embodied-network-vectors.json`, tests `tests/embodied_network.rs`, bench binary
  `network`, feature page embodied-network.md, study nxdb58-network-records.md.

### Changed
- A body whose rules use `witnessed` is refused by older builds (unknown rule, fail closed).
- `tests/nxdb41_adapter_routing_real.rs`: a type alias, so clippy 1.97 passes again.

## 2026-12-22 — Growth caps read free disk space on Windows (PC-NXDB-47 finding)

### Fixed
- `growth_caps::free_disk_bytes` now reads `GetDiskFreeSpaceExW` on Windows (bytes available to the caller). Before,
  it returned None there, so every Grow, Merge, Self-train generation and Distil page with a free-disk floor was
  refused on the PC ("free disk space could not be read"). Failures still return None and the floor still refuses
  (fail closed). Test `free_space_is_read_on_unix_and_windows`; Windows build checked with
  `cargo check --target x86_64-pc-windows-gnu --lib --tests`.

## 2026-12-22 — NXDB-47/49: `nxdb lineage` CLI and soft-metadata merges

### Added
- `nxdb lineage merge|grow|export|show` (crates/nxdb/src/bin/nxdb.rs): build by reference, rebuild to a verified GGUF,
  show the record; growth caps as flags. Docs: features/lineage.md.
- `lineage::merge_linear_with` + `MergeOptions { soft_metadata }`: same-parent sources may differ in
  `tokenizer.chat_template` and `<arch>.context_length` only; recorded in the new optional lineage field
  `metadata_from_first` (absent when empty, so older records read unchanged). Unit test
  `soft_metadata_allows_only_template_and_context_length`.

### Measured
- NXDB-47 logits pass in the cloud (nexus-engine 7aa884add): see the plan row.
- Qwen2.5 Coder 0.5B Instruct vs Qwen2.5 0.5B Instruct: weight cosine 0.52, refused by the kinship check (not a
  same-parent pair for merging); Qwen2.5 0.5B base vs Instruct: 0.9975.

## 2026-12-22 — NXDB-58.W12: irreversible skill steps refused at pack import and on the commons server

### Added
- `body_pack::IRREVERSIBLE_WORDS`, `target_irreversible`, `irreversible_skills` (same rule as P2P-AI `embodiedpack.IrreversibleSkills`).
- Shared vector `crates/nxdb/tests/data/enw12-irreversible-vectors.json` and tests `enw12_irreversible_vectors_match`, `import_skips_a_skill_with_an_irreversible_step`.

### Changed
- `body_pack::import` skips a skill with an irreversible step (`irreversible_step`); `serve_packs::publish` refuses such a pack (HTTP 400 `irreversible_step`).

## 2026-12-22 — NXDB-45 done on real models

### Changed
- Plan row NXDB-45: one bundle store with three real model families answers each family's prompts with bit-identical logits to the separate stores (nexus-engine run 2026-12-22_041832Z_runtime-nxdb45-bundle-real_593baa5).

## 2026-12-22 — NXDB-41: adapter routing measured on real prompts; confident pick

### Added
- `imagegen::AdapterTable::pick_confident` and `CONFIDENT_RATIO` (1.5): a pick only when the best score is at least 1.5 times the runner-up's.
- `crates/nxdb/tests/nxdb41_adapter_routing_real.rs` (skipped without `NXDB41_ADAPTER_SET`) and `scripts/research/nxdb41_civitai_set.py` (public Civitai API, safe-for-work models only; the set is not committed).

### Changed
- Research nxdb41-42-image-vision.md: on 240 real prompts of 40 LoRAs, plain keyword picks are 14-22 % right with most picks wrong; learned caption words reach 41 %; the confident pick is right 83 % of the time and gives 1 of 48 base prompts an adapter (trigger-word baseline: 28 %, 31 of 48).

## 2026-12-21 - Relevance floor also checks exact documents (NXDB-PC-26)

### Fixed
- `compose --min-overlap`: a document found by a one-word run ("long" in "How long should I boil an egg?") counted
  as exact and skipped the floor, so off-topic questions still got passages on the PC (2 of 4). The floor now
  applies to every document; one holding the question as written always passes. Study
  (`docs/research/nxdb-relevance-floor.md`): same on-topic and phrase hits, off-topic empty 31 -> 50 of 62, off-topic
  context 164 -> 55 estimated tokens. Test `relevance_floor_drops_unrelated_documents_only` covers the one-word run.

## 2026-12-21 (compose relevance floor)

### Added
- `ComposeCfg::min_overlap` and `nxdb compose --min-overlap F` (0 = off): documents that do not hold the question
  as written must share at least this share of its content words; report field `dropped_irrelevant`. PC check
  NXDB-PC-20 finding (off-topic chat got unrelated store passages). 0.5: same on-topic hits, off-topic context
  974 -> 159 tokens (`docs/research/nxdb-relevance-floor.md`, `scripts/bench/nxdb_relevance_floor.py`). The
  nexus-engine chat hook passes 0.5 by default.

## 2026-12-21 — NXDB-41-2/41-3 passed in the cloud

### Changed
- Plan row NXDB-41: video from NXDB partitions is frame-identical, and resuming from an NXDB latent cache is byte-identical at 32 % of the recompute time (nexus-engine run 2026-12-21_100658Z_runtime-nxdb41-video-resume_d3b3a20).

## 2026-12-21 - Plan: omasheet concepts (OMS)
### Added
- [roadmap/OMASHEET-CONCEPTS.md](roadmap/OMASHEET-CONCEPTS.md): this repo's rows of the omasheet concepts plan (ideas from omasheet, MIT, no code copied); full
  plan in nexus-engine `docs/roadmap/OMASHEET-CONCEPTS-PLAN.md`, shared `.nxs` format OMS-X1.

## 2026-12-21 (apply a knowledge-branch catalog to a store)

### Added
- `nxdb branch apply <repo> <branch|commit> <store> [--from STORE ...] [--dry-run]` and
  `nxdb::branch_apply::apply_catalog`: a merged branch now changes a real store (forget / teach with the catalog's
  ids), texts found by digest in the store or source stores; `Store::texts_for_digests`. Tests in
  `branch_apply.rs` (merge -> apply -> query finds the new document; refusals before any write). Closes the UNXDB-1
  "merge does not apply to a store" TODO.

## 2026-12-21 — PC-NXDB-41-1 passed on the PC

### Changed
- Plan row NXDB-41: SD 2.1 from NXDB partitions is byte-identical on the owner's PC as well (8-draw repeat control clean, 2 cases identical). The earlier PC failures were caused by faulty memory, not NXDB.

## 2026-12-21 (lookup tests on Windows)

### Fixed
- `lookup` unit tests: the temp folder name held the debug text of an `Instant`, whose `:` Windows refuses (os error
  267, 10 of 11 tests failed in PC check NXDB-PC-25). Names now use process id, a counter and wall-clock nanos.

## 2026-12-21 — NXDB-41: SD 2.1 from partitions pixel-identical

### Changed
- Plan row NXDB-41: the real SD 2.1-base check (PC-NXDB-41-1) passed in the cloud with 0 differing bytes in 2 cases (nexus-engine run 2026-12-21_003903Z_runtime-nxdb41-sd-real_0b721be). The video model (41-2) and latent-cache resume (41-3) checks are still open.

## 2026-12-21 (query-time word variants, opt-in)

### Added
- `Store::query_with_variants` (module `store::variants`, `store_variants.rs`) and `nxdb store query --variants N`
  (0..32, default 0): a query with no exact match is retried with common English inflections of its words that the
  router knows; report path `variant`, field `variant`. Inflected queries found 50 -> 185 (seed 61) and 46 -> 179
  (seed 62) of 200; exact queries unchanged (`docs/research/nxdb-word-variants.md`,
  `scripts/bench/nxdb_word_variants.py`, `tests/store_variants.rs`). Audit 2026-12-19 item 22.

## 2026-12-21 (per-chunk zstd compression, opt-in)

### Added
- `PartitionWriter::set_codec` / `partition::Codec::Zstd(level)`: per-chunk compressed segments (attribute `codec`,
  `frames` list; chunk hashes and roots stay those of the raw bytes). `nxdb store build --compress zstd[:L]` and
  `store::build_with_codec` store document text compressed; the router records `docs_codec` so later writes keep it.
  Real-docs store 43 % smaller, same answers, same query time (`docs/research/nxdb-chunk-compression.md`,
  `examples/store_compress_bench.rs`). Audit 2026-12-19 item 14. New dependency `zstd =0.14.5`.

## 2026-12-21 (lookup rows from the verified map)

### Added
- `LookupConfig::map_rows` (default off): `Lookup::read_row` / `read_rows` serve row tables from
  `partition_map::VerifiedMap`. Warm reads 6-75x the 64 MiB verified chunk cache, each chunk hashed once
  (`docs/research/nxdb-verified-map-bench.md`, bench path `lookup_mapped`). For owner-only folders.

## 2026-12-21 (catdb bridge manifests checked against their store)

### Added
- `DbrtBridgeManifest::verify_against_store` and `nxdb catdb-bridge query --store DIR`: every entry must match a
  verified partition of that store (root, document key, snippet prefix). The manifest's `manifest_sha256` is now
  documented as an unkeyed corruption check, not tamper-proofing (audit 2026-12-19 finding).

## 2026-12-20 (topic guards: audit log, child-safety lock, expiry, whole words)

### Changed
- `nxdb topic-guard define | toggle` write every change to a hash-chained `<guards.json>.audit.jsonl` before saving
  (no log line, no change). A `child-safety` topic can no longer be disabled (also ignored if a file is hand-edited).
  `toggle --disable --for-hours N` (1..720) sets an end time after which the guard is on again. Keywords now match
  whole words after case and punctuation folding instead of raw substrings. Audit 2026-12-19 "second, unaudited
  guard system" finding. Old guard files still load.

## 2026-12-20 (export redaction catches more secrets)

### Fixed
- `autopilot_redact::redact_for_export` (UNXDB-9) missed IPv6 addresses, `sk-` / AWS / GitHub tokens,
  `Authorization` values with schemes other than Bearer, and JWTs (audit 2026-12-19). It now reuses the lesson
  scrubber `lessons::text::scrub` (one secret list for the crate) and adds JWT, IPv6 and Authorization rules; text
  after a PEM block is kept. Test `redaction_covers_audit_misses`.

## 2026-12-20 (hash-chained serve audit log)

### Changed
- `nxdb serve` audit logs (`<root>/audit.jsonl` and each tenant's) are hash-chained: every line carries `prev`, the
  SHA-256 of the line before (`audit_chain.rs`). A line that cannot be written now turns the answer into 503
  `audit_unavailable` instead of being dropped silently; a log that cannot be opened stops the server at start.
  Existing logs are continued (older lines count as `legacy`). Audit 2026-12-19 serve.rs finding.

### Added
- `nxdb serve-audit verify <audit.jsonl>`: checks the chain, prints the head, exit 1 on a break.

## 2026-12-20 (zero-copy verified partition map)

### Added
- `nxdb::partition_map::VerifiedMap` (audit 2026-12-19 item 15): read-only memory map of a partition that hands out
  borrowed segment slices after each touched chunk's SHA-256 matched once. Warm reads match unchecked mmap speed and
  run 9-210x the verified chunk cache (`docs/research/nxdb-verified-map-bench.md`). Bench paths
  `verified_map_copy` / `verified_map_borrow` in the NXDB-61 bench. For owner-only folders (see SECURITY-LOG).

## 2026-12-20 (vault key: no silent second key)

### Fixed
- `nxdb body vault list | forget` with a `--key-dir` holding no key minted a new key there. Now they answer
  `no_key` and create nothing. `put` creates a key only for a body with no vault fields yet (`load_key`,
  `has_fields`). A bad `--allow` now names the accepted forms. Found by PC check NXDB-PC-24 (which passed).
  Test `tests/body_vault_cli.rs`.

## 2026-12-20 (signed safeguard reports)

### Added
- `nxdb safeguards card | data ... --sign KEYDIR --out FILE [--label L]` and `nxdb safeguards verify`
  (`safeguard_signing.rs`). Reports are signed with Ed25519, bound to the SHA-256 and size of every input, and carry
  the exact report text. Verification uses the partition-signature trust and revocation flags. Audit 2026-12-19
  item 16. Format: `docs/files/nxdb-safeguard-report.md`.

## 2026-12-20 (vault key sealing)

### Added
- `keyseal.rs` (Windows DPAPI, user scope, purpose-bound) and new vault key sources in
  `body_vault::load_or_create_key`. First comes a systemd credential `$CREDENTIALS_DIRECTORY/nxdb-vault.key`
  (TPM-sealed with `systemd-creds --with-key=tpm2`), then `nxdb-vault.key.dpapi` on Windows, then the old clear
  file. Windows writes new keys sealed only, and seals and removes an existing clear key on first open. Audit
  2026-12-19 item 12. PC check NXDB-PC-24.

## 2026-12-20 (release SBOM, provenance, reproducible build)

### Added
- `release.yml`: CycloneDX 1.5 SBOM per binary (`cargo-cyclonedx` 0.5.10), GitHub build-provenance attestations
  (SLSA provenance v1, Sigstore) for every binary and SBOM, pinned toolchain 1.97.0, reproducible flags (path remap,
  `SOURCE_DATE_EPOCH`, one codegen unit). Local check: two build folders gave byte-identical binaries. Audit
  2026-12-19 item 21. Docs: `docs/commands/ci.md` "Release".

## 2026-12-20 (multi-tenant nxdb serve)

### Added
- `nxdb serve --tenants FILE` (`serve_tenants.rs`): isolated tenants in one server, each with one store folder,
  token SHA-256 digests (the file holds no tokens), requests per minute, response bytes per hour, requests in flight,
  its own audit log and store cache. Tenant tokens get 403 on server-wide routes. `nxdb serve-tenants digest`
  (token on stdin) and `nxdb serve-tenants check`. Audit 2026-12-19 item "serve: single root, one admin token".
  Tests: `serve::tests::tenants_are_isolated_and_quotas_hold_per_tenant`, 4 `serve_tenants` unit tests,
  `tests/serve_tenants_cli.rs`.

## 2026-12-20 (fuzz harness for untrusted bytes)

### Added
- `tests/fuzz_untrusted_bytes.rs`: seeded mutation fuzzing (bit flips, overwrites, truncation, extension, spliced and
  deleted spans) of partition files, store router/edits/journal files, body journals and checkpoints, signature and
  rotation JSON, and branch commits. Runs in CI (1,500 / 400 / 300 / 1,500 cases); `NXDB_FUZZ_ITERS` for long runs.
  20,000 cases per format: no panic; every accepted partition served its original bytes. Audit 2026-12-19 item 9.

## 2026-12-20 (POST /v1/snapshot/query focal context)

### Added
- `nxdb serve`: `POST /v1/snapshot/query` returns the composed focal context (rendered block, sources with partition
  roots, token use), identical to a local `compose`; `NxdbClient::focal_context`. Audit 2026-12-19 item 18 (GET only,
  raw hits). Test `serve::tests::post_snapshot_query_returns_the_composed_focal_context`.

## 2026-12-20 (CLI capped reads)

### Fixed
- `nxdb` CLI JSON inputs (64 MiB / 1 MiB caps) and `engram put @file` (16 MiB) enforced their caps with a
  `metadata().len()` check before reading; the cap now applies to the bytes read (audit 2026-12-19 TOCTOU list; the
  library cases in that list were already fixed).

## 2026-12-20 (signing-key rotation)

### Added
- `nxdb key rotate <dir> --out FILE` and `nxdb verify ... --rotation FILE` (`key_rotation.rs`): the new signing key
  replaces the old one (old destroyed) and a statement signed by both keys moves trust to the new key; the old key is
  retired for signatures dated after the rotation. Chains apply in any order; revocation still wins. Audit 2026-12-19
  item "Ed25519 Key-Rotation & Revocation" (rotation was missing). Tests: 3 unit + `tests/key_rotation_cli.rs`.

## 2026-12-20 (UNXDB-1 knowledge branches)

### Added
- `nxdb branch` (`knowledge_branch.rs`): persistent, content-addressed commits over document catalogs, zero-copy
  branches, store snapshots, diff, log, verify, and a real three-way merge (merge base, conflicts refused or resolved
  by `--strategy ours|theirs`). Replaces the in-memory `branch_proof::CatalogBranchStore` for real use (the audit's
  STUB rows "Zero-Copy Catalog Branching" and "Three-Way Verified Catalog Merge"). `Store::doc_digests`.
  Tests: 5 unit + `tests/branch_cli.rs` (real store build, teach, snapshot, diff, merge, conflict refused).

## 2026-12-20 (CI gates: clippy, RustSec audit, secret scan)

### Added
- CI runs four gates: unit + integration tests with examples built (`--tests --examples`, was `--lib` only), clippy on
  all targets with `-D warnings`, `cargo audit --deny warnings` and gitleaks over history and working tree
  (commands/ci.md).

### Fixed
- CI pins Rust 1.97.0: the hosted `stable` (1.100.1) failed clippy on unchanged code with new lints.
- The CI step that ran `cargo test --lib` was named "Check formatting"; steps now say what they run.
- `examples/serve_bench.rs` no longer built (missing `ServeConfig` fields); found by the new examples build.

### Changed
- `release.yml`: workflow token read-only, `contents: write` only on the upload job; actions pinned by SHA; release
  builds use `--locked`.

## 2026-12-20 (NXDB-42 / NXDB-44 real-model checks)

### Verified
- NXDB-44: the runtime loads models from an NXDB component of a `.nxm` v2.1 composite with logits bit-identical to
  the GGUF (dense, MoE and Mamba-2 hybrid), and real `.nexus` files read through `NexusView` byte-identical to the
  engine (research/nxdb44-real-model.md). Row done.
- NXDB-42: the engine's image encoder output is cached on disk in `vision::EncoderCache`; SmolVLM answers unchanged,
  second questions after a restart skip the encoder, image lookup recall 8/8 (research/nxdb41-42-image-vision.md).
  Row done; Qwen2-VL stays a PC check.

## 2026-12-20 (NXDB-48 read a stored generation back)

### Added
- `selftrain::read_generation(dir, category, gen, trusted, max_bytes)`: returns a stored adapter's bytes for the
  engine to install, only after `verify_generation` (log chain, root, every chunk, Ed25519 signature against the
  caller's trusted keys) and a size cap. Used by the engine's NXDB-48 round test
  (`nexus-runtime/tests/nxdb48_selftrain_round_real.rs`, PC-NXDB-48-1/2).

## 2026-12-20 (NXDB-41 runtime loads SD from partitions)

### Added
- `StPartition::to_bytes(max_bytes)` (safetensors.rs): rebuilds an imported safetensors file in memory, cap checked
  before allocating, every chunk hash-checked and the whole result checked against the import SHA-256. nexus-runtime's
  SD 2.x pipeline now loads `<component>.nxdbp` partitions with it (nexus-engine `image_diffusion_sd.rs`); the PC check
  PC-NXDB-41-1 is the engine test `tests/nxdb41_sd_partitions_real.rs` (SD 2.1 folder mirrored as partitions, same
  requests, byte-identical pixels and U-Net hash).

## 2026-12-20 (Windows embodied-memory writer)

### Added
- PC check NXDB-PC-23: the embodied-memory NXDB writer now runs on Windows in its own AppContainer (nexus-engine
  0d8e736fd, `sandbox_windows::spawn_body_writer`); this needs nxdb e3951e5 (owner-only files keep the container SID).

## 2026-12-20 (NXDB-PC-22 PC recheck)

### Verified
- NXDB-52b Windows store-writer jail passed on the PC after the e3951e5 fix: jail tests 2/2, desktop Teach /
  Remember / Forget on a store on A:, journal ACL holds only the owner and the store-writer AppContainer SID.

## 2026-12-20 (NXDB-51 PC recheck)

### Verified
- NXDB-51 desktop convert to and from an NXDB model folder passed the PC recheck at nexus-engine c3710bd1a
  (no `.convert-staging` left, chat on the `.nxdbm` name answers, `.nxdbm` -> `.nexus` works). Plan row updated.

## 2026-12-20 (NXDB-PC-22 Windows store-writer jail fix)

### Fixed
- Windows: a store write run inside the desktop's AppContainer jail (NXDB-52b) failed with `edit_refused`: the
  owner-only ACL put on the new `edits.journal` named only the user, so the jailed writer lost access to its own
  temp file and the rename was denied. `winacl.rs` now also keeps this process's own AppContainer SID when (and
  only when) it runs in one; outside a jail the ACL is unchanged. This copy now differs from the engine copies.
- A journal write or publish that fails now removes its `.edits.journal.tmp-*` file (test
  `a_failed_publish_removes_its_temp_file`). `edit.lock` (lock file) and `*.nxdbp.next` (cleared or rolled forward
  by the next edit under the lock) stay by design.

## 2026-12-20 (PC-NXDB-43-1b recheck)

### Changed
- `nxdb tools route` default mode is now `recall` (was `lean`). PC-NXDB-43-1b (CPU, 0.8B / coder-1.5B / coder-7B):
  recall matched all tools on every model at catalog 36 and 120 (calls 5/5, same answers) at -59 % prompt tokens;
  lean lost one coder-7B call at catalog 36 that came back as XML-ish text (`<xml><send_email><arguments>...`).
  That shape is NOT parsed by the runtime on purpose (free-form XML has no types or escaping rules to check
  against the schema, and prose or code can look like it); lean stays available with `--mode lean`.

## 2026-12-20 (PC-NXDB-43-1 findings)

### Fixed
- `nxdb tools route --max-tools N` (default 64; `ToolCatalog::route_capped`): the all-tools fallback over a 120-tool
  catalog sent 120 tools and the NEXUS runtime refused the request (HTTP 400, `MAX_TOOL_DEFS` 64). Over the cap,
  tools already called are kept first, then the best-scored. Output gains `capped`.
- Plan: PC-NXDB-43-1 PARTIAL recorded (catalog 36: recall never below all-tools at 59 % fewer prompt tokens, lean
  -70 % but the 7B's `<tools>`-wrapped call went unparsed: fixed in nexus-engine `tool_calls.rs`).

## 2026-12-20 (NXDB-65 replica pull of the pack commons)

### Added
- `nxdb replica pull-packs <store> --from HOST:PORT [--tls-ca --server-name --revocations-key]`, `serve_packs::pull`,
  `NxdbClient::fetch_pack_bytes`: a replica copies a primary's packs, re-verifying each one locally.
- Command rows for `replica catalog` / `replica sync` (were missing from commands/nxdb.md).

## 2026-12-20 (NXDB-58.46/47 receipt-log witness and revocation mirror)

### Added
- `nxdb serve --receipt-log-key HEX`: witnesses the P2P-AI-Private receipt-log signed tree heads
  (`GET/POST /v1/receipt-heads`); a new head is kept only with a valid RFC 9162 consistency proof from the held one.
- `nxdb serve --revocations-key HEX`: mirrors master-signed revocation lists (`GET/POST /v1/revocations`), newer only.
- `serve_witness.rs` (RFC 6962 roots, consistency verifier), `NxdbClient::{post_receipt_head, receipt_head,
  post_revocations, revocations}`; shared vectors `tests/data/receipt-log-vector.json`,
  `embodied-revocations-vector.json` (from P2P-AI-Private c34a247); `.gitleaksignore` for the vector's public key.

## 2026-12-20 (NXDB-58.40 replay votes and app-update warnings)

### Added
- `nxdb serve --packs`: signed replay votes (`POST/GET /v1/packs/<sha256>/votes`) and app-update early warnings
  (`GET /v1/pack-warnings?app=`), EMB-41 / EMB-42 on NXDB. New module `serve_votes.rs`; `--warn-k` (default 5).
- `NxdbClient::vote` (signs with the node's Ed25519 key) and `pack_warnings`.

## 2026-12-20 (NXDB-58.40 pack commons on nxdb serve)

### Added
- `nxdb serve --packs`: pack commons for signed embodied body packs. `POST /v1/packs` (admin token) keeps a pack only
  after its signatures, head, Merkle root and segments verify; `GET /v1/packs` lists summaries (cursor pages);
  `GET /v1/packs/<sha256>` returns the exact bytes, re-hashed on every read. New module `serve_packs.rs`.
- `NxdbClient::publish_pack`, `list_packs`, `fetch_pack` (re-hashes and re-verifies with the reader's own trusted
  keys and pq policy).
- `NXDB_SERVE_READER_TOKEN`: optional read-only token for `nxdb serve`.

### Changed
- `nxdb serve` request parser: a repeated or unparsable `Content-Length` is now 400 (was 413 for unparsable); the
  body cap is 4 MiB only for an admin `POST /v1/packs` with the commons on, checked before the body is read.

### Fixed
- `lessons.rs`: unused `File` import on Windows builds.

## 2026-12-20 (NXDB-43 routed tool benchmark)

### Added
- `nxdb tools route <tools.json> --request TEXT [--mode lean|recall|all] [--called a,b]`: the NXDB-43 router for
  one request, read-only, so nexus-engine `tool_loop_bench.py --catalog N --route lean|recall` can compare all tools
  vs routed tools on a real model (PC-NXDB-43-1). Dry run on the bench tasks: the needed tool is sent 15/15 at 13,
  36 and 120 tools; 3 tools sent per tool request (9 for the e-mail task at 120), every tool when no tool fits.

## 2026-12-20 (NXDB-PC-18 findings)

### Fixed
- `cargo test -p nxdb --lib` compiles on Windows again: the NXDB-61 lookup benchmark module (mmap + posix_fadvise)
  is unix-only (PC run 2026-12-20 nxdb-lib-windows, E0433). Checked with `cargo check --tests --target
  x86_64-pc-windows-gnu` (mingw).
- Store journals (`edits.journal`, research journal) are created owner-only: mode 0600 on Unix, one owner ACE on
  Windows before any byte is written (they inherited the folder ACL on the PC). Older journals are replaced at the
  next fold or compaction.
- Lessons: a store with one topic (which cannot route) now fails with `store_needs_two_topics` and a hint in the CLI,
  not a bare `store`. Test `a_one_topic_store_names_the_cause`.

### Changed
- Plan: NXDB-PC-18 PASSED, NXDB-PC-21 partial, new recheck row NXDB-PC-18b.

## 2026-12-19 (NXDB-58.40 shared pack vectors)

### Added
- `crates/nxdb/tests/data/nxdb-pack-vectors.json`: one NXDB-made pack signed two ways (envelope v1 Ed25519 and v2
  hybrid Ed25519 + ML-DSA-65) with its publisher keys and expected contents (5 states, 4 edges, 1 skill); test
  `nxdb_pack_vectors_verify_and_import` checks it and rewrites it with `NXDB_WRITE_PACK_VECTORS=1`.
- The same file is P2P-AI's `embodiedpack/testdata/nxdb-pack-vectors.json` (branch `claude/project-thread-qfx7ch`,
  on top of P2P-AI PR #746): the Go reader and the gateway commons/federation read NXDB packs.

### Changed
- Plan row NXDB-58.40..47: reader part built; server-side serving stays open (NXDB-64/65).

## 2026-12-19 (NXDB-58.15 swarm share on NXDB packs)

### Added
- `nxdb mcp --pack-inbox DIR` (needs `--body` and `--allow-write`): one non-tool JSON-RPC method `nxdb/pack_import`
  (`{file: "<64 hex>.pack", trusted: [...], require_pq?}`) so the runtime's swarm share hands received packs to the
  process that holds the body's writer lock; `Server::with_pack_inbox`, `BodyTools::pack_import` / `can_write`.
- `nxdb body pack export --out -` prints the pack on stdout (for a jailed child that may not create files).
- Test `pack_import_method_is_runtime_only_and_keeps_the_rules` in `tests/body_pack.rs` (7 tests).

### Changed
- Plan row NXDB-58.15 BUILT: nexus-engine `embodb_share.rs` shares and imports packs with `backend: "nxdb"`; two-node
  swarm lab `tests/embodb_swarm_lab_nxdb.rs` (nxdb to nxdb, nxdb to embodb, embodb to nxdb).

## 2026-12-19 (NXDB-58.14 signed embodied packs)

### Added
- `crates/nxdb/src/body_pack.rs`: nexus-embodb's pack format (content v1 / v2, envelope v1 Ed25519 / v2 hybrid
  Ed25519 + ML-DSA-65) read and written by the NXDB body: verify (signatures, trust, head, RFC 6962 Merkle root,
  every segment, v2 recipes / sounds / vocal with signed consents), export of this body's own atlas and skills,
  import as peer data. Owner-only key files (`embodb-signing.key`, `embodb-signing-mldsa65.pk8`), never inside the body.
- Journal record `atlas_peer` (states with `seen = 0`, labels where free, peer edges with counts capped at 3);
  `Body::atlas_import_peer` / `atlas_export_peer`; `Atlas::export_peer` gives the same bytes as nexus-embodb.
- CLI `nxdb body pack key|export|verify|import` (env `NEXUS_REQUIRE_PQ`).
- Tests `crates/nxdb/tests/body_pack.rs` (6) with the embodb cross-language vector in `tests/data/`.
- Bench `scripts/bench/body_vs_embodb/src/bin/packs.rs`; research/nxdb58-packs.md and data/nxdb58/packs-58.14.json:
  byte-identical segments, equal imports, 1,200/1,200 equal plans on seeds 59-61, export 22-25 vs 32-33 ms.
- Dependency `aws-lc-rs` =1.20.0 (ML-DSA-65; same pin as nexus-engine).

## 2026-12-19 - NXDB-58.13: nexus-engine embodied routes on an NXDB body

### Changed
- Plan row NXDB-58.13 BUILT: nexus-engine `embodb.json` `backend: "nxdb"` serves `/v1/nexus/embodb/*` from one NXDB
  body via `nxdb mcp --body` (nexus-engine main fc2cb2e5e, run 2026-12-19_191529Z_embodb-nxdb58-13_f455b1e).

## 2026-12-19 (NXDB-58.12 cliché retest)

### Added
- NXDB-58.12 section in research/nxdb58-blackboard-retest.md and data/nxdb58/cliche-retest-58.12.json: clichés on
  fitting tasks only, gated cliché-then-free 16/16 vs free + one sample 15/16; row closed as not built (evidence
  nexus-engine HistoryTest 2026-12-19_180009Z_nxdb58-12-cliche_bd9b634).

## 2026-12-19 (NXDB-58.9 blackboard retest)

### Added
- research/nxdb58-blackboard-retest.md and data/nxdb58/blackboard-retest-58.9.json: the blackboard of specialists
  retested on LiveCodeBench set80 under the accuracy rule: 27/80 vs 34/80 for compute-matched best-of-4 sampling;
  row NXDB-58.9 closed as not built (evidence nexus-engine HistoryTest 2026-12-19_173702Z_nxdb58-9-board_fa16ac9).

## 2026-12-19 (NXDB-58.33c compact small checkpoints)

### Added
- Partition attribute `segment_align` (64..=4096, power of two; absent = 4096) and
  `PartitionWriter::set_segment_align`; readers check segment offsets against the recorded alignment.
- research/nxdb58-compact-checkpoints.md and data/nxdb58/compact-checkpoints-58.33c.json.

### Changed
- Body format `nxdb-embodied-v12` (v11's segments; v1..v11 still read): a checkpoint with under 1 MiB of segment
  data is written with a tight manifest reserve and 64-byte segment alignment (falls back to the 4 KiB layout if the
  manifest does not fit). Trimmed turn store 112 KB -> 18 KB (embodb 20 KB), bschema 168 -> 75 KB, vocal 136 -> 42
  KB, voice 118 -> 24 KB; every answer still equal to embodb, reads level. Readers older than this change refuse
  compact checkpoints: upgrade readers first.

## 2026-12-19 — NXDB-50 audit note
### Changed
- Plan row NXDB-50 re-closed with audit notes: all 12 DBRT-NX-1 families bit-identical from NXDB folders and MoE
  experts read per token (nexus-engine e048257fb; Granite 1B MoE: 328 of 1,283 MB expert bytes for one token).

## 2026-12-19 (NXDB-58.33b bounded journal history)

### Added
- `Body::trim_keep(bytes)` and `nxdb body trim <dir> --keep BYTES`: keep about the last BYTES of history (new base
  at the first kept record, kept records copied unchanged); `Body::set_history_keep(bytes)` cuts history at folds
  that leave more than twice the setting (off by default).
- `crates/nxdb/tests/body_history_keep.rs` (2 tests); stores bench `--history-keep BYTES`;
  research/nxdb58-history-keep.md and data/nxdb58/history-keep-58.33b.json: keep 64 KiB shrinks turn -85 %, bschema
  -61 %, episodes -45 %, writes level. Plan row 58.33b built (goal of 2x embodb not met), new row 58.33c.

### Changed
- `nxdb mcp` usage lists every `--stores` name (vocal, body_schema, turn_taking, voice were missing).

## 2026-12-19 (NXDB-58.7 voice bank and singing score)

### Added
- `crates/nxdb/src/body_voice.rs` (EMB-7): `.nxvox` scores (`Score::parse`, `timeline`, `f0_contour`,
  `render_guide`, `wav_bytes`), YIN `estimate_f0` / `measure_range`, and the voice bank on the body (kind `voice`):
  `add_voice`, `authorize`, `measure`, `get`, `list`, `revoke`, `fit`, `fit_range`. Signed consent re-verified on
  every use.
- MCP store name `voice` with embodb's `vox_check` (41 store tools); its error codes on the allow-list.
- `crates/nxdb/tests/body_voice.rs` (embodb's 8 voice tests); stores bench section `voice`; research/nxdb58-voice.md
  and research/data/nxdb58/voice.json; feature page body-voice.md; plan row 58.7 built.

## 2026-12-19 — serve.rs: stream the `/meta` partition hash

### Changed
- `serve::part_meta` now computes a partition's `file_sha256` by streaming the file through a fixed 64 KiB buffer
  instead of `fs::read` (whole file into memory) on every `GET /v1/partitions/<name>/meta`. Reported length and
  digest are unchanged; peak memory is one buffer regardless of partition size, so an authenticated reader can no
  longer amplify a small request into a partition-sized allocation (CWE-400; length via saturating add, CWE-190).
  New test `serve::tests::part_meta_streamed_hash_equals_whole_file`.

## 2026-12-19 — NXDB-10c: Ed25519 signing-key revocation

### Added
- `sign::verify_signature_with_revoked(part, sig, trusted, revoked, now_ms)`: verifies a partition signature but
  refuses any key on the `revoked` list first — even when that same key is still trusted (fail-closed; revocation
  wins over trust). `sign::parse_revoked` / `sign::read_revocation_file` parse a revocation list (same strict
  64-hex-per-line format as a trust file). New `SignError` code `revoked_key`.
- `nxdb verify --sig` now accepts `--revoke HEX ...` and `--revoke-file FILE`, so an operator can stop honouring a
  compromised key everywhere at once without editing every trust file, while keeping a rotated-out key trusted so its
  old partitions still verify.
- `docs/files/nxdb-partition-signature.md` section 4 (revocation file): format, behaviour, risks, standards.

### Changed
- `sign::verify_signature` is now a thin wrapper over `verify_signature_with_revoked` with an empty revocation list
  (behaviour unchanged for every existing caller). Addresses the audit's "no way to rotate or revoke keys" finding
  (item #10) and the module's own "no revocation list yet" note.

## 2026-12-19 (NXDB-58.6 / 58.8 visual episodes and sound events)

### Added
- `crates/nxdb/src/body_episodes.rs` (EMB-6 / EMB-8): `see` (keyframes kept on surprise, with atlas state, task and
  note links), `recall`, `count`, `list_stream`; `fingerprint`, `learn_sound`, `hear`, `forget_sound`, `sounds`.
  Kinds `ep_kf`, `ep_st`, `ep_snd`, `ep_meta`; no pixels or audio stored.
- Stores bench section `episodes`; research/nxdb58-episodes.md and research/data/nxdb58/episodes.json: every answer
  equal on seeds 59-61, see 5x and recall 4x faster, hear level, folder larger (row 58.33b).
- Feature page body-episodes.md; plan rows 58.6 and 58.8 built.

## 2026-12-19 (NXDB-58.28 / 58.29 / 58.33 vocal gestures, body schema, turn-taking)

### Added
- `crates/nxdb/src/body_vocal.rs` (EMB-28): parametric vocal gesture programs (kind `vocal`, f64 stored as bits,
  embodb's five defaults built in), `upsert`, `get`, `list`, `render` (same samples as embodb).
- `crates/nxdb/src/body_schema.rs` (EMB-29): hardware profiles (kind `bschema`) and per (profile, app) click error
  and latency (kind `bschema_m`), `adapt_point`, `adapt_wait_ms`.
- `crates/nxdb/src/body_turn_taking.rs` (EMB-33): per-speaker pause ceilings (kind `turn`), `record_pause`,
  `cadence`, `suggest_wait_ms`, `classify_pause`.
- MCP store names `vocal`, `body_schema`, `turn_taking` with embodb's tools `vocal_list`, `body_profile`,
  `body_adapt`, `turn_classify`, write `turn_record` (40 store tools now); their error codes on the allow-list.
- Stores bench sections `turn`, `vocal`, `bschema` (+ trimmed folder bytes); research/nxdb58-wave2a.md and
  research/data/nxdb58/wave2a.json: every answer equal on seeds 59-61, writes 5-6x faster, folders larger.
- Feature pages body-vocal.md, body-schema.md, body-turn-taking.md; plan rows 58.28 / 58.29 / 58.33 built, new
  row 58.33b (per-kind history retention).

### Changed
- `body_preferences::f64_bits` is `pub(crate)` (shared by `body_vocal` and `body_schema`).

## 2026-12-19 — NXDB-52 / NXDB-53 audit notes, site learning into NXDB stores
### Added
- `docs/research/nxdb53-sitelearn-sink.md` + `data/nxdb53/sink-bench.json`: nexus-sitelearn's new NXDB sink
  (nexus-engine 8c6ff4b12) vs catdb on 541 pages: phrase found 521 vs 190, writes 2.2 vs 4.0 s, 5.9 vs 11.6 MB,
  question p50 3.65 vs 1.91 ms.
- Plan: PC check NXDB-PC-20 (site learning into an NXDB store on Windows).
### Changed
- Plan rows NXDB-52 and NXDB-53 re-closed with audit notes: the 2026-12-17 closures named a route and a
  `sitelearn_sink` that did not exist; now built (nxdb e94ac02 + engine 1a070075e; engine 8c6ff4b12). Desktop card
  buttons for row 52 are still not built.

## 2026-12-19 — TOCTOU-safe size caps in file loaders
### Fixed
- `adaptive_io_and_guards.rs`, `catdb_bridge.rs`, `bandwidth_aware_planner.rs`: enforce the byte cap on the read (`take(cap+1)`) instead of a prior `metadata().len()` stat, closing a TOCTOU where a growing file could bypass the cap (CWE-367/400). New over-cap rejection test; full `cargo test --lib` 436/0. See [SECURITY-LOG](SECURITY-LOG.md).

## 2026-12-19 — Citation Merkle proof domain separation
### Fixed
- `crates/nxdb/src/branch_proof.rs`: domain-separate Merkle leaves (`0x00`) from internal nodes (`0x01`) and carry an odd final node up unchanged instead of self-duplicating it, closing a CVE-2012-2459-class tree-ambiguity / second-preimage forgery (CWE-345/328). `build` + `verify_offline` updated together. New tests: all sizes 1..=6 × every index, sibling-tamper rejection, domain-separation assertion. Full `cargo test --lib` 435/0. See [SECURITY-LOG](SECURITY-LOG.md).

## 2026-12-19 (NXDB-58.19b trigger fire counters in their own entry)

### Changed
- `body_prospective`: a firing writes kind `trig_fire` `<event_kind>/<name>` -> `[last_fired_ms, fire_count]`
  instead of rewriting the signed envelope; register (replace) and revoke drop the entry; triggers written before
  keep counting from their envelope. Prospective folder on the stores bench -54 % (12.4-14.7 -> 5.7-6.8 MB), same
  outcomes on seeds 59-61 (research/data/nxdb58/prospective-58.19b.json). New MCP code `damaged_trig_fire`.
- Plan row NXDB-58.19b built.

## 2026-12-19 (NXDB-58.4b store tools over MCP and the person's CLI)

### Added
- `nxdb mcp`: the 35 nexus-embodb wave 3 store tools with embodb's names, texts, schemas and answer shapes
  (`vault_*`, `journal_*`, `saga_*`, `prospective_list`, `affordance_*`, `rehearsal_*`, `pref_*`, `receipts_*`,
  `effector_*`, `doctwin_*`, `world_*`, `curiosity_*`), each off unless named: `--stores all|a,b`,
  `--vault-key-dir`, `--journal-root`, `--doctwin-root` (all need `--body`). `mcp_body::StoreOptions`,
  `BodyTools::with_stores`, `STORE_FACULTIES`.
- `nxdb body journal pending|status|approve|undo --root DIR`, `nxdb body vault put|list|forget --key-dir DIR`
  (value from a file), `nxdb body saga list|record|rollback` (`--approved-by-person` for the person only).
- `crates/nxdb/tests/mcp_body_stores.rs` (3 tests: gates, every store tool end to end, person CLI approvals).

### Changed
- MCP schema check: an empty property schema (`{}`) takes any JSON value (journal_set `value`); new pattern
  `^[0-9]{4}-[0-9]{2}-[0-9]{2}$` (receipts_list `day`). Unknown types and patterns still fail closed.
- Journal and document twin write tools carry `destructiveHint: true`; 60 store error codes added to the
  MCP allow-list.
- Plan row NXDB-58.4 notes 58.4b; feature page mcp-server.md, command page nxdb.md.

## 2026-12-19 (NXDB-58.25 document twin)

### Added
- `crates/nxdb/src/body_doctwin.rs` (EMB-25): `DocTwin::open`, `index`, `outline`, `read_handle`, `replace`, `undo`,
  `stats`; embodb's scanners unchanged (CSV / TSV cells and rows, JSON keys, INI settings, Markdown sections and
  slides); kinds `doctwin_doc` (one record per document, unit list inline up to 12 KiB else kept bytes),
  `doctwin_edit`, `doctwin_meta`. The body folder is never a document.
- `Records::get_text`: borrowed JSON text of one entry for hot readers.
- `stores` bench doctwin section; research/nxdb58-stores-wave3e.md + data/nxdb58/stores-wave3e.json: all answers
  and files equal on seeds 59-61; outline p50 15-16 vs 71-72 us, read 19-22 vs 33-35, replace 734-831 vs
  1,860-2,073.
- Feature page features/body-doctwin.md.

### Changed
- `body_saga::SAGA_FILE_KINDS` lists `doctwin_doc` and `doctwin_edit` (7 kinds).
- Plan row NXDB-58.25 built.

## 2026-12-19 (NXDB-52 store writes for MCP and the runtime helper)

### Added
- `crates/nxdb/src/op.rs`: `nxdb store op <dir> [--write]`, one JSON store operation per process (`stats`,
  `passages`, `research_lookup`; `teach`, `forget`, `research_remember`, `import` with `--write`), answer format
  `nxdb-op-v1`, fixed error codes: the helper interface of nexus-engine's jailed `/v1/nexus/nxdb/op` route.
- `crates/nxdb/src/store_list.rs` (`store::list`): `Store::stats`, `Store::passages` (catdb `stats` / `passages`).
- MCP: `nxdb_store_stats`, `nxdb_passages`, and the write tools `nxdb_teach`, `nxdb_forget`,
  `nxdb_research_remember`, `nxdb_import` behind `--allow-store-write` with a `--max-writes` session budget.

## 2026-12-19 (NXDB-58.26 / 27 / 31: demo capture, world atlas, curiosity)

### Added
- `crates/nxdb/src/body_curiosity.rs` (EMB-31): `start_session`, `record_observation`, `next_step`, `stats`; kinds
  `cur_sess`, `cur_visit`, `cur_edge`; one observation is one journal record (embodb could leave a partial one).
- `crates/nxdb/src/body_world.rs` (EMB-27): `upsert_state`, `record_transition`, `find_route`, `list_states`,
  `get_state`; kinds `world_state` (attributes over 8 KiB kept as saga files), `world_edge`.
- `crates/nxdb/src/body_demo.rs` (EMB-26): `record_demo`, `compile_to_skill`, `get`; kind `demo_trace`; vault leak
  scan, atlas transitions and skill compile on the same body.
- `Records::scan_text`: borrowed (key, JSON text) scan for hot readers (world routes went from 363-373 to 178-187 us
  p50, embodb 227-233).
- `stores` bench: curiosity, world and demo sections and an `--only` switch; research/nxdb58-stores-wave3d.md +
  data/nxdb58/stores-wave3d.json: all answers equal on seeds 59-61.
- Feature pages features/body-curiosity.md, body-world.md, body-demo.md.

### Changed
- `body_saga::SAGA_FILE_KINDS` also lists `world_state` and `demo_trace` (kept bytes there survive `files_gc`).
- Plan rows NXDB-58.26, 58.27, 58.31 built.

## 2026-12-19 (NXDB-58.18 file-acting saga journal)

### Added
- `crates/nxdb/src/body_saga_fs.rs`: `FileSaga` (EMB-18b `saga_fs` of nexus-embodb on the body): `open`, `begin`,
  `write`, `mkdir`, `move_path`, `delete`, `set_json`, `external`, `approve` (person only), `pending`,
  `compensated`, `step`, `steps`, `undo`, `undo_since`. Steps are body records (kinds `saga_fs_step`,
  `saga_fs_saga`, `saga_fs_sidx`, `saga_fs_pend`, `saga_fs_done`, `saga_fs_meta`); earlier file contents are kept
  with `body_saga::keep` before the file changes. Same intents, statuses, error codes and undo reports as embodb.
  Feature page features/body-saga-fs.md.
- `stores` bench: file saga section (2,000 actions, undos with planted person edits, final trees compared);
  research/nxdb58-stores-wave3c.md + data/nxdb58/stores-wave3c.json: equal on seeds 59-61, act p50 384-404 vs
  948-1,050 us, undo p50 13.8-17.6 vs 26.8-32.2 ms, folder 4.2 vs 1.3-1.5 MB.

### Changed
- Plan row NXDB-58.18 fully built (saga + file journal).

## 2026-12-19 (NXDB-54 notebook and roles with catdb parity)

### Added
- `crates/nxdb/src/notebook.rs` (catdb NTI-107/114 port): `prepare_ask` / `prepare_overview`, `prompt`, `finish`,
  `attribute`, `passage`, `overview_speech_text`; `nxdb notebook prompt|check|passage`. The older `NotebookStore`
  stays as `notebook::quick` (re-exported; nexus-engine's route uses it).
- `crates/nxdb/src/roles.rs` (catdb NTI-12 port): roster import (agency-agents layout, flags, SHA-256 per file),
  roles store build / teach, `pick_with` in `search` and `tree` modes, `nxdb roles import|pick|eval`.
- Corpus lines may carry a `source` (citation name), checked like teach's source.
- Benches `scripts/bench/nxdb54_roles_vs_catdb.py`, `nxdb54_notebook_vs_catdb.py`: roles search mode same division
  as catdb on 234/234 tasks; notebook same shown passages, refusals and citations on 123/123 questions
  (research/nxdb54-notebook-roles.md).

### Changed
- Roles `tree` mode: catdb's tree walk (naive Bayes per level, beam 3) instead of the flat posterior: held-out
  81 -> 88 correct (catdb 89), NTI-12 set 20 -> 27 (catdb 27).
- Notebook: 6 shown passages of 1,000 characters and heading words x3 in BM25 (catdb NTI-114; was 4 x 1,500).

## 2026-12-19 (NXDB-46 runtime hook, NXDB-44 engine check)

### Added
- `Store::sweep_export` and `nxdb sweep-slices STORE QUESTION|- [--max-docs N] [--max-bytes N]`: the store's documents in sweep order (best partition first), chunk-verified, capped; used by nexus-engine's new `source: {"nxdb": ...}` sweep source.

### Verified
- nexus-engine's own `open_composite` / `verify_composite` (all blobs) accept a `.nxm` written by `nxdb nxm pack`, the identity root matches, and nexus-detect sniffs it as `nxm-v2`, `polyglot=false` (engine test `nxdb_written_nxm.rs`, `NXDB_NXM_FIXTURE`). PC-NXDB-44-1 first half is therefore done in the cloud; loading a model from it (logits) still needs NXDB-50.

## 2026-12-19 (NXDB-57 snapshot sharing)

### Added
- `crates/nxdb/src/snapshot.rs`, `snapshot_server.rs`, `snapshot_bench.rs`: read-only snapshots of a store
  (manifest partition with SHA-256 + Merkle root per file, optional Ed25519 signature), remote mirrors that fetch
  only routed partitions by HTTP range and check each before use, pulls that copy and check every file (the copy
  can be served on: peer / mesh sharing), and a loopback-only read-only endpoint (manifest, file ranges, query,
  context) with connection caps, per-IP and per-user limits (switchable), signed-in identity for `--public`.
  `nxdb snapshot create|verify|serve|new-token|pull|query|bench`; `scripts/bench/nxdb57_make_corpus.py`.
  Bench (300 questions, 200 partitions): every mode 300/300 contexts identical to local; range mirror first answer
  68 ms vs 1,072 ms for a full pull with 16 % of the bytes; context route 1.58 MB for 300 questions
  (research/nxdb57-sharing.md).

### Changed
- `store.rs` `open_part`: a mirror's fetcher brings a missing partition in on first use (before the NXDB-56 tier
  relocation lookup); the root check applies to both.

## 2026-12-19 (NXDB-55 experience memory with catdb parity; NXDB-56 store tiers)

### Added
- `crates/nxdb/src/lessons.rs` (+ `lessons_text.rs`, `mcp_lessons.rs`): `Lessons`, the experience memory of a store
  with catdb LRN parity: error shapes, lifecycle open / learned / verified / regressed / unresolved, fix candidates,
  families, similar-shape hints, HistoryTest import, consolidated summaries taught to `lessons/<tool>`, raw samples
  deleted once learned; `lessons.nxdbp` checkpoint + hash-chained `lessons.journal` (folded at 256 KiB).
  `nxdb lessons record-failure|record-fix|verify|lookup|similar|fixes|list|stats|digest|compact|fold|delete|
  merge-families|import-history`; `nxdb mcp --lessons STORE [--allow-write]` (catdb's lesson tool names).
  Bench vs catdb (300 shapes): 1.5-5.1x faster per call, same 300/300 lookups, 17 % more bytes
  (research/nxdb55-lessons-vs-catdb.md). 14 ported tests in `tests/lessons.rs`.
- `crates/nxdb/src/store_tiers.rs` (`nxdb::store::tiers`): use-based hot / warm / archive tiers for a store's
  partitions, moves charged to the wear budget, sealed `.nxar` archives chained by seal, detach and verified
  re-attach, readers find moved partitions; `nxdb store tiers init|policy|status|plan|apply|move|detach|attach|
  verify`; `nxdb store query` counts uses when the store has tiers. Bench: 62 % of bytes off the hot tier, 40/40
  answers identical, flipped bit refused (research/nxdb56-tiers.md).
- `scripts/bench/nxdb55_lessons_vs_catdb.py`, `scripts/bench/nxdb56_tiers.py`.

### Changed
- The earlier `LessonStore` moved to `nxdb::lessons::quick` (same API and files, re-exported as
  `nxdb::lessons::LessonStore`), so the runtime's lessons route keeps working.

## 2026-12-19 (NXDB-41..49 and 61: model families, tools, sweeps, interop, build and train)

### Added
- `lookup.rs` (NXDB-61): verified-chunk cache, hot-row cache, batch row reads with verify threads, bounded cancellable prefetcher, MoE expert reads with bytes accounting, rows placed in another directory. Verified row read 42 us -> 0.3-0.9 us warm; not faster than an unchecked mmap, more bytes and RAM (64 KiB chunk amplification). `features/lookup-native.md`.
- `safetensors.rs`, `imagegen.rs`, `vision.rs` (NXDB-41/42): hardened safetensors import / byte-identical export, adapters picked by prompt, latent and frame caches, diffusers folders, content-addressed images, encoder-output cache, image-embedding lookup (f32 or int8). `features/image-vision-stores.md`.
- `tools.rs` (NXDB-43): tool cards as segments, per-request tool router (All / Lean / Recall), operator-flagged result cache with TTL. Needed tool kept 79/79; estimated prompt tokens -89% (lean) / -70% (recall) on a synthetic 120-tool set. `features/tool-routing.md`.
- `sweep_slices.rs` (NXDB-46): partitions as sweep slices in router order (mean answering rank 61.0 -> 1.05), signed hash-chained full-audit receipt with `verify_receipt`, incremental sweep (2.6% of bytes when 4 of 120 changed). `features/sweep-slices.md`.
- `nxm_interop.rs`, `hetero.rs` (NXDB-44/45): NXDB folders as declared `.nxm` v2.1 components (strict re-reader, byte-identical round trip), read-only `.nexus` extent view, `nxdb nxm pack|verify|unpack`, kinds sidecar, executor picking, bundles of many models and families. `features/nxm-interop-and-bundles.md`.
- `growth_caps.rs`, `lineage.rs`, `selftrain.rs`, `distil.rs` (NXDB-47/48/49): lineage-recorded Merge (linear) and Grow (depth) kept by reference under both growth caps, signed reversible training generations, Distil of a checked teacher answer into a store page. `features/lineage.md`; study `research/nxdb49-build-from-existing.md`.
- Evidence: `research/nxdb61-lookup-native.md`, `nxdb41-42-image-vision.md`, `nxdb43-tool-routing.md`, `nxdb46-sweep-slices.md`, `nxdb44-45-polyglot-hetero.md`; numbers in `research/data/nxdb61/`.

### Changed
- `model.rs`: visibility only (`valid_part`, `Model::from_parts`, `open_with_refs`).

### Studied, not built
- Per-row hashes below 64 KiB (NXDB-61), embedding-based adapter routing and an ANN index (NXDB-41/42), TIES / widen / moe merge and Bundle / Bake / Carve builders (NXDB-47/49).

## 2026-12-19 (NXDB-64b: `nxdb serve` over HTTPS)

### Added
- `nxdb serve --tls-cert FILE --tls-key FILE`: TLS 1.3 only (rustls =0.23.46, ring provider), owner decision O-1.
  `serve::tls_server_config`, `serve::tls_client_config`, `NxdbClient::with_tls`, `NxdbClient::query`.
- `nxdb serve --max-conns N` (default 64, at most 4,096) and `serve::stop_server`.
- `crates/nxdb/examples/serve_bench.rs` and [research/nxdb64b-https-cost.md](research/nxdb64b-https-cost.md): TLS 1.3
  adds about 0.4 ms per request on loopback; query p50 3.3-3.6 ms over TLS vs 117.6 ms for the server before.
- [features/network-server.md](features/network-server.md); `serve` rows in [commands/nxdb.md](commands/nxdb.md);
  PC check NXDB-PC-16.

### Changed
- `serve::run_server` returns `Result` and refuses plain HTTP on a non-loopback address.
- The server opens the store once and shares it (reopened when `router.nxdbp` or `edits.nxdbp` changes) instead of
  opening it for every query; accept is blocking (the old 10 ms poll added up to 10 ms per request).
- Responses are written in one piece; client errors are fixed strings.

### Fixed
- Query strings are percent-decoded strictly: the old server decoded only `+`, so clients that encode spaces as `%20`
  got answers for the wrong words (100 of 100 benchmark queries differed).

## 2026-12-16 (NXDB roadmap categories: tiers, lessons, notebook, sharing, replica, serve, families, vocab)

### Added
- `crates/nxdb/src/model.rs`: `Model::vocab()`, `Model::template()`, `Model::gguf_header_bytes()`, `nxdb model vocab|template` (NXDB-60).
- `crates/nxdb/src/sharing.rs`: `SharedStore` content-addressed blob deduplication & safe GC (NXDB-62).
- `crates/nxdb/src/tiers.rs`: `TierStore` hot/warm/archive tiering within wear budget, seal chain, detach/reattach (NXDB-56).
- `crates/nxdb/src/lessons.rs`: `LessonStore` experience memory in `lessons.nxdbp`, raw-error cleanup, feedback votes (NXDB-55).
- `crates/nxdb/src/notebook.rs`: `NotebookStore` picked-source-only answers with verified citations & specialist roles (NXDB-54).
- `crates/nxdb/src/replica.rs`: `read_parallel` (NXDB-63) and `sync_replica` root-verified catalog switching (NXDB-65).
- `crates/nxdb/src/serve.rs`: `nxdb serve` HTTP/1.1 JSON server, auth/rate-limit/audit, `/v1/chat/completions`, and `NxdbClient::fetch_verified_partition` (NXDB-57/64/66).
- `crates/nxdb/src/families.rs`: SSM snapshots, 2-bit ternary packing, diffusion adapter router & latent cache, vision encoder cache (NXDB-12/13/28/41/42).
- `crates/nxdb/examples/nxdb61_bench.rs` & `docs/research/nxdb61-lookup-bench.md`: `RowTable::read` / `read_expert` benchmark (NXDB-61).
- `crates/nxdb/src/knowledge.rs`: `EpisodicConsolidator` (NXDB-30), `DocVersionStore` (NXDB-33), `ToolRouter` (NXDB-43).
- `crates/nxdb/src/bundle.rs`: `BundleStore` heterogeneous routing (NXDB-45), sweep receipts (NXDB-46), reference-linked lineage (NXDB-47).
- `crates/nxdb/src/self_train.rs`: `SelfTrainStore` dual growth caps & rollback (NXDB-48), audited steering toggles with locked `child_safety` (NXDB-9e).
- `crates/nxdb/src/bin/nxdb.rs`: `serve`, `replica`, `lessons`, `notebook`, and `tiers` CLI subcommands.

## 2026-12-16 (converters: any public model format into NXDB)

### Added
- `formats::import_any` / `export_any`: tensor-aware splitting of safetensors, ONNX initialisers, PyTorch zip
  entries, `.dbrt`, `.nexus` v1, `.nxm` v2, and `.tflite` FlatBuffer buffers; everything else stored whole; byte-identical rebuild proven by SHA-256.
- `formats::import_dir` / `export_dir` (dispatched by `import_any` / `export_any`): diffusers and Hugging Face model directories stored in one partition with per-tensor splitting for member safetensors/ONNX/PyTorch zip files and byte-identical directory rebuild (symlinks refused).
- `nxdb convert detect|import|export|tensor` (see `docs/features/convert.md`).

## 2026-12-19 (NXDB-58.17 / 20 / 21 / 22: vault, affordances, rehearsal, preferences on the body)

### Added
- `crates/nxdb/src/body_vault.rs` (NXDB-58.17): AES-256-GCM fact vault with blind form filling (`{vault:name}`
  handles, allow-listed targets, ask-first, daily cap, all-or-nothing fill, `leak_scan`, use log without values);
  key file outside the body (`load_or_create_key` refuses a folder inside it); `forget_exact`.
- `crates/nxdb/src/body_affordance.rs` (NXDB-58.20): affordance manual with reversibility predictions.
- `crates/nxdb/src/body_rehearsal.rs` (NXDB-58.21): overlay rehearsal, digest-bound approval, single commit; large
  diffs kept as checked saga files (`SAGA_FILE_KINDS` now includes `reh_run`).
- `crates/nxdb/src/body_preferences.rs` (NXDB-58.22): preference ledger with decay, evidence, `forget`,
  `forget_exact`; weights stored as bit patterns.
- Bench `stores` runs all eight wave 3 stores; docs features/body-vault.md, body-affordance.md, body-rehearsal.md,
  body-preferences.md, research/nxdb58-stores-wave3b.md.

### Changed
- `body_records::MAX_SETS` 64 -> 128 (a vault fill of 64 distinct handles is one record).

### Measured
- Same answers as nexus-embodb on seeds 59-61 for all eight stores; writes 4-8x faster at p50 (rehearsal 1.3x),
  folders 1.3-15x larger.

## 2026-12-19 (NXDB-58.18 / 19 / 23 / 24: saga, prospective memory, receipts, effector ladder on the body)

### Added
- `crates/nxdb/src/body_saga.rs` (NXDB-58.18 saga part): saga journal with reversibility classes, the person-only
  gate for irreversible steps and reverse rollback (`rollback_last`, `rollback_since`); payloads over 512 B kept as
  content-addressed, SHA-256-checked files in `<body>/saga-files/` (`keep`, `kept_bytes`, `files_gc`).
- `crates/nxdb/src/body_prospective.rs` (NXDB-58.19): Ed25519-signed, rate-limited triggers that add pending ledger
  tasks; signature re-checked at every firing.
- `crates/nxdb/src/body_receipts.rs` (NXDB-58.23): signed, SHA-256-chained action receipts and signed RFC 6962 daily
  digests, byte-equal to nexus-embodb's for the same key, inputs and time.
- `crates/nxdb/src/body_effector.rs` (NXDB-58.24): effector ladder (cli, api, mcp, a11y, pixels) with embodb's
  smoothed success rule; `families` lists recorded task families.
- `crates/nxdb/src/body.rs`: `Body::dir`, `Body::writable` (for store modules with side files).
- Bench `scripts/bench/body_vs_embodb/src/bin/stores.rs` (adds `ring`, `serde` pins to the bench crate only); docs
  features/body-saga.md, body-prospective.md, body-receipts.md, body-effector.md, research/nxdb58-stores-wave3a.md.

### Fixed
- `crates/nxdb/src/body_records.rs`: a store put of JSON `null` replayed from the journal as a delete; such puts are
  now refused (`null_value`).

### Measured
- Same answers as nexus-embodb on seeds 59-61 (6,000 byte-equal signed receipts, 600 ladder plans, 240 rollback
  plans, 6,000 trigger outcomes); writes 3-5x faster at p50, folders 3-13x larger (journal history).

## 2026-12-14 (NXDB-58.0c: store faculty, format v11)

### Added
- `crates/nxdb/src/body_records.rs`: generic store records, (kind, key) -> canonical JSON value, with bounds
  (kind 32 B `[a-z0-9_]`, key 512 B, value 16 KiB, 500,000 entries, 64 sets per change), `RecordsView` (get, prefix
  scan, count) and `RecSet` put / delete. The wave 2-3 stores (episodes, vault, saga, prospective, affordances,
  rehearsal, preferences, receipts, effector, document twin, demo capture, world atlas, curiosity) are built on it.
- `crates/nxdb/src/body.rs`: faculty 8 `records` (journal op `{"k":"rec","sets":[...]}`: all sets apply or none),
  checkpoint segment `records/kb` (paged keyed blocks, lazy), `Body::stores`, `stores_write`, `stores_change`
  (read, decide, write one record under the writer lock), `BodyStatus.stores` (entries per kind).
- Test `store_records_are_journaled_folded_and_read_back_in_time`, unit test `sets_apply_check_and_scan`.

### Changed
- Format `nxdb-embodied-v11` (v10's segments + `records/kb`); v1..v10 still read. Faculty masks widened to 16 bits;
  the tail index header carries the high byte of its faculty mask at byte 154 (was reserved zero), so a v10 reader
  ignores an index that names the store faculty and replays the tail instead.

## 2026-12-14 (NXDB-58.34b: explain events start near the task)

### Changed
- `crates/nxdb/src/body.rs`: `Body::task_events` (used by `explain_task`) starts, in a journal of 256 KiB or more, at
  the last record older than the task (`anchor_before`, bisecting line starts) and checks the chain forward from
  there; the answer is used only if the pass saw the task's add record and ended on the body's head, otherwise the
  full pass runs. Damage before the task's add record is left to `verify` / `history`.

### Added
- Test `events_start_near_the_task_in_a_long_journal_and_equal_the_full_pass`; docs research/nxdb58-explain.md
  (58.34b section), features/body-explain.md limitations; plan row 58.34b built.

### Measured
- Explain of a recent task in a 60,000-record journal 0.98 vs 25.8 ms; middle 14 vs 27 ms; bench O p50 5.4-5.7 ms
  (embodb 16.7-17.1), 300 / 300 reports equal.

## 2026-12-14 (NXDB-58.1c: atlas plans from both ends, same routes)

### Changed
- `crates/nxdb/src/body_atlas.rs`: `Atlas::plan` searches from both ends (`out` from the start, new derived `inn`
  lists from the goal) until the two frontier costs add up to the best route seen, then finishes the start's search
  only inside the band of best routes (`goal_floor` lower bound, relative float slack `PLAN_TIE_SLACK` 1e-9). The
  route is exactly the one-end plan's (and nexus-embodb's), ties included. Turns go to the search that has scanned
  fewer edges; once a route is known the start's search no longer queues states outside the band.
- The 200,000-pop bound (`MAX_PLAN_POPS`) now counts both searches; a plan cut short answers with the best route
  seen through a meeting state (a real route) or `None`, where the one-end plan answered with whatever route it held.
- Dense plan tables only up to 4,096 states (was 65,536); bigger atlases use hash maps sized by the search.
- `Dist` is generic over the per-state value.

### Added
- Tests `two_end_plans_keep_the_one_end_route_on_a_tie_heavy_tree` and
  `a_plan_stopped_by_the_pop_bound_is_a_real_route_or_none`.
- Docs: research/nxdb58-two-end-plan.md (+ data/nxdb58/two-end-plan-58.1c.json); plan row 58.1c built.

### Measured
- Bench B_plan, seeds 59-61 against main `6edbf77`: 10k p50 85-91 us vs 1,993-2,067 (embodb 56-59 ms), p99
  170-208 vs 3,096-3,203 us; 1k p50 20-22 vs 80-82 us. Every route identical step for step on all 11,997 pairs.

## 2026-12-13 (NXDB-58.30b: small-sample learned waits studied, not built)

### Added
- `scripts/research/nxdb58_30b_waits_study.py`: simulation of wait estimators (max under 20 samples, prediction
  bound, app prior, scale-based margins) against p95 + m on five settle-time shapes.
- Docs: research/nxdb58-small-sample-waits.md (+ data/nxdb58/small-sample-waits-58.30b.json); plan row 58.30b
  studied.

### Measured
- At the same mean wait as p95 + 15 ms no estimator has fewer flaky steps on every shape: the small-sample rules win
  on bench M (11.1 vs 13.3 %) and lose on log-normal (27.6 vs 18.9 %) and Zipf (14.7 vs 13.3); a larger p95 margin
  is the efficient trade everywhere. Nothing built; the body keeps embodb's rule.

## 2026-12-13 (NXDB-58.0b: journal lines v2, a third fewer bytes per record)

### Changed
- `crates/nxdb/src/body.rs`: writers write journal lines v2, `<seq> <t> <h> <op json>`. The previous hash is
  carried by the reader instead of written again, and the record hash is spelt as 43 characters of unpadded base64url
  (`hash_b64`, strict `hash_from_b64`). The hash covers the same text as before. Lines v1 (`<seq> <t> <prev> <h>
  <op json>`) are still read and may be mixed with v2 in one journal; `parse_line` tells them apart by the third
  field's length. `Line.h` is now a 64-byte hex array (`Line::h()`).
- Format `nxdb-embodied-v10` (the v9 segments, lines v2); `FORMAT_V9` still read.
- Tight fold rule 10 KiB or a 48th of the checkpoint (was 16 KiB or a 32nd) and tail index every 1.25 KiB or a 48th
  of its size (was 2 KiB or a 32nd): the same records as before in the smaller lines. Unchanged byte limits made
  bench L's worst live trails reopen 68-116 us, against main's 45-84.

### Added
- Tests `body::tests::{a_line_v2_hash_has_one_spelling, journal_lines_v2_chain_as_v1_and_both_read}`.
- Docs: research/nxdb58-journal-bytes.md (+ data/nxdb58/journal-bytes-58.0b.json); files/nxdb-embodied.md (journal
  line v1 / v2, format v10, fold and index limits); features/embodied-body.md; commands/nxdb.md (`body init`,
  `body fold`); plan row 58.0b built.

### Measured
- Seeds 59-61 against main `fbe889c`, same answers: bytes per record M 222 -> 136, 1k atlas + ledger 269 -> 183;
  folders M 4.60 -> 2.88 MB, K 7.00 -> 4.86, N 3.70 -> 2.93, L 1.46-1.50 -> 1.15-1.19 (embodb's trails file 1.50).
  Write p50 / p99 and means level; reopens level except K live +8 us; verify 23.7-25.2 vs 24.5-26.0 ms.

## 2026-12-13 (NXDB-58.5e: write p99 under embodb on competence, waits and done bodies)

### Changed
- `crates/nxdb/src/body.rs`: the tail index `body.tail` also covers competence, waits and done criteria: per changed
  key the domain's newest outcomes (`C:<domain>`), the edge's newest samples (`W:<app>\n<edge>`) or the type's rule
  (`D:<type>`), beside the trails' entries (same bytes as before). The header field `covered` names every covered
  keyed faculty (may be 0: a tail of other records in a body with keyed data still gets an index, so readers skip it).
  `TailHead::fits` takes any `covered` within the keyed faculties set in `facs`; a 58.11d reader ignores such an
  index and scans the tail.
- `crates/nxdb/src/body.rs`: competence, waits and done keyed reads of a reader that starts at the index read the
  checkpoint block plus the index entry (checked with the faculty's checkpoint rules) plus the records after it
  (`Src::through_tail`, `TailIx`); a missing or failing entry reads the skipped records instead (same answer).
- `crates/nxdb/src/body.rs`: `fold_rule` takes the keyed faculties of the checkpoint and the faculties the writer's
  index covers: a body whose keyed data the index covers (no trails data, index on, every keyed faculty with tail
  records tracked) folds by the whole-read rule (64 KiB or an eighth; 32 KiB or a 16th with skill records), at most
  1 MiB; otherwise the 58.5c / 58.5d rule. New `Body::fold_limit()`; `keyed_data` is now a bitmask.
- `crates/nxdb/src/body_kb.rs`: `Changed` (keys changed since the checkpoint with their value counts, at most 32,768
  keys); `body_competence.rs`, `body_waits.rs`, `body_done.rs` keep one (`changed`).
- `crates/nxdb/src/body_trails.rs`: `tail_entries` gives the trails' index entries for the shared index.
- `verify` rebuilds the index for the faculties its header covers and compares bytes (and `covered`, `facs`).
- `scripts/bench/body_vs_embodb`: `--no-tail-index` also applies to the K, M and N writers; the worst-live-tail loops
  stop at `Body::fold_limit`; K and M report `tail_bytes_live_worst`; N gains the worst live tail
  (`nxdb_live_tail_worst`, `tail_records_live_worst`, `tail_bytes_live_worst`).

### Added
- Tests `body::tests::{keyed_reads_through_the_tail_index_equal_a_replay,
  a_keyed_tail_entry_that_breaks_its_rules_is_not_used}`; `the_cheapest_read_sets_the_fold_rule`,
  `a_tail_of_whole_read_records_folds_later_than_one_with_a_keyed_record`, `a_bad_tail_index_never_changes_an_answer`
  and `the_tail_index_follows_the_writer` updated for the new rule and coverage.
- Docs: research/nxdb58-write-p99.md (+ data/nxdb58/write-p99-58.5e.json), files/nxdb-embodied.md (tail index
  keys, `covered`, fold rule), features/embodied-body.md, commands/body-vs-embodb.md (the `--done`, `--explain` and
  `--code-only` flags and the `N_done` / `O_explain` rows, which were missing, plus the new fields), plan row 58.5e
  built.

### Measured
- Bench K / M / N, seeds 59 / 60 / 61, against main (`c760450`) and with `--no-tail-index`, same answers on every
  run: write p99 K record 652-701 us (main 2,041-2,333, embodb 1,982-2,371), M observe 565-642 (main 1,472-1,551,
  embodb 1,204-1,403), N checked finish 970-1,291 (main 3,036-3,110, embodb 2,140-2,769); p90 +40-80 us on K and M.
  Worst live reopen K 53-58 us (main 103-114), M 39-53 (70-76), N 34-36 (off 70-83). L and O level.

## 2026-12-13 (NXDB-58.5d: folds that cost what changed)

### Changed
- `crates/nxdb/src/body.rs`: the in-session fold rule follows the cheapest read the body can serve (`fold_rule`):
  while it holds competence, trails, waits or done data (checkpoint or tail) 16 KiB or a 32nd of the checkpoint (as
  58.5c), else with a skill record in the tail 32 KiB or a 16th (`AUTO_FOLD_SKILLS_MIN_BYTES`,
  `AUTO_FOLD_SKILLS_SHARE`), else 64 KiB or an eighth (`AUTO_FOLD_WHOLE_MIN_BYTES`, `AUTO_FOLD_WHOLE_SHARE`; the
  58.5b rule); `KEYED_FACULTIES` names the first group.
- `crates/nxdb/src/body.rs`: a writer keeps the bytes its last fold wrote for each decoded faculty and copies them at
  the next fold while no record of that faculty was applied since (`Faculties::clean`, `keep_clean`), so a fold
  encodes only what changed; same checkpoint bytes.
- `crates/nxdb/src/body_skills.rs`: a skills checkpoint is checked in place (`check_shape`) instead of through a copy
  of every skill with its counts zeroed; same rules.
- `scripts/bench/body_vs_embodb`: bench J takes the median of 7 fresh opens for every reopen and adds
  `embodb_live`, the worst live tail (`nxdb_live_tail_worst`, `tail_records_live_worst`) and the skills each list
  returned.

### Added
- Tests `body::tests::{the_cheapest_read_sets_the_fold_rule,
  a_tail_of_whole_read_records_folds_later_than_one_with_a_keyed_record,
  a_fold_copies_the_encoding_of_a_faculty_that_did_not_change}`.
- Docs: research/nxdb58-folds.md (+ data/nxdb58/folds-58.5d.json), files/nxdb-embodied.md (fold rule, kept
  encodings), features/embodied-body.md, commands/body-vs-embodb.md (J fields), plan row 58.5d built.

### Measured
- Bench J (median of 7, 2 runs x 3 seeds, HEAD beside it): compile 318-414 us (HEAD 578-741, embodb 876-1,120),
  import 289-396 (HEAD 481-547); reopen to the first list live 1.77-1.99 ms, worst live 1.89-2.13, as left
  1.91-2.02, all under embodb (2.29-2.61); same skills, 0 mismatches. Default 1k atlas record 138-140 us (HEAD
  177-182, p99 660-683 vs 3,250-3,363); 10k 130 us (HEAD 178). Kept encodings A/B: J compile 336-458 vs 427-506 us.

## 2026-12-13 (NXDB-58.11c: a trails session end is written with the next record)

### Changed
- `crates/nxdb/src/body.rs`: `trail_end` applies the end to the writer's state at once and keeps the record (with its
  time) until the next record, which writes the waiting ends and itself as chained lines in one write and one sync
  (`write_records`); a fold writes them first, `close` and drop write them, at most 64 wait (`MAX_PENDING_ENDS`); a
  tail index is never written while ends wait. New `Body::flush_ends()` and `Body::set_durable_ends(bool)` (on =
  each end written and synced at once, as before).
- `crates/nxdb/src/bin/nxdb.rs`: `nxdb body trail end` closes the body (writing the end) before it answers, so a
  failure is reported.

### Added
- Test `body::tests::a_session_end_is_written_with_the_next_record`.
- Docs: research/nxdb58-trails.md section 58.11c (+ data/nxdb58/trails-58.11c.json), files/nxdb-embodied.md (journal
  writes), features body-trails and embodied-body, commands/nxdb.md (`body trail end`), plan row 58.11c built.

### Measured
- Bench L, two runs of 3 seeds: end session p50 8.8-9.6 us (was 120-130; embodb 2.9-3.3), p99 12-25 us (was
  0.44-1.7 ms); touch p50 / p99 unchanged; same answers. A first try (the end written at once without its own sync)
  gave 26-29 us: right after embodb's SQLite commit a cold 110-byte `pwrite` costs about 12 us (0.34 warm).

## 2026-12-13 (NXDB-58.11d: indexed tail; worst live-tail reopen now ahead of embodb)

### Added
- `crates/nxdb/src/body.rs`: the tail index `body.tail` (`NXDBTI1\n`): a 232-byte header (SHA-256 under
  `NXDB-BODY-TAIL-V1\0`) bound to the checkpoint (root, sequence, journal length) and to the last record it covers
  (sequence, offsets, time, previous hash, hash), then KB4 keyed blocks of what the tail changed in the trails. A
  writer writes it after a commit every 2 KiB of journal (or a 32nd of the last index) and at close (`mark_tail`;
  temp `.body.tail.tmp-w`, `create_new`, owner-only, renamed, not synced; on Unix the old file is removed before the
  rename); a fold or trim removes it; `Body::set_tail_index(bool)` turns it off per writer. `Body::open` uses a valid
  one: it scans the journal only after its record (`Skip`: the skipped records are read, chain-checked and handed to
  a faculty only when one needs them), and keyed trails reads take the index entry over the checkpoint's
  (`trails_through_tail`). `VerifyReport.tail_index` (`none` / `ok` / `unused` / `damaged`; an index that checks but
  differs from a replay fails verify), `BodyStatus.tail_index_seq`.
- `crates/nxdb/src/body_trails.rs`: change tracking since the last fold (`Dirty`, capped at 32,768 entries),
  `Trails::tail_index()` (the changes as KB4 blocks), `TailEntry` and `entry_at` (merge an index entry over a
  checkpoint entry, shape-checked).
- `crates/nxdb/src/partition.rs`: `LazySegment::unchunked` (a segment with no chunk hashes, read only unverified, for
  bytes another hash covers); `unhex32` is crate-visible.
- Bench `--no-tail-index` (`scripts/bench/body_vs_embodb`) and the `L_trails` fields `tail_records_live_unindexed` /
  `tail_records_live_worst_unindexed`.
- Tests: `body_trails::tests::{the_tail_index_over_the_checkpoint_is_the_state_now,
  past_the_change_cap_there_is_no_tail_index, tail_index_entries_are_checked_and_merged}`,
  `body::tests::{a_tail_index_answers_as_a_replay_of_the_whole_tail, a_bad_tail_index_never_changes_an_answer,
  the_tail_index_follows_the_writer}`.
- Docs: research/nxdb58-trails.md section 58.11d (+ data/nxdb58/trails-58.11d.json), files/nxdb-embodied.md (`body.tail`
  layout, checks, risks), features body-trails and embodied-body, commands nxdb (`verify` `tail_index`, `status`
  `tail_index_seq`) and body-vs-embodb, plan rows 58.11d built and 58.11b done.

### Changed
- `crates/nxdb/src/catalog.rs`: `body.tail` is not listed in catalog members (a cache, like `body.lock`).
- The body's checkpoint record keeps its manifest root in memory (`write_checkpoint` returns it).

### Measured
- Bench L, same session, index on vs off (2 rounds x 3 seeds): worst live tail (97-103 records) 47-76 us vs
  106-127; over 15 runs with the index, medians 51 / 49 / 76 us vs embodb 60 / 74 / 85 as left (72 / 81 / 97 with its
  writer open), at or under embodb as left on 14 of 15; same answers on every run. Touch p50 and p99 level (p99
  2.36-3.03 vs 2.34-3.47 ms), p90 316-348 vs 199-238 us. K / M / N write p99 not worse (2.00-2.08 / 1.48-1.50 /
  2.92-3.24 ms vs 58.11b 2.22-2.27 / 1.55-1.62 / 3.04-3.32).
- ext4: a rename over an existing file took 110-176 us (the `auto_da_alloc` early flush) vs 14 us after removing the
  old file first.

## 2026-12-13 (NXDB-58.11b: paged keyed blocks and a cheaper open; live-tail reopen)

### Changed
- Body format `nxdb-embodied-v9` (`crates/nxdb/src/body.rs`): the same segments as v8, with `competence/kb`,
  `trails/kb`, `waits/kb` and `done/kb` written as KB4 paged keyed blocks. v8 bodies (KB2) still open and read; their
  next fold writes v9.
- `crates/nxdb/src/body_kb.rs`: KB4 (`NXDBKB4\n`): KB3 blocks of about 2 KiB behind a two-level index (a top index
  of pages, 32 blocks per page), pages read and checked on first use (`encode_paged`, `parse_page`, `Index::page`);
  `decode_all` checks every page and block and the tiling of all blocks. `read_prefix` and `has_keys` refuse a KB4
  segment (no faculty asks them of one). The KB2 writers are now test-only.
- `crates/nxdb/src/body.rs`: the checkpoint and the journal are opened once each with `O_NOFOLLOW | O_NONBLOCK`
  (Unix) and checked with `fstat` (`open_plain`; other platforms check the path first, as before); the journal scan
  reads the tail with positional reads sized from the file length and finds newlines eight bytes at a time
  (`find_newline`).
- `crates/nxdb/src/partition.rs`: `PartitionReader::from_file` (open an already-open file), the header and manifest
  in one read of up to 16 KiB, the file shared through `Arc` by lazy segments, hex compares in place.
- `crates/nxdb/Cargo.toml`: `libc =0.2.191` on Unix targets, for the open flags (already in the dependency graph
  through `getrandom`).

### Added
- Tests: `body_kb::tests::{paged_blocks_round_trip_and_read_one_key, paged_alone_keys_sit_alone,
  paged_hostile_bytes_are_refused, malformed_pages_are_refused}`,
  `body::tests::{a_v8_body_with_flat_keyed_blocks_still_reads_and_folds_to_paged_blocks,
  word_newline_search_equals_the_byte_search}`, `partition::tests::manifest_shortcuts_equal_the_serializer`.
- Docs: research/nxdb58-trails.md section 58.11b (+ data/nxdb58/trails-58.11b.json), files/nxdb-embodied.md (v9,
  KB4 layout and checks, open flags), feature pages (trails, competence, waits, done, embodied body), commands/nxdb.md;
  plan row 58.11b partly built, new row 58.11d (indexed tail).

### Measured
- Probe (bench-L-like body, open plus first recall): 53.3 -> 37.1 us folded, 89 -> 64.6 us with a 35-record tail,
  129 -> 103 us with 95; system calls per open and recall 35 -> 16.
- Bench L, two runs of 3 seeds: after a fold 30-50 us vs embodb 66-122; live (tail 9 / 9 / 31) 50-98 us vs 62-110,
  under embodb on 5 of 6 runs; worst live tail (97-103 records) 102-133 vs 62-122 us, still behind (row 58.11d). All
  answers equal (1,500 / 1,500 recalls in embodb's order per run).
- Benches K / M / N, 3 seeds: reopen after a fold 33-43 / 26-28 / 27-30 us (was 47-53 / 34-43 / 36-40); M worst
  live tail 66-80 vs embodb 80-96 us (was level); same answers; write p99 unchanged (fold-bound, row 58.5d).

## 2026-12-13 (NXDB-58.3d: the new code-index base is built in the background)

### Changed
- `crates/nxdb/src/body_code.rs`: when the delta plus the log would pass a quarter of the base, the edit no longer
  writes the new base itself (0.74 s on the bench tree). The log still goes into the delta, and a background thread
  (`nxdb-code-base`) builds the new base from the base and delta files into `FILE.next`; the next fold after it
  finished, `finish_background()` or dropping the graph swaps it in (readers closed, `FILE.next` checked against the
  generations in use, renamed over `FILE`, delta removed, log read again). While it runs the log is not folded, up
  to 16 times its fold size; past that an edit waits for it. `index` / a whole write join it first and drop its
  result. A delta now carries its own random generation (`delta_gen`). A `FILE.next` left by an ended process is
  removed at open; a link there gives `bad_store`. The whole-index encoding moved into `base_parts` (shared by
  `save` and the build).

### Added
- `CodeGraph::set_background_base(on)` (default on; off = 58.3c behaviour), `building()`, `finish_background()`.
- Test `background_base_swaps_in_with_the_same_answers`: every answer compared with a fresh whole index while a build
  is swapped in by a fold, by `finish_background` and by drop; a build overtaken by `index`; a leftover `FILE.next`;
  a link at `FILE.next`; the background off. 283 nxdb tests.
- Docs: research/nxdb58-code-graph.md section 58.3d (+ data/nxdb58/code-graph-58.3d.json), features/code-graph.md,
  files/nxdb-embodied.md (`delta_gen`, `FILE.next`), commands/nxdb.md; plan row 58.3d built.

### Measured
- Bench H on 1,167 nexus-engine files, seeds 61 / 59 / 60, against nexus-embodb: slowest in-process replace 57.2 /
  67.9 / 58.4 vs 67.7 / 69.3 / 68.9 ms (58.3c: 735.7 ms on seed 61, the run that needs a new base); replace p99
  45.7 / 47.6 / 38.2 vs 51.7 / 56.9 / 55.5 ms; p50 6.9-7.5 vs 29.0-29.3 ms; one-shot replace 9.9-16.8 vs 25.4-36.5
  ms, undo 7.8-10.9 vs 27.0-37.1 ms, same bytes / answers / journal 7 / 7. The build holds the decoded index (85.5
  MB peak on the bench tree; an open holds 2.9 MB) for about 0.7 s of a second core.

## 2026-12-13 (NXDB-58.3c: one-shot code edits without loading the whole index)

### Changed
- `crates/nxdb/src/body_code.rs`: `replace`, `undo` and a changed file re-read keep a v2 index lazy: the file's new
  entry is built from the stored name keys of `defs/kb` and the stored counts (a paged check only for names whose
  base definitions may be hidden), before anything is written; a damaged block stops the edit with the file
  untouched. The whole index is decoded only for `bench`, a new base, or a file using a name past 256 bytes.
- The index log of a v2 store is folded once it passes 512 KiB (was 64 MiB, which made every open parse up to 64 MiB)
  into a delta partition `FILE.delta` (format `nxdb-codegraph-delta-v1`: changed files' keys, `paths/json`,
  `hidden/kb`), or into a new base once the delta plus the log would pass a quarter of the base. `index` (and a new
  base) removes the delta and the log. A v2 base now carries `code_gen` (random generation); a delta names it
  (`base_gen`) and is ignored over any other base. v1 stores keep the 64 MiB log.
- `index()` / a new base leave the graph lazy (the base is opened again after it is written).
- Bench H: one-shot replace and undo in child processes (`--code-edit-probe`, `one_shot_edit`), checked for the same
  bytes, answers, symbol and journal record; the in-process edits run on the lazy index.

### Added
- `CodeGraph::set_log_fold_bytes` (runtime setting, never stored), `LOG_FOLD_BYTES`, `DELTA_FORMAT`.
- `crates/nxdb/src/body_kb.rs`: `has_keys` (which of many sorted keys a segment holds, from key tables only),
  `encode_tabled_raw` (values already encoded), `merge_tabled` (a KB3 segment minus dropped keys plus added ones,
  writing back unchanged blocks with their hashes).
- Tests: lazy edits write the same log bytes as edits on the whole index; a fold after every line answers as the
  whole index (149 files in the delta, a delta file losing a name); crash order, stale, damaged and truncated delta,
  link at the delta path; a lazy edit meeting a damaged block; `has_keys`; the block-reusing merge (dropped, added
  and replaced keys, written-back blocks, damage, too-long first key, KB2 refused). 282 nxdb tests.
- Docs: research/nxdb58-code-graph.md section 58.3c (+ data/nxdb58/code-graph-58.3c.json), files/nxdb-embodied.md
  (delta format), features/code-graph.md, commands/nxdb.md, commands/body-vs-embodb.md; plan row 58.3c built, new
  row 58.3d.

### Measured
- Bench H on 1,167 nexus-engine files, seeds 59-61, against nexus-embodb: one-shot replace 10.5-16.9 vs 28.4-34.7 ms,
  undo 8.6-11.1 vs 27.3-34.8 ms, same bytes / answers / journal 7 / 7, peak memory 7.6-8.4 vs 9.9-10.5 MB; in-process
  replace p50 6.8-7.1 vs 28.5-29.2 ms, mean 9.7-12.1 vs 30.4-30.7 ms, p99 under embodb's on 3 of 4 runs (4 ms over
  on one). Still behind: a new base (0.74 s, once per about 150 changed files; seed 61 max 736 vs 70 ms) ->
  NXDB-58.3d.

## 2026-12-13 (NXDB-58.3b: the code index opens lazily)

### Changed
- Code index format `nxdb-codegraph-v2` (`crates/nxdb/src/body_code.rs`): four keyed-block segments `outline/kb`
  (a file's record under `path:` and its symbols under their handles, kept in one block when they fit), `defs/kb`
  and `uses/kb` (paged per name), `refs/kb` (per file, read only to rebuild the whole index), with counts in the
  manifest attributes. A stored index is opened lazily: the manifest is checked, each block index is read and checked
  on first use, an answer reads one or two checked 8 KiB blocks, the log lies over them as an overlay. The whole
  index is decoded only for a write or `bench`. A v1 index still opens (decoded whole) and is rewritten as v2 by the
  next `index`; an index with a key over 4,096 bytes is still written as v1.
- `CodeGraph::refs` returns `Result` and refuses a bad name (`bad_name`, as `find`); `CodeGraph::bench` returns
  `Result`. `read` looks its symbol up once when the file did not change.
- Bench H: one-shot open + find and peak memory in child processes, reopen as the median of 7, the cost of decoding
  the whole index, laziness flags; the 1,000 timed reads are compared.

### Added
- Keyed blocks KB3 (`crates/nxdb/src/body_kb.rs`, magic `NXDBKB3\n`): KB2's index and hashes with a binary key table
  per block, so a read parses only the value it needs; `encode_tabled`, `encode_tabled_grouped` (keeps each group of
  keys in one block when it fits), prefix reads (`read_prefix`) that stop at an expected count, `LastBlock` (the last
  checked block of a segment, kept to answer the next read of that block). KB1 / KB2 segments read as before.
- A block index keeps its first keys in one string (one allocation instead of one per block); every faculty using
  keyed blocks benefits.
- MCP: code `index_damaged` passed through; `code_refs` answers `bad_name`.
- Tests: KB3 round trip and hostile key tables, grouped blocks, the kept block, prefix reads over KB2 and KB3; a lazy
  index answers exactly as the index in memory before and after logged edits; damaged blocks and block indexes;
  file-record keys are no symbols; 277 nxdb tests.
- Docs: research/nxdb58-code-graph.md section 58.3b (+ data/nxdb58/code-graph-58.3b.json), files/nxdb-embodied.md
  (v2 layout), features/code-graph.md, commands/nxdb.md, commands/body-vs-embodb.md, features/mcp-server.md; plan
  row NXDB-58.3b built, new row 58.3c.

### Measured
- Bench H on 1,167 nexus-engine files, 3 seeds, against nexus-embodb: one-shot open + find 310-319 vs 423-441 us,
  peak memory 5.80-5.88 vs 6.18-6.30 MB, same answers; outline 37-39 vs 45-46 us, find 14 vs 28-30, refs 10.2-10.5
  vs 13.4-13.8, read 56-60 vs 61-66, replace 3.2-3.5 vs 27.0-27.3 ms, undo 2.1-2.4 vs 26.0-26.4 ms, index 24.2 vs
  45-50 MB. Still behind: the first write after an open decodes the whole index (194-202 ms) -> NXDB-58.3c.

## 2026-12-13 (NXDB-58.34: explain a task on the body)

### Added
- Explain (`crates/nxdb/src/body_explain.rs`, EMB-34 of nexus-embodb): `Body::explain_task(id, app)` and
  `explain_task_at(id, app, at)` on a history body; embodb's report fields and summary line plus `events` (the task's
  journal records, lease ids left out, at most 500), `done` (rules, labels met and kept proof of a typed or checked
  task), `at` and `not_on_body`. Read-only; no format change. `Body::task_events`, `Body::done_rules`,
  `Ledger::{children_summary, created_ms}`.
- `nxdb body explain <dir> <id> [--app APP] [--at MOMENT]`; MCP `explain_task` (read, embodb's arguments plus `at`;
  35 body tools); code `history_trimmed` passed through.
- Bench workload O (`--explain TASKS [--explain-only]`).
- Tests: embodb's EMB-34 assertion on a body with events, proof and a past moment; `tests/body_explain.rs` (MCP
  fields, read-only, `at`, refusals, no write, CLI); lease ids left out of events; 270 nxdb tests.
- Docs: features/body-explain.md, research/nxdb58-explain.md (+ data); plan row NXDB-58.34 built, new row 58.34b.

### Fixed
- Competence advice in explain uses the `app:<app>` domain; embodb's explain assessed the bare app name, which is
  never a valid domain, so it never gave advice for a plain app name. Fixed in nexus-embodb the same day (nexus-engine
  1d4dbedbf, row EMB-34b).
- Bench O: the same competence outcome now goes to both stores (the first run gave embodb only successes; nothing
  compared the advice then, as embodb gave none) and the advice is compared (`competence_advice_same`). Re-run after
  the embodb fix, 3 seeds: advice given and equal 300 of 300, explain p50 7.6 vs 19.3 ms, reopen 9.9-11.1 vs
  19.5-20.2 ms (`research/data/nxdb58/explain-58.34-rerun.json`; the first run's file is kept).

## 2026-12-13 (NXDB-58.32: done criteria on the body)

### Added
- Done-criteria faculty (`crates/nxdb/src/body_done.rs`, EMB-32 of nexus-embodb): proof rules per task type
  (`file_hash_present`, `command_exit_zero`, `setting_readback`, `receipt_present`, `custom_bool`), embodb's labels,
  report and limits (1,000 types, 32 rules). Operations `done_register` and `task_finish_checked`; `task_add` gains an
  optional `done_type`; checkpoint segment `done/kb` (keyed blocks); body format `nxdb-embodied-v8` (v1..v7 still
  read; the next fold writes v8).
- Typed tasks: a task added with a done type is finished as done only by a checked finish with a passing proof; the
  plain finish with `ok` is refused (`proof_required`) at write and on replay. The proof fields the rules read are
  kept in the journal record of the finish (16 KiB cap, `bad_proof`); the result is `verified <labels>`.
- `nxdb body done register|list|check`, `nxdb body task add --done-type`, `nxdb body task finish --proof FILE
  [--task-type T]`; MCP `done_check` (read, embodb's tool; 34 body tools), `task_add` `done_type`, `task_finish`
  `proof` / `task_type` (answers `{task, check, next}`); no MCP tool registers rules. `Body::{done_register,
  done_check, done, task_add_typed, task_finish_checked}`, status `done_types`.
- Keyed done reads after a reopen: one type's block plus that type's waiting registrations (records naming another
  type skipped by their exact leading text, any other form parsed).
- Bench workload N (`--done TASKS [--done-only]`): done criteria on both stores with lazy claims and failing proofs.
- Tests: done faculty (rules, labels, spec checks, evidence), embodb's EMB-32 test mirrored, typed tasks (proof
  required, mismatch, forged plain finish refused on replay), keyed reads equal the decoded faculty and a replay,
  done record type read equals the parse, `tests/body_done.rs` (MCP, read-only server, CLI); 266 nxdb tests.
- Docs: features/body-done.md, research/nxdb58-done.md (+ data); plan row NXDB-58.32 built.

### Changed
- `nxdb body` usage error now lists the `wait` and `done` groups.

## 2026-12-13 (NXDB-58.30: learned settle waits on the body)

### Added
- Waits faculty (`crates/nxdb/src/body_waits.rs`, EMB-30 of nexus-embodb): the last 64 settle times of every (app,
  atlas edge), clamped to 1..10,000 ms, and a recommended wait of p95 + 15 ms (40..10,000; 250 with no samples).
  Operation `wait_observe`; checkpoint segment `waits/kb` (keyed blocks); body format `nxdb-embodied-v7` (v1..v6 still
  read; the next fold writes v7). At most 100,000 edges (`too_many_waits`).
- `nxdb body wait observe|recommend` (recommend `--at`); MCP `wait_recommend` (read) and `wait_observe`
  (`--allow-write`), embodb's names, schemas and answers (33 body tools); `Body::{wait_observe, wait_recommend,
  waits}`, status `wait_edges`.
- Keyed wait reads after a reopen: one edge's block plus the waiting records for that edge (records naming another
  edge skipped by their exact leading text, any other form parsed).
- Bench workload M (`--waits EPISODES [--wait-edges E] [--waits-only]`): the EMB-30 flaky-wait study on both real
  stores.
- Tests: waits faculty (embodb's percentiles, checks, caps, hostile checkpoint entries), embodb's EMB-30 and MCP waits
  tests mirrored, keyed reads equal the decoded faculty and a replay, wait record key read equals the parse; 257 nxdb
  tests.
- Docs: features/body-waits.md, research/nxdb58-waits.md (+ data); plan row NXDB-58.30 built; new rows 58.0b
  (journal bytes) and 58.30b (small-sample waits).

### Fixed
- docs/features/mcp-server.md listed no trails error codes (NXDB-58.11); trails and waits codes added.

## 2026-12-13 (NXDB-58.11: associative trails on the body)

### Added
- Trails faculty (`crates/nxdb/src/body_trails.rs`, EMB-11 of nexus-embodb): items touched in one working session are
  linked to the session's last 16 items (`1/(1+distance)`, 14-day half-life), recall of an item's strongest
  associates (by kind, <= 100), named trails with notes, forget everywhere. Operations `trail_touch`, `trail_end`,
  `trail_save`, `trail_forget`; checkpoint segment `trails/kb`; body format `nxdb-embodied-v6` (v1..v5 still read;
  the next fold writes v6). Fixed-point strengths and integer decay (same bits on every machine); session windows
  survive a restart; past 1,024 sessions the least recent goes and past 1,000,000 links the weakest pairs go (embodb
  refuses or drops undecayed one direction at a time).
- `nxdb body trail touch|end|recall|save|get|forget` (recall `--kind`, `--limit`, `--at`); MCP `trail_recall`,
  `trail_get` (read) and `trail_touch`, `trail_save` (`--allow-write`), embodb's names and answers (31 body tools);
  `Body::trail_*`, `Body::trails_through`, status `trail_links`, `trail_sessions`, `trails`.
- Keyed trails reads after a reopen: `recall` reads one item block and replays the waiting tail records for it
  (decoding instead when a cap could be passed); `trails_through` and `trail_get` read their blocks.
- Keyed blocks v2 (`NXDBKB2`): each block's SHA-256 in the index and the index's SHA-256 as segment attribute
  `kb_index_sha256` (covered by the partition root); `verify` recomputes it. KB1 segments still read.
- Bench workload L (`--trails TOUCHES [--trails-only]`) against nexus-embodb.
- Tests: trails faculty (decay, caps, link cap, hostile entries, forget, keyed replay near caps), embodb's trails and
  MCP trails tests mirrored, keyed reads equal the decoded faculty, block-hash tampering, touch text equals the
  parse, KB1 still read, entries kept alone, table hex; 249 nxdb tests.
- Plan: row NXDB-58.11 built; new rows NXDB-58.11b (live-tail reopen) and 58.11c (session end).

### Changed
- Keyed reads hash one block instead of its 64 KiB chunks; only the key read is built from a block (the others are
  skipped but still checked ascending and in range).
- A waiting trail touch in this code's exact form is read from its text without a parse; records a keyed read does not
  use are skipped by exact leading tag (parsed and checked at decode and by `verify`).
- `partition::hex` writes from a table (a `format!` per byte): the manifest check at every open 15.8 -> 7.1 us.
- Bench K and L time each reopen as the median of 7 fresh opens (was one). Bench K re-measured: competence reopen
  51 us folded / 78 as left vs embodb 112, worst live 111 vs 129, same answers bit for bit.
- Bench L, 3 seeds: 1,500 / 1,500 recalls in embodb's order (strengths within 1e-9); touch 125-130 us vs
  13.5-14.6 ms; recall 5.3 vs 17 us; reopen to the first recall 56 us folded / 59 as left vs embodb 78; live tail
  82 vs 67 us and worst live 144 vs 67 (embodb ahead); end session 109 vs 3 us (embodb ahead, not persisted there).
  [research](research/nxdb58-trails.md), [data](research/data/nxdb58/trails-58.11.json).

## 2026-12-13 (NXDB-58.5c: one competence domain read without decoding the rest)

### Added
- Keyed blocks (`crates/nxdb/src/body_kb.rs`): the competence checkpoint segment is now `competence/kb`, domains
  sorted into compact JSON blocks of about 4 KiB behind a binary block index; one assessment after a reopen reads and
  checks one block. Body format `nxdb-embodied-v5` (v1..v4 still read; the next fold writes v5).
- `Body::close()`: a writer folds before it lets go of its lock when its tail reaches `CLOSE_FOLD_MIN_BYTES` (4 KiB)
  or a 64th of the checkpoint; dropping a writer does the same, best effort (never with auto-fold 0, for a poisoned
  writer or while a thread panics).
- Tests: keyed-block round trip and hostile bytes; keyed read equals a full decode; a damaged block fails only its
  domains; v4 -> v5; every operation tag names its faculty; tail records in other JSON forms read the same; fold at
  close. 232 nxdb tests.
- Plan: row NXDB-58.5c built; new row NXDB-58.5d (a fold whose cost follows the change).
- Bench J and K report the reopen with the writer still open (`nxdb_live_tail`), as the writer left it
  (`nxdb_as_left`, after `close`), after a fold, and K the worst live tail (`nxdb_live_tail_worst`); `close_us`.

### Changed
- Journal-tail records are still chain- and hash-checked at open but parsed only when their faculty is used; the
  record hash is computed without allocating. Per tail record at open: 1.3 -> about 0.5 us.
- Checkpoint chunks 256 -> 64 KiB (readers take the size from the manifest).
- In-session folds at 16 KiB or a 32nd of the checkpoint (`AUTO_FOLD_MIN_BYTES`, `AUTO_FOLD_CHECKPOINT_SHARE`, was
  64 KiB or an eighth).
- Bench K, median of 3 seeds: reopen to the first assessment 2.0 ms (58.5b) -> 0.25 ms as left (embodb 0.43), 0.33
  ms worst live tail (embodb 0.37 with its writer open), same answers bit for bit. Writes stay 1.7-7x faster than
  embodb but the more frequent folds cost some (J compile 0.29-0.34 -> 0.53-0.55 ms mean, K record 0.14 -> 0.15).
  [research](research/nxdb58-keyed-blocks.md), [data](research/data/nxdb58/keyed-blocks-58.5c.json).

## 2026-12-13 (NXDB-58.5b: a body opens what a call needs)

### Changed
- `nxdb::body` opens lazily: each faculty's checkpoint segment is read, SHA-checked and decoded the first time a call
  needs it, and journal-tail records wait for their faculty (up to 1 MiB of lines each). A skill list after a reopen
  takes 2.4 ms against embodb's 2.8 (was 6.3 ms folded, 14.4 as left); open + first plan of the 1k workload as left
  7.8 -> 4.4 ms (embodb 5.8). [research](research/nxdb58-fast-open.md),
  [data](research/data/nxdb58/fast-open-58.5b.json).
- Writers also fold when the journal tail reaches 64 KiB or an eighth of the checkpoint (`AUTO_FOLD_MIN_BYTES`);
  `set_auto_fold(0)` turns both folds off. A fold copies faculties it never decoded as their checked bytes.
- Skills read from a checkpoint or the journal tail get shape checks only (`Skills::check_add` takes an optional
  atlas); `verify` still replays in journal order with every check.
- API: `Body::atlas`, `ledger`, `skills`, `competence`, `code_edits`, `status` and `competence_report` return
  `Result` (error `body_damaged: ...` when that faculty's bytes or tail records do not check).
- MCP: new error code `body_damaged`.

### Fixed
- `tests/body_competence.rs`: a seeded outcome was compared to exactly 1.0 after a clock tick (flaky).

### Added
- Plan: row NXDB-58.5b built; new rows NXDB-58.5c (keyed competence blocks: one assessment after a reopen is
  still 2.0 vs 0.38 ms) and NXDB-PC-10 (Windows reader held open across a writer's fold and trim).
- Bench J reports the tail length before its fold.

## 2026-12-13 (NXDB-39: chat eval results)

### Added
- Chat eval through nexus-runtime on the final binaries ([research](research/nxdb39-chat-hook.md#chat-eval-the-model-answering-through-the-runtime),
  [data](research/data/nxdb39/chat-eval.json)): Qwen2.5-Coder-1.5B answers 94 of 100 fact questions right with NXDB
  context, against 57 with catdb context and 52 with none (run 1, before the `fit_to_gate` fix: 82). Run 2 marked
  invalid (runtime spin pool collapsed under shared CPU).
- Plan: NXDB-39 row and the capability tables carry the new numbers.

## 2026-12-13 (NXDB-58.10: competence ledger on the body)

### Added
- `nxdb::body_competence` (`crates/nxdb/src/body_competence.rs`, EMB-10 carried into NXDB): outcomes per domain
  (`app:`, `skill:`, `tool:`, `task:` ...), 30-day half-life, Wilson 95 % lower bound, advice `act` /
  `act_with_checks` / `ask_person`; same caps and codes as nexus-embodb and the same numbers bit for bit (outcomes
  summed in recording order).
- Body faculty `competence`: operation `competence_record {domain, ok, weight, at}`, checkpoint segment
  `competence/json`, format `nxdb-embodied-v4`; `status` gains `competence_domains`; `Body::competence_*` incl.
  seeding from the body's own atlas and skills; `set_competence_half_life` (runtime setting).
- MCP tools `competence_assess`, `competence_report`, `competence_record` with embodb's names, texts and answers
  (27 body tools).
- CLI `nxdb body competence assess [--at MOMENT] | report | record (--ok|--fail) [--weight N] | seed (--app|--skills)`;
  `--at` answers from what the body knew at that moment (history replay).
- `Atlas::states_of(app)`.
- `tests/body_competence.rs` (5: embodb's competence tests mirrored + journal, MCP and CLI checks).
- Bench workload K (`--competence OUTCOMES`, `--competence-only`): 600 assessments equal bit for bit; record 10.7x,
  assess 27x, report 31x, seed 16x faster; reopen slower (4.1 vs 0.38 ms) -> fix row NXDB-58.5b moved ahead of the
  rest of wave 1. Results in [research/nxdb58-competence.md](research/nxdb58-competence.md).

### Changed
- The body format test now walks every older format from the `FORMATS` / `SEGMENTS` tables, so a new faculty needs
  no test edit to be covered.
- Competence weights are whole numbers 1..1000 (embodb accepts fractions), so a replay rebuilds exactly the same sums.

## 2026-12-13 (NXDB-58.5: skills on the body)

### Added
- `nxdb::body_skills` (`crates/nxdb/src/body_skills.rs`, EMB-5 carried into NXDB): compile a proven atlas route
  (every edge `min_successes` successes, reliability >= 0.5) into a named skill with `type` parameters; suggest
  candidates between labelled screens; run a skill one checked step at a time (`begin` / `observe` / `abort`; a
  different screen ends the run `diverged` with a fresh route); whole-run counts; export / import in nexus-embodb's
  format (`nexus-embodb-skill-v1`) with the same SHA-256 digest (canonical JSON with sorted keys), peer flag.
- Body faculty `skills`: operations `skill_add`, `skill_count`, `skill_forget`; checkpoint segment `skills/json`;
  format `nxdb-embodied-v3`; `status` gains `skills`. Runs and their typed text stay in memory.
- MCP tools `skill_list`, `skill_suggest`, `skill_compile`, `skill_begin`, `skill_observe`, `skill_abort` with
  embodb's names, texts and answers (24 body tools in all); pattern `^[A-Za-z0-9._-]{1,64}$` in the argument check.
- CLI `nxdb body skill list | compile | suggest | export | import [--peer] | forget`.
- `tests/body_skills.rs` (7: embodb's skill tests mirrored + journal, privacy, MCP and CLI checks) and a format test that
  opens v1 / v2 bodies, folds them to v3 and refuses checkpoints with a missing or out-of-version segment.
- Bench workload J in `scripts/bench/body_vs_embodb` (`--skills CHAINS`, `--skills-only`): same skills, runs,
  replans and exports on both sides, cross-imports both ways; NXDB faster on every library call (compile 4.5x, begin
  11x, import 7x, suggest 47x); reopen slower (6.3 vs 2.9 ms after a fold) -> fix row NXDB-58.5b. Results in
  [research/nxdb58-skills.md](research/nxdb58-skills.md).

### Changed
- `body.rs` writes and reads checkpoint segments from one table (`FORMATS`, `SEGMENTS`): a checkpoint of version n
  must hold exactly the segments brought in up to n; adding a faculty is one line in each.

## 2026-12-13 (NXDB-58.4: body tools in `nxdb mcp`)

### Added
- `nxdb::mcp_body` (`crates/nxdb/src/mcp_body.rs`, EMB-4 / 4b carried into NXDB): the 18 MCP tools of
  nexus-embodb's server for the atlas, ledger and code graph (`atlas_plan / affordances / stats / observe / record /
  label`, `task_next / status / add / start / finish`, `code_outline / find / read / callers / refs / replace /
  undo`) with embodb's names, descriptions, input schemas and answer shapes, on the NXDB body and code graph.
- `nxdb mcp --body BODY-DIR --code-root DIR [--code-index FILE] [--allow-write]`; `Server::with_body`.
- `tests/mcp_body.rs`: embodb's 3 MCP tests mirrored (deny by default, agent flow, stdio CLI) + code edits need the
  body / a writer holds the lock; unit tests for the error allow-list and the tool list.
- Bench workload I in `scripts/bench/body_vs_embodb` (`--mcp ROUNDS`, `--mcp-only`): the same calls to both
  servers; same answers, NXDB 2.0-14.9x faster per tool at the median, start 8.8 vs 174 ms. Results in
  [research/nxdb58-mcp-body.md](research/nxdb58-mcp-body.md).

### Changed
- The MCP argument check also handles nested objects with properties, arrays (`items`, `maxItems`) and the fixed
  `pattern`s the schemas use (32 / 64 hex, app names); an unknown pattern refuses the value.
- `nxdb mcp` store tools are unchanged and stay read-only; the server is read-only unless `--allow-write` is given,
  and then only the body tools write.

## 2026-12-13 (NXDB-58.3: code graph on the body)

### Added
- `nxdb::body_code` (`crates/nxdb/src/body_code.rs`, EMB-3 carried into NXDB): index a project root into files,
  symbols and references; `outline`, `find`, `refs`, `callers`, `read` of one symbol; `replace` of one symbol with a
  SHA-256 precondition, a full re-read, an atomic write and a journaled undo; `undo`; `bench` (symbol vs whole-file
  bytes). Same scanners, handles, error codes and answers as nexus-embodb `codegraph.rs`.
- `nxdb::codescan` (`crates/nxdb/src/codescan.rs`): copy of nexus-engine `nexus-codescan` (commit 7301dcc0c), the
  Rust / Python / JS / TS / Go scanners (Symbol also deserializes, for the stored index).
- The index is kept as one chunk-verified partition (`nxdb-codegraph-v1`, segment `files/json`) plus a log of
  per-file re-indexes (`<sha256> <json>` lines, folded past 64 MiB); a damaged log tail, a damaged partition or an
  index of another root is ignored and rebuilt.
- Body faculty `code`: operations `code_edit` and `code_undo` in the body journal, checkpoint segment `code/json`,
  undo bytes in `code-before/<id>.before` (64 MiB budget per body, oldest dropped -> `undo_expired`), checked by
  `nxdb body verify` (`undo_files_checked`, `undo_files_expired`); `status` gains `code_edits`.
- CLI `nxdb code index | outline | find | refs | callers | read | replace | undo | edits | bench` (`--index FILE`,
  `--limit`, `--sha`, `--text-file`, `--body`).
- `tests/body_code.rs`: nexus-embodb's 8 code-graph tests mirrored with the same fixtures and answers, plus edits in
  the journal, undo bytes checked and budgeted, another root's edit, and the stored index (reopen, log, damage,
  another root's index).
- Bench workload H in `scripts/bench/body_vs_embodb` (`--code-tree DIR`, `--code-only`). On nexus-engine's 1,155
  source files: same outlines (1,155 / 1,155) and references (300 / 300); index 1.13 vs 23.3 s, outline 7.9 vs 33 us,
  find 3.1 vs 26 us, refs 0.3 vs 12 us, read 42 vs 59 us, replace 4.8 vs 31.7 ms, undo 3.4 vs 30.4 ms, index 13.4 vs
  49.5 MB; reopen 146 vs 0.3 ms (embodb ahead: fix row NXDB-58.3b). Results in
  [research/nxdb58-code-graph.md](research/nxdb58-code-graph.md).
- Plan rows NXDB-58.3 (built) and NXDB-58.3b (fast open of the code index).

### Changed
- Body format `nxdb-embodied-v2` (adds the `code/json` segment and the code operations); `nxdb-embodied-v1` bodies
  still open, and their next fold writes v2. Unit test `a_v1_checkpoint_still_opens_and_the_next_fold_writes_v2`.

## 2026-12-13 (NXDB-58.1b: route plans on numbered states)

### Changed
- `nxdb::body_atlas` plans walk state numbers instead of 32-character ids: numbers given at first sight (derived on
  open, never stored), each state's edges kept in plan order at write time, edge costs stored, a distance table by
  state number (a hash map above 65,536 states), cost ties broken on the id's 128-bit value (same order as the id
  string, so the same routes as nexus-embodb). Plan p50 1k screens 390 -> 80 us, 10k 8.7 -> 2.0 ms (embodb 4.0 /
  53 ms); routes identical on all 3,999 bench pairs. Results in
  [research/nxdb58-body-wave1.md](research/nxdb58-body-wave1.md#nxdb-581b-plans-on-numbered-states-2026-12-13).
- The edge index is keyed by (from number, to number, action) instead of three strings (less memory per edge).

### Added
- Unit test `numbered_plans_match_the_string_plan_dense_sparse_and_after_reload` (the wave-1 string search kept as
  the reference; dense table, hash-map table and a reloaded atlas all give its routes).
- Plan row NXDB-58.1c (search from both ends: study first, parity question).

### Removed
- Nothing. A 4-ary heap was tried and dropped (no gain: 105 vs 80 us at 1k, 2.3 vs 2.0 ms at 10k).

## 2026-12-13 (NXDB-58.0..58.2: embodied body spine, screen atlas and task ledger)

### Added
- `nxdb::body` (`crates/nxdb/src/body.rs`, NXDB-58.0): an embodied body folder (`nxdb-embodied-v1`) where every
  change of every faculty is one hash-chained journal line (`fdatasync`-ed), folded into a chunk-verified checkpoint
  partition; open = checkpoint + journal tail; torn last line ignored and cut; `verify` (whole chain, every record
  re-checked, checkpoint = replay), `history_at`, `records`, `fold` (also every 20,000 records), `trim`.
- `nxdb::body_atlas` (NXDB-58.1, EMB-1 carried over): screen states (hashed, digit-masked tree structure or 64-bit
  picture hash), allow-listed actions, outcome counts, most reliable routes, labels, peer-edge reset; ids computed as
  nexus-embodb; picture states found through a band index.
- `nxdb::body_ledger` (NXDB-58.2, EMB-2 carried over): task tree, dependencies with cycle checks, leases, recovery,
  retries, parent auto-finish, blocked dependents, checklist.
- `nxdb body init / status / verify / fold / trim / observe / record / label / plan / history / log / task
  add|dep|next|start|finish|recover|list|checklist`.
- Catalog member kind `embodied`: `nxdb db commit --add` on a body folder captures it under the body's writer lock
  after a full verify (`body.lock` is not listed).
- Tests: `body::tests` (10), `tests/body_faculties.rs` (18: all 17 nexus-embodb atlas / ledger tests mirrored, plus a
  kill test at every byte of the last record), a catalog test for body members.
- Bench `scripts/bench/body_vs_embodb` (standalone crate; builds nexus-embodb by path) and results
  [research/nxdb58-body-wave1.md](research/nxdb58-body-wave1.md): same ids, routes and checklists as embodb; writes
  5-21x, task calls 8-44x, plans 6-10x faster, open after a fold 1.9-2.9x; full history kept (folder 2.5-2.7x
  embodb's files).
- Pages [features/embodied-body.md](features/embodied-body.md), [files/nxdb-embodied.md](files/nxdb-embodied.md),
  [commands/body-vs-embodb.md](commands/body-vs-embodb.md); `nxdb body` rows in [commands/nxdb.md](commands/nxdb.md).

### Changed
- Plan rows NXDB-58.0, 58.1, 58.2 built; new row NXDB-58.1b (integer state ids in the plan search).
- `catalog.rs`: member capture split into `capture_files` (shared) + `capture_store` / `capture_body`.

## 2026-12-13 (Plan: embodied AI carried into NXDB)

### Added
- Plan section 2.16 (owner 2026-12-13 09:32Z; embodied-DB thread merged into this one 09:35Z): every idea, plan and
  built piece of the embodied-AI work (nexus-engine EMB-0..47 and `nexus-embodb`, P2P-AI ENW-1..16) mapped to NXDB
  rows NXDB-58.0..58.34, 58.40..47 and 58.W1..W16, with what NXDB adds (one hash-chained spine over every faculty,
  journal-cost durable writes, plans on a loaded graph, picture lookup by band index, time travel and explain over
  the body, packs as signed partitions under the catalog), how each is measured against `nexus-embodb`, carried
  safety context, PC checks and the build order (waves 1-4).

### Changed
- Row NXDB-58 expanded into section 2.16.

## 2026-12-13 (NXDB-60a: native model schema, GGUF converted into keyed records)

### Added
- `nxdb model import / export / verify / show / row` (`crates/nxdb/src/model.rs`): a GGUF becomes a model folder
  (`nxdb-model-v1`) of records NXDB understands: the schema (family, layers, every tensor's kind, block, role, type,
  shape, size, partition), exact metadata (floats as bits), one partition per block, one segment per MoE expert, row
  tables for token and per-layer embeddings, and the source's padding. Export and verify rebuild the source and prove
  it byte-identical by SHA-256; `RowTable` reads embedding rows by id, verified.
- Format page [files/nxdb-model.md](files/nxdb-model.md), feature page
  [features/model-schema.md](features/model-schema.md), results
  [research/nxdb60-model-schema.md](research/nxdb60-model-schema.md).

### Changed
- `PartitionReader::read_range` and `copy_segment` no longer clone the segment's manifest entry (its whole chunk-hash
  list) on every call: keyed row reads 120 -> 56 us p50 on a 131 MB table; 300 store contexts identical.
- Plan: row NXDB-60 first step (GGUF) built; section 2.12 records the measured cost of a verified row read.

## 2026-12-13 (NXDB-59: database catalog over split files)

### Added
- `nxdb db init / commit / verify / log / show` (`crates/nxdb/src/catalog.rs`): a database folder with one root file,
  `catalog.nxdbp`, listing every file of every member store with its size and Merkle root or SHA-256; each commit
  writes generation `catalogs/gNNNNNNNN.nxdbp` naming the previous root, back to the genesis catalog, whose root is
  the database's identity. Verify reports missing, changed and unlisted (planted) files; log checks the chain.
- Format page [files/nxdb-catalog.md](files/nxdb-catalog.md), feature page
  [features/database-catalog.md](features/database-catalog.md).

### Changed
- Plan: owner decision O-1 recorded (NXDB's own API over HTTPS first, 2026-12-13 09:02Z); row NXDB-59 first step
  built.

## 2026-12-13 (Plan: true conversion, database-driven execution, NXDB server)

### Added
- Plan sections 2.12 to 2.15 (owner 2026-12-13 08:54Z / 08:56Z): the native model schema a converted model becomes
  (records the runtime reads by key), which execution steps gain from keyed reads and which do not (dense weights),
  a register of model formats, architectures and runtime types with the triangle reason for each, NXDB's own network
  database server (three serving modes, security), the catalog root file over split files (genesis = its first
  generation), rows NXDB-59..66 and owner decisions O-1..O-8.
- Science table rows: lookup-memory architectures, LLM inference as SQL, table formats on immutable files.

### Changed
- Section 2.3: the SQLite catalog of the first pass is corrected to what was built (NXDB's own files) plus NXDB-59.
- Row NXDB-50 loads models from the native schema (NXDB-60), not packed source files.

## 2026-12-13 (NXDB-40a / 40b: explain a context, look back in time)

### Added
- `nxdb explain STORE QUESTION` (NXDB-40a, catdb LRN-11 `explain` equivalent): runs the composer with the same flags as
  `compose` and prints why the question got its context: known and unknown words, the whole-question sketch pass, the
  rare runs of words tried (share, partitions), the top topics, the gap between the first two topics split into a prior
  part and each word's push (`router::Index::topic_gap`), and the passages as sources and numbers. No passage text.
- `nxdb store history STORE [--at MOMENT]` (NXDB-40b, catdb `knowledge_at` equivalent): folds the hash-chained edit log
  up to a moment (UTC `YYYY-MM-DDTHH:MM:SSZ` or milliseconds): committed teaches, forgets and compactions before and
  after it, documents learned and still live per topic, built documents forgotten. Metadata only; stops at a broken
  chain (exit 1); edits that did not commit are skipped.
- Feature page [explain-and-history.md](features/explain-and-history.md); plan row NXDB-40 (40c feedback votes open)
  and a parity row for catdb LRN-8 / LRN-11.

## 2026-12-13 (NXDB-39b: NXDB stores card in NEXUS Desktop)

### Added
- NEXUS Desktop **Model Workshop › NXDB stores** (nexus-engine 12c509d3e): switch NXDB chat context on or off,
  automatic use for bound models, context budget, register and remove store folders, helper and per-store status, and
  a question preview with sources. Runtime hooks only; no change to the NXDB format or the `nxdb` binary.
- Plan: row NXDB-39b marked built; PC check NXDB-PC-9 (desktop window check of the card).

### Changed
- nexus-engine `POST /v1/nexus/nxdb/config` is now a patch applied under one lock (a switch can no longer wipe the
  registered stores), and the preview route runs the same content-gate step as a chat.

## 2026-12-13 (Plan: every model type, format, NEXUS model feature and `.dbrt` capability)

### Added
- Plan section 2.10, a coverage check against the owner's 2026-12-13 list (image and video generation, text, vision,
  tool-capable, Mamba, ternary, MoE; polyglot `.nxm` / `.nexus`; homogeneous and heterogeneous models; sliced
  full-audit sweeps; fuse / merge / grow; self-training and self-growth; "train from existing models"). Rows
  NXDB-41 (image and video generation stores), NXDB-42 (vision inputs), NXDB-43 (tool-capable models), NXDB-44
  (declared polyglot `.nxm` / `.nexus` interop), NXDB-45 (homogeneous and heterogeneous stores), NXDB-46 (partitions
  as sweep slices with full-audit receipts), NXDB-47 (Merge, Grow and Bundle by reference with lineage), NXDB-48
  (Self-train under both growth caps), NXDB-49 (Build and train from existing models, study first). Names follow the
  recommendation in nexus-engine `docs/roadmap/MODEL-BUILDING-TERMS-PLAN.md`.
- Family table (2.5) and architecture diagram: vision and tool-calling executors; diffusion row covers video
  generation and image edit.
- Plan section 2.11, a parity check against every `.dbrt` / catdb capability (owner 2026-12-13 07:47Z). Rows
  NXDB-50 (model container parity with `.dbrt`: every family, dtype and source, MoE experts read per token),
  NXDB-51 (desktop convert / repack), NXDB-52 (writes through the runtime and MCP, full desktop card), NXDB-53 (site
  learning), NXDB-54 (notebook and roles), NXDB-55 (experience memory lessons), NXDB-56 (tiers in use, sealed
  archives), NXDB-57 (public snapshots, remote partitions, sharing), NXDB-58 (embodied stores).

## 2026-12-13 (NXDB-39: chat hook interface; chat messages find the asked-about page)

### Added
- `nxdb compose STORE - ...`: `-` reads the question from stdin (UTF-8, at most 64 KiB, else a usage error, exit 2).
- `nxdb compose --chat`: one JSON answer for a chat runtime, format `nxdb-chat-context-v1` (`render`, numbered
  `sources` with partition roots, neutralised cites and each passage's byte range `at` in `render`
  (`compose::render_spans`), path, tokens, partitions read / unreadable, compose time). `--chat` with `--render` is
  refused. Used by nexus-engine's `nexus_nxdb` chat field (nexus-runtime
  `nxdb_routes.rs`).
- Composer: sentence search for chat messages (`compose.rs` `segments`, `ASKING_WORDS`, path `span+topics`) and
  `router::PairPasses` / `Index::spans_cached` (word-pair sketch passes reused within one compose).
- `scripts/bench/nxdb39_chat_forms.py`: the NXDB-38c plain questions wrapped as chat messages (lettered options;
  small talk).
- Tests `compose::tests::segments_split_sentences_and_lines`,
  `chat_messages_find_the_named_document_from_their_asking_sentence`, process test `tests/compose_chat.rs`. Total:
  142 unit + 3 process tests.
- docs/research/nxdb39-chat-hook.md with data/nxdb39/{retrieval,identity,oneshot-v6,oneshot-v7,
  fact-retrieval-base,fact-retrieval-fixed,chat-eval}.json. Plan row NXDB-39b (desktop card).

### Changed
- When the whole message finds no run, its sentences are searched (asking sentences first), and a run found there
  keeps the topic path (`span+topics`). Asked-about document in the context, 1,000 questions per form: with lettered
  options 5.8 -> 97.2 % (catdb 16.3 %), in small talk 4.8 -> 97.1 % (catdb 1.3 %). Bare questions and known items
  give identical contexts (3,000 of 3,000); topical hits 88.65 -> 89.15 %. One chat turn's compose (one process)
  46 -> 54-56 ms p50 for chat messages, bare questions unchanged.

## 2026-12-13 (NXDB-38j: edit word tables read per block; edited partitions' sketches read where the edit wrote them)

### Added
- Edit word table format `nxdb-ewt-v2` (magic `NXDBEWT2`): the header also stores the word count, the pair count
  and the signed total per topic. `EditTable::decode_lazy`, `decode_lazy_segment`, `error` and `make_resident`
  (`edit_table.rs`); `words::LazySrc` (a lazy word table over a file segment or bytes) and signed lazy tables.
- Checkpoint format `nxdb-edits-v4` (table `nxdb-ewt-v2`, written in 64 KiB chunks).
- `parts` entries of the edits (checkpoint and journal records) carry `sketch: {at, sha256}`, the place and
  SHA-256 of the partition's `router/sketch` bytes in the file written (`store_edit.rs` `SketchRef`).
- `store.rs` `read_sketch_refs`: a full open reads those bytes on up to 4 threads and checks the hash.
- Tests `edit_table::tests::v2_lazy_tables_match_whole_ones_and_fail_closed`,
  `v2_tables_read_from_a_segment_on_demand`, `store::edit::tests::v3_edits_open_the_same_and_fold_to_v4` and
  `lazy_edit_tables_and_sketch_places_fail_closed`. Total: 140 unit + 2 process tests.
- docs/research/nxdb38j-lazy-edit-tables.md with data/nxdb38j/{compose,profile,identity,rss,remember,scale2000,
  bench-a,bench-b}.json.
- Plan row NXDB-38k (what is left of the learned-store open cost).

### Changed
- A full open reads each `NXDBEWT2` table's header and block index only; blocks are hash-checked and validated when
  a lookup first needs them (the checkpoint's table through the handle the open verified). Edit tables at open:
  4.2 -> 1.1 ms on a store with 2,000 remembered pages.
- A full open no longer opens and parses the manifest of every edited partition to get its sketch when the edits
  recorded the sketch's place.
- One-shot compose on the same 2,000-page store (variants in shuffled order): 29.0 -> 25.8 ms p50 after the first
  38j edit folded it (catdb 38.3; fresh store 18.2, unchanged). NXDB-38 bench research questions 22.7 -> 20.9 ms,
  phrases 15.9 -> 14.1 ms (catdb 50 / 34). Remember unchanged (interleaved: 15.2 vs 15.4 ms). Peak RAM of one
  learned compose 15.2 -> 14.0 MiB (catdb 14.1). Contexts identical to 38i: 15,000 of 15,000.
- The first edit by 38j folds a v1 to v3 checkpoint, or journal records holding `NXDBEWT1` tables, into v4 (one
  fold: about 80 ms on a 2,000-page store). An nxdb older than 38j refuses a v4 store: run `store compact` first.
- Test-only: the fold threshold under `cfg(test)` is 4 KiB (was 2 KiB), since records are larger.

## 2026-12-13 (NXDB-38i: router word table read per block when a query needs it)

### Added
- Router segment `router/word-sums` (format `nxdb-word-sums-v1`: word count, pair count, one word total per
  topic), written last by `store build` and `store compact`.
- `PartitionReader::lazy_segment` and `LazySegment` (`partition.rs`): a segment read chunk by chunk at explicit
  positions through a duplicated handle of the verified file, each chunk SHA-256 checked on first read and kept.
- `WordTable::load_lazy`, `make_resident`, `sums`, `error` and `check_block` (`words.rs`); the index parser is now
  `parse_index`, shared by resident and lazy loads.
- `Index::word_table_error` and `make_words_resident` (`router.rs`); `QueryReport.router_error` (`store.rs`).
- MCP error code `store_damaged` (`nxdb_store_query` met a damaged word-table chunk or block).
- Tests `words::tests::lazy_tables_answer_like_resident_ones_and_fail_closed` and
  `store::tests::lazy_router_answers_like_resident_and_fails_closed`. Total: 136 unit + 2 process tests.
- docs/research/nxdb38i-lazy-router.md with data/nxdb38i/{compose,profile,identity,rss,scale2000,bench-a,
  bench-b}.json.

### Changed
- Opening a store whose router has `router/word-sums` no longer reads, hashes and validates the whole word table
  (9.3 MB on the bench store). It parses the block index and uses the stored totals; a block is read and checked
  when a query first needs it.
  - One-shot compose, fresh bench store: 34.1 -> 18.1 ms p50 (catdb 42.1); after 2,000 learned pages: 45.6 ->
    29.1 ms (catdb 41.1; mean 38.8 vs 41.4).
  - NXDB-38 bench questions about 15 ms faster (document question 23.4 vs catdb 50.1 ms).
  - Peak RAM of one compose 17.4 -> 9.1 MiB (catdb 9.0).
  - Contexts identical to NXDB-38h: 15,000 of 15,000 compared.
- `store compact` reads the whole table with every check and compares the stored totals before folding, and it
  rewrites a v2 router without `router/word-sums` even when there are no edits (0.2 s on the bench store).
- A damaged chunk or block met after open makes `store query` exit with an error, `compose`, `batch` and
  `concurrency` return an error, and the MCP query tool answer `store_damaged`. The error is sticky for the open
  store.

## 2026-12-13 (NXDB-38h: edit word counts looked up per query word; fixed vocabulary between compactions)

### Added
- Edit word tables (`crates/nxdb/src/edit_table.rs`, format `nxdb-ewt-v1`). They hold word count changes sorted
  by word: a topic list, a block index, and entries in the router's v2 word table format whose count is
  zigzag(change). `WordTableBuilder` and `WordTable::load_signed` (signed per-topic totals) are in `words.rs`.
- Checkpoint format `nxdb-edits-v3` (segment `router/edit-table`). Journal records carry an edit word table and
  the head key `word_table: true`.
- `router::Index::set_edit_words`, `current` and `edit_word_stats`. A word's postings are the router table's plus
  its committed changes, summed when it is looked up.
- Full open: edited partitions are opened on up to 4 threads (`store.rs` `open_parts`, from 32 partitions), and
  edit word tables are decoded on up to 4 threads (`Edits::word_tables`).
- Tests: `round_trip_lookups_totals_and_canonical_bytes`, `hostile_blobs_are_refused_and_never_panic`,
  `edit_word_tables_are_added_per_lookup_and_bad_ones_refused` and
  `older_edit_formats_open_the_same_and_fold_to_v3`. Total: 134 unit + 2 process tests.
- docs/research/nxdb38h-lazy-edit-words.md with data/nxdb38h/{compose,fixed-vocab,profile,scale2000,
  scale2000-first-build,scale400,scale400-38g,bench-a,bench-b}.json.
- Plan rows NXDB-38i (lazy router word table at open) and NXDB-38j (remaining learned-store cost, taking over
  38h's remember items).

### Changed
- A full store open no longer replays committed word count changes into the router's word table.
  - One-shot compose after 2,000 remembered pages: 125 -> 45.5 ms p50 (catdb 42.7; mean 56.2 vs 61.3).
  - Fresh store: 34.2 -> 33.2 ms (catdb 43.4).
  - Remember costs 0.2-0.7 ms more than in 38g (15.4 vs catdb 27.4 ms at 2,000 pages).
  - The NXDB-38 bench is unchanged.
- The smoothing vocabulary size (`vocab_size`, was `live_words`) is the router table's word count, fixed until
  the next compaction. Edits no longer change it. Measured after 2,000 pages: known and plain contexts are
  identical, and topical hits went from 1,758 to 1,773 of 2,000.
- v1 and v2 checkpoints and journal records from 38e to 38g are converted in memory. The first edit by this
  version folds them to a v3 checkpoint, a one-time cost: 60 ms on the 2,000-page store. Before that fold a full
  open converts them each time (65 ms compose); after it, compose takes 41.2 ms (catdb 42.6).
- `store_journal.rs`: the topic-major word codec is read only (`decode_words`). Its encoder is test-only.

## 2026-12-13 (NXDB-38g: keyed research cache with a journal; edit-only open without edited partitions)

### Added
- `research.journal` and research cache checkpoint format `nxdb-research-v3` (`crates/nxdb/src/store_research_view.rs`,
  module `store::research::view`): `research.nxdbp` holds a sorted binary index (44 bytes a link: key, offset,
  length), one JSON entry per line, a binary store stamp and the cited partitions; a remember appends ONE
  hash-chained record (store journal layout, magic `NXDBRJ01`, own chain seed) with its entries, the link count, a
  stamp change (full / delta / clear), cited partitions and keys. A lookup reads one index block and one entry
  line. A fold (journal >= 256 KiB, or hit log > 1 MiB) writes a new checkpoint with the logged hits folded in and
  removes the journal and the log. `store::RESEARCH_JOURNAL_FILE` is public.
- Edits: `parts` entries carry `bytes` / `sketch_bytes`, and `text_keys` (id -> 64-bit text key) lists the key of
  every taught document (journal heads carry `text_keys` diffs). `store_journal.rs`: journal kinds (`Kind`:
  file, magic, chain seed), `read_bytes` + `parse`, `head_checked`.
- Tests `keyed_cache_folds_converts_v2_and_refuses_damage`, `state_and_tail_round_trip_and_refuse_damage`,
  `deltas_extend_a_matching_stamp_and_replace_any_other`,
  `edit_only_open_skips_edited_partitions_and_finds_duplicates_by_key`; 130 unit + 2 process tests.
- `nxdb38b_scale.py` reports `nxdb_research_journal_bytes`.
- docs/research/nxdb38g-flat-remember.md with data/nxdb38g/{scale2000-before,scale2000,scale400,bench-a,bench-b,
  profile}.json. Plan row NXDB-38h (binary edits head, teach growth, query-side edited sketches).

### Changed
- Research remember no longer reads, checks and rewrites every cached link: at 2,000 remembered pages 38.4 ->
  14.7 ms (catdb 26.6 ms); after 50 / 400 pages 9.8 / 12.1 ms (catdb 16.1 / 25.1). NXDB-38 bench: remember
  10.4-10.7 vs catdb 11.9-12.8 ms, all other measures unchanged.
- A remember no longer folds the hit log (a fold does); counted lookups with a stale stamp append a full stamp
  record instead of rewriting `research.nxdbp`. v1 / v2 cache files are read and folded into v3 by the first write.
- Edit-only open (`EditStore`): edited partitions are taken from the edits (sizes, shard, topic, root) instead of
  being opened; only the last journal record's partitions are opened (and rolled forward). With text keys for every
  taught document and a sliced sketch, a large topic's duplicate check takes candidates from the sliced rows plus
  the edited partitions holding the text's key, and no edited partition's sketch is read.
- `nxdb store research-remember` plans its wear charge with the research checkpoint size (a fold may rewrite it).
- The journal error for a foreign base names the journal kind ("does not extend the research cache checkpoint").

## 2026-12-13 (NXDB-38e: append-only commit journal; NXDB-38f closed)

### Added
- `edits.journal` (`crates/nxdb/src/store_journal.rs`, module `store::journal`): an edit appends ONE hash-chained
  record (what it changed: partition entries, document counts, ids, next id, its word count changes) and
  data-syncs it; the append is the commit point. Header `NXDBJ001` + the base generation and Merkle root the journal
  extends; record `NXR1` with head / word SHA-256s and a digest chained from the header. A torn last record is not
  committed and is cut by the next append; a bad record with bytes after it, or a journal for another base with
  newer records, is refused. Caps: journal 64 MiB (also enforced at append), head 16 MiB, word blob 32 MiB.
- Edits checkpoint format `nxdb-edits-v2`: the JSON head without word counts (`words_topics` lists the topics) plus
  segment `router/edit-words` (scheme `nxdb-words-v1`, varint, canonical). Written only by a fold: after a commit,
  when the journal holds >= 256 KiB and more bytes than the checkpoint's word counts, or when the checkpoint is v1.
- `Store::edits_bytes_written` / `EditStore::edits_bytes_written` (journal and checkpoint bytes this handle wrote);
  `store::JOURNAL_FILE` and `store::EDITS_FILE` are public.
- Tests `journal_commits_replay_and_fold_exactly`, `torn_journal_tails_are_not_committed_and_damage_is_refused`,
  `v1_edits_files_are_read_and_upgraded_by_the_next_edit`, `words_round_trip_canonically_and_refuse_bad_blobs`,
  `appends_chain_from_the_base_and_torn_tails_are_cut`; 126 unit + 2 process tests.
- docs/research/nxdb38e-commit-journal.md with data/nxdb38e/{bench-a,bench-b,bench-c,scale,experiments}.json. Plan
  row NXDB-38g (journal for the research cache and import record files).

### Changed
- Teach, forget, research remember and import commit through the journal instead of rewriting the whole edits file.
  Research remember on the 241k store: 11.0-11.3 ms vs catdb 11.9-12.2 ms (NXDB-38b 14.8 ms). After 50 / 400
  remembered pages: 10.1 / 14.8 ms vs catdb 15.2 / 24.8 ms (before 20 / 47 ms).
- Teach append cap `MAX_APPEND_BYTES` 512 KiB -> 64 KiB: smaller partition rewrites and smaller reads for a
  one-shot compose of learned text. Learned-page questions 65.6 -> 38.2-38.5 ms plain (catdb 50.1-50.8), 58.7 ->
  32.1-32.5 ms phrase (catdb 33.7-34.0); handbook 38.4-39.4 / 32.2-32.6 ms vs catdb 49.9-50.7 / 34.1-34.6. Row
  NXDB-38f done. Taught text uses more, smaller partitions (400 pages: +58 partitions).
- Open reads the checkpoint head and replays the journal heads; word counts are streamed into the word table
  overlay at a full open and not read at all by an edit-only open.
- `v1` edits files are still read; the next edit folds them into a v2 checkpoint (one slower edit: 54 ms on a
  400-page store). Binaries older than this one cannot read a v2 checkpoint or the journal: compact first.
- CLI wear accounting (`--wear-ledger`) for teach, forget, research-remember and import settles to the partition
  bytes plus the journal / checkpoint bytes really written; plans count both edits files.
- `scripts/bench/nxdb38b_scale.py` reports checkpoint + journal bytes (`nxdb_edits_bytes`), `nxdb_journal_bytes`
  and `nxdb_partitions`.
- `compact` also removes `edits.journal`.

## 2026-12-13 (NXDB-38b: one-shot writes)

### Added
- `EditStore` (`EditStore::open`, `open_with`, `into_store`): edit-only open for teach, forget, research remember and
  import. It reads the router's topics and partition list but not the topic word table (`read_router_light`), does
  not list `parts/`, does not detect the drive class, and reads no sketch when no topic has more than 64 partitions.
- `Store::teach_many` / `EditStore::teach_many`: several documents as one edit (each changed partition written once,
  one log sync, one commit); same files, roots, ids, duplicates and edits as one-by-one teaches.
- Partition segment `docs/hashes` (scheme `nxdb-text-sha256-64-v1`, 16 bytes a document: first 8 bytes of
  SHA-256 of the text, line offset), written by `store build` and every edit; the duplicate check compares keys and
  confirms a match byte for byte. Partitions without it are checked the NXDB-37 way.
- `imports.nxdbp` (`nxdb-imports-v1`): records of finished imports by key (`store::import_key`); `store::import_unchanged`
  answers a re-import of an unchanged file without converting it (docx 0.25 s -> 4 ms, catdb 35 ms).
  `EditStore::import_document_keyed`, `ExternalConverter::identity`.
- Research cache format v2 (`nxdb-research-v2`; v1 still read): store-state stamp, document line offsets, hit log
  `research-hits.bin` (40-byte records), lazy per-entry validation. Lookup 7.8 -> 2.7 ms (catdb 4.0 ms).
- `PartitionWriter::create_replacing` (synced temp file, rename, one folder sync); attributes `items` on sketch
  segments, `max_id` on `ids.nxdbp`, `ids_base` on `edits.nxdbp`.
- Tests `batch_teach_equals_one_by_one_and_edit_only_equals_full`,
  `duplicate_check_by_hash_is_exact_and_falls_back_without_records`, `reimport_of_an_unchanged_file_skips_the_conversion`,
  `hit_log_stamp_and_offsets_keep_lookups_exact`, `replacing_writer_swaps_the_file_in_one_step`; 121 unit + 2
  process tests.
- `scripts/bench/nxdb38b_scale.py` + docs/commands/nxdb38b-scale.md; results docs/research/nxdb38b-one-shot-writes.md
  with data/nxdb38b/{bench,scale,experiments}.json. Plan rows NXDB-38e (append-only commit journal) and NXDB-38f
  (one-shot compose speed).

### Changed
- Imports and page remembers are one edit (120-part docx import 0.94 -> 0.08 s, catdb 1.0 s). Research remember
  48 -> 14.8 ms (catdb 13.4 ms: still behind, row NXDB-38e). Peak RAM of a remember 23.5 -> 12.0 MiB.
- An append ORs the new word pairs into the partition's sketch instead of re-sketching every document when the
  filter size is unchanged; the file equals a rebuild.
- A new id comes from `ids_base` / `max_id` instead of loading the id index.
- `store build` output changed: every partition now holds `docs/hashes`, so roots of newly built stores differ from
  those built before.
- `--sketch-ram-mb` has no effect on teach, forget, research-remember and import (still range-checked).

### Fixed
- The folder sync after a rename ran `File::open` on a folder, which fails on Windows; it now runs on Unix only.
- Test `ram_cap_and_tampering` flips a byte of the sketch segment (the last byte of a partition is now in
  `docs/hashes`, which an open does not read).

## 2026-12-12 (NXDB-38d: long documents cut to their answer)

### Added
- `compose::trim`: a document that holds the question (or the NXDB-38c run) as written but does not fit the budget is
  cut to its best sentences instead of dropped. Sentences are scored by BM25 weights plus run and lead bonuses, kept
  in document order, within half of the budget. Research pages (NXDB-38 bench): 0 / 60 -> 60 / 60 answers cited for
  plain questions and 21 / 60 -> 60 / 60 for phrases (catdb 8 / 60). DBpedia hit rates are unchanged.
- Tests `trim_keeps_the_answering_sentences_in_order_within_the_cap`,
  `a_long_exact_document_is_cut_to_its_answer_instead_of_dropped`; 116 unit + 2 process tests.
- docs/research/nxdb38d-long-documents.md with data/nxdb38d/results.json.

### Changed
- Run weights (NXDB-38c) ignore the composer's stop words as well as question words (`compose::is_stopword`). In a
  store with few topics, "at" or "of" had weighed as much as a name. DBpedia numbers are unchanged.

## 2026-12-12 (NXDB-38c: plain questions about stored text)

### Added
- Run search (`router::Index::spans`, `Span`, `QUESTION_WORDS`, `MIN_SPAN_WEIGHT`, `MAX_SPAN_TOKENS`,
  `Index::sketch_pass_items`). When no document holds the whole question, the composer and `Store::query` look for
  the question's rarest run of words as written, within a read budget. This adds the path `span` and the field
  `span_words`. 1,000 plain DBpedia questions: 10.2 % -> 97.6 % found (catdb 41.2 %). Bare names: 91.7 -> 98.1 %.
  Known items are unchanged (2,000 / 2,000 identical contexts), and topical hits are not lower (88.5 -> 88.7 %).
  Handbook plain questions (NXDB-38 bench): 0 / 40 -> 40 / 40.
- `ComposeCfg::span_reads` (default 32, 0..64, 0 = off; settings saved before keep loading), CLI `--span-reads`,
  `compose::MIN_SPAN_SHARE` (0.7), `compose::DEFAULT_SPAN_READS`.
- Tests `router::tests::spans_find_the_rare_run_of_a_plain_question`,
  `compose::tests::plain_questions_find_the_named_document_by_a_rare_run`, and a span-reads range check; 114 unit +
  2 process tests.
- `scripts/bench/nxdb38c_plain.py` + docs/commands/nxdb38c-plain.md; results docs/research/nxdb38c-plain-questions.md
  with data/nxdb38c/results.json.

### Changed
- MCP `nxdb_store_query` description: a plain question is searched by its rarest run of words.

## 2026-12-12 (NXDB-38: research cache and document import)

### Added
- Research cache (`store_research.rs`): `Store::research_lookup / research_remember / research_entries`,
  `store::research_lookup_dir` (light path: no topic models), `normalize_url`, `url_key` (catdb's link rules and
  key); file `research.nxdbp`; CLI `nxdb store research-lookup [--no-count]` and `nxdb store research-remember
  --leaf --file [--title] [--ttl-days]`; MCP tool `nxdb_research_lookup` (read-only, seventh tool).
- Document import (`store_import.rs`): `Store::import_document`, `ExternalConverter` (runs nexus-engine's
  `nexus-docconv`), `chunk_markdown`, `label_for_name`, `citation_name`, `safe_code`; CLI `nxdb store import <dir>
  <document> --leaf [--name] [--chunk-chars] [--timeout]`.
- `Store::teach_with_source`: documents may carry a citation `source`; `compose` chunks carry `cite` and `render`
  shows it beside the store location.
- Tests mirroring catdb's contract tests (`research_cache_answers_without_a_second_fetch`,
  `converted_markdown_is_taught_with_citable_sources`), plus shared / hand-taught text surviving a page change,
  big pages in parts, damage refused, the light path, the converter process rules; 112 unit + 2 process tests.
- `scripts/bench/nxdb38_bench.py` + docs/commands/nxdb38-bench.md; results docs/research/nxdb38-research-import.md
  with data/nxdb38/bench.json. Plan rows NXDB-38b, 38c, 38d (catdb wins found by the run).

### Changed
- `store teach`, `forget`, `research-remember` and `import` default to `--sliced one-shot` (CLI teach 57 -> 31-42 ms
  on the 241k store).
- The edit lock records which store folder a thread holds (`lock_once`), so a teach inside a research remember or
  an import does not wait for itself.
- Partition lines may carry `"source"` (older binaries ignore it).

## 2026-12-12 (NXDB-37: teach parity with catdb)

### Added
- `store teach` stores the same text only once per topic: a second teach writes nothing and reports the existing
  document in `duplicate_of` (`EditReport.duplicate_of`, `Store::find_duplicate`).
- Topics of 1 to 6 levels (`router::MAX_TOPIC_DEPTH`, `valid_topic`): corpus lines may give `{"topic": "a/b/c/d"}`
  instead of `l1`, `l2`, `l3`; `store teach --leaf` takes 1 to 6 levels.
- Tests `duplicate_text_is_not_stored_twice_in_one_topic`, `topics_from_one_to_six_levels`; data
  docs/research/data/nxdb37/ (241k store: 200/200 duplicates found, build and routing unchanged).

### Changed
- Topic names with an empty level (`A//B`, leading or trailing `/`) are refused in corpora, router files, edits
  files and teach (they were accepted before).
- The tree beam groups a one-level topic under itself instead of under `name/`.

## 2026-12-12 (NXDB-9c: guard-model detector measured)

### Added
- `scripts/guards/prepare_guard_sets.py`, `score_guard.py`, `hf_parity.py` and docs/commands/guard-eval-scripts.md:
  prepare four public guard sets (hashes and counts only committed), score native Qwen3Guard verdicts (strict /
  loose F1, AUROC, F1 at thresholds, over-blocking, recall per category, latency), check token parity with the
  reference tokenizer.
- docs/research/nxdb9c-guard-model.md with data/nxdb9c/: 4,158 prompts, F1 within one point of the technical
  report, 4,158 / 4,158 prompts token-identical, CPU p50 1.74 s.
- Plan row NXDB-9h (detectors for the built-in guards).

### Changed
- docs/features/safety-guards.md: guard-model scores section, `qwen3guard/unsafe-loose` recommended for a general
  switchable guard, why Qwen3Guard does not feed the built-in guards.

## 2026-12-12 (NXDB-36: open in milliseconds, router v2)

### Added
- Router v2 (`router_format=nxdb-router-v2`): topic counts stored per word in sorted blocks with a block index
  (`crates/nxdb/src/words.rs`, segments `router/word-index` + `router/words`), topic names and document counts in
  `router/leaves`, and every partition's file, shard, topic, sizes and expected Merkle root in `router/parts`.
  Written by `store build` and `store compact`; a fresh build and a compact upgrade give a byte-identical router.
- `--sliced one-shot`: decide like `auto`, read the sliced rows from disk. Default for `nxdb compose` with one
  question and for `store query`.
- Parallel chunk verification in `PartitionReader::read_range` for ranges of 8 or more chunks (up to 8 threads),
  parallel word-table checks (up to 4 threads).
- `scripts/bench/nxdb36_oneshot.py` and docs/research/nxdb36-fast-open.md with data/nxdb36/: one-shot `compose`
  46 ms vs catdb 104 ms (was 587 ms); route-bench, route-calib and 4,000 composed contexts identical to before.
- Command pages docs/commands/nxdb36-oneshot.md and docs/commands/nxdb34-score.md (the NXDB-34 scorer had none).
- Tests: `scores_match_the_v1_model`, `words::tests`, `router_list_roots_swaps_strays_and_missing_files`,
  `v1_router_opens_the_same_and_compact_upgrades_it`, `long_ranges_are_checked_in_parallel_with_the_same_result`.

### Changed
- `Store::open` reads only `router.nxdbp` (and `edits.nxdbp`): partitions are opened when a question reads them.
  In-process open 0.51 s -> 0.056 s, router 21.9 MB -> 9.7 MB, one-shot peak RAM 191 MiB -> 16 to 27 MiB on the
  241k-document bench store.
- Edits apply to the word table as an overlay of changed words; edit-bench open 0.67 s -> 0.048 s, compact of 402
  edits 1.7 s -> 0.57 s.
- `store compact` upgrades a v1 store to the v2 router even without edits (`compacted` false now means a v2 router
  and no edits).
- `router.rs`: per-level models (`Level`) computed from word postings; `Index::from_table`; `to_counts` removed
  (replaced by `merged_table`).

### Fixed
- A whole partition file swapped for another valid partition was served; it is now refused by its expected root.
- A stray partition file in `parts/` was picked up at open; it now makes open fail.

## 2026-12-12 (NXDB-34: head-to-head with catdb, fixes from it)

### Added
- docs/research/nxdb34-vs-catdb.md with data/nxdb34/{scores,runs}.json: same 240,942 documents and 4,000
  questions through catdb and NXDB (build, size, hit rates, topic precision, latency, edits, tamper test,
  capability table). Plan rows NXDB-36..40 for what catdb still does better or has.
- `QueryReport.partitions_unreadable` (shards that failed to read or verify) and `BatchReport.unreadable_reads`;
  `compose-batch` lines carry `partitions_unreadable`. Test `damaged_partition_is_reported_and_never_served`.

### Changed
- Composer defaults: `sketch_stop` 1 -> 16 (known-item hit 94.8 % -> 99.1 %), `per_leaf` 1 -> 2 (topic precision
  65 % -> 72 % at the same hit rate).

### Fixed
- `store query` skipped a partition that failed its chunk check without saying so; it is now reported.

## 2026-12-12 (NXDB-35b: edit audit log)

### Added
- `edits-log.jsonl`: every teach, forget and compaction is appended (synced, before the commit) with UTC time,
  id, topic, partition, new root, text SHA-256 and a SHA-256 chain; `read_log` / `nxdb store log` verify it; an
  editor stops when the last entry does not verify. Test `edit_log_chains_and_detects_changes`.
- `nxdb-ids-v1` load now checks that every record names a partition the index was written for.

## 2026-12-12 (NXDB-35: teach and forget one document; NXDB-34 head-to-head with catdb)

### Added
- `store_edit.rs` (`store::edit`): `Store::teach` (one document into a topic's smallest partition under 512 KiB
  or a new partition, copy-on-write), `Store::forget` (by id), `compact` (fold edits into the router and the id
  index, rebuild the sliced sketch), `index_ids` (id index for stores built before NXDB-35), `edit_bench`.
  Commit point `edits.nxdbp` (`nxdb-edits-v1`), id index `ids.nxdbp` (`nxdb-ids-v1`), edit lock `edit.lock`,
  roll-forward of an interrupted edit on open. 5 tests.
- `router.rs`: exact integer topic-count updates (`apply_doc`), `add_leaf`, `push_partition`, `to_counts`,
  `leaf_index`; `live_words` (words with a non-zero count) replaces the vocabulary size in smoothing so scores
  after edits equal those of a rebuilt store. `sketch_pass` uses an edited partition's own sketch over its stale
  sliced rows.
- `cache.rs`: `PartitionCache::invalidate`.
- CLI: `nxdb store teach`, `forget`, `compact`, `index-ids`, `edit-bench`; `store build` writes `ids.nxdbp`.
- `scripts/bench/nxdb34_score.py`: scores NXDB and catdb answers to the same questions.
- Plan rows NXDB-34 and NXDB-35; docs features/store-edits.md, files/nxdb-store-edits.md.

### Changed
- Workspace `rust-version` 1.80 -> 1.89 (`std::fs::File::try_lock`); clippy's MSRV-aware fixes in `decision.rs`,
  `gguf.rs`, `storage.rs` (`is_none_or`).
- `store slice` refuses a store with edits in force (run `store compact`).

## 2026-12-12 (NXDB-9f: card and data safeguard detectors)

### Added
- `safeguards.rs`: `card_report` (removal terms in repo id, tags, base model, headings, prose with a negation
  check, dataset names and template; licence, `licence_name`, acceptable-use policy of known licences; template
  safety terms) and `data_report` (refusal-phrase share of a JSON-lines sample with a Wilson 95 % interval, field
  paths, `--after` marker, per-category shares). 5 unit tests.
- CLI `nxdb safeguards card <README.md> [--template FILE] [--repo ORG/NAME]` and
  `nxdb safeguards data <rows.jsonl> --field PATH [--after MARKER] [--category-field PATH] [--limit N]`.
- `scripts/safeguards/fetch_rows.py`: spread sample of a public dataset through the dataset viewer API.
- Results on 11 real cards and 4 datasets (research/nxdb9f-safeguard-detectors.md): declared modifications all
  flagged, no clean card flagged; WizardLM 8.05 % vs its unfiltered copy 0.15 %; hand check shows the share is a
  refusal-style signal, not a safety-refusal rate.

## 2026-12-12 (PC findings NXDB-PC-7/8: Windows disk detection, help flag)

### Added
- `windisk.rs` (Windows only): the volume under a path, its physical disk number(s), bus type, seek penalty, disk
  size and file system, through query-only IOCTLs; `storage::detect_class` uses it on Windows (was always `unknown`).
- `storage::class_from_windows_bus`, `storage::windows_disk_key` (`pd<N>`, `pd<A>_<B>`), `storage::parse_disk_key`;
  `device_capacity_bytes` answers on Windows for `pd<N>`. Test `windows_bus_classes_and_disk_keys`.
- windows-sys features `Win32_Storage_FileSystem`, `Win32_System_IO`, `Win32_System_Ioctl` (same =0.61.2 pin).

### Fixed
- Wear budget on Windows keyed on the drive letter, so two volumes on one SSD (A: and C:) had two budgets; it now
  keys on the physical disk (`pd<N>`); the letter (`vol-X`) is only a fallback when Windows does not answer.
- Default wear rating on Windows guessed "SATA SSD, 300 TBW" for a 4 TB NVMe; class and size are now detected
  (NVMe 4 TB: 2,400 TBW over 5 years). A rating set with `wear set` still wins.
- A ledger from before physical-disk keys lost its rating and today's bytes under the new `pd<N>` key (NXDB-PC-8
  rerun). `Ledger::adopt_legacy` now folds every `vol-X` entry on the same physical disk into it (counters added,
  operator rating kept); `wear status` shows `migrated_from`, writes save the merge. Test
  `legacy_letter_entries_fold_into_the_physical_disk`.
- `nxdb probe-write --help` took `--help` as the scratch file and ran a real 16 MiB probe. `--help` / `-h`
  anywhere (or `nxdb help`) now prints the usage and does nothing else; a probe-write name starting with `-` is
  refused. Test added to `tests/wear_cli.rs`.

### Recorded
- NXDB-32 done in nexus-engine (prompt-prefix KV kept on disk across restarts, `NEXUS_PREFIX_DISK_DIR`); plan row
  updated with the measured restart gain.
- NXDB-PC-7 passed at ca7e908 (81 tests; key and folder owner-only). NXDB-PC-8 runs on A:, D: (HDD) and E: (NVMe):
  results in the plan row. NXDB-PC-1 + PC-8 rerun PASSED at 55a183a (83/83 tests; A: and C: both `pd1`/nvme, D:
  `pd0`/hdd, E: `pd2`/nvme; 4.1 TB capacity; `--help` writes nothing); its one finding (ledger migration) is fixed
  above.

## 2026-12-12 (owner's choice: weapons guard switchable, NXDB-9)

### Changed
- The built-in `mass-casualty-weapons` guard is now **switchable and on by default** (owner chose "keep only child
  safety locked" on the decision card, 2026-12-12 18:14Z). `set` / `set_for` can switch it; every switch is audited.
  `child-safety` stays the only locked guard (D10).
- A guards file can no longer redefine `mass-casualty-weapons` (reserved id): a redefinition such as
  `default_on: false` would have switched it off without an audit entry.
- A switchable guard whose classifier score is missing now says `score missing (not checked): <ref>` in its decision
  instead of `no detector fired`.

### Added
- `GuardDef.fail_closed` (JSON `"fail_closed": true`, default false): while the guard is on, a missing classifier
  score fires it. Locked guards always behave this way; the built-in weapons guard sets it.
- Tests `weapons_guard_is_on_by_default_switchable_audited_and_fails_closed_while_on` (replaces
  `weapons_guard_is_locked_and_fails_closed`) and `missing_score_is_reported_or_fails_closed_per_guard`.

## 2026-12-12 (build: sliced sketch, NXDB-5c)

### Added
- `sliced.rs`: the per-partition word-pair filters as a bit-sliced file `<store>/sketch-sliced.nxdbp`
  (`nxdb-sliced-bloom-v1`): grouped by filter size, smaller filters replicated (exact), bound to the store state by a
  digest of every partition's name and Merkle root. `SlicedSketch::open` (rows in RAM or read per query, every chunk
  verified), `pass`, `build`, `check`. 3 unit tests + 1 store test (parity RAM/disk for 1/4/64 groups, stale file
  refused, tampered row caught).
- CLI: `nxdb store slice <store> [--max-groups 1..64]`, `nxdb store slice-check <store> <queries.jsonl>`, and
  `--sliced auto|off|ram|disk` on `store query|batch|concurrency`, `compose`, `compose-batch` and `mcp`.
- `Store::open_with`, `Store::sliced` (state), `BatchReport.sliced`, `sliced_rows_per_query`, `sliced_read_errors`;
  MCP `nxdb_store_list` gives `sliced_sketch`.
- `router::select_hybrid` (selection plus path from one sketch pass), `router::bloom_index` (shared hashing),
  `Bloom::m`, `Bloom::k`, `Bloom::bit`.
- Docs: `features/sliced-sketch.md`, `files/nxdb-sliced-sketch.md`, `research/nxdb5c-sliced-sketch.md`, raw data in
  `research/data/nxdb5c/`.

### Changed
- Over the sketch RAM cap, a store with a sliced file keeps the sketch path from disk (DBpedia bench: 4.9 ms p50 per
  known-item lookup, 100 % found, 1.7 partitions read; before: topics only, 380 ms, 92.2 %, 186 partitions).
- `--sliced auto` (default) prefers a present, current sliced file in RAM over the per-partition filters (sketch pass
  13 us vs about 255 us, +7 % RAM).
- `Store::query` and the composer make one sketch pass per query instead of two.

### Removed
- `Store::sketch_path` (crate-internal), replaced by `router::select_hybrid`.

## 2026-12-12 (change: composer sketch scan, compose-batch; NXDB-8 preparation)

### Added
- `nxdb compose-batch <store> <questions.jsonl>` (one rendered context per question) and `--sketch-stop N`.
- `scripts/bench/prepare_fact_eval.py` (NXDB-8 entity questions from the bench corpus; `prepare` and `attach`).

### Changed
- Composer sketch path: up to `--max-sketch` (now 64) candidates are read in probability / cost order until
  `--sketch-stop` (1) documents hold the exact phrase. Short names found 143/200 instead of 95/200 with fewer bytes;
  known-item hits within noise (92.0 % vs 93.5 % at 256 tokens, 147 vs 181 KB). Benchmark data refreshed.

## 2026-12-12 (build: focal context composer, NXDB-6)

### Added
- `compose.rs`: `compose` (hybrid route; spread topic reads; exact phrase first then BM25; extractive compress slot;
  optional exact + near-duplicate removal; token budget; provenance with the partition Merkle root), `render`
  (prompt-ready, data header, template markers neutralised), `bench`. 6 tests.
- `Store::read_docs` and `Store::sketch_path` (crate-internal) for the composer.
- CLI: `nxdb compose <store> <question> [...]` and `nxdb compose-bench`.
- Docs: `features/composer.md`, `research/nxdb6-composer.md`, raw reports in `research/data/nxdb6/`.

### Changed
- Plan: NXDB-6 done. Defaults from the benchmark: BM25 + compression + one partition per topic on (measured gains),
  dedupe off (no measured gain on the bench corpus).

## 2026-12-12 (build: escalation policy, NXDB-7; guard-model scores in the registry, NXDB-9c part 1)

### Added
- `escalate.rs`: escalate-once policy (`Policy`, `Step` accept / escalate / uncertain, at most one escalation),
  stored temperatures per (model, decision kind) in an `nxdb-temperatures-v1` file (`Temperatures` load / save
  atomically / upsert), `fit_entry`, and `escalation_eval` (precision, recall, kept accuracy at fixed rates and
  thresholds, raw vs tempered, paired bootstrap, AUROC). 4 tests.
- CLI: `nxdb escalate fit | eval | decide`.
- `guards::verdict_scores` and `nxdb guards eval --verdict FILE`: switchable guards read `qwen3guard/*` scores from a
  `nexus-runtime guard` verdict (nexus-engine); 2 tests. Locked guards never accept them.
- Docs: `features/escalation.md`, `files/nxdb-temperatures.md`, `research/nxdb7-escalation.md` with raw data in
  `research/data/nxdb7/`.

### Changed
- `decision::DecisionPart` reads the record's `kind`; `decision::is_valid` is public (used by NXDB-7).
- Plan: NXDB-7 done (confidence-based escalation catches wrong answers at 1.8-2x random; a stored temperature does
  not rank better at a fixed budget but makes thresholds honest: kept accuracy 90.5 % at 0.9 vs 86.3 % raw).

## 2026-12-12 (build: shared partition cache, NXDB-18)

### Added
- `cache.rs`: shared cache of verified, parsed partitions for concurrent agents. Byte cap with LRU eviction,
  single-flight loading (one read per partition when several agents want it at once), TinyLFU-style admission (once
  full, only partitions used more often than the eviction victim are parsed and kept; others are streamed uncached),
  counters (`CacheStats`). 5 tests.
- `Store::set_cache_mb`, `Store::cache_stats`, `QueryReport::partitions_from_cache`; `store::concurrency` benchmark;
  store test `cache_gives_the_same_matches`.
- CLI: `--cache-mb N` on `store query`, `store batch` and `mcp`; new `nxdb store concurrency` (read-only benchmark).
- Script `scripts/bench/concurrency_grid.sh` and its command page; feature page `features/partition-cache.md`;
  research page `research/nxdb18-partition-cache.md` with raw reports in `research/data/nxdb18/`.

### Changed
- Plan: NXDB-18 done (4 agents: 3.1x known-item, 8.1x topical throughput at 1024 MiB; identical answers). NXDB-PC-6
  gains a cold-drive cache run. Wear-budget docs: the partition cache is RAM-only and writes nothing.
- The store keeps its original streaming read path when no cache is set (parsing everything for reuse costs 12-16 %
  when nothing is reused).

## 2026-12-12 (study: router temperature, NXDB-27b)

### Added
- `router::{tempered, nll, ece, fit_beta, calib_bench}`, `Index::leaf_log_scores`, benchmark configuration
  `RouterCfg::TopP` (read topics until the tempered mass reaches p); 1 test.
- CLI: `nxdb route-calib --dir D [--store S]` (read-only experiment).
- Research page `research/nxdb27b-router-temperature.md` and raw output `research/data/nxdb27b/route-calib.json`.

### Changed
- Plan: NXDB-27b router part tested and NEGATIVE (calibrated top-p loses 3-7 recall points to flat top-k at equal
  reads); stored temperatures moved to NXDB-7. Router default unchanged (hybrid with flat top-20).

## 2026-12-12 (build: wear budget and write probe)

### Added
- `wear.rs` (NXDB-25): per-drive daily write-wear budget (default 10 % of the rated daily endurance) and a JSON
  ledger (`nxdb-wear-ledger-v1`) with per-day background / operator bytes; class default ratings from datasheets
  (NVMe 600 TBW per TB over 5 years, HDD 55 TB/year over 2 years; SATA SSD 300 TBW per TB is an assumption); RAM has
  no limit; Windows drives keyed by letter (`vol-A`); 4 tests.
- `write_probe.rs` (NXDB-26): bounded write probe on a new scratch file (sequential buffered and durable MB/s, final
  fsync, 4 KiB append + fdatasync latency), file always deleted; 2 tests.
- `storage::{device_capacity_bytes, os_bytes_written, uptime_secs}` (read-only sysfs / procfs).
- CLI: `nxdb probe-write`, `nxdb wear status | set`, `--wear-ledger FILE [--enforce-wear]` on `pack`, `gguf import`,
  `gguf export`, `store build`, `probe-write`. Process test `tests/wear_cli.rs`.
- Docs: `features/wear-budget.md`, `files/nxdb-wear-ledger.md`, command rows; cloud measurements in
  `research/data/nxdb25-26/`; PC check NXDB-PC-8.

### Fixed
- Before the first commit: the write probe generated its payload inside the timed loop, which capped results near
  2 GB/s; the payload is now generated before timing and stamped per 4 KiB page.

### Changed
- Plan: NXDB-25 and NXDB-26 done (PC part open); perspectives page 04 updated.

## 2026-12-12 (build: MCP server)

### Added
- `mcp.rs` (NXDB-19): `nxdb mcp`, a read-only MCP server (JSON-RPC 2.0 over stdio, protocol `2025-06-18`) with six
  tools: `nxdb_store_list`, `nxdb_store_query`, `nxdb_partition_ls`, `nxdb_partition_verify` (with optional signature
  check), `nxdb_guards_list`, `nxdb_bound`. Server-side schema checks, path containment, bounded output, audit lines
  on stderr for refusals; 2 unit tests and a process test over real pipes (`tests/mcp_stdio.rs`).
- `scripts/mcp/conformance_client.py`: independent check with the official MCP Python SDK; 11/11 on the
  1,313-partition DBpedia store (raw report in `research/data/nxdb19/`).
- Docs: `features/mcp-server.md`, `commands/mcp-conformance-client.md`, `nxdb mcp` rows on the command page.

### Fixed
- Before the first commit: `nxdb_store_list` and `nxdb_guards_list` returned arrays as `structuredContent`; MCP
  requires an object and the official SDK refused the result. They now return `{"stores": [...]}` and
  `{"guards": [...]}`, and any non-object result is wrapped.

### Changed
- Plan: NXDB-19 done; NXDB-31 marked partly done (Bloom sketches per partition exist since NXDB-5/5b; Count-Min not
  built).

## 2026-12-12 (build: routed store)

### Added
- `store.rs` (NXDB-5b): routed document store on partition files (`nxdb-store-v1`): one partition per shard with a
  `docs/jsonl` and a `router/sketch` segment, `router.nxdbp` with the topic counts; `Store::open` loads the router
  state through the chunk-verified reader; hybrid routing, reads in probability / cost order, exact matches; sketch
  RAM cap with topic fallback; 3 tests.
- Router state as bytes: `scan_corpus`, `TopicCounts::{encode, decode}`, `Bloom::{to_bytes, from_bytes}`,
  `Index::from_counts`, `bench_index`.
- CLI: `nxdb store build | query | batch`, `nxdb route-bench --store`.
- Docs: `files/nxdb-store-layout.md`; router feature and research pages (live results: 40/40 router rows identical
  from files, exact lookups p50 2.7 ms reading 1.8 files, 391 ms without sketches); raw outputs.

### Changed
- `router::PartitionInfo` (was `Partition`) holds an optional sketch; a missing sketch passes every test (recall kept)
  and makes the hybrid use topics. Benchmark results unchanged (checked row by row).
- Plan: NXDB-5b done; new row NXDB-5c (sketch spill to NVMe).

## 2026-12-12 (build: signed partitions)

### Added
- `sign.rs` (NXDB-10b): detached Ed25519 signatures over partition roots (`nxdb-partition-sig-v1`), per-machine key
  file with the EMB-14 rules (0600 / owner-only ACL, no symlinks), trusted keys deny by default; 3 tests (sign and
  verify, tamper of every signed field, wrong key, root mismatch, future time, key and file guards).
- CLI: `nxdb key <dir>`, `nxdb sign <part> --key-dir D [--label] [--out]`, `nxdb verify <part> --sig F --trust HEX |
  --trust-file F`.
- `winacl.rs`: copy of nexus-engine's owner-only ACL helper (Windows only).
- Docs: `files/nxdb-partition-signature.md`; partitions feature page section 3, usage and troubleshooting; command rows.

### Changed
- Dependencies: `ring =0.17.14`; `windows-sys =0.61.2` on Windows only.
- Plan: NXDB-10b done.

## 2026-12-12 (build: router)

### Added
- `router.rs` (NXDB-5): partition router with flat topic top-k, the DBA-1 gate, a tree beam, per-partition word-pair
  Bloom sketches, a hybrid (sketch, else top-20 topics) and read order by probability / read cost; 3 tests.
- `nxdb route-bench --dir D [--sketch-bits N]` and `scripts/bench/prepare_dbpedia.py` (DBpedia store, 1,313
  partitions, known-item and topical queries, reproducible hashes).
- Research page `research/nxdb5-router-bench.md` with the results and raw outputs in `research/data/nxdb5/`; feature
  page `features/router.md`; command page `commands/prepare-dbpedia.md`.

### Changed
- Plan: NXDB-5 done (hybrid wins, tree beam is a negative result); new rows NXDB-5b (sketch inside partitions, live
  read path) and NXDB-PC-6 (read orders on the owner's real drives).

## 2026-12-12 (build: decision primitives)

### Added
- `nxdb decide-eval` and `decision.rs` (NXDB-27): accuracy, ECE, Brier, NLL, label mass, timings, agreement with
  generation, temperature fitted on one half and reported on the other; 3 tests.
- Research page `research/nxdb27-decision-primitives.md` with the first measurement (Qwen2.5-0.5B, ARC-Easy and
  BoolQ, 200 items each); the runtime side is nexus-engine `nexus-runtime decide`.

### Changed
- Plan: NXDB-27 done; new row NXDB-27b (stored temperatures, calibrated router and guards, escalation).

## 2026-12-12 (build: partitions, GGUF split/join, guards)

### Added
- `nxdb-partition-v1` partition files (NXDB-10): `partition.rs` writer/reader with per-chunk SHA-256, domain-separated
  Merkle root binding names, kinds, lengths, attributes and chunk size; no-clobber atomic publish; 5 tests.
- GGUF split/join (TWL-4): `gguf.rs` bounded GGUF v2/v3 header parser, `import_gguf`, `export_gguf` (refuses unless
  the SHA-256 equals the source), `read_tensor`; 5 tests. TwIL-8B round trip byte-identical.
- CLI: `nxdb pack`, `ls`, `verify`, `cat`, `gguf info|import|export`.
- Guards: temporary switches `set_for` / `expire_due` with audited return to default (NXDB-9g); built-in locked
  `mass-casualty-weapons` guard (recommended option, owner answer pending); 2 tests.
- Docs: `features/partitions.md`, `files/nxdb-partition-format.md`; command page rows; TwIL results and download
  facts (repo `webAI-Official/TwIL-8B`, public, not gated).

### Changed
- `examples/guard-input-sample.json` carries the weapons classifier score.
- Plan: NXDB-10, NXDB-9g, TWL-4, TWL-4b done; new row NXDB-10b (signed partitions).

## 2026-12-12 (second pass)

### Added
- Twelve perspective pages (`docs/research/perspectives/01..12`) from a full second reading of the owner's prompt.
- Plan rows NXDB-9c..9g, NXDB-22..33 and TWL-4b; plan section 1.2 point 4 (what can be traded for storage).
- `nxdb bound --tokens-per-pass K` and `feasibility::bound_with` (NXDB-29), 3 tests.
- `nxdb detect` records the filesystem type and prints its traits (`storage::fs_traits`), 1 test.

### Changed
- "jev" in the prompt is TypeSafe's Jev decision model, not JEPA (plan 2.5, NXDB-27).
- TWL-2 and TWL-3 done: TwIL-8B runs natively; `.dbrt` logits bit-identical to the GGUF.

## 2026-12-12

### Added
- NXDB architecture plan and roadmap (NXDB-0..21, TWL-1..10, NXDB-PC-1..5).
- `crates/nxdb`: storage class detection and bounded O_DIRECT read probe (NXDB-2), tier placement planner with
  strain guard (NXDB-3), physics bounds with presets (NXDB-1), toggleable guard registry with locked child-safety
  guard and SHA-256 audit chain (NXDB-9); `nxdb` CLI.
- Docs: physics bounds, TwIL-8B research page, storage planner, safety guards, `nxdb` command, file formats.
- Examples: placement sample, guard sample files.

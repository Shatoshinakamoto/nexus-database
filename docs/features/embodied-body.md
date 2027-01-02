# Embodied body: one journal for every faculty of an agent (`nxdb body`; NXDB-58.0 .. 58.10)

## 1. Overview

Owner ask 2026-12-13 09:32Z: pull every embodied-AI idea, plan and built piece into NXDB and implement it here. The
embodied work in nexus-engine (`nexus-embodb`, EMB-1..34) keeps each faculty of an agent (screen map, task list,
code graph, skills, voice, ...) in its own SQLite file. Plan section 2.16 carries all of it into NXDB on one
**spine**, and wave 1 builds the spine and the first faculties:

* **NXDB-58.0, the spine** (`crates/nxdb/src/body.rs`): a *body* folder (`nxdb-embodied-v12` since NXDB-58.33c packs small checkpoints on 64-byte boundaries; v11 since NXDB-58.0c adds the `records/kb` store segment; v10 since NXDB-58.0b: v9's paged keyed blocks
  (NXDB-58.11b) and journal lines v2; v1..v9 bodies still open and are written as v10 at their next fold) in which every change
  of every faculty is one line of one hash-chained journal, folded now and then into a chunk-verified checkpoint
  partition. One timeline gives crash recovery, one integrity check (`verify`) and time travel (`history --at`) for
  the whole body. A body can be a member of a database catalog (kind `embodied`).
* **NXDB-58.1, the screen atlas** (`body_atlas.rs`, EMB-1): each screen of an app is a state (structure hash of the
  accessibility tree with hashed, digit-masked names, or a 64-bit picture hash), each action an edge with success and
  failure counts, and a route to a goal is the most reliable path (Dijkstra on -ln of the Laplace reliability). State
  ids, name tokens, picture hashes and action keys are computed exactly as nexus-embodb computes them.
* **NXDB-58.2, the task ledger** (`body_ledger.rs`, EMB-2): a task tree with `needs` dependencies (cycle check),
  ready leaves, leases with a 128-bit token, expiry recovery, retries, parent auto-finish, blocked dependents and a
  checklist.
* **NXDB-58.3, the code graph's edit journal** (`body_code.rs`, EMB-3): every symbol replace and undo of the code
  graph is a `code_edit` / `code_undo` record of the same journal, and the bytes an undo restores are kept under
  `code-before/` and checked by `verify`. The code index itself is a separate, derived partition. Own page:
  [code-graph.md](code-graph.md).
* **NXDB-58.4, MCP body tools** (`mcp_body.rs`, EMB-4): `nxdb mcp --body DIR [--code-root DIR] [--allow-write]`
  offers the atlas, task and code tools under nexus-embodb's names; see
  [mcp-server.md](mcp-server.md#body-tools-nxdb-584).
* **NXDB-58.5, skills** (`body_skills.rs`, EMB-5): proven atlas routes become named, parameterised skills that hand
  out one step at a time and check the screen after each; library changes are `skill_*` records of the same journal,
  runs (with the text to type) stay in memory. Exports are nexus-embodb's format and digest, so skills move both
  ways. Own page: [body-skills.md](body-skills.md).
* **NXDB-58.10, competence** (`body_competence.rs`, EMB-10): outcomes per domain, aged with a half-life, assessed
  by a Wilson lower bound into `act` / `act_with_checks` / `ask_person`; the same numbers as embodb, bit for bit, and
  readable as of any moment. Own page: [body-competence.md](body-competence.md).
* **NXDB-58.11, trails** (`body_trails.rs`, EMB-11): links learned between items touched in one working session,
  recall of an item's strongest associates, named trails and forget; the same recalls as embodb, fixed-point strengths,
  windows that survive a restart. Own page: [body-trails.md](body-trails.md).
* **NXDB-58.30, learned waits** (`body_waits.rs`, EMB-30): the last 64 settle times of every (app, atlas edge) and a
  recommended wait (p95 + 15 ms) instead of a fixed sleep; the same recommendations as embodb, one edge's block read
  after a reopen. Own page: [body-waits.md](body-waits.md).
* **NXDB-58.32, done criteria** (`body_done.rs`, EMB-32): proof rules per task type; a task added with a done type is
  finished as done only with a proof that meets them (also over MCP, where embodb has no proof path), and the proof
  fields the rules read are kept with the finish. Own page: [body-done.md](body-done.md).
* **NXDB-58.34, explain** (`body_explain.rs`, EMB-34): "why did you do that?" for one task in one read-only call:
  embodb's report plus the task's journal events, its done rules and closing proof, and the same report as of any
  past moment. Own page: [body-explain.md](body-explain.md).
* **NXDB-58.14, packs** (`body_pack.rs`, EMB-14): signed packs of the atlas and skills in nexus-embodb's own format
  (Ed25519 or hybrid Ed25519 + ML-DSA-65); import writes peer data (`atlas_peer` records, peer skills, counts capped
  at 3). Own page: [body-pack.md](body-pack.md).
* **NXDB-58.15, swarm share**: nexus-engine's EMB-15 swarm share works on the body (`backend: "nxdb"`): export by a
  jailed `nxdb body pack export --out -`, import through the writer's non-tool `nxdb/pack_import` method
  (`nxdb mcp --pack-inbox`). See [body-pack.md](body-pack.md#swarm-sharing-from-an-nxdb-body-nxdb-5815).

Every nexus-embodb atlas and ledger test is mirrored on the body with the same inputs and answers
(`crates/nxdb/tests/body_faculties.rs`).

## 2. How it works

```mermaid
flowchart LR
  A[agent / model<br/>untrusted calls] -->|observe, record, label,<br/>task add / dep / start / finish / recover| R[faculty rules<br/>atlas + ledger]
  R -->|refused: nothing written| A
  R -->|one op| J["body-&lt;base&gt;.journal<br/>seq t h op (v2)<br/>append + fdatasync"]
  J -->|fold| C[body.nxdbp<br/>checkpoint partition]
  C -->|open: checkpoint + journal tail| M[faculties in memory<br/>maps, adjacency lists,<br/>picture band index]
  J -->|replay to a moment| H[history --at]
  C & J -->|full chain + replay = checkpoint| V[verify]
```

* **A write** (any `observe`, `record`, `label`, `task_*`) is checked by the faculty's rules on the in-memory state
  first. A refused call writes nothing. An accepted one becomes one journal line
  `<seq> <t> <h> <op json>`, where `h` = SHA-256(`NXDB-BODY-V1\0` + `<seq> <t> <prev> <op json>`), `prev` is the
  previous line's `h` (carried by the reader, not written again; NXDB-58.0b) and `h` is written in base64url
  (43 characters). Journals written before NXDB-58.0b spell lines `<seq> <t> <prev> <h> <op json>` with hex
  hashes; both chain the same way and are read. The line is written and `fdatasync`-ed before the call returns (durable; NXDB-58.11c: a
  trails session end is applied at once and written with the next record, a fold, `close` or drop instead, so a crash
  before then can lose only such ends, which leaves their windows open). If the write
  or sync fails, the body refuses every later write until it is opened again (memory never runs ahead of disk).
* **Time** `t` is Unix ms, never decreasing along the journal (a clock step back reuses the last time).
* **Fold** writes the whole state to `body.nxdbp` (segments `atlas/json`, `ledger/json`, `code/json`, `skills/json`,
  `competence/kb`, `trails/kb`, `waits/kb` and `done/kb`: keyed blocks, NXDB-58.5c / 58.11 / 58.30 / 58.32; a checkpoint of format vN holds exactly the
  segments of vN;
  attributes: sequence, head, journal offset, base) through a temp file and an atomic rename. A writer folds by itself
  every 20,000 records or when the journal tail reaches a size set by the cheapest read the body can serve
  (NXDB-58.5d): 10 KiB or a 48th of the checkpoint (NXDB-58.0b; 16 KiB or a 32nd in lines v1, the same records),
  whichever is larger, while the body holds data of a keyed faculty
  (competence, trails, waits, done; in the checkpoint or the tail; the NXDB-58.5c rule) that a reader would still
  replay the tail for, since every such keyed read pays the scan of every tail record; else 32 KiB or a 16th when the
  tail holds a skill record; else (atlas, ledger, code edits only) 64 KiB or an eighth (the 58.5b rule). Since
  NXDB-58.5e a keyed reader skips the tail through the tail index for every keyed faculty but the trails, so a body
  whose keyed data the index covers (no trails data, index on, the writer tracks every keyed faculty with tail
  records) takes the 32 KiB / 64 KiB rule, capped at 1 MiB (`Body::fold_limit` reports the current limit). It also folds when it closes (`close`,
  or drop) with a tail of at least 4 KiB or a 64th of the checkpoint, as SQLite checkpoints its log at the last close
  (`set_auto_fold`, 0 turns all of them off); the journal is kept whole, so history stays available. A faculty the
  writer never used is copied into the new checkpoint as its checked bytes instead of decoded and encoded again, and
  since NXDB-58.5d a faculty the writer used but has not changed since its last fold is copied from the bytes that
  fold wrote (kept in memory), so a fold encodes only what changed.
* **Open** (NXDB-58.5b) reads the checkpoint's manifest and the journal tail after its offset; the first tail line
  must continue the checkpoint's head and every tail line is hash-checked. Nothing is decoded or parsed yet: each
  faculty is read (every chunk SHA-checked), decoded and given its tail records (parsed then, NXDB-58.5c) the first
  time a call needs it. A skill list never decodes the atlas; an assessment never decodes the ledger, and since
  NXDB-58.5c not even the other competence domains: it reads the domain's block and the tail records naming it;
  `status` and `verify` decode all. A last line
  without a newline is an unfinished write: readers ignore it, the next writer cuts it. A whole line that does not
  match its hash is an error (never silently dropped).
* **Tail index** (NXDB-58.11d): while records wait after the checkpoint, a writer also keeps `body.tail`, a hashed
  cache of what they changed in the trails (and since NXDB-58.5e in competence, waits and done: one domain's new
  outcomes, one edge's new samples, one type's rule), bound to the checkpoint and to the last record it covers
  (rewritten every 1.25 KiB of journal, 2 KiB before NXDB-58.0b, and at close, removed by a fold). An open that finds a valid one checks that
  record on the journal and scans only the records after it; trail recalls, assessments, wait recommendations and
  done checks read the cache's entry over the checkpoint's. Anything else that needs the skipped records (a faculty
  the cache does not cover, a full decode, a fold, `verify`) reads and chain-checks them once. A
  missing, stale or damaged cache only means the whole tail is scanned. Layout:
  [files/nxdb-embodied.md](../files/nxdb-embodied.md#tail-index-bodytail-nxdb-5811d).
* **Plans** walk adjacency lists in memory (no database query per visited screen). Edges are ordered by reliability,
  then action, then target, which is the order nexus-embodb's primary-key index gives, so both plan the same route
  even when costs tie. Since NXDB-58.1b each state has a number (given at first sight, rebuilt on open, never
  stored), each state's edge list is kept in that order at write time, each edge keeps its cost, and cost ties break
  on the id's 128-bit value (the same order as the id string): a 10,000-screen plan took 2.0 ms instead of 8.7
  (embodb 53 ms), same routes. Since NXDB-58.1c a plan searches from both ends until they meet (turns go to the
  search that has scanned fewer edges), then finishes the start's search only inside the band of best routes, so it
  returns exactly the one-end route, ties included: 85-91 us p50 at 10,000 screens (main 2.0 ms, embodb 56-59 ms)
  and 20-22 us at 1,000, every bench route identical ([research](../research/nxdb58-two-end-plan.md)).
* **Picture states** are found through a band index: the 64-bit hash is cut into radius + 1 bands, so any stored hash
  within the radius equals the new one exactly in at least one band (pigeonhole); only those candidates are compared
  bit by bit. Exact up to radius 15; larger radii fall back to a scan (still exact). The nearest state wins, ties by
  smallest id, as in nexus-embodb.
* **Lease tokens** are 16 random bytes from the OS (ring `SystemRandom`); the journal and checkpoint hold only the
  first 32 hex characters of SHA-256(`NXDB-BODY-LEASE-V1\0` + token).
* **History** (`history --at`) rebuilds the body from its base state plus every record up to the moment; **log**
  lists records in a time range; **verify** reads every chunk, walks the whole chain from the base, re-applies every
  record under the faculty rules and checks that the latest checkpoint equals the replay at its sequence.
* **Trim** starts a new journal at the current state (written as `base-<seq>.nxdbp`) and drops the history before
  it; the checkpoint names only files that exist at every step, and leftovers of a crash are removed by the next
  writer.
* **Bounded history** (NXDB-58.33b): `trim --keep BYTES` / `Body::trim_keep` keeps about the last BYTES of history
  (whole records): it replays the base up to the first kept record, writes that state as the new base and copies the
  kept records unchanged into a new journal, so the hash chain continues from the new base's head. A writer can set
  `Body::set_history_keep(BYTES)`: each fold that leaves more than twice that much history cuts it back (off by
  default; older moments then answer `history_trimmed`).
* **Copy at a moment** (NXDB-87, `body fork`, `Body::fork_at`): writes a new body that holds the records up to a moment,
  for a rewound second agent, a what-if test or a bug report. The base state, the journal up to the last record of that
  moment (byte for byte, so the hash chain is the same), the undo bytes of code edits still open at that moment and the
  file journal's kept payloads (`saga-files/`) are copied; the checkpoint is written last. What was written is read back
  and must end at the same record with the same head. It works on a trimmed body from its base on, and the two bodies then
  go on independently. An approval that the person gave and that was not used yet stays with the source: the copy asks for
  it again (`approvals_withdrawn`; one record each after the shared ones), so one yes never serves two bodies. The new folder must be absent or empty, not a link and not inside the source; when anything
  fails, everything the copy wrote is removed again.
* **What a reader must know** (NXDB-93): a checkpoint that uses a feature older programs cannot read names it in the
  attribute `body_needs`. A program without it answers `body_needs: this body uses <name>, ...` instead of calling the
  body damaged. The list is taken from the bytes about to be written, so no writer can forget it, and it is renewed
  with each checkpoint: between two checkpoints the journal can hold a newer record than the list says. Programs
  from before 2026-12-24 do not read the attribute (it landed with NXDB-93 in `dc8689b`). One name so far:
  `peer_labels` (NXDB-99).
* **Who gave a label** (NXDB-99): each checkpoint has the attribute `label_marks` = `1`, which says that labels from other
  machines are marked. Older programs pass over it. A checkpoint without it comes from an older nxdb: the journal then
  tells which labels are this machine's own, and the next checkpoint writes the marks. `body verify` does the same, so it
  no longer calls such a body damaged.
* **Fractions** are read back as exactly the number that was written. An nxdb before 2026-12-26 could be off by the last
  bit; when such a value went into a checkpoint, `body verify` says so in `values_rounded` and the body stays sound.
* **Compact small checkpoints** (NXDB-58.33c): a checkpoint with under 1 MiB of segment data keeps a tight manifest
  reserve and puts its segments on 64-byte boundaries (partition attribute `segment_align`, covered by the root and
  checked by readers) instead of a 20 KiB header and 4 KiB per segment. A trimmed turn-taking store drops from 112 KB
  to 18 KB (embodb 20 KB); bigger bodies keep the 4 KiB layout
  ([study](../research/nxdb58-compact-checkpoints.md)).
* **Catalog**: `nxdb db commit --add NAME=PATH` on a body folder captures it as kind `embodied` under the body's writer
  lock, after a full `verify`; a journal that ends in an unfinished write is refused.

Format: [files/nxdb-embodied.md](../files/nxdb-embodied.md). Plan: section 2.16 of
[roadmap/NXDB-ARCHITECTURE-PLAN.md](../roadmap/NXDB-ARCHITECTURE-PLAN.md).

### Accessibility counts per screen (NXDB-58.W7 / ENW-30, 2026-12-22)

Every tree sighting is also counted, from the tree's **structure only**: `controls` (nodes whose role is in
`body_atlas::CONTROL_ROLES`: buttons, menu items, links, check boxes, radio buttons, switches, text and search
fields, combo and list boxes, options, tabs, sliders, spin buttons, tree items and the password roles), `unlabeled`
(controls whose name is missing or blank, the same blank test the state id uses), `unreachable` (controls the agent
reported with `"focusable": false`, i.e. the keyboard cannot reach them) and `reach_reported` (controls that carry
a `focusable` value at all). A tree node may now carry the optional boolean `focusable`; it is **not** part of the
state id, so the same screen with or without it is the same state.

* The four numbers are stored with the state as `"a11y": [controls, unlabeled, unreachable, reach_reported]`, in
  the journal record `atlas_state` and in the checkpoint. A record carries them only when the state is new or the
  numbers changed, so a repeated sighting writes byte for byte what it wrote before (about 20 more bytes per **new**
  screen, none per repeat). Picture states and states learned from a pack carry none until a tree sighting.
* A sighting that reports no `focusable` at all keeps the reachability an earlier sighting measured; one that
  reports it replaces it (an app that fixes a control shows the fix). `reach_reported: 0` therefore means "never
  measured", not "everything is reachable".
* `Atlas::a11y(app)` (CLI `nxdb body a11y`, MCP `atlas_a11y`, both read-only) sums the stored numbers over the
  app's tree states and lists the screens with a problem, worst first (at most 50): `{app, states, states_counted,
  controls, unlabeled, unreachable, reach_reported, worst: [{state, controls, unlabeled, unreachable,
  reach_reported}]}`. `controls`, `unlabeled` and `unreachable` are the numbers the P2P-AI gateway's accessibility
  gap report takes (`POST /v1/embodied/gaps`, kind `a11y`, ENW-7); the caller adds the app version, and should not
  send `unreachable` for an app whose `reach_reported` is 0. A control that appears on two screens counts twice.
* nexus-embodb keeps no such counts (its atlas file has no field for them), so this is an NXDB-only answer; packs
  are unchanged (the pack wire form carries no counts and stays readable by embodb and the Go reader).

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A changed, deleted, reordered or inserted record | Every line is chained by SHA-256 over its sequence, time, previous hash and operation; open checks the tail, verify the whole chain; a bad whole line is an error, never cut | NIST SI-7, AU-10, CWE-345, CWE-353 |
| Impossible or misplaced accessibility counts planted in a record or checkpoint (NXDB-58.W7) | Counts are accepted only for a tree state, never above that tree's node count (the 20,000-node cap on checkpoint load), with `unlabeled <= controls`, `reach_reported <= controls`, `unreachable <= reach_reported`; checked on write, on every journal replay and on checkpoint load (`atlas_state: bad record`, `atlas checkpoint: bad state`). They are numbers only: no name, text or picture is stored, read or returned (the counting never sees more than role, "is the name blank" and the flag) | CWE-20, CWE-359, CWE-200 |
| Records cut off the end of the journal after the last checkpoint | The chain alone cannot show it. Note the `head` that `body status` or `body verify` prints on another machine, and give it to `body verify --head HEX` later: `head_found` false and exit 1 when the record is gone | NIST AU-9, AU-10, CWE-345 |
| A checkpoint that disagrees with the journal | Checkpoints are chunk-verified partitions; verify re-applies the journal and compares the state byte for byte; the checkpoint must sit on the chain at its sequence and offset | NIST SI-7 |
| A forged record that breaks a faculty rule (a lease without its token, a cycle, an edge between apps) | Replays re-run every faculty check; such a record is refused when its faculty is first used (`body_damaged`, on every use) and by verify. Skills read from a checkpoint or the journal tail get shape checks only (whether their screens are in the atlas was checked when written); verify replays in journal order with every check | CWE-20, CWE-639, CWE-835 |
| A tail index (`body.tail`) that is stale, torn, swapped in from another body or edited | Used only when its SHA-256 header checks, it covers only keyed faculties that have tail records, it names the checkpoint just read (root, sequence, journal length) and the record it names lies at its offset with its sequence, time and hash; blocks hashed when read; each entry merged over the checkpoint's must pass that faculty's checkpoint checks (NXDB-58.5e); any failure = full tail scan; the records it skips are chain-checked whenever anything else reads them; `verify` compares it with a replay byte for byte and fails on a mismatch; written only after its record is synced, never by a poisoned writer, created new and owner-only | NIST SI-7, CWE-345, CWE-367, CWE-59, CWE-732 |
| A damaged checkpoint chunk | Each faculty's chunks are SHA-checked against the verified manifest when first read; a failure is `body_damaged` on every use, never an empty faculty; a fold refuses to carry damaged bytes on; other faculties keep working | NIST SI-7, CWE-345 |
| A killed writer | Write + `fdatasync` per record (a trails session end: written with the next record, a fold or close, NXDB-58.11c; a checkpoint or tail index is written only after the ends it holds are on the journal); a torn last line is ignored and cut; checkpoints are replaced atomically; trim writes new files before it removes old ones | CWE-662 |
| Two writers | OS advisory lock on `body.lock`, released by the OS when a writer dies; a second writer waits 5 s, then fails. The MCP server takes it for each tool call and first reads what others wrote ([mcp-server](mcp-server.md)) | CWE-362, CWE-667 |
| Finishing someone else's step | Only the lease holder's token finishes a step; the files hold only a hash of it, so reading them does not help | CWE-639, CWE-522, CWE-256 |
| Weak tokens | 128-bit tokens from the OS CSPRNG | CWE-330, CWE-338 |
| Screen text or typed text leaking | Names become 16 hex characters of SHA-256 of their digit-masked form; names under password roles are dropped; typed text is never part of an action; frames become a 64-bit hash | CWE-200, CWE-359 |
| Other local users reading tasks | Folder 0700, files 0600 on Unix; owner-only ACLs on Windows (`winacl.rs`) | CWE-732, NIST AC-3 |
| Hostile sizes | Record 32 KiB, journal 4 GiB, checkpoint segments 1 GiB, tail records held per faculty until first use 1 MiB (past that the faculty is decoded at open), 1,000,000 states, 5,000,000 edges, 100,000 tasks, tree depth 64 and 20,000 nodes, frames 16 MiB, plan 200,000 heap pops (both searches together; a plan cut short answers with the best route seen or none) | CWE-400, CWE-770 |
| Path tricks | File names come from fixed patterns (`body-<20 digits>.journal`, `base-<20 digits>.nxdbp`, `body.tail`); links and special files are refused | CWE-22, CWE-59 |
| Leaking internals in errors | Short codes (`bad_lease`, `cycle`, `cross_app`, ...) or messages without paths | CWE-209 |

The atlas never acts on the computer; executors, the desktop and P2P services stay outside NXDB (plan section 2.16).

## 4. How to use it

```sh
nxdb body init ~/agent-body
# A screen seen through accessibility (tree JSON: {"role", "name", "children"}):
nxdb body observe ~/agent-body --app editor --tree home.json        # -> {"id": "...", "new": true, ...}
nxdb body observe ~/agent-body --app game --frame shot.gray --width 640 --height 360
nxdb body record ~/agent-body --from HOME_ID --kind click --target button:File --to MENU_ID --ok
# NXDB-58.W7: accessibility counts of the app (numbers and state ids only); a tree node may say "focusable": false
nxdb body a11y ~/agent-body --app editor   # -> {"controls": 41, "unlabeled": 3, "unreachable": 1, "worst": [...]}
nxdb body label ~/agent-body DIALOG_ID "export dialog"
nxdb body plan ~/agent-body --from HOME_ID --to-label "export dialog"

nxdb body task add ~/agent-body "Ship the export feature" --max-attempts 3     # -> id 1
nxdb body task add ~/agent-body "Write the tests" --parent 1 --check "cargo test"
nxdb body task next ~/agent-body
nxdb body task start ~/agent-body 2 --lease-secs 600     # prints the token once
nxdb body task finish ~/agent-body 2 --token TOKEN --ok --result "42 passed"
nxdb body task recover ~/agent-body                      # expired leases back to pending
nxdb body task checklist ~/agent-body

nxdb body skill compile ~/agent-body export_pdf --from HOME_ID --goal DIALOG_ID --min-successes 3
nxdb body skill list ~/agent-body --app editor
nxdb body skill export ~/agent-body export_pdf > export_pdf.skill.json
nxdb body competence assess ~/agent-body app:editor

nxdb body status ~/agent-body
nxdb body verify ~/agent-body                            # prints the head: note it on another machine
nxdb body verify ~/agent-body --head "$NOTED_HEAD"       # later: exit 1 when that record is gone
nxdb body history ~/agent-body --at 2026-12-13T09:00:00Z
nxdb body log ~/agent-body --from 2026-12-13T08:00:00Z --limit 50
nxdb body fold ~/agent-body      # checkpoint now (also automatic every 20,000 records)
nxdb body trim ~/agent-body      # new journal from now on; history before it is dropped
nxdb body trim ~/agent-body --keep 65536   # keep about the last 64 KiB of history (NXDB-58.33b)
nxdb body fork ~/agent-body ~/agent-before --at 2026-12-13T09:00:00Z   # a second body as it was then (NXDB-87)

nxdb db commit ~/db --add agent=bodies/agent             # a body as a catalog member (kind embodied)
```

From Rust: `nxdb::body::Body::{create, open, open_rw, history_at, verify, records}`, then `observe_tree`,
`observe_pixels`, `record`, `label`, `task_add`, `task_dep`, `task_start`, `task_finish`, `task_recover`,
`skill_compile`, `skill_import`, `skill_forget`, `skill_suggest`, `skill_begin`, `skill_observe`, `skill_resume`,
`skill_abort`, `fork_at`,
`competence_record`, `competence_assess`, `competence_report`, `competence_seed_from_atlas`, `fold`, `trim`, and the
read-only `atlas()` / `ledger()` / `skills()` / `competence()` views.

## 5. Dependencies

`serde` / `serde_json`, `sha2` and `ring` (`SystemRandom`) as pinned in `crates/nxdb/Cargo.toml` (OSV check
2026-12-12, clean); since NXDB-58.14 also `aws-lc-rs` =1.20.0 for ML-DSA-65 pack signatures (OSV clean 2026-12-19,
see [body-pack.md](body-pack.md)); `std::fs::File::try_lock` (Rust 1.89, the crate's MSRV). The bench
(`scripts/bench/body_vs_embodb`) also builds `nexus-embodb` from a nexus-engine checkout; it is never shipped.

## 6. Limitations and known risks

* **Wave 1 so far**: atlas, ledger, code graph, MCP tools, skills, competence, fast open (58.5b), keyed
  competence blocks (58.5c), trails (58.11), learned waits (58.30), done criteria (58.32) and explain (58.34).
  Wave 1 follow-ups (58.11b/c/d, 58.3b/c/d, 58.5d/e, 58.0b, 58.1c, 58.34b built; 58.30b studied, not built) are done; packs, perception, voice, vault and sagas in waves
  2-4. Since NXDB-58.13 the nexus-engine runtime can serve its embodied routes from an NXDB body (`embodb.json`
  `backend: "nxdb"`); nexus-embodb stays the default.
* **The journal keeps all history** until `trim` (or, since NXDB-58.33b, about the last `--keep` bytes of it), so a body folder is larger than nexus-embodb's files (which keep
  no atlas history). The checkpoint alone is about the size of embodb's atlas file (results below). Since NXDB-58.0b
  a record takes about a third fewer bytes (136 instead of 222 for a learned wait): M 2.88 MB vs embodb 1.55, K
  4.86 vs 1.18, N 2.93 vs 1.89; the trails body (1.15-1.19 MB) is now smaller than embodb's trails file (1.50)
  ([research](../research/nxdb58-journal-bytes.md)).
* **A faculty's first use decodes all of it** (JSON segments), except a competence assessment, which reads one
  keyed block (NXDB-58.5c). After a reopen a skill list takes 2.4 ms against embodb's 2.7 (3.0 with its atlas) and
  one assessment 0.25 ms against 0.43 ([research](../research/nxdb58-keyed-blocks.md)).
* **A reader that opens while a writer runs replays the live tail** (about 1 us per record cold, up to about 110
  competence records before the writer's next fold: 0.33 ms worst case on bench K against embodb's 0.37; since
  NXDB-58.11b about 0.7 us per record). Since NXDB-58.11d the trails skip it through the tail index (`body.tail`):
  only the records after the indexed one are scanned (worst live trails reopen 47-76 us vs embodb's 60-106); since
  NXDB-58.5e competence, waits and done do the same (worst live reopen K 53-58, M 39-53, N 34-36 us, about half of
  what they take without the index); atlas, ledger, code and skills still scan their tail. The
  in-session fold rewrites the whole checkpoint (4-6 ms for 1 MB). Since NXDB-58.5d it encodes only the faculties
  that changed and a body without keyed data lets a tail of atlas, ledger or skill records wait longer, so writes are
  back near their 58.5b
  cost ([research](../research/nxdb58-folds.md)); the write, `fdatasync` and rename of the whole file remain. Since
  NXDB-58.5e a body of competence, waits or done folds about 10 times less often, so write p99 is a third of
  embodb's to a half (K 652-701 vs 1,982-2,371 us, M 565-642 vs 1,204-1,403, N 970-1,291 vs 2,140-2,769) and p90
  rises by 40-80 us (the index write every 2 KiB, 1.25 KiB since NXDB-58.0b; [research](../research/nxdb58-write-p99.md)). A body with
  trails data keeps the tight rule (its write p99 is level with embodb's).
* **A writer keeps the last fold's encoding of every faculty it decoded** (NXDB-58.5d) until that faculty changes:
  memory about the size of those segments of the checkpoint on top of the decoded state (about 0.8 MB for bench J's
  200 skills and 1,800 screens).
* **A long-lived reader keeps a handle on the checkpoint it opened** until each faculty is decoded, so a writer's fold
  renames a new checkpoint over a file still open. Linux allows it; on Windows `std::fs::rename` replaces an open file
  only with POSIX rename semantics (Windows 10 1607 and later): PC check NXDB-PC-10.
* **Single writer**: one process writes at a time (5 s wait); readers need no lock. An `nxdb mcp --allow-write` server holds
  the lock only while a tool runs, also when the tool failed, so the command line and other servers can write between its
  calls. After a failed write the next call reads the body from the disk again. A program that uses
  the library and keeps a `Body` open for writing still keeps the lock until it drops it.
* **Picture radius** is a runtime setting (`set_radius`, default 6), never journaled; a replay does not depend on it.
* **Lease tokens on the command line** (`task finish --token`) are visible to other processes of the same user while
  the command runs; the token only finishes one step, and the MCP tools (58.4) will take it in the request body.
* Time travel stops at the last `trim`, and so do `body fork` (`history_trimmed`) and `body verify --head`: a head
  from before it is not found.
* **A copy of a body holds what the body holds**: task texts, file bytes for undo, and the payloads of the file journal.
  Look at it before you hand it to someone; there is no option that leaves parts out. Undoing the same file step in both
  bodies does not work: the second one finds another file than it wrote and refuses.

* **Accessibility counts need a newer reader (NXDB-58.W7)**: a body that has recorded a tree sighting with this
  code carries `a11y` in that record and in the state; `nxdb` builds from before 2026-12-22 refuse the unknown field
  (they fail closed, they do not drop it). Upgrade readers before writers, as for any body format step. Counts
  exist only for screens seen as trees since this code; older states show under `states` but not `states_counted`
  until they are seen again. The counts say what the accessibility tree reports, not what a person experiences: an
  app that labels a control with a useless name ("button1") counts as labelled.

## 7. Troubleshooting

| Message | Cause | Fix |
|---|---|---|
| `another process is writing this body` | a writer holds `body.lock` for more than 5 s | Wait and try again; readers (`status`, `plan`, `verify`) need no lock. An `nxdb mcp --allow-write` server from before 2026-12-26 keeps the lock until it ends: update it or stop it |
| `journal record N does not match its hash` / `does not continue the chain` | a whole line was changed, removed or inserted | The body was tampered with or damaged: restore it from a copy or a catalog member; never edit the journal |
| `the body journal is shorter than its checkpoint says (damaged)` | the journal was truncated below the folded offset | Restore from a copy |
| `the body checkpoint does not equal a replay of the journal` | a checkpoint that disagrees with the journal | Restore; or, if the journal verifies, remove nothing and ask before rebuilding |
| `body_damaged: ...` | a checkpoint chunk of the faculty a call needed does not match its hash, its segment does not decode, or a journal-tail record breaks its rules (other faculties still answer) | Run `nxdb body verify` to see what; restore from a copy or a catalog member |
| `body_poisoned: open it again` | a journal write or sync failed (disk full, I/O error) | Fix the drive, open the body again (the last good record stands) |
| `journal_full: run nxdb body trim` | the journal reached 4 GiB | `nxdb body trim` (drops history before now) |
| `history_trimmed` | the moment is before the last trim | Use a later moment |
| `fork_inside_source` | the new folder of `body fork` lies inside the body | Choose a folder outside it |
| `body_needs: this body uses <name>, ...` | a newer nxdb wrote it | Open it with a newer nxdb; the body is not damaged |
| `not_ready`, `bad_lease`, `cycle`, `cross_app`, `label_taken`, ... | a faculty rule refused the call (same codes as nexus-embodb) | See the call's documentation in `body.rs` |

## 8. Test evidence

* `cargo test --release -p nxdb` (2026-12-13): `body::tests` (10: reopen + verify, torn tail ignored then cut, a
  changed byte refused, fold / trim / history at a moment equal to a replay, a forged checkpoint refused, lease hash
  only and one writer, no screen text in any file, refused writes leave no record, unknown op fields refused),
  `tests/body_faculties.rs` (18: every nexus-embodb atlas and ledger test mirrored, plus a kill test that cuts the
  journal at every byte of the last record and checks open, repair and verify), `catalog::tests::
  an_embodied_body_is_a_member_and_its_new_records_show_as_changes`.
* Side by side with nexus-embodb (`scripts/bench/body_vs_embodb`, same inputs, same process, same drive):
  [research/nxdb58-body-wave1.md](../research/nxdb58-body-wave1.md).
* Accessibility counts (NXDB-58.W7 / ENW-30, 2026-12-22): `body_atlas::tests::a11y_counts_from_structure` and
  `a11y_records_are_bounded`, `tests/body_faculties.rs::a11y_counts_per_screen_state` (ids unchanged by the flag,
  kept reachability, a fix shows, journal bytes of a repeat unchanged, reopen and fold keep the answer),
  `tests/mcp_body.rs` (`atlas_a11y`); `cargo test -p nxdb`: lib 502 passed, every suite green.
* Copy at a moment (NXDB-87, 2026-12-26): `body_fork::tests` (4) copy 12 random bodies (folded, trimmed, cut back) at
  random moments, compare each copy with the time-travel view, verify its chain, let the copy go on and check that no
  file of the source changed; others cover a damaged journal (nothing stays behind), a folder inside the source, a
  link as the new folder and damaged undo bytes. Needs list (NXDB-93): `body::tests`.
* Skills (NXDB-58.5): `tests/body_skills.rs` (15 since NXDB-70) and `body::tests::older_checkpoints_still_open_and_the_next_fold_writes_the_current_format`;
  bench J: [research/nxdb58-skills.md](../research/nxdb58-skills.md).
* Competence (NXDB-58.10): `tests/body_competence.rs` (5); bench K:
  [research/nxdb58-competence.md](../research/nxdb58-competence.md).
* Tail index (NXDB-58.11d): `body::tests::{a_tail_index_answers_as_a_replay_of_the_whole_tail,
  a_bad_tail_index_never_changes_an_answer, the_tail_index_follows_the_writer}` and three `body_trails::tests`;
  bench L A/B: [research/nxdb58-trails.md](../research/nxdb58-trails.md#nxdb-5811d-an-indexed-tail-2026-12-13).
* Fast open (NXDB-58.5b): `body::tests::open_decodes_a_faculty_only_when_it_is_used`,
  `a_damaged_segment_fails_only_where_it_is_used_and_every_time`, `a_fold_that_copies_unused_faculties_equals_a_decoded_fold`,
  `tail_records_wait_for_their_faculty_and_equal_an_eager_replay`, `a_tail_record_that_breaks_a_rule_fails_where_it_is_used`,
  `a_tail_of_big_records_folds_before_the_record_count`; benches J, K and the 1k wave-1 workload:
  [research/nxdb58-fast-open.md](../research/nxdb58-fast-open.md).
* Keyed blocks and fold at close (NXDB-58.5c): `body_kb::tests` (2), `body::tests::one_domain_is_read_from_its_block_and_equals_a_full_decode`,
  `a_damaged_block_fails_only_the_domains_it_holds`, `a_v4_competence_checkpoint_opens_and_folds_into_keyed_blocks`,
  `every_operation_tag_names_its_faculty`, `tail_records_written_another_way_read_the_same`,
  `a_writer_folds_when_it_closes`; benches J, K (3 seeds), default 1k and 10k:
  [research/nxdb58-keyed-blocks.md](../research/nxdb58-keyed-blocks.md).
* Two-end plans (NXDB-58.1c): `body_atlas::tests::{numbered_plans_match_the_string_plan_dense_sparse_and_after_reload,
  two_end_plans_keep_the_one_end_route_on_a_tie_heavy_tree, a_plan_stopped_by_the_pop_bound_is_a_real_route_or_none}`
  (a plain two-end search fails the first two); bench B_plan at 1k and 10k, 3 seeds, against main:
  [research/nxdb58-two-end-plan.md](../research/nxdb58-two-end-plan.md).
* Journal lines v2 (NXDB-58.0b): `body::tests::{a_line_v2_hash_has_one_spelling,
  journal_lines_v2_chain_as_v1_and_both_read}` plus every chain, kill and history test; benches M, N, K, L and the
  1k workload against main: [research/nxdb58-journal-bytes.md](../research/nxdb58-journal-bytes.md).
* Write p99 (NXDB-58.5e): `body::tests::{keyed_reads_through_the_tail_index_equal_a_replay,
  a_keyed_tail_entry_that_breaks_its_rules_is_not_used, the_cheapest_read_sets_the_fold_rule,
  a_tail_of_whole_read_records_folds_later_than_one_with_a_keyed_record, a_bad_tail_index_never_changes_an_answer,
  the_tail_index_follows_the_writer}`; benches K, M, N, L and O (3 seeds, against main and with the index off):
  [research/nxdb58-write-p99.md](../research/nxdb58-write-p99.md).
* Cheaper folds (NXDB-58.5d): `body::tests::{the_cheapest_read_sets_the_fold_rule,
  a_tail_of_whole_read_records_folds_later_than_one_with_a_keyed_record,
  a_fold_copies_the_encoding_of_a_faculty_that_did_not_change}`; benches J (median of 7 reopens, worst live tail),
  default 1k and 10k, K, L, M, N: [research/nxdb58-folds.md](../research/nxdb58-folds.md).

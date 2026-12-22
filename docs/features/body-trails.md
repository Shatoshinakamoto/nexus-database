# Associative trails on the body (NXDB-58.11)

## 1. Overview

Trails are the agent's associative memory, after Vannevar Bush's Memex (1945): "what else was in play when I last
worked on this?" They are EMB-11 of nexus-embodb carried into NXDB (owner ask 2026-12-13 09:32Z, plan section 2.16),
with the same rules, limits, tool names and answers.

* **Learned links.** Every item the agent touches in a working session (a code symbol, a screen state, a task, a
  passage, a URL, a file, a skill, a sound) is linked to the session's last 16 distinct items, nearer ones more
  strongly (`1 / (1 + distance)`). Links strengthen on every co-touch and fade with a 14-day half-life.
* **Recall.** The strongest associates of an item now, optionally of one kind, at most 100.
* **Named trails.** An ordered path with a title and a note per step ("how the login bug was tracked down"), saved
  and read back, and found from any item on it.
* **Forget.** An item is removed everywhere: links, trail steps, session windows.

What NXDB changes:

* Every touch, session end, saved trail and forget is one record of the body's hash-chained journal
  ([embodied-body.md](embodied-body.md)): it verifies with the rest of the body and can be read as of any moment
  (`recall --at`: "what was linked to this last week?").
* Session windows are part of the state, so a session continues across a restart (embodb keeps them in memory and
  starts every session empty after a restart).
* Strengths are fixed point (1.0 = 2^32) and decay uses integer arithmetic, so a replay on any machine gives the same
  bits and `verify` passes on a body copied between platforms (an `f64` `powf` may differ in its last bit).
* Past the caps NXDB keeps working: past 1,024 sessions the least recently touched one goes (embodb refuses a new
  session); past 1,000,000 links the weakest pairs, aged to the time of the touch, go down to 900,000 in one pass,
  both directions together (embodb deletes the lowest stored strengths, undecayed, one direction at a time).
* `forget` also clears the item from session windows (embodb would link it again on the next touch).

## 2. How it works

```mermaid
flowchart LR
  A[agent / MCP client] -->|trail_touch session item| C[check: name, reference]
  C -->|refused: nothing written| A
  C -->|trail_touch op| J[body journal]
  J --> W[session window: last 16 items]
  W --> L["links a<->b: old x 2^(-age/14d) + 1/(1+distance)"]
  A -->|trail_save / trail_forget| J
  L -->|recall item now| R[strongest first, by kind, <= 100]
  J -->|fold| K["checkpoint trails/kb<br/>one block per item / session / trail"]
  K -->|reopen + recall| R
```

* State: links `a -> b -> (strength Q32, at_ms)`, stored both ways with the same value; open sessions (window and
  last touch time); named trails; an index item -> trails through it.
* A touch at `at`: the item moves to the end of its session's window (at most 16 distinct items); for each other item
  at distance `d` (0 = touched just before) both directions get `decay(old, at - old_at) + 1/(1+d)`. Decay is
  `2^(-dt / 14 days)` in Q62, raised by squaring; 0 past 64 half-lives.
* Recall at `now`: each link aged to `now`, strongest first, ties by item name, filtered by kind, cut to the limit.
* Checkpoint segment `trails/kb` (format `nxdb-embodied-v6`): keyed blocks with one entry per item (`i:<item>`: its
  links and the trails through it), per open session (`s:<name>`), per trail (`t:<name>`) and the counts (`#`). After
  a reopen, `recall` reads only the item's block and replays the waiting journal-tail trails records for that item;
  `trails_through` and `trail_get` read their blocks the same way. Layout and checks:
  [files/nxdb-embodied.md](../files/nxdb-embodied.md).
* Ending a session (NXDB-58.11c): the window is dropped at once and the `trail_end` record waits in the writer's
  memory until the next record, which writes both in one write and one sync (also a fold, `close`, drop or
  `Body::flush_ends`; at most 64 wait). Readers in other processes see the end then. `Body::set_durable_ends(true)`
  writes each end at once (about 100 us).
* Tail index `body.tail` (NXDB-58.11d): a writer tracks which links, sessions and trails changed since its last fold
  and, every 2 KiB of journal and at close, writes them as keyed blocks to `body.tail`, bound to the checkpoint and to
  the last record they cover. A reader that finds a valid one scans only the journal after that record, and a keyed
  read takes the index's entry over the checkpoint's before it replays those few records, so a reopen no longer pays
  for up to about 100 waiting touches. The file is a cache: missing, stale or damaged means the whole tail is scanned,
  with the same answers. Turn it off for a writer with `Body::set_tail_index(false)`.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Hostile references, names, titles or notes (from a model, a screen or a page) | Reference kinds allow-listed (`symbol state task passage url file skill sound`), references and notes printable and <= 1 KiB, titles <= 256 bytes, names 1..64 of `A-Z a-z 0-9 . _ -`; checked before anything is written and again on every replay and checkpoint read | CWE-20 |
| A `url:` item used to reach a network | Items are data only: never fetched, opened or run | CWE-918 |
| A secret in a `url:` item, kept and shown to a model later | A link with a password, token, key or signature is refused when it is touched or saved (`link_secret`, the message names the parameter only); items recorded earlier stay readable | CWE-522, CWE-598 |
| Memory or disk exhaustion | A touch links at most 16 items; <= 1,000,000 links (weakest dropped), <= 1,024 sessions (least recent dropped), <= 10,000 trails of <= 200 steps; recall <= 100; one journal record <= 32 KiB | CWE-400, CWE-770 |
| Overflow | Fixed-point products in u128 (both factors < 2^64), saturating sums and ages | CWE-190 |
| Forged or edited history, forged checkpoint | Hash-chained journal (every tail record chain- and SHA-256-checked at open); checkpoint blocks each SHA-256-checked against an index that is itself checked against a manifest attribute covered by the partition root; a full decode refuses links not stored both ways, wrong counts or a trails-through index that disagrees with the trails; a keyed read checks every key of the block it reads and the shape of the value; `verify` recomputes the index attribute and replays every record | NIST SI-7, AU-10, CWE-345 |
| A tail record read without a parse | Only a touch in the exact form this code writes (no escapes, no control characters, canonical integer) is read from its text, which equals the parse (tested); any other form is parsed. Records a read does not use are skipped by exact leading tag and checked at decode and by `verify` | CWE-20, CWE-345 |
| A wrong, stale or swapped tail index (NXDB-58.11d) | `body.tail` is used only when its SHA-256 header checks, it names the checkpoint just read (root, sequence, journal length), and the record it names lies at its offset on the journal with its sequence, time and hash; each block is hashed under the header's index hash when read; a merged entry must pass the checkpoint entry's checks; any failure falls back to a full tail scan. Records the index skips are chain- and hash-checked whenever anything else reads them (other faculties, a full decode, a fold, `verify`), and `verify` compares the index with a replay byte for byte. Written only after the record it names is synced, never by a poisoned writer; created new and owner-only; links refused | NIST SI-7, CWE-345, CWE-367, CWE-59, CWE-732 |
| A model rewriting the agent's memory | Over MCP `trail_touch` and `trail_save` exist only with `--allow-write`; a read-only server offers `trail_recall` and `trail_get` | NIST AC-6, OWASP LLM06 |
| Leaking internals in errors | Allow-listed codes only (`bad_ref`, `link_secret`, `bad_name`, `bad_trail`, `too_many_trails`, `unknown_trail`, `record_too_large`) | CWE-209 |
| A recall taken as an instruction | Associates and notes are data an agent reads; they grant nothing | OWASP LLM01 |

## 4. How to use it

```sh
nxdb body trail touch ~/agent-body work symbol:src/parse.rs:parse_header   # note what is being worked on
nxdb body trail touch ~/agent-body work file:docs/format.md
nxdb body trail recall ~/agent-body symbol:src/parse.rs:parse_header       # {associates, trails}
nxdb body trail recall ~/agent-body symbol:src/parse.rs:parse_header --kind file --limit 5
nxdb body trail recall ~/agent-body file:docs/format.md --at 2026-12-01T00:00:00Z   # what was linked then
nxdb body trail save ~/agent-body login-bug "How the login bug was found" steps.json
nxdb body trail get ~/agent-body login-bug
nxdb body trail end ~/agent-body work                                      # forget the window; links stay
nxdb body trail forget ~/agent-body url:https://example.org/old            # everywhere
```

`steps.json` is an array of `{"item": ref, "note": text}` (`note` optional, nothing else allowed), at most 1 MiB.

MCP (`nxdb mcp --body ~/agent-body [--allow-write]`), same as embodb: `trail_recall {item, kind?, limit?}` ->
`{associates: [{item, strength}], trails: [{name, title}]}` (10 associates unless asked), `trail_get {name}` ->
`{title, steps: [{item, note}]}`, `trail_touch {session, item}` (write) -> `{touched: true}`, `trail_save {name,
title, steps}` (write) -> `{saved: true}`. From Rust: `Body::{trail_touch, trail_touch_at, trail_end, trail_save,
trail_forget, trail_recall, trail_recall_at, trail_get, trails_through}` and `body.trails()`.

## 5. Dependencies

No new dependency: `serde` / `serde_json` as pinned in `crates/nxdb/Cargo.toml` (OSV check 2026-12-12, clean).

## 6. Limitations and known risks

* One journal record is at most 32 KiB, so a saved trail must encode within it (`record_too_large` otherwise; about
  200 steps of 100-byte references with short notes fit). embodb takes up to 200 steps of 1 KiB references with
  1 KiB notes.
* Strengths are fixed point: they differ from embodb's `f64` by at most about 1e-9, and an exact `f64` tie can come
  out as a near-tie (so two equally strong associates may swap). Measured on 1,500 recalls: same order on every one
  ([research](../research/nxdb58-trails.md)).
* A keyed read after a reopen checks the shape of what it reads; the cross-entry checks (links stored both ways,
  counts, the trails-through index) run when the faculty is decoded and in `verify`.
* Items, titles and notes are stored in clear text (owner-only files): keep secrets out of them (a `url:` item keeps
  its query string).
* Reopen with a live journal tail (a writer still open, records not folded yet) costs about 0.47 us per tail record
  at open (its chain link and SHA-256) plus about 0.22 us per waiting touch on the first recall. Since NXDB-58.11b
  (paged keyed blocks, a cheaper open) a reopen is 30-50 us after a fold and 50-98 us live, under embodb's 62-110 on 5
  of 6 runs; since NXDB-58.11d (tail index) a reopen with nearly a fold's worth of records (about 100) is 47-76 us
  (median 51 / 49 / 76 over 15 runs) against embodb's 60 / 74 / 85 (106-127 without the index). The index costs the
  writer about 155 us every 2 KiB of journal (touch p90 316-348 us instead of 199-238; p50 and p99 level). Since
  NXDB-58.11c ending a session takes 8.8-9.6 us p50 (was 120-130; embodb 3 us, whose windows are lost at restart):
  the end is written with the next record, so a crash can lose ends made since the last write (their windows stay
  open; the next touch extends them), and readers in other processes see an end with the next record. Numbers:
  [research](../research/nxdb58-trails.md).

## 7. Troubleshooting

| Code | Cause | Fix |
|---|---|---|
| `bad_ref` | not `kind:rest`, an unknown kind, longer than 1 KiB or a control character | Use `symbol:`, `state:`, `task:`, `passage:`, `url:`, `file:`, `skill:`, `sound:` |
| `link_secret` | a `url:` item with a password, token, key or signature in it | Give the link without that part; change the secret if others could see it |
| `bad_name` | session or trail name outside 1..64 of `A-Z a-z 0-9 . _ -` | Rename |
| `bad_trail` | empty or over-long title, no steps or more than 200, empty or over-long note | Shorten |
| `too_many_trails` | 10,000 trails already | Replace or forget old ones |
| `unknown_trail` | no trail of that name (or all its steps were forgotten) | Check `trail_recall`'s `trails` list |
| `record_too_large` | the trail encodes past 32 KiB | Fewer or shorter steps and notes |
| `read_only` | the body was opened read-only (or the MCP server lacks `--allow-write`) | Write through a writer |

## 8. Test evidence

* `cargo test -p nxdb` (2026-12-13): `body_trails::tests` (fixed-point decay against the half-life, checks and caps,
  the 1,000,000-link cap dropping the oldest pairs, hostile checkpoint entries, forget, keyed replay giving up near a
  cap), `body::tests::trails_recall_as_embodb_and_survive_a_reopen` (embodb's `associative_recall_and_trails` on a
  body, across fold and reopen), `body::tests::keyed_trail_reads_equal_the_decoded_faculty` (random touches, ends,
  forgets and saves, folded and live tails: every keyed answer equals the decoded faculty),
  `body::tests::keyed_block_hashes_catch_changed_bytes`, `body::tests::touch_text_equals_the_parse`,
  `body_kb::tests` (KB2 round trip, KB1 still read, block-hash and index tampering, entries kept alone; NXDB-58.11b
  KB4: `paged_blocks_round_trip_and_read_one_key`, `paged_alone_keys_sit_alone`, `paged_hostile_bytes_are_refused`,
  `malformed_pages_are_refused`), `body::tests::a_v8_body_with_flat_keyed_blocks_still_reads_and_folds_to_paged_blocks`,
  `body::tests::word_newline_search_equals_the_byte_search`,
  `tests/body_trails.rs` (embodb's MCP trails flow, read-only server, CLI), `tests/mcp_body.rs` (31 tools). 249 nxdb
  tests pass; clippy `-D warnings` clean; Windows type check of the body files passes.
* NXDB-58.11c: `body::tests::a_session_end_is_written_with_the_next_record` (order and time kept, a second end
  refused at once, no tail index or checkpoint ahead of the journal, fold / close / drop / `flush_ends` write ends,
  at most 64 wait, durable ends, an end cut off the journal leaves the window open and the next touch extends it).
* NXDB-58.11d tail index: `body_trails::tests::{the_tail_index_over_the_checkpoint_is_the_state_now,
  past_the_change_cap_there_is_no_tail_index, tail_index_entries_are_checked_and_merged}`,
  `body::tests::{a_tail_index_answers_as_a_replay_of_the_whole_tail, a_bad_tail_index_never_changes_an_answer,
  the_tail_index_follows_the_writer}`; bench L A/B with `--no-tail-index`:
  [research](../research/nxdb58-trails.md#nxdb-5811d-an-indexed-tail-2026-12-13),
  [data](../research/data/nxdb58/trails-58.11d.json).
* Bench L against nexus-embodb, 3 seeds: 1,500/1,500 recalls in the same order, all `trails_through`, forgets and
  reopens equal: [research/nxdb58-trails.md](../research/nxdb58-trails.md),
  [data](../research/data/nxdb58/trails-58.11.json).

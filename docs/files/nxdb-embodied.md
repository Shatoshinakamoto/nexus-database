# Body folder: `body.nxdbp`, `body-<seq>.journal`, `base-<seq>.nxdbp`, `body.tail`, `code-before/`, `body.lock` (`nxdb-embodied-v12`, NXDB-58.0)

Also: the code index partition and its `.log` (`nxdb-codegraph-v2`, NXDB-58.3b; `v1` still read), at the end of
this page.

**What:** the files of one embodied body: every faculty of an agent (wave 1: screen atlas, task ledger, the code
graph's edit journal, the skill library, the competence ledger, the associative trails, the learned waits and the
done criteria) in one hash-chained
journal plus a checkpoint. **Written by:** `nxdb body` and `nxdb::body::Body`
(`crates/nxdb/src/body.rs`). **Read by:** the same, `nxdb db` (catalog members of kind `embodied`), later the
runtime's embodied backend and the MCP body tools (NXDB-58.4). Feature page:
[features/embodied-body.md](../features/embodied-body.md).

## Folder

| Path | What | Written |
|---|---|---|
| `body.nxdbp` | latest checkpoint: an ordinary partition ([format](nxdb-partition-format.md)), chunk size 64 KiB since NXDB-58.5c (256 KiB before; readers take it from the manifest) | by `fold`: automatic every 20,000 records, or when the journal tail reaches, whichever is larger, 10 KiB or a 48th of this file (16 KiB or a 32nd before NXDB-58.0b: the same number of records in lines v1) while the body holds data of a keyed faculty (competence, trails, waits, done: a keyed segment of another length than an empty body's, or a keyed record in the tail; NXDB-58.5c) that a reader would still replay the tail for (trails data, the tail index off, or a keyed faculty with tail records the writer does not track; NXDB-58.5e), else 32 KiB or a 16th when the tail has a skill record, else (atlas, ledger, code edits only) 64 KiB or an eighth (NXDB-58.5d; the 58.5b rule), at most 1 MiB when the body holds keyed data that the [tail index](#tail-index-bodytail-nxdb-5811d) covers (NXDB-58.5e: [why](../research/nxdb58-write-p99.md)); and when a writer closes with a tail of at least 4 KiB or a 64th of this file (NXDB-58.5c, as SQLite checkpoints its log at the last close; never with auto-fold 0); and by `trim`. Temp file + atomic rename |
| `body-<20 digits>.journal` | the journal; the number is the base sequence (the record just before its first line; `00000000000000000000` until the first `trim`) | one line per change, appended and `fdatasync`-ed; since NXDB-58.11c a trails `trail_end` is applied at once and appended (in its place, with its own time) in the same write as the next record, or by a fold, `close`, drop or `Body::flush_ends` (at most 64 wait); `Body::set_durable_ends(true)` writes it at once |
| `base-<20 digits>.nxdbp` | the state at the base sequence (same layout as `body.nxdbp`); only after a `trim` | by `trim` |
| `body.tail` | the tail index (NXDB-58.11d, [below](#tail-index-bodytail-nxdb-5811d)): a cache of what the journal records after the checkpoint changed in the keyed faculties (the trails; competence, waits and done since NXDB-58.5e), bound to the checkpoint and to the last record it covers, so a reader skips replaying them; never needed (missing, stale or damaged = the whole tail is scanned); not listed in catalogs | by a writer every 2 KiB of journal (or a 32nd of the last index, whichever is larger) and at close; temp `.body.tail.tmp-w` (created new) + rename, not synced; removed by `fold`, `trim` and `set_tail_index(false)` |
| `code-before/<20 digits>.before` | the bytes code edit `<id>` replaced (the whole file before the edit), for its undo; checked against `before_len` / `before_sha` before use | by `nxdb code replace` (temp `.<name>.tmp-<pid>` + rename); oldest dropped past the undo budget (64 MiB); files no edit names are removed by the next writer |
| `body.lock` | empty file holding the OS advisory writer lock; not listed in catalogs | created by the first writer |

Unix: the folder is created 0700 and every file 0600. Windows: owner-only, non-inherited ACLs (`winacl.rs`). Links and
special files are refused. Since NXDB-58.11b the checkpoint and journal are opened with `O_NOFOLLOW | O_NONBLOCK` on
Unix and the opened handle is checked to be a regular file (`fstat`), so the check and the use are the same file (no
window between a path check and the open, CWE-367; a FIFO cannot block the open); other platforms check the path
first, as before. A writer removes journals and bases the checkpoint does not name, and its own temp files, left by a
crash (exact name patterns only).

## Checkpoint attributes

| Attribute | Type | Meaning |
|---|---|---|
| `body_format` | string | `nxdb-embodied-v12` (written since NXDB-58.33c: the v11 segments; a checkpoint with under 1 MiB of segment data is written with partition attribute `segment_align` = `64` and a tight manifest reserve, [partition format](nxdb-partition-format.md#segment-alignment-segment_align-nxdb-5833c-2026-12-19)); `-v11` since NXDB-58.0c (the v10 segments plus `records/kb`, the store faculty); `-v10` since NXDB-58.0b ( the v9 segments; its writers write journal lines v2, [below](#journal-line)); `-v9` since NXDB-58.11b (the v8 segments, with the keyed ones as KB4; v8 since NXDB-58.32, v7 since NXDB-58.30, v6 since NXDB-58.11, v5 since NXDB-58.5c); `-v8` .. `-v1` are still read (see the segment rule below; the next fold writes the current format) |
| `seq` | decimal | sequence of the last record folded in |
| `head` | 64 hex | `h` of that record (the genesis head for 0) |
| `t` | decimal | its time, Unix ms |
| `journal_len` | decimal | bytes of the journal folded in (where the tail starts) |
| `base_seq`, `base_head`, `base_t` | decimal, 64 hex, decimal | where the journal starts: the record before its first line; 0 / genesis / 0 until a `trim` |

Genesis head = SHA-256(`NXDB-BODY-V1\0genesis`) in lower-case hex. Decimals are canonical (no sign, no leading zero).

Segments (kind `table`): `atlas/json` = `{"states": {id: state}, "edges": [edge]}`, `ledger/json` =
`{id: task}`, `code/json` = `{id: edit}` (since v2), `skills/json` = `{name: skill}` (since v3), `competence/json` =
`{domain: [[ok, weight, at], ...]}` (v4 only), `competence/kb` = the same map as keyed blocks (since v5, below),
`trails/kb` = the trails faculty as keyed blocks (since v6, below), `waits/kb` = the learned waits as keyed blocks
(since v7, below), `done/kb` = the done criteria as keyed blocks (since v8, below), `records/kb` = the store faculty as keyed blocks, key `<kind>\n<key>`, value the entry's canonical JSON text (since v11, NXDB-58.0c; read whole, not by key); strict JSON (unknown keys refused), at most 1 GiB each.

Each store's kinds and value layouts are on its feature page. NXDB-67 (2026-12-22) adds kind `gap`: key
`<app>|<intent>` (app 1..64 of `A-Z a-z 0-9 . _ : -`, intent one word of the skill intent menu; neither can hold
`|`), value `[no_skill, no_route, diverged, gave_up, first_ms, last_ms]` (four counts, then the first and last note
in ms since 1970; all non-negative, `first_ms <= last_ms`, else `damaged_gap`), at most 4,096 rows
([body-gaps](../features/body-gaps.md)). It is one more kind inside the existing `records/kb` segment and the
existing `rec` journal record, so the body format stays `nxdb-embodied-v12` and builds from before NXDB-67 open
such a body unchanged (they carry the rows without reading them).

**Segment rule:** a checkpoint of format vN holds exactly the segments whose span covers vN (v1: atlas, ledger; v2:
+ code; v3: + skills; v4: + `competence/json`; v5: `competence/kb` instead of `competence/json`; v6: + `trails/kb`; v7: + `waits/kb`; v8: + `done/kb`; v9 and v10: the same segments as v8; v11: + `records/kb`).
The magic of each keyed segment says how its blocks are laid out (KB1, KB2 or KB4), so a v8 checkpoint whose keyed
segments are KB2 reads as before; a v9 writer writes KB4.
A missing one, or
one from another version, is refused (a v2 checkpoint carrying `skills/json` is damage, not an upgrade). Faculties a
version does not have start empty.

**Keyed blocks (`competence/kb` NXDB-58.5c, `trails/kb` NXDB-58.11, `waits/kb` NXDB-58.30, `done/kb` NXDB-58.32,
`crates/nxdb/src/body_kb.rs`):** one key's value (one competence domain, one trails item, one wait edge, one task
type's rules) can be read without decoding the others.

| Part | Bytes | Meaning |
|---|---|---|
| magic | 8 | `NXDBKB4\n` (KB4, written since NXDB-58.11b, its layout below); `NXDBKB2\n` (KB2, NXDB-58.11) and `NXDBKB1\n` (KB1, NXDB-58.5c) are still read |
| `N`, `K` | u32 LE each | blocks, then bytes of all first keys |
| index | N x 56 (KB1: N x 24) | per block: u64 LE start, u64 LE end (offsets in the segment), u32 LE key offset, u32 LE key length (in the key area), and in KB2 the block's SHA-256 (32 bytes) |
| keys | K | each block's first key, UTF-8, back to back |
| blocks | rest | each a compact JSON object `{key: value, ...}` (competence: `{domain: [[ok, weight, at], ...]}`), keys ascending, filled to about 4 KiB (one key may fill a block alone; the trails counts `#` always sit alone) |

**Index attribute (KB2):** the segment's manifest entry carries `kb_index_sha256` = lowercase hex SHA-256 of header +
index + keys. Segment attributes are part of the segment leaf, so the partition root covers it. A keyed read checks
the index bytes against the attribute once, then each block it reads against that block's SHA-256 in the index, and
reads only those bytes (`LazySegment::read_unverified`, never used without that check). `verify` recomputes the
attribute from the segment and refuses a mismatch. KB1 segments have no attribute and are read through their 64 KiB
chunks (each chunk SHA-checked against the manifest), as before.

Checks on read (all refused as `body_damaged`): the index against its attribute (KB2), spans contiguous from the end of
the key area to the segment end, key offsets contiguous, keys valid UTF-8 and strictly ascending, at most as many
blocks as the faculty has keys (competence 10,000 blocks and 128-byte keys; trails 3,011,025 blocks and 1,026-byte
keys), each block's bytes against its index hash (KB2), each block's first key equal to its index key and its last key
below the next block's first key. A one-key read (NXDB-58.11) decodes only that key's value and skips the others
unbuilt, but still checks every key of the block: strictly ascending (no duplicate can hide a value) and inside the
block's range. The value read gets the same checks as a full decode (`check_checkpoint_domain`; the trails entry checks
below). A full decode checks every block hash too.

**KB4: paged keyed blocks (NXDB-58.11b, written by v9 for `competence/kb`, `trails/kb`, `waits/kb`, `done/kb`).**
With a flat KB2 index, the first keyed read after an open hashed the whole index (about 15 KB for a 600 KB trails
segment, 14 us). KB4 puts the block index behind a top index of pages, so that read hashes the top (a few hundred
bytes), one page and one block:

| Part | Bytes | Meaning |
|---|---|---|
| magic | 8 | `NXDBKB4\n` |
| `P`, `K` | u32 LE each | pages, then bytes of all page first keys |
| top index | P x 56 | per page: u64 LE start, u64 LE end (relative to the start of the pages area), u32 LE key offset, u32 LE key length, the page's SHA-256 |
| top keys | K | each page's first key (= its first block's first key), UTF-8, back to back |
| pages | sum of page lengths | the pages, back to back (the spans above tile this area exactly) |
| blocks | rest | the blocks, back to back, in key order; each block is a KB3 block (`u32 n`, n x (u32 key length, u32 value length), the keys, then the compact JSON values), filled to about 2 KiB (one key may fill a block alone; the trails counts `#` always sit alone) |

A page is `u32 n | u32 k | n x 56 (u64 start, u64 end relative to the blocks area, u32 key offset, u32 key length,
the block's SHA-256) | k key bytes` and lists up to 32 blocks (the writer fills every page but the last). An empty map
is a KB4 segment with no page.

**Index attribute (KB4):** `kb_index_sha256` = SHA-256 of header + top index + top keys. Checks on read (refused as
`body_damaged`): the top against the attribute; top spans contiguous from 0 and inside the segment, top keys UTF-8,
strictly ascending; each page, on first use, against its SHA-256 in the top, then exactly `8 + n x 56 + k` bytes long,
1 <= n <= 1,024 and k <= n x the faculty's longest key before any allocation, block spans contiguous, non-empty and
inside the blocks area, key offsets contiguous, keys 1..longest-key bytes of UTF-8, strictly ascending, the first equal
to the page's top key and the last below the next page's first key; each block against its SHA-256 in its page, its
KB3 key table tiling the block exactly with keys ascending, the first equal to the block's key and the last below the
next block's first key (the next page's first key for a page's last block). A whole decode also checks that the blocks
of all pages tile the blocks area in page order to the segment end and that the faculty's block cap holds over all
pages. Prefix and key-set reads (used only by the code index, KB3) refuse a KB4 segment.

**Trails keys (`trails/kb`, v6, `crates/nxdb/src/body_trails.rs`):**

| Key | Value | Checks |
|---|---|---|
| `#` | `{"m": {"links": n, "sessions": n}}`: link count (each direction) and open sessions; sorts first and sits in a block of its own (about 50 bytes), read by every keyed recall after a waiting touch | `links` <= 1,000,000, `sessions` <= 1,024; equal to what the entries hold (full decode) |
| `i:<item>` | `{"l": {other: [strength_q32, at_ms], ...}, "x": [trail names]}`, either part optional, not both absent | item a valid reference (below); links non-empty, never to itself, each other a valid reference; strength fixed point (1.0 = 2^32, u64), `at_ms` i64; `x` sorted, unique, valid names. Full decode: every link stored both ways with the same value, `x` equal to the trails that hold the item |
| `s:<session>` | `{"s": {"last": at_ms, "items": [refs]}}`: an open session's window, oldest first | name valid; 1..16 distinct valid references |
| `t:<name>` | `{"t": {"title": t, "created_ms": t, "steps": [{"item": ref, "note"?: text}]}}` | as a save: title 1..256 printable bytes, 1..200 steps, notes 1..1024 printable bytes |

References are `kind:rest` with kind in `symbol state task passage url file skill sound`, at most 1 KiB, no control
characters; names 1..64 of `A-Z a-z 0-9 . _ -`. Unknown fields refused. At most 1,000,000 links, 1,024 sessions and
10,000 trails.

**Keyed trails reads (NXDB-58.11):** before the trails faculty is decoded, `recall` reads the item's block and replays
the waiting journal-tail trails records for that one item (a touch written in this code's exact form,
`{"k":"trail_touch","session":"<s>","item":"<i>","at":<n>}` with no escapes, is read from its text without a parse;
any other form is parsed, so the result is the same): touches and ends against the windows of the sessions they
name (read from their `s:` blocks first), forgets, with the same fixed-point arithmetic, so the answer equals a full
decode. If a waiting touch could pass the session or link cap (counts from `#` plus an upper bound of what the tail
adds), the faculty is decoded instead, because what a cap drops depends on every link. `trails_through` reads the
item's `x` list and each listed trail's block (which must hold the item), with waiting saves and forgets applied;
`trail_get` reads one `t:` block and applies them. Cross-entry checks (both directions, counts, the `x` index) run when
the faculty is decoded and in `verify`.

**Waits keys (`waits/kb`, v7, `crates/nxdb/src/body_waits.rs`):** key `<app>\n<edge>` (app 1..128 bytes, edge
1..256 bytes, no control characters, so the newline is unambiguous), value `[ms, ...]`: 1..64 settle times of
1..10,000 ms, oldest first. At most 100,000 keys. A keyed `wait_recommend` reads the key's block and applies the
waiting `wait_observe` records for that edge; a record whose text starts `{"k":"wait_observe","app":"<a>","edge":"<e>"`
with no escapes and names another edge is skipped (serde refuses a second `app`, `edge` or `k`, so such a text that
parses names that edge); any other form is parsed. Skipped records are checked when the faculty is decoded and by
`verify`.

**Done keys (`done/kb`, v8, `crates/nxdb/src/body_done.rs`):** key = task type (1..64 of `A-Z a-z 0-9 . _ : -`),
value = its spec `{"task_type": <the key>, "rules": [rule, ...]}` with 1..32 rules, each one of
`{"kind": "file_hash_present", "expected_sha256": null | 64 hex}`, `{"kind": "command_exit_zero"}`,
`{"kind": "setting_readback", "key": 1..128 printable bytes, "expected_value": null | 1..1024 printable bytes}`,
`{"kind": "receipt_present"}`, `{"kind": "custom_bool", "field": 1..64 printable bytes}` (nexus-embodb's JSON;
unknown fields refused) and, NXDB only (NXDB-58.W5), `{"kind": "witnessed", "keys": [1..16 Ed25519 keys], "min": 1..3}`.
The format version did not change for it: a build that does not know the rule refuses the spec (fail closed). At most 1,000 keys. A keyed `done_check` (and the type lookup of `task_add` / a checked
finish) reads the key's block and applies the waiting `done_register` records for that type (the last wins); a record
whose text starts `{"k":"done_register","spec":{"task_type":"<t>"` with no escapes and names another type is
skipped (serde refuses a second `k`, `spec` or `task_type`); any other form is parsed. Skipped records are checked when
the faculty is decoded and by `verify`.

**Reading (NXDB-58.5b, 58.5c):** an open checks the attributes, the segment rule and each segment's size, and keeps one
handle on the file; a segment's chunks are read and SHA-checked against the manifest, and the segment decoded, only
when its faculty is first used (a damaged chunk is `body_damaged` on every use of that faculty, never an empty one).
Every journal-tail record is chain- and hash-checked at open; its operation text then waits for its faculty, up to
1 MiB of lines per faculty, and is parsed and applied when that faculty is first used (NXDB-58.5c: the open no
longer parses tail records). The faculty is read from the leading tag when the text starts `{"k":"<tag>"` with no
escapes (as this code writes it); any other valid form is parsed at open to find it, and a parsed record must belong
to the faculty it waited for. A competence read of one domain (`competence assess`) reads only its block plus the tail
records naming that domain (records whose text starts `{"k":"competence_record","domain":"<other>"` without escapes
are skipped; every other form is parsed), so it never decodes the faculty. A fold copies the checked
bytes of a faculty that was never decoded and has no tail records (current format only), so they must already be the
encoding the faculty would write (sorted maps, no spaces): `verify` decodes every segment of both sides and compares
encodings. Since NXDB-58.5d a writer also keeps, in memory, the bytes its last fold wrote for each faculty it had
decoded and copies them at the next fold while no record of that faculty was applied since (any applied record drops
them first, even one that then fails); they are the same bytes a fresh encoding gives (sorted maps), which `verify`
checks the same way.

| Atlas state key | Type | Meaning |
|---|---|---|
| (map key) | 32 hex | state id: first 32 hex of SHA-256(`NEXUS-ATLAS-TREE-V1\0<app>\0<canonical tree>`) or (`NEXUS-ATLAS-PIX-V1\0<app>\0<16 hex hash>`), as nexus-embodb |
| `app` | string | 1..64 of `A-Z a-z 0-9 . _ - :` |
| `source` | string | `tree` or `pixels` |
| `dhash` | u64 | picture hash (present exactly for `pixels`) |
| `nodes` | u64 | tree nodes (0 for pictures) |
| `label` | string | optional, printable, at most 128 bytes, unique per app |
| `seen`, `first_ms`, `last_ms` | u64 | sightings and times |
| `a11y` | `[u32; 4]` | optional (NXDB-58.W7, 2026-12-22): `[controls, unlabeled, unreachable, reach_reported]` of the last tree sighting that reported them; only for `tree` states, `unlabeled <= controls`, `reach_reported <= controls`, `unreachable <= reach_reported`, `controls` at most 20,000; absent in older states, which read unchanged |

| Atlas edge key | Type | Meaning |
|---|---|---|
| `from`, `to` | 32 hex | states (same app unless the action is `open`) |
| `action` | string | `kind\|target`; kind in `click, double_click, right_click, type, key, scroll, open, wait`; target at most 256 bytes, no `\|`, no control characters |
| `ok`, `fail`, `last_ms` | u64 | outcome counts and time |
| `peer` | bool | counts from a peer pack (dropped by the first local try; never re-shared); absent = false |

| Ledger task key | Type | Meaning |
|---|---|---|
| (map key) | u64 | task id, from 1, in creation order |
| `parent` | u64 | optional, an earlier task |
| `title` | string | 1..512 bytes, no control characters except tab / newline |
| `check` | string | optional, at most 2 KiB |
| `status` | string | `pending`, `running`, `done`, `failed` |
| `attempts`, `max_attempts` | u32 | tries so far; 1..20 allowed |
| `lease`, `lease_until` | 32 hex, u64 | present exactly while `running`: the lease id (hash of the token, never the token) and expiry |
| `result` | string | optional, at most 8 KiB |
| `created_ms`, `updated_ms` | u64 | times |
| `needs` | array of u64 | tasks it waits on; absent = none |
| `done_type` | string | optional (v8): the task type whose rules a finish as done must meet; absent = untyped |

| Code edit key | Type | Meaning |
|---|---|---|
| (map key) | u64 | edit id, from 1, in order |
| `root` | 16 hex | root id: first 16 hex of SHA-256(`NXDB-CODE-ROOT-V1\0<canonical root path>`); the path itself is never stored |
| `path` | string | file under the root, `/`-separated, relative, no `..` or `:` |
| `handle` | string | the symbol replaced (`path:Parent::name`, `#n` for duplicates), printable, at most 2 KiB |
| `before_sha`, `after_sha` | 64 hex | SHA-256 of the whole file before and after the edit |
| `before_len` | u64 | size of the file before (= size of its `code-before` file), at most 2 MiB |
| `at_ms` | u64 | time |
| `undone` | bool | the edit was undone |

| Skill key (v3) | Type | Meaning |
|---|---|---|
| (map key) | string | skill name, 1..64 of `A-Z a-z 0-9 . _ -` |
| `app` | string | the app of `start_state` |
| `start_state`, `goal_state` | 32 hex | precondition and postcondition screens (known to the atlas) |
| `steps` | array, 1..64 | `{expect_from, action: {kind, target}, expect_to, param}`: the steps chain from `start_state` to `goal_state` through known states; action allow-listed as atlas edges; `param` (or `null`) only on a `type` step and one of `params` |
| `params` | array of strings, <= 16 | parameter names (`text_1`, ... for compiled skills), unique, same character rule as names; the text itself is never stored |
| `ok`, `fail` | u64 | whole runs that reached the goal / diverged or were aborted |
| `created_ms`, `updated_ms` | u64 | times |
| `peer` | bool | imported from a peer pack (never re-shared, EMB-15); absent = false |

At most 10,000 skills. Open runs (and the text they type) are memory only and never written.

| Competence entry (v4 `competence/json`; v5 the same inside each block) | Type | Meaning |
|---|---|---|
| (map key) | string | domain, 1..128 bytes of `A-Z a-z 0-9 . _ : / -`, with a `:` that is not the first byte |
| value | array of `[ok, weight, at]` | outcomes in recording order: bool, whole weight 1..1000, Unix ms (i64); 1..100,000 per domain |

At most 10,000 domains and 5,000,000 outcomes per body.

## Tail index `body.tail` (NXDB-58.11d)

**What:** a reader that opens while a writer runs (or after a writer closed without a fold) used to chain-check,
hash and replay every journal record after the checkpoint, about 0.7 us each: up to about 100 trail touches
(16 KiB of lines v1, 10 KiB of lines v2) before the writer folds. The tail index holds what those records changed in the trails, as KB4 keyed
blocks, so a keyed trails read takes one entry from it over the checkpoint's and replays only the records after the
one it names (at most about 2 KiB of lines v1, 1.25 KiB of lines v2: about 12 trail touches). Since NXDB-58.5e it also holds what those records changed in
competence, waits and done, so a writer of those faculties folds at the looser whole-file rule (at most 1 MiB of tail,
[why](../research/nxdb58-write-p99.md)) without a reader of one domain, edge or task type paying for the longer tail.
It is a cache: without it, or with one that is stale, torn, damaged or of another body, a reader scans the whole tail
as before, with the same answers.

**Written:** by a writer after a commit (so never before the record it names is synced), once at least 1.25 KiB of
journal (2 KiB before NXDB-58.0b), or a 48th of the last index's block bytes (a 32nd before) when that is larger, were written since its last index, and at
close when no fold is due. Only while the body holds keyed data (in the checkpoint or the tail), the tail is within
1 MiB and the blocks within 64 MiB. The blocks cover each keyed faculty with tail records that the writer has decoded
and whose every change since the checkpoint it tracked (at most 32,768 changed keys per faculty: trail pairs, sessions
and trails; competence domains; wait edges; done types; past that the faculty is left out until the next fold, and its
readers scan the tail). A tail with no keyed record gets an index that covers nothing: a keyed reader still skips the
tail with it. Written to `.body.tail.tmp-w` (`create_new`, 0600 / owner-only ACL), then
renamed over the old file; not synced (a file torn or lost by a crash fails its checks and is ignored). On Unix the
old file is removed just before the rename: a rename over an existing file makes ext4 write the new file out at once
(its `auto_da_alloc` guard), which cost about 10 times the rest of the write here (110-176 vs 14 us); a reader that
opens in between finds no index and scans the tail. On Windows the rename replaces the file directly; if it fails (a
reader holding the old file without delete sharing), the old index stays, still valid for its record, and the writer
tries again after the next interval (PC check NXDB-PC-10). Removed by a fold, a `trim` and
`Body::set_tail_index(false)`.

| Bytes | Field | Meaning |
|---|---|---|
| 0..8 | magic | `NXDBTI1\n` |
| 8..40 | root | the manifest root of the checkpoint it extends |
| 40..48 | `ckpt_seq` | u64 LE: that checkpoint's sequence |
| 48..56 | `ckpt_len` | u64 LE: that checkpoint's `journal_len` |
| 56..64 | `seq` | u64 LE: the last record covered (S) |
| 64..72 | `start` | u64 LE: the journal offset where record S starts |
| 72..80 | `end` | u64 LE: the journal offset just after record S |
| 80..88 | `t` | u64 LE: record S's time |
| 88..120 | `prev` | record S's `prev` (the hash of the record before it) |
| 120..152 | `head` | record S's `h` |
| 152 | `facs` | one bit per faculty with records in (checkpoint, S] (bit numbers of `faculty_of`; bit 5 = trails) |
| 153 | `covered` | faculties whose changes the blocks hold: keyed faculties only (bit 4 competence, 5 trails, 6 waits, 7 done), each also set in `facs`; may be 0 (NXDB-58.5e; a 58.11d writer wrote exactly bit 5, and a 58.11d reader ignores any other value) |
| 154 | `facs` high | faculty bits 8.. (bit 8 = the store faculty, NXDB-58.0c); 0 when the index names no such faculty, so an older reader (which requires 154..160 zero) ignores an index that names one |
| 155..160 | zero | must be 0 |
| 160..168 | `kb_len` | u64 LE: bytes of keyed blocks after the header (the rest of the file) |
| 168..200 | `kb_sha` | the blocks' KB4 index hash (as `kb_index_sha256`) |
| 200..232 | header hash | SHA-256(`NXDB-BODY-TAIL-V1\0` + bytes 0..200) |

**Blocks** (KB4, laid out as `trails/kb`): one entry per key the tail changed in a covered faculty; a key it did not
change is read from the checkpoint. Trails entries are the same bytes as a 58.11d writer's.

| Key | Value |
|---|---|
| `#` | `{"m": {"links": n, "sessions": n}}`: the counts after record S |
| `i:<item>` | `{"l": {other: [strength_q32, at_ms] or null, ...}, "x": [trail names]}`: the links set (or removed: `null`) since the checkpoint, and the item's trail names after S when they changed (`[]` = none); either part optional |
| `s:<session>` | `{"s": {"last": at_ms, "items": [refs]}}`: the window after S, or `{}` (ended or dropped) |
| `t:<name>` | `{"t": {...}}`: the trail after S, or `{}` (forgotten) |
| `C:<domain>` | `[[ok, weight, at_ms], ...]`: the domain's newest min(n, kept) outcomes after S, n = outcomes recorded in the tail (NXDB-58.5e); the reader appends them to the checkpoint's and keeps the newest 100,000, as a replay does |
| `W:<app>\n<edge>` | `[ms, ...]`: the edge's newest min(n, kept) samples after S, n = observations in the tail; appended, newest 64 kept |
| `D:<type>` | the type's done rule after S, as in `done/kb` (replaces the checkpoint's) |

Unknown fields are refused, and the merged entry must pass the checkpoint entry's checks (an outcome, sample list or
rule that breaks a rule of its faculty, or a rule filed under another type, is not used); a read that fails either
falls back to the plain path (whole tail).

**Checks before use** (any failure: the file is ignored and the whole tail is scanned): the header hash, magic and zero
bytes; `root`, `ckpt_seq` and `ckpt_len` equal to the checkpoint just read; `seq` after it; `start` at or after
`ckpt_len`; `end` after `start` by at most one record (32 KiB) and inside the journal; `ckpt_len..end` within 1 MiB; `t`
not before the checkpoint's; `facs` not 0 and `covered` only keyed faculties also set in `facs`; `kb_len` at most 64 MiB and equal to the file length
minus 232. The journal is then read from `start` with `prev` as the chain link: record S must lie exactly at
`start..end` with the header's `seq`, `t` and `h`, and later records chain on as usual. Each block is hashed under
`kb_sha` when first read. A link or special file at the path is refused (`body_damaged`, CWE-59), as at every body
path.

**What still reads the skipped records:** a read of a faculty the index does not cover (atlas, ledger, code, skills,
or a keyed one left out), a full decode of any faculty, a fold and `verify` read `ckpt_len..start` once, chain- and hash-checked, ending on S with S's hash; a break there is
`body_damaged`.

**`verify`** reports `tail_index`: `none` (no file); `ok` (its blocks, `covered` and `facs` equal a replay of the
journal through S, byte for byte, for the faculties it covers); `unused` (stale, torn, of another checkpoint, or S not on the journal: readers ignore it); `damaged`
(the header checks but a block does not: readers drop it when they reach that block). An index whose hashes all check
but whose blocks or `facs` differ from the replay fails `verify` ("the body tail index does not equal a replay of the
journal").

## Journal line

```
<seq> <t> <h> <op json>\n            line v2 (written since NXDB-58.0b, format v10)
<seq> <t> <prev> <h> <op json>\n     line v1 (written before; still read)
```

* `seq`: base + 1, base + 2, ... (canonical decimal); `t`: Unix ms, never smaller than the line before;
  `prev`: `h` of the line before (or `base_head`), as 64 lower-case hex; `h` = SHA-256(`NXDB-BODY-V1\0` +
  `<seq> <t> <prev> <op json>`), spelt in a v2 line as 43 characters of unpadded base64url (RFC 4648 section 5:
  `A-Z a-z 0-9 - _`, the last character's two spare bits zero) and in a v1 line as 64 lower-case hex.
* A v2 line does not write `prev`: it is the hash of the line before, which the reader already holds (the chain
  is checked as before, since `h` covers `prev`). Both spellings hash the same text, so v1 and v2 lines chain
  into each other and may be mixed in one journal (a v9 body's journal goes on in v2 when a v10 writer opens it).
  A reader tells them apart by the third field: 43 characters = v2, otherwise v1 (64 hex). About 85 bytes less
  per record (a `wait_observe` line: about 136 bytes instead of 222; [research](../research/nxdb58-journal-bytes.md)).
* Hashes are reported (`status`, `history`, checkpoint and tail-index attributes) as 64 hex either way.
* A line is at most 32 KiB; the journal at most 4 GiB.
* A final line without `\n` is an unfinished write (ignored; cut by the next writer). Since NXDB-58.11c a
  `trail_end` waits in the writer's memory until the next write, so readers see it then, and a crash before that loses
  it (and only it: a checkpoint or tail index is written only after the ends are on the journal); that session's
  window then stays open and the next touch extends it, where embodb forgets every window at restart. Any other line that does not
  parse, chain or hash is damage: the body does not open and `verify` fails.

| `op.k` | Fields | Faculty rule applied on write and on every replay |
|---|---|---|
| `atlas_state` | `id, app, source, dhash?, nodes`, optional `a11y` (NXDB-58.W7, 2026-12-22: `[controls, unlabeled, unreachable, reach_reported]`, written only when the state is new or the numbers changed; absent in older records, whose bytes are unchanged) | new state or one more sighting; id shape, app allow-list, source matches `dhash`, caps; `a11y` only with `tree`, `controls <= nodes`, parts never above the whole; a record without `a11y` keeps the state's stored numbers |
| `atlas_edge` | `from, action, to, ok` | both states known, same app unless `open`, action allow-list; a peer edge's counts reset first |
| `atlas_label` | `id, label` | state known, label printable and free in its app |
| `atlas_peer` | `states?, edges?` | NXDB-58.14 part of a verified peer pack ([feature](../features/body-pack.md)): each state well-formed (id shape, app, source with its hash, nodes <= 20,000, label printable <= 128) and, when already known, of the same app and source (left as it is); new states get `seen = 0`; a label only where the state has none and the name is free; each edge's action canonical, counts not negative, both states known and in one app unless `open`; a known edge keeps its counts, a new one is marked peer with counts capped at 3. A record holds at most ~28 KiB of rows (a large pack is several records) |
| `task_add` | `id, parent?, title, check?, max_attempts, done_type?` | `id` = next id; parent open; text bounds; `done_type` a valid type (v8; registration is checked when written, not on replay, so rules replaced later do not break history) |
| `task_dep` | `task, needs` | both known, not itself, not an ancestor, no cycle (inherited dependencies included) |
| `task_start` | `id, lease, until` | ready leaf; `lease` 32 hex; lease length 1 s..24 h |
| `task_finish` | `id, lease, ok, result` | running, the lease id matches; done / retry / failed; parents finish; refused with `ok` for a task with a `done_type` (v8: such a task is done only by `task_finish_checked`) |
| `task_finish_checked` | `id, lease, task_type, satisfied, evidence, result` | as `task_finish` with `ok`; `task_type` equal to the task's `done_type` when it has one; `satisfied` 1..32 rule labels; `evidence` a JSON object (as text, at most 16 KiB) of only the proof fields the rules read; `result` at most 8 KiB (writers write `verified <labels>`) (v8) |
| `task_recover` | `ids, now` | every id running with a lease that expired before `now` |
| `code_edit` | `id, root, path, handle, before_sha, after_sha, before_len` | `id` = next edit id; hash shapes; path relative and confined; handle printable; `before_len` <= 2 MiB (v2) |
| `code_undo` | `id` | edit known and not undone (v2) |
| `skill_add` | `name, app, start_state, goal_state, steps, params, peer`, optional `intent` (ENW-29, 2026-12-22; absent in older records, whose bytes are unchanged) | `intent`, when present, one of the 14 remote-hands intent words; name free and valid, under 10,000 skills, steps / params caps, `app` = the start state's app, steps chain through states the atlas knows, actions allow-listed, `param` only on `type` steps (v3) |
| `skill_count` | `name, ok` | skill known; one more whole run that succeeded (`ok: true`) or failed (v3) |
| `skill_forget` | `name` | skill known; removed (history keeps it) (v3) |
| `competence_record` | `domain, ok, weight, at` | domain valid; weight 1..1000; a new domain only under 10,000 domains; under 5,000,000 outcomes unless the domain is at its 100,000 cap (then its oldest outcome is dropped) (v4) |
| `trail_touch` | `session, item, at` | name and reference valid; links `item` to the session's last 16 distinct items (`1 / (1 + distance)` each, added to the old strength aged to `at` with a 14-day half-life, fixed point); a new session past 1,024 drops the least recently touched one; past 1,000,000 links the weakest (aged to `at`) go down to 900,000 (v6) |
| `trail_end` | `session` | name valid; the session's window is dropped (links stay) (v6) |
| `trail_save` | `name, title, steps` | trail rules above; a new name only under 10,000 trails; `created_ms` = the record time (v6) |
| `trail_forget` | `item` | reference valid; its links (both ways), its steps (a trail left empty goes) and its place in every window removed (v6) |
| `wait_observe` | `app, edge, ms` | app and edge valid; `ms` 1..10,000 (writers clamp before writing); a new edge only under 100,000 edges; the edge keeps its last 64 (v7) |
| `done_register` | `spec` | spec valid (done keys above); a new type only under 1,000 types; sets or replaces the type's rules (v8) |

Unknown `k` values and unknown fields are refused.

`verify` also checks every `code-before` file an edit names: present files must match `before_len` and `before_sha`
(a mismatch fails verify); missing ones are counted as expired (dropped under the budget, their undo answers
`undo_expired`).

## Code index partition and log (`nxdb-codegraph-v1`, NXDB-58.3)

v1 below is still read (decoded whole) and rewritten as v2 by the next `index`; v2 follows it.

Where `nxdb code ... --index FILE` points (any path the owner picks; not inside the body). The index is derived data:
deleting it only means the next `nxdb code index` rebuilds it. A file that is there already is replaced only when it is empty
or its partition manifest names a `code_format` of this program.

| Path | What | Written |
|---|---|---|
| `FILE` | partition, chunk size 256 KiB; attributes `code_format` = `nxdb-codegraph-v1`, `root_id` (16 hex, as above); one segment `files/json` (kind `table`, at most 1 GiB) = JSON array of file entries | by `index`, and by folding the log when it passes 64 MiB; temp file + atomic rename |
| `FILE.log` | one line per file re-indexed since the partition: `<sha256 of json> <json>\n` | appended after every edit, undo or changed-file read |

File entry (strict JSON): `path` (relative, `/`-separated), `file` (`{sha256, size, lang}`, or `null` = the file left
the index), `symbols` (array of symbols: `handle, path, name, kind, parent, start_line, end_line, start_byte,
end_byte, sha256`), `refs` (array of `[name, line]`). Loading: the partition is chunk-verified and must carry the
right `code_format` and `root_id` (else `bad_store`); the log is replayed in order and stops at the first line whose
hash, JSON or path is bad (a torn or damaged tail costs only a re-index of those files on their next read). Owner-only
permissions as the body.

### Code index `nxdb-codegraph-v2` (NXDB-58.3b, written now)

Same `FILE` / `FILE.log` pair (plus `FILE.delta` since NXDB-58.3c, below); the log is unchanged (file entries as
above). The partition (chunk size 256 KiB) has attributes `code_format` = `nxdb-codegraph-v2`, `root_id`, the counts
`code_files`, `code_symbols`, `code_refs` (decimal; files <= 50,000, references <= 200,000, else `bad_store`), since
NXDB-58.3c `code_gen` (the base's generation: 32 hex from 16 CSPRNG bytes, new at every write of the base; a base
without it is read, but no delta is written over it until it is written again), and four segments of kind `table`, each a
keyed-blocks segment KB3 (`crates/nxdb/src/body_kb.rs`) with its `kb_index_sha256` attribute:

| Segment | Key | Value (compact JSON) |
|---|---|---|
| `outline/kb` | `path:` | file record `{"file":{sha256,size,lang},"symbols":N,"refs":N}` |
| `outline/kb` | a handle `path:Parent::name[#n]` | `[position in the file's outline, name, kind, parent or null, start_line, end_line, start_byte, end_byte, sha256]` (handle and path come from the key) |
| `defs/kb` | a name (1..=256 bytes, no NUL) | `{"pages":P,"items":[...]}`, up to 64 items `[handle, kind, parent, start_line, end_line, start_byte, end_byte, sha256]` (name from the key, path from the handle) |
| `defs/kb` | name + NUL + page number (5 digits) | pages 1..P: arrays of the same items |
| `uses/kb` | a name / name + NUL + page | as `defs/kb`, items `[path, line]`, 512 per page, sorted |
| `refs/kb` | a path | the file's references `[[name, line], ...]` (read only to rebuild the whole index) |

KB3 layout: magic `NXDBKB3\n`, u32 block count, u32 key bytes, per block (u64 start, u64 end, u32 key offset, u32
key length, SHA-256 of the block), the blocks' first keys, then the blocks, each `u32 n | n x (u32 key length, u32
value length) | the n keys | the n values` (little-endian, keys ascending). Blocks are filled to 8 KiB; in
`outline/kb` a file's keys stay in one block when they fit one (a file larger than a block starts a new block and is
split). Reading: the manifest must verify and carry the right `code_format`, `root_id` and counts; a block index is
used only if its SHA-256 matches `kb_index_sha256`, a block only if its SHA-256 matches its index entry; keys must be
UTF-8, strictly increasing and inside their block's range and a key table must tile its block exactly (else
`index_damaged`). An index with a key longer than 4,096 bytes is written as v1.

### Code index delta `nxdb-codegraph-delta-v1` (NXDB-58.3c)

| Path | What | Written |
|---|---|---|
| `FILE.log` | as above; since NXDB-58.3c a v2 store folds it away once it passes 512 KiB (`LOG_FOLD_BYTES`; a runtime setting `set_log_fold_bytes`, never stored) | appended after every edit, undo or changed-file read; removed by a fold |
| `FILE.delta` | partition (chunk size 256 KiB) holding the files changed since the base was written | by a fold: temp file + atomic rename, owner-only, then the log is removed; removed when a new base is written |

Attributes: `code_format` = `nxdb-codegraph-delta-v1`, `root_id` (as the base), `base_gen` (the base's `code_gen`
it was written over), since NXDB-58.3d `delta_gen` (32 hex from the CSPRNG, new at every fold) and the counts `code_files`, `code_symbols`, `code_refs` of base and delta together. Segments
(kind `table`; the `/kb` ones KB3 with `kb_index_sha256`):

| Segment | Key | Value |
|---|---|---|
| `outline/kb` | as the base's | as the base's (the delta's files only) |
| `defs/kb` | name + NUL + path | that file's definitions of the name: an array of the base's `defs/kb` items |
| `uses/kb` | name + NUL + path | that file's lines using the name, sorted |
| `refs/kb` | a path | as the base's |
| `hidden/kb` | a name | `0`: a name the base's versions of the delta's paths define (their base `defs/kb` items may be hidden) |
| `paths/json` | (whole segment, at most 64 MiB) | JSON array of every path the delta holds, sorted, distinct, each a safe relative path (at most 50,000); a path without an `outline/kb` file record left the index |

Reading: the delta is used only if it is a regular file (a link: `bad_store`), verifies, and carries
`code_format`, `root_id` and a `base_gen` equal to the base's `code_gen`; a delta whose format, root or generation
does not match is ignored (a crash after a new base was written and before the delta was removed); a delta that does
not verify or whose path list is malformed makes the store unusable (`index_damaged` / `bad_store` until `index`
rebuilds the store and removes the delta). Answers: the base's keys of files outside the delta and the log, the
delta's keys of files outside the log, and the log. A definition of a name in `hidden/kb` (or defined by the base
version of a logged file) counts only if one is found outside the delta's and the log's files.

Folding (`log` past 512 KiB): when the base has a `code_gen` (and, NXDB-58.3d, also past a quarter while the
background build is on), a new delta is written: the old delta's keys of files the log does not hold (every old block checked against its hash;
a block that loses and gains no key is written back as it is, with its hash; the others regrouped from their
stored bytes), the log's files, the paths of both and the grown `hidden/kb`; then the log is removed. When (delta
bytes + log bytes) x 4 > base bytes a new base is due: NXDB-58.3d builds it in the background (below); with the
background off, or when a new key would pass 4,096 bytes, the fold writes it from the whole index and removes the
delta and the log.

`FILE.next` (NXDB-58.3d): a new base being built by a background thread from the base and delta of the generations
named in its attributes `from_base_gen` and `from_delta_gen` (otherwise a v2 base as above, with its own new
`code_gen`). While it is built the log is not folded (up to 16 times its fold size; then the edit waits). It is
swapped in (by a later fold, `finish_background`, or when the graph is dropped) only after it verifies, belongs to
the root and names the base and delta still in use: the readers are closed, it is renamed over `FILE`, the delta is
removed and the log is replayed over it. Otherwise it is removed. A `FILE.next` found at open (a process that ended
before swapping) is removed; a link or other non-file there is `bad_store`. A crash between writing the delta and removing the log replays log lines the delta already holds: the same
entries again, the same index.

## Changing this format

A new operation or field is a new format name (`nxdb-embodied-v10`, `nxdb-codegraph-v2`); readers refuse names they
do not know (v8 readers still read v1..v7 bodies). A new journal line spelling also takes a new format name (v10
for lines v2); an older reader then refuses a v10 checkpoint, but reports a v2 line in a v9 body's journal (written
before that body's next fold) as damage: upgrade readers before writers. A segment that changes encoding gets a new name with a span in
`SEGMENTS` (`competence/json` v4 only, `competence/kb` v5 on). A faculty added later (explain, ...) adds its
operations and one checkpoint segment under a new format name: one line in `FORMATS` and one in `SEGMENTS`
(`body.rs`), with a hostile-input test, a replay test and a verify test.

## Risks of misuse

* Editing the journal by hand breaks the chain on purpose: the body will not open. Restore from a copy or a catalog
  member instead.
* The journal holds task titles, checks and results in clear text (it is owner-only, not encrypted): do not put
  secrets in task text (vault handles come with NXDB-58.17).
* `trim` drops history before now: run it only when the time travel is no longer needed.
* Trail items, titles and notes are stored in clear text (owner-only, not encrypted): an item such as
  `url:https://host/path?token=...` keeps its query string, so keep secrets out of references and notes.
* An imported skill (`skill_add` with `peer`) is checked against this atlas, but it still came from someone else:
  its steps are only offered one at a time and checked against the screen after each; an executor that acts on
  them keeps its own approvals.
* `code-before/` holds whole source files as they were before each edit: same owner-only protection as the
  journal; keep secrets out of source files the agent edits.
* Copying a body without its `code-before/` folder keeps the edit history but loses the undos (`undo_expired`).
* `body.tail` holds trail items, session windows, competence domains and outcomes, wait edges and done rules in
  clear text, as the journal does (owner-only, not encrypted).
  Its hashes are not a signature: someone who can write the body folder can write an index that checks and still
  differs from the journal, and keyed reads (trail recalls, one domain's assessment, one edge's wait, one type's
  done check) then follow it until the next fold; the same person could rewrite
  the journal and checkpoint too. `verify` catches it (the index is compared with a replay); deleting `body.tail` is
  always safe.

## Store faculty records (`rec`, NXDB-58.0c)

The smaller embodied stores (preferences, affordances, prospective triggers, receipts, vault entries, sagas, ...)
keep their entries in one faculty (`crates/nxdb/src/body_records.rs`, faculty number 8). A change is one journal
record:

```
{"k":"rec","sets":[{"kind":"<kind>","key":"<key>","v":<json>}, {"kind":"<kind>","key":"<key>"}]}
```

A set with `v` stores the value; one without removes the entry. Every set of a record applies, or none (1..128 sets; 1..64 before 2026-12-19). A put of JSON `null` is refused (it would replay as a delete).
Kinds are 1..32 bytes of `[a-z0-9_]` starting with a letter; keys 1..512 bytes without control characters; values at
most 16 KiB of JSON, stored in serde_json's canonical text; at most 500,000 entries per body. The rules are checked on
write, on replay and on checkpoint load. Each store module (`body_<kind>.rs`) documents its own kind, keys and value
shape and re-checks every value it reads.


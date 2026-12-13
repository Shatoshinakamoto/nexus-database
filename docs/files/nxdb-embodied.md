# Body folder: `body.nxdbp`, `body-<seq>.journal`, `base-<seq>.nxdbp`, `code-before/`, `body.lock` (`nxdb-embodied-v4`, NXDB-58.0)

Also: the code index partition and its `.log` (`nxdb-codegraph-v1`, NXDB-58.3), at the end of this page.

**What:** the files of one embodied body: every faculty of an agent (wave 1: screen atlas, task ledger, the code
graph's edit journal, the skill library and the competence ledger) in one hash-chained journal plus a checkpoint. **Written by:** `nxdb body` and `nxdb::body::Body`
(`crates/nxdb/src/body.rs`). **Read by:** the same, `nxdb db` (catalog members of kind `embodied`), later the
runtime's embodied backend and the MCP body tools (NXDB-58.4). Feature page:
[features/embodied-body.md](../features/embodied-body.md).

## Folder

| Path | What | Written |
|---|---|---|
| `body.nxdbp` | latest checkpoint: an ordinary partition ([format](nxdb-partition-format.md)), chunk size 256 KiB | by `fold` (automatic every 20,000 records, or when the journal tail reaches 64 KiB or an eighth of this file, whichever is larger: NXDB-58.5b) and `trim`, temp file + atomic rename |
| `body-<20 digits>.journal` | the journal; the number is the base sequence (the record just before its first line; `00000000000000000000` until the first `trim`) | one line per change, appended and `fdatasync`-ed |
| `base-<20 digits>.nxdbp` | the state at the base sequence (same layout as `body.nxdbp`); only after a `trim` | by `trim` |
| `code-before/<20 digits>.before` | the bytes code edit `<id>` replaced (the whole file before the edit), for its undo; checked against `before_len` / `before_sha` before use | by `nxdb code replace` (temp `.<name>.tmp-<pid>` + rename); oldest dropped past the undo budget (64 MiB); files no edit names are removed by the next writer |
| `body.lock` | empty file holding the OS advisory writer lock; not listed in catalogs | created by the first writer |

Unix: the folder is created 0700 and every file 0600. Windows: owner-only, non-inherited ACLs (`winacl.rs`). Links and
special files are refused. A writer removes journals and bases the checkpoint does not name, and its own temp files,
left by a crash (exact name patterns only).

## Checkpoint attributes

| Attribute | Type | Meaning |
|---|---|---|
| `body_format` | string | `nxdb-embodied-v4` (written since NXDB-58.10); `-v3`, `-v2` and `-v1` are still read (see the segment rule below; the next fold writes v4) |
| `seq` | decimal | sequence of the last record folded in |
| `head` | 64 hex | `h` of that record (the genesis head for 0) |
| `t` | decimal | its time, Unix ms |
| `journal_len` | decimal | bytes of the journal folded in (where the tail starts) |
| `base_seq`, `base_head`, `base_t` | decimal, 64 hex, decimal | where the journal starts: the record before its first line; 0 / genesis / 0 until a `trim` |

Genesis head = SHA-256(`NXDB-BODY-V1\0genesis`) in lower-case hex. Decimals are canonical (no sign, no leading zero).

Segments (kind `table`): `atlas/json` = `{"states": {id: state}, "edges": [edge]}`, `ledger/json` =
`{id: task}`, `code/json` = `{id: edit}` (since v2), `skills/json` = `{name: skill}` (since v3), `competence/json` =
`{domain: [[ok, weight, at], ...]}` (since v4); strict JSON (unknown keys refused), at most 1 GiB each.

**Segment rule:** a checkpoint of format vN holds exactly the segments brought in up to vN (v1: atlas, ledger; v2:
+ code; v3: + skills; v4: + competence). A missing one of those, or one from a later version, is refused (a v2 checkpoint carrying
`skills/json` is damage, not an upgrade). Faculties a version does not have start empty.

**Reading (NXDB-58.5b):** an open checks the attributes, the segment rule and each segment's size, and keeps one
handle on the file; a segment's chunks are read and SHA-checked against the manifest, and the segment decoded, only
when its faculty is first used (a damaged chunk is `body_damaged` on every use of that faculty, never an empty one).
Journal-tail records wait for their faculty the same way, up to 1 MiB of lines per faculty. A fold copies the checked
bytes of a faculty that was never decoded and has no tail records (current format only), so they must already be the
encoding the faculty would write (sorted maps, no spaces): `verify` decodes every segment of both sides and compares
encodings.

| Atlas state key | Type | Meaning |
|---|---|---|
| (map key) | 32 hex | state id: first 32 hex of SHA-256(`NEXUS-ATLAS-TREE-V1\0<app>\0<canonical tree>`) or (`NEXUS-ATLAS-PIX-V1\0<app>\0<16 hex hash>`), as nexus-embodb |
| `app` | string | 1..64 of `A-Z a-z 0-9 . _ - :` |
| `source` | string | `tree` or `pixels` |
| `dhash` | u64 | picture hash (present exactly for `pixels`) |
| `nodes` | u64 | tree nodes (0 for pictures) |
| `label` | string | optional, printable, at most 128 bytes, unique per app |
| `seen`, `first_ms`, `last_ms` | u64 | sightings and times |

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

| Competence entry (v4) | Type | Meaning |
|---|---|---|
| (map key) | string | domain, 1..128 bytes of `A-Z a-z 0-9 . _ : / -`, with a `:` that is not the first byte |
| value | array of `[ok, weight, at]` | outcomes in recording order: bool, whole weight 1..1000, Unix ms (i64); 1..100,000 per domain |

At most 10,000 domains and 5,000,000 outcomes per body.

## Journal line

```
<seq> <t> <prev> <h> <op json>\n
```

* `seq`: base + 1, base + 2, ... (canonical decimal); `t`: Unix ms, never smaller than the line before;
  `prev`: `h` of the line before (or `base_head`); `h` = SHA-256(`NXDB-BODY-V1\0` + `<seq> <t> <prev> <op json>`), 64
  lower-case hex.
* A line is at most 32 KiB; the journal at most 4 GiB.
* A final line without `\n` is an unfinished write (ignored; cut by the next writer). Any other line that does not
  parse, chain or hash is damage: the body does not open and `verify` fails.

| `op.k` | Fields | Faculty rule applied on write and on every replay |
|---|---|---|
| `atlas_state` | `id, app, source, dhash?, nodes` | new state or one more sighting; id shape, app allow-list, source matches `dhash`, caps |
| `atlas_edge` | `from, action, to, ok` | both states known, same app unless `open`, action allow-list; a peer edge's counts reset first |
| `atlas_label` | `id, label` | state known, label printable and free in its app |
| `task_add` | `id, parent?, title, check?, max_attempts` | `id` = next id; parent open; text bounds |
| `task_dep` | `task, needs` | both known, not itself, not an ancestor, no cycle (inherited dependencies included) |
| `task_start` | `id, lease, until` | ready leaf; `lease` 32 hex; lease length 1 s..24 h |
| `task_finish` | `id, lease, ok, result` | running, the lease id matches; done / retry / failed; parents finish |
| `task_recover` | `ids, now` | every id running with a lease that expired before `now` |
| `code_edit` | `id, root, path, handle, before_sha, after_sha, before_len` | `id` = next edit id; hash shapes; path relative and confined; handle printable; `before_len` <= 2 MiB (v2) |
| `code_undo` | `id` | edit known and not undone (v2) |
| `skill_add` | `name, app, start_state, goal_state, steps, params, peer` | name free and valid, under 10,000 skills, steps / params caps, `app` = the start state's app, steps chain through states the atlas knows, actions allow-listed, `param` only on `type` steps (v3) |
| `skill_count` | `name, ok` | skill known; one more whole run that succeeded (`ok: true`) or failed (v3) |
| `skill_forget` | `name` | skill known; removed (history keeps it) (v3) |
| `competence_record` | `domain, ok, weight, at` | domain valid; weight 1..1000; a new domain only under 10,000 domains; under 5,000,000 outcomes unless the domain is at its 100,000 cap (then its oldest outcome is dropped) (v4) |

Unknown `k` values and unknown fields are refused.

`verify` also checks every `code-before` file an edit names: present files must match `before_len` and `before_sha`
(a mismatch fails verify); missing ones are counted as expired (dropped under the budget, their undo answers
`undo_expired`).

## Code index partition and log (`nxdb-codegraph-v1`, NXDB-58.3)

Where `nxdb code ... --index FILE` points (any path the owner picks; not inside the body). The index is derived data:
deleting it only means the next `nxdb code index` rebuilds it.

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

## Changing this format

A new operation or field is a new format name (`nxdb-embodied-v5`, `nxdb-codegraph-v2`); readers refuse names they
do not know (v4 readers still read v1..v3 bodies). A faculty added later (trails, waits, ...) adds its
operations and one checkpoint segment under a new format name: one line in `FORMATS` and one in `SEGMENTS`
(`body.rs`), with a hostile-input test, a replay test and a verify test.

## Risks of misuse

* Editing the journal by hand breaks the chain on purpose: the body will not open. Restore from a copy or a catalog
  member instead.
* The journal holds task titles, checks and results in clear text (it is owner-only, not encrypted): do not put
  secrets in task text (vault handles come with NXDB-58.17).
* `trim` drops history before now: run it only when the time travel is no longer needed.
* An imported skill (`skill_add` with `peer`) is checked against this atlas, but it still came from someone else:
  its steps are only offered one at a time and checked against the screen after each; an executor that acts on
  them keeps its own approvals.
* `code-before/` holds whole source files as they were before each edit: same owner-only protection as the
  journal; keep secrets out of source files the agent edits.
* Copying a body without its `code-before/` folder keeps the edit history but loses the undos (`undo_expired`).

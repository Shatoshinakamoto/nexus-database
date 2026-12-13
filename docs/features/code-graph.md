# Code graph (NXDB-58.3, lazy index NXDB-58.3b)

## 1. Overview

The code graph lets an agent program without driving an editor and without re-reading whole files. A project root
is indexed into files, symbols (functions, methods, types, classes, modules, consts, ...) and references; the agent
outlines a file, finds a symbol, reads just that symbol, sees where a name is used (and in which symbol), and
replaces just that symbol under a SHA-256 precondition, with an atomic write and an undo. It is EMB-3 of
nexus-embodb carried into NXDB (owner ask 2026-12-13 09:32Z, plan section 2.16): the same scanners, handles, error
codes and answers, with the index kept the NXDB way and every edit journaled in the agent's body.

Languages: Rust (`.rs`), Python (`.py`), JavaScript / TypeScript (`.js .jsx .mjs .cjs .ts .tsx`), Go (`.go`).

## 2. How it works

```mermaid
flowchart LR
  T[project root] -->|walk, no links| S[codescan: clean + scan]
  S --> I[index in memory: files, symbols, references]
  I -->|index| P[code.nxdbp partition: keyed blocks]
  I -->|re-index one file| L[code.nxdbp.log line]
  A[agent] -->|outline / find / refs / callers / read| R[lazy reader: one or two checked blocks per answer]
  R --> P
  R -->|overlay| L
  A -->|replace handle sha text| E[CodeGraph::replace]
  E -->|1 keep bytes| U[body/code-before/N.before]
  E -->|2 atomic write| T
  E -->|3 code_edit record| J[body journal]
```

* **Scanners** (`crates/nxdb/src/codescan.rs`): strings and comments are blanked first (same byte offsets), then
  declarations are found per line and their extent by brace matching (Rust, JS / TS, Go) or indentation (Python).
  A copy of nexus-engine `nexus-codescan` (commit 7301dcc0c, EMB-16 JS / TS fixes included); the bench checks both
  give identical symbols on the same tree.
* **Handles** are `path:Parent::name` (plus `#n` for duplicates), stable while the code keeps its names.
* **Index** (`crates/nxdb/src/body_code.rs`): maps in memory (files, symbols per file, references per file, and
  derived lookups by handle, by name and by used name). `index` walks the root (sorted, links and build folders
  skipped), scans every file, then finds references to any defined name (definition lines excluded, at most
  200,000 rows) and writes the whole index as one partition (`--index FILE`). A file whose bytes changed is
  re-indexed on its next `read` / `replace`, and that file's entry is appended to `FILE.log` (each line carries its
  SHA-256); the log is folded into the partition when it passes 64 MiB or at the next `index`.
* **Stored index, read lazily (NXDB-58.3b, format `nxdb-codegraph-v2`)**: four keyed-block segments
  ([files/nxdb-embodied.md](../files/nxdb-embodied.md#code-index-nxdb-codegraph-v2-nxdb-583b-written-now)): `outline/kb` (each file's
  record under `path:` and its symbols under their handles, a file's keys kept in one block when they fit),
  `defs/kb` (name -> definitions, pages of 64), `uses/kb` (name -> (path, line) uses, pages of 512) and `refs/kb`
  (path -> the file's references, read only to rebuild the whole index). Blocks are KB3: a binary key table, so a
  read parses only the value it needs; symbols are compact arrays (the handle and path come from the key). Opening
  checks the manifest and reads nothing else; each segment's block index is read and checked on first use; an
  answer reads and checks one or two 8 KiB blocks. The log's entries lie over the stored blocks as an overlay. The
  whole index is decoded only for a write (`replace` / `undo` / a changed file) or `bench`: about 200 ms on the
  bench tree, once per open. An index from 58.3 (`nxdb-codegraph-v1`) still opens (decoded whole) and is written
  as v2 by the next `index`.
* **Edits** need a body (the agent's journal, [embodied-body.md](embodied-body.md)): the bytes the edit replaces are
  kept as `code-before/<id>.before` in the body folder (synced), the file is written atomically, then a `code_edit`
  record is journaled (root hash, path, handle, whole-file SHA-256 before and after, size). If the record is refused,
  the file is put back. `undo` checks the kept bytes against the journal, checks the file is exactly what the edit
  wrote, writes the bytes back and journals `code_undo`.
* **Line endings** follow the file: an all-CRLF file stays CRLF, an all-LF file stays LF.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Path tricks from a model (`..`, absolute, `C:`, UNC, NTFS streams) | relative paths only, `\` read as `/`, `:` refused, canonical path must stay under the canonical root | CWE-22, ASVS V12.3 |
| Links planted in the tree or at the index path | links never followed while indexing; edits only touch regular files; a link at the index path is refused (`bad_store`) | CWE-59 |
| Overwriting a change the agent did not see | replace needs the SHA-256 of the symbol text the agent read; the whole file is re-read just before writing; undo needs the file to be exactly what the edit wrote | CWE-367 |
| Half-written files | temp file with a random name in the same folder, created exclusively, synced, renamed; original permissions kept | CWE-377 |
| Unaudited changes | every edit and undo is a hash-chained body record; a refused record puts the file back | NIST AU-2, AU-10 |
| Tampered undo bytes | size and SHA-256 checked against the journal before an undo writes them; `nxdb body verify` checks every kept file | NIST SI-7, CWE-345 |
| Tampered, torn or swapped index | the partition manifest is verified on open and bound to its root id (a bad one, or one built for another root, is ignored and rebuilt by `index`); v2: each block index is used only if its SHA-256 matches the manifest attribute, each block only if its SHA-256 matches the index (a damaged block answers `index_damaged`; a write that meets one refuses with `index_damaged` and drops the damaged index from memory until `index` rebuilds it); a log line whose hash fails ends the log | NIST SI-7, CWE-345 |
| Hostile but well-hashed index bytes | block indexes and KB3 key tables are bounds-checked with checked arithmetic, keys must be UTF-8, strictly increasing and inside their block's range, a key table must tile its block exactly; counts come from the manifest and are checked against what the blocks hold | CWE-20, CWE-125, CWE-190, CWE-400 |
| Leaking the user's paths | the journal names the root by a salted SHA-256 (16 hex), never its path; index files 0600 / owner-only ACL | CWE-200, CWE-359, CWE-732 |
| Resource exhaustion | file <= 2 MiB, files <= 50,000, depth <= 32, replacement <= 1 MiB (checked before the CLI reads it), references <= 200,000, undo bytes <= 64 MiB per body (oldest dropped), log <= 64 MiB; v2: a segment <= 1 GiB, <= 1,048,576 blocks, keys <= 4,096 bytes, names asked 1..=256 bytes without NUL (`bad_name`), at most one checked block kept per segment | CWE-400, CWE-770 |
| Regex blow-ups | hand-written scanners, no regular expressions; JS nesting capped at 32 | CWE-1333, CWE-674 |
| Running project code | nothing is executed; file contents are data | |

## 4. How to use it

```sh
nxdb body init ~/agent-body                                  # once: the journal edits go to
nxdb code index ~/proj --index ~/proj-code.nxdbp             # build the index
nxdb code outline ~/proj src/lib.rs --index ~/proj-code.nxdbp
nxdb code find ~/proj parse_args --index ~/proj-code.nxdbp
nxdb code read ~/proj src/cli.rs:parse_args --index ~/proj-code.nxdbp   # text + symbol.sha256
nxdb code callers ~/proj parse_args --index ~/proj-code.nxdbp
nxdb code replace ~/proj src/cli.rs:parse_args --sha <sha256 from read> --text-file new.rs \
    --body ~/agent-body --index ~/proj-code.nxdbp
nxdb code edits ~/agent-body
nxdb code undo ~/proj 1 --body ~/agent-body --index ~/proj-code.nxdbp
nxdb body verify ~/agent-body                                # chain, replay, undo bytes
```

Library: `CodeGraph::open(root, Some(index_path))`, `index()`, `outline`, `find`, `read`, `refs`, `callers`,
`replace(&mut body, handle, sha, text)`, `undo(&mut body, id)`, `bench()`. All flags: [commands/nxdb.md](../commands/nxdb.md).

## 5. Dependencies

No new crate. serde 1.0.230, serde_json 1.0.157, sha2 0.10.9, ring 0.17.14 (temp names from the OS CSPRNG), all
already pinned in `crates/nxdb/Cargo.toml` and checked with OSV on 2026-12-12 (no advisories).

## 6. Limitations and known risks

* **Open is lazy since NXDB-58.3b** (one-shot open + find 310-319 us vs embodb 423-441 us on a 1,167-file,
  33,718-symbol tree, peak memory 5.8 vs 6.2-6.3 MB; [research](../research/nxdb58-code-graph.md#nxdb-583b-lazy-index)).
  Before it, open decoded the whole index (146 ms, about 91 MB).
* **The first write after an open decodes the whole index** (about 200 ms on that tree): a one-shot `replace` CLI
  call pays it, where embodb's replace needs no load (about 27 ms in all). A long-running agent pays it once. Fix
  row NXDB-58.3c (write from the stored names without decoding the rest).
* `find` and `refs` read the index as it is; a file changed outside the agent shows its new symbols after its next
  `read` / `replace` or the next `index` (as in embodb).
* References are by name (no type resolution): a common name matches every use.
* The scanner copy must be kept in step with nexus-engine `nexus-codescan` by hand.
* Undo bytes beyond 64 MiB are dropped oldest first; those edits answer `undo_expired`.
* Undo bytes are kept in clear text in the owner-only body folder: do not edit files holding secrets through an
  agent without the vault (NXDB-58.17).

## 7. Troubleshooting

| Error | Meaning | Fix |
|---|---|---|
| `bad_root` | the root is not a folder | pass the project folder |
| `bad_store` | the index path is a link or a special file | use a plain file path you own |
| `index_damaged` | a stored block or block index does not match its hash (v2) | run `nxdb code index` again (the root's files are never touched) |
| `bad_name` | the name asked of `find` / `refs` / `callers` is empty, longer than 256 bytes or holds a NUL | ask a real symbol name |
| `unknown_symbol` | the handle is not in the index (or the file changed and the symbol is gone) | `outline` / `find` again, or `index` |
| `changed_since` | the symbol or file changed since it was read | `read` again, then replace with the new hash |
| `bad_text` | empty, larger than 1 MiB, or holds NUL | send the whole new symbol text |
| `file_too_big` | the file is or would become larger than 2 MiB | edit a smaller unit |
| `undo_expired` | the kept bytes were dropped under the 64 MiB budget | restore from version control |
| `undo_damaged` | the kept bytes do not match the journal | nothing was written; run `nxdb body verify` and restore the body folder from a copy |
| `read_only` | the body was opened read-only / another writer holds it | close the other writer; the CLI opens it for writing itself |

## 8. Test evidence

`crates/nxdb/tests/body_code.rs` (12 tests: embodb's 8 mirrored plus journal, undo-byte, root, stored-index
damage and `lazy_store_answers_as_the_index_in_memory`, which compares every answer of a lazily opened index with
the index in memory before and after logged edits), unit tests `body_code::tests` (v1 stores still read, `find`
picks as the index does) and `body_kb::tests` (KB3 round trip and hostile key tables, grouped blocks, prefix reads,
the kept block), `body::tests::a_v1_checkpoint_still_opens_and_the_next_fold_writes_v2`; bench results in
[research/nxdb58-code-graph.md](../research/nxdb58-code-graph.md).

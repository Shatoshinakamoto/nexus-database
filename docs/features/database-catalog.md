# Database catalog: one root file over split files (`nxdb db`; NXDB-59)

## 1. Overview

An NXDB database is many files: each store is a router, a partition per shard, an id index, journals and logs, and a
database holds several stores (and, with NXDB-60, models). Server databases work the same way (MySQL and MariaDB keep
each InnoDB table in its own file; PostgreSQL splits tables into 1 GB files); what makes many files one database is a
small root file that names them all. In NXDB that file is the **catalog** (`catalog.nxdbp`).

The catalog lists every file of every member with its size and Merkle root or SHA-256, and each commit adds a new
**generation** that names the root of the one before it, back to the **genesis** catalog (generation 0). The genesis
root is the database's identity: a server, a replica or a peer names a database by it, and the chain shows that a
later catalog descends from it. Owner ask 2026-12-13 08:54Z (plan section 2.14).

## 2. How it works

```mermaid
flowchart TB
  G0[catalogs/g00000000.nxdbp<br/>genesis, no members] --> G1[g00000001.nxdbp<br/>prev_root = genesis root]
  G1 --> G2[g00000002.nxdbp<br/>prev_root = g1 root]
  G2 -. same bytes .- CUR[catalog.nxdbp]
  CUR --> M1[member wiki: stores/wiki<br/>router, parts, ids, journals: size + root / SHA-256]
  CUR --> M2[member learned: stores/learned]
```

* **init** creates the folder (absent or empty), `catalogs/` and the genesis catalog.
* **commit** captures each member under its store's edit lock (so no edit lands between two files of one member),
  reads every partition fully, hashes every other file, then writes the next generation and replaces
  `catalog.nxdbp` atomically. Members are added (`--add NAME=PATH`) or removed (`--remove NAME`) in the same commit;
  a commit with neither refreshes every member.
* **verify** compares today's files with a generation: `missing`, `changed` (size, root, hash, or a link where a file
  was) and `unlisted` (a file the catalog does not name: planted or left over). The quick check compares a partition's
  size and manifest only; its report says so under `not_checked`, with the number of files and bytes it did not read.
  `--full` also reads every chunk. `verify` looks at the files of one generation: the chain is `db log`, and who made
  the database is `nxdb verify catalog.nxdbp --sig`.
* **log** walks `catalogs/` from genesis: each file must verify, hold its own generation number, name the previous
  root and the genesis root; the walk stops at the first break.
* **show** prints a generation's members (files and bytes), with `--files` the whole list.

Format: [files/nxdb-catalog.md](../files/nxdb-catalog.md).

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A file is changed, swapped or removed | Size + Merkle root / SHA-256 per file; `verify` reports it (changed bytes inside a partition only with `--full`, which the quick check says); `commit` refuses a partition that does not verify | NIST SI-7, CWE-345 |
| A file is planted inside a member | `verify` lists every file the catalog does not name as `unlisted` | CWE-345 |
| History is rewritten | Each generation names the previous root; `log` stops at the first generation that does not link | NIST AU-10 |
| The current catalog is rolled back or forked | `commit` refuses when `catalog.nxdbp` differs from the newest generation file or a newer one exists | NIST AU-10 |
| A link leads out of the database | Member paths are allow-listed and relative; every folder and file is checked with `symlink_metadata`; links are refused at commit and reported at verify | CWE-22, CWE-59 |
| A torn capture during an edit | The store's edit lock is held while a member is read; unfinished writes (`.next`, temp files) stop the commit | CWE-367 |
| Two committers race | OS advisory lock on `catalog.lock` | CWE-667 |
| Crash mid-commit | Generation file published no-clobber, catalog replaced by atomic rename after a sync | CWE-459 |
| Huge or hostile catalog | 256 MiB, 4,096 members, 1,000,000 files per member, 4,000,000 in all, strict JSON | CWE-400, CWE-20 |

Origin is not proven by the catalog alone: sign it with `nxdb sign` (NXDB-10b keys) when it must be.

## 4. How to use it

```sh
nxdb db init /data/mydb --name mydb
mkdir -p /data/mydb/stores
nxdb store build corpus.jsonl /data/mydb/stores/wiki
nxdb db commit /data/mydb --add wiki=stores/wiki
nxdb store teach /data/mydb/stores/wiki --leaf notes/a --file note.txt
nxdb db commit /data/mydb                 # refresh every member: generation 2
nxdb db verify /data/mydb                 # quick: sizes, manifests, small files; see not_checked
nxdb db verify /data/mydb --full          # every byte; exit 1 when anything differs
nxdb db log /data/mydb --last 5           # exit 1 when the chain breaks
nxdb db show /data/mydb --generation 1
nxdb sign /data/mydb/catalog.nxdbp --key-dir ~/nxdb-keys --label mydb   # optional: sign the whole state
```

## 5. Dependencies

No new dependency: `serde` / `serde_json` and `sha2` as pinned in `crates/nxdb/Cargo.toml` (OSV check 2026-12-12,
clean); file locking is `std::fs::File::try_lock` (Rust 1.89, the crate's MSRV).

## 6. Limitations and known risks

* **Old generations are metadata until content-addressed snapshots land.** Store edits rewrite partition files in
  place, so an older generation's files may no longer exist; `verify --generation N` shows which. Keeping every old
  file (partitions named by root, removed only when no kept generation names them) is the next step of NXDB-59.
* Stores still open by their own folder; opening stores and models through the catalog is NXDB-64's job (the server).
* A commit reads every byte of every member (about 0.5 GB in 4.2 s on the cloud box); very large databases will want
  an incremental commit that re-reads only files whose size or modification time changed.
* `created_unix_ms` is the committing machine's clock.
* Members are stores only; models join with NXDB-60.

## 7. Troubleshooting

| Message / exit | Cause | Fix |
|---|---|---|
| `the database folder is not empty` | `init` never adopts existing files | Use a new folder |
| `member path ... is not allowed` | absolute, `..`, hidden part, more than 4 parts, or a reserved name | Put the store inside the database folder and give its relative path |
| `... is a link or not a folder` / `is a link or special file; refused` | a symbolic link in the member | Copy the files in; links are never followed |
| `... is an unfinished write` | an edit was interrupted | Run any read command on the store (it recovers), then commit again |
| `another process is editing this store` | a teach / forget is running | Commit again when it finishes |
| `catalog.nxdbp does not match its generation file` | a crash between the two writes, or a hand edit | Check `nxdb db log`, then copy the newest `catalogs/g*.nxdbp` over `catalog.nxdbp` |
| `files differ from the catalog` (exit 1) | something changed since the commit | Read the `missing` / `changed` / `unlisted` lists; commit again if the change was wanted |

## 8. Test evidence

* Unit tests (`cargo test --release -p nxdb`): `catalog::tests::genesis_commit_verify_and_log_chain`,
  `planted_changed_and_missing_files_are_reported`, `a_broken_chain_is_found_and_stops_commits`,
  `names_paths_links_and_overlaps_are_refused`, `the_quick_check_says_what_it_did_not_read`.
* Real stores, 2026-12-13 (cloud): a database with the 241,942-document DBpedia store (1,315 files) and the 2,000-page
  learned store of NXDB-38j (1,607 files), 516.7 MB in all, hard-linked into the database folder: commit 4.19 s
  (every partition read and checked, while another benchmark ran), catalog 371 KB, verify 0.05 s, `--full` 0.47 s
  (files in the page cache), log 2 generations, chain ok. A planted partition was reported `unlisted` and a removed
  one `missing`, exit 1.

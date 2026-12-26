# Store edits: teach and forget one document (`nxdb store teach / forget / compact`, NXDB-35, 38b, 38e)

## 1. Overview

catdb (nexus-engine `nexus-catdb`) can add one passage to a category and remove it again; before NXDB-35 an NXDB
store could only be rebuilt from its whole corpus. The NXDB-34 head-to-head with catdb found that gap first, so
NXDB-35 closes it without giving up what makes the NXDB format different: partitions stay immutable,
chunk-verified files with a Merkle root (they can be signed and checked one by one), and the router stays a
naive Bayes topic model plus word-pair sketches.

* **teach** adds one document to a topic (1 to 6 levels since NXDB-37, for example `Place/Stream/River`; created
  if new). The same text taught twice to one topic is stored once: the second teach writes nothing and reports
  the existing document in `duplicate_of` (catdb's rule, NXDB-37). It is found by the next
  query, by exact phrase (sketch path) and by topic.
* **forget** removes one document by id. Its text leaves the live partition file at once, its words leave the
  topic counts. Copies elsewhere are named in the report
  ([what stays readable](#what-stays-readable-after-a-forget)).
* **Exact:** topic counts are integers, so teaching a document and forgetting it leaves every routing score
  bit-identical, and the partition it touched is rewritten to the same bytes and Merkle root.
* **compact** folds the edits into `router.nxdbp` and the id index, so a store with many edits opens as fast as a
  freshly built one. Since NXDB-36 it also upgrades a store built before NXDB-36 to the v2 router (word-major,
  with the partition list and roots) even when there are no edits. Since NXDB-38i it also rewrites a v2 router
  that has no `router/word-sums` segment (written before NXDB-38i), so later opens read the word table lazily; it
  reads the whole table first with every check and compares the stored totals (a mismatch refuses the compaction).
  On a v2 store with word sums and without edits it does nothing.
* **Audited:** every teach, forget and compaction is appended to a hash-chained log (`edits-log.jsonl`) with a UTC
  time, the document id, topic, partition, new root and the text's SHA-256 (never the text); `nxdb store log`
  verifies the chain (NXDB-35b).

Measured against catdb: [research/nxdb34-vs-catdb.md](../research/nxdb34-vs-catdb.md).

NXDB-38 adds `Store::teach_with_source` (a document with a citation: a link or a file name, shown by `compose`),
used by the [research cache](research-cache.md) and [document import](document-import.md), and makes `--sliced
one-shot` the default of the teach and forget commands (one edit per process; 57 -> 31-42 ms per CLI teach on the
241k store).

NXDB-38b makes one-shot edits cheap ([research/nxdb38b-one-shot-writes.md](../research/nxdb38b-one-shot-writes.md)):

* **Edit-only open (`EditStore`)**: `EditStore::open` reads the router's topics and partition list but not the
  9.3 MB topic word table (`read_router_light`), does not list `parts/`, does not detect the drive class, and reads
  no sketch at all when no topic has more than 64 partitions. The CLI's teach, forget, research remember and
  import use it. A forget loads the word table, because it checks the topic counts before taking words away.
  `EditStore::into_store` turns the handle into a full one.
* **NXDB-38g: edited partitions are not opened.** Each edited partition's entry in the edits carries its document
  and sketch sizes, so an edit-only open takes it from the edits (as it takes unedited ones from the router list)
  and checks its root only when it reads it. Only the last journal record's partitions are opened, because only an
  edit whose publish a crash interrupted can leave a partition behind its committed root (the open finishes it from
  its `.next` file). Every taught document's 64-bit text key is kept in the edits too (`text_keys`), so a large
  topic's duplicate check takes its candidates from the sliced sketch rows (the router's state) plus the edited
  partitions holding that key, and reads no edited partition's sketch. At 2,000 remembered pages these two steps
  saved 13 ms of a remember (290 edited partitions). Edits written before 38g have no keys or sizes: their stores
  open as before until `store compact`.
* **Batches (`teach_many`)**: several documents are ONE edit: each changed partition is written once, the log
  synced once, the edits file committed once. The files, roots, ids, duplicates and edits equal those of teaching
  the documents one by one.
* **Duplicate check by hash records**: every partition written since NXDB-38b (store build and every edit) has a
  `docs/hashes` segment, one 16-byte record per document (first 8 bytes of SHA-256 of the text, line offset). A
  teach compares 8-byte keys and confirms a match by reading that one line and comparing the text byte for byte.
  Partitions without records are checked the NXDB-37 way.
* **Extended sketches**: an append ORs the new documents' word pairs into the partition's Bloom filter when the
  size for the new item count is unchanged (segment attribute `items`); the result is the file a rebuild writes.
* **Next id without the id index**: from the edits file's `ids_base` attribute, else the id index's `max_id`
  attribute, else its last record. An explicit id or a forget loads the index.
* **Atomic replace**: the edits file (and the research cache and import record files) are written as a synced temp
  file renamed over the old one with one folder sync (`PartitionWriter::create_replacing`).

NXDB-38e makes the cost of an edit stop growing with the edits before it
([research/nxdb38e-commit-journal.md](../research/nxdb38e-commit-journal.md)):

* **Append-only commit journal**: an edit appends one hash-chained record (only what it changed) to
  `edits.journal` and syncs it; that append is the commit point. `edits.nxdbp` becomes a checkpoint (format
  `nxdb-edits-v2`: the JSON head without word counts, plus a binary word count segment) that is rewritten only when
  the journal outgrows it (a fold) or by `compact`. Before, every edit rewrote the whole edits file: 593 KB after
  400 remembered pages, 26 of a remember's 38 ms.
* **Smaller learned partitions**: teach appends to a topic's partition while it holds under **64 KiB** (was
  512 KiB). Every edit rewrites its partition whole and a one-shot compose of a learned page reads and checks its
  whole partition, so both got faster (remember 11.0-11.3 vs catdb 11.9-12.2 ms; learned-page questions 38 vs
  catdb 50 ms, before 67 ms). Built partitions keep their size; taught documents go to new partitions next to them.
* `Store::edits_bytes_written` / `EditStore::edits_bytes_written`: bytes this handle wrote to the journal and
  checkpoint, used by the CLI's wear accounting.

## 2. How it works

```mermaid
flowchart TB
  T[teach leaf, text, id] --> L[edit lock + store unchanged since open?]
  F[forget id] --> L
  L --> P[read the partition, chunk-verified]
  P --> G[append + sync a hash-chained entry to edits-log.jsonl]
  G --> N[write parts/pNNNNNN.nxdbp.next: new lines + new sketch, synced]
  N --> E[append one record to edits.journal: what this edit changed; chained digest]
  E -->|fdatasync = commit| C[record committed]
  C --> R[rename .next over the partition, sync folder]
  R --> M[update the open index in RAM: counts, sketch, cache entry]
  M --> FD{journal >= 256 KiB and larger than the checkpoint's word counts?}
  FD -->|yes| FO[fold: write merged edits.nxdbp v2 atomically, remove the journal]
  O[Store::open] --> A[router counts + checkpoint + journal records replayed]
  O --> V{each edited partition has the committed root?}
  V -->|no, .next has it| RF[finish the rename: roll forward]
  V -->|no| X[refuse to open]
  K[store compact] --> KR[router.nxdbp with folded counts + edits_generation = commit]
  KR --> KI[ids.nxdbp rewritten, edits.nxdbp and edits.journal removed, sliced sketch rebuilt]
```

* **Where a taught document goes:** the topic's smallest partition while it holds under 64 KiB of documents
  (NXDB-38e; 512 KiB before; ties: lowest number), else a new partition `parts/pNNNNNN.nxdbp` with shard name
  `<topic>/nNNNNNN`. Only that one file is rewritten (copy-on-write); other partitions, their roots and signatures
  stay as they were.
* **The edits in force** (format [nxdb-store-edits.md](../files/nxdb-store-edits.md)) are the *net* change since
  the router was written: per topic the document count and word count deltas, per edited partition its base root
  and current root, ids taught and ids forgotten, a generation number and the root of the router it applies to. A
  partition back at its base root (taught then forgotten) drops out. NXDB-38e stores them as the checkpoint
  `edits.nxdbp` plus the records of `edits.journal` after it: a record holds only the entries its edit changed
  (null = entry removed) and that edit's word count changes. Open reads the checkpoint's head and replays each
  record's head. Since NXDB-38h the word count changes are stored word-major (an *edit word table* per checkpoint
  and per record) and a full open keeps them as they are: it validates them, adds their per-topic totals to the
  class totals, and a query adds a word's changes when it looks that word up (before, the open replayed every change
  into the word table overlay: 63 ms of a 128 ms one-shot compose after 2,000 remembered pages). Since NXDB-38j a
  table stores its word count and per-topic totals (`NXDBEWT2`), so a full open reads only each table's header and
  block index; a block is checked when a lookup first needs it (the checkpoint's table 64 KiB chunk by chunk
  through the handle the open verified). An edit-only open reads no word counts at all.
* **Fold:** after a commit, when the journal holds at least 256 KiB and more bytes than the checkpoint's word
  segment, the merged edits are written as a new checkpoint and the journal is removed. A word count byte is
  rewritten about twice on average, not once per later edit. The first edit by a newer nxdb also folds when the
  checkpoint or a record uses an older table format (since NXDB-38j: anything before v4 / `NXDBEWT2`).
* **The id index** (`ids.nxdbp`) maps every document id of the router's state to its partition: forget finds a
  document by reading one partition, not the store. It is bound to the router root; stores built before NXDB-35
  get one with `nxdb store index-ids`.
* **Routing during edits:** a word's counts are the router table's plus its committed changes (NXDB-38h, looked
  up per query word), or the overlay for words this process changed (`router.rs` `current`, `apply_doc`,
  `shift_word`, `refresh_models`; NXDB-36); class totals and document counts are exact. The vocabulary size used for
  smoothing (`vocab_size`) is the router table's word count and stays fixed until the next compaction (NXDB-38h;
  before, words whose count reached zero or that edits added were counted at once, which needed a lookup of every
  edited word at open). So scores equal those of a store built from the edited corpus except for that one constant;
  `store compact` recounts it. Measured after 2,000 remembered pages: known-item and plain-question contexts
  identical, topical hits 1,758 -> 1,773 of 2,000 ([research](../research/nxdb38h-lazy-edit-words.md)). Each edited
  partition gets a new sketch; with a sliced sketch file (NXDB-5c) the edited partitions' own sketches override
  their stale rows, and new partitions are tested with their own sketch. Since NXDB-38j each edit records where
  that sketch is in the file it wrote and its SHA-256: a full open reads those bytes there and uses them only when
  the hash matches (else it opens the file as before), and checks the file's root when a query reads it.
* **Compaction** writes a new v2 router with the folded word table, the partition list with every partition's
  expected root (the roots the store expects, never those of files as found), and attribute `edits_generation`,
  then the id index, removes the edits files and rebuilds the sliced sketch if there was one and edits were folded
  (`--no-slice` skips that). A store with
  edits in force refuses `store slice` and `store index-ids` until it is compacted.
* **No duplicate text in a topic** (NXDB-37): before writing, teach walks the topic's partitions. A partition with
  hash records (NXDB-38b) is checked by key; a matching key reads that line and compares the text byte for byte. A
  partition without records is taken when its word-pair sketch holds the text's first 32 word pairs (a sketch
  never misses; a partition without a sketch in RAM is always taken), and its verified documents are compared.
  A match ends the teach with `duplicate_of` set and nothing written, logged or committed. The same text in
  another topic is a new document.

Key code: `crates/nxdb/src/store_edit.rs` (`Store::teach`, `Store::forget`, `compact`, `index_ids`,
`edit_bench`, `Edits`, `Edits::commit`, `Edits::maybe_fold`, `Edits::word_tables`, `IdIndex`, NXDB-38j
`SketchRef`), `store_journal.rs` (journal file, legacy word count codec), `edit_table.rs` (NXDB-38h edit word
tables; NXDB-38j `decode_lazy`, `decode_lazy_segment`, `make_resident`), `words.rs` (`LazySrc`), `router.rs` (`apply_doc`,
`shift_word`, `add_leaf`, `push_partition`, `set_edit_words`, `current`, `merged_table`),
`store.rs` (`open_with` applies edits and rolls forward; NXDB-38h `open_parts` opens edited partitions on up to 4
threads when there are 32 or more; NXDB-38j `read_sketch_refs`), `cache.rs` (`invalidate`).

## 3. How it is secure

| Threat | Control | Where | Standard |
|---|---|---|---|
| Two writers overwrite each other's edits | OS advisory lock on `edit.lock` (`File::try_lock`, released by the OS if the holder dies; 5 s wait then refuse); an editor also refuses when the router root or edits generation changed since it opened the store. NXDB-38: a research remember or document import holds the lock across all its teaches and forgets (the thread records which store folder it holds, so a teach inside it does not wait for itself, and a lock on one store never skips locking another) | `store_edit.rs` `lock`, `lock_once`, `begin_edit` | CWE-362, CWE-367, CWE-667 |
| Unbounded citation labels (NXDB-38) | `teach_with_source`: a document's `source` is 1 to 4,096 bytes without control characters; `compose` neutralises it like the text | `store_edit.rs` `teach_with_source`, `compose.rs` `render` | CWE-20, CWE-74 |
| A crash leaves a half-applied edit | fixed order: partition `.next` synced; journal record appended and data-synced (commit; NXDB-38e, before: edits `.next` renamed); partition renamed; folder synced. On open, an edited partition whose root differs from the committed one is finished from its `.next` file if that has the right root, else the store is refused | `store_edit.rs`, `store.rs` | NIST SI-7, CWE-345, CWE-662 |
| A crash during an append (NXDB-38e) | a last record at which the file ends early, or with a 512-byte sector that was never written (zeros), was never committed (its partition was never published): it is ignored and cut by the next append. Any other last record that does not check is damage, and the store does not open | `store_journal.rs` `read`, `Journal::append` | CWE-662, NIST SI-7 |
| Changed, dropped, reordered or foreign journal records (NXDB-38e) | each record carries the SHA-256 of its head and word bytes and a digest chained from SHA-256 of the journal header, which names the base generation and Merkle root it extends: a record that does not check is refused, also when its mark or its lengths are what changed (since 2026-12-26; before, the later records were left out silently); a journal for another base is refused unless every record is already folded; generations must rise | `store_journal.rs` `read` | NIST SI-7, CWE-345, CWE-353 |
| Malformed journal or word segment (NXDB-38e) | journal <= 64 MiB, head <= 16 MiB, word blob <= 32 MiB; varints <= 10 bytes; every count checked against the bytes left before a loop; topics allow-listed, words single tokens of 1 to 1,024 bytes, strictly increasing, no zero change; record heads JSON with unknown keys refused and the merged result validated like the checkpoint | `store_journal.rs` `decode_words`, `store_edit.rs` `Edits::validate` | CWE-20, CWE-400, CWE-190, CWE-129 |
| Malformed edit word table (NXDB-38h) | `EditTable::decode` checks magic, topic count against the bytes left and the leaf cap, topic names (allow-listed, 1 to 256 bytes, strictly increasing), index length, then the whole table (block bounds, UTF-8, word order, topic positions in range, no zero count) and sums each topic's change with checked arithmetic; at open a table naming an unknown topic, or totals taking a class below zero or past u64, are refused and nothing is changed. Writes refuse changes that do not fit 32-bit zigzag counts | `edit_table.rs`, `words.rs` `load_signed`, `router.rs` `set_edit_words` | CWE-20, CWE-125, CWE-190, CWE-400 |
| A word count below zero from hash-valid but hostile edits (NXDB-38h) | the sum of a word's changes is clamped to 0..u32::MAX per topic (never wrapped), each clamp is counted (`Index::edit_word_stats`), and `store compact` refuses to fold such edits | `router.rs` `add_changes`, `current`, `merged_table` | CWE-190, CWE-682 |
| An older binary misreads the new blobs (NXDB-38h) | v3 checkpoints carry a new `edits_format`, word-major journal records the head key `word_table`; older readers refuse both (unknown format / unknown key) instead of decoding them as topic-major counts. NXDB-38j: v4 checkpoints, the `parts` key `sketch` and the `NXDBEWT2` magic are refused the same way by older readers | `store_edit.rs`, `edit_table.rs` | NIST SI-7, CWE-20 |
| A damaged edit word table block met after open (NXDB-38j) | a lazily read table checks its header, topics, block index and that the stored counts fit the index at open; a block is used only after its checkpoint chunk passed SHA-256 (or the journal record's hash) and the block passed the full table checks; a failure is sticky (`Index::word_table_error`) and makes every query surface fail closed (`router_error`, MCP `store_damaged`, compose / batch errors); fold and compaction decode the whole table and compare the stored words, pairs and totals with the computed ones | `edit_table.rs` `decode_lazy*`, `make_resident`, `words.rs` `LazySrc`, `router.rs` | NIST SI-7, CWE-20, CWE-354, CWE-636 avoided |
| A changed sketch of an edited partition (NXDB-38j) | the bytes read at the recorded place are used only when their SHA-256 equals the one in the committed edit (hash-chained journal or chunk-verified checkpoint), the length is capped before allocating, reads are positional and bounded; otherwise the file is opened, its root compared with the committed one and the sketch read through its chunk hashes (a mismatch refuses the open). The file's root is checked when its documents are read | `store.rs` `read_sketch_refs`, `open_inner` | NIST SI-7, CWE-345, CWE-400, CWE-125 |
| Damaged or tampered edits or id files | both are partition files (chunk SHA-256 + Merkle root); edits JSON is schema-checked with unknown keys refused, roots must be 64 hex digits, names allow-listed, counts checked so no count goes below zero; the id index must be sorted, unique, bound to the router root and name only existing partitions | `store_edit.rs` `Edits::validate`, `IdIndex::load` | CWE-20, CWE-191, CWE-129, CWE-345 |
| A damaged partition hides a duplicate (NXDB-37) | a candidate partition that fails its root or chunk check stops the teach with an error instead of being skipped | `store_edit.rs` `find_duplicate` | NIST SI-7, CWE-345 |
| A hash collision merges two texts (NXDB-38b) | an 8-byte key match is only a candidate: the line is read from the verified partition and compared byte for byte | `store_edit.rs` `hash_match` | CWE-328, CWE-345 |
| Malformed hash records | the segment is inside the partition's Merkle root; a record count other than the line count, a size not a multiple of 16, or offsets not strictly rising inside the documents make the records count as absent (old check used) | `store.rs` `parse_hashes`, `store_edit.rs` `read_hashes` | CWE-20, CWE-129 |
| A crash during a file replace | synced temp file, rename, folder sync (Unix): a reader sees the old or the new file, never half of one. A fold publishes the new checkpoint before it removes the journal; a journal left behind by a crash between the two is recognised as folded (every record at or below the checkpoint's generation) and replaced by the next append | `partition.rs` `create_replacing`, `store_edit.rs` `maybe_fold` | CWE-367, CWE-662 |
| Edit-only handle skipping checks | `EditStore` still checks the router manifest, the edits file and every partition it reads by root; it only skips files an edit does not need (word table, sketches of small topics; since NXDB-38g edited partitions' manifests and sketches, except the last record's partitions, which are opened and rolled forward) | `store.rs` `open_inner`, `store_edit.rs` | NIST SI-7 |
| Duplicate hidden by the key path (NXDB-38g) | Used only when every document taught since the router has a text key; a key naming a partition the handle does not know is an error; candidates are confirmed by reading the partition (root and chunks checked) and comparing the text byte for byte; forget checks the partition's root before rewriting it | `store_edit.rs` `find_duplicate`, `forget` | NIST SI-7, CWE-345 |
| Oversized input exhausts memory | text 1 byte..64 KiB without NUL, topic 1 to 6 allow-listed non-empty levels, edits file <= 256 MiB, journal <= 64 MiB, id index <= 1 GiB, CLI reads at most cap + 1 bytes | `store_edit.rs`, `store_journal.rs`, `bin/nxdb.rs` `read_text_capped` | CWE-400, CWE-20 |
| Path tricks through names in files | partition files only from the `pNNNNNN.nxdbp` pattern; names in the edits file must match it too | `store.rs`, `store_edit.rs` | CWE-22 |
| Forgotten text kept somewhere | the partition is replaced at once, an older warm copy is removed, and the partition cache entry is invalidated; what the program must not or cannot remove is named in `text_may_remain_in` ([below](#what-stays-readable-after-a-forget)); the edits files hold words with their counts, roots and ids, never whole sentences | `store_edit.rs`, `store_tiers.rs`, `cache.rs` | CWE-212, CWE-459 |
| A secret inside a citation link | `teach --source` and `import --name` refuse a link with a password, token, key or signature, because the source is stored in clear and shown with every answer; the message names the parameter, never its value | `store_research.rs` `refuse_link_secret` | CWE-522, CWE-598 |
| Edits without accountability (who removed what, when) | each edit and compaction appends a log entry before its commit: UTC time, op, id, topic, partition, root, text SHA-256, word count, SHA-256 chain over the previous entry; a damaged last entry stops further edits; `store log` finds the first changed or removed entry, and it compares the log with the number of edits the store has had, so lines cut off the end and a deleted log show too (`missing_edits`, exit 1) | `store_edit.rs` `log_append`, `read_log` | NIST AU-2, AU-3, AU-9, AU-10 |
| Disk wear from many small edits | `teach`, `forget`, `compact` take `--wear-ledger` like other writers (teach / forget plan 2 MiB plus twice the edits files; compact plans 1.5 times router + id index + sliced sketch; both settle to the bytes really written: since NXDB-38e the partition plus the journal and checkpoint bytes the handle wrote, `edits_bytes_written`) | `bin/nxdb.rs` | NXDB-25 |

### What stays readable after a forget

Forget removes the text from the partition file that queries read. These places can still say something about it:

| Place | What it keeps | How to clear it |
|---|---|---|
| `edits.journal`, `edits.nxdbp` | the single words of taught and forgotten documents with their counts per topic, in clear; not their order | `nxdb store compact` |
| `router.nxdbp` | for a document that was in the store when it was built: its words in the topic counts | `nxdb store compact` |
| `edits-log.jsonl` | the SHA-256 of the text, its id, topic and time (the audit log, never rewritten); someone who guesses the exact text can confirm it | stays, on purpose |
| `research.nxdbp`, `research.journal` | the link and title of a page learned with `research-remember` | stays until the page is remembered again |
| `imports.nxdbp` | the file name and the id of imported documents | after a compaction the next import starts this file anew |
| warm folder, sealed archives | see [store tiers](tiers.md#forgetting-a-document) | the steps there |
| snapshots, backups, replicas, copies of the store | everything they held | delete them yourself; NXDB does not know them |

As with any file deletion, SSDs and copy-on-write file systems may keep old blocks until the device reuses them; a
store whose forgotten text must not be recoverable from the raw device belongs on an encrypted volume.

## 4. How to use it

```bash
# once, for a store built before NXDB-35 (builds since then write ids.nxdbp themselves)
nxdb store index-ids ~/stores/dbpedia

# teach: text from a file or stdin (-), id optional (the next free id is used)
nxdb store teach ~/stores/dbpedia --leaf Place/Stream/River --file note.txt
echo "Tomichi Creek joins the Gunnison River near Gunnison, Colorado." | \
  nxdb store teach ~/stores/dbpedia --leaf Place/Stream/River --file - --id 900000001
nxdb store query ~/stores/dbpedia "Tomichi Creek joins the Gunnison River"

# forget by id
nxdb store forget ~/stores/dbpedia 900000001

# audit: verify the edit log's hash chain and show the last 5 entries
nxdb store log ~/stores/dbpedia --last 5

# fold edits into the router (do it after many edits; rebuilds the sliced sketch if the store has one)
nxdb store compact ~/stores/dbpedia
nxdb store compact ~/stores/dbpedia --no-slice

# benchmark on a COPY (it forgets and re-teaches n documents, then checks exactness)
cp -r ~/stores/dbpedia /tmp/dbpedia-copy
nxdb store edit-bench /tmp/dbpedia-copy ~/rb-data/s200/corpus.jsonl --n 200
```

Each edit prints a JSON report: `op`, `id`, `leaf`, `shard`, `partition`, `new_partition`, `root`, `generation`,
`partition_doc_bytes`, `ms`, and after a forget `text_may_remain_in` when an older copy may still hold the text.

## 5. Dependencies

No new crate. `std::fs::File::try_lock` needs Rust 1.89 or newer, so the workspace `rust-version` moved from 1.80
to 1.89. Uses `sha2` =0.10.9, `serde` =1.0.230, `serde_json` =1.0.157 (pinned; OSV clean 2026-12-12).

## 6. Limitations and known risks

* Each edit rewrites one partition (since NXDB-38e at most 64 KiB plus one document for a taught partition; a
  forget in a built DBpedia partition rewrites about 140 KiB). Since NXDB-38e the edits cost no longer grows with
  every earlier edit, and since NXDB-38g an edit-only open no longer opens every edited partition: a remember takes
  9.8 ms after 50 remembered pages, 12.1 ms after 400 and 14.7 ms after 2,000 (catdb 16.1, 25.1, 26.6 ms;
  [research/nxdb38g-flat-remember.md](../research/nxdb38g-flat-remember.md)). What still grows is the edits head
  (taught ids, text keys and partition entries are JSON, parsed at every open: 1.6 ms at 1,660 pages) and, at a
  full open, the edit word tables' validation and the edited partitions (fix row NXDB-38j). After 2,000
  remembered pages a one-shot compose takes 45.5 ms p50 (catdb 42.9, NXDB on a fresh store 32.9; before NXDB-38h
  123 ms); run `store compact` from time to time. The checkpoint plus journal take
  up to about twice the net edits on disk (817 KB after 400 pages). Older measured numbers:
  [research/nxdb34-vs-catdb.md](../research/nxdb34-vs-catdb.md); with the v2 router
  (NXDB-36) the 200-document edit run opens in 0.048 s instead of 0.67 s and 402 edits compact in 0.57 s instead of
  1.7 s ([research/nxdb36-fast-open.md](../research/nxdb36-fast-open.md)).
* `nxdb serve` and `nxdb mcp` look at the store's files before each answer and open the store again after an edit by
  another program (since 2026-12-22, `Store::refresh`). A Rust program that keeps a `Store` open has to call `refresh`
  itself; a stale handle refuses to edit.
* A store can be opened while another program edits it: the open reads the files again when they changed in between, three
  times at most, the last time under the edit lock.
* While edits are in force the sliced sketch is not rebuilt; edited and new partitions are tested with their own
  sketches (correct, a little more RAM); `compact` restores one sliced file.
* Windows: the folder sync after a rename is not available through std (NTFS journals the rename itself), so it
  runs on Unix only (`#[cfg(unix)]`); crash recovery is tested on Linux. A Windows crash test is a PC check.
* Stores built before NXDB-38b have no hash records until a partition is rewritten (an edit) or the store is
  rebuilt; their duplicate check is the NXDB-37 one.
* NXDB-38e: a smaller append cap means more partition files for taught text (400 pages of about 12 KB added 58
  partitions to 1,313). `compact` does not merge small partitions; each adds one router entry (about 190 bytes of
  JSON read at open). A store that learns gigabytes should be rebuilt from its corpus now and then.
* NXDB-38e: a binary that predates the journal refuses a v2 checkpoint (`unknown format`) and does not read
  `edits.journal`: with a journal in force it misses those edits, so a partition the journal created makes its open
  fail (`not listed by the router`) and a rewritten one is reported unreadable. Run `store compact` before opening
  a store edited by this version with an older binary.
* The log may hold an entry for an edit that crashed before its commit; `store log` counts these as
  `uncommitted` (a later entry uses the generation again). The log has no size cap while writing; reading it is
  capped at 1 GiB. A log that was deleted or cut shows as `missing_edits`, because the store counts its edits itself.
  Edits from before NXDB-35b have no entry and are reported in the same way.
* **The log shows damage and mistakes, not a person who changes it on purpose.** Its hash chain has no key, so anyone who can
  write to the store folder can write the whole log anew, with other topics and times and with correct hashes. `store log`
  and `store history` compare only the number of edits and the last roots with the store: when these are the same, they
  report no fault. If the log has to prove something, copy it regularly to a place that the editing account cannot
  change (NIST AU-9 (2), CWE-345), and compare the copy with the start of the log.
* A store that only topic-routes (sketches over the RAM cap and no sliced file) still finds taught documents by
  topic, as before.
* NXDB-38g: edits written by this version carry `bytes`, `sketch_bytes` and `text_keys`, which an older binary
  refuses (unknown keys): run `store compact` before opening such a store with an older nxdb. A full open (queries)
  still opens every edited partition and reads its sketch (since NXDB-38h on up to 4 threads). NXDB-38j: a full
  open reads only the edited partitions' sketch bytes, at the places the edits recorded (2.1 ms for 286 partitions
  on 4 threads, mostly SHA-256 and memory faults; row NXDB-38k).
* NXDB-38h: the smoothing vocabulary size is fixed between compactions, so a store with many edits ranks a little
  differently from the same corpus built fresh (measured: topical hits +15 of 2,000, known and plain answers the
  same) until `store compact`. The first edit by 38h folds edits written by an older nxdb into a v3 checkpoint (one
  slower edit: 60 ms on a 2,000-page store). A v3 checkpoint or a word-table journal record is refused by an nxdb
  older than 38h:
  compact first. A query word is looked up in every edit word table in force (one per journal record plus the
  checkpoint's; a fold merges them into one), so a long journal costs one lookup per record and query word.
* NXDB-38j: after 2,000 remembered pages a one-shot compose takes 25.8 ms p50 (catdb 38.3; the same binary on the
  fresh store 18.2); still 7.5 ms over fresh: the edits head JSON (190 KB, 1.7 ms), the edited partitions' sketches
  (2.1 ms) and freeing them at exit are row NXDB-38k. A v4 checkpoint, a `sketch` entry or an `NXDBEWT2` table is
  refused by an nxdb older than 38j: compact first. The stored totals of a lazily read table are compared with its
  entries only at fold and compaction (accepted risk: a hostile file that passes its hashes could skew smoothing
  weights until then; docs/SECURITY-LOG.md).

## 7. Troubleshooting

| Message | Cause | Fix |
|---|---|---|
| `no document id index: run nxdb store index-ids ...` | store built before NXDB-35 | run `nxdb store index-ids <dir>` once |
| `ids.nxdbp belongs to another router state` | the router changed after the index was written (old copy, or a compaction stopped half way) | `nxdb store index-ids <dir>` |
| `another process is editing this store; try again` | another editor holds the lock for more than 5 s | wait and retry |
| `the store changed since it was opened ...` | another writer or a compaction changed the store | open it again (the CLI does this per command) |
| `edits are in force: run nxdb store compact` | `slice` or `index-ids` on a store with edits | `nxdb store compact <dir>` |
| `partition ... does not have the root the edits require` | a partition changed outside NXDB or was damaged | restore it from a copy or rebuild the store |
| `the edit log's last entry does not match its hash` | `edits-log.jsonl` was changed or damaged | inspect with `nxdb store log`; restore the log from a copy (edits stay stopped until the tail is valid) |
| `too many edits since the last compaction` | edits file would pass 256 MiB | `nxdb store compact <dir>` |
| `edits.journal is damaged ...` | a journal record does not check and is not an interrupted write (disk damage or tampering) | restore the store folder from a copy; never cut the file by hand |
| `too many edits since the last compaction` on a teach (NXDB-38e) | the journal would pass 64 MiB (folds keep it far smaller unless the merged edits passed the checkpoint caps) | `nxdb store compact <dir>` |
| `edits.journal is too large; the store is inconsistent` | a journal over 64 MiB, which NXDB never writes | restore the store folder from a copy |
| `edits.journal does not extend the edits in force` | the journal belongs to another checkpoint or router (files restored separately) | restore the whole folder from one copy |
| `edits.journal shrank since it was read; open the store again` | another process changed the journal while this handle was open (should not happen under the edit lock) | rerun the command |
| `topic must be 1 to 6 levels like Place/Stream/River` | topic name format | use 1 to 6 non-empty `/`-separated parts of letters, digits, `_` |
| report has `duplicate_of` | the topic already holds exactly this text (NXDB-37); nothing was written | nothing to do; forget that id first to store it again, or teach it to another topic |
| `partition ... of this topic failed its check; cannot look for a duplicate` | a partition of the topic is damaged, so a duplicate could be hidden | `nxdb verify` the store's partitions; restore the damaged one from a copy or rebuild |

## 8. Test evidence

* Unit tests (`store::edit::tests`): `teach_then_forget_is_exact_and_survives_reopen`,
  `forget_base_new_topic_sliced_overrides_and_compact`, `crash_after_commit_rolls_forward_and_damage_is_refused`,
  `refusals_and_two_writers`, `stores_without_id_index_get_one`, `edit_log_chains_and_detects_changes`,
  NXDB-37 `duplicate_text_is_not_stored_twice_in_one_topic`, `topics_from_one_to_six_levels`;
  `cargo test -p nxdb` 93 + 2 pass, clippy
  `-D warnings` clean (2026-12-12).
* Bench on the 240,942-document store and the catdb comparison:
  [research/nxdb34-vs-catdb.md](../research/nxdb34-vs-catdb.md).
* NXDB-37 on the same store ([data/nxdb37/runs.json](../research/data/nxdb37/runs.json)): 200 corpus documents
  taught again were all reported as `duplicate_of` their own id with nothing written (6.3 ms p50 per check through
  the CLI); edit-bench teach p50 5.13 ms (5.06 ms before the duplicate check), forget 7.23 ms; a fresh build gives a
  byte-identical router and partitions and `route-bench` has 0 differences.
* NXDB-38b (2026-12-13): `batch_teach_equals_one_by_one_and_edit_only_equals_full` (20 documents of 60 KB taught
  through `Store`, `teach_many` and `EditStore`: same roots, edits and reports; a rebuild from the edited corpus
  gives the same partition roots), `duplicate_check_by_hash_is_exact_and_falls_back_without_records`,
  `partition::tests::replacing_writer_swaps_the_file_in_one_step`; `cargo test --release -p nxdb` 121 + 2 pass,
  clippy `--all-targets -D warnings` clean. Benchmarks:
  [research/nxdb38b-one-shot-writes.md](../research/nxdb38b-one-shot-writes.md).
* NXDB-38e (2026-12-13): `journal_commits_replay_and_fold_exactly` (24 teaches and forgets across three topics: after
  every step a fresh open has the live handle's counts, generation and edits, journal-only and folded states both
  reached, an edit-only handle's append seen by a full open, its wear count equal to the bytes it added, a crash
  between a fold's checkpoint and the journal removal recovered, compaction equal),
  `torn_journal_tails_are_not_committed_and_damage_is_refused`, `v1_edits_files_are_read_and_upgraded_by_the_next_edit`,
  `store::journal::tests::words_round_trip_canonically_and_refuse_bad_blobs`,
  `appends_chain_from_the_base_and_torn_tails_are_cut`; `cargo test --release -p nxdb` 126 + 2 pass, clippy
  `--all-targets -D warnings` clean. Benchmarks: [research/nxdb38e-commit-journal.md](../research/nxdb38e-commit-journal.md).
* NXDB-38g (2026-12-13): `edit_only_open_skips_edited_partitions_and_finds_duplicates_by_key` (a 70-partition topic
  with a sliced sketch: texts taught earlier found by key across reopens, base texts by sliced rows, a crash between
  commit and publish of the last record finished by the edit-only open, a forgotten text's key removed, a damaged
  edited partition refused by the duplicate check); `cargo test --release -p nxdb` 130 + 2 pass, clippy
  `--all-targets -D warnings` clean. Benchmarks: [research/nxdb38g-flat-remember.md](../research/nxdb38g-flat-remember.md).
* NXDB-38h (2026-12-13): `edit_table::tests::round_trip_lookups_totals_and_canonical_bytes`,
  `hostile_blobs_are_refused_and_never_panic`, `router::tests::edit_word_tables_are_added_per_lookup_and_bad_ones_refused`,
  `store::edit::tests::older_edit_formats_open_the_same_and_fold_to_v3` (a store rewritten as v2 checkpoint + 38e
  records, old and new mixed, opens with the same postings, totals and answers, and one teach folds it to v3 with no
  journal left); `scores_match_the_v1_model`
  and `forget_base_new_topic_sliced_overrides_and_compact` now compare with the fixed vocabulary size;
  `cargo test --release -p nxdb` 134 + 2 pass, clippy `--all-targets -D warnings` clean. Benchmarks:
  [research/nxdb38h-lazy-edit-words.md](../research/nxdb38h-lazy-edit-words.md).
* NXDB-38j (2026-12-13): `edit_table::tests::v2_lazy_tables_match_whole_ones_and_fail_closed`,
  `v2_tables_read_from_a_segment_on_demand`, `store::edit::tests::v3_edits_open_the_same_and_fold_to_v4` (a store
  rewritten as a 38i v3 checkpoint with `NXDBEWT1` tables opens with the same counts, scores and answers, and one
  teach folds it to v4 with no journal left), `lazy_edit_tables_and_sketch_places_fail_closed` (a changed byte in
  the table's last chunk fails the lookup that reads it, compose and compaction; a changed sketch byte refuses the
  open; a changed document byte is reported unreadable and never served; restored files open with the same
  counts); `cargo test --release -p nxdb` 140 + 2 pass, clippy `--all-targets -D warnings` clean. Compose
  contexts identical to 38i on 15,000 of 15,000 questions (fresh, learned v3, folded v4). Benchmarks:
  [research/nxdb38j-lazy-edit-tables.md](../research/nxdb38j-lazy-edit-tables.md).

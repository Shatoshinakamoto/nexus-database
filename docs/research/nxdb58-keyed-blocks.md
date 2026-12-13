# NXDB-58.5c: one competence domain read without decoding the rest (2026-12-13)

Row NXDB-58.5c (plan section 2.16) closes the last reopen loss that NXDB-58.10 and 58.5b measured against
nexus-embodb: after a reopen, one competence assessment took 2.0 ms on NXDB and 0.38 ms on embodb (SQLite reads one
index page and a few rows). Done when "the reopen to the first assessment is under embodb's on bench K with the same
answers; full decode, fold, verify and history unchanged". Code: `crates/nxdb/src/body_kb.rs` (keyed blocks),
`crates/nxdb/src/body.rs` (format v5, keyed read, tail records parsed on use, fold rules, fold at close),
`crates/nxdb/src/body_competence.rs` (shared assessment and domain checks). Format: [files/nxdb-embodied.md](../files/nxdb-embodied.md).
Data (numbers only): [data/nxdb58/keyed-blocks-58.5c.json](data/nxdb58/keyed-blocks-58.5c.json).

## Where the time went

After 58.5b a reopen decoded only the competence faculty, but that faculty is one JSON object of every domain
(833 KB for 20,000 outcomes over 200 domains): reading, SHA-checking and parsing all of it took about 2 ms to answer
for one domain. Once that was fixed, three more costs showed:

1. **The journal tail at open.** Every record after the checkpoint was hash-checked, parsed into an operation and
   copied: 1.3 us per record, so the 390 records a writer leaves before its next fold cost about 0.5 ms (measured with
   a throwaway probe: open alone 32-46 us with no tail, 488-681 us with 390 records). The SHA-256 itself is 0.18 us
   per record (SHA-NI); the rest was the JSON parse (0.33 us), allocations for the hash input and its hex, and the copy.
2. **A body left unfolded.** A writer folds every 64 KiB or eighth of the checkpoint, so a closed body still had up
   to 390 records of tail for the next open.
3. **Big checkpoint chunks.** With 256 KiB chunks a one-block read still hashed a quarter of a megabyte.

## What changed

1. **Keyed blocks (`competence/kb`, format `nxdb-embodied-v5`).** The domains are sorted and cut into compact JSON
   blocks of about 4 KiB behind a small binary index (first key and byte span of each block). A keyed read checks the
   index, binary-searches the domain, reads and checks its one block (only the 64 KiB chunks it touches are hashed),
   and applies that domain's waiting tail records. A full decode reads every block and gives the same faculty as the
   v4 JSON; a v4 body opens and its next fold writes v5. Every structural rule is checked (contiguous spans, ascending
   keys, block bounds, first key equal to the index key, caps) and a damaged block fails only the domains it holds.
2. **Checkpoint chunks of 64 KiB** (readers take the chunk size from the manifest, so older bodies read as before).
3. **Tail records parsed when used.** The open still checks every tail record's chain link and recomputes its
   SHA-256 (now without allocating), but keeps the operation's JSON text for its faculty and parses it only when that
   faculty is first used. The faculty comes from the leading tag (`{"k":"<tag>"`, as this code writes it; serde refuses
   a second `k`, so this is exact); any other valid form is parsed at open. A keyed competence read skips waiting
   records whose text names another domain in the canonical form and parses every other one. Per tail record at
   open: 1.3 -> about 0.5 us.
4. **A writer folds when it closes** (`Body::close`, and on drop) once its tail reaches 4 KiB or a 64th of the
   checkpoint: as SQLite checkpoints its write-ahead log when the last connection closes, a body is left folded and
   the next open replays almost nothing. Never with auto-fold 0, never for a poisoned writer, never while a thread
   panics (memory could then hold a change the journal lacks).
5. **In-session folds every 16 KiB or 32nd of the checkpoint** (was 64 KiB or an eighth), so a reader that opens
   while a writer is still running replays at most about 110 competence records instead of about 390.

## Results (bench K, 20,000 outcomes over 200 domains, seeds 59, 60, 61; one reopen each, median of the 3)

| Reopen to the first assessment, us | NXDB 58.5b | keyed blocks only | final | embodb |
|---|---|---|---|---|
| after an explicit fold | 2,000 | 270 | **223** | 428 (as left) |
| as the writer left it | 2,000 | 866 (390-record tail) | **245** (tail 4-9) | 428 |
| live: writer still open, tail where it stood | - | - | **288** (4-9 records) | 369 (writer open) |
| live: worst case, one record short of an in-session fold | - | - | **326** (111 records) | 369 |

All 600 assessments (200 per seed), every reopen and the worst-case reopen gave the same answers as embodb bit for bit
(`assess_mismatches` 0, `same` true on every seed). Assess on an open body: 1.34 us p50 vs embodb 34-35 us. Checkpoint 836 KB (v4 JSON: 834 KB).

**What the fold rule costs.** With the 58.5b rule (64 KiB or an eighth) the worst live reopen had 389-391 records and
took 493-593 us against embodb's 396-584: NXDB lost or tied. Folding four times as often wins it, and costs writes:

| Write, mean us (3 seeds unless noted) | 58.5b rule | 58.5c rule | embodb |
|---|---|---|---|
| K competence record | 132-142 | 151-154 | 1,055-1,080 |
| J skill compile | 285-340 | 525-554 | 872-977 |
| J skill import | 352-365 | 504-542 | 1,453-1,630 |
| default 1k atlas record (seed 58) | 125 | 167 | 628 |
| default 10k atlas record (seed 58) | 200 (58.1b) | 178 | 646 |

Medians (p50) barely move (K 96-98 us, 1k 98 us, 10k 96 us): the cost is the occasional fold, which rewrites the whole
checkpoint (4-6 ms for 0.8-1 MB). NXDB stays 1.7x (J compile) to 7x (K record) faster than embodb on every write.
Folds write about four times as many checkpoint bytes per journal byte (K: about 30x instead of 8x); at one record a
second that is well under 1 GB a day. A fold whose cost follows the change instead of the checkpoint size (reuse
unchanged blocks and segments) would remove the trade: row NXDB-58.5d.

**Bench J (skills) and the default workloads.** Reopen to the first skill list as left 2.37 ms (median) vs embodb 2.70
(3.00 with its atlas), after a fold 1.94 (58.5b: 2.39 unfolded, 2.51 folded); same skills on every seed. Default 1k:
open plus first plan 4.2 ms vs embodb 5.8, routes identical (1,999 / 1,999). Default 10k: 53 ms vs 94 ms, routes
identical (2,000 / 2,000).

## Update 2026-12-13 (NXDB-58.11): median of 7 opens, keyed blocks v2

The numbers above time one reopen per state, which weighs one cold open on each side. Bench K now takes the median of
7 fresh opens for every reopen (same for bench L), and NXDB-58.11 changed what a reopen costs: keyed blocks v2 (each
block's SHA-256 in the index, the index checked against a manifest attribute, so a keyed read hashes one block instead
of its 64 KiB chunks), a table hex in the manifest check (15.8 -> 7.1 us per open), and the competence segment written
as KB2 at the next fold. Re-run with the same seeds (data: `competence_K_median_of_7` in
[data/nxdb58/trails-58.11.json](data/nxdb58/trails-58.11.json)):

| Reopen to the first assessment, us (59 / 60 / 61) | NXDB | median | embodb | median |
|---|---|---|---|---|
| after a fold | 54 / 51 / 47 | **51** | 104 / 131 / 112 (as left) | 112 |
| as the writer left it (tail 51-55 records) | 110 / 78 / 74 | **78** | 104 / 131 / 112 | 112 |
| live: writer still open (tail 51-55) | 86 / 93 / 79 | **86** | 108 / 130 / 129 (writer open) | 129 |
| live, worst: 112 records | 114 / 111 / 109 | **111** | 108 / 130 / 129 | 129 |

Every reopen still answers as embodb bit for bit (0 mismatches over 600 assessments). Calls on an open body (p50):
assess 1.3 vs 34 us, record 92-94 vs 968-988 us, report 264-293 vs 7,757-8,093 us.

## Tests added

- `body_kb.rs`: round trip with identical bytes; every truncation and every header or index byte flip refused; caps;
  a block key below its index key refused.
- `body.rs`: one domain read from its block equals a full decode for all 300 domains (and no faculty is decoded); a
  damaged block fails only the domains it holds; a v4 checkpoint opens and folds into keyed blocks; every operation's
  tag names its faculty (exhaustive over the operations, so a new one must be added) and a record filed under the
  wrong faculty is refused; tail records in other JSON forms (fields reordered, escaped domain, escaped tag) give the
  same keyed read as a replay and pass `verify`; a writer folds when it closes (not below 4 KiB, not with auto-fold 0,
  never for a read-only or historical body). All 232 nxdb tests pass; clippy `-D warnings` clean; Windows type check
  of the body files passes.

## Not done here

- Worst live reopen still pays about 1 us per tail record cold (0.18 us of it SHA-256); a reader racing a long-running
  writer gains most from NXDB-58.5d.
- The code index reopen (58.3b) and the 10k plan (58.1c) are separate rows.

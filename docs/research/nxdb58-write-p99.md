# NXDB-58.5e: write p99 under embodb on keyed bodies (2026-12-13)

Row NXDB-58.5e (plan section 2.16) closes the last write-latency win embodb held over the body after NXDB-58.5d: the
slowest 1 % of writes in a body with competence, waits or done data. Done when "K / M / N write p99 at or under
embodb's ... with every reopen and the same answers kept". Code: `crates/nxdb/src/body.rs` (`fold_rule`,
`Body::fold_limit`, `Faculties::tail_index`, `tracked`, `Src::through_tail`, `TailIx`, the competence / waits / done
keyed reads, `mark_tail`, `TailHead::fits`, `verify`), `crates/nxdb/src/body_kb.rs` (`Changed`), the faculties
(`body_competence.rs`, `body_waits.rs`, `body_done.rs`: a `changed` field), `crates/nxdb/src/body_trails.rs`
(`tail_entries`). No checkpoint or journal format change (still `nxdb-embodied-v9`); the tail index file `body.tail`
keeps its header and may now cover more faculties (an older reader ignores such an index and scans the tail, as
without one). Data (numbers only): [data/nxdb58/write-p99-58.5e.json](data/nxdb58/write-p99-58.5e.json).

## Why p99 was the fold

A fold writes, hashes and `fdatasync`s the whole checkpoint (3-4 ms for 1 MB). Since NXDB-58.5c a body with keyed
data folds when its journal tail reaches 16 KiB or a 32nd of the checkpoint, because every reader scans every tail
record at open (about 0.5 us each) and a keyed read costs only tens of microseconds. So about 1 write in 100-200
carried a fold, and the 99th percentile was a fold: K record 2.0-2.3 ms, M observe 1.5-1.6, N checked finish 3.0-3.1
against embodb's 2.0-2.3, 1.3-1.4 and 2.1-2.2 (main, this session).

A throwaway probe put every body on the loose 64 KiB / an-eighth rule (seed 60): p99 fell to K 622 us, M 572,
N 911, under embodb's, but the live reopens beside the writer slowed to 154-158 us with 191-227 tail records. Rarer
folds fix the writes only if readers stop paying for the longer tail.

## What changed

1. **The tail index covers competence, waits and done criteria** (it covered the trails only, NXDB-58.11d). Each of
   these faculties now tracks the keys changed since its checkpoint (`body_kb::Changed`: key and how many values it
   got, at most 32,768 keys, else nothing is tracked until the next fold). A faculty decoded from the checkpoint
   applies its waiting tail records through the same rules, so its tracking is complete whenever it is decoded. The
   writer's index (every 2 KiB of journal, and at close) holds, per covered faculty, each changed key as it stands:
   * `C:<domain>`: the domain's last outcomes, as many as it got since the checkpoint (all it holds when it got
     more); a reader appends them to the checkpoint's and drops the oldest past the cap, as the records would;
   * `W:<app>\n<edge>`: the same for an edge's settle samples;
   * `D:<task type>`: the type's rules, which replace the checkpoint's;
   * the trails' entries, byte for byte as before.

   The entries grow with the tail (one key per record at most), never with the state, so an index stays bounded by
   the tail it covers. One index file holds them all, keys prefixed so no faculty's key can be another's.
2. **Readers answer keyed reads from it.** A reader that starts at the index's record reads a competence domain, a
   wait edge or a task type's rules as the checkpoint block plus the index entry plus the records after the index,
   without reading the records it skipped. An entry is shape-checked with the faculty's checkpoint rules first; if
   the index does not check, or an entry fails, that faculty reads its skipped records instead (the plain way, same
   answer). A body with keyed data but a tail of other records (bench N: done rules in the checkpoint, task records
   in the tail) gets an index that covers nothing: it only lets readers skip the tail at open.
3. **The fold rule follows the index** (`fold_rule`, `Body::fold_limit`). A body whose keyed data are competence,
   waits or done criteria folds by the whole-read rules (64 KiB or an eighth of the checkpoint; 32 KiB or a 16th with
   skill records in the tail) when its writer's index covers every keyed faculty with tail records, capped at 1 MiB
   (the most tail an index may cover). Otherwise the 58.5c rule stays: index off (`set_tail_index(false)`), a keyed
   faculty with tail records that this writer never decoded (they came before it opened; the fold that follows
   decodes them), or any trails data (the rule the trails' index was measured with in 58.11d; a trails entry is a
   touch's link lists, far more bytes than an outcome).
4. **`verify` checks the whole index**: it rebuilds the index of the faculties the header says it covers from a
   replay and compares bytes; an index whose hashes check but whose content differs is an error, as for the trails.

## Results

Bench K / M / N / L, seeds 59 / 60 / 61, each reopen the median of 7 fresh opens. Three binaries one after another
per seed: main before this row (`c760450`, "main"), this change ("new"), and this change with `--no-tail-index`
("off": the 58.5d rule, which `--no-tail-index` now also applies to K, M and N). Every reopen answered as embodb's
(`same` on all 36 runs).

**Write latency, microseconds** (nxdb; embodb beside it in the same run):

| | new | main | off | embodb |
|---|---|---|---|---|
| K competence record p99 | **652-701** | 2,041-2,333 | 2,157-2,190 | 1,982-2,371 |
| K record mean / p50 / p90 | 147-154 / 104-109 / 245-258 | 151-174 / 96-107 / 172-209 | 162-163 / 103-104 / 195-197 | 1,030-1,136 / 1,007-1,109 / 1,384-1,516 |
| M observe p99 | **565-642** | 1,472-1,551 | 1,476-1,502 | 1,204-1,403 |
| M observe mean / p50 / p90 | 146-149 / 106-110 / 243-256 | 142-151 / 103-105 / 181-189 | 140-147 / 98-106 / 175-179 | 643-704 / 614-668 / 806-892 |
| N checked finish p99 | **970-1,291** | 3,036-3,110 | 2,820-3,087 | 2,140-2,769 |
| N checked finish mean / p50 / p90 | 155-165 / 113-117 / 214-227 | 210-213 / 115-116 / 209-235 | 208-215 / 114-120 / 237-242 | 1,138-1,295 / 1,077-1,234 / 1,428-1,604 |

Write p99 is now 3.0-3.4x under embodb's on K, 2.1-2.4x on M and 1.8-2.7x on N (it was level or behind). The cost
is the index writes: p90 rises 40-80 us on K and M (one write in about 25 writes the index; still 5-6x under
embodb's p90); N's p90 is level, its index covers nothing most of the time.

**Reopen to the first keyed read, microseconds** (median of 7):

| | new | main | off | embodb |
|---|---|---|---|---|
| K live (writer open) | 49-79 (227 records) | 73-86 (57-60) | 71-87 (57-60) | 107-175 (writer open) |
| K worst live: one record short of the fold | **53-58** (454 records, 106 KB) | 103-114 (113) | 97-105 (113) | - |
| K as left / after a fold | 35-47 / 34-38 | 37-47 / 33-36 | 34-38 / 32-34 | 100-164 |
| M live | 37-46 (187-191) | 36-44 (4-11) | 39-47 (4-11) | 72-122 (writer open) |
| M worst live | **39-53** (297 records, 65 KB) | 70-76 (74) | 68-71 (74) | - |
| M as left / after a fold | 26-34 / 26-30 | 33-39 / 30-32 | 33-37 / 26-29 | 68-105 |
| N live | 33-42 (3-216) | 38-52 (7-27) | 39-47 (7-27) | 49-67 (writer open) |
| N worst live (new: one step short of the fold) | **34-36** (243 records, 85 KB) | - | 70-83 (60) | - |
| N as left / after a fold | 29-32 / 25-28 | 38-56 / 30-40 | 35-44 / 28-29 | - |

The worst live reopen beside a writer is now faster than main's with four times the tail, because the reader skips
all but the last 2 KiB of it; every reopen is at or under main's and under embodb's.

**Trails (bench L) unchanged in behaviour**: same tail records, same records left unindexed, same rule. Touch p99
3.11-3.18 ms new vs 2.55-3.10 main on the three seeds; seed 59 run twice more each, alternating: 3.11 / 2.83 new vs
2.91 / 2.89 main, so level (embodb 24.6-28.7 ms). Reopens: live 41-68 vs 42-62 us, worst live 55-64 vs 52-74.

**Explain (bench O, seed 60)**, a ledger + competence body whose writer now writes an index: explain p50 7.7 ms vs
7.8 main (embodb 19.4), reopen to the first explain 10.3 ms live (187 tail records) vs 10.8 (63), 300 / 300 reports
and advice the same.

**Not re-run:** J (skills) and the 1k / 10k atlas workloads hold no keyed data, so their writers write no index and
fold by the same rule as before (`fold_rule` gives the 58.5d values when no keyed data is present; test
`the_cheapest_read_sets_the_fold_rule`).

**Bytes:** the journal folds about four times less often, so a body folder carries more tail: K 7.00 MB vs 6.91, M
4.60 vs 4.55, N 3.68-3.71 vs 3.57-3.60 (row NXDB-58.0b covers journal size).

## Tests added or changed

- `body::tests::keyed_reads_through_the_tail_index_equal_a_replay` (new): competence, waits and done reads of a
  reader that starts at the index equal a replay of the whole journal, each covered faculty answered from the index
  with its skipped records never read and nothing decoded; with an index covering nothing (a task-record tail),
  across folds, a writer that opens on a tail (its faculties untracked until they decode), and a domain given more
  outcomes than the index entry keeps; `verify` says `ok` every round.
- `body::tests::a_keyed_tail_entry_that_breaks_its_rules_is_not_used` (new): forged entries with good hashes (a
  weight of 0, an empty domain, a sample of 0, 65 samples, rules filed under another type) are not used: that faculty
  reads its skipped records and answers as a replay, the others still use the index; `verify` refuses each, and a
  well-formed entry with other values.
- `the_cheapest_read_sets_the_fold_rule`: without an index every mix keeps the 58.5d rule; with one, the cases above.
- `a_tail_of_whole_read_records_folds_later_than_one_with_a_keyed_record`: the 58.5d expectations with the index
  off; with it on the competence body folds at 64 KiB throughout; a writer that opens on an undecoded competence
  record keeps the tight rule until its fold decodes it.
- `a_bad_tail_index_never_changes_an_answer`, `the_tail_index_follows_the_writer`: the index now covers the
  workload's competence and waits records; a covered faculty hidden from `facs` makes the index unused; a claimed
  faculty without records or a dropped covered faculty is a `verify` error; an outcome-only tail gets an index.

302 / 302 nxdb tests pass; clippy `-D warnings` clean.

## Limits

- The index covers a keyed faculty only when the writer has it decoded. A writer that opens on a tail with keyed
  records and only reads that faculty through keyed reads folds by the 58.5c rule until its first fold (which
  decodes it); one that writes to it decodes it at once.
- The trails keep the 58.5c rule; letting trails bodies fold rarely would need the index write cost of their larger
  entries measured first.
- The index is written about every 2 KiB of journal (or a 32nd of its own size), adding 40-80 us to those writes.

# NXDB-58.0b: smaller journal records (2026-12-13)

Row NXDB-58.0b (plan section 2.16) takes on the last place nexus-embodb beat the body: bytes on disk. A body keeps
every change as one hash-chained journal line, and a line carried two SHA-256 hashes as 64 hex characters each (its
own and the previous line's): 130 of the 222 bytes of a learned-wait record. Done when "journal bytes per record down
by at least a quarter on bench M with chain, verify, history and the kill test unchanged". Code:
`crates/nxdb/src/body.rs` (`parse_line`, `write_records`, `hash_b64`, `hash_from_b64`, `hex_array`, `Line`,
`FORMAT` / `FORMAT_V9`, `AUTO_FOLD_MIN_BYTES`, `AUTO_FOLD_CHECKPOINT_SHARE`, `TAIL_MARK_BYTES`, `TAIL_MARK_SHARE`).
Data (numbers only): [data/nxdb58/journal-bytes-58.0b.json](data/nxdb58/journal-bytes-58.0b.json).

## What changed

1. **Journal line v2**: `<seq> <t> <h> <op json>`. The previous hash is not written again: it is the hash of the
   line before, which every reader already holds while it checks the chain. The record's own hash is written once,
   as 43 characters of unpadded base64url (RFC 4648 section 5) instead of 64 hex.
2. **Same chain.** The hash still covers `<seq> <t> <prev hex> <op json>` under the same domain tag, so a v2 line is
   chained exactly as a v1 line: a changed, missing, reordered or inserted record still breaks the chain. The two
   spellings hash the same text, so v1 and v2 lines chain into each other. A v9 body's journal goes on in v2 when a
   new writer opens it, and old journals read as before. A reader tells the two apart by the third field: 43
   characters means v2, anything else is read as v1 (64 hex). A hash has exactly one v2 spelling: another length,
   another alphabet, padding or set spare bits are refused.
3. **Format `nxdb-embodied-v10`**: the v9 segments, written by writers of lines v2. An older reader refuses a v10
   checkpoint by name. It reports a v2 line in a v9 body's journal (written before that body's next fold) as damage,
   so readers must be upgraded before writers. Hashes in `status`, `history`, checkpoint attributes and the tail
   index stay 64 hex.
4. **The limits that count records were rescaled to the smaller lines.** A first version kept the byte limits
   unchanged. Bench L showed why that was wrong: the same 16 KiB tail now held 1.6 times the trail touches, and the
   tail index (written every 2 KiB, or every 32nd of its own size) left up to 35 records unindexed. The worst live
   reopen beside a trails writer rose to 68-116 us over two runs (main 45-84 over three), behind embodb's
   (67-69 us) on seeds 59 and 60 in both runs. A keyed
   reader's cost is per record, so the tight fold rule is now 10 KiB or a 48th of the checkpoint (was 16 KiB or a
   32nd). The tail index is now written every 1.25 KiB or every 48th of its size (was 2 KiB or a 32nd). Both hold
   the same number of v2 records as the old limits held v1 records. The whole-read and skills rules (64 KiB / 32 KiB)
   and the 1 MiB cap of an indexed tail stay in bytes: those reads decode a whole faculty or skip the tail through
   the index.

## Results

Same session, seeds 59 / 60 / 61, base = main `fbe889c` (lines v1), new = this change. Every run gave the same
answers on both sides (`same`, `recommend_same`, 1k plans). The 1k atlas workload was re-run with the final binary
(table look-up in the base64 decode); M / N / K / L ran with the binary just before that change, which affects only
decoding.

**Bytes**

| Workload | main | new | embodb |
|---|---|---|---|
| M learned waits, bytes per journal record | 222 | **136 (-39 %)** | - |
| M body folder (20,000 records) | 4.60 MB | **2.88 MB** | 1.55 MB (no history) |
| K competence folder (20,000 outcomes + 1,000-screen atlas) | 7.00 MB | **4.86 MB** | 1.18 MB |
| N done criteria folder (3,000 tasks) | 3.68-3.71 MB | **2.91-2.94 MB** | 1.89 MB |
| L trails folder (3,000 touches) | 1.46-1.50 MB | **1.15-1.19 MB** | 1.50 MB |
| 1k atlas + ledger, bytes per journal record | 269 | **183 (-32 %)** | - |
| 1k folder / journal | 2.79 / 2.03 MB | **2.14 / 1.38 MB** | 1.12 MB |

The trails body is now smaller than embodb's trails file. The others are still larger, because the journal keeps
every change. embodb keeps only the current state (M: 61,200 samples of history versus the last 64 per edge).

**Writes, microseconds (nxdb)**: no loss.

| | main p50 / p90 / p99 | new p50 / p90 / p99 |
|---|---|---|
| M observe | 95-101 / 236-248 / 543-602 | 99-102 / 248-262 / 523-560 |
| K record | 98 / 222-239 / 552-618 | 96-100 / 236-257 / 533-590 |
| N checked finish | 105-115 / 211-233 / 539-1,097 | 121-130 / 203-226 / 516-863 (first run 113-116 / 199-211 / 426-1,138) |
| L touch | 145-155 / 333-351 / 2,464-3,030 | 142-153 / 320-351 / 2,149-3,059 |
| 1k record | 92-96 / - / 504-771 | 93-95 / - / 409-528 |

Means are level: M 139-144 vs 137-142, K 135-144 vs 137-142, N 148-165 vs 148-167, L 216-237 vs 224-240.
embodb's p99 in the same runs: M 1.2-1.4 ms, K 1.8-2.2, N 2.0-2.5, L 24-27.

**Reopens, microseconds (median of 7)**

| | main | new | embodb |
|---|---|---|---|
| M live / worst live / as left | 36-53 / 38-55 (297 records) / 27-31 | 38-48 / 41-46 (488) / 29-31 | 71-101 |
| K live / worst live / as left | 46-47 (227) / 53-69 (454) / 35-48 | 50-60 (437-441) / 61-72 (717) / 37-49 | 120-148 |
| N live / worst live / as left | 31-41 / 34-51 (243) / 28-30 | 32-35 / 32-42 (321-324) / 27-28 | 49-60 |
| L live / worst live | 44-54 / 45-73 (97-103) | 41-56 / 55-84 (104-111) | 57-103 |
| 1k open + first plan, tail / folded | 3.93-4.20 / 3.64-3.76 ms (146 records) | 3.96-4.24 / 3.79-4.02 ms (160) | - |

L worst live over two runs each: main 45-73 us, new 55-84 us. Against embodb's open in the same run, new was under or
level on 5 of 6 runs, as main was. K and M live tails are longer in records under the same byte rule. K's live reopen
is about 8 us slower (still under half of embodb's), and M's is level.

**Verify** (1k body, 7,560 records): 23.7-25.2 ms vs 24.5-26.0 on main.

## Tests

- `body::tests::a_line_v2_hash_has_one_spelling` (new): 500 random digests round-trip, use only the alphabet and
  equal their hex. Every other value of the two spare bits is refused, as are padding, a short hash, `+`, `/`, space
  and `=`.
- `body::tests::journal_lines_v2_chain_as_v1_and_both_read` (new): a writer writes v2 lines. A v1 line appended
  between them chains. `verify`, open and `history` give the same head, and reported heads are hex. Each way of
  breaking the last v2 line is caught at open and by `verify`: another hash character, another operation, another
  time, a spare bit, padding, upper case, another sequence, or no operation.
- Every existing chain, kill, history, trim, tail-index and fold-rule test passes unchanged in substance. The fold
  tests use the constants. One tail-index test round grew from 15 to 25 records so that it still passes the index
  interval. 304 / 304 nxdb tests; clippy `-D warnings` clean.

## Limits and what was not done

- The operation JSON is unchanged (`"k":"wait_observe"` and full field names). Shorter tags would save about 20 more
  bytes a record, but every faculty's parser and the tag test would change. Not needed for the target.
- A body folder is still 1.5-4x embodb's files on M / K / N, because the journal is history. `trim` drops history
  before a point; a compact history (delta of `t`, binary records) would be a new row if bytes matter more than
  readable lines.
- Readers of v9 must be upgraded before writers of v10 touch the same body (no deployed readers yet: the runtime
  still uses embodb until NXDB-58.13).

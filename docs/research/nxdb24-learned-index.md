# NXDB-24: when a learned index beats a binary search, and why NXDB has no lookup that big

Measured 26 December 2026 in the cloud container, release profile, 20,000 lookups per figure (half of them keys that
are not there). Test: `crates/nxdb/tests/nxdb24_learned_index.rs` (ignored; run with `--release --ignored
--nocapture`). The row claimed `tiers::LearnedCdfIndex` is "faster than B-tree / FTS5 lookup at equal recall", and
the honesty pass of 26 December found nothing calls it. This is the number that decides the row.

## Method

`LearnedCdfIndex::build` fits one straight line to the sorted keys and records the worst prediction error, so a
lookup binary-searches only inside a window of that width. Both methods answer every probe before either is timed,
and the answers must match: the comparison is at equal recall by construction. The index keeps its own copy of the
keys, so each method is timed twice (plain, learned, learned, plain) and the better of its two runs is reported,
which cancels most of the cache-warming bias rather than hiding it.

Two key shapes: **uniform**, keys spread over the whole 64-bit range (what a digest looks like: a content id, a
partition hash, the first eight bytes of a hashed key), and **clustered**, sixteen dense groups with wide gaps (what
a prefixed name looks like: app, screen, document family).

## Result

| Keys | Shape | Window | Binary search | Learned index | Change |
|---|---|---|---|---|---|
| 1,000 | uniform | 61 | 8.2 ns | 11.8 ns | −43 % |
| 1,000 | clustered | 125 | 8.1 ns | 13.0 ns | −60 % |
| 10,000 | uniform | 137 | 14.2 ns | 17.7 ns | −24 % |
| 10,000 | clustered | 1,249 | 15.3 ns | 19.9 ns | −30 % |
| 100,000 | uniform | 421 | 28.0 ns | 22.0 ns | **+22 %** |
| 100,000 | clustered | 12,481 | 25.3 ns | 34.1 ns | −35 % |
| 1,000,000 | uniform | 2,175 | 136.2 ns | 108.5 ns | **+20 %** |
| 1,000,000 | clustered | 121,343 | 132.1 ns | 140.8 ns | −7 % |

Two conditions, both needed: **at least about 100,000 keys**, and **keys spread evenly**. Below that the line's
arithmetic and the second array cost more than the comparisons they save. With clustered keys one straight line fits
badly — at a million keys the window is 121,343 wide, an eighth of the array — and the index loses at every size.

## Verdict: it stays a library, and now the row says why

No lookup in NXDB meets both conditions today:

- `router.rs` searches postings by leaf id (`binary_search_by_key`); those arrays are bounded by the store's leaf
  count, which is in the hundreds to thousands, not 100,000.
- `body_kb.rs::block_of` searches the first key of each keyed block, bounded by the block count, and those keys are
  prefixed names, the shape that loses.
- Partition files are found by name on disk, not by searching a large sorted array in RAM, and `compose.rs` reads at
  most 256 partitions for one answer (`MAX_PARTITIONS_READ`). The million in `placement::MAX_PARTITIONS` is a cap on
  what a plan may place, not an array a lookup walks.

So the honest status is "library, measured, no gain here" rather than "library, nobody looked". To connect it later,
two things must be true: a hot lookup over at least about 100,000 sorted keys, and keys that are digests or hashes
rather than names. A sorted index of content ids (NXDB-62 content-addressed sharing, if one store ever holds that
many tensors) is the first candidate; a prefixed-name index is not, unless the line is replaced by a piecewise fit,
which is a different piece of work and would have to be measured again.

## Limitations

- One machine, one container, release profile, keys and probes generated in the test. A different cache size moves
  the crossover; the shape of the answer (the two conditions) does not depend on it.
- The index holds its own copy of the keys. A version that borrows the array would save that memory and some cache
  pressure, and would be worth re-measuring if a candidate lookup ever appears.

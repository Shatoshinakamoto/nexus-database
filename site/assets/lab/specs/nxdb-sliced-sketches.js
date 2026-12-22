/**
 * File: site/assets/lab/specs/nxdb-sliced-sketches.js
 * Purpose: Visual Lab spec for the sliced word-pair sketch. It follows crates/nxdb/src/sliced.rs for the size
 *          of the sliced file (`words_for`, `Group::row_bytes`, the `MAX_SLICED_BYTES` refusal in `build`) and
 *          `Store::open_inner` in crates/nxdb/src/store.rs for the choice between rows in RAM, rows read from
 *          disk, the per-partition sketches, or topics only.
 * Inputs:  slider values (partitions, word pairs per partition, RAM cap) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: `MAX_SLICED_BYTES` (4 << 30 bytes = 4 GiB) and the 64 partitions per row word in
 *          `words_for` (sliced.rs); `DEFAULT_SKETCH_BITS` (4), the least filter size of 64 bits and the hash
 *          count `round(bits x ln 2)` in `Bloom::with_bits`, the 20-byte header in `Bloom::encoded_len`
 *          (router.rs); `DEFAULT_SKETCH_RAM_MB` (1024) and `MAX_PARTITIONS` (1,000,000) in store.rs.
 *          `CHUNK` (64 << 10 bytes = 64 KiB) in sliced.rs is the chunk size of the sliced file; a row read from
 *          disk goes through `PartitionReader::read_range` (partition.rs), which reads and hashes every whole
 *          chunk the row touches.
 *          The lab's store has one filter size, so the sliced file has one group.
 */

/** `DEFAULT_SKETCH_BITS` in router.rs: bits per word pair of a store built without --sketch-bits. */
const DEFAULT_SKETCH_BITS = 4;
/** Bytes before the filter bits in a stored per-partition sketch (`Bloom::encoded_len`). */
const SKETCH_HEAD = 20;
/** `MAX_SLICED_BYTES` in sliced.rs: `4 << 30`. `build` refuses a larger sliced form. */
const MAX_SLICED_BYTES = 4294967296;
/** One MiB in bytes. The cap is given in MiB: `sketch_ram_mb.saturating_mul(1 << 20)` in store.rs. */
const MIB = 1048576;

/** Writes a whole number with thousands separators, the same on every machine. */
const num = (v) => v.toLocaleString('en-US');
/** Writes a size in MiB with two decimals. */
const mib = (bytes) => `${(bytes / MIB).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })} MiB`;

export default {
  id: 'nxdb-sliced-sketches',
  title: 'Sliced sketch: filter rows read from disk when RAM is short',
  summary: 'When the per-partition sketches (small word-pair filters) do not fit the RAM cap, NXDB can keep the same bits in one file turned on its side: one row per bit position, one column per partition. A question then reads only the rows its word pairs point to, so exact phrases are still found without loading every sketch.',
  status: 'opt-in',
  statusNote: 'Used once nxdb store slice STORE has written sketch-sliced.nxdbp. --sliced auto (default of store batch and mcp) keeps the rows in RAM when they fit. one-shot (default of store query and compose) reads them from disk. off ignores the file.',
  sources: [
    { path: 'crates/nxdb/src/sliced.rs', symbols: ['SlicedSketch', 'SlicedUse', 'words_for', 'row_bytes', 'MAX_SLICED_BYTES', 'CHUNK', 'build', 'pass'] },
    { path: 'crates/nxdb/src/store.rs', symbols: ['open_inner', 'DEFAULT_SKETCH_RAM_MB', 'prefer_sliced', 'fits', 'load_sketches'] },
    { path: 'crates/nxdb/src/router.rs', symbols: ['bloom_index', 'with_bits', 'encoded_len', 'DEFAULT_SKETCH_BITS', 'sketch_pass_items'] },
    { path: 'crates/nxdb/src/bin/nxdb.rs', symbols: ['sliced_flag_or', 'OneShot'] },
    { path: 'crates/nxdb/src/partition.rs', symbols: ['read_range', 'chunk_bytes'] },
  ],
  formula: 'row = ceil(partitions ÷ 64) × 8 bytes;  sliced = m × row bytes, refused over 4 GiB;  auto: rows in RAM when sliced <= cap, else per-partition sketches if those fit, else rows on disk;  a question reads up to k rows per word pair',
  archetype: 'tiers',
  nodes: ['Partition filters', 'Sliced rows', 'RAM or disk', 'One question'],
  controls: [
    { id: 'parts', label: 'Partitions in the store', min: 1000, max: 1000000, step: 1000, value: 1000, unit: 'partitions' },
    { id: 'pairs', label: 'Word pairs per partition', min: 1000, max: 200000, step: 1000, value: 10000, unit: 'pairs' },
    { id: 'cap', label: 'Sketch RAM cap', min: 0, max: 2048, step: 1, value: 1024, unit: 'MiB' },
  ],
  modes: [
    { id: 'auto', label: 'Batch or server (auto)' },
    { id: 'one-shot', label: 'One question (one-shot)' },
    { id: 'off', label: 'Sliced file not used (off)' },
  ],

  /**
   * @param {{parts:number, pairs:number, cap:number}} p Clean slider values.
   * @param {string} mode 'auto', 'one-shot' or 'off': the --sliced choice (`SlicedUse`).
   */
  model(p, mode) {
    // Bloom::with_bits at the default 4 bits per pair: filter bits m and hash count k of every partition.
    const wanted = Math.max(p.pairs, 1) * DEFAULT_SKETCH_BITS;
    let m = 64;
    while (m < wanted) m *= 2;
    const hashes = Math.max(1, Math.round(DEFAULT_SKETCH_BITS * Math.LN2));
    // Store::open_inner: `sketch_bytes`, the per-partition sketch segments added up (20 + m / 8 bytes each).
    const perPartition = p.parts * (SKETCH_HEAD + m / 8);
    // sliced.rs words_for: 64-bit words per row, one bit per partition, at least one word.
    const words = Math.max(1, Math.ceil(p.parts / 64));
    // Group::row_bytes and Group::bytes: one row, then m rows.
    const rowBytes = words * 8;
    const sliced = m * rowBytes;
    // sliced::build: `if total > MAX_SLICED_BYTES` returns an error and writes no file.
    const refused = sliced > MAX_SLICED_BYTES;
    const capBytes = p.cap * MIB;
    // Store::open_inner: `fits = sketch_bytes <= cap`.
    const fits = perPartition <= capBytes;

    // Store::open_inner, by SlicedUse. Outcomes: 'ram' and 'disk' use the sliced rows, 'own' loads the
    // per-partition sketches, 'topics' leaves the router without any sketch.
    let where;
    if (mode === 'off' || refused) {
      // Off, or no file to prefer: `keep` is true only when the per-partition sketches fit the cap.
      where = fits ? 'own' : 'topics';
    } else if (mode === 'one-shot') {
      // OneShot opens the sliced file with a RAM cap of 0, so the rows always stay on disk.
      where = 'disk';
    } else if (sliced <= capBytes) {
      // Auto: SlicedSketch::open keeps the rows in RAM when `total <= ram_cap`.
      where = 'ram';
    } else {
      // Auto, rows over the cap: the per-partition sketches when they fit, else the rows from disk.
      where = fits ? 'own' : 'disk';
    }
    const usesRows = where === 'ram' || where === 'disk';
    const openState = refused ? 'bad' : (where === 'ram' || where === 'own' ? 'ok' : 'warn');
    const names = { ram: 'sliced rows in RAM', disk: 'sliced rows read from disk', own: 'per-partition sketches in RAM', topics: 'no sketch, topics only' };

    let openText;
    if (refused) openText = `There is no sliced file to open. The store falls back as if it had none: ${fits ? 'the per-partition sketches fit the cap and are loaded' : 'the per-partition sketches do not fit the cap either, so no sketch is used'}.`;
    else if (mode === 'off') openText = `With --sliced off the file is ignored. The per-partition sketches take ${mib(perPartition)}. ${fits ? 'They fit the cap and are loaded.' : 'They are over the cap, so no sketch is used.'}`;
    else if (mode === 'one-shot') openText = 'A command that answers one question would not win back the time to load every row. It opens the file with a RAM allowance of 0, so the rows stay on disk whatever the cap is.';
    else if (where === 'ram') openText = `The rows take ${mib(sliced)}, at most the cap of ${num(p.cap)} MiB, so they are all read, checked and kept in memory.`;
    else if (where === 'own') openText = `The rows are over the cap, but the per-partition sketches (${mib(perPartition)}) fit it. Those are loaded and the sliced file is not used.`;
    else openText = `The rows (${mib(sliced)}) and the per-partition sketches (${mib(perPartition)}) are both over the cap of ${num(p.cap)} MiB. The rows stay on disk and are read when a question needs them.`;

    let askText;
    if (where === 'disk') askText = `Each word pair of the question points to up to ${hashes} rows of ${num(rowBytes)} bytes. For each row, the 64 KiB pieces (chunks) of the file that hold it are read and checked against their stored hashes. A partition passes when its bit is set in every row.`;
    else if (where === 'ram') askText = `Each word pair of the question points to up to ${hashes} rows. The rows are already in memory. A partition passes when its bit is set in every row, the same answer its own sketch would give.`;
    else if (where === 'own') askText = 'Each partition\'s own sketch is tested in memory. The answer is the same set of partitions the sliced rows would give.';
    else askText = 'No sketch can be tested, so the router cannot rule partitions out by word pair. It picks the partitions of the best-matching topics instead.';

    const meter = {
      title: 'Sliced rows against the cap',
      total: Math.max(sliced, capBytes),
      parts: [{ value: sliced, cls: refused ? 'over' : (sliced <= capBytes ? 'ok' : 'warn') }],
      marks: [{ value: capBytes }],
      left: `Rows ${mib(sliced)}`,
      right: `Cap ${num(p.cap)} MiB`,
    };

    return {
      metric: { label: 'Sliced rows in total', value: sliced / MIB, unit: 'MiB', limit: p.cap },
      steps: [
        {
          title: 'Start from each partition\'s filter',
          text: `A partition is one file of documents. Its sketch is a filter of ${num(m)} bits that records its word pairs. Each pair switches on up to ${hashes} bits. Together the ${num(p.parts)} sketches take ${mib(perPartition)}.`,
          node: 0,
          state: 'ok',
          kv: [['Filter bits (m)', num(m)], ['Bits set per pair (k)', hashes], ['Per-partition sketches', mib(perPartition)]],
        },
        {
          title: 'Turn the filters on their side',
          text: `The sliced file has one row for each of the ${num(m)} bit positions. A row holds that bit of every partition, packed 64 partitions to a word: ${num(words)} words, ${num(rowBytes)} bytes.`,
          node: 1,
          state: 'ok',
          kv: [['Rows', num(m)], ['Bytes per row', num(rowBytes)], ['All rows', mib(sliced)]],
        },
        {
          title: 'Check the size limit when the file is built',
          text: refused
            ? `${num(m)} rows x ${num(rowBytes)} bytes is over the limit of 4 GiB. nxdb store slice stops with an error and writes no file.`
            : `${num(m)} rows x ${num(rowBytes)} bytes is within the limit of 4 GiB, so nxdb store slice writes the file. It names the exact partitions it was built from, so a stale file is never used.`,
          node: 1,
          state: refused ? 'bad' : 'ok',
          kv: [['All rows', mib(sliced)], ['Limit', '4,096.00 MiB'], ['File written', refused ? 'no, refused' : 'yes', refused ? 'bad' : 'good']],
        },
        {
          title: 'Choose where the rows live when the store opens',
          text: openText,
          node: 2,
          state: openState,
          kv: [['Cap', `${num(p.cap)} MiB`], ['Sliced rows', mib(sliced)], ['Per-partition sketches', mib(perPartition)], ['Used', names[where], openState === 'ok' ? 'good' : openState]],
          meter,
        },
        {
          title: 'Answer a question',
          text: askText,
          node: 3,
          state: openState,
          kv: [['Rows per word pair', usesRows ? `up to ${hashes}` : 'none read'], ['Read from disk per row', where === 'disk' ? 'the 64 KiB chunks that hold it' : 'nothing'], ['Sketch path', names[where], openState === 'ok' ? 'good' : openState]],
          meter,
        },
      ],
    };
  },

  // Worked by hand from sliced.rs (words_for, row_bytes, MAX_SLICED_BYTES) and Store::open_inner.
  // 10,000 pairs x 4 bits = 40,000 -> m = 65,536 bits. Per-partition sketch = 20 + 8,192 = 8,212 bytes.
  // 1,000 partitions: ceil(1,000 / 64) = 16 words = 128 bytes a row. 65,536 x 128 = 8,388,608 bytes = 8 MiB.
  //   auto, cap 1,024 MiB: 8 <= 1,024, rows in RAM. one-shot: rows on disk whatever the cap.
  // 200,000 partitions: 3,125 words = 25,000 bytes a row. 65,536 x 25,000 = 1,638,400,000 bytes = 1,562.5 MiB.
  //   Per-partition: 200,000 x 8,212 = 1,642,400,000 bytes = 1,566.3 MiB. Both over 1,024 MiB.
  //   auto: rows on disk. off: no sketch, topics only.
  // 1,000,000 partitions: 15,625 words = 125,000 bytes a row. 65,536 x 125,000 = 8,192,000,000 bytes
  //   = 7,812.5 MiB, over 4,096 MiB: the build is refused.
  // 200,000 pairs x 4 = 800,000 -> m = 1,048,576. 1,000 partitions: 1,048,576 x 128 = 134,217,728 bytes = 128 MiB.
  //   Per-partition: 1,000 x (20 + 131,072) = 131,092,000 bytes = 125.02 MiB. Cap 126 MiB: the rows do not
  //   fit but the per-partition sketches do, so auto loads those.
  checks: [
    { params: { parts: 1000, pairs: 10000, cap: 1024 }, mode: 'auto', metric: 8, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { parts: 1000, pairs: 10000, cap: 1024 }, mode: 'one-shot', metric: 8, states: ['ok', 'ok', 'ok', 'warn', 'warn'] },
    { params: { parts: 200000, pairs: 10000, cap: 1024 }, mode: 'auto', metric: 1562.5, states: ['ok', 'ok', 'ok', 'warn', 'warn'] },
    { params: { parts: 200000, pairs: 10000, cap: 1024 }, mode: 'off', metric: 1562.5, states: ['ok', 'ok', 'ok', 'warn', 'warn'] },
    { params: { parts: 1000000, pairs: 10000, cap: 1024 }, mode: 'auto', metric: 7812.5, states: ['ok', 'ok', 'bad', 'bad', 'bad'] },
    { params: { parts: 1000, pairs: 200000, cap: 126 }, mode: 'auto', metric: 128, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
  ],
};

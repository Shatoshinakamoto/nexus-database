/**
 * File: site/assets/lab/specs/nxdb-partition-sketches.js
 * Purpose: Visual Lab spec for the per-partition word-pair sketches and their RAM cap. It follows
 *          `Bloom::with_bits` and `Bloom::encoded_len` in crates/nxdb/src/router.rs for the size of one sketch,
 *          and `Store::open_inner` in crates/nxdb/src/store.rs for the rule that keeps the sketches in memory
 *          only when their total fits the cap.
 * Inputs:  slider values (partitions, word pairs per partition, RAM cap) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: `DEFAULT_SKETCH_BITS` (4 bits per word pair) in router.rs; the 20-byte sketch
 *          header in `Bloom::encoded_len` (20 plus 8 bytes per 64-bit filter word); the least filter size of 64 bits and the
 *          hash count `round(bits x ln 2)` in `Bloom::with_bits`; `DEFAULT_SKETCH_RAM_MB` (1024) and
 *          `MAX_PARTITIONS` (1,000,000, the top of the first slider) in store.rs. The 8 and 16 bit cases are
 *          values the --sketch-bits flag of `nxdb store build` accepts (1 to 32), not defaults.
 */

/** `DEFAULT_SKETCH_BITS` in router.rs: bits per word pair when --sketch-bits is not given. */
const DEFAULT_SKETCH_BITS = 4;
/** Bytes before the filter bits in a stored sketch: magic 8 + bit count 8 + hash count 4 (`Bloom::to_bytes`). */
const SKETCH_HEAD = 20;
/** One MiB in bytes. The cap is given in MiB: `sketch_ram_mb.saturating_mul(1 << 20)` in store.rs. */
const MIB = 1048576;

/** Writes a whole number with thousands separators, the same on every machine. */
const num = (v) => v.toLocaleString('en-US');
/** Writes a size in MiB with two decimals. */
const mib = (bytes) => `${(bytes / MIB).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })} MiB`;

export default {
  id: 'nxdb-partition-sketches',
  title: 'Word-pair sketches per partition and their RAM cap',
  summary: 'Each partition (one file of documents) carries a sketch: a small bit filter of its word pairs that answers "may be here" or "surely not here". When a store opens, the sketches are loaded into memory only if together they fit a cap. Over the cap, a store without a sliced sketch file routes questions by topic only.',
  status: 'on',
  statusNote: 'On by default. nxdb store build writes one sketch per partition (--sketch-bits, default 4). Opening a store loads them up to --sketch-ram-mb (default 1024 MiB). A sliced sketch file, when present, is tried first.',
  sources: [
    { path: 'crates/nxdb/src/router.rs', symbols: ['DEFAULT_SKETCH_BITS', 'with_bits', 'encoded_len', 'sketch_of', 'sketches_ready', 'select_hybrid'] },
    { path: 'crates/nxdb/src/store.rs', symbols: ['DEFAULT_SKETCH_RAM_MB', 'MAX_PARTITIONS', 'open_inner', 'load_sketches', 'sketch_bytes', 'sketches_in_ram'] },
    { path: 'crates/nxdb/src/bin/nxdb.rs', symbols: ['DEFAULT_SKETCH_RAM_MB', 'DEFAULT_SKETCH_BITS'] },
  ],
  formula: 'm = smallest power of two >= word pairs × bits per pair (at least 64);  sketch = 20 + m ÷ 8 bytes;  total = partitions × sketch;  loaded when total <= cap × 1,048,576',
  archetype: 'tiers',
  nodes: ['Word pairs', 'One sketch', 'All sketches', 'RAM cap'],
  controls: [
    { id: 'parts', label: 'Partitions in the store', min: 1000, max: 1000000, step: 1000, value: 1000, unit: 'partitions' },
    { id: 'pairs', label: 'Word pairs per partition', min: 1000, max: 200000, step: 1000, value: 10000, unit: 'pairs' },
    { id: 'cap', label: 'Sketch RAM cap', min: 0, max: 2048, step: 8, value: 1024, unit: 'MiB' },
  ],
  modes: [
    { id: 'bits-4', label: '4 bits per pair (default)' },
    { id: 'bits-8', label: '8 bits per pair' },
    { id: 'bits-16', label: '16 bits per pair' },
  ],

  /**
   * @param {{parts:number, pairs:number, cap:number}} p Clean slider values.
   * @param {string} mode 'bits-4', 'bits-8' or 'bits-16': the --sketch-bits value the store was built with.
   */
  model(p, mode) {
    const bits = mode === 'bits-8' ? 8 : (mode === 'bits-16' ? 16 : DEFAULT_SKETCH_BITS);
    // Bloom::with_bits: m = (n.max(1) * bits).next_power_of_two().max(64).
    const wanted = Math.max(p.pairs, 1) * bits;
    let m = 64;
    while (m < wanted) m *= 2;
    // Bloom::with_bits: k = round(bits x ln 2), at least 1.
    const hashes = Math.max(1, Math.round(bits * Math.LN2));
    // Bloom::encoded_len: the 20-byte header plus the filter bits as bytes.
    const sketchBytes = SKETCH_HEAD + m / 8;
    // Store::open_inner adds up `sketch_bytes` of every partition.
    const total = p.parts * sketchBytes;
    // Store::open_inner: `cap = sketch_ram_mb * 2^20`, then `keep &= sketch_bytes <= cap`.
    const capBytes = p.cap * MIB;
    const keep = total <= capBytes;
    const state = keep ? 'ok' : 'warn';

    const meter = {
      title: 'Sketches against the cap',
      total: Math.max(total, capBytes),
      parts: [{ value: total, cls: keep ? 'ok' : 'warn' }],
      marks: [{ value: capBytes }],
      left: `Sketches ${mib(total)}`,
      right: `Cap ${num(p.cap)} MiB`,
    };

    return {
      metric: { label: 'All sketches together', value: total / MIB, unit: 'MiB', limit: p.cap },
      steps: [
        {
          title: 'Collect the word pairs of one partition',
          text: `A partition is one file of documents. Every two words that stand next to each other in a document form a word pair. This partition has ${num(p.pairs)} of them, repeats included.`,
          node: 0,
          state: 'ok',
          kv: [['Word pairs', num(p.pairs)], ['Bits per pair', bits]],
        },
        {
          title: 'Size the sketch',
          text: `The sketch is a Bloom filter: a row of bits where each pair switches on up to ${hashes} bits. Its size is ${num(p.pairs)} x ${bits} bits rounded up to a power of two, which is ${num(m)} bits. A 20-byte header is stored in front.`,
          node: 1,
          state: 'ok',
          kv: [['Bits wanted', num(wanted)], ['Filter bits (m)', num(m)], ['Bits set per pair (k)', hashes], ['One sketch', `${num(sketchBytes)} bytes`]],
        },
        {
          title: 'Add up the sketches of every partition',
          text: `The store has ${num(p.parts)} partitions. The router file lists the sketch size of each one, so the total is known before any sketch is read: ${num(p.parts)} x ${num(sketchBytes)} bytes.`,
          node: 2,
          state: 'ok',
          kv: [['Partitions', num(p.parts)], ['All sketches', mib(total)]],
        },
        {
          title: 'Compare the total with the RAM cap',
          text: keep
            ? `The total is at most the cap of ${num(p.cap)} MiB, so every sketch is read from its partition file, checked and kept in memory. This lab's store has no sliced sketch file. When there is one, it is tried first.`
            : `The total is over the cap of ${num(p.cap)} MiB, so no sketch is loaded. This lab's store has no sliced sketch file. When there is one, it can still be read from disk.`,
          node: 3,
          state,
          kv: [['Cap', `${num(p.cap)} MiB`], ['Total', mib(total)], ['Kept in memory', keep ? 'yes' : 'no', keep ? 'good' : 'warn']],
          meter,
        },
        {
          title: 'Route a question',
          text: keep
            ? 'With every sketch in memory the router can test each partition for the word pairs of a question. It picks the partitions that may hold all of them, and falls back to topics when none or too many pass.'
            : 'Without sketches the router cannot rule partitions out by word pair. It picks the partitions of the best-matching topics instead.',
          node: 3,
          state,
          kv: [['Sketch test available', keep ? 'yes' : 'no', keep ? 'good' : 'warn'], ['Routing', keep ? 'sketch, then topics' : 'topics only', keep ? 'good' : 'warn']],
          meter,
        },
      ],
    };
  },

  // Worked by hand from Bloom::with_bits, Bloom::encoded_len and the cap test in Store::open_inner.
  // 10,000 pairs x 4 bits = 40,000 bits. The next power of two is 65,536 bits = 8,192 bytes, plus 20 = 8,212 bytes.
  // 1,000 partitions: 8,212,000 bytes / 1,048,576 = 7.8316 MiB. Under 1,024 MiB: kept. Cap 0: not kept.
  // 200,000 partitions: 1,642,400,000 bytes = 1,566.31 MiB. Over 1,024 MiB: not kept.
  // 8 bits: 80,000 bits -> 131,072 bits = 16,384 bytes, plus 20 = 16,404. x 1,000 = 16,404,000 bytes = 15.6441 MiB.
  // 16 bits: 160,000 bits -> 262,144 bits = 32,768 bytes, plus 20 = 32,788. x 1,000 = 32,788,000 bytes = 31.2691 MiB.
  checks: [
    { params: { parts: 1000, pairs: 10000, cap: 1024 }, mode: 'bits-4', metric: 7.8316, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { parts: 200000, pairs: 10000, cap: 1024 }, mode: 'bits-4', metric: 1566.31, states: ['ok', 'ok', 'ok', 'warn', 'warn'] },
    { params: { parts: 1000, pairs: 10000, cap: 0 }, mode: 'bits-4', metric: 7.8316, states: ['ok', 'ok', 'ok', 'warn', 'warn'] },
    { params: { parts: 1000, pairs: 10000, cap: 1024 }, mode: 'bits-8', metric: 15.6441, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { parts: 1000, pairs: 10000, cap: 1024 }, mode: 'bits-16', metric: 31.2691, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
  ],
};

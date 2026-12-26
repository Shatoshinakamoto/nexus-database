/**
 * File: site/assets/lab/specs/nxdb-ternary-extents.js
 * Purpose: Visual Lab spec for storing three-value weights. It follows `pack_ternary`, `unpack_ternary`,
 *          `save_ternary_tensor` and `load_ternary_tensor` in crates/nxdb/src/families.rs: each weight is -1, 0 or
 *          +1, takes 2 bits, and four of them share one byte. The packed bytes go into a partition file with one
 *          SHA-256 hash for every 1 MiB.
 * Inputs:  slider values (rows and columns of the weight table) cleaned by ../studio-model.js, and the case (all
 *          weights valid, one weight that is not, file changed on disk).
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: `pack_ternary` (codes -1 = 0, 0 = 1, +1 = 2; 4 per byte; `div_ceil(4)` bytes),
 *          `unpack_ternary` (code 3 is refused), `write_single_seg` (chunks of `DEFAULT_CHUNK` bytes for every
 *          size), all in families.rs; `DEFAULT_CHUNK` (1 << 20 = 1 MiB) in partition.rs. The code takes one flat list of weights. Rows and columns are this lab's way to give
 *          its length, and the sizes are examples. A zero is stored like the other two values: nothing is skipped.
 */

const KIB = 1024;
/** families.rs `pack_ternary`: four 2-bit codes in one byte. */
const PER_BYTE = 4;
/** partition.rs `DEFAULT_CHUNK`, which families.rs `write_single_seg` uses for every size. */
const CHUNK = 1024 * KIB;

const num = (v) => v.toLocaleString('en-US');

export default {
  id: 'nxdb-ternary-extents',
  title: 'Three-value weights packed four to a byte',
  summary: 'Some models use weights that are only -1, 0 or +1. Two bits are enough for three values, so four weights fit in one byte. This NXDB code packs such weights, saves them in a file with a SHA-256 hash for each 1 MiB, and checks the hashes when it loads them. A zero takes the same 2 bits as the other values.',
  status: 'experimental',
  statusNote: 'Library code only: save_ternary_tensor and load_ternary_tensor in families.rs. Only a unit test calls them. No nxdb command packs a model this way, and no model in this repository reads these files.',
  sources: [
    { path: 'crates/nxdb/src/families.rs', symbols: ['pack_ternary', 'unpack_ternary', 'save_ternary_tensor', 'load_ternary_tensor', 'write_single_seg'] },
    { path: 'crates/nxdb/src/partition.rs', symbols: ['DEFAULT_CHUNK', 'manifest_room', 'read_range'] },
  ],
  formula: 'packed bytes = weights ÷ 4, rounded up;  chunks = packed bytes ÷ 1 MiB, rounded up;  loaded only if every chunk matches its hash',
  archetype: 'matrix',
  nodes: ['Weights -1, 0, +1', '2-bit codes', 'Checked file', 'Loaded weights'],
  controls: [
    { id: 'rows', label: 'Rows of weights', min: 128, max: 4096, step: 1, value: 1024, unit: 'rows' },
    { id: 'cols', label: 'Weights in each row', min: 128, max: 4096, step: 1, value: 1024, unit: 'weights' },
  ],
  modes: [
    { id: 'valid', label: 'All weights are -1, 0 or +1' },
    { id: 'invalid', label: 'One weight is 2' },
    { id: 'damaged', label: 'One byte changed on disk' },
  ],

  /**
   * @param {{rows:number, cols:number}} p Clean slider values.
   * @param {string} mode 'valid', 'invalid' or 'damaged'.
   */
  model(p, mode) {
    const weights = p.rows * p.cols;
    // pack_ternary: any value other than -1, 0 and 1 ends the call with an error and no bytes.
    const valid = mode !== 'invalid';
    const packed = valid ? Math.ceil(weights / PER_BYTE) : 0;
    // write_single_seg: chunks of 1 MiB whatever the packed size; the last one may be shorter.
    const chunks = Math.ceil(packed / CHUNK);
    const saved = valid;
    // read_range: every chunk is compared with its hash before a byte is returned.
    const hashOk = saved && mode !== 'damaged';

    const noFile = 'Nothing was packed, so there is nothing to load.';
    const spare = packed * PER_BYTE - weights;
    let packText = `Four codes share one byte. ${num(weights)} weights need ${num(packed)} bytes. Zeros are packed like the other values. None is left out.`;
    if (!valid) packText = 'No bytes were made, because the list was refused.';
    else if (spare > 0) packText += ' The last byte is only partly used.';

    return {
      metric: { label: 'Packed size', value: packed / KIB, unit: 'KiB' },
      steps: [
        {
          title: 'Give each weight a code',
          text: valid
            ? 'Every weight must be -1, 0 or +1. Each one is written as a 2-bit code. Two bits can hold four codes, so one code is left unused.'
            : 'Every weight must be -1, 0 or +1. One weight in this list is 2. The whole list is refused, so a wrong value never turns into a wrong weight.',
          node: 0,
          state: valid ? 'ok' : 'bad',
          kv: [['Weights', num(weights)], ['Result', valid ? 'All have a code' : 'Refused', valid ? 'good' : 'bad']],
          table: { title: 'Codes', head: ['Weight', 'Code', 'Bits'], rows: [{ cells: ['-1', '0', '00'] }, { cells: ['0', '1', '01'] }, { cells: ['+1', '2', '10'] }, { cells: ['not used', '3', '11'], cls: 'dim' }] },
        },
        {
          title: 'Pack four weights into a byte',
          text: packText,
          node: 1,
          state: valid ? 'ok' : 'bad',
          kv: [['As one byte each', `${num(weights)} bytes`], ['Packed', valid ? `${num(packed)} bytes` : 'none']],
          meter: {
            title: 'Packed against one byte each',
            total: weights,
            parts: [{ value: packed, cls: 'ok' }],
            left: valid ? `Packed ${num(packed)} bytes` : 'Nothing packed',
            right: `One byte each ${num(weights)}`,
          },
        },
        {
          title: 'Save it with a hash',
          text: saved
            ? `The packed bytes are cut into chunks of 1 MiB and each chunk gets a SHA-256 hash. The last chunk may be shorter. ${chunks === 1 ? 'These weights fit in one chunk.' : `These weights take ${chunks} chunks.`} A list may have any length.`
            : 'Nothing was packed, so no file is written.',
          node: 2,
          state: saved ? 'ok' : 'bad',
          kv: [['Chunks of 1 MiB', saved ? num(chunks) : 'none'], ['Result', saved ? 'Saved' : 'Refused, no file', saved ? 'good' : 'bad']],
        },
        {
          title: 'Load it and check every hash',
          text: !saved ? noFile : (hashOk
            ? 'The loader reads the packed bytes and compares every chunk with the hash made when it was saved. All match.'
            : 'One byte changed on disk. Its chunk no longer matches the hash made when it was saved. The loader refuses the file.'),
          node: 2,
          state: hashOk ? 'ok' : 'bad',
          kv: [['Hash', !saved ? 'no file' : (hashOk ? 'matches' : 'does not match'), hashOk ? 'good' : 'bad']],
        },
        {
          title: 'Turn the codes back into weights',
          text: !saved ? noFile : (hashOk
            ? 'The file also holds the number of weights, so the loader knows where to stop. It gets back exactly the weights that were saved. The unused code 3 would be refused here.'
            : 'No weights are handed over, because the hash was wrong.'),
          node: 3,
          state: hashOk ? 'ok' : 'bad',
          kv: [['Weights loaded', hashOk ? num(weights) : 'none', hashOk ? 'good' : 'bad']],
        },
      ],
    };
  },

  // Worked by hand from pack_ternary and write_single_seg.
  // 1. 1,024 x 1,024 = 1,048,576 weights / 4 = 262,144 bytes = 256 KiB. One chunk: saved.
  // 2. 129 x 129 = 16,641 / 4 = 4,160.25, rounded up 4,161 bytes = 4.063477 KiB: saved.
  // 3. 2,049 x 2,048 = 4,196,352 / 4 = 1,049,088 bytes = 1,024.5 KiB. Over 1,048,576, so two chunks: saved.
  // 4. 4,096 x 2,048 = 8,388,608 / 4 = 2,097,152 bytes = 2,048 KiB, two chunks: saved.
  // 5. One weight is 2: refused, nothing packed.
  // 6. One byte changed on disk: packed and saved, then refused by the hash check.
  checks: [
    { params: { rows: 1024, cols: 1024 }, mode: 'valid', metric: 256, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { rows: 129, cols: 129 }, mode: 'valid', metric: 4.063477, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { rows: 2049, cols: 2048 }, mode: 'valid', metric: 1024.5, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { rows: 4096, cols: 2048 }, mode: 'valid', metric: 2048, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { rows: 1024, cols: 1024 }, mode: 'invalid', metric: 0, states: ['bad', 'bad', 'bad', 'bad', 'bad'] },
    { params: { rows: 1024, cols: 1024 }, mode: 'damaged', metric: 256, states: ['ok', 'ok', 'ok', 'bad', 'bad'] },
  ],
};

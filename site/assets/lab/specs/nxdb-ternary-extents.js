/**
 * File: site/assets/lab/specs/nxdb-ternary-extents.js
 * Purpose: Visual Lab spec for storing three-value weights. It follows `pack_ternary`, `unpack_ternary`,
 *          `save_ternary_tensor` and `load_ternary_tensor` in crates/nxdb/src/families.rs: each weight is -1, 0 or
 *          +1, takes 2 bits, and four of them share one byte. The packed bytes go into a partition file with one
 *          SHA-256 hash.
 * Inputs:  slider values (rows and columns of the weight table) cleaned by ../studio-model.js, and the case (all
 *          weights valid, one weight that is not, file changed on disk).
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: `pack_ternary` (codes -1 = 0, 0 = 1, +1 = 2; 4 per byte; `div_ceil(4)` bytes),
 *          `unpack_ternary` (code 3 is refused), `write_single_seg` (chunk size = the larger of 1 << 20 bytes and
 *          the packed size), all in families.rs; `MAX_CHUNK` (64 MiB) and the power-of-two rule in `create_inner`
 *          in partition.rs. The code takes one flat list of weights. Rows and columns are this lab's way to give
 *          its length, and the sizes are examples. A zero is stored like the other two values: nothing is skipped.
 */

const KIB = 1024;
/** families.rs `pack_ternary`: four 2-bit codes in one byte. */
const PER_BYTE = 4;
/** families.rs `write_single_seg`: let cb = (1u64 << 20).max(len). */
const LEAST_CHUNK = 1024 * KIB;
/** partition.rs `MAX_CHUNK`: 64 << 20. */
const MAX_CHUNK = 64 * 1024 * KIB;

/** partition.rs `create_inner`: a chunk size must be a power of two, at most 64 MiB. */
function chunkAllowed(b) {
  let x = b;
  while (x > 1 && x % 2 === 0) x /= 2;
  return x === 1 && b <= MAX_CHUNK;
}

const num = (v) => v.toLocaleString('en-US');

export default {
  id: 'nxdb-ternary-extents',
  title: 'Three-value weights packed four to a byte',
  summary: 'Some models use weights that are only -1, 0 or +1. Two bits are enough for three values, so four weights fit in one byte. This NXDB code packs such weights, saves them in a file with a SHA-256 hash and checks that hash when it loads them. A zero takes the same 2 bits as the other values.',
  status: 'experimental',
  statusNote: 'Library code only: save_ternary_tensor and load_ternary_tensor in families.rs. Only a unit test calls them. No nxdb command packs a model this way, and no model in this repository reads these files.',
  sources: [
    { path: 'crates/nxdb/src/families.rs', symbols: ['pack_ternary', 'unpack_ternary', 'save_ternary_tensor', 'load_ternary_tensor', 'write_single_seg'] },
    { path: 'crates/nxdb/src/partition.rs', symbols: ['create_inner', 'MAX_CHUNK', 'read_range'] },
  ],
  formula: 'packed bytes = weights ÷ 4, rounded up;  chunk = larger of 1 MiB and the packed bytes;  saved only if the chunk is a power of two up to 64 MiB',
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
    // write_single_seg: the packed weights are one chunk.
    const chunk = Math.max(LEAST_CHUNK, packed);
    const saved = valid && chunkAllowed(chunk);
    // read_range: the chunk is compared with its hash before a byte is returned.
    const hashOk = saved && mode !== 'damaged';

    const noFile = valid ? 'The file was refused, so there is nothing to load.' : 'Nothing was packed, so there is nothing to load.';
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
          text: !valid ? 'Nothing was packed, so no file is written.' : (saved
            ? `The packed bytes are saved as one chunk with one SHA-256 hash. The chunk size is 1 MiB, or the packed size when that is larger. It must be a power of two up to 64 MiB. ${num(chunk)} is one.`
            : `The packed bytes are over 1 MiB, so their exact size becomes the chunk size. That must be a power of two, and ${num(chunk)} is not one. The save is refused. This is a limit of the code as it stands.`),
          node: 2,
          state: saved ? 'ok' : 'bad',
          kv: [['Chunk size', valid ? `${num(chunk)} bytes` : 'none'], ['Result', saved ? 'Saved' : 'Refused, no file', saved ? 'good' : 'bad']],
        },
        {
          title: 'Load it and check the hash',
          text: !saved ? noFile : (hashOk
            ? 'The loader reads the packed bytes and compares them with the hash made when they were saved. They match.'
            : 'One byte changed on disk. The packed bytes no longer match the hash made when they were saved. The loader refuses the file.'),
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

  // Worked by hand from pack_ternary, write_single_seg and create_inner.
  // 1. 1,024 x 1,024 = 1,048,576 weights / 4 = 262,144 bytes = 256 KiB. Under 1 MiB, so the chunk is 1 MiB: saved.
  // 2. 129 x 129 = 16,641 / 4 = 4,160.25, rounded up 4,161 bytes = 4.063477 KiB: saved.
  // 3. 2,049 x 2,048 = 4,196,352 / 4 = 1,049,088 bytes = 1,024.5 KiB. Over 1,048,576 and not a power of two: refused.
  // 4. 4,096 x 2,048 = 8,388,608 / 4 = 2,097,152 bytes = 2 to the power 21 = 2,048 KiB: saved.
  // 5. One weight is 2: refused, nothing packed.
  // 6. One byte changed on disk: packed and saved, then refused by the hash check.
  checks: [
    { params: { rows: 1024, cols: 1024 }, mode: 'valid', metric: 256, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { rows: 129, cols: 129 }, mode: 'valid', metric: 4.063477, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { rows: 2049, cols: 2048 }, mode: 'valid', metric: 1024.5, states: ['ok', 'ok', 'bad', 'bad', 'bad'] },
    { params: { rows: 4096, cols: 2048 }, mode: 'valid', metric: 2048, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { rows: 1024, cols: 1024 }, mode: 'invalid', metric: 0, states: ['bad', 'bad', 'bad', 'bad', 'bad'] },
    { params: { rows: 1024, cols: 1024 }, mode: 'damaged', metric: 256, states: ['ok', 'ok', 'ok', 'bad', 'bad'] },
  ],
};

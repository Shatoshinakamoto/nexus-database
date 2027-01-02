/**
 * File: site/assets/lab/specs/nxdb-ssm-snapshots.js
 * Purpose: Visual Lab spec for saved model state. It follows `SsmStateStore` in crates/nxdb/src/families.rs:
 *          `save_snapshot` writes one partition file per session id and step number, `load_snapshot` reads it back
 *          whole after checking the hash of every chunk, and a state is refused when its id or the reader's limit
 *          does not allow it.
 * Inputs:  slider values (size of the state, step asked for, the reader's limit) cleaned by ../studio-model.js, and
 *          the case (plain id, id with a slash, file changed on disk).
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: `valid_id` (1 to 128 characters, letters, digits, dot, underscore, dash, not "." or
 *          ".."), `write_single_seg` (chunks of `DEFAULT_CHUNK` bytes and `manifest_room(65_536, ...)`), both in
 *          families.rs; `DEFAULT_CHUNK` (1 << 20), `manifest_room` (the base + 80 bytes for each chunk),
 *          `create_inner`, `HEADER_BYTES` (24), `ALIGN` (4096) and `read_range` in partition.rs.
 *          The session id "sess-1", step 42 and the id-and-step file name come from the unit test
 *          `ssm_ternary_diffusion_and_vision_stores_round_trip`. The state sizes are examples: the code does not
 *          fix one. The roadmap says the key is a model hash and a document hash. The code does not do that, so this
 *          lab follows the code.
 */

const KIB = 1024;
/** partition.rs `DEFAULT_CHUNK`, which families.rs `write_single_seg` uses for every size. */
const CHUNK = 1024 * KIB;
/** partition.rs `manifest_room`: 65,536 bytes (the base in `write_single_seg`) + 80 for each chunk; `create_inner` adds
 *  the 24 header bytes and rounds up to a multiple of 4096. */
const contentStart = (chunks) => Math.ceil((24 + 65536 + 80 * chunks) / 4096) * 4096;
/** The unit test saves step 42. */
const SAVED_STEP = 42;

const num = (v) => v.toLocaleString('en-US');

export default {
  id: 'nxdb-ssm-snapshots',
  title: 'Saved model state: one file per session and step',
  summary: 'Some language models, such as Mamba, keep a running state: a small block of numbers that sums up the text so far. Saving it means the text need not be read again. This NXDB code saves the state in a checked file named by a session id and a step number, and loads it back only by that exact name.',
  status: 'experimental',
  statusNote: 'Library code only: the type SsmStateStore in families.rs. Only its unit test calls it. No nxdb command and no model in this repository saves its state this way yet.',
  sources: [
    { path: 'crates/nxdb/src/families.rs', symbols: ['SsmStateStore', 'save_snapshot', 'load_snapshot', 'valid_id', 'write_single_seg', 'read_single_seg'] },
    { path: 'crates/nxdb/src/partition.rs', symbols: ['create_inner', 'create_replacing', 'DEFAULT_CHUNK', 'manifest_room', 'HEADER_BYTES', 'ALIGN', 'read_range'] },
  ],
  formula: 'chunks = state size ÷ 1 MiB, rounded up;  file = 68 KiB + state size;  a load needs the same id, the same step, state size ≤ the reader\'s limit and a matching hash for every chunk',
  archetype: 'pipeline',
  nodes: ['Session id', 'Chunks of 1 MiB', 'State file', 'Load and check'],
  controls: [
    { id: 'state', label: 'Size of the state', min: 4, max: 4096, step: 4, value: 512, unit: 'KiB' },
    { id: 'ask', label: 'Step asked for (42 is saved)', min: 40, max: 44, step: 1, value: SAVED_STEP },
    { id: 'limit', label: 'Most the reader accepts', min: 4, max: 4096, step: 4, value: 1024, unit: 'KiB' },
  ],
  modes: [
    { id: 'plain', label: 'Plain session id' },
    { id: 'slash', label: 'Session id with a slash' },
    { id: 'damaged', label: 'File changed on disk' },
  ],

  /**
   * @param {{state:number, ask:number, limit:number}} p Clean slider values.
   * @param {string} mode 'plain', 'slash' or 'damaged'.
   */
  model(p, mode) {
    const bytes = p.state * KIB;
    const id = mode === 'slash' ? '../sess-1' : 'sess-1';
    // valid_id: a slash is not on the list of allowed characters.
    const idOk = mode !== 'slash';
    // write_single_seg: chunks of 1 MiB whatever the size of the state; the last one may be shorter.
    const chunks = Math.ceil(bytes / CHUNK);
    const start = contentStart(chunks);
    const saved = idOk;
    const file = saved ? start + bytes : 0;
    // load_snapshot opens the file named by the id and the step. Any other step is another name.
    const found = saved && p.ask === SAVED_STEP;
    // read_range: the limit is checked before the bytes are read, then every chunk is compared with its hash.
    const withinLimit = p.limit * KIB >= bytes;
    const loaded = found && withinLimit && mode !== 'damaged';

    const noFile = 'The session id was refused, so no file was written.';
    let loadText = 'The state fits the reader\'s limit and every chunk matches the hash made when it was saved. The model can go on from step 42.';
    if (!saved) loadText = 'There is nothing to load.';
    else if (!found) loadText = 'There is nothing to load for this step. The caller gets an error and has to build the state again.';
    else if (!withinLimit) loadText = `The state is ${num(p.state)} KiB and the reader accepts at most ${num(p.limit)} KiB. The load is refused before any of it is read.`;
    else if (!loaded) loadText = 'One byte of the state changed on disk. Its chunk no longer matches the hash made when it was saved, so nothing is handed over.';
    let loadWord = 'Loaded';
    if (!saved || !found) loadWord = 'Nothing to load';
    else if (!withinLimit) loadWord = 'Refused, over the limit';
    else if (!loaded) loadWord = 'Refused, wrong hash';

    return {
      metric: { label: 'File written', value: file / KIB, unit: 'KiB' },
      steps: [
        {
          title: 'Check the session id',
          text: idOk
            ? 'The id becomes part of a file name, so only letters, digits, dots, dashes and underscores are allowed, up to 128 characters. This id passes.'
            : 'The id becomes part of a file name. A slash could point to another folder, so an id with a slash is refused.',
          node: 0,
          state: idOk ? 'ok' : 'bad',
          kv: [['Session id', id], ['Result', idOk ? 'Allowed' : 'Refused', idOk ? 'good' : 'bad']],
        },
        {
          title: 'Cut it into chunks of 1 MiB',
          text: idOk
            ? `Each chunk gets its own SHA-256 hash. The last chunk may be shorter. ${chunks === 1 ? 'This state fits in one chunk.' : `This state takes ${chunks} chunks.`} A state may have any size, and the room for the list of hashes grows with it.`
            : 'Not reached. The save ends with an error when the session id is refused.',
          node: 1,
          state: idOk ? 'ok' : 'bad',
          kv: [['State', `${num(p.state)} KiB`], ['Chunk size', '1,024 KiB'], ['Chunks', idOk ? num(chunks) : 'none']],
        },
        {
          title: 'Write one file for this step',
          text: saved
            ? 'The file name holds the session id and the step, nothing else. The file does not say which model made the state. Saving the same step again replaces the file.'
            : noFile,
          node: 2,
          state: saved ? 'ok' : 'bad',
          kv: saved
            ? [['File', `sess-1_s${SAVED_STEP}.nxdbp`], ['Start of the file', `${start / KIB} KiB for the list of hashes`], ['State', `${num(p.state)} KiB`]]
            : [['File', 'none']],
        },
        {
          title: 'Ask for a step',
          text: !saved ? noFile : (found
            ? 'Step 42 was saved and step 42 is asked for. The names match, so the file is found.'
            : `Step ${p.ask} is asked for, but only step 42 was saved. There is no search for the nearest step. The load ends with an error.`),
          node: 2,
          state: found ? 'ok' : 'bad',
          kv: [['Saved step', saved ? String(SAVED_STEP) : 'none'], ['Asked for', String(p.ask)], ['File found', found ? 'yes' : 'no', found ? 'good' : 'bad']],
        },
        {
          title: 'Load and check it',
          text: loadText,
          node: 3,
          state: loaded ? 'ok' : 'bad',
          kv: [['State', `${num(p.state)} KiB`], ['Reader accepts up to', `${num(p.limit)} KiB`], ['Result', loadWord, loaded ? 'good' : 'bad']],
          meter: {
            title: 'State against the limit',
            total: Math.max(p.state, p.limit),
            parts: [{ value: saved ? p.state : 0, cls: withinLimit ? 'ok' : 'over' }],
            marks: [{ value: p.limit }],
            left: saved ? `State ${num(p.state)} KiB` : 'No file',
            right: `Limit ${num(p.limit)} KiB`,
          },
        },
      ],
    };
  },

  // Worked by hand from write_single_seg, create_inner and read_range.
  // The content starts at 24 + 65,536 + 80 for each chunk, rounded up to 4,096. For 1 to 4 chunks that is 65,640 to
  // 65,880 bytes, so 17 x 4,096 = 69,632 bytes = 68 KiB.
  // 1. 512 KiB: 1 chunk. File 68 + 512 = 580 KiB. Step 42 is found, 512 is under 1,024.
  // 2. 1,028 KiB: 2 chunks, 1,024 and 4 KiB. File 68 + 1,028 = 1,096 KiB.
  // 3. 2,048 KiB: 2 chunks. File 68 + 2,048 = 2,116 KiB.
  // 4. Step 43 was never saved: the file is there (580 KiB) but the load finds nothing.
  // 5. Limit 256 KiB is under 512 KiB: found, then refused.
  // 6. An id with a slash is refused before anything is written.
  // 7. A changed byte: found and within the limit, but the hash is wrong.
  checks: [
    { params: { state: 512, ask: 42, limit: 1024 }, mode: 'plain', metric: 580, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { state: 1028, ask: 42, limit: 4096 }, mode: 'plain', metric: 1096, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { state: 2048, ask: 42, limit: 4096 }, mode: 'plain', metric: 2116, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { state: 512, ask: 43, limit: 1024 }, mode: 'plain', metric: 580, states: ['ok', 'ok', 'ok', 'bad', 'bad'] },
    { params: { state: 512, ask: 42, limit: 256 }, mode: 'plain', metric: 580, states: ['ok', 'ok', 'ok', 'ok', 'bad'] },
    { params: { state: 512, ask: 42, limit: 1024 }, mode: 'slash', metric: 0, states: ['bad', 'bad', 'bad', 'bad', 'bad'] },
    { params: { state: 512, ask: 42, limit: 1024 }, mode: 'damaged', metric: 580, states: ['ok', 'ok', 'ok', 'ok', 'bad'] },
  ],
};

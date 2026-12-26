/**
 * File: site/assets/lab/specs/nxdb-onnx-spatial-audio.js
 * Purpose: Visual Lab spec for storing one model tensor (ONNX) or one audio frame per file. It follows
 *          `OnnxGraphExecutor` and `AudioExecutor` in crates/nxdb/src/families.rs: the name is turned into a file
 *          name by hashing, the bytes are cut into 64 KiB chunks, room for the list of hashes is kept at the start
 *          of the file and grows with the size, a second save under the same name is refused, and a load checks every
 *          chunk.
 * Inputs:  slider values (size of the piece, times it is saved, the reader's limit) cleaned by ../studio-model.js,
 *          and the case (ONNX tensor, audio frame, audio frame that was never saved).
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: `manifest_room(4096, ..., MIN_CHUNK)` and `PartitionWriter::create(&p, MIN_CHUNK, room)`
 *          in `put_initializer` and `put_frame`, and the segment names "onnx/init" and "audio/frame" in families.rs;
 *          `MIN_CHUNK` (64 KiB), `manifest_room` (the base + 80 bytes for each chunk), `HEADER_BYTES` (24), `ALIGN`
 *          (4096), the JSON fields of `Manifest` and `SegmentEntry`, the refusal of an existing file in
 *          `create_inner` and the size rule in `finish` in partition.rs.
 *          The sizes are examples; the code fixes none. families.rs has two more small helpers for these model
 *          kinds, `GraphSpatialExecutor` (nodes two links away, in memory) and `JepaLatentStudy` (mean squared
 *          error). They store nothing and are not part of this lab. None of the four runs a model.
 */

const KIB = 1024;
/** partition.rs `MIN_CHUNK`, used by families.rs `put_initializer` and `put_frame`. */
const CHUNK = 65536;
/** families.rs: the base given to `manifest_room`, and the 80 bytes that it adds for each chunk (partition.rs). */
const MANIFEST_BASE = 4096;
const MANIFEST_PER_CHUNK = 80;
/** partition.rs `HEADER_BYTES` and `ALIGN`. */
const HEADER_BYTES = 24;
const ALIGN = 4096;
/** partition.rs `manifest_room` and `create_inner`: header + space for the manifest, rounded up to 4096. */
const reserveFor = (chunks) => Math.ceil((HEADER_BYTES + MANIFEST_BASE + MANIFEST_PER_CHUNK * chunks) / ALIGN) * ALIGN;
/** A hash is written as 64 hexadecimal characters. */
const HEX = 64;

/** Length of the manifest JSON for one segment: the fields with two empty roots, then the hashes and commas. */
const manifestLen = (segment, bytes, chunks, reserve) => `{"format":"nxdb-partition-v1","chunk_bytes":${CHUNK},"segments":[{"name":"${segment}","kind":"extent","offset":${reserve},"length":${bytes},"chunks":[],"root":"","attrs":{}}],"root":"","attrs":{}}`.length
  + 2 * HEX + chunks * (HEX + 2) + (chunks - 1);

const num = (v) => v.toLocaleString('en-US');

export default {
  id: 'nxdb-onnx-spatial-audio',
  title: 'One checked file per model tensor or audio frame',
  summary: 'ONNX is a common file format for models. Its weights come as named blocks called tensors. Audio models work on short pieces of sound called frames. This NXDB code saves one tensor or one frame in a file of its own, with a hash for every 64 KiB. It stores bytes only. It does not run an ONNX model or play sound.',
  status: 'experimental',
  statusNote: 'Library code only: OnnxGraphExecutor and AudioExecutor in families.rs. Only a unit test calls them. Two other helpers in that file, one for graphs and one for a prediction error, store nothing and are not shown here.',
  sources: [
    { path: 'crates/nxdb/src/families.rs', symbols: ['OnnxGraphExecutor', 'put_initializer', 'get_initializer', 'AudioExecutor', 'put_frame', 'get_frame'] },
    { path: 'crates/nxdb/src/partition.rs', symbols: ['create_inner', 'manifest_room', 'finish', 'SegmentEntry', 'HEADER_BYTES', 'ALIGN', 'verify_all', 'read_range'] },
  ],
  formula: 'chunks = size ÷ 64 KiB, rounded up;  start = 24 + 4,096 + 80 × chunks bytes, rounded up to 4,096;  hash list = 67 bytes per chunk + about 310, so it fits;  file = start + size',
  archetype: 'pipeline',
  nodes: ['Name to file name', '64 KiB chunks', 'One file', 'Load and check'],
  controls: [
    { id: 'size', label: 'Size of the piece', min: 4, max: 8192, step: 4, value: 1024, unit: 'KiB' },
    { id: 'saves', label: 'Times it is saved', min: 1, max: 3, step: 1, value: 1, unit: 'times' },
    { id: 'limit', label: 'Most the reader accepts', min: 4, max: 8192, step: 4, value: 8192, unit: 'KiB' },
  ],
  modes: [
    { id: 'onnx', label: 'ONNX tensor' },
    { id: 'audio', label: 'Audio frame' },
    { id: 'audio-other', label: 'Audio frame never saved' },
  ],

  /**
   * @param {{size:number, saves:number, limit:number}} p Clean slider values.
   * @param {string} mode 'onnx', 'audio' or 'audio-other' (frame 0 is saved, frame 1 is asked for).
   */
  model(p, mode) {
    const audio = mode !== 'onnx';
    const what = audio ? 'frame' : 'tensor';
    const bytes = p.size * KIB;
    const chunks = Math.ceil(bytes / CHUNK);
    // manifest_room: 80 bytes are kept for each chunk and a hash takes 67, so the list always fits.
    const reserve = reserveFor(chunks);
    const manifest = manifestLen(audio ? 'audio/frame' : 'onnx/init', bytes, chunks, reserve);
    const room = reserve - HEADER_BYTES;
    const file = reserve + bytes;
    // PartitionWriter::create refuses an existing file, so only the first save counts.
    const refusedSaves = p.saves - 1;

    // get_frame returns "nothing" for a missing file; get_initializer returns an error.
    const found = mode !== 'audio-other';
    const withinLimit = p.limit * KIB >= bytes;
    const loaded = found && withinLimit;
    const loadState = loaded ? 'ok' : (found ? 'bad' : 'warn');

    let loadText = `Every chunk is read and compared with its hash. All match, and the ${what} fits the reader's limit, so its bytes are handed over.`;
    let loadWord = 'Loaded';
    if (mode === 'audio-other') {
      loadText = 'Frame 1 is asked for, but it was never saved. For audio this is not an error: the answer is simply that there is no such frame.';
      loadWord = 'No such frame';
    } else if (!withinLimit) {
      loadText = `Every chunk is read and matches its hash. But the ${what} is ${num(p.size)} KiB and the reader accepts at most ${num(p.limit)} KiB, so nothing is handed over.`;
      loadWord = 'Refused, over the limit';
    }

    return {
      metric: { label: 'File on disk', value: file / KIB, unit: 'KiB' },
      steps: [
        {
          title: 'Turn the name into a file name',
          text: audio
            ? 'The codec name (the sound format) and the frame number are hashed with SHA-256. The hash is the file name, so any name is safe to use.'
            : 'The tensor\'s name is hashed with SHA-256. The hash is the file name. A tensor name can hold slashes and other signs, and none of them reach the disk.',
          node: 0,
          state: 'ok',
          kv: [['Name', audio ? 'codec name and frame 0' : 'conv1.weight'], ['File name', '64 characters + .nxdbp']],
        },
        {
          title: 'Cut it into chunks of 64 KiB',
          text: `The ${what} of ${num(p.size)} KiB becomes ${num(chunks)} chunk${chunks === 1 ? '' : 's'}. The last one may be shorter. Each chunk gets its own SHA-256 hash.`,
          node: 1,
          state: 'ok',
          kv: [['Size', `${num(p.size)} KiB`], ['Chunks', num(chunks)]],
        },
        {
          title: 'Fit the list of hashes',
          text: `The hashes go into a list at the start of the file. Room for it is kept before the ${what} is written: ${num(reserve)} bytes here, and 24 of them are the file's header. The room grows with the number of chunks, so a ${what} of any size in this lab fits.`,
          node: 2,
          state: 'ok',
          kv: [['List of hashes', `${num(manifest)} bytes`], ['Room for it', `${num(room)} bytes`], ['Result', 'File written', 'good']],
          meter: {
            title: 'List of hashes against room',
            total: room,
            parts: [{ value: manifest, cls: 'ok' }],
            marks: [{ value: room }],
            left: `List ${num(manifest)} bytes`,
            right: `Room ${num(room)} bytes`,
          },
        },
        {
          title: 'Save under the same name again',
          text: refusedSaves === 0
            ? `The ${what} is saved once. A second save under the same name would be refused, because this code never replaces a file.`
            : `The first save made the file. ${refusedSaves === 1 ? 'The second save is' : 'The next two saves are'} refused, because this code never replaces a file. The first copy stays as it is, even if the new bytes were different.`,
          node: 2,
          state: refusedSaves === 0 ? 'ok' : 'bad',
          kv: [['Saves tried', String(p.saves)], ['Refused', String(refusedSaves), refusedSaves === 0 ? 'good' : 'bad'], ['Files on disk', '1']],
        },
        {
          title: mode === 'audio-other' ? 'Ask for another frame' : 'Load it and check every chunk',
          text: loadText,
          node: 3,
          state: loadState,
          kv: [['Size', `${num(p.size)} KiB`], ['Reader accepts up to', `${num(p.limit)} KiB`], ['Result', loadWord, loadState === 'ok' ? 'good' : loadState]],
        },
      ],
    };
  },

  // Worked by hand from put_initializer, put_frame, manifest_room and create_inner.
  // Start of the file: 24 + 4,096 = 4,120 bytes + 80 for each chunk, rounded up to 4,096.
  // 1. 1,024 KiB: 16 chunks, 4,120 + 1,280 = 5,400, so 8 KiB. File 8 + 1,024 = 1,032 KiB.
  // 2. 7,488 KiB: 117 chunks, 4,120 + 9,360 = 13,480, so 16 KiB. File 16 + 7,488 = 7,504 KiB.
  // 3. 3,200 KiB: 50 chunks, 4,120 + 4,000 = 8,120, still 8 KiB. File 3,208 KiB.
  // 4. 3,264 KiB: 51 chunks, 4,120 + 4,080 = 8,200, over 8,192, so 12 KiB. File 3,276 KiB.
  // 5. Saved twice: the second save is refused, the first file stays.
  // 6. Limit 512 KiB under 1,024 KiB: refused at the load.
  // 7. Another frame is asked for: no such frame, no error.
  checks: [
    { params: { size: 1024, saves: 1, limit: 8192 }, mode: 'onnx', metric: 1032, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { size: 7488, saves: 1, limit: 8192 }, mode: 'audio', metric: 7504, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { size: 3200, saves: 1, limit: 8192 }, mode: 'onnx', metric: 3208, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { size: 3264, saves: 1, limit: 8192 }, mode: 'audio', metric: 3276, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { size: 1024, saves: 2, limit: 8192 }, mode: 'onnx', metric: 1032, states: ['ok', 'ok', 'ok', 'bad', 'ok'] },
    { params: { size: 1024, saves: 1, limit: 512 }, mode: 'onnx', metric: 1032, states: ['ok', 'ok', 'ok', 'ok', 'bad'] },
    { params: { size: 1024, saves: 1, limit: 8192 }, mode: 'audio-other', metric: 1032, states: ['ok', 'ok', 'ok', 'ok', 'warn'] },
  ],
};

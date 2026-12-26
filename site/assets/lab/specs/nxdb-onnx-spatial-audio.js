/**
 * File: site/assets/lab/specs/nxdb-onnx-spatial-audio.js
 * Purpose: Visual Lab spec for storing one model tensor (ONNX) or one audio frame per file. It follows
 *          `OnnxGraphExecutor` and `AudioExecutor` in crates/nxdb/src/families.rs: the name is turned into a file
 *          name by hashing, the bytes are cut into 64 KiB chunks, a piece whose list of hashes does not fit in the
 *          small space kept for it is refused, a second save under the same name is refused, and a load checks
 *          every chunk.
 * Inputs:  slider values (size of the piece, times it is saved, the reader's limit) cleaned by ../studio-model.js,
 *          and the case (ONNX tensor, audio frame, audio frame that was never saved).
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: `PartitionWriter::create(&p, 65536, 4096)` in `put_initializer` and `put_frame`
 *          (64 KiB chunks, 4,096 bytes asked for the manifest) and the segment names "onnx/init" and "audio/frame"
 *          in families.rs; `HEADER_BYTES` (24), `ALIGN` (4096), the JSON fields of `Manifest` and `SegmentEntry`,
 *          the refusal of an existing file in `create_inner` and the size rule in `finish` in partition.rs.
 *          The sizes are examples; the code fixes none. families.rs has two more small helpers for these model
 *          kinds, `GraphSpatialExecutor` (nodes two links away, in memory) and `JepaLatentStudy` (mean squared
 *          error). They store nothing and are not part of this lab. None of the four runs a model.
 */

const KIB = 1024;
/** families.rs `put_initializer` and `put_frame`: PartitionWriter::create(&p, 65536, 4096). */
const CHUNK = 65536;
const ASKED_MANIFEST = 4096;
/** partition.rs `HEADER_BYTES` and `ALIGN`. */
const HEADER_BYTES = 24;
const ALIGN = 4096;
/** partition.rs `create_inner`: header + space for the manifest, rounded up to 4096 = 8192 bytes. */
const RESERVE = Math.ceil((HEADER_BYTES + ASKED_MANIFEST) / ALIGN) * ALIGN;
/** A hash is written as 64 hexadecimal characters. */
const HEX = 64;

/** Length of the manifest JSON for one segment: the fields with two empty roots, then the hashes and commas. */
const manifestLen = (segment, bytes, chunks) => `{"format":"nxdb-partition-v1","chunk_bytes":${CHUNK},"segments":[{"name":"${segment}","kind":"extent","offset":${RESERVE},"length":${bytes},"chunks":[],"root":"","attrs":{}}],"root":"","attrs":{}}`.length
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
    { path: 'crates/nxdb/src/partition.rs', symbols: ['create_inner', 'finish', 'SegmentEntry', 'HEADER_BYTES', 'ALIGN', 'verify_all', 'read_range'] },
  ],
  formula: 'chunks = size ÷ 64 KiB, rounded up;  hash list = 67 bytes per chunk + about 310;  it must be ≤ 8,168 bytes, which allows 117 chunks (7,488 KiB);  file = 8 KiB + size',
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
    const manifest = manifestLen(audio ? 'audio/frame' : 'onnx/init', bytes, chunks);
    const room = RESERVE - HEADER_BYTES;
    // PartitionWriter::finish: 24 + manifest over the kept space is refused and the temporary file is removed.
    const saved = manifest <= room;
    const file = saved ? RESERVE + bytes : 0;
    // PartitionWriter::create refuses an existing file, so only the first save counts.
    const refusedSaves = saved ? p.saves - 1 : p.saves;

    // get_frame returns "nothing" for a missing file; get_initializer returns an error.
    const found = saved && mode !== 'audio-other';
    const withinLimit = p.limit * KIB >= bytes;
    const loaded = found && withinLimit;
    const quietMiss = !found && audio;
    const loadState = loaded ? 'ok' : (quietMiss ? 'warn' : 'bad');

    let loadText = `Every chunk is read and compared with its hash. All match, and the ${what} fits the reader's limit, so its bytes are handed over.`;
    let loadWord = 'Loaded';
    if (mode === 'audio-other') {
      loadText = 'Frame 1 is asked for, but it was never saved. For audio this is not an error: the answer is simply that there is no such frame.';
      loadWord = 'No such frame';
    } else if (!saved && audio) {
      loadText = 'The frame was refused, so there is no file. For audio this is not an error: the answer is simply that there is no such frame.';
      loadWord = 'No such frame';
    } else if (!saved) {
      loadText = 'The tensor was refused, so there is no file. For an ONNX tensor a missing file is an error.';
      loadWord = 'Error, no file';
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
          text: saved
            ? 'The hashes go into a list at the start of the file. This code keeps 8,192 bytes for the start, and 24 of them are the file\'s header. The list fits, so the file is written.'
            : `The hashes go into a list at the start of the file. This code keeps room for 117 chunks, which is 7,488 KiB. This ${what} has ${num(chunks)}, so the save is refused and no file is left behind.`,
          node: 2,
          state: saved ? 'ok' : 'bad',
          kv: [['List of hashes', `${num(manifest)} bytes`], ['Room for it', `${num(room)} bytes`], ['Result', saved ? 'File written' : 'Refused, no file', saved ? 'good' : 'bad']],
          meter: {
            title: 'List of hashes against room',
            total: Math.max(manifest, room),
            parts: [{ value: manifest, cls: saved ? 'ok' : 'over' }],
            marks: [{ value: room }],
            left: `List ${num(manifest)} bytes`,
            right: `Room ${num(room)} bytes`,
          },
        },
        {
          title: 'Save under the same name again',
          text: refusedSaves === 0
            ? `The ${what} is saved once. A second save under the same name would be refused, because this code never replaces a file.`
            : (saved
              ? `The first save made the file. ${refusedSaves === 1 ? 'The second save is' : 'The next two saves are'} refused, because this code never replaces a file. The first copy stays as it is, even if the new bytes were different.`
              : 'Every try is refused for the same reason: the list of hashes does not fit.'),
          node: 2,
          state: refusedSaves === 0 ? 'ok' : 'bad',
          kv: [['Saves tried', String(p.saves)], ['Refused', String(refusedSaves), refusedSaves === 0 ? 'good' : 'bad'], ['Files on disk', saved ? '1' : '0']],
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

  // Worked by hand from put_initializer, put_frame, finish and the JSON fields of the manifest.
  // Space kept: 24 + 4,096 = 4,120, rounded up to 4,096 = 8,192 bytes, so the list may have 8,168 bytes.
  // The list for "onnx/init" with a 7-digit size: 312 bytes + 67 for each chunk; for "audio/frame" 2 more.
  // 1. 1,024 KiB: 16 chunks, 312 + 1,072 = 1,384 bytes, fits. File 8 + 1,024 = 1,032 KiB.
  // 2. 7,488 KiB: 117 chunks, 312 + 7,839 = 8,151 bytes, fits. File 7,496 KiB.
  // 3. 7,492 KiB: 118 chunks, 312 + 7,906 = 8,218 bytes, over 8,168: refused. An ONNX load is then an error.
  // 4. The same size as an audio frame: refused too, but the load answers "no such frame".
  // 5. Saved twice: the second save is refused, the first file stays.
  // 6. Limit 512 KiB under 1,024 KiB: refused at the load.
  // 7. Another frame is asked for: no such frame, no error.
  checks: [
    { params: { size: 1024, saves: 1, limit: 8192 }, mode: 'onnx', metric: 1032, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { size: 7488, saves: 1, limit: 8192 }, mode: 'audio', metric: 7496, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { size: 7492, saves: 1, limit: 8192 }, mode: 'onnx', metric: 0, states: ['ok', 'ok', 'bad', 'bad', 'bad'] },
    { params: { size: 7492, saves: 1, limit: 8192 }, mode: 'audio', metric: 0, states: ['ok', 'ok', 'bad', 'bad', 'warn'] },
    { params: { size: 1024, saves: 2, limit: 8192 }, mode: 'onnx', metric: 1032, states: ['ok', 'ok', 'ok', 'bad', 'ok'] },
    { params: { size: 1024, saves: 1, limit: 512 }, mode: 'onnx', metric: 1032, states: ['ok', 'ok', 'ok', 'ok', 'bad'] },
    { params: { size: 1024, saves: 1, limit: 8192 }, mode: 'audio-other', metric: 1032, states: ['ok', 'ok', 'ok', 'ok', 'warn'] },
  ],
};

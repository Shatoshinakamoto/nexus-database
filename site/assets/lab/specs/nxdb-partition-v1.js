/**
 * File: site/assets/lab/specs/nxdb-partition-v1.js
 * Purpose: Visual Lab spec for the NXDB partition file, the checked file format that NXDB stores are made of. It
 *          follows crates/nxdb/src/partition.rs and the `nxdb pack` command: content is cut into chunks, every
 *          chunk gets a SHA-256 hash, the hashes sit in a list (the manifest) at the start of the file, one root
 *          hash covers all of it, and a file whose manifest does not fit in the space kept for it is refused.
 * Inputs:  slider values (content size, number of files packed, bytes of one read) cleaned by ../studio-model.js,
 *          and the case (chunk size).
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79). One run loops
 *          over at most 256 segments (CWE-400).
 * Source of every constant: `HEADER_BYTES` (24), `ALIGN` (4096), `DEFAULT_CHUNK` (1 MiB), `MIN_CHUNK` (64 KiB),
 *          `MAX_CHUNK` (64 MiB), `MAX_MANIFEST_BYTES` (64 MiB), the JSON fields of `Manifest` and `SegmentEntry`,
 *          `PartitionWriter::finish` (24 + manifest must fit the kept space), `merkle_root` (pairs, an odd one is
 *          carried up), `read_range` (first chunk = offset / chunk size, last chunk = (end - 1) / chunk size), all
 *          in partition.rs; and the space kept for the manifest from `cmd_pack` in bin/nxdb.rs:
 *          65,536 + (total / chunk + segments) x 70 + segments x 1,024, at most `MAX_MANIFEST_BYTES`.
 *          `nxdb pack` uses `DEFAULT_CHUNK` when --chunk-kb is not given. The document and router files of a store
 *          use `CHUNK` in store.rs, 64 * 1024 bytes, which is the 64 KiB case here (their attributes differ).
 *          The lab's own choices: the content is split evenly over the files, every segment has the kind
 *          "extent" and a name of 8 characters (part/000, part/001, ...), and a read starts at byte 0 of the
 *          first segment.
 */

const KIB = 1024;
const MIB = 1024 * KIB;
const GIB = 1024 * MIB;
/** partition.rs `HEADER_BYTES`: magic 8 + version 4 + flags 4 + manifest length 8. */
const HEADER_BYTES = 24;
/** partition.rs `ALIGN`: every segment starts on a multiple of 4096 bytes. */
const ALIGN = 4096;
/** partition.rs `MAX_MANIFEST_BYTES`: 64 << 20. */
const MAX_MANIFEST_BYTES = 64 * MIB;
/** partition.rs `DEFAULT_CHUNK`, `MIN_CHUNK` and `MAX_CHUNK`. */
const CHUNKS = { 'chunk-1m': MIB, 'chunk-64k': 64 * KIB, 'chunk-64m': 64 * MIB };
/** A hash is written as 64 hexadecimal characters. */
const HEX = 64;

/** partition.rs `align_up`: the next multiple of 4096. */
const alignUp = (x) => Math.ceil(x / ALIGN) * ALIGN;
/** Whole number with thousands separators, the same on every machine. */
const num = (v) => v.toLocaleString('en-US');
/** A byte count in the largest unit that keeps it readable. */
function size(b) {
  if (b >= GIB) return `${num(Math.round((b / GIB) * 100) / 100)} GiB`;
  if (b >= MIB) return `${num(Math.round((b / MIB) * 100) / 100)} MiB`;
  if (b >= KIB) return `${num(Math.round((b / KIB) * 100) / 100)} KiB`;
  return `${num(b)} bytes`;
}

/** Length of the manifest text around the segments: the fields of `Manifest`, with an empty attribute list. */
const outerLen = (chunk) => `{"format":"nxdb-partition-v1","chunk_bytes":${chunk},"segments":[],"root":"","attrs":{}}`.length + HEX;
/** Length of one `SegmentEntry` as JSON: its fields, then each hash in quotes with commas between them. */
const segmentLen = (offset, length, chunks) => `{"name":"part/000","kind":"extent","offset":${offset},"length":${length},"chunks":[],"root":"","attrs":{}}`.length
  + HEX + chunks * (HEX + 2) + (chunks - 1);

export default {
  id: 'nxdb-partition-v1',
  title: 'Partition file: content in chunks, each with its own hash',
  summary: 'NXDB keeps its data in partition files. The content is cut into chunks. Each chunk gets a SHA-256 hash, a short fingerprint that changes when the bytes change. The hashes sit in a list, the manifest, so a reader checks only the chunks it needs. Smaller chunks mean less to check per read, but a longer list.',
  status: 'on',
  statusNote: 'Every NXDB store keeps its documents in these files, in 64 KiB chunks. nxdb pack makes one from your own files, in 1 MiB chunks unless you pass --chunk-kb with a power of two from 64 to 65536.',
  sources: [
    { path: 'crates/nxdb/src/partition.rs', symbols: ['DEFAULT_CHUNK', 'MAX_MANIFEST_BYTES', 'ALIGN', 'SegmentEntry', 'finish', 'merkle_root', 'partition_root', 'read_range'] },
    { path: 'crates/nxdb/src/bin/nxdb.rs', symbols: ['cmd_pack', 'chunk_flag', 'reserve'] },
    { path: 'crates/nxdb/src/store.rs', symbols: ['CHUNK'] },
  ],
  formula: 'chunks = each segment\'s bytes ÷ chunk size, rounded up;  manifest = 67 bytes per chunk + about 170 per segment + about 150;  it must fit in 64 MiB;  one read checks every chunk it touches',
  archetype: 'tree',
  nodes: ['Segments', 'Chunk hashes', 'One root hash', 'One checked read'],
  controls: [
    { id: 'gib', label: 'Content to pack', min: 1, max: 128, step: 1, value: 8, unit: 'GiB' },
    { id: 'segs', label: 'Files packed together', min: 1, max: 256, step: 1, value: 4, unit: 'files' },
    { id: 'read', label: 'Bytes one reader asks for', min: 4, max: 4096, step: 4, value: 64, unit: 'KiB' },
  ],
  modes: [
    { id: 'chunk-1m', label: '1 MiB chunks (pack default)' },
    { id: 'chunk-64k', label: '64 KiB chunks (smallest)' },
    { id: 'chunk-64m', label: '64 MiB chunks (largest)' },
  ],

  /**
   * @param {{gib:number, segs:number, read:number}} p Clean slider values.
   * @param {string} mode 'chunk-1m', 'chunk-64k' or 'chunk-64m'.
   */
  model(p, mode) {
    const chunk = CHUNKS[mode];
    const total = p.gib * GIB;
    // cmd_pack: space kept for the manifest, cut to MAX_MANIFEST_BYTES.
    const wanted = 65536 + (Math.floor(total / chunk) + p.segs) * 70 + p.segs * 1024;
    // PartitionWriter::create: header + kept space, rounded up to 4096.
    const reserve = alignUp(HEADER_BYTES + Math.max(Math.min(wanted, MAX_MANIFEST_BYTES), ALIGN));

    // The content split evenly; the last file takes what is left over.
    const base = Math.floor(total / p.segs);
    let pos = reserve;
    let chunks = 0;
    let manifest = outerLen(chunk) + (p.segs - 1);
    for (let i = 0; i < p.segs; i++) {
      const len = i === p.segs - 1 ? total - base * (p.segs - 1) : base;
      const offset = alignUp(pos);
      const n = Math.ceil(len / chunk);
      manifest += segmentLen(offset, len, n);
      chunks += n;
      pos = offset + len;
    }
    const firstLen = p.segs === 1 ? total : base;
    const firstChunks = Math.ceil(firstLen / chunk);

    // merkle_root: hashes are joined two by two until one is left; an odd one is carried up.
    let levels = 0;
    for (let n = firstChunks; n > 1; n = Math.ceil(n / 2)) levels += 1;

    // PartitionWriter::finish: refused when 24 + manifest is over the kept space. PartitionReader::from_file
    // also refuses a manifest over MAX_MANIFEST_BYTES.
    const fits = HEADER_BYTES + manifest <= reserve;
    const readable = fits && manifest <= MAX_MANIFEST_BYTES;

    // read_range from byte 0 of the first segment: every chunk the range touches is read and hashed whole.
    const ask = Math.min(p.read * KIB, firstLen);
    const touched = Math.floor((ask - 1) / chunk) + 1;
    const hashed = Math.min(touched * chunk, firstLen);

    const files = p.segs === 1 ? '1 file becomes 1 segment' : `${p.segs} files become ${p.segs} segments`;
    return {
      metric: { label: 'Size of the manifest', value: manifest / KIB, unit: 'KiB', limit: MAX_MANIFEST_BYTES / KIB },
      steps: [
        {
          title: 'Lay the content out as segments',
          text: `${files}, one after the other. A segment is one named piece of content with a kind, such as weights, a table or a graph. Each one starts at a multiple of 4,096 bytes, a common size for a memory page.`,
          node: 0,
          state: 'ok',
          kv: [['Content', size(total)], ['Segments', num(p.segs)], ['First segment starts at', `byte ${num(reserve)}`]],
        },
        {
          title: 'Hash every chunk',
          text: `Each segment is cut into chunks of ${size(chunk)}. The last chunk may be shorter. Every chunk gets its own SHA-256 hash, so one chunk can be checked without the others.`,
          node: 1,
          state: 'ok',
          kv: [['Chunk size', size(chunk)], ['Chunks in the file', num(chunks)], ['Chunks in the first segment', num(firstChunks)]],
        },
        {
          title: 'Join the hashes into one root',
          text: 'Hashes are joined two by two until one is left for each segment. Those are joined the same way with names, kinds and lengths. The last hash is the root. Any change to the content, a name or the chunk size gives another root.',
          node: 2,
          state: 'ok',
          kv: [['Rounds in the first segment', num(levels)], ['Root hash', '32 bytes']],
        },
        {
          title: 'Fit the manifest in the space kept for it',
          text: fits
            ? 'The manifest is the list of segments and hashes at the start of the file. Space for it is kept before the content is written, at most 64 MiB. This one fits, so the file is finished and gets its real name.'
            : 'The manifest is the list of segments and hashes at the start of the file. Space for it is capped at 64 MiB, and this one is longer. The job is refused at the end and its temporary file is removed. Bigger chunks solve it.',
          node: 1,
          state: fits ? 'ok' : 'bad',
          kv: [['Manifest', `${num(manifest)} bytes`], ['Space kept', `${num(reserve - HEADER_BYTES)} bytes`], ['Result', fits ? 'Fits, file written' : 'Refused, no file', fits ? 'good' : 'bad']],
          meter: {
            title: 'Manifest against the cap',
            total: Math.max(manifest, MAX_MANIFEST_BYTES),
            parts: [{ value: manifest, cls: fits ? 'ok' : 'over' }],
            marks: [{ value: MAX_MANIFEST_BYTES }],
            left: `Manifest ${size(manifest)}`,
            right: 'Cap 64 MiB',
          },
        },
        {
          title: 'Read one range and check it',
          text: readable
            ? `A reader asks for ${size(ask)}. It has to read and hash every chunk that range touches, whole, before it hands out a byte. A chunk with the wrong hash is refused.`
            : 'There is no file to read, because the job was refused.',
          node: 3,
          state: readable ? 'ok' : 'bad',
          kv: readable
            ? [['Asked for', size(ask)], ['Chunks touched', num(touched)], ['Read and hashed', size(hashed)]]
            : [['Asked for', size(ask)], ['Read and hashed', 'nothing']],
          meter: {
            title: 'What this read has to check',
            total: hashed,
            parts: readable ? [{ value: ask, cls: 'ok' }, { value: hashed - ask, cls: 'dim' }] : [{ value: 0, cls: 'dim' }],
            left: readable ? `Asked for ${size(ask)}` : 'No file',
            right: readable ? `Extra ${size(hashed - ask)}` : '',
          },
        },
      ],
    };
  },

  // Worked by hand from the JSON fields of Manifest and SegmentEntry in partition.rs.
  // Text around the segments: 144 characters and hash + the digits of the chunk size (7 for 1048576, 5 for 65536,
  // 8 for 67108864) = 151, 149 or 152. One segment: 151 + digits of its offset + digits of its length + 67 for
  // each chunk (64 hex characters, two quotes, one comma, the last without a comma is already in the 151).
  // One comma between segments.
  // 1. 8 GiB in 4 files, 1 MiB chunks: 4 x 2,048 = 8,192 chunks. Kept space: 65,536 + 8,196 x 70 + 4,096 = 643,352,
  //    + 24, rounded up to 4,096 = 647,168 (6 digits). The other offsets and all lengths have 10 digits.
  //    151 + 4 x 151 + (6 + 30) + 40 + 67 x 8,192 + 3 = 549,698 bytes = 536.814 KiB. Fits.
  // 2. 64 GiB in 1 file, 64 KiB chunks: 1,048,576 chunks. Kept space is cut to 64 MiB: offset 67,112,960 (8 digits),
  //    length 68,719,476,736 (11 digits). 149 + 151 + 8 + 11 + 67 x 1,048,576 = 70,254,911 bytes = 68,608.312 KiB.
  //    That is over 67,112,936, so it is refused.
  // 3. 8 GiB in 4 files, 64 MiB chunks: 128 chunks. Kept space 65,536 + 132 x 70 + 4,096 + 24 = 78,896, rounded up
  //    81,920 (5 digits). 152 + 604 + (5 + 30) + 40 + 67 x 128 + 3 = 9,410 bytes = 9.18945 KiB. Fits.
  checks: [
    { params: { gib: 8, segs: 4, read: 64 }, mode: 'chunk-1m', metric: 536.814, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { gib: 64, segs: 1, read: 64 }, mode: 'chunk-64k', metric: 68608.312, states: ['ok', 'ok', 'ok', 'bad', 'bad'] },
    { params: { gib: 8, segs: 4, read: 64 }, mode: 'chunk-64m', metric: 9.18945, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
  ],
};

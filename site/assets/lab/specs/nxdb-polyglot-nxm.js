/**
 * File: site/assets/lab/specs/nxdb-polyglot-nxm.js
 * Purpose: Visual Lab spec for packing model folders into one `.nxm` file. It follows crates/nxdb/src/nxm_interop.rs:
 *          `pack_folders` (at most 256 folders, each stored as one block of data that starts on a 4,096-byte page,
 *          folders with the same root stored once), `NxmFile::open` (the strict reader that refuses every byte the
 *          file does not explain) and `unpack_component` (the folder comes back with the same root).
 * Inputs:  slider values (size of one folder, number of folders, bytes added to the finished file) cleaned by
 *          ../studio-model.js, and the case (folders differ, all the same, or bytes hidden in a gap).
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: `PAGE` (4,096) and `align_up`, `Limits::default` (`max_components` 256) in
 *          nxm_interop.rs. The refusals are the ones in `NxmFile::open`: the file must end at the declared end
 *          (`eof != len`), and `zero_gap` refuses a gap that holds anything but zeros.
 *          The folder of 100 KB and the 2 folders are examples. 1 KB is 1,000 bytes here, so that most sizes do not
 *          fall on a page border. All folders have the same size. The added bytes are not zero.
 *          The fixed front pages and the file's directory (its table of contents) are not counted in the main
 *          number: only the space from the first folder to the start of the directory is.
 */

/** `PAGE` in nxm_interop.rs. */
const PAGE = 4096;
/** `max_components` in `Limits::default` (nxm_interop.rs), used by nxdb nxm pack. */
const MAX_COMPONENTS = 256;
/** Bytes in the lab's KB. */
const KB = 1000;

/** Writes a whole number with thousands separators, the same on every machine. */
const num = (v) => v.toLocaleString('en-US');
/** Writes a count with its word, in the singular for exactly one. */
const count = (n, word) => `${num(n)} ${word}${n === 1 ? '' : 's'}`;

export default {
  id: 'nxdb-polyglot-nxm',
  title: 'Packing model folders into one file with no hidden bytes',
  summary: 'A .nxm file is a container of the NEXUS project. NXDB can pack several of its model folders into one .nxm file whose directory (table of contents) lists every part. A file that holds anything not on that list, apart from zero filling, is refused. An unpacked folder is the same as before, byte for byte.',
  status: 'opt-in',
  statusNote: 'Used only when you run nxdb nxm pack, nxdb nxm verify or nxdb nxm unpack. The file is not signed: the checks show that its parts fit the hashes it lists, not who made it.',
  sources: [
    { path: 'crates/nxdb/src/nxm_interop.rs', symbols: ['pack_folders', 'PAGE', 'align_up', 'max_components', 'folder_root_of', 'zero_gap', 'NxmFile', 'unpack_component'] },
    { path: 'crates/nxdb/src/bin/nxdb.rs', symbols: ['cmd_nxm'] },
  ],
  formula: 'refused over 256 folders;  space = different folders × size rounded up to full 4,096-byte pages;  opening is refused when the file goes on after its declared end, or when a gap holds a byte that is not zero',
  archetype: 'pipeline',
  nodes: ['Model folders', 'Folder roots', 'Data in the file', 'Strict reader'],
  controls: [
    { id: 'size', label: 'Size of one folder', min: 1, max: 4000, step: 1, value: 100, unit: 'KB' },
    { id: 'folders', label: 'Folders to pack', min: 1, max: 300, step: 1, value: 2, unit: 'folders' },
    { id: 'extra', label: 'Bytes added afterwards', min: 0, max: 4096, step: 4, value: 0, unit: 'bytes' },
  ],
  modes: [
    { id: 'different', label: 'Every folder is different' },
    { id: 'same', label: 'The same folder each time' },
    { id: 'gap', label: 'Added bytes hide in a gap' },
  ],

  /**
   * @param {{size:number, folders:number, extra:number}} p Clean slider values.
   * @param {string} mode 'different', 'same' or 'gap'.
   */
  model(p, mode) {
    // pack_folders: more components than the limit is refused before anything is written.
    const refused = p.folders > MAX_COMPONENTS;
    const bytes = p.size * KB;
    // pack_inner: folders with the same folder root share one block of data.
    const blocks = refused ? 0 : (mode === 'same' ? 1 : p.folders);
    // align_up: the next block starts on the next page border.
    const padded = Math.ceil(bytes / PAGE) * PAGE;
    const gap = padded - bytes;
    const space = blocks * padded;
    // Bytes written into the finished file by someone else. A gap can only hold as many as it is long.
    const hidden = refused ? 0 : (mode === 'gap' ? Math.min(p.extra, gap) : p.extra);
    const opens = !refused && hidden === 0;
    const packState = refused ? 'bad' : 'ok';
    const openState = opens ? 'ok' : 'bad';

    let openText;
    if (refused) openText = 'There is no file to open.';
    else if (opens && mode === 'gap' && p.extra > 0) openText = 'This folder ends exactly on a page border, so there is no gap to hide in. The file is unchanged and opens.';
    else if (opens) openText = 'The directory\'s hash is right, the file ends where it says it ends, and every gap between listed parts is short and holds only zeros. The file opens.';
    else if (mode === 'gap') openText = `${count(hidden, 'byte')} in the gap after the first folder ${hidden === 1 ? 'is' : 'are'} not zero. The reader looks into every gap, so it finds hidden data and refuses the file.`;
    else openText = `The file goes on for ${count(hidden, 'byte')} after its declared end. Extra data at the end could be read as something else by another program, so the reader refuses the file.`;

    return {
      metric: { label: 'Space for the folders', value: space / KB, unit: 'KB' },
      steps: [
        {
          title: 'Check the folders',
          text: refused
            ? `One file takes at most ${MAX_COMPONENTS} folders. ${p.folders} were given, so the command stops and writes nothing.`
            : 'Only partition files (.nxdbp) and small .json files are allowed inside a folder. A link, another file type or a deeper sub-folder stops the command.',
          node: 0,
          state: packState,
          kv: [['Folders given', p.folders], ['Most allowed', MAX_COMPONENTS], ['Packing', refused ? 'refused' : 'goes on', refused ? 'bad' : 'good']],
        },
        {
          title: 'Work out one root per folder',
          text: refused
            ? 'Packing stopped before this step.'
            : 'The folder root is one hash (a fingerprint) over the name and hash of every file in the folder. Two folders with the same root are the same, so their data is stored only once.',
          node: 1,
          state: packState,
          kv: [['Folders', refused ? 'none' : p.folders], ['Stored blocks of data', blocks], ['Shared with another', refused ? 0 : p.folders - blocks]],
        },
        {
          title: 'Place the data on page borders',
          text: refused
            ? 'Nothing is written.'
            : `Each block starts on a page of ${num(PAGE)} bytes. ${num(bytes)} bytes need ${count(padded / PAGE, 'page')}. ${gap ? `The last ${count(gap, 'byte')} of them ${gap === 1 ? 'is a gap that is' : 'are a gap'} filled with zeros.` : 'They fill the pages exactly, with no gap.'}`,
          node: 2,
          state: packState,
          kv: [['Folder data', `${num(blocks * bytes)} bytes`], ['Zero fill', `${num(blocks * gap)} bytes`], ['Space for the folders', `${num(space)} bytes`]],
          meter: refused ? null : {
            title: 'One block of data',
            total: padded,
            parts: [{ value: bytes, cls: 'used' }, { value: gap, cls: 'dim' }],
            left: `Data ${num(bytes)}`,
            right: `Zero fill ${num(gap)}`,
          },
        },
        {
          title: 'Open the file with the strict reader',
          text: openText,
          node: 3,
          state: openState,
          kv: [['Bytes not explained', refused ? 'no file' : num(hidden), opens ? 'good' : 'bad'], ['Opening', opens ? 'allowed' : 'refused', opens ? 'good' : 'bad']],
        },
        {
          title: 'Unpack a folder again',
          text: opens
            ? 'While a folder is unpacked, the hash of every file is checked. The new folder appears only when all of them match, and it has the same root as the one that was packed.'
            : 'Nothing is unpacked from a file that was refused.',
          node: 3,
          state: openState,
          kv: [['Folder root', opens ? 'same as before packing' : 'not reached', opens ? 'good' : 'bad']],
        },
      ],
    };
  },

  // Worked by hand from pack_folders, align_up and NxmFile::open.
  // 100 KB = 100,000 bytes. 100,000 / 4,096 = 24.4, so 25 pages = 102,400 bytes, a gap of 2,400.
  //   2 different folders: 204,800 bytes = 204.8 KB. The same folder twice is stored once: 102.4 KB.
  // 4 bytes added at the end, or 4 bytes written into the gap: the file is refused, the space stays the same.
  // 512 KB = 512,000 bytes = exactly 125 pages. No gap, so nothing can hide there: 1 folder = 512 KB, opens.
  // 257 folders: over 256, nothing is written.
  checks: [
    { params: { size: 100, folders: 2, extra: 0 }, mode: 'different', metric: 204.8, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { size: 100, folders: 2, extra: 0 }, mode: 'same', metric: 102.4, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { size: 100, folders: 2, extra: 4 }, mode: 'different', metric: 204.8, states: ['ok', 'ok', 'ok', 'bad', 'bad'] },
    { params: { size: 100, folders: 2, extra: 4 }, mode: 'gap', metric: 204.8, states: ['ok', 'ok', 'ok', 'bad', 'bad'] },
    { params: { size: 512, folders: 1, extra: 4096 }, mode: 'gap', metric: 512, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { size: 100, folders: 257, extra: 0 }, mode: 'different', metric: 0, states: ['bad', 'bad', 'bad', 'bad', 'bad'] },
  ],
};

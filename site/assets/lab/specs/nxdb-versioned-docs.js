/**
 * File: site/assets/lab/specs/nxdb-versioned-docs.js
 * Purpose: Visual Lab spec for library documentation kept per version. It follows `DocVersionStore::put` and
 *          `DocVersionStore::query` in crates/nxdb/src/knowledge.rs: the pages of one library version go into one
 *          file named library@version.nxdbp, and a question reads exactly the version it names, never another.
 * Inputs:  slider values (pages, size of a page, pages that hold the words) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every rule and constant:
 *          - `valid_id`: 1 to 128 bytes, letters, digits, ".", "_" and "-" only, and not "." or "..".
 *          - `write_seg` asks for a block size of 1 MiB (1 << 20), or the content's own size when that is larger.
 *            `PartitionWriter::create_replacing` in partition.rs only takes a power of two from 64 KiB to 64 MiB,
 *            so content over 1 MiB is refused unless its size is an exact power of two. No slider position of
 *            this lab gives such a size: the content is pages x (1,024 x KiB + 16) + 1 bytes, an odd number.
 *          - `query`: page name or text holds the words, upper and lower case treated the same, no ranking. It
 *            reads at most 32 MiB (32 << 20), a limit that the 1 MiB rule keeps out of reach.
 * Content size: the pages are written as {"name":"text",...}. With a 10 letter page name (install.md) a page is
 *          10 + text + 5 bytes, plus a comma between pages and 2 brackets: pages x (text + 16) + 1.
 * Status: library code. No nxdb command and no crawler calls `DocVersionStore`; its only caller is a unit test.
 * Assumptions of this lab: page names of 10 letters and plain text without characters that JSON writes longer.
 *          The slider defaults are examples, not code defaults. "serde 1.0.230" is the example of the unit test.
 */

const KIB = 1024;
/** `1u64 << 20` in `write_seg`: the largest content that fits one block of the usual size. */
const BLOCK = 1024 * KIB;
/** Bytes of one page in the content besides its text: 10 (name) + 5 (quotes and colon) + 1 (comma). */
const PAGE_EXTRA = 16;

/** The library, the version that was stored, and the version the question asks for. */
const CASES = {
  same: { stored: '1.0.230', asked: '1.0.230' },
  other: { stored: '1.0.230', asked: '1.0.231' },
  slash: { stored: '1.0/beta', asked: '1.0/beta' },
};

export default {
  id: 'nxdb-versioned-docs',
  title: 'Library documentation kept apart per version',
  summary: 'Documentation for one version of a library can be wrong for the next. This code keeps the pages of each version in their own file, named after the library and the version. A question names a version and gets pages from that version only. If it is not stored, the answer is an error, not another version.',
  status: 'experimental',
  statusNote: 'Library code only: no nxdb command and no web crawler uses DocVersionStore yet. Its only caller is a unit test.',
  sources: [
    { path: 'crates/nxdb/src/knowledge.rs', symbols: ['DocVersionStore', 'put', 'query', 'valid_id', 'write_seg', 'read_seg'] },
    { path: 'crates/nxdb/src/partition.rs', symbols: ['create_replacing', 'MIN_CHUNK', 'MAX_CHUNK'] },
  ],
  formula: 'file = library@version.nxdbp;  content = pages × (page text + 16) + 1 bytes;  refused when a name has other characters than letters, digits, ".", "_", "-", or when content > 1 MiB;  found = page name or text holds the words',
  archetype: 'tiers',
  nodes: ['Library and version', 'Pages in one block', 'One file per version', 'Pages found'],
  controls: [
    { id: 'pages', label: 'Pages in this version', min: 1, max: 400, step: 1, value: 50, unit: 'pages' },
    { id: 'size', label: 'Text of one page', min: 1, max: 64, step: 1, value: 8, unit: 'KiB' },
    { id: 'hits', label: 'Pages that hold the words', min: 0, max: 50, step: 1, value: 5, unit: 'pages' },
  ],
  modes: [
    { id: 'same', label: 'Ask for the stored version' },
    { id: 'other', label: 'Ask for another version' },
    { id: 'slash', label: 'Version name with a slash' },
  ],

  /**
   * @param {{pages:number, size:number, hits:number}} p Clean slider values.
   * @param {string} mode 'same', 'other' or 'slash'.
   */
  model(p, mode) {
    const c = CASES[mode] ?? CASES.same;
    // valid_id: a slash is not in the allowed list. put() and query() both check this first.
    const nameOk = !c.stored.includes('/');
    // put(): the pages as one JSON object. A refused name stops before the pages are packed.
    const content = nameOk ? p.pages * (p.size * KIB + PAGE_EXTRA) + 1 : 0;
    // write_seg + create_replacing: over 1 MiB the block size is no power of two, so the writer refuses it.
    const fits = nameOk && content <= BLOCK;
    const stored = fits;
    const found = stored && c.asked === c.stored;
    const hits = found ? Math.min(p.hits, p.pages) : 0;
    const file = `serde@${c.stored}.nxdbp`;
    const askedFile = `serde@${c.asked}.nxdbp`;
    const kib = `${(content / KIB).toFixed(1)} KiB`;
    const pagesText = `${p.pages} ${p.pages === 1 ? 'page' : 'pages'}`;

    let askText;
    if (!nameOk) askText = 'The question names the same version, and its name is refused for the same reason.';
    else if (!stored) askText = `There is no file ${askedFile}, because writing it was refused. The question gets an error.`;
    else if (!found) askText = `Version ${c.asked} was never stored, so there is no file ${askedFile}. The question gets an error. Version ${c.stored} is there, but it is not used in its place.`;
    else askText = `The file ${askedFile} is opened, and what is read is checked for damage. Files of other versions are not opened.`;

    let hitText;
    if (!found) hitText = 'No version was opened, so no pages come back.';
    else if (hits === 0) hitText = `${p.pages === 1 ? 'The only page does not hold' : `None of the ${p.pages} pages holds`} the words. The answer is an empty list, not an error.`;
    else hitText = 'Every page is tested: does its name or its text hold the words, just as typed? Capital letters do not matter. All matching pages come back whole, in the order of their names. They are not ranked.';

    return {
      metric: { label: 'Packed size of the pages', value: content / KIB, unit: 'KiB', limit: BLOCK / KIB },
      steps: [
        {
          title: 'Check the two names',
          text: nameOk
            ? `The library and the version become part of a file name. Only letters, digits, ".", "_" and "-" are allowed, 1 to 128 of them. "serde" and "${c.stored}" pass.`
            : `The library and the version become part of a file name. Only letters, digits, ".", "_" and "-" are allowed. "${c.stored}" has a slash, which could point to another folder, so it is refused.`,
          node: 0,
          state: nameOk ? 'ok' : 'bad',
          kv: [['Library', 'serde'], ['Version', c.stored], ['Names', nameOk ? 'allowed' : 'refused', nameOk ? 'good' : 'bad']],
        },
        {
          title: 'Pack the pages into one block',
          text: !nameOk
            ? 'Not reached.'
            : (fits
              ? `The ${pagesText} are packed together: ${kib}. They must fit in one block of 1 MiB, and they do.`
              : `The ${pagesText} are packed together: ${kib}. As the code is today, they must fit in one block of 1 MiB. They do not, so the file writer refuses them.`),
          node: 1,
          state: fits ? 'ok' : 'bad',
          kv: [['Pages', p.pages], ['Packed size', kib, fits ? 'good' : 'bad'], ['Most that fits', '1,024 KiB']],
          meter: {
            title: 'Packed size against 1 MiB',
            total: Math.max(BLOCK, content),
            parts: [{ value: content, cls: fits ? 'ok' : 'over' }],
            marks: [{ value: BLOCK }],
            left: nameOk ? kib : 'nothing packed',
            right: 'Limit 1,024 KiB',
          },
        },
        {
          title: 'Write one file for this version',
          text: stored
            ? `The pages go into ${file}. If this version was stored before, its file is replaced as a whole. Files of other versions are not touched.`
            : 'Refused: no file is written. If an older file of this version exists, it stays as it was.',
          node: 2,
          state: stored ? 'ok' : 'bad',
          kv: [['File', stored ? file : 'none']],
        },
        {
          title: 'Open the version you ask for',
          text: askText,
          node: 2,
          state: found ? 'ok' : 'bad',
          kv: [['Version asked for', c.asked], ['Version stored', stored ? c.stored : 'none'], ['Result', found ? 'opened' : 'error', found ? 'good' : 'bad']],
        },
        {
          title: 'Return the pages that hold the words',
          text: hitText,
          node: 3,
          state: found ? (hits > 0 ? 'ok' : 'warn') : 'bad',
          kv: [['Pages tested', found ? p.pages : 0], ['Pages returned', hits, hits > 0 ? 'good' : 'warn']],
        },
      ],
    };
  },

  // Worked by hand. A page of 8 KiB takes 8,192 + 16 = 8,208 bytes in the packed content.
  // 1. 50 pages: 50 * 8,208 + 1 = 410,401 bytes = 400.782 KiB. Fits, stored, 5 pages found.
  // 2. The same with 0 pages that hold the words: an empty list.
  // 3. 127 pages: 127 * 8,208 + 1 = 1,042,417 bytes, under 1,048,576. 1,017.985 KiB, fits.
  // 4. 128 pages: 128 * 8,208 + 1 = 1,050,625 bytes, over 1,048,576. 1,026.001 KiB, refused, nothing stored.
  // 5. 50 pages, but version 1.0.231 is asked for: stored, yet the question gets an error.
  // 6. A slash in the version: refused before anything is packed. 0.
  checks: [
    { params: { pages: 50, size: 8, hits: 5 }, mode: 'same', metric: 400.782, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { pages: 50, size: 8, hits: 0 }, mode: 'same', metric: 400.782, states: ['ok', 'ok', 'ok', 'ok', 'warn'] },
    { params: { pages: 127, size: 8, hits: 5 }, mode: 'same', metric: 1017.985, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { pages: 128, size: 8, hits: 5 }, mode: 'same', metric: 1026.001, states: ['ok', 'bad', 'bad', 'bad', 'bad'] },
    { params: { pages: 50, size: 8, hits: 5 }, mode: 'other', metric: 400.782, states: ['ok', 'ok', 'ok', 'bad', 'bad'] },
    { params: { pages: 50, size: 8, hits: 5 }, mode: 'slash', metric: 0, states: ['bad', 'bad', 'bad', 'bad', 'bad'] },
  ],
};

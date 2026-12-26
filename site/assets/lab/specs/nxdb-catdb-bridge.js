/**
 * File: site/assets/lab/specs/nxdb-catdb-bridge.js
 * Purpose: Visual Lab spec for the catdb export (`nxdb catdb-bridge`). It follows crates/nxdb/src/catdb_bridge.rs:
 *          `bridge_nxdb_store_dir` reads a store's checked partitions and stops over a document cap,
 *          `build_catdb_bridge` cuts each text to the excerpt cap, `save_atomic` writes the file,
 *          `load_from_path` refuses a file over 64 MiB or with a wrong digest, and `verify_against_store`
 *          compares every entry with the store.
 * Inputs:  slider values (documents, text length per document, longest excerpt) cleaned by ../studio-model.js, and
 *          the case (file untouched, or an excerpt edited, checked against the store or not).
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: `MAX_BRIDGE_DOCS` (100,000), `MAX_BRIDGE_JSON_BYTES` (64 << 20 bytes = 64 MiB) and the
 *          excerpt range `clamp(64, 65_536)` in catdb_bridge.rs; the default excerpt of 4,096 bytes for
 *          --max-snippet in `cmd_catdb_bridge` (bin/nxdb.rs). ENTRY_BYTES and FILE_BYTES are counted by hand from
 *          the fields of `CatDbBridgeEntry` and `DbrtBridgeManifest` in the indented JSON that `save_atomic`
 *          writes (see the comments there).
 * Assumptions: documents are numbered 0, 1, 2, ... as `nxdb store build` numbers them, all are in one category
 *          named "general" (the name `sanitize_leaf_to_category` falls back to), the store folder is called
 *          "my-store", and the text is plain English letters, one byte each, with nothing JSON has to escape.
 *          The one-byte part matters: `build_catdb_bridge` compares the length of a text in bytes with the cap, but
 *          then keeps that many characters (`chars().take(cap)`), so an excerpt in another script can be longer.
 */

/** `MAX_BRIDGE_DOCS` in catdb_bridge.rs. */
const MAX_BRIDGE_DOCS = 100000;
/** `MAX_BRIDGE_JSON_BYTES` in catdb_bridge.rs: 64 << 20. */
const MAX_BRIDGE_JSON_BYTES = 67108864;
const MIB = 1048576;
/**
 * Bytes of one entry besides its excerpt and the digits of its number, line by line: opening brace 8, "doc_key"
 * line 27, "category" line 31, "snippet" line 23, "nxdb_partition_sha256" line 100, closing brace and comma 9.
 */
const ENTRY_BYTES = 198;
/** Bytes around the entries: 205 for the other lines, less 1 because the last entry has no comma. */
const FILE_BYTES = 204;

/** Digits needed to write all the numbers 0 to n - 1. */
function digitsUpTo(n) {
  let digits = 0;
  for (let d = 1, from = 0, to = 10; from < n; d++, from = to, to *= 10) digits += (Math.min(n, to) - from) * d;
  return digits;
}

/** Writes a whole number with thousands separators, the same on every machine. */
const num = (v) => v.toLocaleString('en-US');
/** Writes a size in MiB with two decimals. */
const mib = (bytes) => `${(bytes / MIB).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })} MiB`;

export default {
  id: 'nxdb-catdb-bridge',
  title: 'One-file export of a store for catdb, by category',
  summary: 'nxdb catdb-bridge writes one JSON file that lists a store\'s documents by category, each with an excerpt of its text. The layout is made for catdb, the earlier category database of the NEXUS project. The file is a copy for reading. It has a size limit, and it can be checked against the store.',
  status: 'opt-in',
  statusNote: 'Used only when you run nxdb catdb-bridge export or nxdb catdb-bridge query. --max-snippet sets the longest excerpt (4,096 bytes by default). The check against the store needs --store DIR.',
  sources: [
    { path: 'crates/nxdb/src/catdb_bridge.rs', symbols: ['MAX_BRIDGE_DOCS', 'MAX_BRIDGE_JSON_BYTES', 'bridge_nxdb_store_dir', 'build_catdb_bridge', 'compute_manifest_digest', 'load_from_path', 'verify_against_store', 'CatDbBridgeEntry'] },
    { path: 'crates/nxdb/src/bin/nxdb.rs', symbols: ['cmd_catdb_bridge'] },
  ],
  formula: 'refused over 100,000 documents;  excerpt = min(text, longest excerpt, 64 to 65,536 bytes);  file = documents × (198 + excerpt) + digits of the document numbers + 204 bytes;  opening it is refused over 64 MiB',
  archetype: 'pipeline',
  nodes: ['Store partitions', 'Excerpts', 'Export file', 'Query'],
  controls: [
    { id: 'docs', label: 'Documents in the store', min: 1000, max: 120000, step: 1000, value: 10000, unit: 'documents' },
    { id: 'text', label: 'Text per document', min: 100, max: 20000, step: 100, value: 2000, unit: 'bytes' },
    { id: 'snippet', label: 'Longest excerpt', min: 64, max: 65536, step: 64, value: 4096, unit: 'bytes' },
  ],
  modes: [
    { id: 'clean', label: 'File as it was exported' },
    { id: 'edited', label: 'An excerpt was changed' },
    { id: 'edited-store', label: 'Changed, --store given' },
  ],

  /**
   * @param {{docs:number, text:number, snippet:number}} p Clean slider values.
   * @param {string} mode 'clean', 'edited' or 'edited-store'.
   */
  model(p, mode) {
    // bridge_nxdb_store_dir: document number 100,001 stops the export, and no file is written.
    const tooMany = p.docs > MAX_BRIDGE_DOCS;
    // build_catdb_bridge: `max_snippet_bytes.clamp(64, 65_536)`, then a longer text is cut to the cap.
    const cap = Math.min(65536, Math.max(64, p.snippet));
    const kept = Math.min(p.text, cap);
    const cut = p.text > cap;
    const bytes = tooMany ? 0 : FILE_BYTES + digitsUpTo(p.docs) + p.docs * (ENTRY_BYTES + kept);
    // load_from_path: over the cap the file is refused before it is parsed.
    const tooLarge = bytes > MAX_BRIDGE_JSON_BYTES;
    const opens = !tooMany && !tooLarge;
    const edited = mode !== 'clean';

    const openState = !opens ? 'bad' : (edited ? 'warn' : 'ok');
    const queryState = !opens || mode === 'edited-store' ? 'bad' : (edited ? 'warn' : 'ok');

    let openText;
    if (tooMany) openText = 'There is no file to open.';
    else if (tooLarge) openText = `The file is ${mib(bytes)}. A file over 64 MiB is refused before it is read in full. Use a smaller --max-snippet and export again.`;
    else if (edited) openText = 'The size is fine and the file\'s own digest (a fingerprint) still matches. That digest covers names, categories and partition hashes, but not the excerpt text, so the changed excerpt is not noticed here.';
    else openText = 'The size is under 64 MiB and the file\'s own digest (a fingerprint over names, categories and partition hashes) matches.';

    let queryText;
    if (!opens) queryText = 'Nothing can be asked, because no file was opened.';
    else if (mode === 'clean') queryText = 'A query keeps the entries whose category starts with --prefix and whose excerpt holds --keyword. Text that was cut off cannot be found.';
    else if (mode === 'edited') queryText = 'Without --store the changed excerpt is shown like any other. The file alone cannot prove what the store really says.';
    else queryText = 'With --store every entry is compared with the store. An excerpt has to be the start of the real document. The changed one is not, so the command stops and shows no result.';

    const meter = {
      title: 'File size and the limit',
      total: Math.max(bytes, MAX_BRIDGE_JSON_BYTES),
      parts: [{ value: bytes, cls: tooLarge ? 'over' : 'ok' }],
      marks: [{ value: MAX_BRIDGE_JSON_BYTES }],
      left: tooMany ? 'No file' : `File ${mib(bytes)}`,
      right: 'Limit 64.00 MiB',
    };

    return {
      metric: { label: 'Export file size', value: bytes / MIB, unit: 'MiB', limit: MAX_BRIDGE_JSON_BYTES / MIB },
      steps: [
        {
          title: 'Read the store\'s partitions',
          text: tooMany
            ? `The export takes at most ${num(MAX_BRIDGE_DOCS)} documents. This store has ${num(p.docs)}, so the command stops and writes nothing.`
            : 'The store keeps its documents in partition files. Each piece of a partition is checked against its stored hash while it is read. A damaged partition stops the export.',
          node: 0,
          state: tooMany ? 'bad' : 'ok',
          kv: [['Documents', num(p.docs)], ['Most allowed', num(MAX_BRIDGE_DOCS)], ['Export', tooMany ? 'refused' : 'goes on', tooMany ? 'bad' : 'good']],
        },
        {
          title: 'Cut each text to an excerpt',
          text: tooMany
            ? 'The export stopped before this step.'
            : cut ? `Each text has ${num(p.text)} bytes and only the first ${num(cap)} characters are kept. The rest stays in the store. This lab uses plain English text, where one character is one byte.`
            : `Each text has ${num(p.text)} bytes, which is not over the longest excerpt of ${num(cap)}. All of it is kept.`,
          node: 1,
          state: tooMany ? 'bad' : (cut ? 'warn' : 'ok'),
          kv: [['Text per document', `${num(p.text)} bytes`], ['Kept', tooMany ? 'nothing' : `${num(kept)} bytes`, tooMany ? 'bad' : (cut ? 'warn' : 'good')]],
        },
        {
          title: 'Write the export file',
          text: tooMany
            ? 'No file is written.'
            : `Each entry holds the document's name, its category, the excerpt and the hash of the partition it came from. ${tooLarge ? 'The export does not check the 64 MiB limit, so it writes a file that cannot be opened later.' : 'The file appears under its name only when it is complete.'} The size here is for one category named general.`,
          node: 2,
          state: tooMany ? 'bad' : (tooLarge ? 'warn' : 'ok'),
          kv: [['Entries', tooMany ? 'none' : num(p.docs)], ['Per entry', `${num(ENTRY_BYTES + kept)} bytes and its number`], ['File', tooMany ? 'not written' : mib(bytes)]],
          meter,
        },
        {
          title: 'Open the file',
          text: openText,
          node: 3,
          state: openState,
          kv: [['Size limit', '64.00 MiB'], ['Size check', tooMany ? 'no file' : (tooLarge ? 'refused' : 'passed'), opens ? 'good' : 'bad'], ['Digest check', opens ? 'passed' : 'not reached', opens ? (edited ? 'warn' : 'good') : 'bad']],
          meter,
        },
        {
          title: 'Answer a query',
          text: queryText,
          node: 3,
          state: queryState,
          kv: [['Compared with the store', mode === 'edited-store' && opens ? 'yes' : 'no'], ['Result', queryState === 'ok' ? 'shown' : (queryState === 'warn' ? 'shown, with a false excerpt' : 'refused'), queryState === 'ok' ? 'good' : queryState]],
        },
      ],
    };
  },

  // Worked by hand from catdb_bridge.rs.
  // 10,000 documents of 2,000 bytes: numbers 0 to 9,999 have 10 + 2 x 90 + 3 x 900 + 4 x 9,000 = 38,890 digits.
  //   10,000 x (198 + 2,000) = 21,980,000. Plus 38,890 and 204 = 22,019,094 bytes = 20.9990 MiB. Under 64 MiB.
  // 20,000 documents of 8,000 bytes, excerpt 4,096: digits 38,890 + 5 x 10,000 = 88,890.
  //   20,000 x (198 + 4,096) = 85,880,000. Plus 88,890 and 204 = 85,969,094 bytes = 81.9865 MiB: written, then
  //   refused when it is opened.
  // The same with an excerpt of 1,024: 20,000 x 1,222 = 24,440,000. Plus 89,094 = 24,529,094 bytes = 23.3928 MiB.
  // 101,000 documents: over 100,000, so no file.
  checks: [
    { params: { docs: 10000, text: 2000, snippet: 4096 }, mode: 'clean', metric: 20.999, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { docs: 10000, text: 2000, snippet: 4096 }, mode: 'edited', metric: 20.999, states: ['ok', 'ok', 'ok', 'warn', 'warn'] },
    { params: { docs: 10000, text: 2000, snippet: 4096 }, mode: 'edited-store', metric: 20.999, states: ['ok', 'ok', 'ok', 'warn', 'bad'] },
    { params: { docs: 20000, text: 8000, snippet: 4096 }, mode: 'clean', metric: 81.9865, states: ['ok', 'warn', 'warn', 'bad', 'bad'] },
    { params: { docs: 20000, text: 8000, snippet: 1024 }, mode: 'clean', metric: 23.3928, states: ['ok', 'warn', 'ok', 'ok', 'ok'] },
    { params: { docs: 101000, text: 2000, snippet: 4096 }, mode: 'clean', metric: 0, states: ['bad', 'bad', 'bad', 'bad', 'bad'] },
  ],
};

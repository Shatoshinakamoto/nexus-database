/**
 * File: site/assets/lab/specs/nxdb-mathlib-corpus.js
 * Purpose: Visual Lab spec for building a store out of many theorems sorted by topic. It follows `read_jsonl`,
 *          `scan_corpus`, `valid_name` and `valid_topic` in crates/nxdb/src/router.rs and `build` in store.rs:
 *          the limits on the input file, the rules for topic and file names, and one partition per named file.
 * Inputs:  slider values (number of theorems, length of one theorem, theorems per partition) cleaned by
 *          ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: `MAX_CORPUS_BYTES` (4 << 30 = 4 GiB), `MAX_CORPUS_LINES` (1,000,000), `MAX_LINE`
 *          (64 * 1024 bytes without the line end) and `MAX_TOPIC_DEPTH` (6) in router.rs; `MAX_PARTITIONS`
 *          (1,000,000) in store.rs. Names may hold letters, digits, "_" and "/" only (`valid_name`), and a
 *          partition name must start with its topic and a "/" (`scan_corpus`). `MIN_TOPICS` (2) in router.rs:
 *          `build_with_codec` in store.rs refuses a file with fewer topics and leaves no folder behind.
 * Size of one input line: {"topic":"Mathlib/Algebra/Ring","shard":"Mathlib/Algebra/Ring/s000","text":"..."}
 *          without spaces (the `topic` form of `CorpusLine`). Around the text that is 1 + 31 + 36 + 9 + 1 = 78
 *          bytes, plus 1 byte for the line end in the file. The names of the other two cases have the same
 *          lengths (20 and 25 letters), so a line has the same size in every case.
 * What exists: these limits and rules are those of every `nxdb store build`. The only use with theorems is the
 *          unit test `nxdb21_lean_mathlib_categorized_store_query`, which builds a store from four short theorems
 *          and finds two of them. There is no Lean or Mathlib data and no Lean importer in this repository. So the
 *          status is "experimental", and the lab says nothing about how well such a store answers.
 * Order of the checks: `read_jsonl` tests the file size, then line by line the count and the length. A name that is
 *          not allowed is remembered by `scan_corpus` and refuses the build after the last line was read. The number of
 *          topics is tested after the names.
 * Lookup step: `query` in store.rs with the defaults of `nxdb store query` (--max-sketch 64). It is described only,
 *          not calculated.
 * Assumptions of this lab: every theorem has the same length and is plain text without characters that JSON
 *          writes longer. The file has at least two topics, as a real library does, and every topic and partition name
 *          is as long as the one of the example. The slider defaults are examples, not code defaults.
 */

const MIB = 1024 * 1024;
/** `MAX_CORPUS_BYTES` in router.rs: 4 GiB. */
const MAX_FILE = 4096 * MIB;
/** `MAX_CORPUS_LINES` in router.rs. */
const MAX_LINES = 1000000;
/** `MAX_LINE` in router.rs, without the line end. */
const MAX_LINE_BYTES = 64 * 1024;
/** `MAX_PARTITIONS` in store.rs. */
const MAX_FILES = 1000000;
/** Bytes of one input line around the text, without the line end (see the header). */
const LINE_EXTRA = 78;

/** The topic and partition name each case writes on its lines, and whether scan_corpus takes them. */
const CASES = {
  slash: { topic: 'Mathlib/Algebra/Ring', shard: 'Mathlib/Algebra/Ring/s000', ok: true, why: '' },
  dots: { topic: 'Mathlib.Algebra.Ring', shard: 'Mathlib.Algebra.Ring/s000', ok: false, why: 'A dot is not in the list of allowed characters. A Lean module name must be written with "/" first.' },
  moved: { topic: 'Mathlib/Algebra/Ring', shard: 'Mathlib/Topology/Set/s000', ok: false, why: 'The partition name does not start with the topic. One partition holds one topic only.' },
};

export default {
  id: 'nxdb-mathlib-corpus',
  title: 'Limits when building a store from many theorems',
  summary: 'A store can be built from one file with one theorem per line, each with a topic such as Mathlib/Algebra/Ring. Mathlib is a large library of theorems for the Lean proof checker. The build checks fixed limits and the names first, then sorts the theorems into partitions, one file per group. This lab shows those rules.',
  status: 'experimental',
  statusNote: 'Tried with theorems only in a unit test with four short ones. This repository has no Lean or Mathlib data and no importer for it. The limits are those of the normal command nxdb store build.',
  sources: [
    { path: 'crates/nxdb/src/router.rs', symbols: ['MAX_CORPUS_BYTES', 'MAX_CORPUS_LINES', 'MAX_LINE', 'MAX_TOPIC_DEPTH', 'read_jsonl', 'scan_corpus', 'valid_name', 'valid_topic'] },
    { path: 'crates/nxdb/src/store.rs', symbols: ['build_with_codec', 'MIN_TOPICS', 'MAX_PARTITIONS', 'query', 'contains_seq', 'nxdb21_lean_mathlib_categorized_store_query'] },
  ],
  formula: 'file = theorems × (text + 79 bytes);  refused when file > 4 GiB, theorems > 1,000,000, one line > 64 KiB, a name is not allowed, or topics < 2;  partitions = theorems ÷ theorems per partition, rounded up',
  archetype: 'tree',
  nodes: ['Input file', 'Lines and names', 'Partitions', 'Lookup'],
  controls: [
    { id: 'theorems', label: 'Theorems', min: 1000, max: 1500000, step: 1000, value: 200000, unit: 'theorems' },
    { id: 'text', label: 'Text of one theorem', min: 50, max: 70000, step: 50, value: 200, unit: 'bytes' },
    { id: 'group', label: 'Theorems per partition', min: 1, max: 500, step: 1, value: 100, unit: 'theorems' },
  ],
  modes: [
    { id: 'slash', label: 'Topic names with slashes' },
    { id: 'dots', label: 'Lean names with dots' },
    { id: 'moved', label: 'Partition of another topic' },
  ],

  /**
   * @param {{theorems:number, text:number, group:number}} p Clean slider values.
   * @param {string} mode 'slash', 'dots' or 'moved'.
   */
  model(p, mode) {
    const c = CASES[mode] ?? CASES.slash;
    const line = p.text + LINE_EXTRA;
    const fileBytes = p.theorems * (line + 1);
    // read_jsonl: the file size is checked first, then the number of lines and the length of each line.
    const sizeOk = fileBytes <= MAX_FILE;
    const countOk = p.theorems <= MAX_LINES;
    const inputOk = sizeOk && countOk;
    const lineOk = inputOk && line <= MAX_LINE_BYTES;
    // scan_corpus: topic and partition names are checked line by line.
    const namesOk = lineOk && c.ok;
    // build: one partition file per partition name.
    const partitions = namesOk ? Math.ceil(p.theorems / p.group) : 0;
    const n = (v) => v.toLocaleString('en-US');
    const mib = `${n(Number((fileBytes / MIB).toFixed(1)))} MiB`;

    let inputText;
    if (!sizeOk) inputText = `${n(p.theorems)} theorems make a file of ${mib}. That is over 4 GiB (4,096 MiB), so the build is refused before a line is read.`;
    else if (!countOk) inputText = `One build reads at most 1,000,000 lines. This file has ${n(p.theorems)}, so the build is refused.`;
    else inputText = `The input is one text file with one theorem per line. ${n(p.theorems)} theorems make ${mib}. Up to 4 GiB and 1,000,000 lines are allowed.`;

    let lineText;
    if (!inputOk) lineText = 'Not reached.';
    else if (!lineOk) lineText = `One line may have up to 65,536 bytes. This one has ${n(line)}, so the build is refused. A longer proof would have to be split first.`;
    else lineText = `One line may have up to 65,536 bytes. This one has ${n(line)}: the theorem, and ${LINE_EXTRA} bytes for its topic, its partition name and the marks around them.`;

    let nameText;
    if (!lineOk) nameText = 'Not reached.';
    else if (!c.ok) nameText = `${c.why} The build is refused with "topic or shard name not allowed".`;
    else nameText = 'A topic has 1 to 6 levels with "/" between them, made of letters, digits and "_". The partition name (called shard in the file) must start with the topic. Both are fine here. A file needs at least two topics. This one has more than the one shown.';

    const later = namesOk ? 'ok' : 'bad';
    return {
      metric: { label: 'Size of the input file', value: fileBytes / MIB, unit: 'MiB', limit: MAX_FILE / MIB },
      steps: [
        {
          title: 'Check the whole input file',
          text: inputText,
          node: 0,
          state: inputOk ? 'ok' : 'bad',
          kv: [['File', mib, sizeOk ? 'good' : 'bad'], ['Largest file', '4,096 MiB'], ['Lines', p.theorems, countOk ? 'good' : 'bad'], ['Most lines', MAX_LINES]],
          meter: {
            title: 'File against 4 GiB',
            total: Math.max(MAX_FILE, fileBytes),
            parts: [{ value: fileBytes, cls: sizeOk ? 'ok' : 'over' }],
            marks: [{ value: MAX_FILE }],
            left: mib,
            right: 'Limit 4,096 MiB',
          },
        },
        {
          title: 'Check the length of a line',
          text: lineText,
          node: 1,
          state: lineOk ? 'ok' : 'bad',
          kv: [['Theorem', `${n(p.text)} bytes`], ['Whole line', `${n(line)} bytes`, line <= MAX_LINE_BYTES ? 'good' : 'bad'], ['Longest line', '65,536 bytes']],
        },
        {
          title: 'Check the names',
          text: nameText,
          node: 1,
          state: later,
          kv: [['Topic', c.topic], ['Partition name', c.shard], ['Names', c.ok ? 'allowed' : 'refused', c.ok ? 'good' : 'bad'], ['Topics needed', 'at least 2']],
        },
        {
          title: 'Sort the theorems into partitions',
          text: namesOk
            ? `Lines with the same partition name go into one file, called a partition. With ${n(p.group)} ${p.group === 1 ? 'theorem' : 'theorems'} each, that makes ${n(partitions)}. Smaller partitions mean less to read for one lookup, but more files.`
            : 'The build was refused, so no store is made.',
          node: 2,
          state: later,
          kv: [['Partitions', partitions, 'hot'], ['Most partitions', MAX_FILES]],
          meter: {
            title: 'Partitions against the limit',
            total: MAX_FILES,
            parts: [{ value: partitions, cls: 'accent' }],
            marks: [{ value: MAX_FILES }],
            left: `${n(partitions)} partitions`,
            right: 'Limit 1,000,000',
          },
        },
        {
          title: 'Look up a theorem by its name',
          text: namesOk
            ? 'A name is split into words at every sign that is not a letter or digit. Filters of word pairs rule out partitions that cannot hold it. If at most 64 are left, they are read. A text with these words in this order is a match. Else shorter runs are tried.'
            : 'There is no store to ask.',
          node: 3,
          state: later,
          kv: [['Name', 'riemannZeta_eulerProduct_tprod'], ['Words', 'riemannzeta, eulerproduct, tprod'], ['Word pairs', 2]],
        },
      ],
    };
  },

  // Worked by hand. A line in the file is the text + 78 + 1 bytes. 1 MiB = 1,048,576 bytes.
  // 1. 200,000 theorems of 200 bytes: 200,000 * 279 = 55,800,000 bytes = 53.2150 MiB. All fine.
  // 2. The same with dots in the names: the names are refused.
  // 3. 1,001,000 theorems: 1,001,000 * 279 = 279,279,000 bytes = 266.341 MiB, but over 1,000,000 lines: refused.
  // 4. 1,000,000 theorems of 4,200 bytes: 4,279,000,000 bytes, under 4,294,967,296. 4,080.77 MiB, fine.
  // 5. 1,000,000 theorems of 4,250 bytes: 4,329,000,000 bytes = 4,128.46 MiB, over 4,096: refused.
  // 6. 1,000 theorems of 65,500 bytes: the line has 65,578 bytes, over 65,536: refused.
  //    1,000 * 65,579 = 65,579,000 bytes = 62.5410 MiB.
  // 7. 1,000 theorems of 65,450 bytes: the line has 65,528 bytes, still allowed. 65,529,000 bytes = 62.4933 MiB.
  checks: [
    { params: { theorems: 200000, text: 200, group: 100 }, mode: 'slash', metric: 53.2150, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { theorems: 200000, text: 200, group: 100 }, mode: 'dots', metric: 53.2150, states: ['ok', 'ok', 'bad', 'bad', 'bad'] },
    { params: { theorems: 1001000, text: 200, group: 100 }, mode: 'slash', metric: 266.341, states: ['bad', 'bad', 'bad', 'bad', 'bad'] },
    { params: { theorems: 1000000, text: 4200, group: 100 }, mode: 'slash', metric: 4080.77, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { theorems: 1000000, text: 4250, group: 100 }, mode: 'slash', metric: 4128.46, states: ['bad', 'bad', 'bad', 'bad', 'bad'] },
    { params: { theorems: 1000, text: 65500, group: 100 }, mode: 'slash', metric: 62.5410, states: ['ok', 'bad', 'bad', 'bad', 'bad'] },
    { params: { theorems: 1000, text: 65450, group: 100 }, mode: 'slash', metric: 62.4933, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
  ],
};

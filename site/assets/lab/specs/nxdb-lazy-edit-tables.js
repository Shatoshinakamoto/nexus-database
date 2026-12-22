/**
 * File: site/assets/lab/specs/nxdb-lazy-edit-tables.js
 * Purpose: Visual Lab spec for word tables that are checked only where a question reads them. It follows
 *          `WordTable::load_lazy`, `block` and `get` in crates/nxdb/src/words.rs, `Index::current` and
 *          `word_table_error` in crates/nxdb/src/router.rs, and `EditTable::decode_lazy` in
 *          crates/nxdb/src/edit_table.rs. A word's counts are the router table's plus its changes in every edit
 *          table in force, one lookup per table. A lookup reads one block; a block is checked on first use; a
 *          failed check refuses the question. The edit tables in force are the checkpoint's table (all edits up
 *          to the checkpoint) and then one per journal record (`Edits::word_tables` in store_edit.rs).
 * Inputs:  slider values (different words in the question, words in the router table, edit tables in force)
 *          cleaned by ../studio-model.js, and the case (stored totals, no stored totals, a damaged block).
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: `BLOCK_ENTRIES` = 64 entries per block is in crates/nxdb/src/words.rs. `load_lazy`
 *          accepts stored totals only when the word count fits the index (every block but the last holds exactly
 *          64 words), so a table of W words has ceil(W / 64) blocks. `CHUNK` = 64 * 1024 bytes in
 *          crates/nxdb/src/store.rs is the chunk size the router file is written with.
 *          The slider defaults (6 words, 500,000 router words, 3 edit tables) are examples chosen by this lab. The
 *          code has no default for them. The main number is an upper limit: two words can fall in the same block,
 *          and a word that sorts before a table's first word reads no block.
 */

/** Entries per word table block (`BLOCK_ENTRIES` in words.rs). */
const BLOCK_ENTRIES = 64;

/** Writes a whole number with thousands separators, the same on every machine. */
const num = (v) => v.toLocaleString('en-US');

export default {
  id: 'nxdb-lazy-edit-tables',
  title: 'Checking only the blocks a question touches',
  summary: 'nxdb keeps word counts in sorted tables: one in the router file, plus tables of changes made by later edits. Tables written now also store their totals, so a store opens without checking every block. A question then checks only the blocks its words fall in. If one of them fails its check, the question is refused.',
  status: 'on',
  statusNote: 'On by default: nxdb store build and nxdb store compact write the router with stored totals (router/word-sums), and edits write NXDBEWT2 tables. Older files without totals are read and checked whole at open.',
  sources: [
    { path: 'crates/nxdb/src/words.rs', symbols: ['load_lazy', 'check_block', 'BLOCK_ENTRIES', 'LazySrc', 'Sums', 'get', 'error', 'make_resident'] },
    { path: 'crates/nxdb/src/router.rs', symbols: ['current', 'add_changes', 'word_table_error', 'set_edit_words', 'EditWords', 'query_words'] },
    { path: 'crates/nxdb/src/edit_table.rs', symbols: ['EditTable', 'decode_lazy', 'decode_lazy_segment', 'EWT_MAGIC', 'EWT_MAGIC_V1'] },
    { path: 'crates/nxdb/src/partition.rs', symbols: ['LazySegment', 'lazy_segment', 'chunk'] },
    { path: 'crates/nxdb/src/store.rs', symbols: ['WORD_SUMS_SEGMENT', 'read_router', 'read_word_sums', 'router_error', 'CHUNK'] },
    { path: 'crates/nxdb/src/store_edit.rs', symbols: ['compact', 'word_tables'] },
  ],
  formula: 'lookups = question words × (1 + edit tables);  blocks checked ≤ min(question words, ceil(router words / 64)) + question words × edit tables;  a router without stored totals checks all ceil(router words / 64) blocks at open',
  archetype: 'pipeline',
  nodes: ['Open the store', 'Router and edit tables', 'Check on first use', 'Answer or refuse'],
  controls: [
    { id: 'q', label: 'Different words in question', min: 1, max: 64, step: 1, value: 6, unit: 'words' },
    { id: 'words', label: 'Words in the router table', min: 1000, max: 2000000, step: 1000, value: 500000, unit: 'words' },
    { id: 'tables', label: 'Edit tables in force', min: 0, max: 64, step: 1, value: 3, unit: 'tables' },
  ],
  modes: [
    { id: 'lazy', label: 'Tables with stored totals' },
    { id: 'whole', label: 'Router without totals' },
    { id: 'damaged', label: 'A touched block is damaged' },
  ],

  /**
   * @param {{q:number, words:number, tables:number}} p Clean slider values.
   * @param {string} mode 'lazy', 'whole' or 'damaged'.
   */
  model(p, mode) {
    const whole = mode === 'whole';
    const damaged = mode === 'damaged';
    // load_lazy: every block but the last holds exactly 64 words.
    const blocks = Math.ceil(p.words / BLOCK_ENTRIES);
    // Index::current: the router table's entry plus the word's changes in each edit table in force.
    const lookups = p.q * (1 + p.tables);
    // WordTable::get reads one block per lookup. Without stored totals the router table is loaded and
    // every block is checked at open (WordTable::load); with them a block is checked on first use.
    const atOpen = whole ? blocks : 0;
    const routerAtQuery = whole ? 0 : Math.min(p.q, blocks);
    const editAtQuery = p.q * p.tables;
    const total = atOpen + routerAtQuery + editAtQuery;

    const meter = {
      title: 'Router blocks checked',
      total: blocks,
      parts: [{ value: atOpen + routerAtQuery, cls: whole ? 'warn' : damaged ? 'over' : 'ok' }],
      left: `${num(atOpen + routerAtQuery)} checked`,
      right: `${num(blocks)} blocks`,
    };

    let checkText;
    if (damaged) {
      checkText = 'One block this question needs fails its check: its bytes do not match the recorded hash, or its entries break a rule. The lookup returns nothing for that word, and the table keeps the failure.';
    } else if (whole) {
      checkText = 'The router blocks were all checked at open. A block of an edit table is checked the first time a lookup needs it: bytes read from a file must match the SHA-256 hash recorded for their chunk, then the block\'s own rules are checked.';
    } else {
      checkText = 'A block is checked the first time a lookup needs it. Bytes read from a file must match the SHA-256 hash (a fingerprint) recorded for their chunk. Then the block\'s own rules are checked: word order, valid text, topic numbers, counts. It is checked once.';
    }

    let endText;
    if (damaged) {
      endText = 'A failed lookup looks the same as a word the store never saw, which could change the result without any sign. So after its lookups the store asks every table for a kept failure, finds one, and refuses the whole question.';
    } else if (whole) {
      endText = `No table kept a failure, so the result is used. The router's ${num(blocks)} blocks were checked at open. The question added at most ${num(editAtQuery)} edit table ${editAtQuery === 1 ? 'block' : 'blocks'}.`;
    } else {
      endText = `No table kept a failure, so the result is used. This question checked at most ${num(total)} ${total === 1 ? 'block' : 'blocks'}. The other blocks stay unchecked until a later question needs them.`;
    }

    return {
      metric: { label: 'Blocks checked, at most', value: total, unit: 'blocks' },
      steps: [
        {
          title: 'Open: read each table\'s index and totals',
          text: whole
            ? `This router was written before totals were stored. The open reads its whole word table and checks all ${num(blocks)} blocks to get the totals. nxdb store compact rewrites the router with totals. The edit tables here do store theirs.`
            : 'Each table keeps its words sorted in blocks of 64, with an index of the blocks. Tables written now also store their totals. The open reads only each index and the totals, and checks that the totals fit the index. No block of words is checked yet.',
          node: 0,
          state: whole ? 'warn' : 'ok',
          kv: [['Words in the router table', num(p.words)], ['Router blocks of 64', num(blocks)], ['Blocks checked at open', num(atOpen), whole ? 'warn' : 'good'], ['Edit tables in force', num(p.tables)], ['One edit table holds', 'changes of one edit or one checkpoint']],
        },
        {
          title: 'Look each question word up in every table',
          text: `A word's counts are the router table's counts plus its changes in every edit table in force. So one scoring of the question looks up ${p.q === 1 ? 'its 1 different word' : `each of its ${p.q} different words`} in ${1 + p.tables} ${p.tables === 0 ? 'table' : 'tables'}: ${num(lookups)} ${lookups === 1 ? 'lookup' : 'lookups'}. A lookup finds one block through the index.`,
          node: 1,
          state: 'ok',
          kv: [['Different words', num(p.q)], ['Tables per word', num(1 + p.tables)], ['Lookups', num(lookups), 'hot'], ['Entries decoded per lookup', 'at most 64']],
        },
        {
          title: 'Check a block the first time it is used',
          text: checkText,
          node: 2,
          state: damaged ? 'bad' : 'ok',
          kv: [['Router blocks, at most', num(routerAtQuery)], ['Edit table blocks, at most', num(editAtQuery)], ['Router file chunk', '64 KiB'], ['Block check', damaged ? 'failed' : 'passed', damaged ? 'bad' : 'good']],
          meter,
        },
        {
          title: damaged ? 'Refuse the question' : 'Use the result',
          text: endText,
          node: 3,
          state: damaged ? 'bad' : whole ? 'warn' : 'ok',
          kv: [['Blocks checked, at most', num(total), 'hot'], ['Question', damaged ? 'refused' : 'answered', damaged ? 'bad' : 'good']],
          meter,
        },
      ],
    };
  },

  // Worked by hand from Index::current (one router lookup plus one per edit table), WordTable::get (one block
  // per lookup) and the open rule in read_router (no stored totals: every block checked at open).
  // A) 6 words, 500,000 router words, 3 edit tables, stored totals: router at most min(6, 7,813) = 6 blocks,
  //    edit tables at most 6 x 3 = 18. Total 24. Answered.
  // B) Same store, router without totals: 500,000 / 64 = 7,812.5, so 7,813 blocks at open, plus 18 = 7,831.
  // C) As A with a damaged block: the same 24, and the question is refused.
  // D) 10 words, 100,000 router words, no edit tables: min(10, 1,563) = 10.
  // E) 64 words, 1,000 router words, no edit tables: 1,000 / 64 = 15.6, so 16 blocks. min(64, 16) = 16.
  checks: [
    { params: { q: 6, words: 500000, tables: 3 }, mode: 'lazy', metric: 24, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { q: 6, words: 500000, tables: 3 }, mode: 'whole', metric: 7831, states: ['warn', 'ok', 'ok', 'warn'] },
    { params: { q: 6, words: 500000, tables: 3 }, mode: 'damaged', metric: 24, states: ['ok', 'ok', 'bad', 'bad'] },
    { params: { q: 10, words: 100000, tables: 0 }, mode: 'lazy', metric: 10, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { q: 64, words: 1000, tables: 0 }, mode: 'lazy', metric: 16, states: ['ok', 'ok', 'ok', 'ok'] },
  ],
};

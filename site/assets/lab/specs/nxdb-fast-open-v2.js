/**
 * File: site/assets/lab/specs/nxdb-fast-open-v2.js
 * Purpose: Visual Lab spec for opening a store. It follows `read_router` and `Store::open_inner` in
 *          crates/nxdb/src/store.rs. A v2 router (`ROUTER_FORMAT`) keeps its words in blocks with a block index
 *          and lists every partition (`PartRecord`), so an open parses the index (`parse_index`, `load_lazy`) and
 *          the list only. A v1 router is decoded word by word (`TopicCounts::decode`), turned around (`table_of`)
 *          and has no partition list, so every partition file is opened.
 * Inputs:  slider values (words in the router, partitions in the store) cleaned by ../studio-model.js, and the
 *          case (v2 with a sliced sketch file, v2 without one, v1).
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: `BLOCK_ENTRIES` = 64 entries per block and `MAX_WORDS` = 16 << 20 = 16,777,216 words
 *          are in crates/nxdb/src/words.rs. `MAX_VOCAB` in crates/nxdb/src/router.rs is the same number for a v1
 *          router. `load_lazy` accepts a word count only when it fits the index (every block but the last holds
 *          exactly 64 words), so the index has ceil(words / 64) entries.
 *          The slider defaults (500,000 words, 1,000 partitions) are example store sizes chosen by this lab. The
 *          code has no default store size.
 *          The v2 cases are a router written now, with stored totals (`router/word-sums`), and no edits in force.
 *          A v2 router written before the totals were added is read and checked whole at open; the lab
 *          "nxdb-lazy-edit-tables" shows that difference.
 */

/** Entries per word table block (`BLOCK_ENTRIES` in words.rs). */
const BLOCK_ENTRIES = 64;
/** Most words a router may hold (`MAX_WORDS` in words.rs, `MAX_VOCAB` in router.rs: 16 << 20). */
const MAX_WORDS = 16777216;

/** Writes a whole number with thousands separators, the same on every machine. */
const num = (v) => v.toLocaleString('en-US');

export default {
  id: 'nxdb-fast-open-v2',
  title: 'Opening a store without parsing every word',
  summary: 'Before it can answer, nxdb opens the store\'s router file, which holds word counts per topic. The current format keeps the words sorted in blocks of 64 with a small index, and lists every partition. An open parses the index and the list only. The older format parses every word and opens every partition file.',
  status: 'on',
  statusNote: 'On by default: nxdb store build and nxdb store compact write router format nxdb-router-v2. A v1 store still opens, in full. nxdb store compact STORE rewrites it as v2.',
  sources: [
    { path: 'crates/nxdb/src/store.rs', symbols: ['ROUTER_FORMAT', 'read_router', 'read_leaves_and_parts', 'PartRecord', 'open_inner', 'load_sketches', 'list_parts'] },
    { path: 'crates/nxdb/src/words.rs', symbols: ['BLOCK_ENTRIES', 'MAX_WORDS', 'WordTable', 'parse_index', 'load_lazy', 'get'] },
    { path: 'crates/nxdb/src/router.rs', symbols: ['TopicCounts', 'decode', 'table_of', 'from_counts', 'MAX_VOCAB'] },
    { path: 'crates/nxdb/src/store_edit.rs', symbols: ['compact'] },
  ],
  formula: 'v2: words parsed at open = ceil(words / 64), one first word per block;  v1: words parsed at open = words;  open refused when words > 16,777,216;  one word lookup decodes one block: at most 64 entries',
  archetype: 'tiers',
  nodes: ['Router file', 'Word table', 'Partition files', 'First question'],
  controls: [
    { id: 'words', label: 'Words in the router', min: 100000, max: 20000000, step: 100000, value: 500000, unit: 'words' },
    { id: 'parts', label: 'Partitions in the store', min: 1000, max: 1000000, step: 1000, value: 1000, unit: 'partitions' },
  ],
  modes: [
    { id: 'v2-sliced', label: 'v2 router, sliced file' },
    { id: 'v2-plain', label: 'v2 router, no sliced file' },
    { id: 'v1-router', label: 'v1 router (older store)' },
  ],

  /**
   * @param {{words:number, parts:number}} p Clean slider values.
   * @param {string} mode 'v2-sliced', 'v2-plain' or 'v1-router'.
   */
  model(p, mode) {
    const v1 = mode === 'v1-router';
    const sliced = mode === 'v2-sliced';
    // parse_index and load_lazy (v2), TopicCounts::decode (v1): more words than the cap refuses the open,
    // before any word is parsed.
    const refused = p.words > MAX_WORDS;
    // load_lazy: every block but the last holds exactly 64 words.
    const blocks = Math.ceil(p.words / BLOCK_ENTRIES);
    // v2 parses one first word per block (parse_index). v1 decodes every word (TopicCounts::decode).
    const parsed = refused ? 0 : v1 ? p.words : blocks;
    // Store::open_inner: a v2 router lists its partitions, so no file is opened for its topic and sizes.
    // Without a sliced sketch file the per-partition sketches are loaded (load_sketches), one file each.
    // A v1 router lists none, so every file is read.
    const opened = refused ? 0 : v1 || !sliced ? p.parts : 0;

    const old = v1 ? 'warn' : 'ok';
    const state = refused ? 'bad' : old;

    const wordMeter = {
      title: 'Words parsed at open',
      total: p.words,
      parts: [{ value: parsed, cls: refused ? 'over' : v1 ? 'warn' : 'ok' }],
      left: `${num(parsed)} parsed`,
      right: `${num(p.words)} words`,
    };
    const fileMeter = {
      title: 'Partition files opened',
      total: p.parts,
      parts: [{ value: opened, cls: v1 ? 'warn' : 'accent' }],
      left: `${num(opened)} opened`,
      right: `${num(p.parts)} partitions`,
    };

    let tableText;
    if (refused) {
      tableText = `The router says it holds ${num(p.words)} words. That is over the cap of 16,777,216 words, so the open is refused before any word is parsed.`;
    } else if (v1) {
      tableText = `The v1 file lists counts topic by topic. The open decodes all ${num(p.words)} words, then turns the counts around into the same sorted table of words that v2 stores. Only then can a question be scored.`;
    } else {
      tableText = `The table keeps its words sorted in blocks of 64, with an index of each block's first word. The router also stores the table's totals. So the open parses the index only: ${num(blocks)} first words. The blocks stay on disk.`;
    }

    let partText;
    if (refused) {
      partText = 'The open was refused, so no partition file is opened.';
    } else if (v1) {
      partText = `A partition is one file of documents. A v1 router has no list of them. The open lists the parts folder and opens every one of the ${num(p.parts)} files to read its topic, its sizes and its root hash.`;
    } else if (sliced) {
      partText = 'A partition is one file of documents. The v2 router lists each one: file name, topic, sizes and the root hash it must have. With a usable sliced sketch file, nxdb store query and nxdb compose open no partition file now. A file is checked when it is read.';
    } else {
      partText = `The v2 router lists every partition, so no file is opened for its topic or sizes. With no sliced sketch file, the open loads each partition's own sketch if all fit the RAM cap. This lab assumes they fit: ${num(p.parts)} files opened once. Over the cap, none.`;
    }

    let askText;
    if (refused) {
      askText = 'No question is answered: the store did not open.';
    } else if (v1) {
      askText = 'The table built at open is in memory. Each time the topics are scored, each different word of the question is looked up once: a search over the index picks one block, and at most 64 entries are decoded.';
    } else {
      askText = 'Each time the topics are scored, each different word of the question is looked up once. A search over the index picks one block. That block is read from disk, checked the first time it is used, and decoded: at most 64 entries per word.';
    }

    return {
      metric: { label: 'Words parsed at open', value: parsed, unit: 'words' },
      steps: [
        {
          title: 'Read the router file\'s format',
          text: v1
            ? 'The router file is the store\'s map: word counts per topic. This one names no router format, which means the older v1 layout. It still opens, but the next two steps do more work. nxdb store compact rewrites it as v2.'
            : 'The router file is the store\'s map: word counts per topic and the list of partitions. It names its format. This one says nxdb-router-v2, the format that nxdb store build and nxdb store compact write now.',
          node: 0,
          state: old,
          kv: [['Router format', v1 ? 'nxdb-router-v1' : 'nxdb-router-v2', v1 ? 'warn' : 'good'], ['An unknown format', 'open refused']],
        },
        {
          title: 'Load the word table',
          text: tableText,
          node: 1,
          state,
          kv: [['Words in the router', num(p.words)], ['Word cap', num(MAX_WORDS)], ['Blocks of 64', num(blocks)], ['Words parsed at open', num(parsed), refused ? 'bad' : v1 ? 'warn' : 'good']],
          meter: wordMeter,
        },
        {
          title: 'List the partitions',
          text: partText,
          node: 2,
          state,
          kv: [
            ['Partitions', num(p.parts)],
            ['Listed in the router', v1 ? 'no' : 'yes'],
            ['Partition files opened', num(opened), refused ? 'bad' : v1 ? 'warn' : 'good'],
            // Store::open_inner: `keep &= sketch_bytes <= cap`. The sketch size is not an input of this lab.
            ...(!refused && !v1 && !sliced ? [['Assumed', 'sketches fit the RAM cap']] : []),
          ],
          meter: fileMeter,
        },
        {
          title: 'Answer the first question',
          text: askText,
          node: 3,
          state,
          kv: [['Entries decoded per word', refused ? 'none' : 'at most 64'], ['Store', refused ? 'did not open' : 'open', refused ? 'bad' : 'good']],
        },
      ],
    };
  },

  // Worked by hand from parse_index, load_lazy, TopicCounts::decode and Store::open_inner.
  // A) v2, 500,000 words: 500,000 / 64 = 7,812.5, so 7,813 blocks: 7,813 first words parsed. Open.
  // B) v1, 500,000 words: every word decoded: 500,000. Open, older format.
  // C) v2, 100,000 words: 100,000 / 64 = 1,562.5, so 1,563.
  // D) v2, 16,800,000 words: over the cap of 16,777,216, refused before any word is parsed: 0.
  // E) v2, 16,700,000 words: under the cap. 16,700,000 / 64 = 260,937.5, so 260,938.
  // F) v1, 16,800,000 words: over the same cap (MAX_VOCAB), refused: 0.
  checks: [
    { params: { words: 500000, parts: 1000 }, mode: 'v2-sliced', metric: 7813, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { words: 500000, parts: 1000 }, mode: 'v1-router', metric: 500000, states: ['warn', 'warn', 'warn', 'warn'] },
    { params: { words: 100000, parts: 1000 }, mode: 'v2-plain', metric: 1563, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { words: 16800000, parts: 1000 }, mode: 'v2-sliced', metric: 0, states: ['ok', 'bad', 'bad', 'bad'] },
    { params: { words: 16700000, parts: 1000 }, mode: 'v2-sliced', metric: 260938, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { words: 16800000, parts: 1000 }, mode: 'v1-router', metric: 0, states: ['warn', 'bad', 'bad', 'bad'] },
  ],
};

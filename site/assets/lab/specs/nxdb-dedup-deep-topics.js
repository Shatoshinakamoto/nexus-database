/**
 * File: site/assets/lab/specs/nxdb-dedup-deep-topics.js
 * Purpose: Visual Lab spec for the duplicate check of a teach (adding one text to a store). It follows
 *          `teach_many`, `find_duplicate` and `hash_match` in crates/nxdb/src/store_edit.rs: the topic name must
 *          have 1 to 6 levels, a short text key picks the lines worth comparing, and only a byte for byte match
 *          counts as a duplicate. The main number is how much of the key list is read for one check.
 * Inputs:  slider values (partitions in the topic, texts per partition, topic levels) cleaned by
 *          ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: `MAX_TOPIC_DEPTH` (6) in router.rs, checked by `valid_topic` through `check_leaf`;
 *          `HASH_RECORD` (16 bytes: an 8 byte text key plus an 8 byte line offset) and `text_key` (the first 8
 *          bytes of SHA-256 of the text) in store.rs; `OWN_SKETCH_TOPIC_PARTS` (64) and `DEDUPE_PREFIX_WORDS`
 *          (33 words, so 32 word pairs) in store_edit.rs.
 * Which partitions are checked: up to 64 partitions, all of the topic. Above 64, `sketch_pass_items` keeps the
 *          partitions whose sketch holds the text's first word pairs, but only when the store has a sliced
 *          sketch file. A `nxdb store teach` loads no other sketches, and a partition without a loaded sketch
 *          always passes, so without that file all of them are checked.
 * Assumptions of this lab: the matching text sits in the last partition, so every partition on the list is
 *          read. No partition passes the sketch by accident. Every partition has a key list (stores built or
 *          edited by current versions do). The slider defaults are examples, not code defaults.
 */

/** `MAX_TOPIC_DEPTH` in router.rs. */
const MAX_LEVELS = 6;
/** `OWN_SKETCH_TOPIC_PARTS` in store_edit.rs. */
const SMALL_TOPIC = 64;
/** `HASH_RECORD` in store.rs: bytes per text in the key list. */
const RECORD_BYTES = 16;

/** An example topic name with one more level per word. */
const LEVELS = ['Science', 'Math', 'Algebra', 'Ring', 'Ideal', 'Prime', 'Minimal', 'Lemmas'];

export default {
  id: 'nxdb-dedup-deep-topics',
  title: 'The same text is stored only once in a topic',
  summary: 'Before NXDB adds a text to a topic, it checks if that topic already holds exactly the same text. It compares short keys first and full texts only when a key matches. A duplicate is not stored: you get the id of the text that is already there. Topics can be 1 to 6 levels deep.',
  status: 'on',
  statusNote: 'On by default in every nxdb store teach, store import and store research-remember. There is no option to switch it off. nxdb store build does not check: it keeps every line of its input file.',
  sources: [
    { path: 'crates/nxdb/src/store_edit.rs', symbols: ['teach_many', 'find_duplicate', 'hash_match', 'check_leaf', 'OWN_SKETCH_TOPIC_PARTS', 'DEDUPE_PREFIX_WORDS', 'duplicate_of'] },
    { path: 'crates/nxdb/src/store.rs', symbols: ['HASH_RECORD', 'text_key'] },
    { path: 'crates/nxdb/src/router.rs', symbols: ['MAX_TOPIC_DEPTH', 'valid_topic', 'sketch_pass_items'] },
  ],
  formula: 'refused when levels > 6;  partitions on the list = all when 64 or fewer or no sliced sketch, else those the sketch keeps;  key list read = partitions checked × texts × 16 bytes;  duplicate = same key and same bytes',
  archetype: 'tree',
  nodes: ['Topic name', 'Partitions to check', 'Text keys', 'Stored or not'],
  controls: [
    { id: 'parts', label: 'Partitions in the topic', min: 1, max: 200, step: 1, value: 100, unit: 'partitions' },
    { id: 'docs', label: 'Texts per partition', min: 10, max: 1000, step: 10, value: 100, unit: 'texts' },
    { id: 'levels', label: 'Levels in the topic name', min: 1, max: 8, step: 1, value: 3, unit: 'levels' },
  ],
  modes: [
    { id: 'same', label: 'Same text again' },
    { id: 'same-sliced', label: 'Same text, sliced sketch' },
    { id: 'comma', label: 'One comma changed' },
  ],

  /**
   * @param {{parts:number, docs:number, levels:number}} p Clean slider values.
   * @param {string} mode 'same', 'same-sliced' or 'comma'.
   */
  model(p, mode) {
    // check_leaf / valid_topic: 1 to 6 levels. This is tested before anything is read.
    const nameOk = p.levels <= MAX_LEVELS;
    const sameText = mode !== 'comma';
    // find_duplicate: a topic of at most 64 partitions is checked whole. A larger one is narrowed down by the
    // sliced sketch when the store has one. The partition that holds the text always passes (a sketch never
    // misses), and this lab assumes that no other partition passes by accident.
    const small = p.parts <= SMALL_TOPIC;
    const narrowed = !small && mode === 'same-sliced';
    const checked = !nameOk ? 0 : (narrowed ? 1 : p.parts);
    const readBytes = checked * p.docs * RECORD_BYTES;
    const readKib = readBytes / 1024;
    const duplicate = nameOk && sameText;
    const texts = p.parts * p.docs;
    const n = (v) => v.toLocaleString('en-US');
    const partsText = `${p.parts} ${p.parts === 1 ? 'partition' : 'partitions'}`;
    const topic = LEVELS.slice(0, p.levels).join('/');
    const shortTopic = topic.length > 44 ? `${topic.slice(0, 41)}...` : topic;

    // find_duplicate stops at the first match. The lab puts the match in the last partition on the list.
    const lastText = sameText ? 'The check stops at the first match. In this example that is in the last one.' : 'Without a match, every one is checked.';
    let whereText;
    if (!nameOk) whereText = 'The topic name was refused, so no partition is looked at.';
    else if (small) whereText = `A partition is one file of texts. This topic has ${partsText}. Up to 64, all of them are on the list. ${lastText}`;
    else if (narrowed) whereText = `The topic has ${p.parts} partitions, more than 64. A sliced sketch, an index of word pairs, leaves only partitions that may hold the first 32 word pairs of the text. In this example that is 1.`;
    else whereText = `The topic has ${p.parts} partitions, more than 64. A sliced sketch file (made by nxdb store slice) could rule some out. This store has none, so all are on the list. ${lastText}`;

    let bytesText;
    if (!nameOk) bytesText = 'Not reached.';
    else if (duplicate) bytesText = 'Two different texts can share a short key by chance, so a key match is never trusted alone. The texts of that partition are read, and the one with the key is compared byte for byte. It is the same.';
    else bytesText = 'No key matched, so there is no text to compare. The key is made from every byte of the text, so one changed comma gives another key.';

    const later = !nameOk ? 'bad' : (duplicate ? 'warn' : 'ok');
    return {
      metric: { label: 'Key list read', value: readKib, unit: 'KiB' },
      steps: [
        {
          title: 'Check the topic name',
          text: nameOk
            ? `A topic name has 1 to 6 levels with "/" between them. This one has ${p.levels}. The duplicate check stays inside this one topic: the same text in another topic is stored.`
            : `A topic name has 1 to 6 levels with "/" between them. This one has ${p.levels}, so the teach is refused before any partition is looked at.`,
          node: 0,
          state: nameOk ? 'ok' : 'bad',
          kv: [['Topic', shortTopic], ['Levels', p.levels, nameOk ? 'good' : 'bad'], ['Most levels', MAX_LEVELS]],
        },
        {
          title: 'Choose which partitions to check',
          text: whereText,
          node: 1,
          state: nameOk ? 'ok' : 'bad',
          kv: [['Partitions in the topic', p.parts], ['Partitions checked', checked, 'hot']],
          meter: {
            title: 'Partitions against 64',
            total: Math.max(p.parts, SMALL_TOPIC),
            parts: [{ value: checked, cls: 'accent' }, { value: p.parts - checked, cls: 'dim' }],
            marks: [{ value: SMALL_TOPIC }],
            left: `${checked} of ${p.parts} checked`,
            right: 'Mark: 64',
          },
        },
        {
          title: 'Compare the short keys',
          text: nameOk
            ? `Each stored text has a 16 byte record: 8 bytes of its SHA-256 (a fingerprint of the text) and its place in the file. ${n(checked * p.docs)} records are read instead of the texts. ${duplicate ? 'One key matches.' : 'No key matches.'}`
            : 'Not reached.',
          node: 2,
          state: later,
          kv: [['Bytes per text', RECORD_BYTES], ['Texts in the topic', texts], ['Records read', checked * p.docs], ['Key match', duplicate ? 'yes' : 'no', duplicate ? 'warn' : 'good']],
        },
        {
          title: 'Compare the full text',
          text: bytesText,
          node: 2,
          state: later,
          kv: [['Texts compared in full', duplicate ? 1 : 0], ['Same bytes', duplicate ? 'yes' : 'no', duplicate ? 'warn' : 'good']],
        },
        {
          title: 'Store it, or point to the old one',
          text: !nameOk
            ? 'Refused: nothing is stored.'
            : (duplicate
              ? 'Nothing is written. The answer has the field duplicate_of with the id of the text that is already there. This is a normal answer, not an error.'
              : 'The text is new for this topic, so it is stored with its own id and its own key record.'),
          node: 3,
          state: later,
          kv: [['Result', !nameOk ? 'refused' : (duplicate ? 'not stored, old id given' : 'stored'), later === 'ok' ? 'good' : later], ['Texts in the topic after', nameOk && !duplicate ? texts + 1 : texts]],
        },
      ],
    };
  },

  // Worked by hand from find_duplicate (64 partitions), HASH_RECORD (16 bytes) and MAX_TOPIC_DEPTH (6).
  // 1. 10 partitions, 100 texts, 3 levels, same text: 10 <= 64, all checked: 10 * 100 * 16 = 16,000 bytes
  //    = 15.625 KiB. Key and bytes match, so nothing is stored.
  // 2. One comma changed: the same 15.625 KiB, no key matches, the text is stored.
  // 3. 65 partitions with a sliced sketch: 1 partition passes: 100 * 16 = 1,600 bytes = 1.5625 KiB.
  // 4. 64 partitions with a sliced sketch: 64 is not above 64, all checked: 64 * 1,600 = 102,400 bytes = 100 KiB.
  // 5. 65 partitions without a sliced sketch: all checked: 65 * 1,600 = 104,000 bytes = 101.5625 KiB.
  // 6. 7 levels: refused before anything is read: 0.
  checks: [
    { params: { parts: 10, docs: 100, levels: 3 }, mode: 'same', metric: 15.625, states: ['ok', 'ok', 'warn', 'warn', 'warn'] },
    { params: { parts: 10, docs: 100, levels: 6 }, mode: 'comma', metric: 15.625, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { parts: 65, docs: 100, levels: 3 }, mode: 'same-sliced', metric: 1.5625, states: ['ok', 'ok', 'warn', 'warn', 'warn'] },
    { params: { parts: 64, docs: 100, levels: 3 }, mode: 'same-sliced', metric: 100, states: ['ok', 'ok', 'warn', 'warn', 'warn'] },
    { params: { parts: 65, docs: 100, levels: 3 }, mode: 'same', metric: 101.5625, states: ['ok', 'ok', 'warn', 'warn', 'warn'] },
    { params: { parts: 10, docs: 100, levels: 7 }, mode: 'same', metric: 0, states: ['bad', 'bad', 'bad', 'bad', 'bad'] },
  ],
};

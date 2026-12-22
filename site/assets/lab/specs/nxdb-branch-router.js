/**
 * File: site/assets/lab/specs/nxdb-branch-router.js
 * Purpose: Visual Lab spec for the hybrid router. It follows `select_hybrid` in crates/nxdb/src/router.rs: the
 *          router tests every partition's word-pair sketch, uses the result when 1 to max_sketch partitions
 *          pass, and otherwise picks every partition of the top k topics.
 * Inputs:  slider values (partitions that pass the sketch test, the sketch limit, partitions per topic)
 *          cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: `ComposeCfg::default` in crates/nxdb/src/compose.rs sets `max_sketch: 64` and
 *          `k: 20`. The `store` command in crates/nxdb/src/bin/nxdb.rs reads --max-sketch and --k with the same
 *          defaults (`bounded("--max-sketch", 64, 1, 100_000)`, `bounded("--k", 20, 1, 1000)`).
 *          The number of partitions per topic is a property of the store, so it is a slider, not a constant.
 *          `sketch_pass` keeps every partition when the question has under two words (no word pair).
 *          `Store::order_by_p_per_cost` orders reads by topic score divided by read cost, and `Store::query`
 *          reads topic-path partitions only when `read_topics` (--read-topics) is set. When the sketch path
 *          finds no document with the words in order, `Store::query` adds the topic pick ("sketch+topics").
 *          The lab's main number is what `select_hybrid` returns, before that later step.
 */

/** Topics the fallback keeps: `k: 20` in `ComposeCfg::default` and the default of --k. */
const DEFAULT_K = 20;

/** Writes a whole number with thousands separators, the same on every machine. */
const num = (v) => v.toLocaleString('en-US');

export default {
  id: 'nxdb-branch-router',
  title: 'Hybrid router: word-pair sketch first, topics second',
  summary: 'To pick which partitions (files of documents) to read for a question, NXDB first tests a small filter per partition, called a sketch, for the question\'s word pairs. If 1 to 64 partitions pass, only those are picked. If none or too many pass, it picks the partitions of the 20 best-matching topics instead.',
  status: 'on',
  statusNote: 'On by default: nxdb store query and nxdb compose route every question this way. --max-sketch (default 64) and --k (default 20) change the two limits.',
  sources: [
    { path: 'crates/nxdb/src/router.rs', symbols: ['select_hybrid', 'sketch_pass', 'sketches_ready', 'leaf_posterior', 'by_leaf'] },
    { path: 'crates/nxdb/src/compose.rs', symbols: ['ComposeCfg', 'max_sketch', 'k'] },
    { path: 'crates/nxdb/src/store.rs', symbols: ['query', 'select_hybrid', 'order_by_p_per_cost', 'read_topics'] },
    { path: 'crates/nxdb/src/bin/nxdb.rs', symbols: ['max_sketch', 'bounded'] },
  ],
  formula: 'pass = partitions whose sketch holds every word pair of the question;  if sketches are loaded and 1 <= pass <= max_sketch: pick those;  otherwise pick every partition of the top k topics (k = 20)',
  archetype: 'tree',
  nodes: ['Question', 'Sketch test', 'Other partitions', 'Picked partitions'],
  controls: [
    { id: 'pass', label: 'Partitions that pass', min: 0, max: 256, step: 1, value: 3, unit: 'partitions' },
    { id: 'maxSketch', label: 'Sketch limit (--max-sketch)', min: 1, max: 256, step: 1, value: 64, unit: 'partitions' },
    { id: 'perTopic', label: 'Partitions per topic', min: 1, max: 50, step: 1, value: 6, unit: 'partitions' },
  ],
  modes: [
    { id: 'ready', label: 'Sketches loaded' },
    { id: 'no-sketches', label: 'No sketches loaded' },
  ],

  /**
   * @param {{pass:number, maxSketch:number, perTopic:number}} p Clean slider values.
   * @param {string} mode 'ready' or 'no-sketches'.
   */
  model(p, mode) {
    // Index::sketches_ready: every partition's sketch is in RAM, or a sliced sketch covers them all.
    const ready = mode === 'ready';
    // select_hybrid: `!pass.is_empty() && pass.len() <= max_sketch` decides the sketch path.
    const inRange = p.pass >= 1 && p.pass <= p.maxSketch;
    const sketchPath = ready && inRange;
    // select_hybrid, topic path: the k best topics, then every partition of each (`by_leaf`). The lab's store
    // has at least 20 topics, each with the same number of partitions.
    const topicParts = DEFAULT_K * p.perTopic;
    const picked = sketchPath ? p.pass : topicParts;
    const state = sketchPath ? 'ok' : 'warn';

    let limitText;
    if (!ready) limitText = `Without sketches there is no count to compare. The limit of ${p.maxSketch} is not used and the router goes straight to topics.`;
    else if (p.pass === 0) limitText = 'No partition holds every word pair. The question is probably not a phrase taken from a stored document, so the sketch result cannot be used.';
    else if (!inRange) limitText = `${p.pass} partitions pass. That is more than the limit of ${p.maxSketch}, so the sketch did not narrow the search enough and its result is not used.`;
    else limitText = `${p.pass} is between 1 and the limit of ${p.maxSketch}, so the sketch result is used.`;

    const meter = {
      title: 'Passing against the limit',
      total: Math.max(p.pass, p.maxSketch),
      parts: [{ value: ready ? p.pass : 0, cls: sketchPath ? 'ok' : 'warn' }],
      marks: [{ value: p.maxSketch }],
      left: ready ? `${p.pass} pass` : 'Sketch test skipped',
      right: `Limit ${p.maxSketch}`,
    };

    return {
      metric: { label: 'Partitions picked', value: picked, unit: 'partitions' },
      steps: [
        {
          title: 'Split the question into word pairs',
          text: 'The router lower-cases the question and keeps its words. Two words next to each other form a word pair. A partition (one file of documents) can only hold the phrase if it holds every pair. One word alone makes no pair, so every partition passes.',
          node: 0,
          state: 'ok',
          kv: [['Pairs in a question', 'words minus 1'], ['No pair (one word)', 'every partition passes']],
        },
        {
          title: 'Test every partition\'s sketch',
          text: ready
            ? `A sketch is a small bit filter kept for each partition. For a word pair it answers "may be here" or "surely not here". ${p.pass} partitions may hold every pair of this question.`
            : 'The sketches are not in memory (for example they are over the RAM cap) and no sliced sketch file is in use. The test cannot rule any partition out, so the router skips it.',
          node: 1,
          state: ready ? 'ok' : 'warn',
          kv: [['Sketches ready', ready ? 'yes' : 'no', ready ? 'good' : 'warn'], ['Partitions that pass', ready ? p.pass : 'not tested']],
        },
        {
          title: 'Compare the count with the sketch limit',
          text: limitText,
          node: 1,
          state,
          kv: [['Sketch limit', p.maxSketch], ['Rule', '1 <= passing <= limit'], ['Sketch result used', sketchPath ? 'yes' : 'no', sketchPath ? 'good' : 'warn']],
          meter,
        },
        {
          title: 'Pick the partitions',
          text: sketchPath
            ? `Only the ${p.pass} partitions that passed are picked. Each one keeps the score of its topic for this question. The store reads them in order of that score divided by the cost of reading the partition, best first.`
            : `The router scores every topic by how well its word counts match the question and keeps the best ${DEFAULT_K}. Every partition of those topics is picked. This lab's store has at least ${DEFAULT_K} topics of ${p.perTopic} partitions each: ${DEFAULT_K} x ${p.perTopic} = ${num(topicParts)}.`,
          node: 3,
          state,
          kv: [
            ['Path', sketchPath ? 'sketch' : 'topics', sketchPath ? 'good' : 'warn'],
            ['Topics kept', sketchPath ? 'not needed' : DEFAULT_K],
            ['Partitions picked', picked, sketchPath ? 'good' : 'warn'],
            // Store::query: topic-path partitions are listed, and read only when `read_topics` is set.
            sketchPath ? ['Read order', 'topic score / read cost'] : ['store query reads them', 'only with --read-topics'],
            // Store::query: `if sketch_path && acc.matches.is_empty()` adds the topic pick (path "sketch+topics").
            ...(sketchPath ? [['If none holds the phrase', 'store query adds the topic pick']] : []),
          ],
        },
      ],
    };
  },

  // Worked by hand from select_hybrid, with k = 20 and max_sketch = 64 (ComposeCfg::default).
  // 3 partitions pass, limit 64: 1 <= 3 <= 64, so the sketch path picks 3.
  // 0 pass: the list is empty, so the topic path picks 20 topics x 6 partitions = 120.
  // 100 pass, limit 64: 100 > 64, so the topic path picks 120. With the limit at 128, 100 <= 128: sketch path, 100.
  // No sketches loaded: sketches_ready is false, so topics whatever the count: 20 x 6 = 120.
  // 0 pass and 10 partitions per topic: 20 x 10 = 200.
  checks: [
    { params: { pass: 3, maxSketch: 64, perTopic: 6 }, mode: 'ready', metric: 3, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { pass: 0, maxSketch: 64, perTopic: 6 }, mode: 'ready', metric: 120, states: ['ok', 'ok', 'warn', 'warn'] },
    { params: { pass: 100, maxSketch: 64, perTopic: 6 }, mode: 'ready', metric: 120, states: ['ok', 'ok', 'warn', 'warn'] },
    { params: { pass: 100, maxSketch: 128, perTopic: 6 }, mode: 'ready', metric: 100, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { pass: 3, maxSketch: 64, perTopic: 6 }, mode: 'no-sketches', metric: 120, states: ['ok', 'warn', 'warn', 'warn'] },
    { params: { pass: 0, maxSketch: 64, perTopic: 10 }, mode: 'ready', metric: 200, states: ['ok', 'ok', 'warn', 'warn'] },
  ],
};

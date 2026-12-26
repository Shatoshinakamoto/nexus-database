/**
 * File: site/assets/lab/specs/nxdb-span-and-trim.js
 * Purpose: Visual Lab spec for two steps of `compose` in crates/nxdb/src/compose.rs. First: when no document
 *          holds the whole question as written, the composer looks for a run of the question's words
 *          (`spans_cached` in router.rs) and uses it only when it carries enough of the question's word rarity.
 *          Second: a page that holds the run but is too long for the budget is cut to its best sentences by
 *          `trim` instead of being dropped.
 * Scope:   one page, and it is the first document tried, so the whole budget is still free. When a run is used,
 *          this page holds it and its partition is reached within the reads allowed. A cut page is shown with
 *          its limit (an upper bound), not its size after the cut. Not modelled: the least weight of a run
 *          (`MIN_SPAN_WEIGHT` in router.rs, which is why that name is not in `sources`), the
 *          sentence-by-sentence search for chat messages, and `trim` returning None when no scoring sentence
 *          fits the limit (the page is then dropped; the step text says so).
 * Inputs:  slider values (token budget, page text to fit, the run's share of the question's rarity) cleaned by
 *          ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79); no loops
 *          (CWE-400).
 * Source of every constant: `MIN_SPAN_SHARE` (0.7), `DEFAULT_SPAN_READS` (32), `TRIM_BUDGET_SHARE` (0.5),
 *          `TRIM_RUN_BONUS` (1e3) and `TRIM_LEAD_BONUS` (1.0) in compose.rs; `ComposeCfg::default`
 *          (budget_tokens 1024, compress true, span_reads 32); `ComposeCfg::validate` (budget 64..=32768).
 *          `join_kept` puts ` ... ` where sentences were left out, also at a cut start or end, and a space between
 *          neighbours. `trim` counts these marks, so the cut page stays within its limit. The
 *          page length of 3,000 tokens and the budget of 256 in one check are the inputs of the unit test
 *          `a_long_exact_document_is_cut_to_its_answer_instead_of_dropped`; they are inputs, not results.
 */

/** `MIN_SPAN_SHARE` in compose.rs: a run is used only when it carries at least this share of the rarity. */
const MIN_SPAN_SHARE = 0.7;
/** `DEFAULT_SPAN_READS` in compose.rs: partitions read at most to find the run. */
const DEFAULT_SPAN_READS = 32;
/** `TRIM_BUDGET_SHARE` in compose.rs: a cut page gets at most this share of the whole budget. */
const TRIM_BUDGET_SHARE = 0.5;
/** `TRIM_RUN_BONUS` in compose.rs: score added to a sentence that holds the run as written. */
const TRIM_RUN_BONUS = 1000;
/** `TRIM_LEAD_BONUS` in compose.rs: score added to the first sentence of the page when it scores at all. */
const TRIM_LEAD_BONUS = 1;

export default {
  id: 'nxdb-span-and-trim',
  title: 'Finding a page from a plain question, then cutting it to fit',
  summary: 'A plain question, such as who a person is, is rarely written word for word in the page that answers it. NXDB looks for the rarest run of the question\'s words that some page holds as written. If that page is too long for the token budget, it is cut to its best sentences instead of being left out.',
  status: 'on',
  statusNote: 'On by default in nxdb compose: at most 32 partition reads for the run search, and compression on. --span-reads 0 turns the search off. With --no-compress a page that is too long is dropped, not cut.',
  sources: [
    { path: 'crates/nxdb/src/compose.rs', symbols: ['trim', 'extract', 'join_kept', 'MIN_SPAN_SHARE', 'DEFAULT_SPAN_READS', 'TRIM_BUDGET_SHARE', 'TRIM_RUN_BONUS', 'TRIM_LEAD_BONUS'] },
    { path: 'crates/nxdb/src/router.rs', symbols: ['spans_cached', 'Span', 'share', 'QUESTION_WORDS'] },
    { path: 'crates/nxdb/src/bin/nxdb.rs', symbols: ['span_reads', 'compress'] },
  ],
  formula: 'use a run only if its share of the question\'s word rarity ≥ 0.7;  a page goes in whole if its tokens ≤ tokens left;  else, if it holds the run and compression is on: cut it to at most min(tokens left, 0.5 × budget);  else drop it',
  archetype: 'pipeline',
  nodes: ['Plain question', 'Rarest run of words', 'Budget check', 'Sentence cut'],
  controls: [
    // Default 1024 is `ComposeCfg::default().budget_tokens`. The code allows 64..=32768; the slider stops at 4096.
    { id: 'budget', label: 'Token budget', min: 64, max: 4096, step: 64, value: 1024, unit: 'tokens' },
    // An input, not a setting. 3000 is the page length the unit test in compose.rs builds ("about 3,000 tokens").
    { id: 'page', label: 'Page text to fit', min: 100, max: 8000, step: 100, value: 3000, unit: 'tokens' },
    // An input, not a setting: `Span::share` of the best run. 1 is a question whose only rare words are one name.
    { id: 'share', label: 'Run\'s share of the rarity', min: 0, max: 1, step: 0.05, value: 1 },
  ],
  modes: [
    { id: 'default', label: 'Default settings' },
    { id: 'no-compress', label: 'With --no-compress' },
    { id: 'span-off', label: 'With --span-reads 0' },
  ],

  /**
   * @param {{budget:number, page:number, share:number}} p Clean slider values.
   * @param {string} mode 'default', 'no-compress' (compress false) or 'span-off' (span_reads 0).
   */
  model(p, mode) {
    const compress = mode !== 'no-compress';
    const searchOn = mode !== 'span-off';
    // compose: `if !found_exact && cfg.span_reads > 0` then `spans_cached(q, cfg.max_sketch, MAX_SPANS,
    // MIN_SPAN_SHARE, ...)`; spans_cached keeps a run only when `w / total >= min_share`.
    const runUsed = searchOn && p.share >= MIN_SPAN_SHARE;
    // The lab's page is the first document tried, so the whole budget is still free: `remaining` = budget.
    const remaining = p.budget;
    // compose: `if t > remaining { ... }`.
    const fits = p.page <= remaining;
    // compose: `let cap = remaining.min((cfg.budget_tokens as f64 * TRIM_BUDGET_SHARE) as usize);`
    const cap = Math.min(remaining, Math.floor(p.budget * TRIM_BUDGET_SHARE));
    // compose: `match (cfg.compress && c.exact, trim(&c.text, &idf, exact_run, cap))`: a cut needs compression
    // and a page that holds the question or the run as written. Anything else is `over += 1; continue;`.
    const cut = !fits && compress && runUsed;
    const mayUse = fits ? p.page : (cut ? cap : 0);
    const shareText = p.share.toFixed(2);

    let runState = 'ok';
    let runText = `A run is one or more of the question's words in a row. Rare words weigh more. This run carries ${shareText} of the question's rarity, at least ${MIN_SPAN_SHARE}, so it is used. Up to ${DEFAULT_SPAN_READS} partitions (files of documents) are read for it. A page that holds it ranks first.`;
    if (!searchOn) {
      runState = 'warn';
      runText = 'The search is turned off with --span-reads 0. NXDB then only reads the files of the topics that best match the question\'s words. The page is found only if it is in one of them, and it does not count as holding the question as written.';
    } else if (!runUsed) {
      runState = 'warn';
      runText = `The best run carries ${shareText} of the question's rarity. That is under ${MIN_SPAN_SHARE}, so it is not used: it names too little of what the question is about. NXDB then only reads the files of the topics that best match, and the page is found only if it is in one of them.`;
    }

    const fitText = compress
      ? 'With compression on, the text to fit is the first sentence plus each sentence that shares a word with the question, filler words such as "the" aside.'
      : 'With --no-compress the text to fit is the whole page.';

    let cutState = 'ok';
    let cutTitle = 'No cut needed';
    let cutText = 'The text fits, so no cut is needed. It goes into the context as one chunk with its source.';
    if (cut) {
      cutTitle = 'Cut the page to its best sentences';
      // `trim`: sentences are ranked by score and added while they fit `max_tokens`, marks included; None when none
      // fits.
      cutText = `The page holds the run, so it is cut. A sentence scores by its question words, plus ${TRIM_RUN_BONUS} if it holds the run. The best that fit ${cap} tokens stay, in page order. Three dots (they count, too) mark where text is missing. If none fits, the page is dropped.`;
    } else if (!fits && !compress) {
      cutState = 'bad';
      cutTitle = 'Drop the page';
      cutText = 'With --no-compress the caller asked for whole documents. A page that does not fit whole is dropped and counted as over budget. Nothing of it reaches the context.';
    } else if (!fits) {
      cutState = 'bad';
      cutTitle = 'Drop the page';
      cutText = 'Only a page that holds the question or the run as written is cut. No run is in use here, so this page is dropped and counted as over budget. Nothing of it reaches the context.';
    }

    const meter = {
      title: 'Token budget',
      total: p.budget,
      parts: [{ value: mayUse, cls: fits ? 'ok' : 'warn' }],
      marks: [{ value: cap }],
      left: `Page may use ${mayUse}`,
      right: `Budget ${p.budget}`,
    };

    return {
      metric: { label: 'Tokens the page may use', value: mayUse, unit: 'tokens' },
      steps: [
        {
          title: 'Start from a plain question',
          text: 'A plain question, such as "Who is Edwin Towler?", is not a phrase of its answer. So no document holds the whole question as written. Question words such as who and is weigh nothing. What is left says what the question is about.',
          node: 0,
          state: 'ok',
          kv: [['Whole question found', 'No'], ['Run search', searchOn ? `On, up to ${DEFAULT_SPAN_READS} reads` : 'Off']],
        },
        {
          title: 'Look for the rarest run of words',
          text: runText,
          node: 1,
          state: runState,
          kv: [['Run\'s share of the rarity', searchOn ? shareText : 'not searched'], ['Share needed', MIN_SPAN_SHARE], ['Run used', runUsed ? 'Yes' : 'No', runUsed ? 'good' : 'warn']],
        },
        {
          title: 'Check the page against the budget',
          text: fits
            ? `${fitText} The page is tried first here, so all ${remaining} tokens are free. The text is ${p.page} tokens, so it fits.`
            : `${fitText} The page is tried first here, so all ${remaining} tokens are free. The text is ${p.page} tokens, so it does not fit.`,
          node: 2,
          state: fits ? 'ok' : 'warn',
          kv: [['Page text to fit', `${p.page} tokens`], ['Tokens free', `${remaining} tokens`], ['Fits whole', fits ? 'Yes' : 'No', fits ? 'good' : 'warn']],
          meter,
        },
        {
          title: cutTitle,
          text: cutText,
          node: 3,
          state: cutState,
          kv: [
            ['Limit for a cut page', `${cap} tokens`],
            ['How the limit is set', 'smaller of what is left and half the budget'],
            ['Score for holding the run', `+${TRIM_RUN_BONUS}`],
            ['Score for the first sentence', `+${TRIM_LEAD_BONUS}`],
            ['Tokens the page may use', `${mayUse} tokens`, cutState === 'bad' ? 'bad' : 'good'],
          ],
          meter,
        },
      ],
    };
  },

  // Worked by hand from compose.rs (MIN_SPAN_SHARE = 0.7, TRIM_BUDGET_SHARE = 0.5) with the page tried first.
  // 1. Budget 1024, page 3000, share 1, default: 1 >= 0.7, the run is used. 3000 > 1024, the page does not fit.
  //    Compression is on and the page holds the run: cut within min(1024, 1024 x 0.5) = 512 tokens.
  // 2. Same with share 0.5: 0.5 < 0.7, no run is used, so the page is not an exact match. 3000 > 1024: dropped, 0.
  // 3. Budget 4096, page 3000, share 1: 3000 <= 4096, the page goes in whole: 3000.
  // 4. Budget 1024, page 3000, share 1, --no-compress: the run is used, but whole documents were asked for and
  //    3000 > 1024: dropped, 0.
  // 5. Budget 1024, page 3000, share 1, --span-reads 0: no search, so no run. 3000 > 1024: dropped, 0.
  // 6. Budget 256, page 3000, share 0.7 (the inputs of the unit test, with the lowest share that passes):
  //    0.7 >= 0.7, the run is used. Cut within min(256, 256 x 0.5) = 128 tokens.
  checks: [
    { params: { budget: 1024, page: 3000, share: 1 }, mode: 'default', metric: 512, states: ['ok', 'ok', 'warn', 'ok'] },
    { params: { budget: 1024, page: 3000, share: 0.5 }, mode: 'default', metric: 0, states: ['ok', 'warn', 'warn', 'bad'] },
    { params: { budget: 4096, page: 3000, share: 1 }, mode: 'default', metric: 3000, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { budget: 1024, page: 3000, share: 1 }, mode: 'no-compress', metric: 0, states: ['ok', 'ok', 'warn', 'bad'] },
    { params: { budget: 1024, page: 3000, share: 1 }, mode: 'span-off', metric: 0, states: ['ok', 'warn', 'warn', 'bad'] },
    { params: { budget: 256, page: 3000, share: 0.7 }, mode: 'default', metric: 128, states: ['ok', 'ok', 'warn', 'ok'] },
  ],
};

/**
 * File: site/assets/lab/specs/nxdb-tool-router.js
 * Purpose: Visual Lab spec for tool card routing. It follows `route` and `route_capped` of `ToolCatalog` in
 *          crates/nxdb/src/tools.rs: every tool card gets a score for the request, cards close to the best score
 *          are kept between a floor and a ceiling that depend on the mode, every card is kept when nothing
 *          matches well, and the result is cut to a limit of tools.
 * Inputs:  slider values (cards at half the best score, more cards down to 15 %, the best score) cleaned by
 *          ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79); no loops
 *          (CWE-400). The rule shown only chooses which tools are offered; the source says the runtime still
 *          decides whether a call is allowed.
 * Source of every constant: `MIN_TOP_SCORE` (2.5) and `RecallMode::params` in tools.rs (Lean: ratio 0.5,
 *          at least 3, at most 12; Recall: ratio 0.15, at least 8, at most 40; All: no routing); the default
 *          `--max-tools` of 64 and the default mode recall in the `tools route` command of bin/nxdb.rs. The
 *          catalog of 120 tools is an example: the size named in the doc comment of `route_capped` and built by
 *          the test helper `catalog120`. The default best score of 4.8 is worked out from `scores`: one request
 *          word found in 1 card of 120 scores ln(1 + 120 / 1) = 4.796.
 */

/** `MIN_TOP_SCORE` in tools.rs: a best score below this keeps all tools. */
const MIN_TOP_SCORE = 2.5;
/** `RecallMode::params` in tools.rs: (ratio to the best score, fewest cards kept, most cards kept). */
const MODE_PARAMS = {
  lean: { ratio: 0.5, minKeep: 3, maxKeep: 12 },
  recall: { ratio: 0.15, minKeep: 8, maxKeep: 40 },
};
/** Default of `--max-tools` in bin/nxdb.rs (`unwrap_or(64)`); 0 would mean no limit. */
const DEFAULT_MAX_TOOLS = 64;
/** Example catalog size, from the doc comment of `route_capped` and the test helper `catalog120`. */
const CATALOG_TOOLS = 120;

export default {
  id: 'nxdb-tool-router',
  title: 'Offering a model only the tools a request needs',
  summary: 'A model that can call tools gets a card for each tool in its prompt: the name, what it does and its arguments. With many tools that is a lot of text. NXDB scores every card against the request and offers only the cards close to the best score. If nothing matches well, it keeps them all, up to a limit.',
  status: 'opt-in',
  statusNote: 'Runs only when you call nxdb tools route FILE --request TEXT. The mode is recall unless you pass --mode lean or --mode all. At most 64 tools are offered unless you pass --max-tools N. --max-tools 0 removes the limit.',
  sources: [
    { path: 'crates/nxdb/src/tools.rs', symbols: ['route', 'route_capped', 'RecallMode', 'params', 'MIN_TOP_SCORE', 'Selection', 'scores', 'ToolCatalog'] },
    { path: 'crates/nxdb/src/bin/nxdb.rs', symbols: ['route_capped', 'max_tools', 'RecallMode'] },
  ],
  formula: 'if best score < 2.5: keep all tools;  else keep = cards with score ≥ ratio × best score, at least the floor, at most the ceiling (lean: 0.5, 3, 12; recall: 0.15, 8, 40);  offered = at most 64',
  archetype: 'pipeline',
  nodes: ['Request and cards', 'Card scores', 'Cards kept', 'Limit of tools'],
  controls: [
    // An input: how many cards score at least half of the best score. The best card itself is one of them.
    { id: 'strong', label: 'Cards at 50 % of the best', min: 1, max: 60, step: 1, value: 2 },
    // An input: how many more cards score between 15 % and 50 % of the best score. 10 is an example.
    { id: 'weak', label: 'Cards between 15 and 50 %', min: 0, max: 60, step: 1, value: 10 },
    // An input: the best card's score. 4.8 = one request word found in 1 card of 120: ln(1 + 120 / 1) = 4.796.
    { id: 'top', label: 'Best score', min: 0, max: 10, step: 0.1, value: 4.8 },
  ],
  modes: [
    { id: 'recall', label: 'Mode recall (the default)' },
    { id: 'lean', label: 'Mode lean' },
    { id: 'all', label: 'Mode all: no routing' },
  ],

  /**
   * @param {{strong:number, weak:number, top:number}} p Clean slider values.
   * @param {string} mode 'recall', 'lean' or 'all' (the values of --mode).
   */
  model(p, mode) {
    const routing = mode !== 'all';
    // route: mode `RecallMode::All` (or a catalog with no cards) returns `all(0.0)`: every tool, before any card
    // is scored. `route_capped` still calls `scores` afterwards when the limit has to cut the list.
    // route: `if top < MIN_TOP_SCORE { return all(top); }`
    const noMatch = routing && p.top < MIN_TOP_SCORE;
    const allKept = !routing || noMatch;
    const par = MODE_PARAMS[mode] || MODE_PARAMS.recall;
    // Cards with `sc[i] >= ratio * top`: at 50 % that is the first slider, at 15 % both sliders together.
    const atCut = par.ratio === 0.5 ? p.strong : p.strong + p.weak;
    // route: `.count().max(min_keep).min(max_keep)` then `keep = keep.min(order.len())`.
    const routedKeep = Math.min(Math.min(Math.max(atCut, par.minKeep), par.maxKeep), CATALOG_TOOLS);
    const kept = allKept ? CATALOG_TOOLS : routedKeep;
    // route_capped: `if max_tools == 0 || sel.names.len() <= max_tools { return (sel, false); }`, else the
    // list is cut to `max_tools`.
    const capped = kept > DEFAULT_MAX_TOOLS;
    const offered = capped ? DEFAULT_MAX_TOOLS : kept;
    const cutScore = par.ratio * p.top;
    const pct = Math.round(par.ratio * 100);

    let scoreState = 'ok';
    let scoreText = `Every request word found in a card adds to its score. A rare word adds more, and a word in the tool's name counts 1.5 times. The best card scores ${p.top}. That is not under ${MIN_TOP_SCORE}, so the router trusts the match.`;
    if (!routing) {
      scoreText = 'With --mode all there is no routing: every tool is kept whatever its score. This mode is the plain baseline, the whole catalog. Scores are used only later, to choose which tools stay if the limit cuts the list.';
    } else if (noMatch) {
      scoreState = 'warn';
      scoreText = `Every request word found in a card adds to its score. A rare word adds more. Here the best card scores only ${p.top}. That is under ${MIN_TOP_SCORE}: nothing matched well enough to trust the router.`;
    }

    let keepState = 'ok';
    let keepText = `Cards scoring at least ${pct} % of the best, here ${cutScore.toFixed(2)}, are kept: ${atCut}. The mode keeps at least ${par.minKeep} and at most ${par.maxKeep}, so ${routedKeep} stay. Not shown: cards tied at the cut all stay, and tools the conversation already called are always kept.`;
    if (!routing) {
      keepText = `All ${CATALOG_TOOLS} tools are kept because you asked for no routing.`;
    } else if (noMatch) {
      keepState = 'warn';
      keepText = `When the best score is under ${MIN_TOP_SCORE}, the router keeps all ${CATALOG_TOOLS} tools. Offering too many costs prompt space. Leaving out the one tool the request needs would cost the answer, so the router fails open.`;
    }

    const capText = capped
      ? `${kept} tools are more than the limit of ${DEFAULT_MAX_TOOLS}, so the list is cut to ${DEFAULT_MAX_TOOLS}. Tools the conversation already called stay first, then the best-scored ones. The output says the limit cut the list. --max-tools 0 removes the limit.`
      : `${kept} tools are within the limit of ${DEFAULT_MAX_TOOLS}, so the list is offered as it is. The router only chooses what is offered. It cannot make a tool callable that the runtime would refuse.`;

    const meter = {
      title: 'Tools offered',
      total: CATALOG_TOOLS,
      parts: [{ value: offered, cls: capped ? 'warn' : 'ok' }],
      marks: [{ value: DEFAULT_MAX_TOOLS }],
      left: `Offered ${offered} of ${CATALOG_TOOLS}`,
      right: `Limit ${DEFAULT_MAX_TOOLS}`,
    };

    return {
      metric: { label: 'Tools offered to the model', value: offered, unit: 'tools' },
      steps: [
        {
          title: 'Take the request and the tool cards',
          text: `A tool card holds a tool's name, what it does and the arguments it takes. The catalog in this lab has ${CATALOG_TOOLS} cards. The request is the text the model is asked to act on. Its words are compared with the words of every card.`,
          node: 0,
          state: 'ok',
          kv: [['Cards in the catalog', CATALOG_TOOLS], ['Mode', mode]],
        },
        {
          title: 'Score every card for the request',
          text: scoreText,
          node: 1,
          state: scoreState,
          kv: [['Best score', routing ? p.top : 'not used'], ['Score needed to route', MIN_TOP_SCORE], ['Match trusted', !routing ? 'not asked' : (noMatch ? 'No' : 'Yes'), noMatch ? 'warn' : 'good']],
        },
        {
          title: 'Keep the cards close to the best',
          text: keepText,
          node: 2,
          state: keepState,
          kv: allKept
            ? [['Tools kept', CATALOG_TOOLS, noMatch ? 'warn' : 'good'], ['Reason', noMatch ? 'no good match' : 'no routing asked']]
            : [['Cards at the cut or above', atCut], ['Fewest kept in this mode', par.minKeep], ['Most kept in this mode', par.maxKeep], ['Tools kept', routedKeep, 'good']],
        },
        {
          title: 'Apply the limit of tools',
          text: capText,
          node: 3,
          state: capped ? 'warn' : 'ok',
          kv: [['Tools kept', kept], ['Limit', DEFAULT_MAX_TOOLS], ['Tools offered', offered, capped ? 'warn' : 'good'], ['Cut by the limit', capped ? 'Yes' : 'No']],
          meter,
        },
      ],
    };
  },

  // Worked by hand from `route`, `RecallMode::params` and `route_capped` in tools.rs, catalog of 120 tools.
  // 1. Recall, 2 cards at 50 %, 10 more down to 15 %, best score 4.8: 4.8 >= 2.5, so the match is trusted.
  //    Cards at 15 % or more: 2 + 10 = 12. max(12, 8) = 12, min(12, 40) = 12. 12 <= 64: 12 offered.
  // 2. Lean, same sliders: cards at 50 % or more: 2. max(2, 3) = 3, min(3, 12) = 3: 3 offered.
  // 3. All, same sliders: no routing, 120 kept. 120 > 64: cut to 64, warning.
  // 4. Recall, best score 2: 2 < 2.5, all 120 kept (fail open), then cut to 64. Warnings.
  // 5. Lean, 30 cards at 50 %: max(30, 3) = 30, min(30, 12) = 12: 12 offered.
  // 6. Recall, 60 and 60: 120 at the cut. max(120, 8) = 120, min(120, 40) = 40: 40 offered.
  // 7. Recall, 1 and 0, best score 2.5: 2.5 is not under 2.5, so the match is trusted. 1 card at the cut.
  //    max(1, 8) = 8: 8 offered.
  checks: [
    { params: { strong: 2, weak: 10, top: 4.8 }, mode: 'recall', metric: 12, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { strong: 2, weak: 10, top: 4.8 }, mode: 'lean', metric: 3, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { strong: 2, weak: 10, top: 4.8 }, mode: 'all', metric: 64, states: ['ok', 'ok', 'ok', 'warn'] },
    { params: { strong: 2, weak: 10, top: 2 }, mode: 'recall', metric: 64, states: ['ok', 'warn', 'warn', 'warn'] },
    { params: { strong: 30, weak: 10, top: 4.8 }, mode: 'lean', metric: 12, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { strong: 60, weak: 60, top: 4.8 }, mode: 'recall', metric: 40, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { strong: 1, weak: 0, top: 2.5 }, mode: 'recall', metric: 8, states: ['ok', 'ok', 'ok', 'ok'] },
  ],
};

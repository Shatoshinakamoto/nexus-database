/**
 * File: site/assets/lab/specs/nxdb-explain-timetravel.js
 * Purpose: Visual Lab spec for the history half of the explain and history feature. It follows `history_at` in
 *          crates/nxdb/src/store_edit.rs step by step: read the edit log, stop at the first line that does not
 *          check out, compare the generations of the lines with the store (`Logged`: skip edits that did not
 *          commit, count edits that have no line), then count teaches, forgets and compactions at or before the
 *          moment asked about. The other half (`nxdb explain`) is not modelled here.
 * Inputs:  slider values (the moment, as a line of the sample log; the first changed line) cleaned by
 *          ../studio-model.js, and the case (clean, one edit cut short, the end of the log cut off).
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79); loops run
 *          over the 24 lines of the sample log (CWE-400). The rule shown is the fail-closed one of the source:
 *          nothing after a changed line is believed (CWE-345), and a log with missing lines is not called whole
 *          (CWE-778).
 * Source of every constant: the rules come from `history_at` (the chain test `e.seq == i`, `e.prev == prev`,
 *          `log_hash(e) == e.hash`; `e.unix_ms <= at_unix_ms`), from `Logged::entry` and `Logged::finish` (which
 *          generations are named, which edits did not take effect, what is missing) and from `log_fault` (when the
 *          command ends with an error). The file name edits-log.jsonl is `LOG_FILE`. The sample log of 24 lines is
 *          this lab's own example, not data from a real store: every 8th line is a compaction, every other 4th line
 *          a forget, the rest are teaches. That 4 lines are cut off in the third case is an example, too.
 * Not modelled: a store that was pulled from a snapshot (it has no lines for the edits made before, and those do not
 *          count as missing), and a store whose state cannot be read (the command then says so and ends with an
 *          error).
 */

/** Lines in the lab's sample log. An example, not a value from the code. */
const LOG_LINES = 24;
/** Lines cut off the end of the file in the case 'cut'. An example. */
const CUT_LINES = 4;
/** In the sample log, the forget on this line removes a document from the first build, not a learned one. */
const BUILT_FORGET_LINE = 12;

/**
 * Builds the sample log. Line numbers start at 1.
 * @param {boolean} crash True when the edit on line 2 did not commit, so line 3 repeats its generation.
 * @returns {{line:number, op:string, gen:number}[]} One entry per line.
 */
function sampleLog(crash) {
  const lines = [];
  let gen = 0;
  for (let i = 1; i <= LOG_LINES; i += 1) {
    const op = i % 8 === 0 ? 'compact' : (i % 4 === 0 ? 'forget' : 'teach');
    // LogEntry: "Edits generation this entry commits (for compact: the generation folded)". So a teach or a
    // forget raises the generation by one and a compaction repeats the one before it. An edit that follows one
    // that did not commit gets the same generation again.
    if (op !== 'compact' && !(crash && i === 3)) gen += 1;
    lines.push({ line: i, op, gen });
  }
  return lines;
}

const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

export default {
  id: 'nxdb-explain-timetravel',
  title: 'What a store had learned at an earlier moment',
  summary: 'NXDB logs every change of a store: a text taught, a text forgotten, or a compaction (edits folded into the store). A hash in each line shows changes. The edit count of the store shows missing lines. One command replays the log up to a chosen moment and counts what was learned by then. The log holds no document text.',
  status: 'opt-in',
  statusNote: 'Runs only when you call nxdb store history STORE --at MOMENT. Without --at the moment is now. It reads the log and the state of the store and changes nothing. The other half of this feature, nxdb explain, is not shown in this lab.',
  sources: [
    { path: 'crates/nxdb/src/store_edit.rs', symbols: ['history_at', 'LogEntry', 'LOG_FILE', 'log_hash', 'Logged', 'log_fault', 'missing_edits', 'uncommitted'] },
    { path: 'crates/nxdb/src/bin/nxdb.rs', symbols: ['history_at', 'parse_moment', 'log_fault', 'missing_edits'] },
  ],
  formula: 'believed = lines before the first bad number or hash;  skipped = lines whose generation is used again or was never reached;  missing = edits and compactions without a line;  learned = teaches − forgets of learned documents, up to then',
  archetype: 'journal',
  nodes: ['Edit log', 'Hash chain check', 'Compare with store', 'Fold to the moment', 'History answer'],
  controls: [
    // An input: the moment asked about (--at), given here as the last log line at or before it. 12 is an example.
    { id: 'moment', label: 'Moment, after log line', min: 0, max: LOG_LINES, step: 1, value: 12 },
    // An input: the first line someone changed after it was written. 0 means the log is untouched.
    { id: 'bad', label: 'Changed line (0 for none)', min: 0, max: LOG_LINES, step: 1, value: 0 },
  ],
  modes: [
    { id: 'clean', label: 'Every edit finished' },
    { id: 'crash', label: 'Edit on line 2 cut short' },
    { id: 'cut', label: 'Last 4 lines cut off' },
  ],

  /**
   * @param {{moment:number, bad:number}} p Clean slider values.
   * @param {string} mode 'clean', 'crash' (the edit on line 2 did not commit) or 'cut' (the last lines of the file
   *        are gone, while the store keeps the edits they stood for).
   */
  model(p, mode) {
    const crash = mode === 'crash';
    // Every edit the store has had, in the order it was logged, and the lines that are still in the file.
    const all = sampleLog(crash);
    const log = mode === 'cut' ? all.slice(0, LOG_LINES - CUT_LINES) : all;
    const cutLines = LOG_LINES - log.length;

    // history_at: the first line that fails the chain test sets `chain_ok = false`, `first_bad_line` and ends
    // the reading (`break`). The lines before it are kept. A changed line that was cut off is not there to find.
    const badGone = p.bad > log.length;
    const chainOk = p.bad === 0 || badGone;
    const believed = chainOk ? log : log.slice(0, p.bad - 1);
    const v = believed.length;

    // InForce::read: the number of edits that took effect. The edit on line 2 of 'crash' did not, so it is not in it.
    const storeGen = all[all.length - 1].gen;
    // Logged::entry: an edit names the generation it makes, so the store was one below it. Lines above that are
    // entries of edits that never took effect. A jump between two lines would be an edit without a line.
    const committed = believed.map(() => true);
    const inForce = [];
    let folded = 0;
    let missing = 0;
    const lastGen = () => Math.max(folded, inForce.length ? inForce[inForce.length - 1].gen : 0);
    const dropAbove = (g) => {
      while (inForce.length && inForce[inForce.length - 1].gen > g) committed[inForce.pop().at] = false;
    };
    believed.forEach((e, at) => {
      const edit = e.op !== 'compact';
      const was = e.gen - (edit ? 1 : 0);
      dropAbove(was);
      folded = Math.min(folded, was);
      missing += was - lastGen();
      if (edit) inForce.push({ at, gen: e.gen });
      else folded = e.gen;
    });
    // Logged::finish: what is above the store never took effect, what is below it has no line. A compaction makes no
    // new number, so it is missed in another way: no line names the word table (router) it wrote.
    dropAbove(storeGen);
    const lastNamed = lastGen();
    const editsMissing = missing + storeGen - lastNamed;
    const lastCompaction = all.filter((e) => e.op === 'compact').pop();
    const compactionMissing = believed.some((e) => e.line === lastCompaction.line) ? 0 : 1;
    // `h.missing_edits = missing.filter(|_| h.chain_ok)`: after a break nothing is said about missing lines.
    const missingAll = chainOk ? editsMissing + compactionMissing : null;
    // log_fault: no error only for a whole chain with nothing missing.
    const fault = !chainOk || missingAll > 0;

    // history_at: the fold. `before = e.unix_ms <= at_unix_ms`; in the lab that is line <= moment.
    let uncommitted = 0;
    let taughtUntil = 0;
    let forgottenUntil = 0;
    let compactionsUntil = 0;
    let taughtSince = 0;
    let forgottenSince = 0;
    let compactionsSince = 0;
    let builtForgotten = 0;
    const live = new Set();
    believed.forEach((e, i) => {
      if (!committed[i]) { uncommitted += 1; return; }
      const before = e.line <= p.moment;
      if (e.op === 'teach' && before) {
        taughtUntil += 1;
        live.add(e.line);
      } else if (e.op === 'forget' && before) {
        forgottenUntil += 1;
        // `match e.id.and_then(|id| live.remove(&id)) { Some(_) => {}, None => h.built_forgotten += 1 }`.
        // In the sample log a forget removes the document taught on the line before, except on line 12.
        const target = e.line === BUILT_FORGET_LINE ? -1 : e.line - 1;
        if (!live.delete(target)) builtForgotten += 1;
      } else if (e.op === 'teach') {
        taughtSince += 1;
      } else if (e.op === 'forget') {
        forgottenSince += 1;
      } else if (before) {
        compactionsUntil += 1;
      } else {
        compactionsSince += 1;
      }
    });
    const learnedLive = live.size;
    const countedBefore = believed.filter((e) => e.line <= p.moment).length;

    // The numbers of this step describe the lines that are in the file.
    const teaches = log.filter((e) => e.op === 'teach').length;
    const forgets = log.filter((e) => e.op === 'forget').length;
    const compactions = log.filter((e) => e.op === 'compact').length;

    const chainText = chainOk
      ? `Each line stores the hash of the line before it and a SHA-256 hash of itself. A hash is a short fingerprint of data. All ${v} lines check out, so all of them are believed.${cutLines > 0 ? ' The chain cannot show lines missing at the end.' : ''}${badGone ? ` Line ${p.bad} is not in the file now.` : ''}`
      : `Line ${p.bad} does not check out: its number, the hash of the line before it, or its own hash is wrong. Reading stops there. ${v === 0 ? 'No line comes before it, so none is believed.' : `Only the ${plural(v, 'line')} before it ${v === 1 ? 'is' : 'are'} believed.`} Nothing after a changed line is counted, even if it looks fine.`;

    let commitState = 'ok';
    let commitText = `A generation is the number of teaches and forgets that finished. A compaction does not change it. The store is at ${storeGen}, and the lines name every number up to it. No two edits have the same number, so none was cut short.`;
    if (!chainOk) {
      commitState = 'warn';
      commitText = 'After a changed line nothing is believed, so the command does not say how many edits have no line.';
      if (uncommitted > 0) {
        commitText += ' Line 3 uses the generation of line 2 again. So the edit on line 2 was cut short, and its line is skipped as uncommitted.';
      } else if (crash && v === 2) {
        commitText += ' Line 2 is the last believed line. No believed line uses its generation again, so nothing shows that its edit was cut short, and it is counted.';
      }
    } else if (missingAll > 0) {
      commitState = 'bad';
      commitText = `The store has had ${storeGen} edits, but the last number that a line names is ${lastNamed}. So ${editsMissing} edits have no line. The last compaction has none either. The hash chain looks whole, yet ${missingAll} entries are missing.`;
    } else if (uncommitted > 0) {
      commitState = 'warn';
      commitText = `A generation is the number of teaches and forgets that finished. Line 3 uses the generation of line 2 again. So the edit on line 2 was cut short and changed nothing. Its line is skipped. The other lines name all ${storeGen} edits of the store.`;
    }

    const momentText = p.moment === 0
      ? 'The moment is before the first line of the log.'
      : `Lines 1 to ${p.moment} were written at or before the moment.`;
    const lastState = fault ? 'bad' : 'ok';
    const ends = !chainOk ? `with an error at line ${p.bad}` : (missingAll > 0 ? `with an error: ${missingAll} missing` : 'normally');
    let answerText = `At that moment the store held ${plural(learnedLive, 'document')} it had learned through the log and not forgotten. A forgotten document from the first build of the store is counted apart, because the log never taught it. The answer is counts and topic names, never text.`;
    if (!chainOk) answerText = `The command prints these counts for the ${plural(v, 'believed line')}, then ends with an error that names line ${p.bad}. So the answer covers only the part of the log that could be checked.`;
    else if (missingAll > 0) answerText = `The command prints these counts, then ends with an error: ${missingAll} edits or compactions have no entry. A missing teach makes the number too low, a missing forget can make it too high. The command cannot tell why the entries are missing.`;
    const meter = {
      title: 'Lines of the sample log',
      total: LOG_LINES,
      parts: [
        { value: countedBefore, cls: 'ok' },
        { value: v - countedBefore, cls: 'dim' },
        { value: LOG_LINES - v, cls: 'red' },
      ],
      marks: [{ value: p.moment }],
      left: `Believed ${v} of ${LOG_LINES} lines`,
      right: p.moment === 0 ? 'Moment before line 1' : `Moment after line ${p.moment}`,
    };

    return {
      metric: { label: 'Learned and not forgotten', value: learnedLive, unit: 'documents' },
      steps: [
        {
          title: 'Read the edit log line by line',
          text: `The log is the file edits-log.jsonl in the store folder. A line is a teach, a forget or a compaction (edits folded into the store), with its number, its time and two hashes. This sample log has ${log.length} lines${cutLines > 0 ? ` left of ${LOG_LINES}` : ''}: ${teaches} teaches, ${forgets} forgets and ${compactions} compactions.`,
          node: 0,
          state: 'ok',
          kv: [['Lines in the sample log', log.length], ['Teaches', teaches], ['Forgets', forgets], ['Compactions', compactions]],
        },
        {
          title: 'Check the hash chain',
          text: chainText,
          node: 1,
          state: chainOk ? 'ok' : 'bad',
          kv: [['Lines believed', v], ['First bad line', chainOk ? 'none' : p.bad, chainOk ? 'good' : 'bad'], ['Chain', chainOk ? 'whole' : 'broken', chainOk ? 'good' : 'bad']],
          meter,
        },
        {
          title: 'Compare the log with the store',
          text: commitText,
          node: 2,
          state: commitState,
          kv: [
            ['Edits the store has had', storeGen],
            ['Last number in a line', v === 0 ? 'none' : lastNamed],
            ['Skipped as uncommitted', uncommitted, uncommitted > 0 ? 'warn' : 'good'],
            ['Entries missing', missingAll === null ? 'not known' : missingAll, missingAll === 0 ? 'good' : (missingAll === null ? 'warn' : 'bad')],
          ],
        },
        {
          title: 'Count the edits up to the moment',
          text: `The command takes the moment as a time with --at. The lab gives it as a log line. ${momentText} Changes at or before it are counted as the past. Later ones are counted apart, as what changed since.`,
          node: 3,
          state: 'ok',
          kv: [
            ['Taught by then', taughtUntil],
            ['Forgotten by then', forgottenUntil],
            ['Compactions by then', compactionsUntil],
            ['Taught since', taughtSince],
            ['Forgotten since', forgottenSince],
            ['Compactions since', compactionsSince],
          ],
          meter,
        },
        {
          title: 'Answer what the store had learned',
          text: answerText,
          node: 4,
          state: lastState,
          kv: [
            ['Learned and not forgotten', learnedLive, lastState === 'ok' ? 'good' : 'bad'],
            ['Built documents forgotten', builtForgotten],
            ['Skipped as uncommitted', uncommitted],
            ['Command ends', ends, fault ? 'bad' : 'good'],
          ],
          meter,
        },
      ],
    };
  },

  // Worked by hand from `history_at` and `Logged` on the sample log. Teaches are on lines 1 2 3, 5 6 7, 9 10 11,
  // 13 14 15, 17 18 19, 21 22 23. Forgets are on lines 4, 12, 20: lines 4 and 20 forget the document taught on the
  // line before, line 12 forgets a document from the first build. Compactions are on lines 8, 16, 24. Those are
  // 18 + 3 = 21 edits, so the store is at generation 21, and line 24 names the compaction that wrote its word table.
  // 1. Moment 12, untouched log, every edit finished: 9 teaches and 2 forgets are at or before line 12. The
  //    forget on line 4 removes a learned document, the one on line 12 does not: 9 - 1 = 8. Line 23 names 21, so
  //    nothing is missing.
  // 2. Moment 0: nothing is at or before it: 0.
  // 3. Moment 12, edit on line 2 cut short: line 3 names generation 2 again, so the store was at 1 when it was
  //    written, and line 2 is skipped. 8 teaches, 1 learned document forgotten: 7. The store is at 20 and line 23
  //    names 20, so nothing is missing and the command still ends normally.
  // 4. Moment 12, line 6 changed: lines 1 to 5 are believed. Teaches on 1 2 3 5, forget on 4: 4 - 1 = 3.
  //    The chain is broken, so nothing is said about missing lines and the command ends with an error.
  // 5. Moment 12, line 20 changed: lines 1 to 19 are believed, and all lines up to 12 are among them: 8 as in
  //    check 1, but the chain is broken.
  // 6. Moment 12, edit on line 2 cut short, line 3 changed: only lines 1 and 2 are believed. No believed line names
  //    generation 2 again and the store is above it, so line 2 counts: 2 teaches, 2.
  // 7. Moment 24, untouched log: 18 teaches, forgets on 4 and 20 remove learned documents: 18 - 2 = 16.
  // 8. Moment 24, lines 21 to 24 cut off: teaches up to line 19 are 15, forgets on 4 and 20: 15 - 2 = 13. Line 20 is
  //    the edit number 15 + 3 = 18, the store is at 21: 3 edits have no line. The compaction of line 24 has none
  //    either: 4 are missing. The chain is whole, and the command ends with an error.
  // 9. The same with moment 12: 8 as in check 1, and still an error.
  checks: [
    { params: { moment: 12, bad: 0 }, mode: 'clean', metric: 8, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { moment: 0, bad: 0 }, mode: 'clean', metric: 0, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { moment: 12, bad: 0 }, mode: 'crash', metric: 7, states: ['ok', 'ok', 'warn', 'ok', 'ok'] },
    { params: { moment: 12, bad: 6 }, mode: 'clean', metric: 3, states: ['ok', 'bad', 'warn', 'ok', 'bad'] },
    { params: { moment: 12, bad: 20 }, mode: 'clean', metric: 8, states: ['ok', 'bad', 'warn', 'ok', 'bad'] },
    { params: { moment: 12, bad: 3 }, mode: 'crash', metric: 2, states: ['ok', 'bad', 'warn', 'ok', 'bad'] },
    { params: { moment: 24, bad: 0 }, mode: 'clean', metric: 16, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { moment: 24, bad: 0 }, mode: 'cut', metric: 13, states: ['ok', 'ok', 'bad', 'ok', 'bad'] },
    { params: { moment: 12, bad: 0 }, mode: 'cut', metric: 8, states: ['ok', 'ok', 'bad', 'ok', 'bad'] },
  ],
};

/**
 * File: site/assets/lab/specs/nxdb-explain-timetravel.js
 * Purpose: Visual Lab spec for the history half of the explain and history feature. It follows `history_at` in
 *          crates/nxdb/src/store_edit.rs step by step: read the edit log, stop at the first line that does not
 *          check out, skip edits that did not commit, then count teaches, forgets and compactions at or before
 *          the moment asked about. The other half (`nxdb explain`) is not modelled here.
 * Inputs:  slider values (the moment, as a line of the sample log; the first changed line) cleaned by
 *          ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79); loops run
 *          over the 24 lines of the sample log (CWE-400). The rule shown is the fail-closed one of the source:
 *          nothing after a changed line is believed (CWE-345).
 * Source of every constant: the rules come from `history_at` (the chain test `e.seq == i`, `e.prev == prev`,
 *          `log_hash(e) == e.hash`; the commit test on `generation`; `e.unix_ms <= at_unix_ms`). The file name
 *          edits-log.jsonl is `LOG_FILE`. The sample log of 24 lines is this lab's own example, not data from a
 *          real store: every 8th line is a compaction, every other 4th line a forget, the rest are teaches.
 */

/** Lines in the lab's sample log. An example, not a value from the code. */
const LOG_LINES = 24;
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
  summary: 'NXDB logs every edit of a store: a document taught, a document forgotten, or a compaction (edits folded into the store). Each line carries a hash of the line before, so a changed line shows. One command replays the log up to a chosen moment and counts what the store had learned by then. The log holds no document text.',
  status: 'opt-in',
  statusNote: 'Runs only when you call nxdb store history STORE --at MOMENT. Without --at the moment is now. It reads the log and changes nothing. The other half of this feature, nxdb explain, is not shown in this lab.',
  sources: [
    { path: 'crates/nxdb/src/store_edit.rs', symbols: ['history_at', 'HistoryAt', 'LogEntry', 'LOG_FILE', 'log_hash', 'learned_live', 'built_forgotten', 'uncommitted'] },
    { path: 'crates/nxdb/src/bin/nxdb.rs', symbols: ['history_at', 'parse_moment', 'first_bad_line'] },
  ],
  formula: 'believed = lines before the first one whose number, previous hash or own hash is wrong;  skipped = a line whose generation the next line repeats;  learned and not forgotten = teaches − forgets of learned documents, up to the moment',
  archetype: 'journal',
  nodes: ['Edit log', 'Hash chain check', 'Commit check', 'Fold to the moment', 'History answer'],
  controls: [
    // An input: the moment asked about (--at), given here as the last log line at or before it. 12 is an example.
    { id: 'moment', label: 'Moment, after log line', min: 0, max: LOG_LINES, step: 1, value: 12 },
    // An input: the first line someone changed after it was written. 0 means the log is untouched.
    { id: 'bad', label: 'Changed line (0 for none)', min: 0, max: LOG_LINES, step: 1, value: 0 },
  ],
  modes: [
    { id: 'clean', label: 'Every edit finished' },
    { id: 'crash', label: 'Edit on line 2 cut off' },
  ],

  /**
   * @param {{moment:number, bad:number}} p Clean slider values.
   * @param {string} mode 'clean' or 'crash' (the edit on line 2 did not commit).
   */
  model(p, mode) {
    const crash = mode === 'crash';
    const log = sampleLog(crash);

    // history_at: the first line that fails the chain test sets `chain_ok = false`, `first_bad_line` and ends
    // the reading (`break`). The lines before it are kept.
    const chainOk = p.bad === 0;
    const believed = chainOk ? log : log.slice(0, p.bad - 1);
    const v = believed.length;

    // history_at: `Some(n) => !(n.generation == entries[i].generation && n.op != "compact" &&
    // entries[i].op != "compact"), None => true`. The last believed line always counts as committed.
    const committed = believed.map((e, i) => {
      const n = believed[i + 1];
      return n ? !(n.gen === e.gen && n.op !== 'compact' && e.op !== 'compact') : true;
    });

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

    const teaches = log.filter((e) => e.op === 'teach').length;
    const forgets = log.filter((e) => e.op === 'forget').length;
    const compactions = log.filter((e) => e.op === 'compact').length;

    const chainText = chainOk
      ? `Each line stores the hash of the line before it and a SHA-256 hash of itself. A hash is a short fingerprint of data. All ${v} lines check out, so all of them are believed.`
      : `Line ${p.bad} does not check out: its number, the hash of the line before it, or its own hash is wrong. Reading stops there. ${v === 0 ? 'No line comes before it, so none is believed.' : `Only the ${plural(v, 'line')} before it ${v === 1 ? 'is' : 'are'} believed.`} Nothing after a changed line is counted, even if it looks fine.`;

    let commitState = 'ok';
    let commitText = 'An edit that is cut off before it finishes leaves a line whose generation number the next edit repeats. A generation is a counter that goes up by one with each finished edit. Such a line changed nothing and is skipped. Here no line is repeated.';
    if (uncommitted > 0) {
      commitState = 'warn';
      commitText = 'Line 3 repeats the generation number of line 2. A generation is a counter that goes up by one with each finished edit. So the edit on line 2 did not finish. It changed nothing, and its line is skipped and counted as uncommitted.';
    } else if (crash && v === 2) {
      commitText = 'Line 2 is the last believed line. No believed line after it repeats its generation number, so nothing shows that its edit did not finish. The last believed line always counts as committed.';
    } else if (crash) {
      commitText = 'The cut-off edit is on line 2, and line 2 is not among the believed lines. So there is nothing to skip here.';
    }

    const momentText = p.moment === 0
      ? 'The moment is before the first line of the log.'
      : `Lines 1 to ${p.moment} were written at or before the moment.`;
    const lastState = chainOk ? 'ok' : 'bad';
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
          text: `The log is the file edits-log.jsonl in the store folder. Each line is one edit: its number, its time, what it did and two hashes. This sample log has ${LOG_LINES} lines: ${teaches} teaches, ${forgets} forgets and ${compactions} compactions. A compaction folds the edits into the store.`,
          node: 0,
          state: 'ok',
          kv: [['Lines in the sample log', LOG_LINES], ['Teaches', teaches], ['Forgets', forgets], ['Compactions', compactions]],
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
          title: 'Skip edits that did not commit',
          text: commitText,
          node: 2,
          state: commitState,
          kv: [['Skipped as uncommitted', uncommitted, uncommitted > 0 ? 'warn' : 'good'], ['Lines counted', v - uncommitted]],
        },
        {
          title: 'Count the edits up to the moment',
          text: `The command takes the moment as a time with --at. The lab gives it as a log line. ${momentText} Edits at or before it are counted as the past. Later edits are counted apart, as what changed since.`,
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
          text: chainOk
            ? `At that moment the store held ${plural(learnedLive, 'document')} it had learned through the log and not forgotten. A forgotten document from the first build of the store is counted apart, because the log never taught it. The answer is counts only, never text.`
            : `The command prints these counts for the ${plural(v, 'believed line')}, then ends with an error that names line ${p.bad}. So the answer covers only the part of the log that could be checked.`,
          node: 4,
          state: lastState,
          kv: [
            ['Learned and not forgotten', learnedLive, lastState === 'ok' ? 'good' : 'bad'],
            ['Built documents forgotten', builtForgotten],
            ['Skipped as uncommitted', uncommitted],
            ['Command ends', chainOk ? 'normally' : `with an error at line ${p.bad}`, chainOk ? 'good' : 'bad'],
          ],
          meter,
        },
      ],
    };
  },

  // Worked by hand from `history_at` on the sample log. Teaches are on lines 1 2 3, 5 6 7, 9 10 11, 13 14 15,
  // 17 18 19, 21 22 23. Forgets are on lines 4, 12, 20: lines 4 and 20 forget the document taught on the line
  // before, line 12 forgets a document from the first build. Compactions are on lines 8, 16, 24.
  // 1. Moment 12, untouched log, every edit finished: 9 teaches and 2 forgets are at or before line 12. The
  //    forget on line 4 removes a learned document, the one on line 12 does not: 9 - 1 = 8.
  // 2. Moment 0: nothing is at or before it: 0.
  // 3. Moment 12, edit on line 2 cut off: line 3 repeats the generation of line 2, so line 2 is skipped.
  //    8 teaches, 1 learned document forgotten: 7. The command still ends normally.
  // 4. Moment 12, line 6 changed: lines 1 to 5 are believed. Teaches on 1 2 3 5, forget on 4: 4 - 1 = 3.
  //    The chain is broken, so the command ends with an error.
  // 5. Moment 12, line 20 changed: lines 1 to 19 are believed, and all lines up to 12 are among them: 8 as in
  //    check 1, but the chain is broken.
  // 6. Moment 12, edit on line 2 cut off, line 3 changed: only lines 1 and 2 are believed. Line 2 is the last
  //    one, so it counts as committed: 2 teaches, 2.
  // 7. Moment 24, untouched log: 18 teaches, forgets on 4 and 20 remove learned documents: 18 - 2 = 16.
  checks: [
    { params: { moment: 12, bad: 0 }, mode: 'clean', metric: 8, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { moment: 0, bad: 0 }, mode: 'clean', metric: 0, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { moment: 12, bad: 0 }, mode: 'crash', metric: 7, states: ['ok', 'ok', 'warn', 'ok', 'ok'] },
    { params: { moment: 12, bad: 6 }, mode: 'clean', metric: 3, states: ['ok', 'bad', 'ok', 'ok', 'bad'] },
    { params: { moment: 12, bad: 20 }, mode: 'clean', metric: 8, states: ['ok', 'bad', 'ok', 'ok', 'bad'] },
    { params: { moment: 12, bad: 3 }, mode: 'crash', metric: 2, states: ['ok', 'bad', 'ok', 'ok', 'bad'] },
    { params: { moment: 24, bad: 0 }, mode: 'clean', metric: 16, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
  ],
};

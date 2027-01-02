/**
 * File: site/tools/roadmap.test.mjs
 * Purpose: Tests for the Roadmap page (roadmap.mjs) and the measured figures of the home page (home.mjs).
 *          Run: node --test site/tools/roadmap.test.mjs
 * Inputs:  small made-up plan texts, a made-up repository in the temporary folder, and this repository's own plan and
 *          sources for the last tests. Writes only into the temporary folder and removes it again.
 * Security: negative tests for the controls named in both files: escaping (CWE-79), a changed source stops the build
 *           (CWE-754, fail closed) and fixed text length (CWE-400).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { LIBRARY_ONLY, SMALL_EVIDENCE, checkLibraryOnly, countRows, loadPlan, parsePlan, plain, planHtml, statusOf } from './roadmap.mjs';
import { MEASURED, checkMeasured, countRustTests, homeHtml } from './home.mjs';

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '../..');

/** A plan that holds every row the remarks need, plus the given table lines. */
function fakePlan(extra = '') {
  const need = Object.entries(SMALL_EVIDENCE).map(([id, [name]]) => `| ${id} | Small | **done (2026-12-17):** \`${name}\` | - |`)
    .concat(Object.keys(LIBRARY_ONLY).map((id) => `| ${id} | Library part | **library, nothing calls it yet (2026-12-26):** x | - |`));
  return `# Plan\n\n## 9. Rows\n\n| Id | Task | Status | Done when |\n|---|---|---|---|\n${need.join('\n')}\n${extra}`;
}

/** Sources in which every library-only name stands in its own file and nowhere else. */
const fakeSources = () => new Map(Object.values(LIBRARY_ONLY).reduce((all, [names, file]) => all.set(`src/${file}`, `${(all.get(`src/${file}`) || '')} ${names.join(' ')}`), new Map()));

test('the first words of the status cell decide, not a word further on', () => {
  assert.equal(statusOf('**done 2026-12-12** (PC check open)'), 'done');
  assert.equal(statusOf('planned; needs what is done in NXDB-5'), 'open');
  assert.equal(statusOf('not planned'), 'no');
  assert.equal(statusOf('partly done'), 'partial');
  assert.equal(statusOf('done 2026-12-13, target not met: 5 ms'), 'missed');
  assert.equal(statusOf('**library, nothing calls it yet (relabelled 2026-12-26):** `x`'), 'library');
  // The day it was finished may stand in front of the note, but a note about something else further on does not count.
  assert.equal(statusOf('**DONE 2026-12-24** (`EvidenceRec` in `lineage.rs`). **library, nothing calls it yet (noted 2026-12-26):** x'), 'library');
  assert.equal(statusOf('done 2026-12-24, and NXDB-1 is a library, nothing calls it yet'), 'done');
  assert.equal(statusOf(''), 'open');
});

test('the status is read from the column with that name; a table without one uses the outcome in capitals', () => {
  const rows = parsePlan(fakePlan(`
## 10. More (EMB)

| Id | From | What NXDB builds | State | Status |
|---|---|---|---|---|
| NXDB-58.99 | EMB-9 blackboard | done elsewhere | x | planned |
| NXDB-58.98 | EMB-12 patterns | y | z | retest **RETESTED 2026-12-19, not built**: no gain |

| Id | Check |
|---|---|
| NXDB-PC-90 | Probe a drive: run this and that **PASSED 2026-12-17** |
| NXDB-PC-91 | Not run yet: do this |
`));
  const get = (id) => rows.find((r) => r.id === id);
  assert.equal(get('NXDB-58.99').status, 'open');
  assert.match(get('NXDB-58.99').text, /^Blackboard: done elsewhere/);
  assert.equal(get('NXDB-58.98').status, 'no');
  assert.deepEqual([get('NXDB-PC-90').status, get('NXDB-PC-90').text, get('NXDB-PC-90').group], ['done', 'Probe a drive', 'Checks on a Windows PC']);
  assert.equal(get('NXDB-PC-91').status, 'open');
});

test('a plan row that no longer fits its remark stops the build (CWE-754)', () => {
  const fix = { 'NXDB-999': { match: '/some/route', status: 'partial', note: 'Not there.' } };
  const plan = fakePlan('| NXDB-999 | Routes | **done (2026-12-17):** /some/route | - |\n');
  assert.deepEqual(parsePlan(plan, fix).filter((r) => r.id === 'NXDB-999').map((r) => [r.status, r.note]), [['partial', 'Not there.']]);
  assert.throws(() => parsePlan(plan.replace('/some/route', '/other'), fix), /CORRECTIONS/);
  assert.throws(() => parsePlan(fakePlan().replace(SMALL_EVIDENCE['NXDB-8'][0], 'real_eval')), /SMALL_EVIDENCE/);
  assert.throws(() => parsePlan(fakePlan().replace('| NXDB-23 |', '| NXDB-2300 |')), /LIBRARY_ONLY/);
  // A part that got a caller, and a new part without one: the plan and the list must say the same.
  assert.throws(() => parsePlan(fakePlan().replace(/(\| NXDB-23 \| Library part \| \*\*)library, nothing calls it yet/, '$1done')), /no longer marks NXDB-23/);
  assert.throws(() => parsePlan(fakePlan('| NXDB-998 | New part | library, nothing calls it yet | - |\n')), /marks NXDB-998/);
});

test('a measured library without a gain counts as a missed goal', () => {
  assert.equal(statusOf('**DONE 2026-12-24** (a field). **library in this repository (noted 2026-12-26):** only a test calls it'), 'library');
  assert.equal(statusOf('**library, measured 2026-12-26, no gain here.** It fits one line'), 'missed');
  assert.equal(statusOf('library, measured 2026-12-26. No gain here'), 'open');
});

test('the "no command uses it" remark is refused as soon as another file uses the part', () => {
  assert.doesNotThrow(() => checkLibraryOnly(fakeSources()));
  const used = fakeSources(); used.set('src/bin/nxdb.rs', 'let s = SharedStore::open(p);');
  assert.throws(() => checkLibraryOnly(used), /SharedStore \(NXDB-62\) is now used/);
  // A unit test in another file is no caller, but code after that test module is one.
  const unit = '#[cfg(test)]\nmod tests {\n    fn t() {\n        SharedStore::open(p);\n    }\n}\n';
  const tested = fakeSources(); tested.set('src/other.rs', `fn a() {}\n${unit}`);
  assert.doesNotThrow(() => checkLibraryOnly(tested));
  tested.set('src/other.rs', `${unit}fn b() { SharedStore::open(p); }\n`);
  assert.throws(() => checkLibraryOnly(tested), /is now used in src\/other\.rs/);
  const gone = fakeSources(); gone.set('src/sharing.rs', '// moved');
  assert.throws(() => checkLibraryOnly(gone), /SharedStore \(NXDB-62\) is not in/);
});

test('plan text is escaped (CWE-79), cut to a fixed length (CWE-400) and names no person', () => {
  const rows = parsePlan(fakePlan('| NXDB-999 | <img src=x onerror=alert(1)> | planned | - |\n'));
  const html = planHtml(rows, 'plan.html');
  assert.ok(!html.includes('<img') && html.includes('&lt;img'));
  assert.ok(plain('word '.repeat(500)).length <= 232);
  assert.equal(plain("Pheonix's PC, see [the page](a.md)"), "the maintainer's PC, see the page");
});

test("this repository's plan: every row has a status, and no total of the generated idea lists is shown", () => {
  const rows = loadPlan(REPO); const n = countRows(rows);
  assert.equal(n.done + n.library + n.missed + n.partial + n.open + n.no, n.total);
  assert.ok(n.open > 0 && n.missed > 0, 'open and missed rows exist, so the page must show some');
  assert.equal(new Set(rows.map((r) => r.id)).size, rows.length, 'no row twice');
  assert.ok(!/1,652,200|8,261,000|Pheonix/.test(planHtml(rows, 'plan.html')));
});

test('home page: a measured text that is gone from its document stops the build (CWE-754)', () => {
  assert.doesNotThrow(() => checkMeasured(REPO));
  const dir = mkdtempSync(join(tmpdir(), 'home-test-'));
  try {
    mkdirSync(join(dir, 'crates/a/src'), { recursive: true });
    writeFileSync(join(dir, 'r.md'), 'hit rate 98.0 %');
    assert.throws(() => checkMeasured(dir, { x: ['r.md', ['99.1 %']] }), /no longer in r\.md/);
    writeFileSync(join(dir, 'crates/a/src/lib.rs'), '#[test]\nfn a() {}\n    #[test]\n    fn b() {}\n// #[test] in a comment\n');
    assert.equal(countRustTests(dir), 2);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('home page: counts are numbers, texts are escaped, no real token and no idea-list total', () => {
  const html = homeHtml({ labs: 5, docs: 6, benchFiles: 7, rustTests: 8, plan: { total: 9, done: 1, open: 2 }, libraryOnly: 3, commit: '<b>x', date: '2026-01-01', eco: '', callout: (k, t, h) => h, codeBlock: (c) => c });
  assert.ok(html.includes('&lt;b&gt;x') && !html.includes('<b>x'));
  assert.ok(html.includes('PUT-A-LONG-RANDOM-TOKEN-HERE'));
  assert.ok(!/1,652,200|8,261,000/.test(html));
  assert.ok(Object.keys(MEASURED).length >= 6);
});

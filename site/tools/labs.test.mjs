/**
 * File: site/tools/labs.test.mjs
 * Purpose: Tests for the Visual Lab rules (site/assets/lab/studio-model.js) and the checker (site/tools/labs.mjs),
 *          including hostile and broken specs. Run with: node --test site/tools/labs.test.mjs
 * Inputs:  the example spec in site/tools/fixtures/example-lab.js plus small broken copies made in memory, and
 *          this site's real labs for the first test. Writes only to a temporary folder that is removed afterwards.
 * Security: these are the negative tests for the controls named in labs.mjs: path traversal in cited sources
 *           (CWE-22), impure specs (CWE-94 / CWE-829 hygiene), out-of-range slider values (CWE-20), a model
 *           that throws (CWE-754 fail closed) and text limits (CWE-400).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkSpec, checkLabs, wrapperText, labPageData } from './labs.mjs';
import { validateSpec, cleanParams, runModel, sampleFirstControl, panelSections, fmt, withUnit, playerParams, LIMITS } from '../assets/lab/studio-model.js';

const SITE_DIR = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const REPO_DIR = resolve(SITE_DIR, '..');
const TOOLS_DIR = dirname(fileURLToPath(import.meta.url));
// The example is a fixture, not one of this site's labs, so the tests are the same on every NEXUS site.
const ID = 'example-lab';
const FILE = join(TOOLS_DIR, 'fixtures', `${ID}.js`);
const good = (await import(FILE)).default;
const source = readFileSync(FILE, 'utf8');

/** A scratch site folder that holds current scene files for the example lab, so only the fault under test fails. */
function scratch() {
  const dir = mkdtempSync(join(tmpdir(), 'labs-test-'));
  for (const [view, folder] of [['claude', 'scenes'], ['gemini', 'scenes-gemini']]) {
    mkdirSync(join(dir, 'assets/lab', folder), { recursive: true });
    writeFileSync(join(dir, 'assets/lab', folder, `${ID}.js`), wrapperText(view, ID));
  }
  return dir;
}
const check = (spec, src = source) => {
  const dir = scratch();
  try { return checkSpec({ id: ID, source: src, spec, error: null }, { siteDir: dir, repoDir: REPO_DIR, bootText: `'${ID}'` }); }
  finally { rmSync(dir, { recursive: true, force: true }); }
};
const has = (problems, part) => problems.some((p) => p.includes(part));

test('every lab of this site passes the checker', async () => {
  const res = await checkLabs({ siteDir: SITE_DIR, repoDir: REPO_DIR });
  assert.deepEqual(res.problems, []);
  assert.ok(res.converted.length >= 1);
  // Checking one lab alone gives the same verdict for it, and a lab with no spec file is a problem.
  const one = await checkLabs({ siteDir: SITE_DIR, repoDir: REPO_DIR, only: res.converted[0] });
  assert.deepEqual(one.problems, []);
  const none = await checkLabs({ siteDir: SITE_DIR, repoDir: REPO_DIR, only: 'no-such-lab-zz' });
  assert.equal(none.problems.length, 1);
  assert.ok(none.problems[0].message.includes('has no spec file'));
});

test('the command refuses unknown flags and any --only value that is not a plain lab id (CWE-20, CWE-22)', () => {
  const run = (...flags) => spawnSync(process.execPath, [join(TOOLS_DIR, 'check-labs.mjs'), ...flags], { encoding: 'utf8' });
  for (const flags of [['--nope'], ['--only'], ['--only', '../x'], ['--only', 'a/b'], ['--only', 'A'], ['--only', 'x.js'], ['--only', 'aa', '--only', 'bb'], ['--only', 'aaa', '--strict']]) {
    const res = run(...flags);
    assert.equal(res.status, 2, flags.join(' '));
    assert.ok(res.stderr.startsWith('usage:'), flags.join(' '));
  }
  assert.equal(run('--only', 'no-such-lab-zz').status, 1);
  assert.equal(run().status, 0);
});

test('the example spec is valid and passes on its own', () => {
  assert.deepEqual(validateSpec(good), []);
  assert.deepEqual(check(good), []);
});

test('a cited path that climbs out of the repository is refused (CWE-22)', () => {
  for (const path of ['../../etc/passwd', '/etc/passwd', 'crates/../../../etc/passwd', 'a//b', 'C:\\Windows\\win.ini']) {
    const problems = check({ ...good, sources: [{ path, symbols: ['root'] }] });
    assert.ok(has(problems, 'repository-relative path'), path);
  }
});

test('a cited file or name that does not exist is reported', () => {
  assert.ok(has(check({ ...good, sources: [{ path: 'crates/nxdb/src/no_such_file.rs', symbols: ['x'] }] }), 'not in this repository'));
  assert.ok(has(check({ ...good, sources: [{ path: good.sources[0].path, symbols: ['no_such_name_anywhere_zz'] }] }), 'does not contain it'));
});

test('a spec that reaches for the page, the network, the clock or random numbers is refused', () => {
  for (const line of ['import x from "./y.js";', 'fetch("https://example.invalid");', 'document.cookie;', 'Math.random();', 'new Date();', 'eval("1");', 'new Function("return 1");', 'setTimeout(() => {}, 1);']) {
    assert.ok(has(check(good, `${source}\n${line}\n`), 'a spec may only do arithmetic'), line);
  }
  // Plain English that happens to use the same words is fine.
  assert.deepEqual(check(good, `${source}\n// The sliding window. Then the document is imported on that date.\n`), []);
});

test('a slider the model ignores is reported', () => {
  const spec = { ...good, controls: [...good.controls.slice(0, 2), { id: 'spare', label: 'Does nothing', min: 0, max: 10, step: 1, value: 5 }] };
  const checks = good.checks.map((c) => ({ ...c, params: { capacity: c.params.capacity, share: c.params.share, spare: 5 } }));
  const model = (p, mode) => good.model({ ...p, used: 20 }, mode);
  assert.ok(has(check({ ...spec, model, checks }), 'never changes the result'));
});

test('two cases that always show the same thing are reported', () => {
  const model = (p) => good.model(p, 'background');
  const problems = check({ ...good, model, checks: good.checks.filter((c) => c.mode === 'background') });
  assert.ok(has(problems, 'always show the same thing'));
});

test('a wrong worked example is reported, and fewer than two are refused', () => {
  const wrong = [{ ...good.checks[0], metric: good.checks[0].metric * 2 }, good.checks[1]];
  assert.ok(has(check({ ...good, checks: wrong }), 'but the model gives'));
  assert.ok(has(check({ ...good, checks: [good.checks[0], { ...good.checks[1], states: ['ok'] }] }), 'expected step states'));
  assert.ok(has(check({ ...good, checks: [good.checks[0]] }), 'at least 2'));
  assert.ok(has(check({ ...good, checks: [good.checks[0], { ...good.checks[0] }] }), 'at least 2 different'));
  assert.ok(has(check({ ...good, checks: [good.checks[0], { ...good.checks[1], params: { ...good.checks[1].params, capacity: 999 } }] }), "outside its slider's range"));
});

test('a model that throws or returns a wrong shape fails closed (CWE-754)', () => {
  for (const model of [() => { throw new Error('secret detail'); }, () => null, () => ({ metric: { label: 'x', value: NaN }, steps: [] }), () => ({ metric: { label: 'x', value: 1 }, steps: [{ title: 't', text: 'x', node: 99, state: 'ok' }, { title: 't', text: 'x', node: 0, state: 'ok' }] })]) {
    const run = runModel({ ...good, model }, {}, 'background');
    assert.equal(run.ok, false);
    assert.equal(run.steps.length, 1);
    assert.equal(run.steps[0].state, 'bad');
    // The reason is never shown (CWE-209).
    assert.ok(!JSON.stringify(run).includes('secret detail'));
    assert.ok(has(check({ ...good, model }), 'fails or returns a wrong shape'));
  }
});

test('slider values from the reader are forced into range and onto the step (CWE-20)', () => {
  assert.deepEqual(cleanParams(good, { capacity: 'x', share: 1e9, used: -5 }), { capacity: 1, share: 50, used: 0 });
  assert.deepEqual(cleanParams(good, { capacity: 1.13, share: 10.4, used: Infinity }), { capacity: 1.25, share: 10, used: 20 });
  assert.deepEqual(cleanParams(good, null), { capacity: 1, share: 10, used: 20 });
  assert.deepEqual(cleanParams(good, { capacity: null, share: '', used: true }), { capacity: 1, share: 10, used: 20 });
  assert.deepEqual(cleanParams(good, { capacity: '2', share: [], used: {} }), { capacity: 2, share: 10, used: 20 });
  assert.equal(runModel(good, { capacity: 1 }, 'no-such-case').mode, good.modes[0].id);
});

test('text that is too long for the page is reported instead of being cut silently (CWE-400)', () => {
  const model = (p, mode) => {
    const res = good.model(p, mode);
    res.steps[0].kv = [['x'.repeat(LIMITS.kvKey + 1), 'v']];
    return res;
  };
  assert.ok(has(check({ ...good, model }), 'is longer than'));
  assert.ok(validateSpec({ ...good, title: 'x'.repeat(LIMITS.title + 1) }).length > 0);
  assert.ok(validateSpec({ ...good, nodes: ['a', 'b', 'c'] }).length > 0);
  assert.ok(validateSpec({ ...good, status: 'verified' }).length > 0);
});

test('a step row that only repeats the main number is shown once, a different number stays', () => {
  const run = structuredClone(runModel(good, {}, good.modes[0].id));
  const { label, value } = run.metric;
  run.steps[0].kv = [[label, String(value)], [label.toUpperCase(), String(value + 5)], ['Something else', '1']];
  const { kv } = panelSections(good, run, 0)[0];
  assert.deepEqual(kv.map((row) => row[0]), [label, label.toUpperCase(), 'Something else']);
});

test('the chart samples, the panel and the page data come from the spec only', () => {
  const run = runModel(good, {}, good.modes[0].id);
  const series = sampleFirstControl(good, run.p, run.mode);
  assert.ok(series.length >= 2 && series.length <= LIMITS.samples);
  assert.equal(series[0].x, good.controls[0].min);
  assert.equal(series[series.length - 1].x, good.controls[0].max);
  for (const point of series) assert.equal(point.value, runModel(good, { ...run.p, [good.controls[0].id]: point.x }, run.mode).metric.value);
  const panel = panelSections(good, run, 0);
  assert.equal(panel.find((s) => s.title === 'Formula').formula, good.formula);
  assert.ok(panel.find((s) => s.title === 'Status').note.includes('They are not measurements.'));
  const page = labPageData(good, 'https://example.invalid/owner/repo');
  assert.equal(page.sources[0].url, `https://example.invalid/owner/repo/blob/main/${good.sources[0].path}`);
  assert.equal(fmt(1234567), '1,234,567');
  assert.equal(fmt(NaN), 'n/a');
  // A unit is singular for exactly one, and only when it is a plain plural word.
  assert.equal(withUnit(1, 'slots'), '1 slot');
  assert.equal(withUnit(1, 'entries'), '1 entry');
  assert.equal(withUnit(0, 'slots'), '0 slots');
  assert.equal(withUnit(1024, 'bytes'), '1,024 bytes');
  for (const same of ['s', 'ms', 'GiB', 'tokens/s', '%', 'of 5']) assert.equal(withUnit(1, same), `1 ${same}`);
  assert.equal(withUnit(3, ''), '3');
  assert.deepEqual(playerParams(good).map((c) => c.id), good.controls.map((c) => c.id));
});

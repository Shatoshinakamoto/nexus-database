#!/usr/bin/env node
/**
 * File: site/tools/ecosystem.test.mjs
 * Purpose: Tests for the shared cross-site code in `ecosystem.mjs`: the rule that keeps the name of a private
 *          repository off the public pages, and the four rules of the site check. IDENTICAL in the four
 *          repositories that publish a site; change it in one and copy it to the others.
 * Usage:   node --test site/tools/ecosystem.test.mjs   (no privileges needed, no network)
 * Inputs:  none. Every case writes a small made-up site into a new temporary folder and removes it again.
 * Outputs: test results on standard output; exit code 1 when a test fails.
 * Trust boundary: none crossed. The pages are written here and are only read as text, never opened in a browser.
 * Security controls: CWE-200 (names of private repositories), CWE-601 (links outside the allow-list), CWE-377
 *          (temporary folders come from mkdtemp, not from a guessable name), NIST SSDF PW.8 (test the security rule).
 * Dependencies: Node standard library only.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { checkEcosystem, hidePrivate, loadEcosystem, unlinkUnlisted } from './ecosystem.mjs';

/** The names are put together here, so that this file itself does not add a full name to a public search. */
const NAMES = ['P2P-AI', 'nexus-p2p', 'nexus'].map((n) => `${n}-${'private'}`);

/**
 * Write a small site that keeps every promise of the engine entry, plus the given files, and check it.
 * @param {Record<string, string>} files relative path to content
 * @returns {Array<{kind: string, file: string, msg: string}>} problems the check reports
 */
function checkSite(files) {
  const dir = mkdtempSync(join(tmpdir(), 'nexus-eco-'));
  try {
    const all = {};
    for (const p of Object.values(loadEcosystem().sites.find((s) => s.id === 'engine').paths)) all[p.endsWith('/') ? `${p}index.html` : p] = '<p>ok</p>';
    for (const [name, body] of Object.entries({ ...all, ...files })) {
      mkdirSync(dirname(join(dir, name)), { recursive: true });
      writeFileSync(join(dir, name), body);
    }
    return checkEcosystem(dir, 'engine').problems;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test('every spelling of a private repository name is replaced', () => {
  for (const name of NAMES) {
    for (const spelled of [name, name.toLowerCase(), name.toUpperCase()]) {
      assert.equal(hidePrivate(`see ${spelled}, section 4`), 'see master-service, section 4');
    }
  }
});

test('a path inside the private repository goes together with the name', () => {
  const [name] = NAMES;
  assert.equal(hidePrivate(`<code>${name}/master/web/src/routing.ts</code>`), '<code>master-service</code>');
  assert.equal(hidePrivate(`(${name} <code>docs/failsafe.md</code> section 4)`), '(master-service section 4)');
  assert.equal(hidePrivate(`<code>${name}</code> <code>docs/x.md</code>`), '<code>master-service</code>');
  assert.equal(hidePrivate(`${name}-main.zip`), 'master-service');
});

test('a heading id and the link to it change in the same way, and a second pass changes nothing', () => {
  const [name] = NAMES;
  const once = hidePrivate(`<a href="#93-network-p2p-ai-${name.toLowerCase()}">x</a><h3 id="93-network-p2p-ai-${name.toLowerCase()}">x</h3>`);
  assert.match(once, /href="#(93-network-p2p-ai-master-service)">x<\/a><h3 id="\1"/);
  assert.equal(hidePrivate(once), once);
});

test('ordinary words and links to files on the source host stay as they are', () => {
  for (const s of ['a private key', 'non-private data', 'nexus-privately', 'keep the private-key file',
    `<a href="https://github.com/Shatoshinakamoto/nexus-engine/tree/main/runs/x_${NAMES[0].toLowerCase()}_1">run</a>`]) assert.equal(hidePrivate(s), s);
});

test('a long hostile text is handled in linear time', () => {
  const started = process.hrtime.bigint();
  hidePrivate(`${NAMES[0]}/${'a/'.repeat(200000)} <code>${'b/'.repeat(200000)}`);
  assert.ok(Number(process.hrtime.bigint() - started) / 1e6 < 2000, 'took longer than 2 seconds');
});

test('the check accepts a clean site', () => {
  assert.deepEqual(checkSite({ 'learn/x.html': '<p>The master-service answers.</p>' }), []);
});

test('the check refuses a page and a data file that name a private repository, without printing the name', () => {
  const problems = checkSite({ 'learn/x.html': `<p>${NAMES[0]}</p>`, 'assets/search-index.json': JSON.stringify([{ t: NAMES[1] }]) });
  assert.deepEqual(problems.map((p) => p.file).sort(), ['assets/search-index.json', 'learn/x.html']);
  for (const p of problems) assert.ok(!NAMES.some((n) => p.msg.toLowerCase().includes(n.toLowerCase())));
});

test('the check refuses a link to a repository that is not on the public list, and a page nobody promised', () => {
  const other = loadEcosystem().sites.find((s) => s.id === 'database');
  const problems = checkSite({ 'learn/x.html': '<a href="https://github.com/Shatoshinakamoto/not-listed">a</a>', 'learn/y.html': `<a href="${other.docs}made/up.html">b</a>` });
  assert.deepEqual(problems.map((p) => p.file).sort(), ['learn/x.html', 'learn/y.html']);
});

test('a repository document loses its links to repositories that are not on the public list, and keeps the text', () => {
  const link = (repo, text) => `<a class="x" href="https://github.com/Shatoshinakamoto/${repo}">${text}</a>`;
  assert.equal(unlinkUnlisted(`See ${link('not-listed', '<code>Some</code> tool')}, then ${link('nexus-engine/blob/main/README.md', 'NEXUS')}.`),
    `See <code>Some</code> tool, then ${link('nexus-engine/blob/main/README.md', 'NEXUS')}.`);
  const others = '<a href="https://github.com/someone/else">a</a> <a href="learn/x.html">b</a>';
  assert.equal(unlinkUnlisted(others), others);
  assert.deepEqual(checkSite({ 'reference/x.html': unlinkUnlisted(`<p>${link('not-listed/tree/main/docs#a', 'a')}</p>`) }), []);
});

test('taking links off stays fast on hostile input', () => {
  const start = process.hrtime.bigint();
  unlinkUnlisted('<a href="https://github.com/Shatoshinakamoto/'.repeat(20000));
  unlinkUnlisted(`${'<a href="https://github.com/Shatoshinakamoto/x">'.repeat(5000)}${'y'.repeat(200000)}`);
  assert.ok(Number(process.hrtime.bigint() - start) / 1e6 < 2000);
});

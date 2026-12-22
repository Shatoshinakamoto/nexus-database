// site/tools/site-live.test.mjs -- tests the shell step of .github/workflows/site-live.yml without the network.
//
// Purpose: the workflow moves the branch Vercel deploys. A mistake there either stops the site from being
// published or rewrites a branch, so the step is run here against a stand-in for the `gh` command that answers
// like the GitHub API does in each case: branch missing, ahead, identical, behind, diverged, network failure.
// Inputs: the workflow file of this repository (read as text). Output: test results. Nothing is sent anywhere.
// SECURITY: the stand-in `gh` is a fixed script written to a fresh temporary folder (mktemp-style, mode 0700) and
//   is the only thing put on PATH in front of the system folders; the step under test gets no token (CWE-522) and
//   no network access is attempted. The tests cover refused input (CWE-20) and the no-rewrite rule (CWE-345).
// Dependencies: Node.js built-ins only (node:test, node:assert, node:fs, node:os, node:path, node:child_process).
// Run: node --test site/tools/site-live.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, mkdtempSync, writeFileSync, chmodSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const REPO_DIR = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const WORKFLOW = join(REPO_DIR, '.github', 'workflows', 'site-live.yml');
const A = 'a'.repeat(40); // where site-live is
const B = 'b'.repeat(40); // the pushed commit

/**
 * Return the text of the workflow's `run: |` block, without its indentation.
 * @param {string} yaml the workflow file
 * @returns {string} the shell script
 */
function runBlock(yaml) {
  const lines = yaml.split('\n');
  const start = lines.findIndex((l) => /^\s*run: \|\s*$/.test(l));
  assert.ok(start >= 0, 'the workflow has a run block');
  const indent = lines[start].match(/^\s*/)[0].length + 2;
  const out = [];
  for (const l of lines.slice(start + 1)) {
    if (l.trim() === '') { out.push(''); continue; }
    if (l.match(/^\s*/)[0].length < indent) break;
    out.push(l.slice(indent));
  }
  return out.join('\n');
}

/**
 * Run the step with a stand-in `gh`.
 * @param {{ref: string, compare?: string, sha?: string, repo?: string}} c ref: 'missing', 'error' or a commit id;
 *   compare: the status the compare call answers
 * @returns {{code: number, out: string, calls: string[]}}
 */
function run(c) {
  const dir = mkdtempSync(join(tmpdir(), 'site-live-'));
  try {
    const log = join(dir, 'calls.txt');
    // The stand-in records every call and answers from the two case variables. It never reads its token.
    const gh = `#!/usr/bin/env bash
set -euo pipefail
printf '%s\\n' "$*" >> "${log}"
case "$*" in
  *"git/ref/heads/site-live"*)
    case "${c.ref}" in
      missing) echo "gh: Not Found (HTTP 404)" >&2; exit 1 ;;
      error) echo "gh: connection reset" >&2; exit 1 ;;
      *) echo "${c.ref}" ;;
    esac ;;
  *"/compare/"*) echo "${c.compare || ''}" ;;
  *"-X POST"*|*"-X PATCH"*) : ;;
  *) echo "unexpected call" >&2; exit 9 ;;
esac
`;
    writeFileSync(join(dir, 'gh'), gh);
    chmodSync(join(dir, 'gh'), 0o700);
    const r = spawnSync('bash', ['-c', runBlock(readFileSync(WORKFLOW, 'utf8'))], {
      encoding: 'utf8',
      timeout: 20000,
      env: { PATH: `${dir}:/usr/bin:/bin`, TMPDIR: dir, REPO: c.repo ?? 'owner/name', SHA: c.sha ?? B },
    });
    const calls = existsSync(log) ? readFileSync(log, 'utf8').trim().split('\n').filter(Boolean) : [];
    return { code: r.status, out: `${r.stdout}${r.stderr}`, calls };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const writes = (calls) => calls.filter((x) => /-X (POST|PATCH)/.test(x));

test('the workflow grants write access in one job only and uses no action', () => {
  const y = readFileSync(WORKFLOW, 'utf8');
  assert.match(y, /^permissions: \{\}$/m, 'nothing is granted at the top level');
  assert.equal((y.match(/contents: write/g) || []).length, 1);
  assert.ok(!/^\s*-?\s*uses:/m.test(y), 'no action is used');
  assert.ok(!/run:[^\n]*\$\{\{/.test(y) && !/^\s{10,}.*\$\{\{/m.test(runBlock(y)), 'no value is pasted into the script');
  assert.match(y, /if: github\.ref == 'refs\/heads\/main'/);
});

test('a missing branch is created at the pushed commit', () => {
  const r = run({ ref: 'missing' });
  assert.equal(r.code, 0, r.out);
  assert.deepEqual(writes(r.calls).length, 1);
  assert.match(writes(r.calls)[0], new RegExp(`-X POST repos/owner/name/git/refs -f ref=refs/heads/site-live -f sha=${B}`));
});

test('a branch that is behind the pushed commit moves forward without force', () => {
  const r = run({ ref: A, compare: 'ahead' });
  assert.equal(r.code, 0, r.out);
  assert.ok(r.calls.some((x) => x.includes(`compare/${A}...${B}`)));
  assert.equal(writes(r.calls).length, 1);
  assert.match(writes(r.calls)[0], new RegExp(`-X PATCH repos/owner/name/git/refs/heads/site-live -f sha=${B} -F force=false`));
});

test('nothing is written when the branch already holds the commit', () => {
  for (const compare of ['identical', 'behind']) {
    const r = run({ ref: A, compare });
    assert.equal(r.code, 0, r.out);
    assert.equal(writes(r.calls).length, 0, compare);
  }
});

test('a diverged branch is refused and nothing is written', () => {
  for (const compare of ['diverged', '', 'something-new']) {
    const r = run({ ref: A, compare });
    assert.notEqual(r.code, 0, compare);
    assert.equal(writes(r.calls).length, 0, compare);
  }
});

test('a failure other than "not found" never creates the branch', () => {
  const r = run({ ref: 'error' });
  assert.notEqual(r.code, 0);
  assert.equal(writes(r.calls).length, 0);
});

test('an unexpected answer for the branch is refused', () => {
  const r = run({ ref: 'not-a-commit-id', compare: 'ahead' });
  assert.notEqual(r.code, 0);
  assert.equal(writes(r.calls).length, 0);
});

test('a commit id or repository name of the wrong shape is refused before any call', () => {
  for (const c of [{ sha: 'main' }, { sha: `${B};id` }, { sha: B.toUpperCase() }, { repo: 'owner/name/x' }, { repo: '../x' }, { repo: 'owner name/x' }]) {
    const r = run({ ref: A, compare: 'ahead', ...c });
    assert.notEqual(r.code, 0, JSON.stringify(c));
    assert.equal(r.calls.length, 0, JSON.stringify(c));
  }
});

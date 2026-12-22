#!/usr/bin/env node
/**
 * File: site/tools/check-labs.mjs
 * Purpose: Command that checks every Visual Lab spec of this site (see site/tools/labs.mjs for the rules):
 *          the spec's shape, its worked examples, that each slider and case changes the result, that the
 *          generated scene files are current, and that each cited source file and name exists in this
 *          repository. It can also rewrite the generated scene files.
 * Synopsis: node site/tools/check-labs.mjs [--strict] [--write] [--json] [--only <lab id>]
 *          --only checks (and with --write, writes) one lab, for use while a spec is being written.
 * Inputs:  command-line flags (allow-listed below); files of this repository.
 * Outputs: a report on standard output. Exit code 0 = no problems, 1 = problems found, 2 = wrong usage.
 * Privileges: none. Reads the repository; with --write it writes only under site/assets/lab/.
 * Security: flags are matched against a fixed list and anything else is refused (CWE-20). The value of --only
 *           must be a plain lab id, so it can never name a path (CWE-22). No network use, no shell commands.
 *           Problem text never includes file contents (CWE-209).
 */

import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkLabs, writeWrappers } from './labs.mjs';

const TOOLS_DIR = dirname(fileURLToPath(import.meta.url));
const SITE_DIR = join(TOOLS_DIR, '..');
const REPO_DIR = join(SITE_DIR, '..');

// SECURITY: allow-list of flags; an unknown flag stops the run instead of being ignored.
const FLAGS = new Set(['--strict', '--write', '--json']);
// SECURITY: the same rule labs.mjs uses for spec file names. A lab id can hold no slash and no dot (CWE-22).
const LAB_ID = /^[a-z][a-z0-9-]{1,62}[a-z0-9]$/;
const USAGE = 'usage: node site/tools/check-labs.mjs [--strict] [--write] [--json] [--only <lab id>]';
const args = [];
let only = null;
const argv = process.argv.slice(2);
for (let i = 0; i < argv.length; i++) {
  const a = argv[i];
  if (a === '--only') {
    const value = argv[++i];
    if (only !== null || typeof value !== 'string' || !LAB_ID.test(value)) { console.error(USAGE); process.exit(2); }
    only = value;
  } else if (FLAGS.has(a)) {
    args.push(a);
  } else {
    console.error(USAGE);
    process.exit(2);
  }
}
// --strict speaks about the whole site, so it cannot be combined with a one-lab run.
if (only !== null && args.includes('--strict')) { console.error(USAGE); process.exit(2); }

// --write refreshes the generated scene files first, so the check that follows sees the result.
const written = args.includes('--write') ? writeWrappers(SITE_DIR, only) : 0;
const result = await checkLabs({ siteDir: SITE_DIR, repoDir: REPO_DIR, strict: args.includes('--strict'), only });

if (args.includes('--json')) {
  console.log(JSON.stringify({ ...result, written }, null, 2));
} else {
  for (const p of result.problems) console.log(`lab ${p.lab}: ${p.message}`);
  if (written) console.log(`wrote ${written} scene file(s)`);
  if (only !== null) console.log(`check-labs: lab ${only}, ${result.converted.includes(only) ? 'spec found' : 'no spec file'}, ${result.problems.length} problem(s)`);
  else console.log(`check-labs: ${result.converted.length} lab(s) with a spec, ${result.legacy.length} still on an old engine, ${result.problems.length} problem(s)`);
}
process.exit(result.problems.length ? 1 : 0);

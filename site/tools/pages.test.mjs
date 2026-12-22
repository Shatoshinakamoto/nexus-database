/**
 * File: site/tools/pages.test.mjs
 * Purpose: Tests of the hand-written pages of the documentation site: the page header, the links a page may use, the
 *          generators that read the source code, and the text rules. Most tests give hostile or wrong input and expect
 *          a refusal, because a page that quietly loses a check would publish a wrong command or number.
 * Run:     node --test site/tools/pages.test.mjs   (after `npm ci --ignore-scripts` in site/tools)
 * Inputs:  the sources of this repository (read only) and page texts written here. No network, no files written.
 * Security controls under test: CWE-22, CWE-59 (paths), CWE-79, CWE-601 (links and text), CWE-117 (mark files),
 *          CWE-200, CWE-798 (private names, addresses, keys), CWE-754 (fail closed), CWE-1321 (generator names).
 * Dependencies: Node.js test runner; the packages pinned in site/tools/package-lock.json.
 */
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { bodyTools, findConst, lessonTools, makeGenerators, storeTools, usageEntries } from './lib/gen.mjs';
import { diagramProblems, knownCommands, textProblems } from './lib/page-checks.mjs';
import { documentMap, makePageRenderer, parsePage } from './lib/pages.mjs';

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const DOCS = documentMap(REPO);
const read = (f) => readFileSync(join(REPO, f), 'utf8');

/** Renders one page text with the real documents and generators. */
function render(body, meta = {}) {
  const pages = [];
  const gen = makeGenerators({ repoDir: REPO, repoUrl: 'https://example.com/r', docs: DOCS, docTitle: (s) => s, pages, credits: () => '' });
  const page = { file: 'learn/t.page', url: 'learn/t.html', body, meta };
  return makePageRenderer({ repoDir: REPO, repoUrl: 'https://example.com/r', docs: DOCS, docTitle: (s) => s, facts: { 'docs.count': 7 }, diagrams: new Map(),
    byUrl: new Map([['lab/nxdb-wear-budget.html', { title: 'Wear' }]]), failedDiagrams: new Set(), gen })(page).html;
}
const H = '# T\n\n';

test('a page header is required, closed, and holds only known keys', () => {
  assert.equal(parsePage('---\ntitle: A\ndescription: B\n---\nx', 'p').meta.title, 'A');
  assert.throws(() => parsePage('# no header', 'p'), /needs a header/);
  assert.throws(() => parsePage('---\ntitle: A\n', 'p'), /needs a header/);
  assert.throws(() => parsePage('---\ntitel: A\n---\n', 'p'), /unknown header line/);
  assert.throws(() => parsePage('---\ntitle: A\ntitle: B\n---\n', 'p'), /twice/);
  assert.throws(() => parsePage('---\ntitle: A\n---\n', 'p'), /description/);
  assert.throws(() => parsePage('---\ntitle: A\ndescription: B\nstatus: perfect\n---\n', 'p'), /status/);
  assert.throws(() => parsePage('---\ntitle: A\ndescription: B\norder: first\n---\n', 'p'), /order/);
});

test('links stay inside the repository, the site and the allowed schemes', () => {
  assert.match(render(`${H}[a](repo:crates/nxdb/src/wear.rs)`), /blob\/main\/crates\/nxdb\/src\/wear\.rs/);
  assert.match(render(`${H}[a](doc:docs/features/router.md)`), /reference\/features\/router\.html/);
  for (const bad of ['repo:../secret', 'repo:crates/../../x', 'repo:crates/none.rs', 'doc:docs/none.md', 'http://example.com/', '//example.com/', 'ftp://x/']) {
    assert.throws(() => render(`${H}[a](${bad})`), /learn\/t\.page/, bad);
  }
  // The Markdown library itself refuses this scheme and prints the text; it must never become a link.
  assert.doesNotMatch(render(`${H}[a](javascript:alert(1))`), /href="javascript/i);
});

test('an unknown fact, lab or generator stops the build', () => {
  assert.match(render(`${H}{{docs.count}} documents`), /7 documents/);
  assert.throws(() => render(`${H}{{docs.made_up}}`), /unknown fact/);
  assert.throws(() => render(`${H}{{constructor}}`), /unknown fact/);
  assert.match(render(H, { lab: 'nxdb-wear-budget' }), /See it move: Wear/);
  assert.throws(() => render(H, { lab: 'nothing' }), /lab not found/);
  assert.throws(() => render(`${H}\`\`\`gen toString\n\`\`\``), /unknown generator/);
  assert.throws(() => render('no title'), /exactly one/);
});

test('generators read only plain files in the allowed folders', () => {
  for (const file of ['../etc/passwd', 'crates/../../x.rs', 'Cargo.toml', '/etc/passwd', 'site/tools/build.mjs']) {
    assert.throws(() => render(`${H}\`\`\`gen consts names=A file=${file}\n\`\`\``), /file not allowed/, file);
  }
  for (const path of ['site/examples/../tools/build.mjs', 'site/tools/build.mjs', '.env', 'crates/nxdb/Cargo.toml']) {
    assert.throws(() => render(`${H}\`\`\`gen source path=${path}\n\`\`\``), /not allowed/, path);
  }
  assert.throws(() => render(`${H}\`\`\`gen docs dir=docs/../crates\n\`\`\``), /docs needs dir/);
});

test('a constant, a command and a measured figure must exist', () => {
  assert.match(render(`${H}\`\`\`gen consts names=MAX_CARD_BYTES file=crates/nxdb/src/safeguards.rs\n\`\`\``), /MAX_CARD_BYTES/);
  assert.throws(() => render(`${H}\`\`\`gen consts names=NOT_THERE file=crates/nxdb/src/safeguards.rs\n\`\`\``), /not found/);
  assert.match(render(`${H}\`\`\`gen cli prefix="nxdb compose"\n\`\`\``), /nxdb compose/);
  assert.throws(() => render(`${H}\`\`\`gen cli prefix="nxdb frobnicate"\n\`\`\``), /no command starts with/);
  const line = (find) => `${H}\`\`\`gen measured head="What|Result"\nbuild time | 20 s || ${find} || docs/research/nxdb34-vs-catdb.md\n\`\`\``;
  assert.match(render(line('240,942')), /nxdb34-vs-catdb/);
  assert.throws(() => render(line('a figure nobody measured')), /correct the page or the study/);
});

test('the parsers find the commands and tools that are in the sources', () => {
  const cli = usageEntries(read('crates/nxdb/src/bin/nxdb.rs'));
  assert.ok(cli.some((e) => e.cmd.startsWith('nxdb store build')) && cli.every((e) => e.text.startsWith('nxdb ')));
  const store = storeTools(read('crates/nxdb/src/mcp.rs'));
  assert.ok(store.some((t) => t.write) && store.some((t) => !t.write) && store.every((t) => t.description.length > 10));
  const names = [...store, ...bodyTools(read('crates/nxdb/src/mcp_body.rs')), ...lessonTools(read('crates/nxdb/src/mcp_lessons.rs'))].map((t) => t.name);
  assert.equal(new Set(names).size, names.length, 'a tool name appears twice');
  assert.deepEqual(findConst('/// Most rows.\n/// Per call.\npub const ROWS: usize = 5;\n', 'ROWS'), { name: 'ROWS', value: '5', doc: 'Most rows. Per call.', line: 3 });
  assert.equal(findConst('const A: u8 = 1;', 'B'), null);
  assert.throws(() => usageEntries('nothing'), /help text/);
});

test('the text rules refuse what must not be published', () => {
  const known = knownCommands(REPO);
  const problems = (body, file = 'tutorials/x.page') => textProblems({ file, body: `:::plain\n:::\n:::honest\n:::\n${body}`, meta: { title: 'A', description: 'B' } }, known).join('; ');
  assert.equal(problems('```sh\nnxdb compose my-store "why --not a flag" --budget 256 | tee out.txt\n```'), '');
  assert.match(problems('`nxdb frobnicate x`'), /command does not exist: nxdb frobnicate/);
  assert.match(problems('```sh\nnxdb compose a "b" \\\n  --budgets 3\n```'), /flag does not exist: --budgets/);
  assert.match(problems('a — b'), /long dash/);
  assert.match(problems('guaranteed safe'), /promises too much/);
  assert.match(problems('this is FIPS certified'), /compliance claim/);
  assert.match(problems('server at 10.1.2.3'), /network address/);
  assert.equal(problems('server at 127.0.0.1 or 192.0.2.7'), '');
  assert.match(problems(`token: ${'a1'.repeat(20)}`), /real token or key/);
  assert.equal(problems('token: PLACEHOLDER-TOKEN-OF-AT-LEAST-32-CHARACTERS'), '');
  assert.match(problems(['nexus', 'p2p', 'private'].join('-')), /private repository/);
  assert.match(problems('x', 'learn/x.page'), /no status.*no source file/);
  assert.match(textProblems({ file: 'learn/x.page', body: 'x', meta: { title: 'A', description: 'B' } }, known).join(';'), /plain.*honest/);
});

test('a diagram that was not drawn is reported, with the text of the mark file cleaned', () => {
  const dir = mkdtempSync(join(tmpdir(), 'nxdb-pages-'));
  try {
    assert.deepEqual(diagramProblems(dir), []);
    mkdirSync(join(dir, 'diagrams'));
    writeFileSync(join(dir, 'diagrams', `${'a'.repeat(16)}.failed`), `Parse \u001b[31merror\n${'x'.repeat(900)}\nthird line`);
    writeFileSync(join(dir, 'diagrams', 'note.failed'), 'ignored: not a diagram name');
    const [p, ...rest] = diagramProblems(dir);
    assert.equal(rest.length, 0);
    assert.ok(p.msg.length < 330 && !/\u001b|third/.test(p.msg));
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

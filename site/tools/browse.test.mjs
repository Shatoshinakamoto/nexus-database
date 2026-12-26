/**
 * File: site/tools/browse.test.mjs
 * Purpose: Tests of the browser check (browse.mjs) and of the local site server it uses (serve.mjs). The browser test
 *          builds a tiny site with one planted fault of each kind and expects exactly those faults.
 *          This file is byte-identical in the four NEXUS documentation sites.
 *
 * Inputs:  the two tools and a temporary folder. Outputs: test results. Nothing leaves this computer.
 * Security: the server tests send hostile paths (CWE-22) and check the redirect rule (CWE-601) and the headers; the
 *          argument tests send values outside the allow-lists (CWE-20); the text test covers CWE-117. One test follows
 *          every old address of this site's own vercel.json to a page that exists.
 * Dependencies: Node standard library. The browser test needs Playwright and is skipped, with a message, without it.
 * Run: node --test site/tools/browse.test.mjs
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { request } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { browse, listPages, parseArgs, pick, tidy } from './browse.mjs';
import { destination, siteServer, slashStep, sourcePattern } from './serve.mjs';

/** Write a small site into a new temporary folder and return its path. */
function makeSite(files) {
  const site = mkdtempSync(join(tmpdir(), 'nexus-browse-'));
  const all = {
    'vercel.json': JSON.stringify({
      trailingSlash: true,
      redirects: [{ source: '/old/:path*', destination: '/:path*' }, { source: '/old/:path+/', destination: '/:path+/' }, { source: '/wiki(\\.html|/)?', destination: '/reference/' }],
      headers: [{ source: '/(.*)', headers: [{ key: 'X-Frame-Options', value: 'DENY' }, { key: 'Strict-Transport-Security', value: 'max-age=1' }, { key: 'Content-Security-Policy', value: "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src * data:" }] }],
    }),
    '.vercelignore': '# comment\ntools\nREADME.md\ndiagrams/*.failed\n',
    ...files,
  };
  for (const [name, text] of Object.entries(all)) { mkdirSync(dirname(join(site, name)), { recursive: true }); writeFileSync(join(site, name), text); }
  return site;
}

/** Ask the server for one raw path, without the clean-up a normal client does to "..". */
function ask(port, path, method = 'GET') {
  return new Promise((ok, no) => {
    const r = request({ host: '127.0.0.1', port, path, method }, (res) => { let body = ''; res.on('data', (d) => { body += d; }); res.on('end', () => ok({ status: res.statusCode, headers: res.headers, body })); });
    r.on('error', no); r.end();
  });
}

test('arguments: the good ones are read, the others are refused', () => {
  assert.deepEqual(parseArgs([]), { only: [], sizes: ['desktop', 'phone'], shots: '', live: '', json: false });
  assert.deepEqual(parseArgs(['--only', 'lab/,learn/credits.html', '--size', 'phone', '--live', 'p2p', '--json']), { only: ['lab/', 'learn/credits.html'], sizes: ['phone'], shots: '', live: 'p2p', json: true });
  for (const bad of [['--only'], ['--only', '../secret'], ['--only', '/etc/passwd'], ['--only', 'a/../../b'], ['--only', 'https://example.com/'], ['--size', 'watch'], ['--live', 'https://example.com'], ['--live', '--json'], ['--port', '1'], ['lab/']]) {
    assert.throws(() => parseArgs(bad), undefined, bad.join(' '));
  }
});

test('text from a page cannot steer the terminal', () => {
  assert.equal(tidy('a\u001b[31mred\nnext\u0007'), 'a [31mred next');
  assert.equal(tidy('x'.repeat(300)).length, 203);
});

test('redirect rules of vercel.json', () => {
  const go = (source, to, path) => { const m = sourcePattern(source).exec(path); return m && destination(to, m); };
  assert.equal(go('/site/:path*', '/:path*', '/site/a/b.html'), '/a/b.html');
  assert.equal(go('/site/:path*', '/:path*', '/site'), '/');
  assert.equal(go('/site/:path*', '/:path*', '/sitemap.xml'), null);
  assert.equal(go('/(api|examples)\\.html', '/$1/', '/api.html'), '/api/');
  assert.equal(go('/u/:id/x', '/v/:id', '/u/7/x'), '/v/7');
  assert.equal(go('/site/:path+/', '/:path+/', '/site/a/b/'), '/a/b/');
  // Strict, as on Vercel: no match with a slash at the end, with nothing for ":path+", or with an empty folder name.
  assert.equal(go('/site/:path*', '/:path*', '/site/a/'), null);
  assert.equal(go('/site/:path+/', '/:path+/', '/site/'), null);
  assert.equal(go('/site/:path*', '/:path*', '/site//evil.example/x'), null);
  assert.equal(go('/site/(.*)', '/$1', '/site//evil.example/x'), '/evil.example/x', 'never to another server (CWE-601)');
});

test('the slash step comes first, as on Vercel', () => {
  assert.equal(slashStep('/wiki'), '/wiki/');
  assert.equal(slashStep('/a/b'), '/a/b/');
  assert.equal(slashStep('/lab.html/'), '/lab.html');
  for (const same of ['/', '/wiki/', '/a/b.html', '//evil.example', '//evil.example/x', '/.well-known/x']) assert.equal(slashStep(same), null, same);
});

/**
 * Example addresses for one `source` of vercel.json: every choice of a bracket, and one path for a named part.
 * @param {string} source
 * @param {string} folder  a folder of the site that has a page
 * @returns {string[]}
 */
function samples(source, folder) {
  const m = /\/:\w+([*+])|\(([^()]*)\)(\?)?/.exec(source);
  if (!m) return [source.replace(/\\/g, '')];
  const choices = m[1] ? [...(m[1] === '*' ? [''] : []), '/index.html', `/${folder}`] : [...(m[3] ? [''] : []), ...(m[2] === '.*' ? ['x'] : m[2].replace(/\\/g, '').split('|'))];
  const fits = m[1] === '+' ? [`/${folder}`] : choices;        // "/:path+/" is the rule for folders
  return samples(source.slice(m.index + m[0].length), folder).flatMap((rest) => fits.map((c) => source.slice(0, m.index).replace(/\\/g, '') + c + rest));
}

test('every old address in vercel.json of this site ends at a page', async (t) => {
  const site = resolve(dirname(fileURLToPath(import.meta.url)), '..');
  const rules = JSON.parse(readFileSync(join(site, 'vercel.json'), 'utf8')).redirects;
  const folder = readdirSync(site).filter((d) => !['tools', 'content'].includes(d)).find((d) => existsSync(join(site, d, 'index.html')));
  const server = siteServer(site); await new Promise((ok) => { server.listen(0, '127.0.0.1', ok); });
  t.after(() => server.close());
  const { port } = server.address();
  const all = rules.flatMap((r) => samples(r.source, folder));
  assert.ok(all.length > rules.length, 'the rules give examples with and without .html');
  for (const from of all) {
    let at = from; let r;
    for (let hop = 0; hop < 5; hop += 1) { r = await ask(port, at); if (r.status < 300 || r.status > 399) break; at = r.headers.location; }
    assert.equal(r.status, 200, `${from} ends at ${at} with ${r.status}`);
  }
});

test('every address in the site map of this site answers as it stands', () => {
  // Vercel sends an address without an ending to the folder of that name, so ".../lab/x" is "not found" where "lab/x.html" is
  // the page. Until 2026-12-26 two of the four sites listed all their pages that way.
  const site = resolve(dirname(fileURLToPath(import.meta.url)), '..');
  const paths = [...readFileSync(join(site, 'sitemap.xml'), 'utf8').matchAll(/<loc>([^<]+)<\/loc>/g)].map((m) => new URL(m[1]).pathname);
  assert.ok(paths.length > 20, 'the site map lists the pages');
  const wrong = paths.filter((p) => slashStep(p) !== null || !existsSync(join(site, p.endsWith('/') ? `${p}index.html` : p)));
  assert.deepEqual(wrong.slice(0, 5), [], `${wrong.length} address(es) of the site map do not lead to a page`);
});

test('the title and the description of every page are filled in', () => {
  const site = resolve(dirname(fileURLToPath(import.meta.url)), '..');
  const wrong = [];
  for (const page of listPages(site)) {
    const html = readFileSync(join(site, page), 'utf8');
    const head = html.slice(0, html.indexOf('</head>'));
    const words = [/<title>([^<]*)<\/title>/.exec(head)?.[1] ?? '', /<meta name="description" content="([^"]*)"/.exec(head)?.[1] ?? '-'];
    // "{{" is a fact that nobody filled in; a text that begins with a quotation mark and ends with one kept the marks of its source.
    if (words.some((w) => !w.trim() || w.includes('{{') || /^(&quot;|").*(&quot;|")$/.test(w))) wrong.push(page);
  }
  assert.deepEqual(wrong.slice(0, 5), [], `${wrong.length} page(s) with a head that is not filled in`);
});

test('the server gives pages with their headers and nothing outside the site', async (t) => {
  const site = makeSite({ 'index.html': 'home', 'learn/index.html': 'learn', 'tools/build.mjs': 'secret', 'content/a.page': 'secret', '.env': 'secret', 'README.md': 'secret', 'diagrams/x.failed': 'secret', 'diagrams/x.svg': '<svg/>' });
  const server = siteServer(site); await new Promise((ok) => { server.listen(0, '127.0.0.1', ok); });
  t.after(() => { server.close(); rmSync(site, { recursive: true }); });
  const { port } = server.address();
  const home = await ask(port, '/');
  assert.equal(home.status, 200); assert.equal(home.body, 'home');
  assert.equal(home.headers['x-frame-options'], 'DENY'); assert.equal(home.headers['cache-control'], 'no-store');
  assert.equal(home.headers['strict-transport-security'], undefined);
  assert.equal((await ask(port, '/learn')).headers.location, '/learn/');
  assert.equal((await ask(port, '/wiki')).headers.location, '/wiki/');
  assert.equal((await ask(port, '/wiki/')).headers.location, '/reference/');
  assert.equal((await ask(port, '/wiki.html')).headers.location, '/reference/');
  assert.equal((await ask(port, '/old/learn/')).headers.location, '/learn/');
  assert.equal((await ask(port, '/', 'POST')).status, 405);
  assert.equal((await ask(port, '/diagrams/x.svg')).status, 200);
  for (const path of ['/tools/build.mjs', '/content/a.page', '/.env', '/README.md', '/diagrams/x.failed', '/../../../../etc/passwd', '/%2e%2e/%2e%2e/etc/passwd', '/learn/..%2f..%2f..%2fetc%2fpasswd', '/index.html%00.js', '/%zz', '/learn/%2e%2e/tools/build.mjs']) {
    let r = await ask(port, path);
    if (r.status === 308) r = await ask(port, r.headers.location);        // only the slash step
    assert.ok(r.status === 404 || r.status === 400, `${path} answered ${r.status}`);
    assert.ok(!r.body.includes('secret') && !r.body.includes('root:'), path);
  }
});

test('the list of pages leaves out build inputs, and --only picks from it', (t) => {
  const site = makeSite({ 'index.html': '', 'lab/a.html': '', 'lab/index.html': '', 'learn/credits.html': '', 'tools/x.html': '', 'content/y.html': '', '.hidden/z.html': '' });
  t.after(() => rmSync(site, { recursive: true }));
  const pages = listPages(site);
  assert.deepEqual(pages, ['index.html', 'lab/a.html', 'lab/index.html', 'learn/credits.html']);
  assert.deepEqual(pick(pages, ['lab/']), ['lab/a.html', 'lab/index.html']);
  assert.deepEqual(pick(pages, ['learn/credits', 'index.html']), ['index.html', 'learn/credits.html']);
  assert.deepEqual(pick(pages, ['nowhere/']), []);
});

test('the browser check finds each planted fault and nothing on a good page', async (t) => {
  const page = (body, title = 'T') => `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${title}</title></head><body><main>${body}</main></body></html>`;
  const pixel = 'data:image/gif;base64,R0lGODlhAQABAAAAACH5BAEKAAEALAAAAAABAAEAAAICTAEAOw==';
  const site = makeSite({
    'good.html': page(`<h1>Good</h1><p>Text with <code>**code**</code> and <code>$$</code>.</p><img src="${pixel}" alt="one dot"><div style="overflow-x:auto"><div style="width:3000px">wide in its own box</div></div>`),
    'wide.html': page('<h1>Wide</h1><div style="width:3000px">too wide</div>'),
    'picture.html': page('<h1>Picture</h1><img src="none.png" alt="x"><img src="' + pixel + '">'),
    'marks.html': page('<h1>Marks</h1><p>This is **not bold** here.</p><p>:::plain</p>'),
    'heads.html': page('<h2>No main heading</h2>', ''),
    'outside.html': page('<h1>Outside</h1><img src="http://example.com/a.png" alt="x">'),
    'script.html': page('<h1>Script</h1><script src="bad.js"></script>'), 'bad.js': 'throw new Error("planted");',
    'examples/apps/a/index.html': page('<h1>App</h1><script src="a.js"></script>'), 'examples/apps/a/a.js': 'fetch("http://127.0.0.1:9/v1/models").catch(() => {});',
  });
  t.after(() => rmSync(site, { recursive: true }));
  let r;
  try { r = await browse({ site, sizes: ['phone'] }); } catch (err) { if (/Playwright was not found|browser did not start/.test(err.message)) { t.skip(err.message); return; } throw err; }
  const of = (name) => r.problems.filter((p) => p.page === name).map((p) => p.kind);
  assert.equal(r.pages, 8); assert.equal(r.views, 8);
  assert.deepEqual(of('good.html'), []);
  assert.deepEqual(of('wide.html'), ['wide']);
  assert.ok(of('picture.html').filter((k) => k === 'picture').length === 2 && of('picture.html').includes('request'));
  assert.deepEqual(of('marks.html'), ['marks', 'marks']);
  assert.deepEqual(of('heads.html'), ['page', 'page']);
  assert.ok(of('outside.html').includes('outside'));
  assert.match(r.problems.find((p) => p.page === 'script.html').msg, /planted/);
  // An example app may ask the reader's own engine. That fetch is blocked by the policy of this test site, which is a console message, not an "outside" one.
  assert.ok(!of('examples/apps/a/index.html').includes('outside'));
});

/**
 * File: site/tools/ecosystem.mjs
 * Purpose: One shared description of the public NEXUS documentation sites and
 *          the markup every site uses to point at the others: the project bar
 *          at the top of each page, the "NEXUS Ecosystem" footer column, the
 *          home-page cards and table, and the credits table. It also holds the
 *          check that keeps those cross-site links from going stale.
 *
 *          This file and `ecosystem.json` are IDENTICAL in the four repositories
 *          that publish a site (nexus-engine, nexus-database, nexus-p2p-network,
 *          nexus-p2p-ide). Change them in one repository, copy them to the other
 *          three, and rebuild each site. `docs/files/site-ecosystem.md` in each
 *          repository explains every entry.
 *
 * Inputs:  `ecosystem.json` next to this file (committed, reviewed data) and,
 *          for the check, the built HTML files of one site (read only).
 * Outputs: HTML strings for the site builders; a list of problems for the
 *          checkers. Nothing is fetched from the network here (the optional
 *          live check is in `check-ecosystem.mjs`).
 *
 * Trust boundary: the manifest is repository data, but it ends up as links on
 *          public pages, so it is validated like untrusted input before use.
 *
 * Security controls:
 *   - CWE-20: strict validation of the manifest. Unknown keys are refused, ids
 *     and path keys are allow-listed patterns, text has length caps.
 *   - CWE-601 / CWE-918: every URL must be https and its host must be on a
 *     fixed allow-list (the four site hosts and github.com), so a bad edit
 *     cannot turn the shared footer into a link to an arbitrary origin.
 *   - CWE-22: paths are relative, lower-case, without `..`, `//`, `?` or `#`.
 *   - CWE-79: every value written into markup goes through `esc` / `escAttr`.
 *   - CWE-200: `hidePrivate` replaces the name of a private NEXUS repository, and
 *     the paths written after it, in every page the builders write; the check
 *     reports a page where one is left.
 *   - CWE-200: `unlinkUnlisted` takes the link off the name of any other repository
 *     of this account in a repository document that becomes a reference page.
 *   - CWE-200: only public repositories may be listed. The manifest has no
 *     field for a private repository, and the check refuses any link to a repository that is not on the public allow-list.
 *
 * Dependencies: Node standard library only.
 */

import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));

/** Hosts a documentation site may be served from. SECURITY: allow-list (CWE-601). */
const DOCS_HOSTS = new Set([
  'nexus-engine-docs-sigma.vercel.app',
  'nexus-database-docs.vercel.app',
  'p2p-ai-docs.vercel.app',
  'nexus-p2p-ide-docs.vercel.app',
]);
/** The only host a source link may point at. */
const REPO_HOST = 'github.com';
/** The only GitHub account the listed repositories may belong to. */
const REPO_OWNER = 'Shatoshinakamoto';
/**
 * The only repositories of that account a public page may link to (lower case).
 * SECURITY: an allow-list, not a deny-list (CWE-183, NIST AC-3): a repository
 * that is private, renamed or not yet reviewed for publication is refused by
 * default, and no private repository has to be named in public code (CWE-200).
 * To add one: confirm it is public, add its name here in all four copies of
 * this file, and add a row to docs/files/site-ecosystem.md.
 */
export const PUBLIC_REPOS = new Set([
  'nexus-engine', 'nexus-database', 'nexus-p2p-network', 'nexus-p2p-ide',
  'artex', '9router-nexus', 'ledger-sqlite',
]);

const PATH_KEYS = new Set(['lab', 'guides', 'tutorials', 'examples', 'api', 'reference', 'benchmarks', 'tests', 'roadmap', 'gallery', 'credits']);
const SITE_KEYS = new Set(['id', 'name', 'short', 'kicker', 'summary', 'docs', 'repo', 'licence', 'paths']);
const TOP_KEYS = new Set(['format', 'updated', 'sites']);

/** Words shown for each kind of deep link. */
const PATH_LABELS = {
  lab: 'Visual lab', guides: 'Guides', tutorials: 'Tutorials', examples: 'Examples', api: 'API', reference: 'Reference',
  benchmarks: 'Benchmarks', tests: 'Test history', roadmap: 'Roadmap', gallery: 'Screenshots', credits: 'Credits',
};

/**
 * Escape text for an HTML text node.
 * @param {unknown} s value to print
 * @returns {string} text safe between tags
 * Security: prevents markup injection from manifest text (CWE-79).
 */
export const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

/**
 * Escape text for a double-quoted HTML attribute.
 * @param {unknown} s value to print
 * @returns {string} text safe inside `"..."`
 * Security: prevents attribute break-out (CWE-79).
 */
export const escAttr = (s) => esc(s).replace(/"/g, '&quot;');

/**
 * Throw with a fixed prefix. Build tools stop on a bad manifest instead of
 * publishing half-checked links (fail closed).
 * @param {string} msg what is wrong
 */
function bad(msg) {
  throw new Error(`ecosystem.json: ${msg}`);
}

/**
 * Check one short text field.
 * @param {unknown} v value from the manifest
 * @param {string} what field name for the error text
 * @param {number} max largest length allowed
 * @returns {string} the value
 */
function text(v, what, max) {
  if (typeof v !== 'string' || !v.trim() || v.length > max) bad(`${what} must be text of 1..${max} characters`);
  // SECURITY: control characters would break the one-line records the check prints (CWE-117).
  if (/[\u0000-\u001f\u007f]/.test(v)) bad(`${what} contains a control character`);
  return v;
}

/**
 * Check an https URL against a host allow-list.
 * @param {unknown} v value from the manifest
 * @param {string} what field name for the error text
 * @param {(u: URL) => boolean} allowed host and path rule
 * @returns {string} the normalised URL
 * Security: https only, no credentials, no port, no query, no fragment (CWE-601, CWE-918).
 */
function httpsUrl(v, what, allowed) {
  let u;
  try { u = new URL(text(v, what, 200)); } catch { bad(`${what} is not a URL`); }
  if (u.protocol !== 'https:' || u.username || u.password || u.port || u.search || u.hash) bad(`${what} must be a plain https URL`);
  if (!allowed(u)) bad(`${what} points at a host or path that is not allowed`);
  return u.href;
}

/**
 * Read and validate the manifest.
 * @param {string} [file] path of the manifest (default: next to this module)
 * @returns {{format: string, updated: string, sites: Array<object>}} validated data
 * @throws {Error} when anything is missing, unknown or out of range
 * Security: see the file header; this is the single gate for all manifest data.
 */
export function loadEcosystem(file = join(HERE, 'ecosystem.json')) {
  // SECURITY: size cap before parsing (CWE-400). The real file is under 4 KB.
  if (statSync(file).size > 64 * 1024) bad('file is larger than 64 KB');
  let data;
  try { data = JSON.parse(readFileSync(file, 'utf8')); } catch { bad('not valid JSON'); }
  if (!data || typeof data !== 'object' || Array.isArray(data)) bad('top level must be an object');
  for (const k of Object.keys(data)) if (!TOP_KEYS.has(k)) bad(`unknown key "${k}"`);
  if (data.format !== 'nexus-ecosystem-v1') bad('format must be nexus-ecosystem-v1');
  if (!/^\d{4}-\d{2}-\d{2}$/.test(String(data.updated))) bad('updated must be a date (YYYY-MM-DD)');
  if (!Array.isArray(data.sites) || data.sites.length < 2 || data.sites.length > 12) bad('sites must list 2..12 sites');
  const ids = new Set();
  const sites = data.sites.map((s, i) => {
    if (!s || typeof s !== 'object' || Array.isArray(s)) bad(`sites[${i}] must be an object`);
    for (const k of Object.keys(s)) if (!SITE_KEYS.has(k)) bad(`sites[${i}] has unknown key "${k}"`);
    if (!/^[a-z][a-z0-9]{1,15}$/.test(String(s.id))) bad(`sites[${i}].id must be a short lower-case word`);
    if (ids.has(s.id)) bad(`site id "${s.id}" is listed twice`);
    ids.add(s.id);
    const docs = httpsUrl(s.docs, `${s.id}.docs`, (u) => DOCS_HOSTS.has(u.hostname) && u.pathname === '/');
    const repo = httpsUrl(s.repo, `${s.id}.repo`, (u) => {
      const parts = u.pathname.split('/').filter(Boolean);
      // SECURITY: exactly owner/repository, the known owner, and a repository on the public allow-list (CWE-200).
      return u.hostname === REPO_HOST && parts.length === 2 && parts[0] === REPO_OWNER &&
        /^[a-z0-9][a-z0-9._-]{0,60}$/.test(parts[1]) && PUBLIC_REPOS.has(parts[1].toLowerCase());
    });
    if (!s.paths || typeof s.paths !== 'object' || Array.isArray(s.paths)) bad(`${s.id}.paths must be an object`);
    const paths = {};
    for (const [k, v] of Object.entries(s.paths)) {
      if (!PATH_KEYS.has(k)) bad(`${s.id}.paths has unknown key "${k}"`);
      // SECURITY: a relative path inside the site, nothing that can climb out or carry a query (CWE-22).
      if (typeof v !== 'string' || v.length > 120 || !/^[a-z0-9][a-z0-9._/-]*$/.test(v) || v.includes('..') || v.includes('//')) bad(`${s.id}.paths.${k} is not a plain relative path`);
      if (!v.endsWith('/') && !v.endsWith('.html')) bad(`${s.id}.paths.${k} must end with "/" or ".html"`);
      paths[k] = v;
    }
    if (!paths.lab) bad(`${s.id}.paths.lab is required`);
    return {
      id: s.id,
      name: text(s.name, `${s.id}.name`, 40),
      short: text(s.short, `${s.id}.short`, 20),
      kicker: text(s.kicker, `${s.id}.kicker`, 40),
      summary: text(s.summary, `${s.id}.summary`, 260),
      docs,
      repo,
      licence: text(s.licence, `${s.id}.licence`, 40),
      paths,
    };
  });
  return { format: data.format, updated: data.updated, sites };
}

/**
 * Find the site a builder is building.
 * @param {{sites: Array<{id: string}>}} eco validated manifest
 * @param {string} selfId id of this site (`engine`, `database`, `p2p` or `ide`)
 * @returns {object} this site's entry
 * @throws {Error} when the id is not in the manifest
 */
function self(eco, selfId) {
  const me = eco.sites.find((s) => s.id === selfId);
  if (!me) bad(`this site ("${selfId}") is not listed`);
  return me;
}

/** The repository name as shown in tables, e.g. `Shatoshinakamoto/nexus-engine`. */
const repoLabel = (s) => new URL(s.repo).pathname.replace(/^\//, '');
/** The host name as shown in tables. */
const hostLabel = (s) => new URL(s.docs).hostname;
/** A link that leaves this site. `noopener noreferrer` keeps the new page from reaching back (CWE-1022). */
const out = (href, label) => `<a rel="noopener noreferrer" href="${escAttr(href)}">${label}</a>`;

/**
 * The project bar shown above the header of every page: one link per site, the
 * current site marked. This is what makes each site reachable from every page
 * of every other site.
 * @param {object} eco validated manifest
 * @param {string} selfId id of the site being built
 * @param {string} root relative prefix to this site's root (`''`, `'../'`, ...)
 * @returns {string} HTML
 */
export function ecoBar(eco, selfId, root) {
  self(eco, selfId);
  const links = eco.sites.map((s) => (s.id === selfId
    ? `<a class="eco-link is-here" aria-current="true" href="${escAttr(root)}index.html">${esc(s.short)}</a>`
    : `<a class="eco-link" rel="noopener noreferrer" href="${escAttr(s.docs)}">${esc(s.short)}</a>`)).join('');
  return `<nav class="eco" aria-label="NEXUS projects"><div class="eco-in"><span class="eco-h">NEXUS projects</span>${links}</div></nav>`;
}

/**
 * The "NEXUS Ecosystem" footer column: for every other site its documentation,
 * its visual lab and its source repository.
 * @param {object} eco validated manifest
 * @param {string} selfId id of the site being built
 * @returns {string} HTML for one `.foot-col`
 */
export function ecoFooter(eco, selfId) {
  self(eco, selfId);
  const rows = eco.sites.filter((s) => s.id !== selfId).map((s) =>
    `<p class="foot-eco"><b>${esc(s.name)}</b>${out(s.docs, 'Docs')}${out(s.docs + s.paths.lab, 'Visual lab')}${out(s.repo, 'GitHub')}</p>`).join('');
  return `<div class="foot-col foot-col-eco"><p class="foot-h">NEXUS Ecosystem</p>${rows}</div>`;
}

/**
 * Cards for the other sites, for a home page.
 * @param {object} eco validated manifest
 * @param {string} selfId id of the site being built
 * @returns {string} HTML: the cards only (the page adds its own heading and intro)
 */
export function ecoCards(eco, selfId) {
  self(eco, selfId);
  return eco.sites.filter((s) => s.id !== selfId).map((s) =>
    `<a class="card" rel="noopener noreferrer" href="${escAttr(s.docs)}"><span class="card-kicker">${esc(s.kicker)}</span>` +
    `<span class="card-title">${esc(s.name)}</span><span class="card-text">${esc(s.summary)}</span></a>`).join('\n');
}

/**
 * Cards that lead straight to the visual labs of the other sites, for a lab index page.
 * @param {object} eco validated manifest
 * @param {string} selfId id of the site being built
 * @returns {string} HTML
 */
export function ecoLabs(eco, selfId) {
  self(eco, selfId);
  return `<div class="cards">\n${eco.sites.filter((s) => s.id !== selfId).map((s) =>
    `<a class="card" rel="noopener noreferrer" href="${escAttr(s.docs + s.paths.lab)}"><span class="card-kicker">${esc(s.kicker)}</span>` +
    `<span class="card-title">${esc(s.name)}: visual lab</span><span class="card-text">${esc(s.summary)}</span></a>`).join('\n')}\n</div>\n`;
}

/**
 * A table of all sites with deep links: documentation, visual lab, tutorials,
 * roadmap, source and licence. The row of the site being built links locally.
 * @param {object} eco validated manifest
 * @param {string} selfId id of the site being built
 * @param {string} root relative prefix to this site's root
 * @returns {string} HTML table inside `.table-wrap`
 */
export function ecoTable(eco, selfId, root) {
  self(eco, selfId);
  const cell = (s, key) => {
    if (!s.paths[key]) return '<td>—</td>';
    const href = s.id === selfId ? root + (s.paths[key].endsWith('/') ? `${s.paths[key]}index.html` : s.paths[key]) : s.docs + s.paths[key];
    const label = esc(PATH_LABELS[key]);
    return `<td>${s.id === selfId ? `<a href="${escAttr(href)}">${label}</a>` : out(href, label)}</td>`;
  };
  const rows = eco.sites.map((s) => {
    const docs = s.id === selfId ? `<a href="${escAttr(root)}index.html">${esc(hostLabel(s))}</a> (this site)` : out(s.docs, esc(hostLabel(s)));
    return `<tr><td><strong>${esc(s.name)}</strong></td><td>${docs}</td>${cell(s, 'lab')}${cell(s, 'tutorials')}${cell(s, 'roadmap')}` +
      `<td>${out(s.repo, esc(repoLabel(s)))}</td><td>${esc(s.licence)}</td></tr>`;
  }).join('\n');
  return `<div class="table-wrap"><table class="eco-table"><thead><tr><th>Project</th><th>Documentation site</th><th>Visual lab</th><th>Tutorials</th><th>Roadmap</th><th>Source</th><th>Licence</th></tr></thead>\n<tbody>\n${rows}\n</tbody></table></div>`;
}

/**
 * The whole home-page block: cards for the other sites, then the table.
 * @param {object} eco validated manifest
 * @param {string} selfId id of the site being built
 * @param {string} root relative prefix to this site's root
 * @returns {string} HTML
 */
export function ecoHome(eco, selfId, root) {
  return `<div class="cards">\n${ecoCards(eco, selfId)}\n</div>\n${ecoTable(eco, selfId, root)}\n`;
}

/**
 * A table for a credits page: every site, what it is, and where its credits are.
 * @param {object} eco validated manifest
 * @param {string} selfId id of the site being built
 * @param {string} root relative prefix to this site's root
 * @returns {string} HTML table inside `.table-wrap`
 */
export function ecoCredits(eco, selfId, root) {
  self(eco, selfId);
  const rows = eco.sites.map((s) => {
    const local = s.id === selfId;
    const docs = local ? `<a href="${escAttr(root)}index.html">${esc(hostLabel(s))}</a> (this site)` : out(s.docs, esc(hostLabel(s)));
    const creditsHref = local ? root + (s.paths.credits.endsWith('/') ? `${s.paths.credits}index.html` : s.paths.credits) : s.docs + s.paths.credits;
    const credits = local ? `<a href="${escAttr(creditsHref)}">Credits on this site</a>` : out(creditsHref, `Credits on the ${esc(s.short)} site`);
    return `<tr><td><strong>${esc(s.name)}</strong></td><td>${esc(s.summary)}</td><td>${docs}</td><td>${credits} · ${out(s.repo, 'GitHub')}</td><td>${esc(s.licence)}</td></tr>`;
  }).join('\n');
  return `<div class="table-wrap"><table class="eco-table"><thead><tr><th>Project</th><th>What it is</th><th>Documentation site</th><th>Credits and source</th><th>Licence</th></tr></thead>\n<tbody>\n${rows}\n</tbody></table></div>`;
}

/**
 * A private NEXUS repository named in text: its name, a path inside it, and a path in code marks right after it.
 * The first part of the pattern is a link to a file on the source host. It is matched only so that it is kept as it
 * is: a changed address would be a dead link, and rule 3 of the check already looks at such links.
 * SECURITY: no nested repeats, so the time stays linear in the length of the page (CWE-1333).
 */
const PRIVATE_NAME = /(https:\/\/github\.com\/[^"'\s<>)]+)|\b(?:p2p-ai|nexus-p2p|nexus)-private\b(?:-main\.zip)?(?:\/[\w./-]*)?(?:<\/code> <code>[\w.-]+\/[\w./-]+(?=<\/code>)| <code>[\w.-]+\/[\w./-]+<\/code>)?/gi;

/**
 * Replace the name of a private NEXUS repository in text that is about to be published.
 * The public repositories mention it in their own documents, and those documents become reference pages.
 * @param {string} html finished page, or the text of a data file (search index, run list)
 * @returns {string} the same text with "master-service" in place of the name and of any path inside that repository
 * Security: information exposure (CWE-200). Heading ids and the links to them change in the same way, so anchors on
 * one site keep working. Call it on every file a builder writes.
 */
export function hidePrivate(html) {
  return String(html).replace(PRIVATE_NAME, (hit, link) => link ?? 'master-service');
}

/**
 * One link to a repository of this account: its attributes, the repository name and the link text.
 * SECURITY: every repeat has an upper limit, so the time stays linear in the length of the page (CWE-1333).
 */
const ACCOUNT_LINK = new RegExp(`<a\\b[^<>]{0,300}?\\shref="https://github\\.com/${REPO_OWNER}/([\\w.-]{1,100})[^"<>]{0,600}"[^<>]{0,300}>((?:[^<]|<(?!/?a\\b)){0,2000})</a>`, 'gi');

/**
 * Take the link off the name of a repository that is not on the public list; the text stays.
 * Documents of a repository may mention any repository of the account. On the site such a link would be dead for a
 * visitor, or name internal work, and `checkEcosystem` refuses it. Use it for reference pages made from repository
 * documents only: in a page written by hand such a link is a mistake, and there the check must say so.
 * @param {string} html finished page
 * @returns {string} the page without those links
 * Security: information exposure (CWE-200), deny by default: a repository is linked only if it is on `PUBLIC_REPOS`.
 */
export function unlinkUnlisted(html) {
  return String(html).replace(ACCOUNT_LINK, (hit, repo, text) => (PUBLIC_REPOS.has(repo.toLowerCase().replace(/\.git$/, '')) ? hit : text));
}

/**
 * List the published HTML and JSON files of a built site.
 * @param {string} dir folder to walk
 * @param {Set<string>} skip top-level folder names that are not published
 * @param {string} top the site root (for the top-level skip)
 * @param {string[]} [acc] accumulator
 * @returns {string[]} absolute paths
 */
function publishedFiles(dir, skip, top, acc = []) {
  for (const name of readdirSync(dir)) {
    if (name.startsWith('.') || (dir === top && skip.has(name))) continue;
    const p = join(dir, name);
    if (statSync(p).isDirectory()) publishedFiles(p, skip, top, acc);
    else if (name.endsWith('.html') || name.endsWith('.json')) acc.push(p);
  }
  return acc;
}

/**
 * Check one built site against the manifest. Four rules:
 *
 *   1. promises   every path the manifest lists for THIS site exists here, so a
 *                 page other sites link to cannot be removed without this check
 *                 failing in the repository that removes it;
 *   2. targets    every link from this site to another NEXUS site goes to that
 *                 site's root, to a path that site promised, or to a page inside
 *                 a promised folder, so links cannot point at sections that were
 *                 guessed;
 *   3. private    every link into the project's GitHub account names a repository on the public allow-list;
 *   4. names      no page and no data file (search index, run list) names a private NEXUS repository in its text.
 *                 `hidePrivate` in the builder is what keeps this true.
 *
 * @param {string} siteDir absolute path of the built site (the folder Vercel serves)
 * @param {string} selfId id of this site in the manifest
 * @param {{skip?: string[], eco?: object}} [opts] top-level folders to skip (default: tools, content, node_modules)
 * @returns {{problems: Array<{kind: string, file: string, msg: string}>, crossLinks: number, pages: number, targets: string[]}}
 * Security: read only, no network; findings print at most 120 characters of a link (CWE-532).
 */
export function checkEcosystem(siteDir, selfId, opts = {}) {
  const eco = opts.eco || loadEcosystem();
  const me = self(eco, selfId);
  const top = resolve(siteDir);
  const problems = [];
  const add = (kind, file, msg) => problems.push({ kind, file, msg });

  // 1. promises
  for (const [key, p] of Object.entries(me.paths)) {
    const target = join(top, p.endsWith('/') ? `${p}index.html` : p);
    if (!existsSync(target)) add('ecosystem', 'tools/ecosystem.json', `this site promises "${key}" at ${p}, but that page does not exist`);
  }

  // 2 and 3. links
  const byHost = new Map(eco.sites.map((s) => [new URL(s.docs).hostname, s]));
  const published = publishedFiles(top, new Set(opts.skip || ['tools', 'content', 'node_modules']), top);
  // 4. names
  for (const file of published) {
    const body = readFileSync(file, 'utf8');
    // SECURITY: the message says only that a name is there, it does not print it (CWE-200, CWE-532).
    if (hidePrivate(body) !== body) add('ecosystem', relative(top, file).split(sep).join('/'), 'names a private repository: write this file through hidePrivate() in the builder');
  }
  const files = published.filter((f) => f.endsWith('.html'));
  let crossLinks = 0;
  /** Every distinct page on another NEXUS site that this site links to (for the live check). */
  const targets = new Set();
  for (const file of files) {
    const rel = relative(top, file).split(sep).join('/');
    const html = readFileSync(file, 'utf8');
    for (const m of html.matchAll(/\shref="(https:\/\/[^"]{1,400})"/g)) {
      const raw = m[1].replace(/&amp;/g, '&');
      let u;
      try { u = new URL(raw); } catch { continue; }
      if (u.hostname === REPO_HOST) {
        const parts = u.pathname.split('/').filter(Boolean);
        // SECURITY: a link into this account must name a repository on the public allow-list (CWE-200).
        if (parts.length >= 2 && parts[0].toLowerCase() === REPO_OWNER.toLowerCase() &&
            !PUBLIC_REPOS.has(parts[1].toLowerCase().replace(/\.git$/, ''))) {
          add('ecosystem', rel, `links to a repository that is not on the public list: ${raw.slice(0, 120)}`);
        }
        continue;
      }
      const site = byHost.get(u.hostname);
      if (!site) continue;
      crossLinks += 1;
      if (site.id === selfId) { add('ecosystem', rel, `absolute link to this site itself (use a relative link): ${raw.slice(0, 120)}`); continue; }
      const path = u.pathname.replace(/^\//, '');
      targets.add(u.origin + u.pathname);
      // A promised folder also covers the pages inside it (a single lab, a single tutorial). Whether such a page
      // really exists can only be known by asking the other site: `check-ecosystem.mjs --live` does that.
      const promised = Object.values(site.paths);
      if (path === '' || promised.includes(path) || promised.some((q) => q.endsWith('/') && path.startsWith(q))) continue;
      add('ecosystem', rel, `links to a page the ${site.short} site does not promise in ecosystem.json: ${raw.slice(0, 120)}`);
    }
  }
  return { problems, crossLinks, pages: files.length, targets: [...targets].sort() };
}

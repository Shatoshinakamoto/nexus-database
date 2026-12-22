/**
 * File: site/tools/lib/pages.mjs
 * Purpose: Loads the hand-written pages of the documentation site (`site/content/<section>/<id>.page`), checks their
 *          front matter and renders them. A page is Markdown with a small header, so its text can be reviewed and
 *          corrected without touching the builder.
 * Inputs:  site/content/<section>/_section.json (title and order of the groups), site/content/<section>/*.page, and
 *          a context from build.mjs (known documents, labs, facts, generators).
 * Outputs: plain page objects and HTML strings. This file writes nothing.
 * Trust boundary: page files are reviewed in pull requests, but they end up on a public site, so they are treated as
 *          input: every header key, link scheme, path and fact name is checked and an unknown one stops the build.
 * Security controls:
 *   - CWE-79 (cross-site scripting): text goes through lib/md.mjs; titles and notes are escaped here.
 *   - CWE-22 / CWE-59 (path traversal, link following): page ids are allow-listed; a `repo:` link must be a clean
 *     relative path that exists in the repository.
 *   - CWE-601 (open redirect) and CWE-79: only https, mailto, `repo:`, `doc:` and relative links are accepted.
 *   - CWE-400 (resource use): at most MAX_PAGES pages of MAX_PAGE_BYTES each.
 *   - CWE-754 (fail closed): a wrong link, lab, document or fact name stops the build instead of shipping a broken page.
 * Dependencies: Node.js built-in modules and lib/md.mjs.
 */
import { existsSync, lstatSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, posix } from 'node:path';
import { esc, escAttr, makeRenderer } from './md.mjs';

/** Most pages the loader accepts in one section (CWE-400). */
export const MAX_PAGES = 200;
/** Largest page file in bytes (CWE-400). */
export const MAX_PAGE_BYTES = 128 * 1024;

/** Sections that take their pages from `site/content/`. */
export const SECTIONS = Object.freeze(['learn', 'tutorials', 'examples', 'api', 'benchmarks', 'test-history']);

/** Header keys a page may use; everything else is a typing mistake and stops the build. */
const META_KEYS = new Set(['title', 'description', 'group', 'order', 'status', 'status_note', 'ref', 'lab', 'tutorial', 'kicker', 'nav', 'keywords', 'toc']);

/** What the status badge under a page title can say. The CSS classes are those of site.css. */
export const PAGE_STATUS = Object.freeze({
  tested: { label: 'built and tested', help: 'The code is on the main branch and tests or recorded runs cover the main parts.' },
  untested: { label: 'built, not tested everywhere', help: 'The code is on the main branch. The note says what was not tried.' },
  partial: { label: 'partly built', help: 'Some of it works. The note says what is missing.' },
  planned: { label: 'planned', help: 'Not built yet.' },
});

/**
 * Splits a page file into its header and its body.
 * @param {string} raw file text
 * @param {string} file name used in messages
 * @returns {{meta: Record<string,string>, body: string}}
 * @throws {Error} when the header is missing, not closed, or has an unknown or repeated key
 */
export function parsePage(raw, file) {
  const text = raw.replace(/\r\n/g, '\n');
  const end = text.startsWith('---\n') ? text.indexOf('\n---\n', 4) : -1;
  if (end === -1) throw new Error(`${file}: the page needs a header between two lines of ---`);
  const meta = {};
  for (const line of text.slice(4, end).split('\n')) {
    if (!line.trim()) continue;
    const i = line.indexOf(':');
    const key = i > 0 ? line.slice(0, i).trim() : '';
    if (!META_KEYS.has(key)) throw new Error(`${file}: unknown header line: ${line.slice(0, 80)}`);
    if (key in meta) throw new Error(`${file}: header key "${key}" appears twice`);
    meta[key] = line.slice(i + 1).trim();
  }
  for (const key of ['title', 'description']) if (!meta[key]) throw new Error(`${file}: header key "${key}" is missing`);
  if (meta.status && !PAGE_STATUS[meta.status]) throw new Error(`${file}: status "${meta.status}" is not one of ${Object.keys(PAGE_STATUS).join(', ')}`);
  if (meta.order && !/^\d{1,4}$/.test(meta.order)) throw new Error(`${file}: order must be a number`);
  return { meta, body: text.slice(end + 5) };
}

/**
 * Reads every page of every section.
 * @param {string} contentDir site/content
 * @returns {{pages: object[], sections: Map<string, {title: string, groups: string[]}>}} pages in reading order
 */
export function loadPages(contentDir) {
  const pages = []; const sections = new Map();
  for (const section of SECTIONS) {
    const dir = join(contentDir, section);
    if (!existsSync(dir)) continue;
    const cfg = JSON.parse(readFileSync(join(dir, '_section.json'), 'utf8'));
    if (typeof cfg.title !== 'string' || !Array.isArray(cfg.groups)) throw new Error(`${section}/_section.json: needs "title" and "groups"`);
    sections.set(section, cfg);
    const names = readdirSync(dir).filter((n) => n.endsWith('.page')).sort();
    if (names.length > MAX_PAGES) throw new Error(`${section}: more than ${MAX_PAGES} pages`);
    for (const name of names) {
      const file = `${section}/${name}`;
      // SECURITY: ids are allow-listed and links are not followed, so a page cannot be read from elsewhere (CWE-22, CWE-59).
      if (!/^[a-z0-9-]{1,64}\.page$/.test(name)) throw new Error(`${file}: page names use a-z, 0-9 and "-"`);
      const st = lstatSync(join(dir, name));
      if (!st.isFile() || st.size > MAX_PAGE_BYTES) throw new Error(`${file}: must be a plain file of at most ${MAX_PAGE_BYTES} bytes`);
      const { meta, body } = parsePage(readFileSync(join(dir, name), 'utf8'), file);
      const isIndex = name === 'index.page';
      const g = cfg.groups.indexOf(meta.group || '');
      if (!isIndex && g === -1) throw new Error(`${file}: group "${meta.group || ''}" is not in _section.json`);
      pages.push({
        file, section, body, meta, isIndex, url: `${section}/${name.replace(/\.page$/, '.html')}`,
        title: meta.title, description: meta.description, group: meta.group || '', kicker: meta.kicker || meta.group || '',
        status: meta.status || '', sort: isIndex ? -1 : g * 10000 + Number(meta.order || 5000),
      });
    }
  }
  pages.sort((a, b) => SECTIONS.indexOf(a.section) - SECTIONS.indexOf(b.section) || a.sort - b.sort || (a.title < b.title ? -1 : 1));
  return { pages, sections };
}

/**
 * Every Markdown document of the repository that the site shows, with the address of its page.
 * @param {string} repoDir repository root
 * @returns {Map<string,string>} for example "docs/features/router.md" -> "reference/features/router.html"
 * Security: links are not followed, so only documents inside the repository are published (CWE-59, CWE-200).
 */
export function documentMap(repoDir) {
  const map = new Map([['README.md', 'reference/repo-readme.html'], ['CLAUDE.md', 'reference/claude-security-rules.html']]);
  const walk = (rel) => {
    for (const e of readdirSync(join(repoDir, rel), { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1))) {
      const p = `${rel}/${e.name}`;
      if (e.isDirectory()) walk(p);
      else if (e.isFile() && e.name.endsWith('.md')) map.set(p, p === 'docs/README.md' ? 'reference/docs-overview.html' : `reference/${p.slice(5).replace(/\.md$/i, '.html')}`);
    }
  };
  walk('docs');
  return map;
}

/** Relative address from one site page to another. */
export function relUrl(from, to) {
  return posix.relative(posix.dirname(from), to) || posix.basename(to);
}

/** The badge that says how far a feature is. */
export function statusBadge(key) {
  const s = PAGE_STATUS[key];
  return s ? `<span class="status status-${key}" title="${escAttr(s.help)}">${esc(s.label)}</span>` : '';
}

/**
 * Makes the function that renders one page.
 * @param {object} ctx
 * @param {string} ctx.repoDir repository root
 * @param {string} ctx.repoUrl address of the repository on GitHub
 * @param {Map<string,string>} ctx.docs repository document -> site address
 * @param {(src:string)=>string} ctx.docTitle title of a repository document
 * @param {Map<string,{title:string}>} ctx.byUrl every known site page by address (labs and pages)
 * @param {Record<string,string|number>} ctx.facts numbers a page may show as {{name}}
 * @param {Function} ctx.gen generator for ```gen blocks (lib/gen.mjs)
 * @param {Map<string,string>} ctx.diagrams receives the source of every diagram (hash -> source)
 * @param {Set<string>} ctx.failedDiagrams hashes of diagrams that could not be drawn
 * @returns {(page:object)=>{html:string,toc:object[],scripts:string[]}}
 */
export function makePageRenderer(ctx) {
  const md = makeRenderer({ html: true, math: true });
  const inline = makeRenderer({ html: false, math: false });

  /** `{{name}}` becomes a counted number. An unknown name stops the build, so no page ships a made-up one. */
  const fill = (text, file) => text.replace(/\{\{([a-z][a-z0-9_.]{0,40})\}\}/g, (_m, k) => {
    if (!Object.hasOwn(ctx.facts, k)) throw new Error(`${file}: unknown fact {{${k}}}`);
    return String(ctx.facts[k]);
  });

  const resolvers = (page) => {
    const root = '../'.repeat(page.url.split('/').length - 1);
    return {
      root, pageUrl: page.url,
      resolveLink(href) {
        if (!href || href.startsWith('#')) return { href: href || '#' };
        if (/^(https:|mailto:)/i.test(href)) return { href, external: true };
        const [path, frag = ''] = href.replace(/^(repo|doc):/, '').split('#');
        const tail = frag ? `#${frag}` : '';
        if (href.startsWith('repo:')) {
          // SECURITY: a clean relative path inside the repository only (CWE-22).
          if (!/^[A-Za-z0-9._][A-Za-z0-9._/-]*$/.test(path) || path.split('/').includes('..') || !existsSync(join(ctx.repoDir, path))) throw new Error(`${page.file}: repo: link to a missing path: ${path}`);
          const kind = statSync(join(ctx.repoDir, path)).isDirectory() ? 'tree' : 'blob';
          return { href: `${ctx.repoUrl}/${kind}/main/${path}${tail}`, external: true, source: true };
        }
        if (href.startsWith('doc:')) {
          if (!ctx.docs.has(path)) throw new Error(`${page.file}: doc: link to an unpublished document: ${path}`);
          return { href: relUrl(page.url, ctx.docs.get(path)) + tail };
        }
        // SECURITY: no other scheme and no protocol-relative address is linked (CWE-79, CWE-601).
        if (/^[a-z][a-z0-9+.-]*:/i.test(href) || href.startsWith('/')) throw new Error(`${page.file}: link not allowed: ${href.slice(0, 80)}`);
        return { href };
      },
      resolveImage(src) {
        if (/^[a-z][a-z0-9+.-]*:|^\//i.test(src)) throw new Error(`${page.file}: image must be a relative file of this site: ${src.slice(0, 80)}`);
        return src;
      },
    };
  };

  /** Status, labs, documents and tutorial of a page, shown under its title. */
  const metaBox = (page) => {
    const m = page.meta; const links = [];
    const list = (v) => String(v || '').split(',').map((s) => s.trim()).filter(Boolean);
    const pill = (url, text, cls = '') => links.push(`<a class="pill${cls}" href="${escAttr(relUrl(page.url, url))}">${text}</a>`);
    for (const id of list(m.lab)) {
      const lab = ctx.byUrl.get(`lab/${id}.html`);
      if (!lab) throw new Error(`${page.file}: lab not found: ${id}`);
      pill(`lab/${id}.html`, `See it move: ${esc(lab.title)}`, ' pill-lab');
    }
    for (const id of list(m.tutorial)) {
      const t = ctx.byUrl.get(`tutorials/${id}.html`);
      if (!t) throw new Error(`${page.file}: tutorial not found: ${id}`);
      pill(`tutorials/${id}.html`, `Follow along: ${esc(t.title)}`);
    }
    for (const src of list(m.ref)) {
      if (!ctx.docs.has(src)) throw new Error(`${page.file}: ref is not a published document: ${src}`);
      // Plan row ids at the end of a document's title say nothing to a reader of the guide.
      pill(ctx.docs.get(src), `Full document: ${esc(ctx.docTitle(src).replace(/\s*\([^()]{0,160}\b(?:NXDB|TWL)-[^()]{0,160}\)\s*$/, ''))}`);
    }
    if (!m.status && !links.length) return '';
    const note = m.status_note ? ` <span class="meta-note">${inline.render(m.status_note, { ...resolvers(page) }).replace(/^<p>|<\/p>\s*$/g, '')}</span>` : '';
    return `<div class="page-meta">${m.status ? `<p class="meta-status">${statusBadge(m.status)}${note}</p>` : ''}` +
      `${links.length ? `<p class="meta-links">${links.join('')}</p>` : ''}</div>\n`;
  };

  return (page) => {
    const env = { ...resolvers(page), gen: ctx.gen, failedDiagrams: ctx.failedDiagrams };
    let html = md.render(fill(page.body, page.file), env);
    if ((html.match(/<h1[ >]/g) || []).length !== 1) throw new Error(`${page.file}: needs exactly one "# title" line`);
    html = html.replace('</h1>', `</h1>\n${metaBox(page)}`);
    for (const [h, c] of env.mermaid) ctx.diagrams.set(h, c);
    for (const id of env.labScenes) if (!ctx.byUrl.has(`lab/${id}.html`)) throw new Error(`${page.file}: lab not found: ${id}`);
    return { html, toc: env.toc, scripts: env.needsLab ? ['assets/lab/boot.js'] : [], diagrams: [...env.mermaid.keys()] };
  };
}

#!/usr/bin/env node
/**
 * File: site/tools/serve.mjs
 * Purpose: Serve the built site from your own computer with the SAME response headers production uses (read from
 *          site/vercel.json), so that what works here works on Vercel: the content security policy, the frame rules,
 *          the redirects and the trailing slash behave the same. `browse.mjs` opens the pages through it.
 *          This file is byte-identical in the four NEXUS documentation sites.
 *
 * Usage:   node serve.mjs [--port 8080] [--host 127.0.0.1]
 *            --port  TCP port, 1024..65535, default 8080
 *            --host  127.0.0.1 (default) or localhost. Other values are refused.
 * Exit codes: 0 stopped by Ctrl-C; 2 bad argument; 1 the port is in use.
 *
 * Trust boundary: requests come from programs on this computer only.
 *
 * Security controls:
 *   - Loopback bind only; a non-loopback --host is refused (NIST SC-7).
 *   - CWE-22: the request path is decoded once, normalised and must stay inside the site folder; dot-files and
 *     whatever .vercelignore keeps off the public site are never served.
 *   - CWE-601: a redirect goes to a path of this site only, never to another address.
 *   - Read-only: only GET and HEAD are answered.
 *   - Every response carries the security headers of vercel.json (CSP, nosniff, frame rules), plus
 *     Cache-Control: no-store so edits show at once.
 *
 * Dependencies: Node standard library only.
 */

import { createServer } from 'node:http';
import { existsSync, readFileSync, realpathSync, statSync, createReadStream } from 'node:fs';
import { dirname, extname, join, normalize, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const SITE = resolve(dirname(fileURLToPath(import.meta.url)), '..');

const TYPES = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.mjs': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.jpg': 'image/jpeg', '.ico': 'image/x-icon', '.xml': 'application/xml; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8', '.wasm': 'application/wasm', '.woff2': 'font/woff2', '.zip': 'application/zip' };

/** Build inputs that are never served, also when .vercelignore is missing. */
const ALWAYS_PRIVATE = ['tools', 'content'];

/**
 * Turn a `source` of vercel.json into a regular expression. Vercel allows a regular expression in brackets, `(.*)`,
 * and named parts, `:path*` (any depth, may be empty), `:path+` (any depth) and `:name` (one folder). As on Vercel the
 * match is strict: a named part holds no empty folder name and no slash at its end, so "/a/:path*" does not match "/a/b/".
 * @param {string} source  for example "/site/:path*" or "/lab(\\.html)?"
 * @returns {RegExp} matches the whole path; a named part becomes a named group
 */
export function sourcePattern(source) {
  const deep = '(?<$1>[^/]+(?:/[^/]+)*)';            // folder names with single slashes between them; linear, no ReDoS (CWE-1333)
  const body = source.replace(/\/:(\w+)\*/g, `(?:/${deep})?`).replace(/\/:(\w+)\+/g, `/${deep}`).replace(/\/:(\w+)/g, '/(?<$1>[^/]+)');
  return new RegExp(`^${body}$`);
}

/**
 * Fill in a redirect's destination.
 * @param {string} to            destination of vercel.json, with `$1` or `:path*`
 * @param {RegExpExecArray} m    the match of its source
 * @returns {string} a path of this site
 */
export function destination(to, m) {
  const path = to.replace(/\$(\d)/g, (_all, n) => m[Number(n)] || '').replace(/:(\w+)[*+]?/g, (_all, name) => (m.groups && m.groups[name]) || '');
  // SECURITY: "//name" would send the browser to another server (CWE-601), so leading slashes become one.
  return `/${path.replace(/^[/\\]+/, '')}`;
}

/**
 * The slash step of `"trailingSlash": true`. Vercel does it BEFORE it looks at the redirects: "/wiki" is first sent to
 * "/wiki/", so a redirect must match the address with the slash or the visitor ends on "not found".
 * @param {string} path  decoded path of the request
 * @returns {string|null} the address to send the browser to, or null when the path stays as it is
 */
export function slashStep(path) {
  if (/^\/\.well-known(?:\/.*)?$/.test(path)) return null;
  // SECURITY: neither pattern matches an empty folder name, so the answer never starts with "//" (CWE-601).
  if (/^\/(?:[^/]+\/)*[^/.]+$/.test(path)) return `${path}/`;                       // a folder address gets a slash
  if (/^\/(?:[^/]+\/)*[^/]+\.\w+\/$/.test(path)) return path.slice(0, -1);         // a file address loses it
  return null;
}

/**
 * Read .vercelignore: what is not uploaded is not served here either, so a page that needs such a file fails here too.
 * @param {string} site  absolute path of the site folder
 * @returns {(rel: string) => boolean} true when the path (relative, with "/") is kept off the public site
 */
export function ignored(site) {
  const file = join(site, '.vercelignore');
  const lines = existsSync(file) ? readFileSync(file, 'utf8').split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith('#')) : [];
  const rules = [...ALWAYS_PRIVATE, ...lines].map((l) => new RegExp(`^${l.replace(/^\/|\/$/g, '').replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '[^/]*')}(/|$)`));
  return (rel) => rules.some((re) => re.test(rel));
}

/**
 * Make the server; the caller lets it listen.
 * @param {string} [site]  absolute path of the site folder, default the folder above this file
 * @returns {import('node:http').Server}
 */
export function siteServer(site = SITE) {
  const config = JSON.parse(readFileSync(join(site, 'vercel.json'), 'utf8'));
  const headerRules = (config.headers || []).map((r) => ({ re: sourcePattern(r.source), headers: r.headers }));
  const redirects = (config.redirects || []).map((r) => ({ re: sourcePattern(r.source), to: r.destination }));
  const isPrivate = ignored(site);
  const headersFor = (path) => {
    const out = {};
    for (const rule of headerRules) if (rule.re.test(path)) for (const h of rule.headers) out[h.key] = h.value;   // later rules win, as on Vercel
    delete out['Strict-Transport-Security'];        // meaningless over plain HTTP on loopback
    out['Cache-Control'] = 'no-store';
    return out;
  };
  return createServer((req, res) => {
    const send = (status, headers, body) => { res.writeHead(status, headers); res.end(body); };
    if (req.method !== 'GET' && req.method !== 'HEAD') { send(405, { Allow: 'GET, HEAD' }, 'method not allowed\n'); return; }
    let path;
    try { path = decodeURIComponent(new URL(req.url, 'http://x').pathname); } catch { send(400, {}, 'bad request\n'); return; }
    const slashed = config.trailingSlash === true ? slashStep(path) : null;
    if (slashed) { send(308, { Location: encodeURI(slashed) }, ''); return; }
    for (const r of redirects) {
      const m = r.re.exec(path);
      if (m) { send(307, { Location: encodeURI(destination(r.to, m)) }, ''); return; }
    }
    const missing = () => send(404, { ...headersFor(path), 'Content-Type': 'text/plain; charset=utf-8' }, 'not found\n');
    // SECURITY: normalise and confine to the site folder (CWE-22); hide dot-files and build inputs.
    const rel = normalize(path).replace(/^([/\\])+/, '');
    const parts = rel.split(/[/\\]/);
    const abs = resolve(site, rel);
    if (path.includes('\0') || (abs !== site && !abs.startsWith(site + sep)) || parts.some((s) => s.startsWith('.')) || isPrivate(parts.join('/'))) { missing(); return; }
    let file = abs;
    if (existsSync(file) && statSync(file).isDirectory()) {
      if (!path.endsWith('/')) { send(308, { Location: encodeURI(`/${parts.join('/')}/`) }, ''); return; }     // also without "trailingSlash"
      file = join(file, 'index.html');
    }
    if (!existsSync(file) || !statSync(file).isFile()) { missing(); return; }
    res.writeHead(200, { ...headersFor(path), 'Content-Type': TYPES[extname(file).toLowerCase()] || 'application/octet-stream', 'Content-Length': statSync(file).size });
    if (req.method === 'HEAD') { res.end(); return; }
    createReadStream(file).pipe(res);
  });
}

/** Read the arguments, start listening, say where. */
function main(argv) {
  const usage = 'usage: node serve.mjs [--port 1024..65535] [--host 127.0.0.1|localhost]';
  const opt = { '--port': '8080', '--host': '127.0.0.1' };
  for (let i = 0; i < argv.length; i += 2) {
    if (!(argv[i] in opt) || argv[i + 1] === undefined) { console.error(`serve.mjs: ${usage}`); process.exit(2); }
    opt[argv[i]] = argv[i + 1];
  }
  const port = Number(opt['--port']); const host = opt['--host'];
  // SECURITY: validate the arguments against an allow-list before binding (CWE-20).
  if (!Number.isInteger(port) || port < 1024 || port > 65535) { console.error('serve.mjs: --port must be 1024..65535'); process.exit(2); }
  if (host !== '127.0.0.1' && host !== 'localhost') { console.error('serve.mjs: --host must be 127.0.0.1 or localhost (this server is for your own computer only)'); process.exit(2); }
  const server = siteServer();
  server.on('error', (err) => { console.error(`serve.mjs: ${err.code === 'EADDRINUSE' ? `port ${port} is in use` : err.message}`); process.exit(1); });
  server.listen(port, host, () => console.log(`This site is at http://localhost:${port}/  (headers from vercel.json, Ctrl-C to stop)`));
}

if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))) main(process.argv.slice(2));

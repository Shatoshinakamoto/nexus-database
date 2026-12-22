#!/usr/bin/env node
/**
 * File: site/tools/check-ecosystem.mjs
 * Purpose: Check the links between the public NEXUS documentation sites.
 *
 *          Offline (default): runs `checkEcosystem` from ecosystem.mjs on the
 *          built site in `site/`: this site keeps the pages it promises to the
 *          other sites, links only to pages the other sites promise, and never
 *          links to a private repository.
 *
 *          Live (`--live`): additionally asks each other site, over HTTPS, for
 *          every page this site links to and for every page that site promises,
 *          and reports any answer that is not "200 OK". This is the check that
 *          would have caught a sister site answering "not found" at its home
 *          address.
 *
 *          This file is identical in the four repositories that publish a site.
 *
 * Usage:   node site/tools/check-ecosystem.mjs --site <engine|database|p2p|ide> [--live] [--json]
 * Exit codes: 0 no problem; 1 at least one problem; 2 wrong usage.
 *
 * Inputs:  the built files under site/ (read only), ecosystem.json, and with
 *          --live the HTTP status of pages on the other NEXUS sites.
 * Outputs: one line per problem on stdout, or one JSON object with --json.
 *
 * Trust boundary: with --live this tool makes outbound requests. The answers
 *          are untrusted; only the status code is used.
 *
 * Security controls:
 *   - CWE-918 (SSRF): requests go only to URLs built from the validated
 *     manifest hosts (a fixed allow-list in ecosystem.mjs), always https,
 *     redirects are not followed, and the response body is never read.
 *   - CWE-400: at most 400 URLs, 4 at a time, 10 s timeout each.
 *   - CWE-532: no request headers carry anything but a generic client name.
 *
 * Dependencies: Node standard library only (global fetch, Node 18+).
 */

import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkEcosystem, loadEcosystem } from './ecosystem.mjs';

const SITE = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const argv = process.argv.slice(2);
const flag = (name) => argv.includes(name);
const siteArg = argv.indexOf('--site');
const selfId = siteArg >= 0 ? argv[siteArg + 1] : '';

if (!/^[a-z][a-z0-9]{1,15}$/.test(selfId || '')) {
  console.error('usage: node site/tools/check-ecosystem.mjs --site <engine|database|p2p|ide> [--live] [--json]');
  process.exit(2);
}

const eco = loadEcosystem();
const result = checkEcosystem(SITE, selfId, { eco });
const problems = [...result.problems];
const live = [];

/**
 * Ask for one page and keep only its status.
 * @param {string} url an https URL on an allow-listed NEXUS site host
 * @returns {Promise<{url: string, status: number|string}>} the HTTP status, or a short error word
 * Security: `redirect: 'manual'` so an answer cannot send the request elsewhere (CWE-918); the body is discarded.
 */
async function statusOf(url) {
  try {
    const res = await fetch(url, { method: 'GET', redirect: 'manual', signal: AbortSignal.timeout(10_000), headers: { 'user-agent': 'site-link-check' } });
    await res.body?.cancel();
    return { url, status: res.status };
  } catch (e) {
    return { url, status: e?.name === 'TimeoutError' ? 'timeout' : 'unreachable' };
  }
}

if (flag('--live')) {
  const hosts = new Set(eco.sites.map((s) => new URL(s.docs).hostname));
  const urls = new Set(result.targets);
  for (const s of eco.sites) {
    if (s.id === selfId) continue;
    urls.add(s.docs);
    for (const p of Object.values(s.paths)) urls.add(s.docs + p);
  }
  // SECURITY: re-check every URL against the allow-list right before use (CWE-918), and cap the count (CWE-400).
  const list = [...urls].filter((u) => { try { const x = new URL(u); return x.protocol === 'https:' && hosts.has(x.hostname); } catch { return false; } }).slice(0, 400);
  let next = 0;
  const worker = async () => {
    while (next < list.length) {
      const r = await statusOf(list[next++]);
      live.push(r);
      if (r.status !== 200) problems.push({ kind: 'live', file: '(network)', msg: `${r.url} answered ${r.status}` });
    }
  };
  await Promise.all(Array.from({ length: 4 }, worker));
}

if (flag('--json')) {
  console.log(JSON.stringify({ site: selfId, pages: result.pages, crossLinks: result.crossLinks, targets: result.targets.length, live: live.length, problems }, null, 2));
} else {
  for (const p of problems) console.log(`${p.kind}\t${p.file}\t${p.msg}`);
  console.log(`check-ecosystem: site "${selfId}", ${result.pages} pages, ${result.crossLinks} links to other NEXUS sites (${result.targets.length} different pages)` +
    (flag('--live') ? `, ${live.length} pages asked live` : '') + `, ${problems.length} problem${problems.length === 1 ? '' : 's'}`);
}
process.exit(problems.length ? 1 : 0);

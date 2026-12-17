/**
 * File: site/examples/apps/snapshot-explorer/app.js
 * Purpose: Loopback-only browser client for `nxdb serve` (`/v1/snapshot/query`).
 * Security: Refuses non-loopback endpoints (SSRF/CWE-918); renders via textContent only (CWE-79).
 */
const form = document.getElementById('snap-form');
const urlEl = document.getElementById('snap-url');
const qEl = document.getElementById('snap-q');
const budgetEl = document.getElementById('snap-budget');
const outEl = document.getElementById('snap-out');

function isLoopback(raw) {
  try {
    const u = new URL(raw);
    return (u.protocol === 'http:' || u.protocol === 'https:') &&
      (u.hostname === '127.0.0.1' || u.hostname === 'localhost' || u.hostname === '::1');
  } catch {
    return false;
  }
}

form.addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const base = urlEl.value.trim().replace(/\/+$/, '');
  if (!isLoopback(base)) {
    outEl.textContent = 'Refused: endpoint must be http://127.0.0.1:<port> or http://localhost:<port>.';
    return;
  }
  outEl.textContent = 'Querying ' + base + '/v1/snapshot/query ...';
  try {
    const res = await fetch(base + '/v1/snapshot/query', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query: qEl.value, budget: Number(budgetEl.value) || 512 }),
    });
    const text = await res.text();
    outEl.textContent = 'HTTP ' + res.status + '\n' + text;
  } catch (err) {
    outEl.textContent = 'Connection error (is `nxdb serve` running on ' + base + '?):\n' + String(err);
  }
});

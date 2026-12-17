/**
 * File: site/examples/apps/guards-console/app.js
 * Purpose: Loopback-only browser console for `/v1/nexus/nxdb/guards` (`NXDB-9b/52`).
 * Security: Loopback-only check (CWE-918); token held in memory only; textContent output (CWE-79).
 */
const urlEl = document.getElementById('guard-url');
const tokEl = document.getElementById('guard-token');
const sampleEl = document.getElementById('guard-sample');
const outEl = document.getElementById('guard-out');
const listBtn = document.getElementById('btn-list');
const form = document.getElementById('guard-form');

function isLoopback(raw) {
  try {
    const u = new URL(raw);
    return (u.protocol === 'http:' || u.protocol === 'https:') &&
      (u.hostname === '127.0.0.1' || u.hostname === 'localhost' || u.hostname === '::1');
  } catch {
    return false;
  }
}

function headers() {
  const h = { 'Content-Type': 'application/json' };
  const t = tokEl.value.trim();
  if (t) h.Authorization = 'Bearer ' + t;
  return h;
}

listBtn.addEventListener('click', async () => {
  const base = urlEl.value.trim().replace(/\/+$/, '');
  if (!isLoopback(base)) {
    outEl.textContent = 'Refused: loopback URL required.';
    return;
  }
  outEl.textContent = 'GET ' + base + '/v1/nexus/nxdb/guards ...';
  try {
    const res = await fetch(base + '/v1/nexus/nxdb/guards', { headers: headers() });
    outEl.textContent = 'HTTP ' + res.status + '\n' + (await res.text());
  } catch (err) {
    outEl.textContent = 'Connection error:\n' + String(err);
  }
});

form.addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const base = urlEl.value.trim().replace(/\/+$/, '');
  if (!isLoopback(base)) {
    outEl.textContent = 'Refused: loopback URL required.';
    return;
  }
  outEl.textContent = 'POST ' + base + '/v1/nexus/nxdb/guards (eval) ...';
  try {
    const res = await fetch(base + '/v1/nexus/nxdb/guards', {
      method: 'POST',
      headers: headers(),
      body: JSON.stringify({ action: 'eval', text: sampleEl.value }),
    });
    outEl.textContent = 'HTTP ' + res.status + '\n' + (await res.text());
  } catch (err) {
    outEl.textContent = 'Connection error:\n' + String(err);
  }
});

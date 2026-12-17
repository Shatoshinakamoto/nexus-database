/*
 * File: site/assets/site.js
 * Purpose: Behaviour shared by every page of the NEXUS documentation site:
 *          menus, the theme switch, copy buttons, code tabs, tutorial progress,
 *          the "on this page" highlight and the search dialog.
 *
 * Inputs:  the page's own markup and, for search, assets/search-index.json from
 *          this site. Nothing is read from another origin.
 * Outputs: DOM changes only. Two things are stored in the reader's browser
 *          (localStorage): the theme and which tutorial steps are ticked.
 *
 * Security controls:
 *   - CWE-79: search results and every other piece of text are written with
 *     textContent or createElement; this file never assigns innerHTML.
 *   - The search index is fetched from this origin only (CSP connect-src).
 *   - No cookies, no analytics, no third-party requests.
 */

const root = document.body.dataset.root || '';
const $ = (sel, el = document) => el.querySelector(sel);
const $$ = (sel, el = document) => [...el.querySelectorAll(sel)];

/** localStorage that never throws (private windows may block it). */
const store = {
  get(k) { try { return window.localStorage.getItem(k); } catch { return null; } },
  set(k, v) { try { window.localStorage.setItem(k, v); } catch { /* storage blocked: keep working without it */ } },
  del(k) { try { window.localStorage.removeItem(k); } catch { /* ignore */ } },
};

/* ---- menus ------------------------------------------------------------- */
function toggler(button, panel) {
  if (!button || !panel) return;
  button.addEventListener('click', () => {
    const open = panel.classList.toggle('is-open');
    button.setAttribute('aria-expanded', String(open));
  });
}
toggler($('.nav-toggle'), $('#primary'));
toggler($('.side-toggle'), $('#side'));
const here = $('.side a[aria-current="page"]');
if (here && here.scrollIntoView) here.scrollIntoView({ block: 'center' });

/* ---- theme ------------------------------------------------------------- */
const themeBtn = $('[data-theme-toggle]');
if (themeBtn) {
  themeBtn.addEventListener('click', () => {
    const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
    document.documentElement.dataset.theme = next;
    store.set('nexus.theme', next);
    // The Visual Lab listens for this to recolour its scenes.
    window.dispatchEvent(new CustomEvent('nexus:theme', { detail: next }));
  });
}

/* ---- copy buttons -------------------------------------------------------- */
async function copyText(text, button) {
  try {
    await navigator.clipboard.writeText(text);
    if (button) {
      const old = button.textContent;
      button.textContent = 'Copied'; button.classList.add('is-done');
      setTimeout(() => { button.textContent = old; button.classList.remove('is-done'); }, 1400);
    }
    return true;
  } catch { return false; }
}
document.addEventListener('click', (ev) => {
  const btn = ev.target.closest('[data-copy]');
  if (!btn) return;
  const code = $('pre code', btn.closest('.code'));
  if (code) copyText(code.textContent, btn);
});

/* ---- code tabs ----------------------------------------------------------- */
for (const tabs of $$('[data-tabs]')) {
  const panes = $$(':scope > .code', tabs);
  if (panes.length < 2) continue;
  const bar = document.createElement('div');
  bar.className = 'tab-bar'; bar.setAttribute('role', 'tablist');
  const pick = (title, remember) => {
    let found = false;
    panes.forEach((p, i) => {
      const on = p.dataset.title === title;
      p.hidden = !on; bar.children[i].setAttribute('aria-selected', String(on));
      if (on) found = true;
    });
    if (!found) { panes[0].hidden = false; bar.children[0].setAttribute('aria-selected', 'true'); }
    if (remember) store.set('nexus.tab', title);
  };
  panes.forEach((p) => {
    const b = document.createElement('button');
    b.type = 'button'; b.setAttribute('role', 'tab'); b.textContent = p.dataset.title || p.dataset.lang || 'code';
    b.addEventListener('click', () => {
      // One choice applies to every tab group on the page (a reader who picks Python wants Python everywhere).
      for (const other of $$('[data-tabs]')) other.dispatchEvent(new CustomEvent('nexus:tab', { detail: p.dataset.title }));
      store.set('nexus.tab', p.dataset.title || '');
    });
    bar.appendChild(b);
  });
  tabs.insertBefore(bar, panes[0]);
  tabs.addEventListener('nexus:tab', (ev) => pick(ev.detail, false));
  pick(store.get('nexus.tab') || panes[0].dataset.title, false);
}

/* ---- tutorial steps -------------------------------------------------------- */
const steps = $$('.step');
if (steps.length) {
  const key = (n) => `nexus.step:${location.pathname.replace(/\/index\.html$/, '/').replace(/\.html$/, '')}:${n}`;
  const bar = document.createElement('div');
  bar.className = 'progress';
  const label = document.createElement('span');
  const meter = document.createElement('progress');
  meter.max = steps.length;
  const reset = document.createElement('button');
  reset.type = 'button'; reset.className = 'btn btn-small'; reset.textContent = 'Reset';
  bar.append(label, meter, reset);
  steps[0].parentNode.insertBefore(bar, steps[0]);
  const refresh = () => {
    const done = steps.filter((s) => s.classList.contains('is-done')).length;
    meter.value = done;
    label.textContent = done === steps.length ? `All ${steps.length} steps done` : `${done} of ${steps.length} steps done`;
  };
  steps.forEach((s) => {
    const box = $('[data-step-check]', s);
    const n = s.dataset.step;
    if (store.get(key(n)) === '1') { box.checked = true; s.classList.add('is-done'); }
    box.addEventListener('change', () => {
      s.classList.toggle('is-done', box.checked);
      if (box.checked) store.set(key(n), '1'); else store.del(key(n));
      refresh();
    });
  });
  reset.addEventListener('click', () => {
    steps.forEach((s) => { $('[data-step-check]', s).checked = false; s.classList.remove('is-done'); store.del(key(s.dataset.step)); });
    refresh();
  });
  refresh();
}

/* ---- "on this page" highlight ------------------------------------------------ */
const tocLinks = $$('.toc a');
if (tocLinks.length && 'IntersectionObserver' in window) {
  const byId = new Map(tocLinks.map((a) => [decodeURIComponent(a.getAttribute('href').slice(1)), a]));
  const seen = new Set();
  const io = new IntersectionObserver((entries) => {
    for (const e of entries) { if (e.isIntersecting) seen.add(e.target.id); else seen.delete(e.target.id); }
    let active = null;
    for (const [id] of byId) if (seen.has(id)) { active = id; break; }
    if (active) for (const [id, a] of byId) a.classList.toggle('is-here', id === active);
  }, { rootMargin: '-64px 0px -65% 0px' });
  for (const id of byId.keys()) { const h = document.getElementById(id); if (h) io.observe(h); }
}

/* ---- search ------------------------------------------------------------------- */
const dialog = $('#search-dialog');
const input = $('#search-input');
const results = $('#search-results');
let index = null; let loading = null; let active = -1;

/** Load the index once, on first use. */
function loadIndex() {
  if (index) return Promise.resolve(index);
  if (!loading) {
    loading = fetch(`${root}assets/search-index.json`).then((r) => { if (!r.ok) throw new Error(String(r.status)); return r.json(); })
      .then((data) => {
        index = data.map((e) => ({ ...e, lt: e.t.toLowerCase(), lh: e.h.toLowerCase(), ld: e.d.toLowerCase(), lx: e.x.toLowerCase(), lk: e.k.toLowerCase() }));
        return index;
      });
  }
  return loading;
}

/** Score one entry for the query words. Every word must appear somewhere. */
function score(e, words) {
  let total = 0;
  for (const w of words) {
    let s = 0;
    if (e.lt.includes(w)) s += e.lt.startsWith(w) ? 22 : 14;
    if (e.lh.includes(w)) s += 6;
    if (e.lk.includes(w)) s += 5;
    if (e.ld.includes(w)) s += 3;
    if (e.lx.includes(w)) s += 1;
    if (!s) return 0;
    total += s;
  }
  // Hand-written guides answer most questions better than a long reference page.
  if (e.s === 'Learn' || e.s === 'Tutorial') total += 2;
  return total;
}

/** Text around the first hit, for the result line. */
function excerpt(e, words) {
  for (const field of [e.d, e.x, e.h, e.k]) {
    const low = field.toLowerCase();
    const at = Math.min(...words.map((w) => { const i = low.indexOf(w); return i === -1 ? Infinity : i; }));
    if (at !== Infinity) {
      const start = Math.max(0, at - 50);
      return (start > 0 ? '…' : '') + field.slice(start, start + 170);
    }
  }
  return e.d || '';
}

function renderResults(list, words) {
  results.replaceChildren();
  active = -1;
  if (!list.length) {
    const p = document.createElement('p');
    p.className = 'search-empty';
    p.textContent = words.length ? 'Nothing found. Try a shorter word, a route such as /v1/nexus/swarm, or a task id such as SWM-7.' : 'Type to search every page of this site.';
    results.appendChild(p);
    return;
  }
  for (const e of list) {
    const a = document.createElement('a');
    a.className = 'search-hit'; a.href = root + e.u; a.setAttribute('role', 'option');
    const sec = document.createElement('span'); sec.className = 'hit-sec'; sec.textContent = e.s || 'Page';
    const title = document.createElement('b'); title.textContent = e.t;
    const text = document.createElement('span'); text.className = 'hit-text'; text.textContent = excerpt(e, words);
    a.append(sec, title, text);
    results.appendChild(a);
  }
}

async function runSearch() {
  const words = input.value.toLowerCase().split(/\s+/).filter((w) => w.length >= 2).slice(0, 6);
  if (!words.length) { renderResults([], []); return; }
  let data;
  try { data = await loadIndex(); } catch {
    results.replaceChildren();
    const p = document.createElement('p'); p.className = 'search-empty'; p.textContent = 'The search index could not be loaded.';
    results.appendChild(p);
    return;
  }
  const hits = [];
  for (const e of data) { const s = score(e, words); if (s) hits.push([s, e]); }
  hits.sort((a, b) => b[0] - a[0]);
  renderResults(hits.slice(0, 40).map((h) => h[1]), words);
}

function openSearch() {
  if (!dialog || dialog.open) return;
  dialog.showModal();
  input.value = ''; renderResults([], []);
  input.focus();
  loadIndex().catch(() => {});
}
if (dialog) {
  for (const b of $$('[data-search-open]')) b.addEventListener('click', openSearch);
  let timer = 0;
  input.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(runSearch, 90); });
  input.addEventListener('keydown', (ev) => {
    const hits = $$('.search-hit', results);
    if (ev.key === 'ArrowDown' || ev.key === 'ArrowUp') {
      ev.preventDefault();
      if (!hits.length) return;
      active = (active + (ev.key === 'ArrowDown' ? 1 : -1) + hits.length) % hits.length;
      hits.forEach((h, i) => h.classList.toggle('is-active', i === active));
      hits[active].scrollIntoView({ block: 'nearest' });
    } else if (ev.key === 'Enter') {
      ev.preventDefault();
      const target = hits[active === -1 ? 0 : active];
      if (target) location.href = target.href;
    }
  });
  document.addEventListener('keydown', (ev) => {
    const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement && document.activeElement.tagName);
    if ((ev.key === '/' && !typing) || ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === 'k')) { ev.preventDefault(); openSearch(); }
  });
  dialog.addEventListener('click', (ev) => { if (ev.target === dialog) dialog.close(); });
}

export { copyText, store };

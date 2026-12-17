/**
 * File: site/assets/lab/boot.js
 * Purpose: Start every Visual Lab scene on a page. Each `.lab-embed[data-lab-scene]`
 *          element names a scene; its module and three.js load only when the
 *          element comes near the viewport. When a scene ships both the original
 *          Claude visualizer (`scenes/<id>.js`, kept untouched) and a Gemini 3D
 *          math/runtime simulation (`scenes-gemini/<id>.js`), this loader renders
 *          a switcher bar so the reader can toggle between both visualizers live.
 *
 * Inputs:  data-lab-scene (scene id), data-lab-autoplay (optional flag),
 *          optional `?visualizer=claude|gemini` URL query parameter,
 *          and localStorage key `nexus.lab.visualizer`.
 * Outputs: a switcher bar (when dual-engine) + a LabPlayer per element (see core.js).
 *
 * Security controls:
 *   - Scene ids are validated against an allow-list regex AND explicit scene sets
 *     and imported only from fixed same-origin relative folders (`./scenes/` or
 *     `./scenes-gemini/`) so markup or query params can never cause arbitrary
 *     module loading (CWE-829, CSP `script-src 'self'`).
 *   - All DOM nodes use `textContent` and CSS classes, never `innerHTML` or
 *     inline styles (CWE-79, CSP `style-src 'self'`).
 *
 * Dependencies: core.js, scenes/*.js, scenes-gemini/*.js (same origin).
 */

const ID = /^[a-z0-9][a-z0-9-]{0,48}$/;
const STORAGE_KEY = 'nxdb.lab.visualizer';

/** Original Claude visualizer scenes (preserved byte-for-byte untouched). */
const CLAUDE_SCENES = new Set([
  'nxdb-physics-bounds',
  'nxdb-detect-windisk',
  'nxdb-bounded-probe',
  'nxdb-tier-planner',
  'nxdb-batched-reads',
  'nxdb-branch-router',
  'nxdb-partition-sketches',
  'nxdb-sliced-sketches',
  'nxdb-focal-composer',
  'nxdb-escalation-policy',
  'nxdb-focal-vs-large',
  'nxdb-guard-registry',
  'nxdb-runtime-guards',
  'nxdb-qwen3guard',
  'nxdb-safeguard-map',
  'nxdb-steering-toggles',
  'nxdb-card-safeguards',
  'nxdb-expiring-guards',
  'nxdb-content-safety',
  'nxdb-partition-v1',
  'nxdb-ed25519-sign',
  'nxdb-moe-hit-placement',
  'nxdb-ssm-snapshots',
  'nxdb-ternary-extents',
  'nxdb-onnx-spatial-audio',
  'nxdb-shared-lru-cache',
  'nxdb-mcp-stdio',
  'nxdb-catdb-bridge',
  'nxdb-mathlib-corpus',
  'nxdb-sparse-ffn',
  'nxdb-memory-layers',
  'nxdb-learned-cdf',
  'nxdb-wear-budget',
  'nxdb-write-probe',
  'nxdb-decision-primitives',
  'nxdb-consolidation-loop',
  'nxdb-count-min-sketch',
  'nxdb-prefix-disk-cache',
  'nxdb-versioned-docs',
  'nxdb-vs-catdb-bench',
  'nxdb-teach-forget',
  'nxdb-fast-open-v2',
  'nxdb-dedup-deep-topics',
  'nxdb-research-import',
  'nxdb-span-and-trim',
  'nxdb-commit-journal',
  'nxdb-lazy-edit-tables',
  'nxdb-chat-hook-desktop',
  'nxdb-explain-timetravel',
  'nxdb-tool-router',
  'nxdb-polyglot-nxm',
  'nxdb-bundle-sweep',
  'nxdb-merge-grow-train',
  'nxdb-notebook-lessons-tiers',
  'nxdb-serve-snapshot',
  'nxdb-twil-8b-eval',
]);

/** Gemini 3D mathematical & runtime simulation scenes (12 dual-engine + 15 extended). */
const GEMINI_SCENES = new Set([
  'nxdb-physics-bounds',
  'nxdb-detect-windisk',
  'nxdb-bounded-probe',
  'nxdb-tier-planner',
  'nxdb-batched-reads',
  'nxdb-branch-router',
  'nxdb-partition-sketches',
  'nxdb-sliced-sketches',
  'nxdb-focal-composer',
  'nxdb-escalation-policy',
  'nxdb-focal-vs-large',
  'nxdb-guard-registry',
  'nxdb-runtime-guards',
  'nxdb-qwen3guard',
  'nxdb-safeguard-map',
  'nxdb-steering-toggles',
  'nxdb-card-safeguards',
  'nxdb-expiring-guards',
  'nxdb-content-safety',
  'nxdb-partition-v1',
  'nxdb-ed25519-sign',
  'nxdb-moe-hit-placement',
  'nxdb-ssm-snapshots',
  'nxdb-ternary-extents',
  'nxdb-onnx-spatial-audio',
  'nxdb-shared-lru-cache',
  'nxdb-mcp-stdio',
  'nxdb-catdb-bridge',
  'nxdb-mathlib-corpus',
  'nxdb-sparse-ffn',
  'nxdb-memory-layers',
  'nxdb-learned-cdf',
  'nxdb-wear-budget',
  'nxdb-write-probe',
  'nxdb-decision-primitives',
  'nxdb-consolidation-loop',
  'nxdb-count-min-sketch',
  'nxdb-prefix-disk-cache',
  'nxdb-versioned-docs',
  'nxdb-vs-catdb-bench',
  'nxdb-teach-forget',
  'nxdb-fast-open-v2',
  'nxdb-dedup-deep-topics',
  'nxdb-research-import',
  'nxdb-span-and-trim',
  'nxdb-commit-journal',
  'nxdb-lazy-edit-tables',
  'nxdb-chat-hook-desktop',
  'nxdb-explain-timetravel',
  'nxdb-tool-router',
  'nxdb-polyglot-nxm',
  'nxdb-bundle-sweep',
  'nxdb-merge-grow-train',
  'nxdb-notebook-lessons-tiers',
  'nxdb-serve-snapshot',
  'nxdb-twil-8b-eval',
]);

/** Read preferred visualizer engine ('claude' | 'gemini'), validated strictly. */
function readPreferredEngine() {
  try {
    const qp = new URLSearchParams(window.location.search).get('visualizer');
    if (qp === 'claude' || qp === 'gemini') return qp;
  } catch { /* ignore malformed URL */ }
  try {
    const saved = window.localStorage.getItem(STORAGE_KEY);
    if (saved === 'claude' || saved === 'gemini') return saved;
  } catch { /* storage disabled */ }
  return 'claude';
}

/** Persist preferred visualizer engine safely. */
function savePreferredEngine(engine) {
  if (engine !== 'claude' && engine !== 'gemini') return;
  try { window.localStorage.setItem(STORAGE_KEY, engine); } catch { /* ignore */ }
}

/** Create an element with class and text (CWE-79: textContent only). */
function el(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

/** Load one scene into its element, mounting the Claude/Gemini switcher when both exist. */
async function start(host) {
  if (host.dataset.labStarted) return;
  host.dataset.labStarted = '1';
  const id = host.dataset.labScene || '';
  // SECURITY: allow-listed id and fixed relative folder (CWE-829).
  if (!ID.test(id) || (!CLAUDE_SCENES.has(id) && !GEMINI_SCENES.has(id))) {
    host.textContent = 'Unknown scene.';
    return;
  }
  const hasClaude = CLAUDE_SCENES.has(id);
  const hasGemini = GEMINI_SCENES.has(id);
  const autoplay = host.hasAttribute('data-lab-autoplay');

  host.textContent = '';
  const switcher = el('div', 'lab-switcher');
  switcher.setAttribute('role', 'toolbar');
  switcher.setAttribute('aria-label', 'Visualizer engine selector');
  const stageHost = el('div', 'lab-stage-host');

  let activeEngine = hasClaude && hasGemini ? readPreferredEngine() : (hasClaude ? 'claude' : 'gemini');
  let player = null;
  let loadSeq = 0;

  let btnClaude = null;
  let btnGemini = null;
  let statusBadge = null;

  if (hasClaude && hasGemini) {
    switcher.append(el('span', 'lab-switcher-label', 'Visualizer:'));
    const grp = el('div', 'lab-switcher-group');
    btnClaude = el('button', 'btn lab-sw-btn', 'Claude Visualizer (Original)');
    btnClaude.type = 'button';
    btnClaude.dataset.engine = 'claude';
    btnGemini = el('button', 'btn lab-sw-btn', 'Gemini Visualizer (3D Math & Runtime Sim)');
    btnGemini.type = 'button';
    btnGemini.dataset.engine = 'gemini';
    grp.append(btnClaude, btnGemini);
    statusBadge = el('span', 'lab-switcher-note', 'Original Claude visualizer preserved untouched · switch anytime');
    switcher.append(grp, statusBadge);
  } else if (hasGemini) {
    switcher.append(
      el('span', 'lab-switcher-label', 'Visualizer:'),
      el('span', 'chip chip-req', 'Gemini 3D Math & Runtime Simulation'),
      el('span', 'lab-switcher-note', 'Interactive Three.js simulation with live formulas and runtime telemetry'),
    );
  }

  if (switcher.childNodes.length) host.append(switcher);
  host.append(stageHost);

  const syncButtons = () => {
    if (btnClaude) {
      btnClaude.classList.toggle('is-on', activeEngine === 'claude');
      btnClaude.setAttribute('aria-pressed', String(activeEngine === 'claude'));
    }
    if (btnGemini) {
      btnGemini.classList.toggle('is-on', activeEngine === 'gemini');
      btnGemini.setAttribute('aria-pressed', String(activeEngine === 'gemini'));
    }
    host.dataset.labEngine = activeEngine;
  };

  const mount = async (engine) => {
    const seq = ++loadSeq;
    activeEngine = engine;
    syncButtons();
    if (player && typeof player.destroy === 'function') {
      player.destroy();
      player = null;
    }
    stageHost.textContent = '';
    stageHost.append(el('p', 'muted lab-loading', `Loading ${engine === 'gemini' ? 'Gemini 3D simulation' : 'Claude visualizer'} …`));
    try {
      // SECURITY: fixed allow-listed relative module paths only (CWE-829).
      const modPath = engine === 'gemini' ? `./scenes-gemini/${id}.js` : `./scenes/${id}.js`;
      const [{ LabPlayer }, mod] = await Promise.all([import('./core.js'), import(modPath)]);
      if (seq !== loadSeq) return; // superseded by a newer toggle click
      player = new LabPlayer(stageHost, mod.default, { autoplay });
      host.labPlayer = player;
    } catch (err) {
      if (seq !== loadSeq) return;
      stageHost.textContent = '';
      stageHost.append(el('p', 'muted', 'This scene could not start in this browser.'));
      console.error('[lab]', engine, id, err);
    }
  };

  if (btnClaude) {
    btnClaude.addEventListener('click', () => {
      if (activeEngine === 'claude') return;
      savePreferredEngine('claude');
      mount('claude');
    });
  }
  if (btnGemini) {
    btnGemini.addEventListener('click', () => {
      if (activeEngine === 'gemini') return;
      savePreferredEngine('gemini');
      mount('gemini');
    });
  }

  await mount(activeEngine);
}

const hosts = [...document.querySelectorAll('.lab-embed[data-lab-scene]')];
if ('IntersectionObserver' in window) {
  const io = new IntersectionObserver((entries) => {
    for (const en of entries) {
      if (en.isIntersecting) { io.unobserve(en.target); start(en.target); }
    }
  }, { rootMargin: '600px 0px' });
  for (const h of hosts) io.observe(h);
} else {
  for (const h of hosts) start(h);
}

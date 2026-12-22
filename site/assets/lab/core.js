/**
 * File: site/assets/lab/core.js
 * Purpose: The Visual Lab player. One instance turns a `.lab-embed[data-lab-scene]`
 *          element into a bounded 3D stage with text labels, a caption, working
 *          transport controls (play, pause, back, next, reset, speed, scrubber),
 *          scene parameters and a state panel (RAM meters, tables, event log,
 *          formulas).
 *
 * How a scene works: a scene module exports a definition object. `simulate()`
 *          runs the algorithm being explained ONCE, in plain JavaScript, and
 *          returns a list of steps, each with a caption and a full snapshot of
 *          the state after that step. Playing, pausing, stepping and scrubbing
 *          only choose which two snapshots to draw between, so every control
 *          works the same way in every scene and the picture can never drift
 *          from the numbers in the panel. `draw()` places the 3D objects and
 *          the DOM labels; `panel()` describes the side panel as data.
 *
 * Inputs:  the scene definition (same-origin module), the reader's clicks and keys.
 * Outputs: DOM inside the embed element; a WebGL canvas.
 *
 * Security controls:
 *   - CSP (script-src 'self', style-src 'self'): no inline script or style; all text
 *     is set with textContent and all positions through the CSSOM, never innerHTML
 *     (CWE-79).
 *   - No network access: scenes are pure functions of their parameters.
 *   - Bounded work: the player renders only while visible and only when something
 *     changed; parameter ranges are clamped before a scene sees them (CWE-400).
 *
 * Dependencies: three.js r187 (vendored at site/vendor/three, see vendor.mjs).
 */

import * as THREE from '../../vendor/three/three.module.js';

/* ------------------------------------------------------------------ small DOM helpers */

/** Create an element with a class and optional text. */
function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined && text !== null) e.textContent = String(text);
  return e;
}

/** Create a button. */
function button(label, cls, title) {
  const b = el('button', `btn ${cls || ''}`.trim(), label);
  b.type = 'button';
  if (title) { b.title = title; b.setAttribute('aria-label', title); }
  return b;
}

const SVG_NS = 'http://www.w3.org/2000/svg';
function svg(tag, attrs) {
  const e = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) e.setAttribute(k, String(v));
  return e;
}

/** Ease in-out so movement reads as deliberate. */
export const ease = (k) => (k < 0.5 ? 2 * k * k : 1 - ((-2 * k + 2) ** 2) / 2);
/** Linear interpolation. */
export const lerp = (a, b, k) => a + (b - a) * k;
/** Clamp. */
export const clamp = (v, lo, hi) => Math.min(hi, Math.max(lo, v));

/** Human byte size (binary units, like the engine's reports). */
export function bytes(n) {
  const v = Number(n) || 0;
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let i = 0; let x = Math.abs(v);
  while (x >= 1024 && i < units.length - 1) { x /= 1024; i++; }
  return `${v < 0 ? '-' : ''}${x >= 100 || i === 0 ? x.toFixed(0) : x.toFixed(1)} ${units[i]}`;
}

/** Deep copy of a plain snapshot (scenes keep only JSON-like data in snapshots). */
export function snap(obj) {
  return JSON.parse(JSON.stringify(obj));
}

/** Seeded pseudo-random numbers so a scene shows the same run every time (not for secrets). */
export function rng(seed) {
  let s = (seed >>> 0) || 1;
  return () => {
    s ^= s << 13; s >>>= 0; s ^= s >>> 17; s ^= s << 5; s >>>= 0;
    return s / 4294967296;
  };
}

/* ------------------------------------------------------------------ colours from the theme */

const COLOR_KEYS = ['accent', 'green', 'amber', 'red', 'violet', 'cyan', 'orange', 'text', 'text-2', 'muted', 'border', 'border-strong', 'surface', 'surface-2', 'bg', 'bg-2'];

function readColors() {
  const cs = getComputedStyle(document.documentElement);
  const out = {};
  for (const k of COLOR_KEYS) {
    const v = cs.getPropertyValue(`--${k}`).trim();
    out[k] = new THREE.Color(v || '#888888');
  }
  return out;
}

/* ------------------------------------------------------------------ the player */

const SPEEDS = [0.5, 1, 2, 4];

export class LabPlayer {
  /**
   * @param {HTMLElement} host  the `.lab-embed` element
   * @param {object} def        the scene definition
   * @param {object} opts       { autoplay: boolean }
   */
  constructor(host, def, opts = {}) {
    this.host = host;
    this.def = def;
    this.opts = opts;
    this.params = {};
    for (const p of def.params || []) this.params[p.id] = p.value;
    this.mode = def.modes ? def.modes.value : null;
    this.t = 0;              // time in seconds along the timeline
    this.playing = false;
    this.oneStep = -1;       // >= 0 while "Next" plays one step and stops at its end
    this.speed = 1;
    this.visible = false;
    this.dirty = true;
    this.labels = new Map();
    this.lastPanelAt = -1;
    this.lastStep = -1;
    this.buildDom();
    this.initGl();
    this.rebuild();
    this.bindEvents();
  }

  /* ---------- DOM ---------- */

  buildDom() {
    const d = this.def;
    this.host.textContent = '';
    const lab = el('div', 'lab');
    lab.setAttribute('role', 'group');
    lab.setAttribute('aria-label', `Interactive scene: ${d.title}`);
    const main = el('div', 'lab-main');
    this.stage = el('div', 'lab-stage');
    this.stage.tabIndex = 0;
    this.stage.setAttribute('aria-label', `${d.title}. Space plays or pauses, arrow keys step.`);
    this.labelLayer = el('div', 'lab-labels');
    this.labelLayer.setAttribute('aria-hidden', 'true');
    this.hint = el('div', 'lab-hint', 'Drag to turn · Shift+wheel or pinch to zoom · double-click to reset the view');
    this.stage.append(this.labelLayer, this.hint);

    this.caption = el('div', 'lab-caption');
    this.capTitle = el('b');
    this.capText = el('span');
    this.caption.setAttribute('aria-live', 'polite');
    this.caption.append(this.capTitle, this.capText);

    const bar = el('div', 'lab-bar');
    this.btnReset = button('Reset', '', 'Back to the start');
    this.btnBack = button('◀ Back', '', 'Previous step');
    this.btnPlay = button('▶ Play', 'btn-primary', 'Play');
    this.btnNext = button('Next ▶', '', 'Play the next step, then stop');
    this.speedSel = el('select');
    this.speedSel.setAttribute('aria-label', 'Speed');
    for (const s of SPEEDS) {
      const o = el('option', '', `${s}×`); o.value = String(s); if (s === 1) o.selected = true;
      this.speedSel.append(o);
    }
    this.scrub = el('input', 'lab-time');
    this.scrub.type = 'range'; this.scrub.min = '0'; this.scrub.max = '1000'; this.scrub.value = '0';
    this.scrub.setAttribute('aria-label', 'Timeline');
    this.stepOut = el('span', 'lab-step');
    bar.append(this.btnReset, this.btnBack, this.btnPlay, this.btnNext, this.speedSel, this.scrub, this.stepOut);

    const params = el('div', 'lab-params');
    this.paramInputs = [];
    if (d.modes) {
      const lab2 = el('label', '', d.modes.label);
      const sel = el('select');
      for (const o of d.modes.options) {
        const opt = el('option', '', o.label); opt.value = o.id; if (o.id === this.mode) opt.selected = true;
        sel.append(opt);
      }
      sel.addEventListener('change', () => { this.mode = sel.value; this.rebuild(); });
      lab2.append(sel);
      params.append(lab2);
    }
    for (const p of d.params || []) {
      const lab3 = el('label', '', p.label);
      const inp = el('input');
      inp.type = 'range'; inp.min = String(p.min); inp.max = String(p.max); inp.step = String(p.step || 1); inp.value = String(p.value);
      const out = el('output', '', this.fmtParam(p, p.value));
      inp.addEventListener('input', () => { out.textContent = this.fmtParam(p, Number(inp.value)); });
      inp.addEventListener('change', () => {
        // SECURITY/robustness: clamp to the declared range before the scene sees it (CWE-20).
        this.params[p.id] = clamp(Number(inp.value), p.min, p.max);
        this.rebuild();
      });
      lab3.append(inp, out);
      params.append(lab3);
      this.paramInputs.push(inp);
    }

    const legend = el('div', 'lab-legend');
    for (const [sw, text] of d.legend || []) {
      const s = el('span'); s.append(el('i', `sw-${sw}`), document.createTextNode(text)); legend.append(s);
    }

    main.append(this.stage, this.caption, bar);
    if (params.childNodes.length) main.append(params);
    if (legend.childNodes.length) main.append(legend);
    this.panelEl = el('aside', 'lab-panel');
    this.panelEl.setAttribute('aria-label', 'State of the scene');
    lab.append(main, this.panelEl);
    this.host.append(lab);
  }

  fmtParam(p, v) {
    return p.format ? p.format(v) : `${v}${p.unit ? ` ${p.unit}` : ''}`;
  }

  /* ---------- WebGL ---------- */

  initGl() {
    this.colors = readColors();
    this.scene = new THREE.Scene();
    this.root = new THREE.Group();
    this.scene.add(this.root);
    const cam = this.def.camera || {};
    this.camera = new THREE.PerspectiveCamera(cam.fov || 38, 1, 0.1, 500);
    this.target = new THREE.Vector3(...(cam.target || [0, 0, 0]));
    const p0 = new THREE.Vector3(...(cam.pos || [0, 6, 16]));
    const off = p0.clone().sub(this.target);
    this.orbit0 = { r: off.length(), az: Math.atan2(off.x, off.z), el: Math.asin(off.y / off.length()) };
    this.orbit = { ...this.orbit0 };
    this.placeCamera();
    this.scene.add(new THREE.HemisphereLight(0xffffff, 0x445566, 1.6));
    const dl = new THREE.DirectionalLight(0xffffff, 1.4);
    dl.position.set(6, 12, 8);
    this.scene.add(dl);
    try {
      this.renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true, powerPreference: 'low-power' });
      this.renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
      this.renderer.outputColorSpace = THREE.SRGBColorSpace;
      this.stage.prepend(this.renderer.domElement);
      this.renderer.domElement.setAttribute('aria-hidden', 'true');
    } catch {
      // No WebGL: the captions, controls and panel still explain everything.
      this.renderer = null;
      const fb = el('div', 'lab-fallback', 'This browser could not start WebGL, so the 3D picture is off. The steps, the captions and the state panel still work.');
      this.stage.prepend(fb);
    }
    this.resize();
  }

  placeCamera() {
    const { r, az, el: e } = this.orbit;
    this.camera.position.set(
      this.target.x + r * Math.cos(e) * Math.sin(az),
      this.target.y + r * Math.sin(e),
      this.target.z + r * Math.cos(e) * Math.cos(az),
    );
    this.camera.lookAt(this.target);
    this.dirty = true;
  }

  resize() {
    const w = this.stage.clientWidth || 600;
    const h = this.stage.clientHeight || 400;
    this.w = w; this.h = h;
    this.camera.aspect = w / h;
    // Scenes are laid out for a stage about one and a half times as wide as it is tall. On a taller stage (a phone)
    // pull back just far enough that the same width of the scene stays in view. The earlier rule went by pixel width
    // alone and made scenes on a phone about a fifth smaller than they had to be.
    this.camera.zoom = clamp((w / h) / 1.55, 0.5, 1);
    // Labels use a slightly smaller type on a narrow stage (see site.css), so more of them fit beside their objects.
    const narrow = w < 520;
    if (this.labelLayer && this.narrow !== narrow) {
      this.narrow = narrow;
      this.labelLayer.classList.toggle('is-narrow', narrow);
      // The type size changed, so every label has to be measured again.
      for (const rec of this.labels.values()) rec.size = null;
    }
    this.camera.updateProjectionMatrix();
    if (this.renderer) this.renderer.setSize(w, h, false);
    this.dirty = true;
  }

  /* ---------- helpers handed to scenes ---------- */

  /** Theme colour by token name. */
  color(name) { return this.colors[name] || this.colors.accent; }

  /** Material cache keyed by colour token and options; colours follow the theme. */
  mat(name, o = {}) {
    this.mats = this.mats || new Map();
    const key = `${name}|${o.opacity ?? 1}|${o.emissive ?? 0}|${o.wire ? 1 : 0}|${o.basic ? 1 : 0}`;
    if (!this.mats.has(key)) {
      const opts = { color: this.color(name).clone(), transparent: (o.opacity ?? 1) < 1, opacity: o.opacity ?? 1, wireframe: !!o.wire };
      const m = o.basic ? new THREE.MeshBasicMaterial(opts) : new THREE.MeshStandardMaterial({ ...opts, roughness: 0.55, metalness: 0.05 });
      if (!o.basic && o.emissive) { m.emissive = this.color(name).clone(); m.emissiveIntensity = o.emissive; }
      if (m.transparent) m.depthWrite = false;
      m.userData.token = name;
      this.mats.set(key, m);
    }
    return this.mats.get(key);
  }

  /** Line material (for edges, arrows, budget lines). */
  lineMat(name, opacity = 1) {
    this.lmats = this.lmats || new Map();
    const key = `${name}|${opacity}`;
    if (!this.lmats.has(key)) {
      const m = new THREE.LineBasicMaterial({ color: this.color(name).clone(), transparent: opacity < 1, opacity });
      m.userData.token = name;
      this.lmats.set(key, m);
    }
    return this.lmats.get(key);
  }

  /** A box with outlined edges. Returns the mesh; edges are a child. */
  box(w, h, d, matName, o = {}) {
    const g = new THREE.BoxGeometry(w, h, d);
    const m = new THREE.Mesh(g, this.mat(matName, o));
    if (o.edges !== false) {
      const e = new THREE.LineSegments(new THREE.EdgesGeometry(g), this.lineMat(o.edgeColor || 'border-strong', o.edgeOpacity ?? 0.9));
      m.add(e);
    }
    return m;
  }

  /** A sphere mesh using the theme material cache. */
  sphere(r, matName, o = {}) {
    const seg = o.segments || 16;
    const g = new THREE.SphereGeometry(r, seg, seg);
    return new THREE.Mesh(g, this.mat(matName, o));
  }

  /** Set a mesh's colour token (material swap from the cache). */
  paint(mesh, matName, o = {}) {
    const m = this.mat(matName, o);
    if (mesh.material !== m) { mesh.material = m; this.dirty = true; }
  }

  /** A polyline through points. */
  line(points, color = 'muted', opacity = 1) {
    const g = new THREE.BufferGeometry().setFromPoints(points.map((p) => (p.isVector3 ? p : new THREE.Vector3(...p))));
    return new THREE.Line(g, this.lineMat(color, opacity));
  }

  /**
   * A DOM label that follows a 3D point.
   * @returns {{set:Function, at:Function, show:Function}}
   */
  label(key) {
    if (this.labels.has(key)) return this.labels.get(key).api;
    const node = el('div', 'lab-label');
    const main = el('span');
    const sub = el('small');
    node.append(main, sub);
    node.hidden = true;
    this.labelLayer.append(node);
    const rec = { node, main, sub, pos: new THREE.Vector3(), shown: false, text: '', subText: '', cls: '' };
    rec.api = {
      set: (text, subText = '', cls = '') => {
        if (text !== rec.text) { rec.text = text; main.textContent = text; }
        if (subText !== rec.subText) { rec.subText = subText; sub.textContent = subText; sub.hidden = !subText; }
        if (cls !== rec.cls) { rec.cls = cls; node.className = `lab-label${cls ? ` ${cls.split(' ').map((c) => `is-${c}`).join(' ')}` : ''}`; }
        return rec.api;
      },
      at: (x, y, z) => {
        if (x && x.isVector3) rec.pos.copy(x); else rec.pos.set(x, y, z);
        return rec.api;
      },
      show: (on = true) => { rec.shown = !!on; return rec.api; },
    };
    this.labels.set(key, rec);
    return rec.api;
  }

  /* ---------- timeline ---------- */

  rebuild() {
    // Drop the previous build: geometry is disposed, materials stay cached (CWE-400: no GPU leak on rebuild).
    for (const child of [...this.root.children]) {
      child.traverse((o) => { if (o.geometry) o.geometry.dispose(); });
      this.root.remove(child);
    }
    for (const rec of this.labels.values()) rec.node.remove();
    this.labels.clear();
    const sim = this.def.simulate({ ...this.params }, this.mode);
    this.initial = sim.initial;
    this.steps = sim.steps;
    this.ends = [];
    let acc = 0;
    for (const s of this.steps) { acc += s.dur ?? 1.6; this.ends.push(acc); }
    this.total = acc || 1;
    this.view = this.def.build(this, { ...this.params }, this.mode, sim);
    this.t = 0;
    this.playing = false;
    this.oneStep = -1;
    this.lastStep = -2;
    this.updateButtons();
    this.frame(true);
  }

  /** Index of the step that is playing at time t, and its local progress. */
  locate(t) {
    if (!this.steps.length) return { i: -1, k: 1 };
    if (t <= 0) return { i: 0, k: 0 };
    // A time exactly at a step's end belongs to that step (shown finished, k = 1).
    let i = this.ends.findIndex((e) => t <= e + 1e-9);
    if (i < 0) return { i: this.steps.length - 1, k: 1 };
    const start = i === 0 ? 0 : this.ends[i - 1];
    const dur = this.ends[i] - start;
    return { i, k: dur > 0 ? (t - start) / dur : 1 };
  }

  seek(t) {
    this.t = clamp(t, 0, this.total);
    this.dirty = true;
    this.frame(true);
  }

  play() {
    if (this.t >= this.total - 1e-6) this.t = 0;
    this.playing = true; this.oneStep = -1;
    this.updateButtons(); this.kick();
  }

  pause() { this.playing = false; this.oneStep = -1; this.updateButtons(); this.frame(true); }

  next() {
    const { i } = this.locate(this.t);
    // At the very start "Next" plays step 1; anywhere else it plays the step after the current one.
    const target = this.t <= 1e-9 ? 0 : i + 1;
    if (target >= this.steps.length) { this.seek(this.total); return; }
    this.t = target === 0 ? 0 : this.ends[target - 1];
    this.oneStep = target; this.playing = true;
    this.updateButtons(); this.kick();
  }

  back() {
    const { i } = this.locate(this.t);
    // Jump to the end state of the previous step (or the start).
    this.playing = false; this.oneStep = -1;
    this.seek(i - 1 < 0 ? 0 : this.ends[i - 1]);
    this.updateButtons();
  }

  reset() { this.playing = false; this.oneStep = -1; this.seek(0); this.updateButtons(); }

  updateButtons() {
    this.btnPlay.textContent = this.playing && this.oneStep < 0 ? '❚❚ Pause' : '▶ Play';
    this.btnPlay.setAttribute('aria-label', this.playing && this.oneStep < 0 ? 'Pause' : 'Play');
    this.btnPlay.setAttribute('aria-pressed', String(this.playing && this.oneStep < 0));
  }

  /* ---------- frame loop ---------- */

  kick() {
    if (this.raf || !this.visible) return;
    this.prevNow = performance.now();
    const loop = (now) => {
      this.raf = 0;
      const dt = Math.min(0.1, (now - this.prevNow) / 1000);
      this.prevNow = now;
      if (this.playing) {
        this.t += dt * this.speed;
        if (this.oneStep >= 0 && this.t >= this.ends[this.oneStep]) {
          this.t = this.ends[this.oneStep]; this.playing = false; this.oneStep = -1; this.updateButtons();
        }
        if (this.t >= this.total) {
          this.t = this.total; this.playing = false; this.updateButtons();
        }
        this.dirty = true;
      }
      this.frame(false);
      if ((this.playing || this.dragging || this.dirty) && this.visible) this.raf = requestAnimationFrame(loop);
    };
    this.raf = requestAnimationFrame(loop);
  }

  frame(force) {
    if (!this.steps || !this.steps.length) return;
    const { i, k } = this.locate(this.t);
    const step = this.steps[i];
    const from = i === 0 ? this.initial : this.steps[i - 1].snap;
    const ke = ease(clamp(k, 0, 1));
    this.def.draw(this.view, from, step.snap, ke, this, { index: i, raw: k, step });
    // Caption and step counter change once per step.
    if (i !== this.lastStep) {
      this.capTitle.textContent = step.title || '';
      this.capText.textContent = step.text || '';
      this.lastStep = i;
      force = true;
    }
    this.stepOut.textContent = `Step ${i + 1} / ${this.steps.length}`;
    if (document.activeElement !== this.scrub) this.scrub.value = String(Math.round((this.t / this.total) * 1000));
    // Panel: on every step change, and a few times a second while a step animates.
    const now = performance.now();
    if (force || now - this.lastPanelAt > 120) {
      this.lastPanelAt = now;
      this.renderPanel(this.def.panel(step.snap, from, ke, this.params, this.mode));
    }
    this.render();
  }

  render() {
    if (!this.renderer) { this.dirty = false; return; }
    this.renderer.render(this.scene, this.camera);
    // Project labels after the render, with the same camera.
    const v = new THREE.Vector3();
    const live = [];
    for (const rec of this.labels.values()) {
      if (!rec.shown) { if (!rec.node.hidden) rec.node.hidden = true; continue; }
      v.copy(rec.pos).project(this.camera);
      const off = v.z > 1 || v.x < -1.15 || v.x > 1.15 || v.y < -1.15 || v.y > 1.15;
      if (off) { if (!rec.node.hidden) rec.node.hidden = true; continue; }
      if (rec.node.hidden) rec.node.hidden = false;
      rec.x = (v.x * 0.5 + 0.5) * this.w;
      rec.y = (-v.y * 0.5 + 0.5) * this.h;
      live.push(rec);
    }
    this.placeLabels(live);
    this.dirty = false;
  }

  /**
   * Put the visible labels on the stage so that no two cover each other and none hangs over the edge.
   *
   * A label wants to sit on the 3D point it names. Labels are placed one by one, the important ones first; a label
   * that would cover one already placed moves a line up or down (or sideways), then drops its second line, and is
   * hidden only when no free place is left. Moving labels ("packets") are placed last, so they step around the
   * fixed ones instead of pushing them about. Without this, a phone-sized stage shows labels printed on top of
   * each other.
   *
   * @param {Array<object>} live label records with `x`, `y` (wanted centre in stage pixels)
   * Security: reads label sizes and writes CSSOM transforms and classes only; no markup is built (CWE-79).
   *           The work is bounded: at most 18 tries per label (CWE-400).
   */
  placeLabels(live) {
    if (!live.length) return;
    const W = this.w;
    const H = this.h;
    // Sizes change only when a label's text or class changes; measure those once (one layout read per change).
    for (const rec of live) {
      if (!rec.size || rec.sizeKey !== `${rec.text}|${rec.subText}|${rec.cls}`) {
        rec.node.classList.remove('is-tight');
        rec.tight = false;
        const full = [rec.node.offsetWidth, rec.node.offsetHeight];
        let tight = full;
        if (rec.subText) {
          rec.node.classList.add('is-tight');
          tight = [rec.node.offsetWidth, rec.node.offsetHeight];
          rec.node.classList.remove('is-tight');
        }
        rec.size = { full, tight };
        rec.sizeKey = `${rec.text}|${rec.subText}|${rec.cls}`;
      }
    }
    const rank = (rec) => {
      if (/\bpacket\b/.test(rec.cls)) return 4;
      if (/\b(hot|bad|warn|good)\b/.test(rec.cls)) return 0;
      if (/\btitle\b/.test(rec.cls)) return 3;
      if (/\bplain\b/.test(rec.cls)) return 2;
      return 1;
    };
    const order = live.map((rec, i) => ({ rec, i, r: rank(rec) })).sort((a, b) => a.r - b.r || a.i - b.i);
    const placed = [];
    const GAP = 2;
    // The hint line at the bottom of the stage is text too: labels keep off it. Its height is read when the stage
    // size changes (it wraps to two lines on a phone).
    if (this.hint && this.hintFor !== `${W}x${H}`) {
      this.hintFor = `${W}x${H}`;
      this.hintBox = this.hint.offsetHeight ? [this.hint.offsetLeft, this.hint.offsetTop, this.hint.offsetLeft + this.hint.offsetWidth, this.hint.offsetTop + this.hint.offsetHeight] : null;
    }
    if (this.hintBox) placed.push(this.hintBox);
    const hits = (x0, y0, x1, y1) => placed.some((p) => x0 < p[2] + GAP && x1 > p[0] - GAP && y0 < p[3] + GAP && y1 > p[1] - GAP);
    for (const { rec } of order) {
      const lineH = rec.size.full[1] + GAP + 1;
      // Wanted place first. A label gives up its second line before it moves away from the thing it names, and it
      // moves at most three lines up or down (or one label width sideways) before it is hidden.
      const steps = [[0, 0], [0, -1], [0, 1], [0, -2], [0, 2], [-1, 0], [1, 0], [0, -3], [0, 3]];
      const kinds = rec.subText ? [false, true] : [false];
      let done = false;
      for (const [sx, sy] of steps) {
        for (const tight of kinds) {
          const [w, h] = tight ? rec.size.tight : rec.size.full;
          // Keep the whole label on the stage: clamp its centre.
          const cx = clamp(rec.x + sx * (w + 8), w / 2 + 2, Math.max(w / 2 + 2, W - w / 2 - 2));
          const cy = clamp(rec.y + sy * lineH, h / 2 + 2, Math.max(h / 2 + 2, H - h / 2 - 2));
          const box = [cx - w / 2, cy - h / 2, cx + w / 2, cy + h / 2];
          if (hits(box[0], box[1], box[2], box[3])) continue;
          placed.push(box);
          if (rec.tight !== tight) { rec.tight = tight; rec.node.classList.toggle('is-tight', tight); }
          if (rec.crowded) { rec.crowded = false; rec.node.classList.remove('is-crowded'); }
          // CSSOM writes are allowed by the CSP (only style attributes in markup are blocked).
          rec.node.style.transform = `translate(${cx.toFixed(1)}px, ${cy.toFixed(1)}px) translate(-50%, -50%)`;
          done = true;
          break;
        }
        if (done) break;
      }
      if (!done && !rec.crowded) { rec.crowded = true; rec.node.classList.add('is-crowded'); }
    }
  }

  /* ---------- side panel ---------- */

  renderPanel(model) {
    const scroll = this.panelEl.scrollTop;
    const logScroll = this.panelEl.querySelector('.lab-log');
    const logPos = logScroll ? logScroll.scrollTop : 0;
    const frag = document.createDocumentFragment();
    for (const sec of model || []) {
      if (sec.title) frag.append(el('h4', '', sec.title));
      if (sec.kv) {
        const dl = el('dl', 'lab-kv');
        for (const [k, v, cls] of sec.kv) {
          dl.append(el('dt', '', k));
          dl.append(el('dd', cls ? `is-${cls}` : '', v));
        }
        frag.append(dl);
      }
      if (sec.meter) {
        const m = sec.meter;
        const box = el('div', 'lab-meter');
        const s = svg('svg', { viewBox: '0 0 100 10', preserveAspectRatio: 'none', role: 'img', 'aria-label': m.aria || m.label || 'meter' });
        let x = 0;
        for (const part of m.parts || []) {
          const w = clamp((part.value / (m.total || 1)) * 100, 0, 100 - x);
          if (w > 0) s.append(svg('rect', { class: `m-${part.cls || 'used'}`, x: x.toFixed(3), y: 0, width: w.toFixed(3), height: 10 }));
          x += w;
        }
        for (const mark of m.marks || []) {
          const mx = clamp((mark.value / (m.total || 1)) * 100, 0, 100);
          s.append(svg('rect', { class: `m-${mark.cls || 'mark'}`, x: (mx - 0.35).toFixed(3), y: 0, width: 0.7, height: 10 }));
        }
        const p = el('p');
        p.append(el('span', '', m.left || ''), el('span', '', m.right || ''));
        box.append(s, p);
        frag.append(box);
      }
      if (sec.table) {
        const wrap = el('div', 'table-wrap');
        const t = el('table', sec.table.wrap ? 'lab-table is-wrap' : 'lab-table');
        if (sec.table.head) {
          const tr = el('tr');
          for (const h of sec.table.head) tr.append(el('th', '', h));
          const th = el('thead'); th.append(tr); t.append(th);
        }
        const tb = el('tbody');
        for (const row of sec.table.rows || []) {
          const tr = el('tr', row.cls ? `is-${row.cls}` : '');
          for (const c of row.cells) tr.append(el('td', '', c));
          tb.append(tr);
        }
        t.append(tb); wrap.append(t); frag.append(wrap);
      }
      if (sec.log) {
        const ul = el('ul', 'lab-log');
        for (const item of sec.log) ul.append(el('li', item.cls ? `is-${item.cls}` : '', item.text));
        frag.append(ul);
      }
      if (sec.formula) frag.append(el('div', 'lab-formula', sec.formula));
      if (sec.note) frag.append(el('p', 'lab-note', sec.note));
    }
    this.panelEl.replaceChildren(frag);
    this.panelEl.scrollTop = scroll;
    const newLog = this.panelEl.querySelector('.lab-log');
    if (newLog) newLog.scrollTop = logPos > 0 ? newLog.scrollHeight : 0;
  }

  /* ---------- events ---------- */

  bindEvents() {
    this.btnPlay.addEventListener('click', () => (this.playing && this.oneStep < 0 ? this.pause() : this.play()));
    this.btnNext.addEventListener('click', () => this.next());
    this.btnBack.addEventListener('click', () => this.back());
    this.btnReset.addEventListener('click', () => this.reset());
    this.speedSel.addEventListener('change', () => { this.speed = Number(this.speedSel.value) || 1; });
    this.scrub.addEventListener('input', () => {
      this.playing = false; this.oneStep = -1; this.updateButtons();
      this.seek((Number(this.scrub.value) / 1000) * this.total);
    });
    this.stage.addEventListener('keydown', (e) => {
      if (e.key === ' ') { e.preventDefault(); this.btnPlay.click(); }
      else if (e.key === 'ArrowRight') { e.preventDefault(); this.next(); }
      else if (e.key === 'ArrowLeft') { e.preventDefault(); this.back(); }
    });

    // Orbit: drag to turn, Shift+wheel or pinch to zoom; the plain wheel keeps scrolling the page.
    const pointers = new Map();
    let pinch0 = 0; let r0 = 0;
    this.stage.addEventListener('pointerdown', (e) => {
      this.stage.setPointerCapture(e.pointerId);
      pointers.set(e.pointerId, { x: e.clientX, y: e.clientY });
      if (pointers.size === 2) {
        const [a, b] = [...pointers.values()];
        pinch0 = Math.hypot(a.x - b.x, a.y - b.y); r0 = this.orbit.r;
      }
      this.dragging = true; this.kick();
    });
    this.stage.addEventListener('pointermove', (e) => {
      const p = pointers.get(e.pointerId);
      if (!p) return;
      if (pointers.size === 1) {
        this.orbit.az -= (e.clientX - p.x) * 0.006;
        this.orbit.el = clamp(this.orbit.el + (e.clientY - p.y) * 0.005, -1.2, 1.35);
        this.placeCamera();
      }
      p.x = e.clientX; p.y = e.clientY;
      if (pointers.size === 2 && pinch0) {
        const [a, b] = [...pointers.values()];
        const d = Math.hypot(a.x - b.x, a.y - b.y);
        this.orbit.r = clamp(r0 * (pinch0 / Math.max(1, d)), this.orbit0.r * 0.35, this.orbit0.r * 2.2);
        this.placeCamera();
      }
      this.kick();
    });
    const up = (e) => { pointers.delete(e.pointerId); if (!pointers.size) { this.dragging = false; pinch0 = 0; } };
    this.stage.addEventListener('pointerup', up);
    this.stage.addEventListener('pointercancel', up);
    this.stage.addEventListener('wheel', (e) => {
      if (!e.shiftKey && !e.ctrlKey) return;
      e.preventDefault();
      const dy = e.deltaY || e.deltaX;
      this.orbit.r = clamp(this.orbit.r * (1 + Math.sign(dy) * 0.08), this.orbit0.r * 0.35, this.orbit0.r * 2.2);
      this.placeCamera(); this.kick();
    }, { passive: false });
    this.stage.addEventListener('dblclick', () => { this.orbit = { ...this.orbit0 }; this.placeCamera(); this.kick(); });

    // Size and visibility.
    if ('ResizeObserver' in window) {
      this.ro = new ResizeObserver(() => { this.resize(); this.frame(true); });
      this.ro.observe(this.stage);
    }
    this._onTheme = () => {
      this.colors = readColors();
      for (const m of [...(this.mats || new Map()).values(), ...(this.lmats || new Map()).values()]) {
        m.color.copy(this.color(m.userData.token));
        if (m.emissive && m.emissiveIntensity) m.emissive.copy(this.color(m.userData.token));
      }
      this.dirty = true; this.frame(true);
    };
    window.addEventListener('nexus:theme', this._onTheme);
    this.io = new IntersectionObserver((entries) => {
      for (const en of entries) {
        this.visible = en.isIntersecting;
        if (this.visible) {
          this.frame(true);
          const reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
          if (this.opts.autoplay && !this.autoplayed && !reduce) { this.autoplayed = true; this.play(); }
          this.kick();
        }
      }
    }, { threshold: 0.15 });
    this.io.observe(this.stage);
  }

  /**
   * Release WebGL resources, observers, animation frames and DOM listeners so
   * another visualizer engine (e.g. Claude vs Gemini) can mount cleanly in the
   * same container without GPU context leaks (CWE-400).
   */
  destroy() {
    this.playing = false;
    this.visible = false;
    if (this.raf) { cancelAnimationFrame(this.raf); this.raf = 0; }
    if (this.ro) { this.ro.disconnect(); this.ro = null; }
    if (this.io) { this.io.disconnect(); this.io = null; }
    if (this._onTheme) { window.removeEventListener('nexus:theme', this._onTheme); this._onTheme = null; }
    if (this.root) {
      for (const child of [...this.root.children]) {
        child.traverse((o) => { if (o.geometry) o.geometry.dispose(); });
        this.root.remove(child);
      }
    }
    for (const m of (this.mats || new Map()).values()) m.dispose();
    for (const m of (this.lmats || new Map()).values()) m.dispose();
    if (this.mats) this.mats.clear();
    if (this.lmats) this.lmats.clear();
    for (const rec of this.labels.values()) rec.node.remove();
    this.labels.clear();
    if (this.renderer) {
      this.renderer.dispose();
      this.renderer = null;
    }
    this.host.textContent = '';
  }
}

export { THREE };

/**
 * File: site/assets/lab/scenes/_structure_studio.js
 * Purpose: The "structure" view of a Visual Lab (shown under the Claude tab). It draws the parts of one feature
 *          as a small 3D diagram and walks through the steps the lab's model returns. Every word and number
 *          on screen comes from the lab's spec file (site/assets/lab/specs/<id>.js); this file adds none.
 * Inputs:  a spec (repository-owned, checked by site/tools/check-labs.mjs) and the reader's slider values.
 * Outputs: a scene definition for the lab engine in ../core.js.
 * Trust boundary: slider values are cleaned in ../studio-model.js before the model sees them.
 * Security controls:
 *   - CWE-79: all text reaches the page through the engine's textContent calls. No HTML is built here.
 *   - CWE-400: a fixed number of meshes per shape. The engine disposes geometry on every rebuild.
 *   - CWE-754 / fail closed: a spec that fails validation shows one fixed "could not run" step.
 * Dependencies: ../core.js (three.js and the lab player, vendored, same origin), ../studio-model.js.
 */

import { THREE, lerp, snap } from '../core.js';
import { ARCHETYPES, validateSpec, cleanParams, runModel, panelSections, playerParams } from '../studio-model.js';

/** The same four meanings on every lab, so colour always tells the reader the same thing. */
const LEGEND = [
  ['amber', 'The step showing now'],
  ['green', 'Finished and within limits'],
  ['orange', 'Warning'],
  ['red', 'Refused or over a limit'],
];

/** Resting colour of each node, by position. */
const BASE = ['cyan', 'violet', 'cyan', 'violet', 'cyan', 'violet'];

/** A stand-in spec used when the real one is not valid, so the page never draws half a lab. */
function brokenSpec(spec) {
  return {
    id: 'broken',
    title: typeof spec?.title === 'string' ? spec.title.slice(0, 70) : 'Visual Lab',
    summary: 'This lab is not available.',
    status: 'planned',
    statusNote: 'The lab file did not pass its checks.',
    formula: 'not available',
    archetype: 'pipeline',
    nodes: ['Start', 'Check', 'Work', 'Result'],
    sources: [{ path: 'site/assets/lab/studio-model.js', symbols: ['validateSpec'] }],
    controls: [{ id: 'x', label: 'No control', min: 0, max: 1, step: 1, value: 0 }],
    modes: [{ id: 'none', label: 'Not available' }],
    model: () => null,
    checks: [],
  };
}

/**
 * Builds the meshes for one archetype.
 * @param {object} ctx The lab player (gives box, line, label and material helpers).
 * @param {string} arch One of the ARCHETYPES names.
 * @param {string[]} names Node names from the spec, in order.
 * @returns {{groups: THREE.Mesh[][], anchors: THREE.Vector3[]}} Meshes per node and where the moving marker rests.
 */
function buildShape(ctx, arch, names) {
  const g = new THREE.Group();
  ctx.root.add(g);
  const groups = names.map(() => []);
  const anchors = names.map(() => new THREE.Vector3());
  const add = (node, mesh, x, y, z) => { mesh.position.set(x, y, z); g.add(mesh); groups[node].push(mesh); };
  const name = (node, x, y, z) => { ctx.label(`n${node}`).set(names[node], '', 'plain').at(x, y, z).show(); };
  const link = (a, b, tone = 'muted', alpha = 0.7) => g.add(ctx.line([a, b], tone, alpha));

  if (arch === 'tiers') {
    const xs = [-3.7, -1.25, 1.25, 3.7];
    const hs = [1.3, 1.9, 2.5, 1.5];
    xs.forEach((x, i) => {
      add(i, ctx.box(1.55, hs[i], 1.4, BASE[i], { opacity: 0.4 }), x, hs[i] / 2 - 1.3, 0);
      anchors[i].set(x, hs[i] - 1.0, 0.9);
      name(i, x, hs[i] - 0.75, 0);
      if (i > 0) link([xs[i - 1] + 0.8, -0.6, 0], [x - 0.8, -0.6, 0]);
    });
  } else if (arch === 'tree') {
    add(0, ctx.box(1.8, 0.85, 1.1, BASE[0], { opacity: 0.4 }), 0, 2.1, 0);
    anchors[0].set(0, 2.1, 0.8); name(0, 0, 2.85, 0);
    [-2.5, 0, 2.5].forEach((bx) => {
      add(1, ctx.box(1.45, 0.75, 1.0, BASE[1], { opacity: 0.4 }), bx, 0.55, 0);
      link([0, 1.65, 0], [bx, 0.95, 0]);
    });
    anchors[1].set(0, 0.55, 0.8); name(1, -2.5, 1.25, 0);
    for (let li = 0; li < 6; li++) {
      const lx = -3.75 + li * 1.5;
      const parentX = li < 2 ? -2.5 : li < 4 ? 0 : 2.5;
      // The two middle leaves stand for "the ones picked" (node 3); the other four are the rest (node 2).
      add(li === 2 || li === 3 ? 3 : 2, ctx.box(1.05, 0.85, 0.9, BASE[2], { opacity: 0.4 }), lx, -1.25, 0);
      link([parentX, 0.15, 0], [lx, -0.8, 0], 'muted', 0.5);
    }
    anchors[2].set(-3.0, -1.25, 0.8); name(2, -3.0, -1.95, 0);
    anchors[3].set(0, -1.25, 0.8); name(3, 0, -1.95, 0);
  } else if (arch === 'mesh') {
    const pts = [];
    for (let i = 0; i < 6; i++) {
      const a = (i / 6) * Math.PI * 2 - Math.PI / 2;
      const x = Math.cos(a) * 3.5;
      const z = Math.sin(a) * 2.3;
      pts.push([x, 0, z]);
      add(i, ctx.box(1.25, 1.0, 1.05, BASE[i], { opacity: 0.4 }), x, 0, z);
      anchors[i].set(x, 0.75, z); name(i, x, 0.95, z);
    }
    for (let i = 0; i < 6; i++) {
      link(pts[i], pts[(i + 1) % 6], 'violet', 0.6);
      if (i > 0) link(pts[0], pts[i], 'muted', 0.35);
    }
  } else if (arch === 'matrix') {
    for (let r = 0; r < 3; r++) {
      const y = 1.05 - r * 1.05;
      for (let c = 0; c < 4; c++) add(r, ctx.box(1.3, 0.78, 0.75, BASE[r], { opacity: 0.4 }), -3.3 + c * 1.65, y, 0);
      anchors[r].set(-0.8, y, 0.75); name(r, -4.55, y, 0);
    }
    add(3, ctx.box(1.25, 2.9, 1.1, BASE[3], { opacity: 0.4 }), 3.6, 0, 0);
    anchors[3].set(3.6, 0, 0.9); name(3, 3.6, 1.85, 0);
  } else if (arch === 'journal') {
    for (let i = 0; i < 4; i++) {
      const x = -4.1 + i * 2.0;
      add(i, ctx.box(1.45, 1.05, 1.05, BASE[i], { opacity: 0.4 }), x, -0.1, 0);
      anchors[i].set(x, -0.1, 0.85); name(i, x, 0.9, 0);
      link([x + 0.74, -0.1, 0], [x + 1.25, -0.1, 0], 'violet', 0.85);
    }
    add(4, ctx.box(1.9, 2.1, 1.6, BASE[4], { opacity: 0.4 }), 3.9, 0.1, 0);
    anchors[4].set(3.9, 0.1, 1.1); name(4, 3.9, 1.55, 0);
  } else if (arch === 'shield') {
    const xs = [-3.9, -1.3, 1.3, 3.8];
    xs.forEach((x, i) => {
      const gate = i === 1 || i === 2;
      const h = gate ? 2.7 : 1.35;
      add(i, ctx.box(gate ? 0.55 : 1.5, h, gate ? 2.4 : 1.35, BASE[i], { opacity: 0.4 }), x, 0, 0);
      anchors[i].set(x, 0, gate ? 1.4 : 0.9); name(i, x, h / 2 + 0.45, 0);
    });
    link([-3.9, 0, 0], [3.8, 0, 0]);
  } else if (arch === 'wave') {
    // Fixed bar heights: this is a picture of four stages, not a signal. Nothing here stands for a measurement.
    const hs = [1.2, 1.5, 1.7, 1.4, 1.1, 1.6, 1.8, 1.3];
    for (let i = 0; i < 8; i++) {
      const node = i >> 1;
      const x = -3.85 + i * 1.1;
      add(node, ctx.box(0.75, hs[i], 0.85, BASE[node], { opacity: 0.4 }), x, hs[i] / 2 - 0.9, 0);
      if (i % 2 === 0) { anchors[node].set(x + 0.55, 0.2, 0.8); name(node, x + 0.55, 1.45, 0); }
    }
  } else {
    // pipeline: one start, two parallel stages, a join and a result.
    const at = [[-4.0, 0], [-1.3, 1.1], [-1.3, -1.1], [1.5, 0], [4.0, 0]];
    const owner = [0, 1, 1, 2, 3];
    at.forEach(([x, y], i) => add(owner[i], ctx.box(1.65, 1.05, 1.1, BASE[owner[i]], { opacity: 0.4 }), x, y, 0));
    anchors[0].set(-4.0, 0, 0.85); name(0, -4.0, 0.9, 0);
    anchors[1].set(-1.3, 0, 0.85); name(1, -1.3, 2.0, 0);
    anchors[2].set(1.5, 0, 0.85); name(2, 1.5, 0.9, 0);
    anchors[3].set(4.0, 0, 0.85); name(3, 4.0, 0.9, 0);
    link([-3.15, 0, 0], [-2.15, 1.1, 0]); link([-3.15, 0, 0], [-2.15, -1.1, 0]);
    link([-0.45, 1.1, 0], [0.65, 0, 0]); link([-0.45, -1.1, 0], [0.65, 0, 0]);
    link([2.35, 0, 0], [3.15, 0, 0]);
  }
  return { groups, anchors };
}

/**
 * Turns a lab spec into a scene for the lab engine.
 * @param {object} rawSpec The default export of site/assets/lab/specs/<id>.js.
 * @returns {object} A scene definition (title, camera, legend, modes, params, simulate, build, draw, panel).
 * Security: the spec is validated first; an invalid spec is replaced by a fixed placeholder (fail closed).
 */
export function createStructureScene(rawSpec) {
  const spec = validateSpec(rawSpec).length === 0 ? rawSpec : brokenSpec(rawSpec);
  const nodeCount = ARCHETYPES[spec.archetype];
  // The last result is kept so the side panel does not run the model again on every frame.
  let memo = { key: '', run: null };
  const getRun = (p, modeId) => {
    const key = `${modeId}|${JSON.stringify(cleanParams(spec, p))}`;
    if (memo.key !== key) memo = { key, run: runModel(spec, p, modeId) };
    return memo.run;
  };

  return {
    title: spec.title,
    camera: { pos: [0, 1.9, 10.8], target: [0, 0.1, 0], fov: 43 },
    legend: LEGEND,
    modes: { label: 'Case', value: spec.modes[0].id, options: spec.modes.map((m) => ({ id: m.id, label: m.label })) },
    params: playerParams(spec),

    /**
     * Runs the model for the current sliders and returns one snapshot per step.
     * Each snapshot records which node is active and what state every node has reached so far.
     */
    simulate(p, modeId) {
      const run = getRun(p, modeId);
      const reached = new Array(nodeCount).fill('idle');
      const initial = snap({ index: -1, node: run.steps[0].node, state: 'ok', reached, total: run.steps.length });
      const steps = run.steps.map((s, i) => {
        // A node keeps the worst state it has shown: once red it stays red.
        const before = reached[s.node];
        reached[s.node] = before === 'bad' || s.state === 'bad' ? 'bad' : (before === 'warn' || s.state === 'warn' ? 'warn' : 'ok');
        return {
          title: `${i + 1}. ${s.title}`,
          text: s.text,
          dur: 1.8,
          snap: snap({ index: i, node: s.node, state: s.state, reached, total: run.steps.length }),
        };
      });
      return { initial, steps };
    },

    build(ctx) {
      const shape = buildShape(ctx, spec.archetype, spec.nodes);
      const marker = ctx.sphere(0.24, 'amber', { emissive: 0.5, segments: 18 });
      ctx.root.add(marker);
      return { ...shape, marker };
    },

    draw(view, from, to, k, ctx) {
      const a = view.anchors[from.node];
      const b = view.anchors[to.node];
      // The marker travels from the last step's node to this one in a low arc.
      view.marker.position.set(lerp(a.x, b.x, k), lerp(a.y, b.y, k) + Math.sin(k * Math.PI) * 0.6, lerp(a.z, b.z, k));
      const done = to.index === to.total - 1 && k >= 1;
      const tone = to.state === 'bad' ? 'red' : to.state === 'warn' ? 'orange' : (done ? 'green' : 'amber');
      ctx.paint(view.marker, tone, { emissive: 0.55 });

      view.groups.forEach((meshes, node) => {
        const state = to.reached[node];
        const active = node === to.node;
        let colour = BASE[node];
        let opacity = 0.24;
        let emissive = 0;
        if (state === 'bad') { colour = 'red'; opacity = 0.85; emissive = active ? 0.35 : 0.1; }
        else if (state === 'warn') { colour = 'orange'; opacity = 0.85; emissive = active ? 0.35 : 0.1; }
        else if (active) { colour = done ? 'green' : 'amber'; opacity = 0.9; emissive = 0.36; }
        else if (state === 'ok') { colour = 'green'; opacity = 0.7; emissive = 0.08; }
        const pulse = active ? 1 + 0.1 * Math.sin(k * Math.PI) : 1;
        for (const mesh of meshes) {
          ctx.paint(mesh, colour, { opacity, emissive });
          mesh.scale.set(pulse, pulse, pulse);
        }
      });
    },

    panel(to, _from, _k, params, modeId) {
      return panelSections(spec, getRun(params, modeId), to.index);
    },
  };
}

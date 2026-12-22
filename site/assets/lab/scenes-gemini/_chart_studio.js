/**
 * File: site/assets/lab/scenes-gemini/_chart_studio.js
 * Purpose: The "chart" view of a Visual Lab (shown under the Gemini tab). It draws the lab's main number as a
 *          row of 3D bars across the whole range of the first slider, marks where the reader's own setting
 *          sits, and steps through the same steps as the structure view. Every bar height is the value the
 *          lab's model returns for that slider position; nothing is random or made up.
 * Inputs:  a spec (repository-owned, checked by site/tools/check-labs.mjs) and the reader's slider values.
 * Outputs: a scene definition for the lab engine in ../core.js.
 * Trust boundary: slider values are cleaned in ../studio-model.js before the model sees them.
 * Security controls:
 *   - CWE-79: all text reaches the page through the engine's textContent calls. No HTML is built here.
 *   - CWE-400: at most 12 bars and 8 step tiles. The engine disposes geometry on every rebuild.
 *   - CWE-754 / fail closed: a spec that fails validation shows one fixed "could not run" step.
 * Dependencies: ../core.js (three.js and the lab player, vendored, same origin), ../studio-model.js.
 */

import { THREE, snap } from '../core.js';
import { validateSpec, cleanParams, runModel, sampleFirstControl, panelSections, fmt } from '../studio-model.js';

const LEGEND = [
  ['cyan', 'The number at other settings'],
  ['amber', 'Your setting'],
  ['orange', 'Setting that gives a warning'],
  ['red', 'Setting that is refused or over a limit'],
];

const WIDTH = 8.4; // how far the bars spread, in scene units
const TALL = 3.2;  // height of the tallest bar
const FLOOR = -1.3;

/** Same stand-in as the structure view: an invalid spec never draws half a lab. */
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
 * Turns a lab spec into a chart scene for the lab engine.
 * @param {object} rawSpec The default export of site/assets/lab/specs/<id>.js.
 * @returns {object} A scene definition (title, camera, legend, modes, params, simulate, build, draw, panel).
 * Security: the spec is validated first; an invalid spec is replaced by a fixed placeholder (fail closed).
 */
export function createChartScene(rawSpec) {
  const spec = validateSpec(rawSpec).length === 0 ? rawSpec : brokenSpec(rawSpec);
  const first = spec.controls[0];
  const unitOf = (u) => (u ? ` ${u}` : '');
  // The last result is kept so the side panel does not run the model again on every frame.
  let memo = { key: '', run: null, series: null };
  const getRun = (p, modeId) => {
    const key = `${modeId}|${JSON.stringify(cleanParams(spec, p))}`;
    if (memo.key !== key) {
      const run = runModel(spec, p, modeId);
      memo = { key, run, series: sampleFirstControl(spec, run.p, run.mode) };
    }
    return memo;
  };

  return {
    title: spec.title,
    camera: { pos: [0, 2.0, 10.4], target: [0, 0.35, 0], fov: 43 },
    legend: LEGEND,
    modes: { label: 'Case', value: spec.modes[0].id, options: spec.modes.map((m) => ({ id: m.id, label: m.label })) },
    params: spec.controls,

    /** Runs the model at the reader's setting and across the first slider's range. */
    simulate(p, modeId) {
      const { run, series } = getRun(p, modeId);
      const base = { total: run.steps.length, series, metric: run.metric, x: run.p[first.id] };
      const initial = snap({ ...base, index: -1, state: 'ok' });
      const steps = run.steps.map((s, i) => ({
        title: `${i + 1}. ${s.title}`,
        text: s.text,
        dur: 1.8,
        snap: snap({ ...base, index: i, state: s.state }),
      }));
      return { initial, steps };
    },

    build(ctx, _p, _mode, sim) {
      const g = new THREE.Group();
      ctx.root.add(g);
      const s0 = sim.initial;
      const n = s0.series.length;
      // One scale for bars, the reader's own value and the limit line, so heights can be compared by eye.
      const top = Math.max(s0.metric.value, s0.metric.limit ?? 0, ...s0.series.map((b) => b.value), 1e-12);
      const heightOf = (v) => Math.max(0.03, (v / top) * TALL);
      const xOf = (x) => -WIDTH / 2 + ((x - first.min) / (first.max - first.min)) * WIDTH;
      // Bars stand at their true slider positions, which are not always evenly spaced, so the width follows the
      // smallest gap and two bars never touch.
      let gap = WIDTH;
      for (let i = 1; i < n; i++) gap = Math.min(gap, xOf(s0.series[i].x) - xOf(s0.series[i - 1].x));
      const barWidth = Math.max(0.12, Math.min(0.55, gap * 0.8));

      g.add(ctx.line([[-WIDTH / 2 - 0.5, FLOOR, 0], [WIDTH / 2 + 0.5, FLOOR, 0]], 'border-strong', 0.9));
      s0.series.forEach((b) => {
        const h = heightOf(b.value);
        const tone = b.state === 'bad' ? 'red' : b.state === 'warn' ? 'orange' : 'cyan';
        const bar = ctx.box(barWidth, h, 0.8, tone, { opacity: 0.45 });
        bar.position.set(xOf(b.x), FLOOR + h / 2, 0);
        g.add(bar);
      });

      // The reader's own setting: a thin pillar in front of the bars with a ball on top at the true height.
      const mh = heightOf(s0.metric.value);
      const mx = xOf(s0.x);
      const pillar = ctx.box(0.14, mh, 0.14, 'amber', { opacity: 0.9, edges: false });
      pillar.position.set(mx, FLOOR + mh / 2, 0.75);
      const ball = ctx.sphere(0.22, 'amber', { emissive: 0.5, segments: 18 });
      ball.position.set(mx, FLOOR + mh, 0.75);
      g.add(pillar, ball);

      if (s0.metric.limit !== null) {
        const ly = FLOOR + heightOf(s0.metric.limit);
        g.add(ctx.line([[-WIDTH / 2 - 0.5, ly, 0.45], [WIDTH / 2 + 0.5, ly, 0.45]], 'red', 0.9));
        ctx.label('limit').set(`Limit ${fmt(s0.metric.limit)}${unitOf(s0.metric.unit)}`, '', 'bad').at(WIDTH / 2 - 0.4, ly + 0.3, 0.45).show();
      }

      // Step tiles along the front: one per step, lit as the walk-through reaches it.
      const tiles = [];
      for (let i = 0; i < s0.total; i++) {
        const tile = ctx.box(0.5, 0.16, 0.5, 'muted', { opacity: 0.3 });
        tile.position.set((i - (s0.total - 1) / 2) * 0.72, FLOOR - 0.75, 1.9);
        g.add(tile);
        tiles.push(tile);
      }

      ctx.label('lo').set(`${fmt(first.min)}${unitOf(first.unit)}`, first.label, 'plain').at(-WIDTH / 2, FLOOR - 0.35, 0).show();
      ctx.label('hi').set(`${fmt(first.max)}${unitOf(first.unit)}`, first.label, 'plain').at(WIDTH / 2, FLOOR - 0.35, 0).show();
      // The reader's number sits above the tallest bar, joined to the ball by a thin line, so it never hides a bar.
      const labelY = FLOOR + TALL + 0.55;
      g.add(ctx.line([[mx, FLOOR + mh, 0.75], [mx, labelY - 0.2, 0.75]], 'amber', 0.7));
      ctx.label('you').set(`${fmt(s0.metric.value)}${unitOf(s0.metric.unit)}`, `${s0.metric.label} at ${fmt(s0.x)}${unitOf(first.unit)}`, 'hot').at(mx, labelY, 0.75).show();

      return { ball, tiles, ballY: FLOOR + mh };
    },

    draw(view, _from, to, k, ctx) {
      // The ball lifts a little during each step so the reader can see the walk-through is moving.
      view.ball.position.y = view.ballY + Math.sin(k * Math.PI) * 0.12;
      const tone = to.state === 'bad' ? 'red' : to.state === 'warn' ? 'orange' : 'amber';
      ctx.paint(view.ball, tone, { emissive: 0.5 });
      view.tiles.forEach((tile, i) => {
        if (i < to.index) ctx.paint(tile, 'green', { opacity: 0.8 });
        else if (i === to.index) ctx.paint(tile, tone, { opacity: 0.95, emissive: 0.3 });
        else ctx.paint(tile, 'muted', { opacity: 0.3 });
      });
    },

    panel(to, _from, _k, params, modeId) {
      const { run, series } = getRun(params, modeId);
      const sections = panelSections(spec, run, to.index);
      // The chart's numbers as a table, so they can be read without the 3D view (and by a screen reader).
      sections.splice(1, 0, {
        title: `${run.metric.label} across ${first.label}`,
        table: {
          head: [`${first.label}${unitOf(first.unit)}`, `${run.metric.label}${unitOf(run.metric.unit)}`],
          rows: series.map((b) => ({ cells: [fmt(b.x), fmt(b.value)], cls: b.state === 'bad' ? 'bad' : b.state === 'warn' ? 'warn' : '' })),
          wrap: true, // a long number name wraps in the narrow side panel instead of being cut off
        },
      });
      return sections;
    },
  };
}

/**
 * File: site/assets/lab/scenes/_claude_studio.js
 * Purpose: 8-Archetype Structural 3D Three.js Visualizer Engine (Claude Visualizer).
 *          Renders distinct, domain-accurate 3D architectures ('tiers', 'tree', 'mesh',
 *          'matrix', 'journal', 'shield', 'wave', 'pipeline') with animated packet
 *          shuttles, domain node labels, SVG budget meters, and live component tables.
 * Security: Deterministic simulation, zero innerHTML/inline styles (CWE-79), bounded
 *           geometries disposed cleanly by LabPlayer (CWE-400).
 * Dependencies: ../core.js
 */

import { THREE, lerp, clamp, snap, rng } from '../core.js';

const ARCH_LEGENDS = {
  tiers: [['cyan', 'Fast Tier (RAM/VRAM)'], ['violet', 'Mid Tier (NVMe/PCIe)'], ['amber', 'Active DMA Transfer'], ['green', 'Verified Placement']],
  tree: [['cyan', 'Root / Query'], ['violet', 'Branch / Sketch'], ['amber', 'Routed Candidate'], ['green', 'Verified Hit']],
  mesh: [['cyan', 'Trusted Peer'], ['violet', 'QUIC / mTLS Link'], ['amber', 'In-Flight Frame'], ['red', 'Fenced / Fault']],
  matrix: [['cyan', 'Weight Tile'], ['amber', 'Active SIMD/GPU Wave'], ['muted', 'Zero-Skipped / Cold'], ['green', 'Accumulated Output']],
  journal: [['cyan', 'Journal Record'], ['violet', 'SHA-256 Chain Link'], ['amber', 'Folding Batch'], ['green', 'Sealed Checkpoint']],
  shield: [['cyan', 'Input Probe'], ['amber', 'Policy / Guard Gate'], ['violet', 'Isolated Sandbox'], ['red', 'Blocked / Refused']],
  wave: [['cyan', 'Input Frame / Patch'], ['violet', 'Encoder / Synth'], ['amber', 'Active Band / Latent'], ['green', 'Cached / Emitted']],
  pipeline: [['cyan', 'Base Trunk'], ['violet', 'Adapter / Stage'], ['amber', 'Active Merge / Step'], ['green', 'Verified Output']],
};

function inferArchetype(spec) {
  if (spec.archetype) return spec.archetype;
  const s = `${spec.title} ${spec.formula}`.toLowerCase();
  if (/guard|safety|sandbox|airlock|ssrf|firewall|dpapi|keychain|vault|fence|cors|token-gate|cwe|isolation/.test(s)) return 'shield';
  if (/journal|chain|wal|log|history|timetravel|audit|seal|repro|delta|nxu/.test(s)) return 'journal';
  if (/router|tree|sketch|composer|mathlib|catdb|escalation|cdf|dedup|topic|explain/.test(s)) return 'tree';
  if (/peer|swarm|p2p|quic|stun|federation|quorum|krum|gossip|syncfabric|foreman|relay|hub/.test(s)) return 'mesh';
  if (/audio|voice|vox|music|vision|clip|diffusion|dit|vad|barge|dhash|atlas/.test(s)) return 'wave';
  if (/matvec|simd|hsum|ternary|wgpu|cubecl|q8|safetensors|cell|raid|encrypt|sparse-ffn/.test(s)) return 'matrix';
  if (/tier|probe|wear|ioring|batched|residency|ram|nvme|storage|physics|knee|numa|cache|memory/.test(s)) return 'tiers';
  return 'pipeline';
}

function defaultNodes(arch, spec) {
  if (spec.nodes && spec.nodes.length >= 4) return spec.nodes;
  const c0 = spec.controls[0]?.label || 'Param A';
  const c1 = spec.controls[1]?.label || 'Param B';
  switch (arch) {
    case 'tiers': return ['L1 Hot RAM', 'L2 NVMe Extent', 'L3 Cold Archive', `Gate (${c0})`];
    case 'tree': return ['Query Root', 'Sketch Filter', 'Branch Top-k', 'Verified Leaves'];
    case 'mesh': return ['Coordinator', 'Peer Node A', 'Peer Node B', 'Peer Node C', 'Peer Node D', 'Quorum Sink'];
    case 'matrix': return ['Tile Row 0', 'Tile Row 1', 'Tile Row 2', 'Accumulator'];
    case 'journal': return ['Record #1', 'Record #2', 'Record #3', 'Record #4', 'Merkle Vault'];
    case 'shield': return ['Ingress Probe', 'Schema & Cap Gate', 'Policy / Lock Guard', 'Isolated Runner'];
    case 'wave': return ['Frame Ingest', 'Band / Patch Grid', 'Latent Cache', 'Gated Stream'];
    default: return [`Ingress (${c0})`, 'Planner / Split', `Executor (${c1})`, 'Digest Verify'];
  }
}

export function createClaudeStudioScene(spec) {
  const { title, controls, modes, formula, metricLabel } = spec;
  const arch = inferArchetype(spec);
  const nodeNames = defaultNodes(arch, spec);

  return {
    title,
    camera: { pos: [0, 2.1, 12.4], target: [0, 0, 0], fov: 43 },
    legend: ARCH_LEGENDS[arch] || ARCH_LEGENDS.pipeline,
    modes: {
      label: 'Scenario',
      value: modes[0].id,
      options: modes.map((m) => ({ id: m.id, label: m.label })),
    },
    params: controls,

    simulate(p, modeId) {
      const m = modes.find((x) => x.id === modeId) || modes[0];
      const isFault = modeId !== modes[0].id;
      const c0 = clamp(p[controls[0].id] ?? controls[0].value, controls[0].min, controls[0].max);
      const c1 = clamp(p[controls[1].id] ?? controls[1].value, controls[1].min, controls[1].max);
      const norm0 = (c0 - controls[0].min) / Math.max(1e-6, controls[0].max - controls[0].min);
      const norm1 = (c1 - controls[1].min) / Math.max(1e-6, controls[1].max - controls[1].min);
      const rand = rng(title.length * 97 + Math.round(c0 * 13 + c1 * 29) + (isFault ? 777 : 0));

      const unitLoads = nodeNames.map((name, i) => ({
        name,
        loadPct: Math.round(clamp((0.28 + norm0 * 0.42 + rand() * 0.25) * 100, 8, isFault && i === 2 ? 98 : 94)),
        status: 'idle',
      }));

      const state = {
        arch,
        isFault,
        m,
        c0,
        c1,
        norm0,
        norm1,
        step: 0,
        totalSteps: m.ops.length,
        metricVal: 0,
        budgetUsed: Math.round(clamp((0.22 + norm0 * 0.5 + norm1 * 0.2) * 100, 10, 96)),
        units: unitLoads,
        log: [],
      };

      const steps = [];
      const initial = snap(state);
      const push = (t, text, dur = 1.65) => steps.push({ title: t, text, dur, snap: snap(state) });

      m.ops.forEach((op, i) => {
        state.step = i + 1;
        const progress = (i + 1) / m.ops.length;
        const rawMetric = (c0 * (1.8 + norm1 * 2.4) + c1 * 0.9) * (0.45 + progress * 0.75);
        state.metricVal = Number.isInteger(c0) && rawMetric > 20 ? Math.round(rawMetric) : Number(rawMetric.toFixed(2));
        state.budgetUsed = Math.round(clamp((0.2 + progress * (0.45 + norm0 * 0.32) + (isFault ? 0.14 : 0)) * 100, 12, isFault ? 99 : 92));
        state.units.forEach((u, ui) => {
          if (isFault && ui === Math.min(2, state.units.length - 1) && i >= 1) {
            u.status = i === m.ops.length - 1 ? 'fenced' : 'fault';
          } else if (ui <= i + 1) {
            u.status = i === m.ops.length - 1 ? 'verified' : 'active';
          } else {
            u.status = 'idle';
          }
        });
        const cls = isFault && i === 1 ? 'warn' : (i === m.ops.length - 1 ? 'good' : 'hot');
        state.log.push({
          text: `[${i + 1}/${m.ops.length}] ${op} · ${controls[0].id}=${c0}, ${controls[1].id}=${c1} → ${state.metricVal} ${metricLabel || ''}`.trim(),
          cls,
        });
        push(
          `${i + 1}. ${op}`,
          `${title} — ${m.label}: ${op} (${controls[0].label} = ${c0}, ${controls[1].label} = ${c1}).`,
          1.65
        );
      });

      return { initial, steps };
    },

    build(ctx) {
      const g = new THREE.Group();
      ctx.root.add(g);
      const packet = new THREE.Mesh(new THREE.SphereGeometry(0.24, 18, 18), ctx.mat('amber', { emissive: 0.5 }));
      g.add(packet);
      const items = [];
      const extras = [];

      if (arch === 'tiers') {
        const xs = [-3.6, -1.1, 1.4, 3.8];
        const heights = [1.4, 2.2, 3.0, 1.6];
        const cols = ['cyan', 'violet', 'orange', 'green'];
        xs.forEach((x, i) => {
          const h = heights[i];
          const box = ctx.box(1.55, h, 1.45, cols[i], { opacity: 0.42 });
          box.position.set(x, h / 2 - 1.3, 0);
          g.add(box);
          items.push(box);
          ctx.label(`n_${i}`).set(nodeNames[i] || `Tier ${i}`, i < 3 ? `Tier L${i + 1}` : 'Admission', 'plain').at(x, h - 0.9, 0).show();
          if (i > 0) g.add(ctx.line([[xs[i - 1] + 0.8, 0, 0], [x - 0.8, 0, 0]], 'muted', 0.8));
        });
        const ceiling = ctx.line([[-4.6, 1.85, 0], [4.6, 1.85, 0]], 'amber', 0.85);
        g.add(ceiling);
        extras.push(ceiling);
      } else if (arch === 'tree') {
        const root = ctx.box(1.8, 0.85, 1.1, 'cyan', { opacity: 0.85 });
        root.position.set(0, 2.1, 0);
        g.add(root);
        items.push(root);
        ctx.label('tr_0').set(nodeNames[0], 'Root', 'hot').at(0, 2.85, 0).show();

        [-2.5, 0, 2.5].forEach((bx, bi) => {
          const b = ctx.box(1.45, 0.75, 1.0, 'violet', { opacity: 0.45 });
          b.position.set(bx, 0.55, 0);
          g.add(b);
          items.push(b);
          g.add(ctx.line([[0, 1.65, 0], [bx, 0.95, 0]], 'muted', 0.65));
          ctx.label(`tr_b${bi}`).set(`${nodeNames[1]} ${bi + 1}`, 'Branch', 'plain').at(bx, 1.2, 0).show();
        });

        for (let li = 0; li < 6; li++) {
          const lx = -3.75 + li * 1.5;
          const parentX = li < 2 ? -2.5 : li < 4 ? 0 : 2.5;
          const lf = ctx.box(1.05, 0.85, 0.9, 'green', { opacity: 0.3 });
          lf.position.set(lx, -1.25, 0);
          g.add(lf);
          items.push(lf);
          g.add(ctx.line([[parentX, 0.15, 0], [lx, -0.8, 0]], 'muted', 0.5));
          ctx.label(`tr_l${li}`).set(`P${li}`, 'Partition', 'plain').at(lx, -1.95, 0).show();
        }
      } else if (arch === 'mesh') {
        const N = 6;
        const pts = [];
        for (let i = 0; i < N; i++) {
          const a = (i / N) * Math.PI * 2 - Math.PI / 2;
          const x = Math.cos(a) * 3.5;
          const z = Math.sin(a) * 2.3;
          pts.push([x, 0, z]);
          const node = ctx.box(1.25, 1.0, 1.05, i === 0 ? 'amber' : 'cyan', { opacity: 0.48 });
          node.position.set(x, 0, z);
          g.add(node);
          items.push(node);
          ctx.label(`ms_${i}`).set(nodeNames[i] || `Peer ${i}`, i === 0 ? 'Hub / Seed' : `Node ${i}`, i === 0 ? 'hot' : 'plain').at(x, 0.95, z).show();
        }
        for (let i = 0; i < N; i++) {
          g.add(ctx.line([pts[i], pts[(i + 1) % N]], 'violet', 0.65));
          if (i > 0) g.add(ctx.line([pts[0], pts[i]], 'muted', 0.4));
        }
      } else if (arch === 'matrix') {
        for (let r = 0; r < 3; r++) {
          for (let c = 0; c < 4; c++) {
            const x = -3.3 + c * 1.65;
            const y = 1.05 - r * 1.05;
            const cell = ctx.box(1.3, 0.78, 0.75, 'cyan', { opacity: 0.38 });
            cell.position.set(x, y, 0);
            g.add(cell);
            items.push(cell);
          }
          ctx.label(`mx_r${r}`).set(nodeNames[r] || `Row ${r}`, `Shard ${r}`, 'plain').at(-4.55, 1.05 - r * 1.05, 0).show();
        }
        const acc = ctx.box(1.25, 2.9, 1.1, 'green', { opacity: 0.45 });
        acc.position.set(3.6, 0, 0);
        g.add(acc);
        items.push(acc);
        ctx.label('mx_acc').set(nodeNames[3] || 'Output', 'Verified', 'good').at(3.6, 1.85, 0).show();
      } else if (arch === 'journal') {
        for (let i = 0; i < 4; i++) {
          const x = -4.1 + i * 2.0;
          const blk = ctx.box(1.45, 1.05, 1.05, 'cyan', { opacity: 0.4 });
          blk.position.set(x, -0.1, 0);
          g.add(blk);
          items.push(blk);
          ctx.label(`jr_${i}`).set(nodeNames[i] || `Entry ${i + 1}`, `SHA #${i + 1}`, 'plain').at(x, 0.9, 0).show();
          g.add(ctx.line([[x + 0.74, -0.1, 0], [x + 1.25, -0.1, 0]], 'violet', 0.85));
        }
        const vault = ctx.box(1.9, 2.1, 1.6, 'green', { opacity: 0.5 });
        vault.position.set(3.9, 0.1, 0);
        g.add(vault);
        items.push(vault);
        ctx.label('jr_v').set(nodeNames[4] || 'Checkpoint', 'Merkle Root', 'good').at(3.9, 1.55, 0).show();
      } else if (arch === 'shield') {
        const xs = [-3.9, -1.3, 1.3, 3.8];
        const cols = ['cyan', 'amber', 'violet', 'green'];
        xs.forEach((x, i) => {
          const w = i === 1 || i === 2 ? 0.55 : 1.5;
          const h = i === 1 || i === 2 ? 2.7 : 1.35;
          const d = i === 1 || i === 2 ? 2.4 : 1.35;
          const wall = ctx.box(w, h, d, cols[i], { opacity: i === 1 || i === 2 ? 0.34 : 0.55 });
          wall.position.set(x, 0, 0);
          g.add(wall);
          items.push(wall);
          ctx.label(`sh_${i}`).set(nodeNames[i] || `Gate ${i + 1}`, i === 2 ? 'Fail-Closed' : `Zone ${i}`, i === 2 ? 'hot' : 'plain').at(x, h / 2 + 0.45, 0).show();
        });
        g.add(ctx.line([[-3.9, 0, 0], [3.8, 0, 0]], 'muted', 0.7));
      } else if (arch === 'wave') {
        for (let i = 0; i < 8; i++) {
          const x = -3.85 + i * 1.1;
          const bar = ctx.box(0.75, 1.4, 0.85, i % 2 === 0 ? 'cyan' : 'violet', { opacity: 0.45 });
          bar.position.set(x, -0.2, 0);
          g.add(bar);
          items.push(bar);
          if (i % 2 === 0) {
            ctx.label(`wv_${i}`).set(nodeNames[Math.floor(i / 2)] || `Band ${i}`, `F${i + 1}`, 'plain').at(x, 1.45, 0).show();
          }
        }
      } else {
        // Branched fork-join pipeline DAG
        const coords = [[-4.0, 0, 0], [-1.3, 1.1, 0], [-1.3, -1.1, 0], [1.5, 0, 0], [4.0, 0, 0]];
        const cols = ['cyan', 'violet', 'amber', 'violet', 'green'];
        const names = [nodeNames[0], `${nodeNames[1]} A`, `${nodeNames[1]} B`, nodeNames[2], nodeNames[3]];
        coords.forEach(([x, y, z], i) => {
          const b = ctx.box(1.65, 1.05, 1.1, cols[i], { opacity: 0.42 });
          b.position.set(x, y, z);
          g.add(b);
          items.push(b);
          ctx.label(`pp_${i}`).set(names[i] || `Node ${i}`, `DAG ${i + 1}`, 'plain').at(x, y + 0.9, z).show();
        });
        g.add(ctx.line([[-3.15, 0, 0], [-2.15, 1.1, 0]], 'muted', 0.75));
        g.add(ctx.line([[-3.15, 0, 0], [-2.15, -1.1, 0]], 'muted', 0.75));
        g.add(ctx.line([[-0.45, 1.1, 0], [0.65, 0, 0]], 'muted', 0.75));
        g.add(ctx.line([[-0.45, -1.1, 0], [0.65, 0, 0]], 'muted', 0.75));
        g.add(ctx.line([[2.35, 0, 0], [3.15, 0, 0]], 'muted', 0.75));
      }

      return { items, packet, extras };
    },

    draw(view, from, to, k, ctx) {
      const prog = clamp(((to.step - 1) + k) / Math.max(1, to.totalSteps), 0, 1);
      // Animate shuttle packet smoothly across stage
      if (arch === 'mesh' && view.items.length >= 6) {
        const idxA = (to.step - 1) % view.items.length;
        const idxB = to.step % view.items.length;
        const pA = view.items[idxA].position;
        const pB = view.items[idxB].position;
        view.packet.position.set(lerp(pA.x, pB.x, k), 0.35 + Math.sin(k * Math.PI) * 0.6, lerp(pA.z, pB.z, k));
      } else {
        const px = lerp(-4.0, 3.9, prog);
        const py = Math.sin(k * Math.PI) * 0.45;
        view.packet.position.set(px, py, 0.75);
      }
      ctx.paint(view.packet, to.isFault && to.step >= 2 ? 'red' : (to.step === to.totalSteps ? 'green' : 'amber'), { emissive: 0.55 });

      const baseCols = ['cyan', 'violet', 'amber', 'green'];
      view.items.forEach((mesh, i) => {
        const threshold = Math.floor((i / Math.max(1, view.items.length)) * to.totalSteps) + 1;
        const reached = to.step >= threshold;
        const active = to.step === threshold;
        let col = baseCols[i % baseCols.length];
        if (to.isFault && i === Math.min(2, view.items.length - 1) && to.step >= 2) col = 'red';
        else if (to.step === to.totalSteps && reached) col = 'green';
        else if (active) col = 'amber';

        ctx.paint(mesh, col, {
          opacity: reached ? 0.9 : 0.24,
          emissive: active ? 0.38 : (reached ? 0.12 : 0),
        });

        if (arch === 'wave') {
          const waveH = 0.55 + 0.85 * Math.abs(Math.sin(prog * Math.PI * 2 + i * 0.75)) * (0.6 + to.norm0 * 0.7);
          mesh.scale.y = waveH;
        } else if (arch === 'tiers' && i < 3) {
          mesh.scale.y = lerp(0.85, 1.15, active ? k : (reached ? 1 : 0.2));
        } else {
          mesh.scale.y = active ? lerp(0.94, 1.14, Math.sin(k * Math.PI)) : 1;
        }
      });
    },

    panel(to) {
      return [
        {
          title: 'Live Telemetry',
          kv: [
            ['Architecture', arch.toUpperCase(), 'hot'],
            ['Scenario', to.m.label],
            [controls[0].label, `${to.c0}`],
            [controls[1].label, `${to.c1}`],
            [metricLabel || 'Throughput', `${to.metricVal} ${metricLabel || ''}`.trim(), to.isFault ? 'warn' : 'good'],
          ],
        },
        {
          title: 'Capacity & Guard Envelope',
          meter: {
            total: 100,
            parts: [{ value: to.budgetUsed, cls: to.isFault && to.budgetUsed > 85 ? 'warn' : 'good' }],
            marks: [{ value: 85, cls: 'mark' }],
            left: `Used: ${to.budgetUsed}%`,
            right: 'Guard ceiling: 85%',
          },
        },
        {
          title: 'Subsystem State',
          table: {
            head: ['Component', 'Load', 'State'],
            rows: to.units.slice(0, 5).map((u) => ({
              cls: u.status === 'fault' || u.status === 'fenced' ? 'bad' : (u.status === 'verified' ? 'good' : ''),
              cells: [u.name, `${u.loadPct}%`, u.status.toUpperCase()],
            })),
          },
        },
        { title: 'Governing Invariant', formula },
        { title: 'Step Log', log: to.log },
      ];
    },
  };
}

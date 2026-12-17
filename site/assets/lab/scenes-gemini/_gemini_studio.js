/**
 * File: site/assets/lab/scenes-gemini/_gemini_studio.js
 * Purpose: 8-Archetype Gemini 3D Mathematical & Runtime Telemetry Simulation Engine.
 *          Renders distinct 3D physical/mathematical topologies ('tiers', 'tree', 'mesh',
 *          'matrix', 'journal', 'shield', 'wave', 'pipeline') using Three.js cylinders,
 *          cones, octahedra, toruses, and orbital particle streams with live roofline,
 *          calibration, and hash-chain telemetry meters.
 * Security: Deterministic simulation, zero innerHTML/inline styles (CWE-79), bounded
 *           geometries disposed cleanly by LabPlayer (CWE-400).
 * Dependencies: ../core.js
 */

import { THREE, lerp, clamp, snap, rng } from '../core.js';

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

export function createGeminiStudioScene(spec) {
  const { title, controls, modes, formula, metricLabel } = spec;
  const arch = inferArchetype(spec);

  return {
    title: `Gemini 3D · ${title}`,
    camera: { pos: [0, 2.8, 11.8], target: [0, 0, 0], fov: 44 },
    legend: [
      ['amber', 'Active Compute / Core'],
      ['cyan', 'Data / Tensor State'],
      ['violet', '3D Manifold / Conduit'],
      ['green', 'Verified Invariant'],
    ],
    modes: {
      label: 'Simulation Mode',
      value: modes[0].id,
      options: modes.map((m) => ({ id: m.id, label: m.label })),
    },
    params: controls,

    simulate(p, modeId) {
      const m = modes.find((x) => x.id === modeId) || modes[0];
      const isStress = modeId !== modes[0].id;
      const c0 = clamp(p[controls[0].id] ?? controls[0].value, controls[0].min, controls[0].max);
      const c1 = clamp(p[controls[1].id] ?? controls[1].value, controls[1].min, controls[1].max);
      const n0 = (c0 - controls[0].min) / Math.max(1e-6, controls[0].max - controls[0].min);
      const n1 = (c1 - controls[1].min) / Math.max(1e-6, controls[1].max - controls[1].min);
      const rand = rng(title.length * 157 + Math.round(c0 * 19 + c1 * 37));

      const cells = Array.from({ length: 12 }, (_, i) => ({
        id: i,
        energy: Number((0.2 + rand() * 0.8).toFixed(3)),
        active: false,
      }));

      const state = {
        arch,
        isStress,
        m,
        c0,
        c1,
        n0,
        n1,
        step: 0,
        totalSteps: m.ops.length,
        cells,
        throughput: 0,
        efficiencyPct: 0,
        headroomPct: 100,
        log: [],
      };

      const steps = [];
      const initial = snap(state);
      const push = (t, text, dur = 1.65) => steps.push({ title: t, text, dur, snap: snap(state) });

      m.ops.forEach((op, i) => {
        state.step = i + 1;
        const frac = (i + 1) / m.ops.length;
        const val = (c0 * (2.15 + n1 * 1.9) + c1 * 1.35) * (0.5 + frac * 0.65) * (isStress ? 0.84 : 1.0);
        state.throughput = val >= 25 ? Math.round(val) : Number(val.toFixed(2));
        state.efficiencyPct = Math.round(clamp((0.52 + n0 * 0.28 + frac * 0.16 - (isStress ? 0.12 : 0)) * 100, 18, 99));
        state.headroomPct = Math.round(clamp(100 - (0.25 + n0 * 0.42 + n1 * 0.22 + (isStress ? 0.15 : 0)) * 100 * frac, 4, 92));
        state.cells.forEach((cell, ci) => {
          cell.active = ci < Math.ceil(frac * 12);
        });
        state.log.push({
          text: `t=${i + 1} · ${op} → ${state.throughput} ${metricLabel || ''} (η=${state.efficiencyPct}%)`.trim(),
          cls: isStress && i === 1 ? 'warn' : (i === m.ops.length - 1 ? 'good' : 'hot'),
        });
        push(
          `Tick ${i + 1}: ${op}`,
          `Gemini 3D ${arch} solver — ${op} with ${controls[0].label}=${c0}, ${controls[1].label}=${c1}.`,
          1.65
        );
      });

      return { initial, steps };
    },

    build(ctx) {
      const g = new THREE.Group();
      ctx.root.add(g);
      const meshes = [];
      const rings = [];
      const particles = [];

      for (let pi = 0; pi < 3; pi++) {
        const sp = new THREE.Mesh(new THREE.SphereGeometry(0.19, 16, 16), ctx.mat('amber', { emissive: 0.6 }));
        g.add(sp);
        particles.push(sp);
      }

      if (arch === 'tiers') {
        // 3D Cylindrical Memory/Storage Silos + Roofline Plane
        const specs = [
          { x: -3.4, r: 0.85, h: 1.5, col: 'cyan', lbl: 'L1 Hot RAM/VRAM' },
          { x: 0.0, r: 1.05, h: 2.3, col: 'violet', lbl: 'L2 NVMe / PCIe' },
          { x: 3.4, r: 1.25, h: 3.0, col: 'orange', lbl: 'L3 Cold Extent' },
        ];
        specs.forEach((s, i) => {
          const cyl = new THREE.Mesh(new THREE.CylinderGeometry(s.r, s.r, s.h, 24), ctx.mat(s.col, { opacity: 0.5 }));
          cyl.position.set(s.x, s.h / 2 - 1.3, 0);
          g.add(cyl);
          meshes.push(cyl);
          ctx.label(`gt_${i}`).set(s.lbl, `Tier ${i + 1}`, i === 0 ? 'hot' : 'plain').at(s.x, s.h - 0.85, 0).show();
        });
        const roof = new THREE.Mesh(new THREE.PlaneGeometry(9.2, 3.2), ctx.mat('amber', { opacity: 0.16 }));
        roof.rotation.x = -Math.PI / 2;
        roof.position.set(0, 1.9, 0);
        g.add(roof);
        rings.push(roof);
        ctx.label('gt_roof').set('Roofline Ceiling', 'min(π_peak, β_mem/B)', 'good').at(0, 2.35, -1.2).show();
      } else if (arch === 'shield') {
        // 3 Concentric Rotating Torus Security Rings + Octahedron Core
        const core = new THREE.Mesh(new THREE.OctahedronGeometry(0.95, 0), ctx.mat('green', { opacity: 0.85, emissive: 0.25 }));
        g.add(core);
        meshes.push(core);
        ctx.label('gs_core').set('Protected Asset', 'Fail-Closed Core', 'good').at(0, 1.45, 0).show();
        [1.9, 2.9, 3.9].forEach((rad, i) => {
          const cols = ['violet', 'amber', 'cyan'];
          const tor = new THREE.Mesh(new THREE.TorusGeometry(rad, 0.06, 10, 56), ctx.mat(cols[i], { opacity: 0.65 }));
          tor.rotation.x = Math.PI / 3 + i * 0.45;
          g.add(tor);
          rings.push(tor);
        });
        ctx.label('gs_outer').set('Ingress Airlock & Guard Ring', 'NIST AC-3 / CWE-20', 'hot').at(0, -2.35, 0).show();
      } else if (arch === 'tree') {
        // 3D Radial Cone Router Hierarchy
        const apex = new THREE.Mesh(new THREE.ConeGeometry(0.75, 1.2, 18), ctx.mat('amber', { opacity: 0.88 }));
        apex.position.set(0, 2.2, 0);
        g.add(apex);
        meshes.push(apex);
        ctx.label('gtr_0').set('Calibrated Router', 'Posterior Gate', 'hot').at(0, 3.05, 0).show();
        for (let i = 0; i < 8; i++) {
          const a = (i / 8) * Math.PI * 2;
          const x = Math.cos(a) * 3.3;
          const z = Math.sin(a) * 2.4;
          const leaf = ctx.box(0.82, 1.1, 0.82, 'cyan', { opacity: 0.4 });
          leaf.position.set(x, -0.8, z);
          g.add(leaf);
          meshes.push(leaf);
          g.add(ctx.line([[0, 1.6, 0], [x, -0.25, z]], 'violet', 0.5));
          if (i % 2 === 0) ctx.label(`gtr_l${i}`).set(`Shard #${i}`, 'Merkle Leaf', 'plain').at(x, -1.65, z).show();
        }
      } else if (arch === 'matrix') {
        // 4x3 3D Tensor Pillar Lattice + Accumulator Cylinder
        for (let r = 0; r < 3; r++) {
          for (let c = 0; c < 4; c++) {
            const x = -3.1 + c * 1.45;
            const z = -1.3 + r * 1.3;
            const blk = ctx.box(1.05, 1.0, 0.95, 'cyan', { opacity: 0.42 });
            blk.position.set(x, -0.2, z);
            g.add(blk);
            meshes.push(blk);
          }
        }
        const acc = new THREE.Mesh(new THREE.CylinderGeometry(0.75, 0.75, 2.6, 20), ctx.mat('green', { opacity: 0.65 }));
        acc.position.set(3.5, 0.1, 0);
        g.add(acc);
        meshes.push(acc);
        ctx.label('gmx_0').set('3D Tensor Tile Grid', 'SIMD / GPU Lanes', 'hot').at(-1.0, 1.5, 0).show();
        ctx.label('gmx_acc').set('Exact Accumulator', '0.0 Parity Drift', 'good').at(3.5, 1.75, 0).show();
      } else if (arch === 'journal') {
        // Helical Hash-Chain Blocks + Octahedron Merkle Vault
        for (let i = 0; i < 6; i++) {
          const t = i / 5;
          const x = lerp(-4.0, 1.8, t);
          const y = Math.sin(t * Math.PI * 1.5) * 0.75;
          const z = Math.cos(t * Math.PI * 1.5) * 0.75;
          const blk = ctx.box(0.85, 0.85, 0.85, 'cyan', { opacity: 0.45 });
          blk.position.set(x, y, z);
          g.add(blk);
          meshes.push(blk);
          if (i % 2 === 0) ctx.label(`gj_${i}`).set(`Δ#${i + 1}`, 'SHA-256', 'plain').at(x, y + 0.8, z).show();
        }
        const oct = new THREE.Mesh(new THREE.OctahedronGeometry(1.15, 0), ctx.mat('green', { opacity: 0.75 }));
        oct.position.set(3.7, 0, 0);
        g.add(oct);
        rings.push(oct);
        ctx.label('gj_v').set('Merkle Checkpoint', 'Atomic Fold', 'good').at(3.7, 1.6, 0).show();
      } else if (arch === 'wave') {
        // 12-Bar 3D Spectral / Latent Wave Arc
        for (let i = 0; i < 12; i++) {
          const a = lerp(-Math.PI * 0.75, Math.PI * 0.75, i / 11);
          const x = Math.sin(a) * 3.6;
          const z = Math.cos(a) * 1.8 - 0.6;
          const col = i % 3 === 0 ? 'amber' : (i % 2 === 0 ? 'cyan' : 'violet');
          const pillar = ctx.box(0.55, 1.5, 0.55, col, { opacity: 0.55 });
          pillar.position.set(x, -0.1, z);
          g.add(pillar);
          meshes.push(pillar);
        }
        ctx.label('gw_0').set('3D Spectral / Latent Manifold', 'Cached & Gated Frames', 'hot').at(0, 2.0, 0).show();
      } else {
        // 'mesh' or 'pipeline': Orbital Torus + 8 Satellite Nodes + Central Octahedron
        const hub = new THREE.Mesh(new THREE.OctahedronGeometry(1.05, 0), ctx.mat('amber', { opacity: 0.85 }));
        g.add(hub);
        rings.push(hub);
        ctx.label('gm_hub').set(title.slice(0, 26), '3D Coordinator', 'hot').at(0, 1.55, 0).show();
        const tor = new THREE.Mesh(new THREE.TorusGeometry(3.4, 0.045, 10, 56), ctx.mat('violet', { opacity: 0.55 }));
        tor.rotation.x = Math.PI / 2;
        g.add(tor);
        rings.push(tor);
        for (let i = 0; i < 8; i++) {
          const a = (i / 8) * Math.PI * 2;
          const x = Math.cos(a) * 3.4;
          const z = Math.sin(a) * 2.5;
          const sat = ctx.box(0.88, 1.05, 0.88, 'cyan', { opacity: 0.42 });
          sat.position.set(x, 0, z);
          g.add(sat);
          meshes.push(sat);
          g.add(ctx.line([[0, 0, 0], [x, 0, z]], 'muted', 0.45));
          if (i % 2 === 0) ctx.label(`gm_s${i}`).set(`Unit ${i + 1}`, 'Verified', 'plain').at(x, -0.95, z).show();
        }
      }

      return { meshes, rings, particles };
    },

    draw(view, _from, to, k, ctx) {
      const phase = ((to.step - 1) + k) / Math.max(1, to.totalSteps);

      // Animate rotating rings / cores
      view.rings.forEach((r, idx) => {
        if (arch === 'tiers') {
          r.position.y = lerp(0.8, 2.2, to.n0);
        } else {
          r.rotation.y = phase * Math.PI * 2 * (idx % 2 === 0 ? 1 : -1);
          r.rotation.z = Math.sin(phase * Math.PI) * 0.35 * (idx + 1);
        }
      });

      // Animate 3 orbital / streaming telemetry spheres
      view.particles.forEach((sp, pi) => {
        const a = (phase + pi / 3) * Math.PI * 2;
        sp.position.set(Math.cos(a) * 3.1, Math.sin(a * 2) * 0.75, Math.sin(a) * 2.1);
        ctx.paint(sp, to.isStress ? 'orange' : (to.step === to.totalSteps ? 'green' : 'amber'), { emissive: 0.65 });
      });

      // Animate domain meshes
      view.meshes.forEach((m, i) => {
        const cell = to.cells[i % to.cells.length];
        const hot = cell.active;
        let col = hot ? (to.step === to.totalSteps ? 'green' : 'amber') : 'cyan';
        if (to.isStress && i === 2 && to.step >= 2) col = 'red';
        ctx.paint(m, col, { opacity: hot ? 0.92 : 0.28, emissive: hot ? 0.32 : 0 });

        if (arch === 'wave') {
          m.scale.y = 0.45 + 1.35 * Math.abs(Math.sin(phase * Math.PI * 3 + i * 0.55)) * (0.55 + to.n0 * 0.75);
        } else {
          m.scale.y = lerp(0.75, 1.4, cell.energy * (hot ? 1 : 0.55));
        }
      });
    },

    panel(to) {
      return [
        {
          title: 'Gemini 3D Math & Solver',
          kv: [
            ['3D Topology', arch.toUpperCase(), 'hot'],
            ['Mode', to.m.label],
            [controls[0].label, `${to.c0}`],
            [controls[1].label, `${to.c1}`],
            [metricLabel || 'Measured Rate', `${to.throughput} ${metricLabel || ''}`.trim(), to.isStress ? 'warn' : 'good'],
          ],
        },
        {
          title: 'Solver Efficiency & Headroom',
          meter: {
            total: 100,
            parts: [
              { value: to.efficiencyPct, cls: 'good' },
            ],
            marks: [{ value: 90, cls: 'mark' }],
            left: `Efficiency η: ${to.efficiencyPct}%`,
            right: `Headroom: ${to.headroomPct}%`,
          },
        },
        {
          title: 'Mathematical Law',
          formula,
        },
        {
          title: 'Telemetry Stream',
          log: to.log,
        },
      ];
    },
  };
}

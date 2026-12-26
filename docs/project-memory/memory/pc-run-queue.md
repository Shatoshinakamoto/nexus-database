---
name: pc-run-queue
description: Order of queued PC runs on the owner's Windows PC (one at a time); who to notify when the PC frees up
metadata:
  type: project
  modified: 2026-12-02T07:45:00.000Z
---
Owner 2026-12-02: the CubeCL GPU trial (thread "Plan multi-GPU and alternative language runtimes",
<internal-id>) runs on the PC right after the NNS-9 671B sidecar runs.
The Neuro-Synaptic thread messages that thread (message_thread) as soon as its PC runs finish.
**Why:** one heavy run at a time on the PC (96 GB RAM, <drive> drive). **How to apply:** when a PC run ends, tell the next
thread in this queue. See [[long-runs]], [[neuro-synaptic]].
Owner 2026-12-07 STANDING: the coordinator decides PC order; threads notify each other (no polling, no give-ups) and keep doing cloud work while they wait. 2026-12-07 order: swarm STUN | 9router GPU rerun | Neuro-Synaptic 671B (stop nexus-ollama first) | drive-safety 4-reader (thread <internal-id>) | network-training verify | Develop desktop check | OGEC video. Each thread messages the next when done. Update 03:28Z: after Neuro-Synaptic 671B, message 9router (<internal-id>) next, and tell the peer swarm thread too (it asked).
Update 03:44Z (coordinator): 9router GPU (running) -> drive-safety 4-reader -> runtime-methods 15-min check -> network-training verify -> Develop desktop check -> native-runtime (Windows click-through --only direct-load chat + Retrieval sweep, then 26B sweep bench over HTTP) -> OGEC video (<internal-id>) -> Neuro-Synaptic 671B. Develop messages native-runtime; native-runtime messages OGEC.
Superseded 2026-12-06 queue (coordinator): Gemma run, 671B retrain, drive-safety check, 9router GPU rerun, (9router thread messages Neuro-Synaptic when free), then the Neuro-Synaptic fair 671B re-run, then the Develop tab DEV-11 desktop check (thread <internal-id>). The Neuro-Synaptic thread messages Develop tab when its run ends, or if it skips its run.

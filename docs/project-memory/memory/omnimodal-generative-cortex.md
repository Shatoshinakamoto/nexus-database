---
name: omnimodal-generative-cortex
description: OGEC (omnimodal generative efferent cortex) thread: plan file, OGEC ids, split with RCR/NNS/NRT/MPI threads, results so far, licences OK'd, next tasks
metadata:
  type: project
  modified: 2026-12-06T21:10:00.000Z
---

Owner asked 2026-12-01 to plan + build the OGEC spec. Thread "Plan the omnimodal generative cortex".
Plan: docs/roadmap/OMNIMODAL-GENERATIVE-CORTEX-PLAN.md (task table OGEC-0..14, results section 9.x).
Feature page docs/features/omnimodal-generative-cortex.md. Since 2026-12-05 commit straight to main.

- Split agreed 2026-12-01: OGEC owns output side (samplers, decode, streaming audio/speech, barge-in, video loop, chunk
  timestamps, native TTS). NNS keeps NNS-7/11 and the .nxn parser; NRT keeps NRT-7 engines (OGEC code in ogec_*.rs,
  small hooks only in image_diffusion_candle.rs); MPI thread owns media_inject.rs; OGEC owns the sampler loops.
- Owner OK 2026-12-01: fetch SD-Turbo + MusicGen under their licences for cloud tests (--accept-licence).
- Done: OGEC-1/1b (banded VAE decode default), OGEC-2 (patch freezing saves nothing on a U-Net), OGEC-3/4 (music +
  text streaming clocks), OGEC-5 barge-in, OGEC-6/6b Parler native TTS (RTF ~5), OGEC-7 idle release, OGEC-9 video loop
  prototype (plan 9.12), OGEC-13 .nxn efferent record (9.13).
- OGEC-6c done 2026-12-06 (main 5ffccd84..f1606763): ogec_vits.rs (VITS vits-ljs MIT, gemm per-tap decoder, RTF ~0.4,
  first audio ~0.35 s, stream exact with 13 frames context) + ogec_g2p.rs (CMUdict BSD-2, eSpeak-style IPA, no eSpeak).
  WER 0.03 vs Parler 0.38. Speech routes: engine auto|vits|parler, speed 0.5..2 (VITS); auto = VITS unless a voice
  description. fetch_models.py may fetch extra_files from raw.githubusercontent.com only for GITHUB_ALLOWED
  (cmusphinx/cmudict) at a pinned commit + sha256. Plan 9.14. Not yet: PC run, Piper vs VITS side by side.
- Pre-existing main failures (not OGEC): desktop_tasks_server, direct_load symlink test (seen again 2026-12-06).
- Merge gotcha: merging main conflicts in CHANGELOG/SECURITY-LOG/HistoryTest index every time; keep both entries,
  regenerate the index with history_test.py index, never commit markers. Another thread may push in between: retry.
- OGEC-9b partial 2026-12-06 (main ..15245799, plan 9.15): loop's own trail fixed (outlier check, proxy 37.6->52.6 dB)
  + settle pass (small SD gain 13.8->14.8 dB); memory and painted_context built but OFF (no gain / worse). Remaining
  SD-Turbo trail = each 256 px refine box painted in its own style. 2026-12-07 (main ec9cd9c1): boxes at strength 0.2
  (harness default, OGEC_VIDEO_BOX_STRENGTH) -> 17.6 dB, pan steadier; 384 px boxes 17.2 dB at 2x work, off. Model-free check: ogec_video_loop proxy; trail score ogec_video_trail.py.
  Don't run `cargo fmt -p nexus-runtime` (reformats 140 files of other threads); use rustfmt on own files only.
- PC order 2026-12-07 (coordinator decides order): OGEC is 6th, after the Develop desktop check; that thread messages
  this one when the PC is free. Don't poll; keep doing cloud work meanwhile. When the OGEC PC video run finishes,
  message thread "Plan Neuro-Synaptic runtime and container" (<internal-id>): it runs next.
- Next: OGEC-9b model-side fix + PC run on <drive>, OGEC-14 desktop UI, tiny-preview decode choice.
- Models container-local in /home/user/ogecmodels (gone in a new session; refetch with fetch_models.py).

**How to apply:** continue from the plan's task table; see [[neuro-synaptic]], [[rubiks-cube-runtime]], [[native-runtime]], [[real-media-production]].

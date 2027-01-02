---
name: real-media-production
description: Real production backends and content safeguards in nexus-runtime (PRs #266, #269, #282); what exists, how models are installed, what is still open
metadata:
  type: project
  modified: 2026-11-28T16:22:00.510Z
---

Merged 2026-11-28: text production, content gate (locked child-safety rule, switchable intimate rule, fail closed), provenance mark, output registry with consent quarantine (#266); Whisper ASR, isolated Piper TTS worker, DistilBERT text classifier (#269); SD-Turbo text-to-image and ViT image classifier (#282). Feature page: docs/features/real-media-production.md.

**Why it matters:** image generation is refused unless `<models>/safety/vit-nsfw-image/` is installed (fail closed). SD-Turbo is under the Stability AI Community Licence, so it is fetched only with `fetch_models.py fetch sd-turbo --accept-licence sd-turbo` and never bundled. Piper is GPL, run only as a separate process via `NEXUS_PIPER_BIN`.

**How to apply:** live scripts are tests/real/production/live_media_{production,speech,image}.py; a script that prints `skipped` is not a pass (mark that HistoryTest run invalid). CPU image speed: 256px 1 step about 15 s, 512px 2 steps about 65 s on 4 cores.

Also merged 2026-11-28: stream gate and minor-sexual-context detector (#286), translation and srt/vtt (#289), Ed25519 signed marks (#291, a tamper seal, not C2PA), image-to-image with own-output or consented outside start picture (#295; bounded PNG decoder in image_codec.rs). sd-turbo licence is the opt-in `stabilityai-community` (OPT_IN_LICENCES in fetch_models.py).

Audio: MusicGen small text-to-music merged (#296; audio_musicgen_candle.rs, opt-in `fetch musicgen-small --accept-licence musicgen-small`, CC-BY-NC; about 10 s compute per second of sound; checked by spectrum, not by ear).

Voice (2026-11-29): VAD native `speech_vad.rs` POST /v1/nexus/audio/vad (#312); voice cloning POST /v1/nexus/audio/voice-clone = Piper then isolated kNN-VC worker (`NEXUS_VOICE_CLONE_BIN` wrapper, `<models>/voice-clone-knnvc/` safetensors via scripts/workers/voice_clone/convert_knnvc.py); worker venv must be torch>=2.10 (2.9.1 has CVE-2026-24747), no torchaudio (no build for torch 2.15). Measured: pitch moves to reference 4/4, Whisper-tiny WER 0.23 vs 0.06 plain Piper.

Still open: CPU video (not feasible, documented), real C2PA manifest (documented not built), training-output consent link DONE 2026-11-29 (PR #310, training_consent_link.rs: voice-finetune, media-adapter `likeness`+`consent_record_id`, native `job.consent_record_ids`; revoke quarantines job folders, result route 410). See [[long-runs]].

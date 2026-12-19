# NXDB-58.14: signed embodied packs, NXDB body vs nexus-embodb

Date: 2026-12-19.

**Question.** Can an NXDB body publish and import embodied packs (atlas + skills, signed) that nexus-embodb and the
P2P-AI Go reader read, with the same answers after import, and is it at least as fast?

**Answer.** Yes on every check. Both writers give byte-identical segments and packs. All four importer/writer pairs
give equal reports and equal plans. NXDB exports about 30% faster, and imports in the same time.

## Method

* **Bench:** `scripts/bench/body_vs_embodb/src/bin/packs.rs`, release build on the cloud container (4 vCPU). Seeds 59,
  60 and 61. Raw numbers: [data/nxdb58/packs-58.14.json](data/nxdb58/packs-58.14.json).
* **Learning.** Both stores learn the same inputs:
  * 3,000 screens in apps `sim` and `aux`; every 25th is a picture state (dHash), to exercise the signed 64-bit hash
    in the wire form;
  * 12,000 random actions (1 in 20 an `open|app:` across apps, 1 in 5 failing) plus a proven chain;
  * 73 labels and 50 compiled skills.
* **Publisher key.** One key folder serves both writers: the same key file names give the same publisher key. Each
  writer exports a hybrid pack (Ed25519 + ML-DSA-65) with labels.
* **Checks:**
  * Segments compared byte for byte.
  * Each pack verified by the other library with post-quantum signatures required.
  * Each pack imported into a fresh NXDB body and a fresh embodb store pair (4 imports).
  * 400 random (from, goal) pairs planned on all four importers (route steps and probability to 12 digits).
  * The importer's own export checked to be empty (peer data never re-published).
  * The NXDB bodies verified (hash chain and replay).
* **Go reader.** P2P-AI `P2P-AI-Nodes/Go/embodiedpack` (origin/main 2026-12-19) was run with a throwaway program on
  three inputs: an NXDB CLI pack (`--no-pq`), an NXDB hybrid pack, and the embodb cross-language vector.

## Results

| Seed | Atlas / skills segments identical | Import reports equal (4 pairs) | Plans equal / found / sampled | Verify across (pq required) | Re-export empty | Bodies verify |
|---|---|---|---|---|---|---|
| 59 | yes / yes | yes | 400 / 310 / 400 | yes, yes | yes | yes |
| 60 | yes / yes | yes | 400 / 320 / 400 | yes, yes | yes | yes |
| 61 | yes / yes | yes | 400 / 324 / 400 | yes, yes | yes | yes |

Every import added 3,000 states, about 12,170 edges (peer counts capped at 3), 73 labels and 50 skills. State ids and
skill compiles agreed for every input (0 mismatches).

| Seed | Pack bytes (both) | Export NXDB / embodb (ms) | Import NXDB<-NXDB / NXDB<-embodb / embodb<-embodb / embodb<-NXDB (ms) |
|---|---|---|---|
| 59 | 2,167,577 | 22.4 / 31.8 | 146 / 145 / 155 / 166 |
| 60 | 2,166,441 | 22.8 / 33.4 | 153 / 129 / 155 / 146 |
| 61 | 2,165,737 | 25.1 / 33.3 | 134 / 125 / 142 / 160 |

* **Export.** NXDB is 25-33% faster: the atlas is already in memory, where embodb reads it through SQL.
* **Import.** Level: NXDB 125-153 ms against embodb 142-166 ms. NXDB writes about 80 synced journal records for a
  2 MB pack; embodb runs one SQLite transaction.
* **Verify.** Not comparable as measured. `nxdb_of_embodb` (1.8 ms) covers the signatures plus SHA-256 of every
  segment. `embodb_of_nxdb` (0.25 ms) is embodb's `verify_head_with`, which checks only the head; its segments are
  hashed later, during import.

**Go reader.**

* The NXDB Ed25519 pack parsed (publisher, format `nexus-embodb-pack-v1`, 2 segments, `CheckContent` ok).
* The embodb vector parsed (1 recipe, 1 sound, 1 vocal gesture).
* The NXDB hybrid pack was refused (`bad_pack`): the Go reader accepts exactly four top-level keys, so it reads
  envelope v1 only. nexus-embodb's own hybrid packs are refused the same way. This is a P2P-AI gap, noted for the
  network thread. Packs for Go gateways use `--no-pq` until then.

## Decision

* **Built (row NXDB-58.14).** NXDB reads and writes nexus-embodb's pack format, and its import writes peer data
  into the body journal (`atlas_peer` records, peer skills).
* **Not built: a pack as a signed partition subset** (partition root as Merkle root, the plan row's first idea). No
  reader exists for it, and the measured format already gives byte-identical interop with faster export.
* **Tests.** The unit tests (`crates/nxdb/tests/body_pack.rs`) cover:
  * the round trip and the peer rules;
  * tampering, downgrade and policy;
  * colliding states;
  * key file modes and `key_in_body`;
  * the embodb vector;
  * a large atlas split over several records.

# NXDB-58.18 / 19 / 23 / 24: first wave 3 stores against nexus-embodb

Date 2026-12-19. Rows NXDB-58.18 (saga part), 58.19 prospective memory, 58.23 receipts, 58.24 effector ladder, built
on the store faculty (NXDB-58.0c). Bench `scripts/bench/body_vs_embodb/src/bin/stores.rs`, release build, seeds 59, 60
and 61, 2,000 operations per store, cloud container (4 vCPU, shared). Raw numbers:
[data/nxdb58/stores-wave3a.json](data/nxdb58/stores-wave3a.json).

## Method

The same seeded inputs go to the NXDB body module and to the nexus-embodb module (SQLite file) one after the other;
every answer is compared as JSON and the run stops on the first difference.

* **Receipts:** embodb records first; NXDB records the same action with the same Ed25519 key at embodb's time
  (`record_at`). The receipt, its hash and its signature must be byte-equal; then `verify_all`, five daily digests
  (built at embodb's `created_ms`) and the day lists must be equal.
* **Effector:** record outcomes of 40 families on all five rungs; every tenth step compare `recommend` at a random
  threshold (whole plan incl. stats).
* **Saga:** 20 sessions, 10 % irreversible (approved), 30 % undoable, 60 % compensable with payloads up to about 1 KB
  (so some go to saga files); every 25th step a `rollback_last` of 1-8 steps; plans and the final list (times
  removed: each store stamps its own clock) must be equal.
* **Prospective:** 200 signed triggers (the signed envelopes must be byte-equal), then 2,000 events; the outcome
  (fired triggers with the created task ids, rate-limited, expired) must be equal.

## Results

All answers equal on all three seeds: 6,000 / 6,000 signed receipts byte-equal, 15 / 15 digests, 600 ladder plans,
240 rollback plans, 600 signed triggers and 6,000 event outcomes (40,000+ firings).

| Store | Operation | NXDB p50 (us) | embodb p50 | NXDB p99 | embodb p99 |
|---|---|---|---|---|---|
| receipts | record | 135-146 | 470-541 | 580-674 | 1,209-1,385 |
| receipts | digest | 1,192-1,509 | 1,582-2,049 | 1,523-1,798 | 1,912-2,414 |
| effector | record | 88-89 | 450-494 | 257-307 | 961-1,362 |
| effector | recommend | 8-8 | 43-44 | 17-31 | 82-116 |
| saga | record | 123-129 | 479-550 | 849-1,055 | 1,071-1,395 |
| saga | rollback | 232-268 | 569-650 | 399-555 | 1,041-1,353 |
| prospective | evaluate | 4,019-4,367 | 12,505-14,692 | 10,311-11,083 | 27,707-33,673 |

`verify_all` over 2,000 receipts: NXDB 81-103 ms, embodb 77-97 ms (level: both re-verify every
Ed25519 signature, which is the cost).

Disk (whole folders after the run, NXDB includes its journal):

| Store | NXDB folder (MB) | embodb file (MB) |
|---|---|---|
| receipts | 3.17-3.17 | 0.90-0.90 |
| effector | 0.52-0.52 | 0.04-0.04 |
| saga | 2.68-2.74 | 0.80-0.82 |
| prospective | 12.38-14.70 | 3.15-3.72 |

## Reading

* **Speed:** writes are 3-5x faster at p50 (one appended journal line against a SQLite transaction with
  fsync), the daily digest 1.3x; reads are 2-5x faster (in-memory records). p99 is lower in every row.
* **Usage:** NXDB folders are 3-13x larger. The journal keeps every change, which is what gives `history --at` and
  `verify`; a `trim` drops it. The worst case is prospective memory, which rewrites a trigger's whole signed
  envelope at each firing to update its counters (13,500 firings per run). Follow-up row NXDB-58.19b: keep the
  counters in their own small record kind so a firing journals tens of bytes, not the envelope. **Built
  2026-12-19 (58.19b):** kind `trig_fire` `[last_fired_ms, fire_count]`; prospective folder 12.80 / 14.70 / 12.38 ->
  5.91 / 6.76 / 5.71 MB on seeds 59 / 60 / 61 (-54 %; embodb 3.24 / 3.72 / 3.15), same firings (13,549 / 15,626 /
  13,105) and outcomes, evaluate p50 4.2-4.8 vs embodb 13.8-17.6 ms (data/nxdb58/prospective-58.19b.json).
* **Accuracy:** equal answers; NXDB adds journal verification, history at a past moment and atomic multi-record
  changes (a saga rollback or a trigger registration is one record).

## Bugs found while porting

* Store faculty: a put of JSON `null` replayed from the journal as a delete (the op's `v` field is an `Option`), so a
  receipt index entry vanished after reopen. `value_text` now refuses `null` (`null_value`); the receipt indexes
  store `true`. Test added.
* Two test expectations in the first effector port were wrong; embodb's formula `(succ + 1) / (succ + fail + 1)`
  gives `cli` and `api` there, as NXDB does.

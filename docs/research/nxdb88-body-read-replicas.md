# NXDB-88 design: body read replicas inside one owner's fleet, by journal shipping

Written 26 December 2026. **Design only. Nothing in this note is built**, and no code in this repository mentions a
fleet or a replica today. Plan row NXDB-88 says "later, after SHP-N1", and SHP-N1 (a signed fleet list) is a Sheprd
row in nexus-engine that does not exist yet. The point of the note is to settle the shape now, and to say exactly
what must land first, so that whoever builds it does not have to guess.

## 1. The problem

A body (NXDB-58) is one folder on one machine: a checkpoint plus a hash-chained journal, where every change is one
record (`body.rs` `records`, `history_at`, `verify_with`, and the receipts chain in `body_receipts.rs`). An owner
with several machines has two bad choices today: share the folder (two writers, one journal, a corrupted chain), or
give each machine its own body (ENW-26 "one fleet, one body" is then false, and the agent's memory splits).

What is wanted: **one writer, several readers**. Other machines in the same owner's fleet can answer from the body
(atlas, skills, trails, ledger, receipts) while only one machine appends to the journal.

## 2. The shape

```mermaid
flowchart LR
    W[Writer: the one machine that appends] -->|journal records since seq N| R1[Replica A read only]
    W -->|same records| R2[Replica B read only]
    W -.->|signed checkpoint, once| R1
    R1 -->|writes refused, 409 with the writer's address| C[Caller]
```

- **Bootstrap.** A new replica copies a signed checkpoint, the way `nxdb snapshot serve` (NXDB-57) already serves a
  checked snapshot folder: manifest, detached signature, listed files by byte range. The replica verifies the
  signature and the manifest before it answers anything.
- **Catch-up.** The replica asks the writer for `records since <its own head>`. The answer is the journal records in
  order plus the writer's new head. `body.rs` already has the pieces: a checkpoint holds `base_seq` and `base_head`,
  and `records(dir, from, to, limit)` walks the journal from there.
- **Apply.** The replica appends the records to its own journal and re-checks the chain with `verify_with(dir,
  Some(head))`. A batch whose first record does not chain onto the replica's own head is **refused whole** — no
  partial apply, no "repair" (fail closed).
- **Serve.** Read routes answer as on the writer, with one added field: how far behind this replica is, in records
  and in seconds. Every write route answers `409` and names the writer, so a caller cannot silently write to a
  replica.

## 3. How it stays honest

| Threat | Control | Standard |
|---|---|---|
| A second writer appends, so two journals diverge (split brain) | The writer is named in the signed fleet list; a replica never appends its own records, and promoting one is an operator step with the old writer's key revoked, never automatic | NIST CM-5, CWE-362 |
| A tampered or reordered batch | Every record is hash-chained; a batch is applied only if it chains onto the replica's head, and the head is re-verified after the apply | NIST AU-10, SI-7 |
| A stranger offering records | Records come from the writer's key, checked against the signed fleet list (SHP-N1); until that exists, a replica pins exactly one public key given by its operator | NIST IA-3, SC-13, CWE-345 |
| A caller trusting stale data | Every answer carries "behind by N records, T seconds"; a replica refuses to answer at all past a configured staleness bound (fail closed, never "probably fine") | NIST SI-10 |
| A replica leaking what the writer holds | A replica holds no signing key and no token file of the writer's; it serves read routes only, on loopback plus the same TLS tunnel rule as NXDB-57 | NIST AC-6, SC-8 |
| A huge batch exhausting a replica | The catch-up route has a record cap and a byte cap per answer, like every other route in `serve.rs`; the replica asks again for the rest | CWE-400, CWE-770 |

## 4. What must land first

1. **SHP-N1, the signed fleet list** (nexus-engine Sheprd plan): which machines belong to this owner, which one is
   the writer, and the public key of each. Without it a replica can only pin one key by hand, which is a usable but
   narrower first step.
2. **A catch-up route on the writer.** `GET /v1/body/records?since=<head>&limit=<n>` on `nxdb serve`, with the same
   budget and refusal rules as the other body routes, answering records and the new head.
3. **An apply path in the body.** Appending foreign-but-chained records is not the same as writing one's own: it
   needs its own entry point that refuses anything which does not chain, and that cannot be called by an agent.
4. **Staleness in every read answer**, and the configured bound past which a replica stops answering.

## 5. What this design refuses to do

- No multi-writer, no merge of two journals, no "last write wins" anywhere.
- No automatic failover: a replica never becomes the writer because the writer went quiet. That decision is the
  owner's, because a wrong one splits the body's memory in two.
- No partial batches and no skipping a record that will not chain. A replica that cannot catch up says so and keeps
  serving its old state, marked stale, or stops.

## 6. Test evidence

None, and there should be none: nothing is built. When it is, the checks this note implies are a refused
out-of-chain batch, a refused foreign-key batch, a staleness bound that stops answers, a write route that answers
409 on a replica, and a bootstrap whose signature does not verify.

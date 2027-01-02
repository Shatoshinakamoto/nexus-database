# Partitions as sweep slices (NXDB-46)

Module `crates/nxdb/src/sweep_slices.rs`. Evidence: `docs/research/nxdb46-sweep-slices.md`.

## 1. Overview
The runtime's sweep (`sweep_exec.rs`: full audit, until answered, N cycles, incremental) reads slices in an order.
Here each partition is a slice; the router orders them so the answering partition comes early, a full audit leaves a
signed hash-chained receipt of every partition root read, and an incremental sweep rereads only changed roots.

## 2. How it works
`order(ix, slices, question, mode)`: topic probability (`leaf_posterior`) times a boost for partitions holding the
question's best rare word run (router spans), optionally divided by read cost. `plan_cycles` cuts an order into
cycles (`Full`, `UntilAnswered`, `Cycles(n)`); `by_family` groups an order per optional `family` (Bundle member).
`full_receipt` chains entries (prev hash, name, root, bytes, family, read run); `verify_receipt` checks chain,
signature and that the receipt's partitions equal the store's with equal roots. `incremental_plan` + `next_receipt`
carry unchanged entries (old read run) and reread only new or changed roots.

## 3. How it is secure
Hash chain over every field with length prefixes (CWE-345, NIST AU-10/SI-7); Ed25519 over the head with its own domain
prefix, operator-listed keys only, deny by default (CWE-347, NIST IA-9); completeness check against the store; name and
family allow-lists, count cap (CWE-20, CWE-400); the order never decides an answer (the executor still demands evidence
copied from a shown slice). Formal compliance needs assessment.

## 4. How to use it
Build slices with `slices_from_index(&ix, |n| Some(read_root(path_of(n)).ok()?), |n| family)`; order; run the cycles;
`full_receipt(&slices, &visited, run, Some(SignWith{key,label,now_ms}))`; later `verify_receipt(&r, &slices_now,
Some(&trusted), now_ms)`. Incremental: `verify_chain(&prev, ..)` first, then `incremental_plan`, reread
`plan.reread`, `next_receipt(&prev, ...)`. Deep audit read: `read_root_deep` (checks every chunk).

## 5. Dependencies
ring =0.17.14, sha2 =0.10.9 (both already pinned; no new crate).

## 6. Limitations
Incremental trusts an unchanged manifest root: bit rot inside a chunk shows only in a deep audit, so run a full deep
audit now and then. A receipt proves roots read, not who the reader was beyond the signature. `nxdb sweep-slices` prints the
slices (below); the receipts are library functions, and no command writes or checks one yet. The
runtime side (`sweep_exec`) calling this and real answers are PC check PC-NXDB-46-1. Measured on a synthetic store.

## 7. Troubleshooting
`chain_broken`: entries edited, dropped or reordered. `root_changed`: a partition changed since the audit.
`missing_partition` / `unknown_partition`: the store gained or lost partitions. `untrusted_key` / `unsigned`: pass the
operator's trusted keys; an unsigned receipt is refused when keys are given.


## Runtime hook (2026-12-19)

`nxdb sweep-slices STORE QUESTION|-` prints `{"slices":[{"id":"partition#docid","text":...}],"partitions_read","truncated","unreadable"}` in
`order(.., OrderMode::Sketch)` order (read-only, chunk-verified, `--max-docs` default 2000 / cap 100,000, `--max-bytes` default 8 MiB / cap 64 MiB; `--count-uses` counts
the partitions read for the [tiers](tiers.md) of the store, off by default).
nexus-engine's sweep route calls it through its jailed helper launcher (`source: {"nxdb": {"store": name}}`). Slice texts are untrusted data for the caller.

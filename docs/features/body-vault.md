# Fact vault with blind form filling (NXDB-58.17)

## 1. Overview

The person stores facts (address, sizes, account numbers, card expiry) once. A model never sees a value: it writes handles such as `{vault:address.home.street}` into a form plan, and the executor that types into the app resolves them at the last moment with `Vault::fill`, under each field's policy (allow-listed targets, ask first, daily cap). `leak_scan` checks any text (transcripts, logs, packs) for stored values before it leaves the machine.

It is EMB-17 of nexus-embodb carried into NXDB (owner ask 2026-12-13 09:32Z, plan section 2.16): same operations,
checks, limits, error codes and answers as `nexus-embodb/src/vault.rs`. What NXDB changes: the state is records
of the body's store faculty ([embodied-body](embodied-body.md), NXDB-58.0c) instead of rows of a separate SQLite
file, so every change is one record of the body's hash-chained journal, checked by `nxdb body verify`, and readable
as of any past moment (`Body::history_at`).

## 2. How it works

Code: `crates/nxdb/src/body_vault.rs`. Records (kind, key -> value):

* `vault` `<name>` -> nonce and AES-256-GCM ciphertext (hex), allow list, ask_first, max_per_day, updated time. Never a plain value.
* `vault_rate` `<name>` -> times of successful uses in the last 24 hours (pruned on write)
* `vault_use` `{fill id:020}` -> one fill's log: time, target and (name, outcome) per handle, no values
* `vault_meta` `ids` -> next fill id

The 256-bit key is a separate owner-only file `nxdb-vault.key` in a key folder outside the body (`load_or_create_key` refuses a folder inside the body).

Every change goes through `Body::stores_change`: the module reads the current records, decides, and returns the sets
it wants; the body checks them and writes them as one journal record under the writer lock (all or none).

```mermaid
flowchart LR
  C[caller / executor] --> M[body_vault.rs]
  M -->|read| R[body records]
  M -->|"sets (one record)"| J[hash-chained journal]
  J --> K[checkpoint records/kb]
```

## 3. How it is secure

* Encryption (FIPS 197, SP 800-38D; CWE-311, CWE-312): AES-256-GCM via `ring`, a fresh random 96-bit nonce per write, the field name as associated data (a ciphertext moved to another field fails). Journal and checkpoint hold ciphertext only; a test scans every body file for the plain value.
* Key handling (NIST SC-12, SC-28; CWE-59, CWE-732, CWE-338): CSPRNG key, owner-only file (0600 / owner-only ACL), links and foreign-owned key files refused, never inside the body folder.
* Deny by default (NIST AC-3, AC-6; CWE-862, CWE-770): allow-listed targets (`site:*.example.com` never matches `example.com` or `evilexample.com`), `ask_first` needs the person's approval, per-field daily cap.
* All or nothing: one refused handle refuses the whole template; malformed handles (also a bare `vault:`) fail closed.
* Logging without values (CWE-532, NIST AU-2): name, target, time, outcome.

Shared with every store module: kinds and keys are allow-listed and bounded, values are canonical JSON of at most
16 KiB, a change holds at most 64 sets, a body holds at most 500,000 entries (CWE-20, CWE-400, CWE-770); stored
values are decoded fail-closed; errors are short fixed codes (CWE-209); the journal and checkpoint are SHA-256
checked (NIST SI-7).

## 4. How to use it

```rust
use nxdb::{body::Body, body_vault::{load_or_create_key, Policy, Vault}};
let key = load_or_create_key(&key_dir, &body_dir)?;      // key_dir outside the body
let v = Vault::new(&key)?;
let mut b = Body::open_rw(&body_dir)?;
v.put(&mut b, "address.home.street", &street_from_stdin,
      &Policy { allow: vec!["site:*.shop.example".into()], ask_first: false, max_per_day: 20 })?;
// executor only, at the moment of typing:
let text = v.fill(&mut b, "Street: {vault:address.home.street}", "site:www.shop.example", false)?;
assert!(v.leak_scan(&b, &model_transcript)?.is_empty());
```

## 5. Dependencies

ring (AES-256-GCM, SystemRandom), serde, serde_json: pinned nxdb dependencies; `winacl` for Windows ACLs. No new dependency was added (checked 2026-12-19; the pins and their OSV status are in
[SECURITY-LOG](../SECURITY-LOG.md)).

## 6. Limitations and known risks

* Values are plain `String`s in memory while in use (TODO(security): zeroizing buffer, OS keyring for the key file; as embodb).
* `forget` removes the field; its ciphertext stays in journal history until `forget_exact` (forget + `Body::trim`).
* The daily cap counts successful uses kept in `vault_rate`; a clock that jumps backwards can undercount (pruning keeps the last 24 hours of the newest write).
* `leak_scan` finds values of 4 bytes or more, case-insensitively; it cannot see paraphrases.

## 7. Troubleshooting

* `not_allowed`: the target is not on the field's allow list (a wildcard covers subdomains only).
* `needs_approval`: an `ask_first` field without the person's approval.
* `rate_limited`: the daily cap is used up.
* `crypto`: wrong key, or a tampered or moved ciphertext.
* `key_in_body`, `bad_key`: the key folder is inside the body, or the key file is not a regular 32-byte file of this user.

## 8. Test evidence

`cargo test -p nxdb --offline --lib body_vault` (2 tests: blind fill with policies, all-or-nothing, rate cap and day roll, leak scan, use log, forget, no plain value in any body file; handle parsing, policy checks, wrong key and moved ciphertext); embodb's tests for the module are ported as Rust
tests with the same inputs and answers. nexus-database keeps evidence in docs/research (no HistoryTest folder).

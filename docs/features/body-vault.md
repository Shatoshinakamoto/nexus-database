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

The 256-bit key lives outside the body (`load_or_create_key` refuses a key folder or credential folder inside the
body). It is found in this order, first match wins (audit 2026-12-19 item 12, `crates/nxdb/src/keyseal.rs`):

| Source | Platform | Protection |
|---|---|---|
| `$CREDENTIALS_DIRECTORY/nxdb-vault.key` (32 bytes) | Linux service under systemd | `systemd-creds encrypt --with-key=tpm2` seals it to the machine's TPM (or `host+tpm2`); systemd decrypts it into the service's private credential folder at start |
| `<key dir>/nxdb-vault.key.dpapi` | Windows | DPAPI, user scope, purpose-bound entropy: opens only for the same user on the same machine (TPM-backed where Windows protects DPAPI master keys with it) |
| `<key dir>/nxdb-vault.key` (clear, 32 bytes) | Linux / macOS without a credential | owner-only file (0600) in a folder that is 0700 when nxdb makes it; a file that others can read or change, or that another account owns, is refused (`key_not_private`). On Windows an existing clear file is sealed into the `.dpapi` file and then removed on the first open |
| new key | all | Windows writes only the sealed file; elsewhere the owner-only clear file |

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
* Key handling (NIST SC-12, SC-28; CWE-59, CWE-276, CWE-367, CWE-732, CWE-338): CSPRNG key, owner-only file (0600 / owner-only ACL) in an owner-only folder, links, foreign-owned key files and (Unix) key files with any permission for others refused; asked of the open file, so it is about the bytes that are read. Never inside the body folder; for a new key the real path is compared, so neither a link nor `..` leads there.
* One key per body (CWE-1188): a new key is made only for a body without vault fields, by `body vault put` and by `mcp --vault-key-dir` alike. Pointed at the wrong folder, both stop with `no_key` instead of making a second key that would split the fields into two groups. A key that opens none of the fields is refused too (`wrong_key`), so the key folder of another body cannot be taken by mistake. `list` and `forget` open no value and need no key. A body without fields takes any key of the folder: one key folder can serve several bodies.
* Key sealing (NIST SC-28, CWE-312, CWE-522): Windows never writes the key in clear; a sealed file that does not open for this user, a wrong-length credential or a credential folder inside the body is an error (`bad_key` / `key_in_body`), never a silent fallback to a new key. A clear key is removed only after its sealed copy is on disk and opens.
* Deny by default (NIST AC-3, AC-6; CWE-862, CWE-770): allow-listed targets (`site:*.example.com` never matches `example.com` or `evilexample.com`), `ask_first` needs the person's approval, per-field daily cap.
* All or nothing: one refused handle refuses the whole template; malformed handles (also a bare `vault:`) fail closed.
* Logging without values (CWE-532, NIST AU-2): name, target, time, outcome.

Shared with every store module: kinds and keys are allow-listed and bounded, values are canonical JSON of at most
16 KiB, a change holds at most 64 sets, a body holds at most 500,000 entries (CWE-20, CWE-400, CWE-770); stored
values are decoded fail-closed; errors are short fixed codes (CWE-209); the journal and checkpoint are SHA-256
checked (NIST SI-7).

## 4. How to use it

TPM-sealed key for a Linux service (systemd 250 or later):

```sh
# Make a key once (or reuse an existing nxdb-vault.key), then seal it to this machine's TPM.
head -c 32 /dev/urandom > /run/nxdb-vault.key.raw
systemd-creds encrypt --with-key=tpm2 --name=nxdb-vault.key /run/nxdb-vault.key.raw /etc/credstore.encrypted/nxdb-vault.key
shred -u /run/nxdb-vault.key.raw
# In the service unit:
#   [Service]
#   LoadCredentialEncrypted=nxdb-vault.key
# The service then finds the key at $CREDENTIALS_DIRECTORY/nxdb-vault.key; no key file is written.
```

To move an existing clear key into a credential, encrypt that file instead of a new one. Otherwise every sealed
value written with the old key is unreadable.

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

* Values are plain `String`s in memory while in use (TODO(security): zeroizing buffer; as embodb).
* Linux and macOS without a systemd credential still keep a clear owner-only key file (accepted risk; anyone who can
  read the user's files can read it). macOS Keychain is not used.
* A DPAPI-sealed key cannot move to another Windows account or machine. Back up the vault's values, not the key file.
  A Windows password reset done by an administrator (not a change by the user) can make DPAPI blobs unreadable.
* A key folder made by a version before 2026-12-22 on Linux or macOS may be open to others (the key file itself was
  0600). NXDB does not change existing folders: run `chmod 700 <key folder>` once.
* `forget` removes the field; its ciphertext stays in journal history until `forget_exact` (forget + `Body::trim`).
* The daily cap counts successful uses kept in `vault_rate`; a clock that jumps backwards can undercount (pruning keeps the last 24 hours of the newest write).
* `leak_scan` finds values of 4 bytes or more, case-insensitively; it cannot see paraphrases.

## 7. Troubleshooting

* `not_allowed`: the target is not on the field's allow list (a wildcard covers subdomains only).
* `needs_approval`: an `ask_first` field without the person's approval.
* `rate_limited`: the daily cap is used up.
* `crypto`: wrong key, or a tampered or moved ciphertext. `vault_check` lists such a field under `refused`.
* `wrong_key`: the key in the folder opens none of this body's fields. Point `--key-dir` (or `--vault-key-dir`) at the folder that holds this body's key. If that key is lost, the values are lost: `body vault list` and `forget` still work, also with a damaged key file (`bad_key`), so remove the fields and store the values again under a new key.
* Some fields answer `crypto` and others open: the body has fields under two keys, which nxdb before 2026-12-26 allowed. Store the refused fields again with `body vault put` and the key you want to keep.
* `no_key`: a `put` into a body that already has fields found no key in `--key-dir` or the credential; point it at the folder that holds this body's key. Only a first `put` (or `mcp --vault-key-dir`) on a body without fields creates a key.
* `key_not_private` (Linux, macOS): others can read or change `nxdb-vault.key`, or another account owns it. If another account owns it, run nxdb as that account. If it is yours, run `chmod 600` on the file so that the vault opens again; on a disk without Unix file modes (FAT, some network shares) move the key folder to one that has them. In a Kubernetes pod `fsGroup` adds a group permission to mounted files: mount the key with `defaultMode: 0400` and without `fsGroup`, or copy it to a private folder at start. If someone may have read it, also change the stored secrets where they are used, `forget` the old fields and store the new values with a key in a new folder.
* `key_in_body`, `bad_key`: the key or credential folder is inside the body; or the key file is not a regular 32-byte file of this user; or `nxdb-vault.key.dpapi` does not open for this user (another account or machine, or a damaged file); or a credential is not 32 bytes.

## 8. Test evidence

`cargo test -p nxdb --offline --lib body_vault keyseal` (4 tests; `key_sources_credential_sealed_and_clear`: credential first, fall-through, wrong-length and in-body credential refused, unopenable sealed file refused, clear-key migration, links refused; `keyseal` round trip / other purpose / tampered blob / oversized blob on Windows; Windows run is PC check NXDB-PC-24. Earlier 2 tests: blind fill with policies, all-or-nothing, rate cap and day roll, leak scan, use log, forget, no plain value in any body file; handle parsing, policy checks, wrong key and moved ciphertext); embodb's tests for the module are ported as Rust
tests with the same inputs and answers. nexus-database keeps evidence in docs/research (no HistoryTest folder).

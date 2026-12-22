# Partition signature, key and trust files (NXDB-10b)

Three small files make partition signatures work. Code: `crates/nxdb/src/sign.rs`; feature page:
[features/partitions.md](../features/partitions.md) section 3.

## 1. Signature file: `<partition>.sig`

**What:** a detached Ed25519 signature over one partition's root. **Where:** next to the partition by default
(`model.nxdbp` -> `model.nxdbp.sig`), or any path given to `nxdb sign --out`. **Read by:** `nxdb verify --sig`,
`sign::read_signature`. **Written by:** `nxdb sign` (new path only, never overwritten).

Format: JSON, at most 16 KiB, unknown fields refused.

| Key | Type | Meaning |
|---|---|---|
| `format` | string | always `nxdb-partition-sig-v1` |
| `partition_root` | 64 lowercase hex | the root that was signed (must equal the partition's recomputed root) |
| `signed_at_ms` | integer | signing time, ms since 1970 UTC; refused if more than 5 minutes in the future |
| `label` | string | up to 128 of letters, digits, space and `._:-@/` (who or why) |
| `public_key` | 64 lowercase hex | Ed25519 public key of the signer |
| `signature` | 128 lowercase hex | Ed25519 signature |

Signed message (bytes): `"nxdb-partition-sig-v1" 0x00 || root (32) || signed_at_ms (u64 little-endian) ||
label length (u16 little-endian) || label`. Every field except `public_key` and `signature` is inside the message,
so editing any of them breaks the signature; swapping `public_key` breaks it too.

Example (values shortened):

```json
{
  "format": "nxdb-partition-sig-v1",
  "label": "owner-pc",
  "partition_root": "87ed9e5f954072f9...",
  "public_key": "d9caff1a8fbb3e51...",
  "signature": "5b1e...",
  "signed_at_ms": 1797086799907
}
```

Several signers: each writes their own `.sig` file (pass `--out` with a different name).

Signing reads and checks the whole partition first (about as long as `nxdb verify`); a damaged file is refused with
`damaged_partition` and no signature is written.

## 2. Key file: `<key folder>/nxdb-signing.key`

**What:** this machine's Ed25519 private key, PKCS#8 v2 DER (83 bytes). **Where:** the folder given to `nxdb key` or
`nxdb sign --key-dir`; created there on first use. **Read by:** `sign::load_or_create_key` only.

Rules: created with `create_new` (never replaces a file), mode 0600 on Unix, owner-only ACL on Windows. A folder that
`nxdb` creates is owner-only too (0700); an existing folder keeps its permissions. A symlink, a file over 4 KiB, a
file owned by another account and, on Unix, a file that others can read or change (any group or other permission
bit) are refused. For the last two the message starts with `key_not_private`. NXDB does not repair the permissions
by itself, because it cannot know whether someone has already read the key:

* look at it first: `ls -l <key folder>/nxdb-signing.key`. If another account owns it, run `nxdb` as that account, or
  give the file to yours with `chown` when the key is yours;
* if others may have read it, treat it as leaked: make a new key in a new folder, re-sign, and put the old public key
  on the revocation lists (section 4);
* if you are sure that nobody did (for example a copy from a USB drive a moment ago on a machine only you use):
  `chmod 600 <key folder>/nxdb-signing.key`, and run the command again. On a disk without Unix file modes (FAT, some
  network shares) the mode does not change: move the key folder to one that has them. In a Kubernetes pod `fsGroup`
  adds a group permission to mounted files: mount the key with `defaultMode: 0400` and without `fsGroup`, or copy it
  to a private folder at start.

The private key is never printed; `nxdb key` prints only the public key. Back it up like any secret; anyone with the
file can sign as you. Do not commit it (`*.key` is in `.gitignore`).

Changing keys: move the old file away (do not delete it until readers have the new public key), run `nxdb key` to
make a new one, re-sign, and send readers the new public key through a trusted channel.

## 3. Trust file (optional): `--trust-file FILE`

**What:** the public keys a reader accepts. **Where:** anywhere the reader chooses. **Read by:** `nxdb verify --sig`.

Format: text, at most 256 KiB and 1,000 keys; one 64-character lowercase hex key per line; blank lines and lines
starting with `#` are ignored. Each `--trust HEX` flag adds one more key.

```text
# owner's PC, added 2026-12-12 by the owner (example entry)
d9caff1a8fbb3e5127b4d0c40f88c7a1ea9d418ac831d65d72e70483770e84ff
```

Every entry should say in a comment who the key belongs to, who asked for it and when it was added. Adding a key
means trusting everything that key signs, so only the person who owns the store should change this file.

Risks: a broad trust file (keys from people you do not know) turns signatures into a formality; a key copied from an
untrusted chat or download could be an attacker's. Removing a line is one way a key stops being trusted; to stop
trusting a *compromised* key everywhere at once — without editing every trust file — add it to a revocation file
(section 4).

## 4. Revocation file (optional): `--revoke-file FILE` (NXDB-10c)

**What:** public keys a reader refuses, even if the same key is still on a trust file. **Where:** anywhere the
reader chooses. **Read by:** `nxdb verify --sig`, `sign::read_revocation_file`.

Format: identical to the trust file — text, at most 256 KiB and 1,000 keys, one 64-character lowercase hex key per
line, blank lines and `#` comments ignored. Each `--revoke HEX` flag adds one more key.

```text
# owner's old PC key, compromised and revoked 2026-12-19 by the owner (example entry)
2533b0900d6fa8de4d7c5ec72f4d6506f6c909317c9b6ecff8278a47a9621e53
```

How it behaves: `nxdb verify` checks the revocation list **before** the trust list, so a revoked key is refused
(`revoked_key`) whether or not it is also trusted — revocation always wins (fail-closed). This is what lets you keep
a rotated-out key on the trust file (so its old, legitimately signed partitions still verify) while revoking a key
that leaked. There is no partial/time-bounded revocation: a revoked key is refused outright.

Each entry should say in a comment why the key was revoked, who asked and when. Risks: forgetting to distribute the
revocation file to every reader means a compromised key is still honoured by readers who do not have it; revoking the
wrong key makes good partitions fail to verify (`revoked_key`) until the line is removed.

Standards: NIST SP 800-57 Part 1 §8.3.5 (key revocation); CWE-345 / CWE-347 (authenticity verification).

## 5. Key rotation statement (optional): `--rotation FILE` (2026-12-20)

`nxdb key rotate <key folder> --out FILE` replaces the machine's signing key with a new one and writes a statement
(a NEW file; an existing path is refused). The old private key is destroyed: the new key file is renamed over it.

```json
{
  "format": "nxdb-key-rotation-v1",
  "old_public_key": "<64 lowercase hex>",
  "new_public_key": "<64 lowercase hex>",
  "rotated_at_ms": 1766275200000,
  "old_signature": "<128 lowercase hex>",
  "new_signature": "<128 lowercase hex>"
}
```

Both keys sign `"nxdb-key-rotation-v1" 0x00 || old key || new key || rotated_at_ms (u64 LE)`: the old key names
its successor and the new key proves its holder agreed. Size cap 4 KiB, strict JSON (unknown fields refused).

How a verifier uses it: `nxdb verify <part> --sig S --trust <old key> --rotation FILE` (repeatable; chains A->B->C
apply in any order). A statement is accepted only when both signatures check, its old key is trusted, neither key is
revoked and its time is not in the future. Then the new key is trusted and the old key is **retired**: its signatures
dated after `rotated_at_ms` are refused (`retired_key`); its earlier signatures still verify.

Distribute the statement with the new public key (for example beside the trust file). Errors: `bad_rotation`,
`bad_rotation_signature`, `future_time`, `untrusted_rotation` (old key not trusted), `revoked_key`, `no_key` (nothing
to rotate), `exists`.

Limit: the signing time inside a signature is chosen by the signer, so retirement only stops honest later use; a key
that may be compromised must be **revoked** (section 4), which refuses every signature it made. Code:
`crates/nxdb/src/key_rotation.rs`. Standards: NIST SP 800-57 Part 1 (cryptoperiods, key transition, destruction);
CWE-345 / CWE-347.

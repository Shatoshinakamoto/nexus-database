# `nxdb serve` tenants file

## What it is

A JSON file that splits one `nxdb serve` process into isolated tenants (audit 2026-12-19: the server had one store
root and one admin token). Each tenant has:

- one store folder, the only folder its requests can read;
- the SHA-256 digests of its bearer tokens;
- its own quotas.

The file is passed with `nxdb serve <store> --tenants FILE`. It is read once at start by
`crates/nxdb/src/serve_tenants.rs` (`load`). Check it beforehand with `nxdb serve-tenants check FILE <store>`.

The file holds **token digests, never tokens** (CWE-256 / CWE-522). It is not a secret, but it decides who reaches
which folder, so treat it as a security-relevant config file: owner-writable only, reviewed changes.

## Format

```json
{
  "tenants": [
    {
      "name": "alpha",
      "root": "/srv/nxdb/tenants/alpha",
      "tokens": [
        {"sha256": "<64 lowercase hex>", "role": "reader"},
        {"sha256": "<64 lowercase hex>", "role": "admin"}
      ],
      "max_rpm": 600,
      "max_bytes_per_hour": 1073741824,
      "max_inflight": 8
    }
  ]
}
```

| Key | Type | Default | Allowed | Required | Meaning and security impact |
|---|---|---|---|---|---|
| `tenants` | array | — | 1..256 entries | yes | The tenants. Unknown top-level keys are refused (a typo fails closed). |
| `name` | string | — | `[a-z0-9_-]{1,64}`, unique | yes | Written to every audit line of the tenant. |
| `root` | path | — | absolute, existing directory | yes | The tenant's store folder. It is canonicalized (symlinks and `..` resolved). It must not equal, contain or sit inside the server's store root or another tenant's root (CWE-639, NIST AC-4). |
| `tokens[].sha256` | string | — | 64 lowercase hex | yes, 1..64 tokens | SHA-256 of the token's UTF-8 bytes, made with `nxdb serve-tenants digest`. Must be unique across all tenants and must not match `NXDB_SERVE_TOKEN` / `NXDB_SERVE_READER_TOKEN`. |
| `tokens[].role` | `reader` \| `admin` | — | | yes | Recorded in the audit log. Tenant tokens reach only the per-folder routes, whatever the role. An admin tenant token gets no pack publishing, no witness routes and no larger body cap. |
| `max_rpm` | int | 600 | 1..100,000 | no | Requests per minute, all of the tenant's tokens together; then `429 tenant rate limit exceeded` (CWE-770). |
| `max_bytes_per_hour` | int | 1 GiB | 1 KiB..1 TiB | no | Response body bytes per rolling hour. A response that would pass the quota is replaced by `429 tenant byte quota exceeded` before anything is sent, so the quota is never exceeded. |
| `max_inflight` | int | 8 | 1..1024 | no | Requests of this tenant handled at once; more get `429 tenant busy`. This bounds how much of the shared `--max-conns` pool one tenant can hold (NIST SC-5). |

Loading refuses the whole file, and the server does not start, when any of these hold:

- the file is larger than 1 MiB;
- the file is not a regular file;
- on Unix, the file is group- or world-writable (CWE-732);
- the JSON is invalid or has an unknown key;
- any entry breaks a rule in the table above.

## Entries

The repository ships no tenants file. Each deployment writes its own. For each tenant, record in your change system:

- why the tenant exists;
- who asked for it;
- the date it was added.

This follows the project rule for supporting files.

## How to change it safely

1. Make each token with a CSPRNG: `openssl rand -hex 32`. Hand it to the tenant over a secure channel and never
   commit it.
2. Make its digest: `printf '%s\n' "$TOKEN" | nxdb serve-tenants digest`. The token is read on stdin, so it never
   shows in the process list (CWE-214).
3. Edit the file. Keep it owner-writable only: `chmod 600 tenants.json` on Linux. On Windows, give write access to
   the service account only.
4. Validate it with `NXDB_SERVE_TOKEN=... nxdb serve-tenants check tenants.json ./store`. This checks the server's
   own tokens for reuse, as `serve` will.
5. Restart `nxdb serve`. The file is read at start only.

The server's own folder may be empty when it only serves tenants (a warning on stderr). A store in it that does not open, or
whose router file fails its check, stops the start and so all tenants; a damaged store of a tenant does not stop the others.

To revoke a token, remove its digest and restart.

## Risks of misconfiguring it

- **A broad root.** For example `/srv/nxdb` when the server store is `/srv/nxdb/main`. This is refused as an
  overlap. Still, pick one dedicated folder per tenant.
- **High quotas** let one tenant use most of the server. `max_inflight` times the number of tenants should stay
  below `--max-conns`.
- **A leaked token** gives read access to its tenant's folder until the digest is removed and the server restarts.

# Signed safeguard report (`nxdb-safeguard-report-v1`)

## What it is

A JSON file written by `nxdb safeguards card | data ... --sign KEYDIR --out FILE` (audit 2026-12-19 item 16). It
holds a safeguard report together with the SHA-256 of every input it was computed from, and an Ed25519 signature by
the machine's signing key. That key, and its trust, revocation and rotation files, are the same as for partition
signatures ([nxdb-partition-signature.md](nxdb-partition-signature.md)).

The file is read by `nxdb safeguards verify` and by `safeguard_signing::verify_report`. It is evidence that this
publisher computed this report from exactly these bytes, with this nxdb version, at this time. It is not a claim
that the model is safe (see [safeguard-detectors.md](../features/safeguard-detectors.md) for what the detectors
see).

## Format

```json
{
  "format": "nxdb-safeguard-report-v1",
  "kind": "card",
  "inputs": [
    {"role": "card", "sha256": "<64 hex>", "bytes": 1234},
    {"role": "template", "sha256": "<64 hex>", "bytes": 456}
  ],
  "report_json": "{\n  \"verdict\": \"likely_modified\", ...\n}",
  "tool": "nxdb 0.1.0",
  "signed_at_ms": 1766275200000,
  "label": "evals",
  "public_key": "<64 hex>",
  "signature": "<128 hex>"
}
```

| Key | Type | Rules | Meaning |
|---|---|---|---|
| `format` | string | exactly `nxdb-safeguard-report-v1` | Version of this layout and of the signed message |
| `kind` | string | `card` or `data` | Which detector made the report |
| `inputs` | array | 1..8 entries, unique roles `[a-z_]{1,32}` | `card`, `template` (card reports); `rows` (data reports) |
| `inputs[].sha256` / `bytes` | hex / int | 64 lowercase hex | Digest and size of the exact bytes analysed |
| `report_json` | string | valid JSON, at most 2 MiB | The report as printed, signed byte for byte (never re-serialised, so no float or key-order drift) |
| `tool` | string | 1..64 printable ASCII | `nxdb <version>` |
| `signed_at_ms` | int | not more than 5 minutes in the future when verified | Signing time |
| `label` | string | as partition signature labels (<= 128 of letters, digits, space, `._:-@/`) | Who or what signed |
| `public_key`, `signature` | hex | 64 / 128 lowercase hex | Ed25519 |

Unknown keys are refused, and the file is at most 4 MiB.

The signed message has these parts, in order:

1. `nxdb-safeguard-report-v1\0`;
2. the kind;
3. the number of inputs, then each input's role, SHA-256 and size;
4. the SHA-256 of `report_json`;
5. the tool;
6. `signed_at_ms`;
7. the label.

Every variable-length field carries a u32 length prefix, so two different files can never sign the same message.

## How to use it

```sh
nxdb key ./keys                                   # prints the public key to share with verifiers
nxdb safeguards card README.md --template chat_template.jinja --repo org/model \
  --sign ./keys --label evals --out model.safeguards.json
nxdb safeguards verify model.safeguards.json --trust <public key hex> \
  --input card=README.md --input template=chat_template.jinja
```

Verification checks things in this order:

1. shape;
2. revocation (`--revoke` / `--revoke-file`), before trust;
3. trust (`--trust` / `--trust-file`; at least one is required);
4. signing time;
5. the Ed25519 signature;
6. each `--input ROLE=FILE`, re-hashed against the signed digest.

It prints `{publisher, kind, label, signed_at_ms, tool, inputs_checked, report}`. Error codes: `bad_signature_file`,
`revoked_key`, `untrusted_key`, `future_time`, `bad_signature`, `unknown_input`, `input_mismatch`, `io`.

## Safe handling and risks

- The file contains no dataset text: data reports hold counts only. Card reports hold at most short card snippets.
- `--out` never replaces an existing file (temp file + no-clobber publish).
- A rows file that changes while the data report reads it is refused, so the signed digest names the bytes that
  were counted.
- Risk: a verifier that skips `--input` checks only that the publisher signed the report. It does not check which
  files the report describes. Pass the inputs when you have them.

---
name: code-signing
description: Owner's code-signing decisions (2026-11-24): local self-signed cert now, FIDO-locked key next, free public option SignPath
metadata:
  type: project
---

Owner (2026-11-24) chose local self-signed Authenticode signing; "Unknown publisher" is acceptable.
Built in PR #21 (merged 2026-11-24 as b1755cd): `NEXUS_SIGN_SELF_SIGNED=1` + `NEXUS_SIGN_CERT_SHA1` + `NEXUS_SIGNTOOL` with `package.mjs --sign`
(docs/commands/claude-rust-package.md). Owner's key is a <redacted-name> FIDO (FIDO-only, no PIV): it cannot sign files.
Owner asked next for a "FIDO-locked" setup: one fixed signing key stored encrypted, unlocked only with the <redacted-name>
key (hmac-secret) at signing time. For free trusted public releases: SignPath Foundation (OSS, public repo, CI
builds, publisher shown as SignPath Foundation): owner said it sounds good (2026-11-24); prepare its application after
the FIDO test. FIDO-locked key: claude-rust/scripts/fido-signing-key.py (PR #21). PC test done 2026-11-24 (owner
called it complete): enrolled with Windows Hello, not <redacted-name>, so it is tied to the PC; key folder kept at
<pc-temp-path> (advised to move it and re-enroll choosing "Security key"); wrong-key check not run.
SignPath prepared 2026-11-24 in PR #21 (job windows-signpath, off until repo var SIGNPATH_ENABLED=true; docs/features/
signpath-signing.md; application draft docs/release/signpath-application.md). Blocked on owner: repo is PRIVATE (must go
public), first unsigned release, 2FA, apply at signpath.org/apply, then SignPath project + GitHub env `signpath`.
Real MSI layout: PFiles/NEXUS Desktop/...; MSI subject "NEXUS Desktop", author "NEXUS Engine".
PC facts: signtool at <pc-path> Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe; TPM 2.0 present;
New-SelfSignedCertificate also drops a public copy in CurrentUser\CA (remove it on cleanup).
SignPath deferred by the owner on 2026-11-28 ("skip signpath rn"): do not raise it again until they bring it back.
**Why:** owner wants one constant key that cannot be used without the FIDO key present.
**How to apply:** never add test certs to Root/TrustedPublisher; delete throwaway certs; owner enters any PIN.
Related: [[desktop-redesign]], [[long-runs]].

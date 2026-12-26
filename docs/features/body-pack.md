# Signed embodied packs (NXDB-58.14, swarm share NXDB-58.15)

## 1. Overview

One machine learns how an app's screens connect (screen atlas) and which routes work (skills). It exports that
knowledge as one signed file. Another machine that trusts the publisher's key imports it, and can then plan routes and
replay skills in that app without exploring it first.

This is EMB-14 of nexus-embodb carried into NXDB (owner ask 2026-12-13 09:32Z, plan section 2.16). The NXDB body now
reads and writes **nexus-embodb's own pack format**, byte for byte:

* content `nexus-embodb-pack-v1` (segments `atlas`, `skills`) and `-v2` (adds `app_fps`, `recipes`, `sounds`,
  `vocal`);
* envelope v1 (Ed25519 over the head) and envelope v2 (hybrid Ed25519 + ML-DSA-65, NTI-106).

So NXDB packs import into nexus-embodb, the P2P-AI gateway commons and the Go reader (`embodiedpack`), and theirs
import here. Measured on the same learned atlas:

* both writers produce byte-identical segments;
* all four importer/writer pairs give equal import reports;
* 1,200 sampled plans after import are identical (seeds 59-61);
* NXDB exports in 22-25 ms against embodb's 32-33 ms.

Details: [research/nxdb58-packs.md](../research/nxdb58-packs.md).

**Design choice.** The plan row's first idea was a pack as a signed partition subset, with the partition root as the
Merkle root. It was not built, because no peer, gateway commons or Go reader reads that format. A second format would
split the network for no measured gain.

## 2. How it works

Code:

* `crates/nxdb/src/body_pack.rs`: format, signatures, checks, export and import.
* `crates/nxdb/src/body_atlas.rs`: peer segment types, `export_peer`, `check_peer`, `apply_peer`.
* `crates/nxdb/src/body.rs`: the `atlas_peer` journal record, `Body::atlas_import_peer` and `atlas_export_peer`.
* CLI: `nxdb body pack ...`.

```mermaid
flowchart LR
  A[body A: atlas + skills] -->|export: own data only| P[pack file\nhead + segments\nEd25519 / + ML-DSA-65]
  P -->|verify: signatures, trust,\nhead, Merkle root, every segment| V{ok?}
  V -->|no| X[refused, nothing written]
  V -->|yes| I[body B: atlas_peer records\npeer skills skill_add peer=true]
  P -.same bytes.-> E[nexus-embodb / Go reader]
```

**Export** (`body_pack::export`) works app by app:

* **App ids:** every app named for the export must be an app id (1 to 64 of `A-Z a-z 0-9 . _ : -`), otherwise
  `bad_app`. A body does not sign a head that readers refuse.
* **States:** the ones this body has seen itself (`seen > 0`), in id order.
* **Edges:** the ones between those states whose counts are its own, in (from, action, to) order. Peer edges are left
  out.
* **Skills:** the ones compiled here, never peer skills. A skill with a step that sends, pays or deletes stays here, as such steps of
  the map do: every import skips it, and a commons server refuses the whole pack. A skill that touches a screen of an app that is not
  exported stays here too: the pack would name that screen, and no import could use the skill without it. The command names these skills (`skills_left_out`, and a line
  on stderr); name the other app with `--app` too, to share both.
* **Steps between two apps** are in a pack only when both apps are exported: a pack holds both ends of every step, or no import takes
  it. An app that is named twice counts once.
* **Labels:** only with `--labels`, and only those given on this machine. The command says how many it left out
  (`names_left_out`).
* **Head:** each segment's length and SHA-256, plus the RFC 6962 Merkle root over them.
* **Signature:** Ed25519 over the head bytes. With an ML-DSA-65 key, both signatures cover
  `NEXUS-HYBRID-SIG-V2\nnexus-embodb-pack\n<ed key>\nml-dsa-65\n<pq key>\n<head>`.

**Import** (`body_pack::import`) runs these steps in order:

1. Check the signatures (both, in envelope v2).
2. Check the publisher is trusted: one of the person's listed keys, or this machine's own.
3. Check the head: format, app ids, segment order, Merkle root, and that the time is not in the future.
4. Check every segment present against the head.
5. Check the v2 items in full.
6. Parse the wanted segments.
7. Write:
   * **Atlas:** checked in full first, then written as `atlas_peer` journal records of at most about 28 KiB each.
     A 3,000-state pack takes about 80 records.
   * **Skills:** written as `skill_add` with `peer: true`, starting at zero runs.

v2 segments are counted, not stored, as in embodb: the gateway commons serves them.

**Peer rules** (the same as embodb):

* A new state gets `seen = 0`. A known state is left as it is.
* A label is added only where the state has none and the name is free in its app. It is marked as a peer's
  (NXDB-99), also on a screen this body has seen itself: `--labels` never exports it. A label this body gives the
  screen later takes the mark away.
* A new edge is marked `peer`, with counts capped at 3 (three successes give reliability 0.8, which competence reads
  as "act with checks").
* An edge this body already knows keeps its local counts.
* An edge whose action cannot be undone (Send, Pay, Delete and the like, the same word list as for skills) is left
  out; the report counts them in `edges_refused` ([below](#irreversible-steps-are-never-imported-or-served-nxdb-58w12-enw-12)).
* The first local outcome of a peer edge replaces its counts. From then on the edge is this body's own and can be
  exported.

### Swarm sharing from an NXDB body (NXDB-58.15)

With nexus-engine's `embodb.json` `backend: "nxdb"`, the runtime's EMB-15 swarm share (`embodb_share.rs`) works on
the NXDB body with embodb's rules (only listed apps, deny-by-default trust, peer counts capped at 3, never re-shared):

```mermaid
sequenceDiagram
    participant A as Runtime A (nxdb backend)
    participant XA as nxdb (read-only jail)
    participant S as NEXUS swarm (share.skills)
    participant B as Runtime B (nxdb backend)
    participant HB as B's nxdb mcp writer (store-writer jail)
    A->>XA: body pack export <body> --key-dir <embodb dir> --app ... --out -
    XA-->>A: signed hybrid pack (stdout, capped 64 MiB)
    A->>S: publish (egress secret check first)
    S-->>B: pack bytes (untrusted)
    B->>B: verify signatures, trusted key, digests, v2 content (nexus-embodb checks)
    B->>HB: write <inbox>/<sha256>.pack, then nxdb/pack_import {file, trusted}
    HB-->>B: import report (verified again, peer rows)
    B->>B: delete the inbox file
```

* **Export** is a one-shot `nxdb body pack export ... --out -` (the pack on stdout) in the read-only jail. The keys
  are the embodb backend's files in the embodb folder (created first by the runtime), so a node keeps one publisher
  identity whichever backend it uses. App names starting with `-` are never passed (CWE-88).
* **Import** goes through the process that writes the body for the agent: the runtime's `nxdb mcp --allow-write`
  helper, started with `--pack-inbox <embodb dir>/nxdb-inbox`. That turns on one JSON-RPC method,
  `nxdb/pack_import`, which is **not a tool**: it is never listed, `tools/call` cannot reach it, so a model cannot
  import packs (OWASP LLM06). It takes a bare file name (`<64 lower hex>.pack`) inside the inbox, the person's
  trusted keys and the `require_pq` switch; unknown parameters are refused. The jail adds the inbox as a read root
  only. Each import and refusal leaves one JSON audit line on stderr.
* **Mixed swarms** work both ways: an NXDB node's pack imports into an embodb node and the other way round
  (nexus-engine `tests/embodb_swarm_lab_nxdb.rs`).

### Shared vectors with P2P-AI (NXDB-58.40)

`crates/nxdb/tests/data/nxdb-pack-vectors.json` holds one NXDB-made pack signed as envelope v1 (Ed25519) and as
envelope v2 (hybrid Ed25519 + ML-DSA-65), the publisher's public keys and the expected contents. The file holds
public test keys and signatures only, no private keys. The test `nxdb_pack_vectors_verify_and_import` verifies and
imports both; `NXDB_WRITE_PACK_VECTORS=1` rewrites the file after a deliberate format change. P2P-AI carries the same
file in `P2P-AI-Nodes/Go/embodiedpack/testdata/`: its Go reader verifies both envelopes, refuses tampered hybrid
packs (flipped signatures, stripped or partial post-quantum fields, uppercase hex, swapped keys, wrong algorithm,
extra keys), and the gateway's federation heads carry `pq_alg`, `pq_public_key`, `pq_signature` all together or not
at all. Change the vector in both repos at the same time.

### Irreversible steps are never imported or served (NXDB-58.W12, ENW-12)

A shared skill is replayed by other people's agents without them. `body_pack::irreversible_skills` reads each skill
step's target (`role:Name/role:Name`), takes the visible name of the LAST element (a name may hold a `/` itself, as in
"Pay $4.99/month": an element starts only where a role and a colon follow the `/`) and refuses the skill when a whole
word or phrase of it is on `IRREVERSIBLE_WORDS` (send, pay, purchase, publish, post, share, submit, delete, remove,
uninstall, password, credentials, 2fa, mfa, close account, deactivate, ...; harmless menu words such as "Format" only
as phrases like "format disk"). `import` skips such a skill with `irreversible_step` (the atlas and other skills still
import); `nxdb serve --packs` refuses the whole pack with HTTP 400 `irreversible_step`, as the P2P-AI gateway commons
does for skills. The list and matching are the same as P2P-AI `embodiedpack.IrreversibleSkills`, pinned by the shared vector
`crates/nxdb/tests/data/enw12-irreversible-vectors.json` (61 targets incl. "Sender", "Postcode", names with `/`, Unicode case folds;
regenerate with `NXDB_WRITE_ENW12_VECTORS=1 cargo test -p nxdb --test body_pack enw12`; P2P-AI copy in
`P2P-AI-Nodes/Go/embodiedpack/testdata/`, Go test `TestNXDBIrreversibleVectors`). Limit: a label check only (icon-only
buttons and other languages pass); executors still classify each step's reversibility from the saga journal and
remote hands refuse irreversible steps.

**The screen map follows the same rule (2026-12-22).** The atlas segment of a pack holds edges: "this click leads from
this screen to that one". A plan is made of such edges and an agent replays it step by step, so an edge that sends or
pays is as binding as a skill that does. `import` therefore leaves out every peer edge whose action is on the word
list and counts it in `edges_refused`; the states and all other edges still import. Bodies that imported such edges
with an older version are not rewritten: the edges stay in the journal, but no plan, screen graph search or
affordance list uses them, and `skill_begin` hands out neither a stored skill of a peer with such a step nor a skill
compiled here over one. Once this body has recorded its own outcome of that action, the edge is its own experience and
counts like any other. `nxdb body skill import --peer` refuses a skill with such a step (`irreversible_step`). A body
does not export its own edges of this kind either: the reader would refuse them. `nxdb serve --packs` refuses a whole pack
whose map holds such an edge, or whose map no import takes (since 2026-12-26; packs that were stored before stay, and
readers leave the edge out).

Limits: the check reads English labels. It does not know icon-only buttons, other languages, or key shortcuts that
send (such as ctrl+enter). The commons of the P2P-AI gateway checks the skills of a pack, not its map; the reader leaves
such edges out, but a reader older than 2026-12-22 still takes them. Whoever performs a step has to judge it as well.

### What a pack can do, as one list (NXDB-69)

`body_pack::skill_intents(segment)` reads a pack's `skills` segment and answers the sorted, distinct intent words
its skills are tagged with (ENW-29), for example `["navigate", "print"]`. A hub or commons that has already verified
the pack (`body_pack::verify`) can index that list and show what the pack can do without opening it (the sharing
hub's "pack intents in search"). Fail closed: a segment that is not the skills JSON, holds more than 4,096 skills,
or carries an intent that is not a string from the menu answers `bad_skills_segment`, so an unverified or forged
segment can never put a free word into a search index (CWE-20). Untagged skills add nothing; a pack without tagged
skills answers an empty list.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| Forged or altered pack | Signature over the exact head bytes, checked before parsing. Then SHA-256 per segment and the Merkle root, for every segment present before any is used. | NIST SI-7, SC-13; CWE-345, CWE-347 |
| Quantum or classical signature break | Envelope v2 needs Ed25519 AND ML-DSA-65 (aws-lc-rs, FIPS 204). The message names both public keys (no key substitution) and the format domain (no cross-format replay). | FIPS 204, CNSA 2.0 |
| Downgrade | Stripping the pq fields gives no valid v1 pack: the Ed25519 signature covers the hybrid message. A partial pq field set is malformed. `NEXUS_REQUIRE_PQ=1` refuses v1, and any value other than off-words counts as on. | CWE-757, CWE-636 |
| Untrusted publisher | Deny by default: only listed keys, or this machine's own. | NIST AC-3 |
| Poisoned evidence | Peer counts capped at 3 and local counts win. A peer's counts are a hint for planning only: a route this machine has not walked itself does not compile into a skill, is not suggested as one and seeds no competence (NXDB-92). Imported skills start at zero runs, and each step is still checked against the live screen. | OWASP LLM04, CWE-345 |
| One pack that passes at one reader and is refused at another | The head has one canonical text and a time above 0; every struct in the head, the segments and the envelope is read from named fields only, never from a bare list (NXDB-100). Before 2026-12-26 the check for steps that cannot be undone did not look into a skill or step written as a list, so the commons stored such a pack. | CWE-436, CWE-20 |
| Free text in the signed head | Every app id in the head is an allow-listed id (1 to 64 of `A-Z a-z 0-9 . _ : -`). Every reader, the pack commons and the export check it; before NXDB-92 only the number of apps was checked. | CWE-20, NIST SI-10 |
| Map grafting | A state id this body holds for another app or source refuses the whole pack. Edges must stay in one app unless the action opens an app. | CWE-345 |
| Re-publishing others' data | Peer states (`seen = 0`), peer edges and peer skills are never exported. | EMB-15 |
| Resource exhaustion | Caps checked before work: file 64 MiB, head 1 MiB, 100,000 states, 500,000 edges, 5,000 skills, 2,000 v2 items. Strict JSON (`deny_unknown_fields`). | CWE-400, CWE-770 |
| Privacy | The atlas holds no screen text. Labels are shared only on request. Recipes pass the values guard (no `@`, no runs of 6+ digits). Voice-derived sounds and gestures need the speaker's signed consent with `share`. | CWE-359, NIST AC-3 |
| Key theft or swap | The key is created owner-only before any byte is written (0600; owner-only ACL on Windows) and never overwritten. Links, wider modes and foreign owners are refused. The key folder is refused inside the body. | NIST SC-12; CWE-732, CWE-59, CWE-367 |
| Information leak | Fixed error codes; keys never print (Debug shows the key id). | CWE-209, CWE-532 |
| Model misuse | Export and import are person actions on the CLI, not MCP tools. | OWASP LLM06 |

Formal compliance with these standards needs an assessment. This page lists the controls built in.

## 4. How to use it

```sh
# Publisher: one key folder (outside the body) holds embodb-signing.key + embodb-signing-mldsa65.pk8
nxdb body pack key ./body --key-dir ~/.nexus/pack-keys            # prints public_key + pq_key_id
nxdb body pack export ./body --key-dir ~/.nexus/pack-keys --app notepad --out notepad.pack.json
#   --labels (share labels)  --no-skills  --no-atlas  --no-pq (Ed25519 only, for readers without ML-DSA)

# Receiver: trust the publisher's Ed25519 key, then verify / import
nxdb body pack verify ./mybody --file notepad.pack.json --trust <64-hex public key>
NEXUS_REQUIRE_PQ=1 nxdb body pack import ./mybody --file notepad.pack.json --trust-file trusted-keys.txt
#   --only atlas,skills   --key-dir DIR (also trust this machine's own key)
```

The key file names are the same as nexus-embodb's. A person who points `--key-dir` at their embodb key folder keeps
one publisher identity across both.

From Rust: `body_pack::export(&body, &apps, ExportOptions { .. }, &key, Some(&pq))`,
`body_pack::import(&mut body, &pack, &trusted, own, None, Policy::from_env())`.

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| ring | =0.17.14 (already used) | Ed25519 sign / verify, CSPRNG | OSV clean 2026-12-19 |
| aws-lc-rs | =1.20.0 (new for nxdb; same pin as nexus-engine) | ML-DSA-65 sign / verify | OSV clean 2026-12-19 |
| aws-lc-sys | 0.48.0 (with aws-lc-rs; build adds cmake 0.1.58, dunce 1.0.5, jobserver 0.1.35, pkg-config 0.3.34, getrandom 0.4.3, r-efi 6.0.0) | AWS-LC C library | OSV clean 2026-12-19 |
| sha2, serde, serde_json | as pinned | digests, strict JSON | unchanged |

## 6. Limitations and known risks

* **Go reader and hybrid packs.** The P2P-AI Go reader (`embodiedpack.Parse`) accepts only envelope v1. It refuses
  hybrid packs from NXDB and from nexus-embodb's own CLI alike. Use `--no-pq` for packs bound for Go gateways until
  the Go reader gains ML-DSA-65. This is a P2P-AI gap.
* **v2 segments are not stored.** v2 content (recipes, sounds, vocal) is checked and counted on import, not stored,
  and export writes content v1 only (atlas and skills), as the embodb CLI does.
* **Large imports are not atomic.** A large atlas is written as several records. An I/O failure in the middle leaves
  the records written so far, and the body is then refused for writes until reopened. Importing the same pack again
  is safe: it adds what is missing and keeps what is there.
* **Windows.** The Windows build of the ML-DSA path (aws-lc-sys) has not been checked from the cloud. It is PC check
  NXDB-PC-21.
* **Labels taken from a pack before 2026-12-24** carried no mark that they are a peer's (NXDB-99). For a body whose last
  checkpoint has no marks, the journal still says who gave which label, and the next checkpoint writes the marks. Labels from before
  the last `body trim` have no origin any more: they count as another machine's and stay here. Give such a screen its
  label again with `nxdb body label` to share it.
* **A body that holds a peer's label needs a reader from 2026-12-24 on**; it says so itself (`body_needs: ... peer_labels`,
  [embodied body](embodied-body.md)).

* **A body with names that an older nxdb trimmed.** Once this version has folded such a body, the nxdb versions that were released
  before it cannot open it, because its checkpoint now needs the marks above; builds between 24 and 26 December open it, but their
  `verify` calls it damaged. Keep a copy of the body folder if you may go back to an older program.
* **Damaged old history.** A body with damage in records from before its last checkpoint can still be used, folded and trimmed. A name
  that was given behind the damage counts as another machine's. `verify` names the damage until `body trim` removes that history.

## 7. Troubleshooting

| Code | Meaning | Fix |
|---|---|---|
| `untrusted_publisher` | The key is not in `--trust` / `--trust-file` | Check the publisher's key out of band, then add it |
| `pq_required` | `NEXUS_REQUIRE_PQ` is on and the pack is Ed25519-only | Ask for a hybrid pack, or unset the switch |
| `bad_pack` | Bad signature, tampered head or segment, wrong order, future time, an app id in the head that is not an id, a malformed row, or a colliding state | Get the pack again from the publisher; do not edit pack files |
| `bad_app` | An app named for the export is not an app id (1 to 64 of `A-Z a-z 0-9 . _ : -`) | Use the id the atlas shows for the app |
| `needs_consent`, `consent_not_share`, `consent_expired` | A voice-derived v2 item lacks a valid sharing consent | The publisher must include the speaker's signed consent |
| `key_in_body` | `--key-dir` is inside the body folder | Use a folder outside the body |
| `key_not_private` | The key file is readable by others or owned by another account | `chmod 600` it, if it is really yours |
| `too_large` | Above the caps | Export fewer apps per pack |

# Network records of embodied bodies: directory, consensus skills, witnessed done, reputation (NXDB-58.W2, W3, W5, W13)

## 1. Overview

Machines that share what they learned need four answers that one machine cannot give alone. These are rows ENW-2, 3, 5
and 13 of the P2P-AI embodied network, carried into NXDB (plan section 2.16):

| Question | Record | Where |
|---|---|---|
| Which machine can open a drawing in AutoCAD 2026 inside a VM? | signed **advert** in a body directory | `body_directory.rs`, `/v1/bodies` |
| How do most people do "save as" in this app? | **consensus** over the served packs of at least k publishers | `serve_consensus.rs`, `/v1/pack-consensus` |
| Did a second machine check this result? | **witnessed** verdict signed over the task's receipt | `body_witness.rs`, done rule `witnessed` |
| How often does this machine finish work that holds up? | **reputation** counted from receipts proven in the public log | `body_reputation.rs`, `/v1/reputation` |

Fields, signed bytes and answers match the P2P-AI gateway (`embodied_hands.go`, `embodied_consensus.go`,
`embodied_trust.go`), pinned by one vector checked in both repositories,
`crates/nxdb/tests/data/embodied-network-vectors.json`. Everything here is off unless it is asked for.

Reputation (ENW-27, 2026-12-22) has its own shared vector, `crates/nxdb/tests/data/embodied-reputation-vector.json`:
21 `POST /v1/reputation` event bodies applied in order on an empty book whose witnessed receipt-log head is the
receipt-log vector's, each with the clock to apply it at (`now_ms`) and the exact answer (status and JSON, including
refusals such as `receipt_reused`, `bad_proof`, `not_independent`, `receipt_mismatch`, `already_disputed`,
`dispute_closed`, `bad_time`). The gateway replays it to prove it gives the same counts and score.
`NXDB_WRITE_NETWORK_VECTORS=1 cargo test -p nxdb --test embodied_network reputation_vector` writes it again.

## 2. How it works

```mermaid
flowchart LR
  P[body schema profile] -->|nxdb body advert| A[signed advert]
  A -->|POST /v1/bodies| D[(directory)]
  D -->|GET /v1/bodies| F[find a machine]
  R[task receipt] -->|second machine: nxdb body witness sign| V[signed verdict]
  V -->|nxdb body witness attach| W[(witness records)]
  W -->|rule witnessed| C[checked finish]
  K[(served packs)] -->|k publishers, same whole list| S[GET /v1/pack-consensus]
  R -->|outcome, log proof, dispute, verdict| B[(reputation book)]
  B -->|GET /v1/reputation| Q[counts and score]
```

**Directory (W2).** `nxdb body advert` turns a stored hardware profile into coarse classes (`display:uhd`,
`camera:any`) plus what the owner names: OS family, capabilities, apps and sandbox kinds from fixed menus. The machine
signs the exact text. A directory keeps the newest advert per machine for at most 8 hours; a withdrawal is an advert
that ends when it is issued. A filter without a label matches every label (`app=autocad` finds `autocad:2026`).
`Advert::hands_request` is the body P2P-AI accepts at `POST /v1/embodied/hands`.

**Consensus (W3).** For each app, app fingerprint and name, the newest pack of each publisher counts once. Below k
publishers nothing is listed. An entry is `agreed` when at least k publishers published the **same whole list**; it
then names one pack to fetch, the best scored. Otherwise the most common step per position is shown, a list that has
ended votes for ending, and positions under k are `disputed`. A tie is broken by what the steps say, never by which
pack this server read first. Steps are ordered by the bytes of their fields, joined by a zero byte. Of two whole lists
the one with the earlier step at the first difference is shown, and a list that is the beginning of the other comes
before it. Of two steps at one position the earlier one is shown, and "the list ends here" comes before any step. The
P2P-AI gateway uses the same order, so servers with the same packs give the same answer, also after a restart.

**Witnessed done (W5).** A second machine checks a criterion (`url_sha256` or `page_contains` on a public https page)
and signs `confirmed` or `rejected` over the task id and the receipt digest. The body keeps at most 8 verdicts per
receipt. A done rule can demand them:

```json
{"task_type": "remote", "rules": [{"kind": "witnessed", "keys": ["<64 hex>", "<64 hex>"], "min": 1}]}
```

The finish reads the stored verdicts of the task's **last** receipt. It needs `min` pinned keys that confirmed and no
pinned key that rejected. Anything the caller's proof says about witnesses is dropped.

**Reputation (W13).** A finished task is *good* when it was done, its receipt is proven to be in the receipt log, it
was not disputed and no witness rejected it. The score is the Wilson lower bound of good over finished, so a new
machine starts at 0 and a self-report never raises it.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| An advert that fingerprints a person or machine | classes, menu words and strict patterns only; no sizes, names, GPU models or addresses; apps only when the owner names them | CWE-359, CWE-200, CWE-20 |
| Listing someone else's machine, or changing an advert on the way | Ed25519 by the machine's key over the exact text; `NxdbClient::find_bodies` checks every advert again | CWE-347, CWE-345 |
| Replaying an old advert or undoing a withdrawal | must be newer than the held one; markers stay as long as a replay could be valid | CWE-294 |
| Revoked machines | keys on the held master-signed list are hidden and refused; an unreadable list stops the directory (HTTP 500). A list posted to the running server counts from its next request on, also when its file has the length and time of the list before (two lists inside one tick of the file system's clock, NXDB-92) | EMB-47, CWE-636, CWE-367 |
| A revocation list dated far ahead, kept, so that every later list is "older" and is refused | a list dated more than 2 minutes ahead of the server's clock is refused (`list_from_future`), also by `replica pull-packs` (NXDB-92) | CWE-672, NIST AU-8 |
| An answer that depends on the order in which packs arrived ("agreed" on one list before a restart, on another after it) | ties are broken by the content of the steps (NXDB-92) | CWE-345, NIST SI-7 |
| A few people's habits read from consensus | nothing below k (at least 3) publishers; answers hold counts, never keys | CWE-359 |
| "Agreed" said of a list nobody published | whole lists are compared; the named pack is one of the agreeing ones and is verified again by the reader | CWE-345 |
| A model inventing a witness or hiding a rejection | the finish reads the body's own verified records; no MCP tool signs or attaches | OWASP LLM06, NIST AC-6 |
| A verdict reused for another task or attempt | the verdict names the receipt digest; only the task's last receipt counts; the worker cannot witness itself | CWE-294, CWE-284 |
| Raising a score with one logged receipt | one receipt counts for one task over all machines (`receipt_reused`) | CWE-294 |
| Made-up log proofs | RFC 9162 inclusion against a tree head this server witnessed itself; the digest is the stored one | CWE-345, NIST AU-10 |
| Reporting for others | `POST /v1/reputation` needs the admin token; tenant tokens get 403 on all these routes | NIST AC-3, AC-6 |
| One signed record that counts at one server and is refused at another (a bare JSON list in place of named fields) | every record on this page, votes, tree heads, revocation lists, gap reports and packs are read from named fields only, at every depth (`named_json.rs`, NXDB-100), as the Go gateway reads them | CWE-436, CWE-20 |
| Flooding | 120 adverts per token and hour, 4,096 machines, 200 per answer, 512 outcomes per machine, 200,000 in all, bounded index | CWE-400, CWE-770 |

## 4. How to use it

```sh
# This machine offers a VM with AutoCAD for ten minutes (profile from the body_schema tools).
nxdb body advert ~/agent-body --profile desk --os windows:11 --cap desktop.app --sandbox vm \
  --app autocad:2026 --ttl-s 600 --key-dir ~/keys > advert.json

# The server: directory, reputation and pack consensus.
export NXDB_SERVE_TOKEN NXDB_SERVE_READER_TOKEN     # from your secret store
nxdb serve ~/store --embodied --packs --warn-k 5 --receipt-log-key "$LOG_KEY" --revocations-key "$REV_KEY"
curl -s -H "Authorization: Bearer $NXDB_SERVE_READER_TOKEN" --data @advert.json http://127.0.0.1:8787/v1/bodies
curl -s -H "Authorization: Bearer $NXDB_SERVE_READER_TOKEN" 'http://127.0.0.1:8787/v1/bodies?app=autocad&sandbox=vm'
curl -s -H "Authorization: Bearer $NXDB_SERVE_READER_TOKEN" 'http://127.0.0.1:8787/v1/pack-consensus?kind=skills&app=notepad'

# A second machine signs what it saw; the first one attaches it to receipt 12.
nxdb body witness sign ~/witness-body statement.json --key-dir ~/witness-keys > verdict.json
nxdb body witness attach ~/agent-body 12 verdict.json
```

### Routes

| Route | Token | Answer |
|---|---|---|
| `GET /v1/bodies?capability=&app=&os=&sandbox=&device=&after=&limit=` | any | `{bodies: [{advert, sig, reputation}], next}`; at most 200; `next` goes into `after` |
| `POST /v1/bodies` | any | `{advert, sig}` in; `{node_key, expires_at}` |
| `GET /v1/pack-consensus?kind=skills\|recipes&app=&name=` (needs `--packs`) | any | `{consensus: [{kind, app, name, app_fp?, publishers, agreeing, agreed, steps, k, score?, pack?}], min_publishers}` |
| `GET /v1/reputation/{node key}` | any | `{node_key, reputation: {tasks, done, logged, disputed, witnessed, witness_rejected, good, score}}` |
| `POST /v1/reputation` | admin | one event, below; answers the new counts |
| `GET /v1/embodied/gaps?kind=&app=` | any | what agents could not do yet, per app ([body gaps](body-gaps.md)) |
| `POST /v1/embodied/gaps` | any | one signed gap report (`nxdb body gap reports ... --key-dir DIR` prints them) |

Events: `{"op":"outcome", node, task, receipt?, at_ms}` (no receipt = failed), `{"op":"logged", node, task, index, size,
proof}`, `{"op":"dispute", node, task, reason}` (`not_done`, `wrong_result`, `damage`, `other`; within 7 days) and
`{"op":"witness", node, verdict}`.

## 5. Dependencies

No new dependency. `ring` 0.17.14 (Ed25519), `sha2`, `serde`, `serde_json` as pinned in `Cargo.lock`; checked with
`cargo audit` on 2026-12-22 (see SECURITY-LOG).

## 6. Limitations and known risks

* **Distinct keys can be one person.** Consensus and reputation are signals, not trust. Publishing is admin only, and a
  reader still imports only from keys on its own list.
* **The reporter is believed for done, failed and disputed.** Only the log proof and the verdicts check themselves.
* **First to log a receipt keeps it.** Digests in the log are public, so a dishonest reporter could claim another
  machine's receipt first. Only an admin reports here; the owner can see it as `receipt_reused`.
* **A witness sees only public https pages.** This code never fetches a page; the witness's fetcher must refuse private
  addresses after DNS (CWE-918).
* **Older builds** do not know the rule `witnessed`: they refuse to open the rules of a body that uses it instead of
  skipping the rule (fail closed). Update every program that opens such a body first.
* An all-skills consensus over 2,000 packs takes about 14 ms per request and holds one lock; name an app and skill for
  2.3 ms.
* Adverts, outcomes and consensus are not replicated between servers yet.
* A revocation list that **another process** stores into the store of a running server (`nxdb replica pull-packs
  --revocations-key`) is noticed by the file's length and time. Two such lists of one length inside one clock tick
  would leave the older one in force until the next list or a restart. Lists posted to the server itself always
  count at once.

## 7. Troubleshooting

| Code | Meaning |
|---|---|
| `bad_advert`, `bad_ttl`, `unknown_profile` | a word outside the menus, a lifetime outside 60 s to 8 h, or no such profile |
| `stale_advert` | an equal or newer advert is held |
| `revoked` | the key is on the master's revocation list |
| `criteria_unmet` | with rule `witnessed`: no verdict on the last receipt, an unpinned key, or a rejection |
| `receipt_mismatch`, `not_independent`, `already_witnessed`, `witness_limit` | the verdict names another receipt, comes from the worker itself, contradicts an earlier one, or is the ninth |
| `log_not_configured`, `head_not_witnessed`, `bad_proof` | no `--receipt-log-key`; post the tree head of that size first; wrong index or proof |
| `receipt_reused` | the receipt already counts for another task |
| `index_full` | the packs hold more than 1 M distinct steps, 20 M steps in all, or 256 MiB of text in distinct steps. No part answer is given |
| `list_from_future` | the posted revocation list is dated more than 2 minutes ahead of the server's clock: check the clocks of the master and of this server |

## 8. Test evidence

* `cargo test -p nxdb --lib` (`body_directory`, `body_witness`, `body_reputation`, `serve_consensus`, `serve_witness`) and
  `--test embodied_network` (9 tests over real sockets and the CLI).
* `--test fuzz_network_records` (NXDB-92, [commands/ci.md](../commands/ci.md)): 700 adverts and 1,500 reputation
  events, honest, changed before signing and damaged on the wire, are answered exactly as a model written from the
  rules on this page says (status and code), with revocation lists changing in between; every directory answer is
  the newest advert each live machine signed; counts equal the model after every event and after reopening. Every
  consensus answer equals one that is computed from scratch by a second, slower program, and equals the answer of a
  server that is started again. The fixed tests `a_new_revocation_list_counts_at_once_even_when_the_file_looks_the_same`
  and `a_tie_between_two_lists_does_not_depend_on_the_order_of_arrival` fail without the fixes of 2026-12-22.
  `a_record_written_as_a_bare_list_is_refused_by_every_reader` (NXDB-100, 2026-12-26) signs a list form of every record
  and of every struct inside one, shows that the JSON library takes it, and expects a refusal.
* P2P-AI Go: `TestNXDBWitnessAndAdvert`, `TestNXDBConsensusParity` on the same vector.
* Speed, accuracy and size: [research/nxdb58-network-records.md](../research/nxdb58-network-records.md).
